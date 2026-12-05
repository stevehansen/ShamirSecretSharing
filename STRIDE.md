# ShamirSecretSharing - STRIDE Threat Model

**Created:** 2026-02-25
**Version:** v2
**Next review date:** 2027-12-05

## System Overview

### Application Description

A pure C# implementation of Shamir's Secret Sharing (SSS) distributed as a NuGet package targeting .NET 8/9. The library allows splitting byte array or string secrets into `n` shares with a `(t, n)` threshold scheme, where any `t` shares can reconstruct the original secret. An optional authenticated mode adds an HMAC-SHA256 tag to each share so tampered or forged shares are detected. It has no external dependencies beyond the .NET BCL.

### Components

| Component | Type | Description |
|-----------|------|-------------|
| `SecretSplitter` / `SecretCombiner` | Public API | Core split and reconstruct (plain, unauthenticated shares) |
| `ShamirSecretSharingService` | Public API | Convenience facade delegating to `SecretSplitter` / `SecretCombiner` |
| `AuthenticatedSecretSplitter` / `AuthenticatedSecretCombiner` | Public API | Split/combine with per-share HMAC-SHA256 tag and issue ID; the 32-byte HMAC key is itself Shamir-split across the shares |
| `Share` / `AuthenticatedShare` | Public API | Share records with compact hex serialization (`ToString()` / `Parse()`) |
| `FiniteField` | Public API | Arithmetic in GF(p), default p=257; rejects composite moduli (Miller–Rabin) |
| `RandomSource` | Public API | Randomness port: `CryptoRandomSource` (production, CSPRNG) and `SequenceRandomSource` (deterministic, tests) |
| `ShamirSecretSharing.Console` | Demo app | Interactive console application (not packaged) |

### Data Flow

```
                    ┌──────────────────────────────────────────┐
                    │          Consumer Application            │
                    │                                          │
                    │  secret (byte[]/string)                  │
                    │       │                                  │
                    │       ▼                                  │
  ┌──────────────┐  │  ┌────────────────────────────────────┐  │
  │ RandomSource │◄─┼──│ SecretSplitter                     │  │
  │ (default:    │  │  │ (or AuthenticatedSecretSplitter:   │  │
  │  CSPRNG)     │  │  │  + HMAC key, tag, issue ID)        │  │
  └──────────────┘  │  │    │  FiniteField GF(p)            │  │
                    │  │    ▼                               │  │
                    │  │  Share[] / AuthenticatedShare[]    │  │
                    │  └────────────────────────────────────┘  │
                    │       │ ToString() → storage/transit     │
                    │       ▼ Parse()  ← untrusted strings     │
                    │  ┌────────────────────────────────────┐  │
                    │  │ SecretCombiner                     │  │
                    │  │ (or AuthenticatedSecretCombiner:   │  │
                    │  │  verify issue ID + tags first)     │  │
                    │  │    │  X/Y range check, Lagrange    │  │
                    │  │    ▼                               │  │
                    │  │  byte[] (secret)                   │  │
                    │  └────────────────────────────────────┘  │
                    └──────────────────────────────────────────┘
```

### Trust Boundaries

| Boundary | From | To | Description |
|----------|------|----|-------------|
| TB-01 | Consumer application | Library API | Untrusted input: secret data, share data/strings, parameters |
| TB-02 | Library | `RandomSource` | Default `CryptoRandomSource` wraps the .NET CSPRNG (trusted). A consumer-supplied `RandomSource` is trusted by the library — its quality is the consumer's responsibility |
| TB-03 | GitHub Actions release pipeline | NuGet.org | Package publishing on `v*` tags via NuGet trusted publishing (OIDC) |
| TB-04 | NuGet.org | NuGet consumers | Package distribution |

### Data Classification

| Data | Classification | Location | Lifetime |
|------|---------------|----------|----------|
| Secret (plaintext) | **Critical** | Managed heap (caller-owned) | Until GC collection |
| Polynomial coefficients | **Critical** | Stack (t ≤ 64) or managed heap (transient) | Until overwritten / GC collection |
| HMAC issue key (authenticated mode) | **Critical** | Managed heap (transient) | Zeroed with `CryptographicOperations.ZeroMemory` after use |
| Share Y-values / key-share Y-values | **Sensitive** | Managed heap / serialized strings | Caller-controlled |
| Share tag / issue ID | Low | Serialized share trailer | Caller-controlled |
| Share X-coordinates | Low | Public metadata | Caller-controlled |
| Prime modulus | Low | Configuration | Instance lifetime |

---

## STRIDE Analysis

Controls cite OWASP ASVS 5.0 chapters. As a library with no network surface, the relevant chapters are V2 (Validation & Business Logic), V11 (Cryptography), V13 (Configuration), V14 (Data Protection), V15 (Secure Coding & Architecture, incl. dependencies) and V16 (Security Logging). Repudiation and DoS are largely the consuming application's responsibility.

### S — Spoofing

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|:----------:|:------:|:-----:|---------|------------|
| S-01 | Malicious share injection | Attacker provides fabricated shares during reconstruction, causing recovery of an incorrect secret | 2 | 3 | 6 | V11 Cryptography | **Partially mitigated (1.1.0).** `AuthenticatedSecretCombiner` verifies issue ID and per-share HMAC tags and throws `ShareAuthenticationException` when forged shares are mixed with honest ones. Plain `SecretCombiner` has no verification. Not VSS: whoever supplies *all* shares (including a single share) can present a different self-consistent set, since the HMAC key is reconstructed from the supplied shares. |
| S-02 | NuGet package spoofing / publish pipeline compromise | Attacker publishes a similarly-named package or compromises the publish pipeline | 1 | 4 | 4 | V15 Secure Coding & Architecture | Published only from GitHub Actions on `v*` tags using NuGet trusted publishing (OIDC) — no long-lived API key. Release job verifies tag matches csproj version and runs tests before pack. Package is **not** author-signed (NuGet.org applies its repository signature). Residual: `nuget/login` pinned by tag not commit SHA; `id-token: write` granted at workflow level. Consumers should verify package ID/owner and use lock files. |

**Countermeasures in place:**
- S-01: Authenticated share mode (HMAC-SHA256, constant-time comparisons); limitation documented in README
- S-02: OIDC trusted publishing from the verified GitHub repository

### T — Tampering

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|:----------:|:------:|:-----:|---------|------------|
| T-01 | Share data tampered in storage/transit | Attacker modifies serialized share strings, causing reconstruction to produce an incorrect secret | 2 | 3 | 6 | V11 Cryptography | **Mitigated for authenticated shares (1.1.0):** tampering with a share's Y-values breaks its HMAC tag; offending X values are reported. Plain `Share`s remain unprotected and silently reconstruct a wrong secret — consumers needing integrity must use the authenticated API or their own MAC/signature. |
| T-02 | Dependency supply chain compromise | Compromised NuGet dependency introduces malicious code | 1 | 4 | 4 | V15 Secure Coding & Architecture | Library has zero runtime dependencies. Only risk is the .NET SDK itself. Renovate monitors dev/test and GitHub Actions dependency updates. |
| T-03 | Out-of-range share coordinates | A share with X = 0 (or X ≡ 0 mod p) receives Lagrange weight 1 and alone dictates the reconstructed secret; X values congruent mod p bypass the duplicate check; negative/out-of-range Y-values corrupt arithmetic | 2 | 3 | 6 | V2 Validation & Business Logic | **Resolved (#26).** `SecretCombiner.Combine` rejects X ∉ [1, p) and Y ∉ [0, p) with `ArgumentOutOfRangeException`. All combine paths (service, authenticated combiner) go through it. |
| T-04 | Silent corruption from field arithmetic overflow | For primes > `int.MaxValue / 2`, 32-bit `Add`/`Subtract` overflowed, so split/combine produced wrong secrets without error | 1 | 3 | 3 | V11 Cryptography | **Resolved (#26).** All `FiniteField` operations reduce in 64-bit and return canonical values in [0, p); `Inverse`/`Divide` reject any multiple of p. Covered by large-prime round-trip tests. |

**Countermeasures in place:**
- T-01: HMAC-SHA256 authenticated shares
- T-02: Zero runtime dependencies; `TreatWarningsAsErrors` and code style enforcement in build
- T-03, T-04: Input range validation and canonical field arithmetic, with regression tests

### R — Repudiation

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|:----------:|:------:|:-----:|---------|------------|
| R-01 | No audit trail for share operations | No logging of split/reconstruct operations; cannot prove which shares were generated or used | 2 | 2 | 4 | V16 Security Logging (consumer) | Library is intentionally stateless and log-free. Consumers should implement their own audit logging around library calls. |

**Countermeasures in place:**
- R-01: By design — a cryptographic library should not log secret material. Auditing is the consumer's responsibility.

### I — Information Disclosure

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|:----------:|:------:|:-----:|---------|------------|
| I-01 | Secret and coefficients persist in memory | Secret bytes, polynomial coefficients, string-encoding copies and intermediate HMAC buffers remain in stack/heap memory; memory or crash dumps may expose them | 2 | 4 | **8** | V14 Data Protection | **Partially mitigated.** The authenticated path zeroes the HMAC issue key with `CryptographicOperations.ZeroMemory`. Coefficients, intermediate secret copies (e.g. `Encoding.GetBytes`) and full HMAC outputs are not zeroed. Even zeroed buffers may have been copied by the GC before being cleared. High-security consumers should use process isolation or HSMs. |
| I-02 | Coefficient bias from modulo reduction | Coefficients sampled as `byte % Prime` were non-uniform over GF(p) | 2 | 2 | 4 | V11 Cryptography | **Resolved (1.1.0).** Coefficients use `RandomNumberGenerator.GetInt32(Prime)`, which is unbiased over [0, p). |
| I-03 | Timing side channels in finite field arithmetic | `%` on secret-dependent operands and square-and-multiply in `Power`/`Inverse` are not constant-time; precise timing could leak coefficient or secret information | 1 | 3 | 3 | V11 Cryptography | Low practical risk for application-level use. `Power`/`Inverse` only touch public X values during reconstruction. Tag and issue-ID comparisons use `CryptographicOperations.FixedTimeEquals`. Not designed for adversarial-observable environments. |
| I-04 | Share accumulation leading to secret recovery | An attacker who compromises `t` or more share holders over time can reconstruct the secret | 2 | 4 | **8** | V14 Data Protection (consumer) | Inherent property of threshold secret sharing — not a bug. Consumers should enforce share isolation, access controls, and periodic secret rotation. |
| I-05 | Weak or deterministic `RandomSource` in production | Consumer passes `SequenceRandomSource` or a custom non-cryptographic `RandomSource`, making coefficients predictable so fewer than `t` shares reveal the secret | 1 | 4 | 4 | V11 Cryptography, V13 Configuration | Default constructors use `CryptoRandomSource`; the explicit-source overload's XML docs direct production code to `CryptoRandomSource.Instance`; `SequenceRandomSource` is documented as test-only. |
| I-06 | Share material leaked via exception messages | `Share.Parse` echoed the input string or fragments of it, and `SecretSplitter.Split` echoed an out-of-range secret byte, in exception messages, which consumers commonly log | 2 | 3 | 6 | V16 Security Logging, V14 Data Protection | **Resolved (#26).** Exceptions report only structural reasons and positions/indices, never input or secret values (`Share.Parse`, `AuthenticatedShare.Parse`, `SecretSplitter.Split`). |

**Countermeasures in place:**
- I-01: Issue key zeroed; remaining buffers not zeroed (accepted)
- I-02: Unbiased CSPRNG sampling
- I-03: Constant-time MAC comparisons; arithmetic not constant-time (accepted)
- I-04: Documented in README and security paper
- I-05: Secure default; documentation
- I-06: Secret-free exception messages

### D — Denial of Service

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|:----------:|:------:|:-----:|---------|------------|
| D-01 | Resource exhaustion from large inputs | Caller passes extremely large secrets or many shares, causing proportional memory (n arrays of secret length) and O(secret.Length × n × t) CPU | 2 | 2 | 4 | V2 Validation (consumer) | Input validation rejects empty secrets and enforces t ≥ 2 and n < p. No upper bound on secret length. Consumers should enforce their own size limits. |
| D-02 | Malformed share strings cause parse errors | Invalid serialized share strings passed to `Parse()` throw `FormatException` / `ArgumentException` | 2 | 1 | 2 | V2 Validation & Business Logic | Parse methods validate format and throw specific exception types. Consumers should handle parse exceptions. |

**Countermeasures in place:**
- D-01: Parameter validation for n, t, and prime bounds
- D-02: Strict parsing with specific exception types

### E — Elevation of Privilege

| ID | Threat | Attack Path | Likelihood | Impact | Score | Control | Mitigation |
|----|--------|-------------|:----------:|:------:|:-----:|---------|------------|
| E-01 | FiniteField misuse with non-prime modulus | A composite modulus breaks field guarantees (non-invertible elements), giving incorrect or insecure shares | 2 | 3 | 6 | V11 Cryptography | **Resolved (1.1.0, #14).** `FiniteField` rejects composite moduli, including Carmichael numbers, with a deterministic Miller–Rabin check. |
| E-02 | Share.Parse does not validate field bounds | Parsed X/Y values were not checked against the field | 2 | 2 | 4 | V2 Validation & Business Logic | **Resolved (#26)** — validation happens at combine time, where the field is known. See T-03. |

**Countermeasures in place:**
- E-01: Primality validation in constructor
- E-02: Range validation in `SecretCombiner.Combine`

---

## Risk Summary

### High Priority Threats (Score >= 8)

| ID | Threat | Score | Status |
|----|--------|:-----:|--------|
| I-01 | Secret and coefficients persist in memory | 8 | Accepted, partially mitigated — issue key zeroed; recommend consumer-level process isolation |
| I-04 | Share accumulation leading to secret recovery | 8 | Accepted — inherent to SSS scheme; documented in README and security paper |

### Mitigated / Resolved

| ID | Threat | Resolved in |
|----|--------|-------------|
| T-01 | Share tampering (authenticated mode) | 1.1.0 |
| I-02 | Coefficient bias | 1.1.0 |
| E-01 | Non-prime modulus | 1.1.0 (#14) |
| T-03 / E-02 | Out-of-range share coordinates | #26 |
| T-04 | Field arithmetic overflow | #26 |
| I-06 | Share material in exception messages | #26 |

### Residual Risks

- **No Verifiable Secret Sharing (VSS):** Plain shares cannot detect tampering at all. Authenticated shares detect forged shares mixed with honest ones, but a party that controls the entire share set — even a single share passed alone — can substitute a different self-consistent secret (S-01, T-01).
- **Memory hygiene:** Coefficients and intermediate secret copies are not zeroed (I-01).
- **Non-constant-time arithmetic:** Acceptable for application-level use, not for side-channel-observable environments (I-03).
- **Release pipeline hardening:** Third-party action pinned by tag; workflow-wide OIDC permission (S-02).

---

## Security Controls Summary

| Category | Implementation |
|----------|---------------|
| Randomness | `CryptoRandomSource` → `System.Security.Cryptography.RandomNumberGenerator` (CSPRNG), unbiased `GetInt32` sampling |
| Share integrity | Optional HMAC-SHA256 authenticated shares (16-byte tag, 4-byte issue ID), `FixedTimeEquals` comparisons |
| Input validation | Bounds on n, t, prime (primality-checked), secret content; X/Y range checks at reconstruction |
| Secret hygiene | Issue key zeroed after use; no secret material in exception messages |
| Dependencies | Zero runtime dependencies; Renovate for dev dependency and Actions updates |
| Build hardening | `TreatWarningsAsErrors`, `EnforceCodeStyleInBuild`, nullable reference types |
| Release | GitHub Actions on tags, NuGet trusted publishing (OIDC), tag/version check and tests before pack |
| Documentation | Security paper in `docs/security-paper.md`; limitations documented in README |
| Testing | MSTest suite covering core operations, edge cases, error paths, authenticated shares and deterministic randomness |

---

## Review History

| Version | Date | Reviewer | Changes |
|---------|------|----------|---------|
| v1 | 2026-02-25 | Claude Code | Initial STRIDE threat model |
| v2 | 2026-12-05 | Claude Code | Updated for 1.1.0 (authenticated shares, `RandomSource`, primality check, unbiased sampling) and #26 (X/Y range validation, field overflow fix, secret-free parse errors). Added T-03, T-04, I-05, I-06; resolved T-01 (authenticated mode), I-02, E-01, E-02. Removed incorrect "package is signed" claim from S-02. Backfilled ASVS Control column. |

---

## References

- [STRIDE Threat Model (Microsoft)](https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats)
- [OWASP Threat Modeling](https://owasp.org/www-community/Threat_Modeling)
- [OWASP ASVS 5.0](https://owasp.org/www-project-application-security-verification-standard/)
- A. Shamir, "How to share a secret," Communications of the ACM, vol. 22, no. 11, 1979
- Project security paper: [`docs/security-paper.md`](docs/security-paper.md)
