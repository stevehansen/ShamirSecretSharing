# Shamir's Secret Sharing in C#

![icon](icon.png)

[![NuGet](https://img.shields.io/nuget/v/ShamirSecretSharing.svg)](https://www.nuget.org/packages/ShamirSecretSharing/)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE.txt)
![Tests](https://img.shields.io/badge/tests-MSTest-orange)

A pure C# implementation of Shamir's Secret Sharing (SSS) scheme, designed for .NET 8/9 without external library dependencies beyond the .NET Base Class Library.

## Overview

Shamir's Secret Sharing allows you to split a secret (e.g., a password, an encryption key, or any piece of data) into multiple unique parts called "shares." The original secret can only be reconstructed if a sufficient number of these shares (a predefined threshold) are brought together. If fewer than the threshold number of shares are available, the secret remains completely hidden.

This is a `(t, n)` threshold scheme:
-   `n`: Total shares generated.
-   `t`: Threshold — the minimum distinct shares required to reconstruct the original secret.

## Features

-   **Pure C#:** Written entirely in C#, compatible with modern .NET versions (.NET 8/9).
-   **No External Dependencies:** Relies only on standard .NET libraries (e.g., `System.Security.Cryptography` for random number generation).
-   **Byte-Oriented:** Primarily designed to split `byte[]` secrets. Convenience methods for `string` secrets (using UTF-8 encoding by default) are also provided.
-   **Finite Field Arithmetic:** Performs calculations in GF(257) by default, suitable for byte-wise secret sharing (each byte 0-255 becomes a field element). The prime can be configured.
-   **Share Serialization:** Includes methods to serialize shares to and from strings for easier storage or transmission.
-   **Unit Tested:** Comes with a set of MSTest unit tests to verify correctness.

## How to Use

### Core Classes

1.  **`ShamirSecretSharingService`**: The main service class for splitting and reconstructing secrets.
    ```csharp
    using ShamirSecretSharing;

    var sss = new ShamirSecretSharingService(); // Uses default prime 257
    // var sssCustomPrime = new ShamirSecretSharingService(prime: 503); // Optional custom prime
    ```

2.  **`Share`**: A record representing a single share.
    ```csharp
    // public record Share(int X, int[] YValues);
    // X: The unique (non-zero) x-coordinate of this share.
    // YValues: An array of y-coordinates, one for each byte of the original secret.
    ```

### Splitting a Secret

To split a secret string into 5 shares, with any 3 required for reconstruction:

```csharp
using ShamirSecretSharing;
using System.Text;
using System.Collections.Generic;

var sss = new ShamirSecretSharingService();
string originalSecret = "My Top Secret Data!";
int n = 5; // Total shares
int t = 3; // Threshold

// Split a string (UTF-8 encoding by default)
Share[] shares = sss.SplitSecret(originalSecret, n, t);

// Or split a byte array
// byte[] secretBytes = Encoding.UTF8.GetBytes(originalSecret);
// Share[] shares = sss.SplitSecret(secretBytes, n, t);

foreach (var share in shares)
{
    string serialized = share.ToString(); // e.g. "01:9E480A572215A5CEF180BCCC9CBFB088996BCA"
    Console.WriteLine($"Share {share.X}: {serialized}");
    // Store/distribute these serialized strings securely.
}
```

### Reconstructing a Secret

To reconstruct the secret using a sufficient number of (serialized) shares:

```csharp
// Assume you have collected at least 't' serialized shares
List<string> collectedSerializedShares = new List<string>
{
    // shares[0].ToString(), shares[2].ToString(), shares[4].ToString() from a split of "My Top Secret Data!"
    "01:9E480A572215A5CEF180BCCC9CBFB088996BCA",
    "03:6B7BE36E24980670A13E84221D7DA72E9DE3AB",
    "05:1D1E1546F60F89FA73023D308C3D73F6EF34A2"
};

List<Share> sharesForReconstruction = new List<Share>();
foreach (string sShareStr in collectedSerializedShares)
{
    sharesForReconstruction.Add(Share.Parse(sShareStr));
}

if (sharesForReconstruction.Count >= t)
{
    try
    {
        string reconstructedSecret = sss.ReconstructSecretString(sharesForReconstruction, t);
        Console.WriteLine($"Reconstructed Secret: {reconstructedSecret}");

        // Or for byte arrays:
        // byte[] reconstructedBytes = sss.ReconstructSecret(sharesForReconstruction, t);
        // Console.WriteLine($"Reconstructed Secret (bytes): {Encoding.UTF8.GetString(reconstructedBytes)}");
    }
    catch (ArgumentException ex)
    {
        Console.WriteLine($"Reconstruction failed: {ex.Message}"); // e.g., not enough distinct shares
    }
}
else
{
    Console.WriteLine("Not enough shares to reconstruct the secret.");
}
```

### Share Serialization

The `Share` record provides methods for serialization:
-   `share.ToString()`: Converts a `Share` to a compact string `"X:Y0Y1Y2..."`. `X` is uppercase hex (at least 2 digits); each Y-value is exactly 2 hex digits, except values needing 3+ hex digits (e.g. 256 in GF(257)), which are wrapped in commas: `"01:4A,100,7F"`.
-   `Share.Parse(string s)`: Converts a serialized string back into a `Share` object.

### Authenticated Shares

`AuthenticatedSecretSplitter` / `AuthenticatedSecretCombiner` add an HMAC tag to each share; `Combine` throws `ShareAuthenticationException` instead of returning a wrong secret.

```csharp
var splitter = new AuthenticatedSecretSplitter();
AuthenticatedShare[] authShares = splitter.Split("My Top Secret Data!"u8, shareCount: 5, threshold: 3);

string stored = authShares[0].ToString();            // "X:Y...|X:K...|<tag+issue id hex>"
AuthenticatedShare restored = AuthenticatedShare.Parse(stored);

var combiner = new AuthenticatedSecretCombiner();
try
{
    byte[] secret = combiner.Combine([restored, authShares[2], authShares[4]]);
}
catch (ShareAuthenticationException ex)
{
    Console.WriteLine($"Bad shares: {string.Join(", ", ex.OffendingShareXs)}");
}
```

`SecretSplitter` / `SecretCombiner` are the plain (unauthenticated) single-purpose equivalents that `ShamirSecretSharingService` delegates to.

### Prime Number (`_field.Prime`)

-   The default prime used is 257. This is suitable for splitting `byte[]` secrets, as each byte (0-255) can be a field element.
-   The prime must be greater than the maximum value of an individual element of your secret and also greater than `n` (the total shares).
-   You can specify a custom prime in the `ShamirSecretSharingService` constructor if needed, but ensure your secret data and `n` are compatible.

## Security Considerations

-   **Randomness:** The security of SSS relies on the cryptographic randomness of the coefficients chosen for the polynomial. This implementation uses `System.Security.Cryptography.RandomNumberGenerator` for this purpose.
-   **Share Security:** Each individual share must be kept secret. If an attacker obtains `t` or more shares, they can reconstruct the secret. SSS protects against the loss/compromise of *up to* `t-1` shares.
-   **Integrity/Authenticity:** Plain `Share`s carry no integrity check: a fake or altered share silently reconstructs a wrong secret. Use `AuthenticatedSecretSplitter` / `AuthenticatedSecretCombiner` (see [Authenticated Shares](#authenticated-shares)) to detect tampered, forged or mixed-up shares when honest shares are present. This is not Verifiable Secret Sharing (VSS): whoever supplies *all* the shares can still substitute a different, self-consistent set.
-   **Side Channels:** As with any cryptographic implementation, consider potential side-channel attacks depending on the environment where share generation or reconstruction occurs.

## Limitations

-   The current implementation is primarily optimized for `byte[]` secrets using GF(257). Adapting it for secrets composed of larger data types (e.g., `int` arrays) would require adjusting the prime and potentially the `YValues` storage in the `Share` record.
-   The maximum total shares (`n`) is limited by `Prime - 1`. For the default prime 257, `n` can be at most 256.

## Project Structure

-   `FiniteField.cs`: Implements arithmetic operations in a Galois Field GF(p).
-   `Share.cs`: Defines the `Share` record and its serialization/deserialization logic.
-   `ShamirSecretSharingService.cs`: Convenience facade for splitting and reconstructing secrets.
-   `SecretSplitter.cs` / `SecretCombiner.cs`: Core split and reconstruct logic.
-   `AuthenticatedSecretSplitter.cs` / `AuthenticatedSecretCombiner.cs` / `AuthenticatedShare.cs`: HMAC-authenticated shares.
-   `RandomSource.cs`: Pluggable randomness (`CryptoRandomSource` for production, `SequenceRandomSource` for deterministic tests).
-   `ShamirSecretSharingTests/` (Separate Project): Contains MSTest unit tests.
-   `ShamirSecretSharing.Console/` (Separate Project): Contains a console application for testing the library interactively.

## Building and Testing

1.  Open the solution in Visual Studio or use the .NET CLI.
2.  Build the solution: `dotnet build`
3.  Run tests (from the solution directory or test project directory): `dotnet test`