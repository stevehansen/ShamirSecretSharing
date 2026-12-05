namespace ShamirSecretSharing;

/// <summary>
/// Handles arithmetic operations in a Galois Field GF(prime).
/// </summary>
public sealed class FiniteField
{
    internal const int DefaultPrime = 257; // Smallest prime > 255
    internal const int StackallocThreshold = 256;

    /// <summary>
    /// Gets the prime modulus of the finite field.
    /// </summary>
    public int Prime { get; }

    /// <summary>
    /// Shared GF(257) instance, the default field for byte-oriented secret sharing.
    /// Immutable — safe to reuse across threads and across service instances.
    /// </summary>
    public static FiniteField Default { get; } = new FiniteField(DefaultPrime);

    /// <summary>
    /// Initializes a new instance of the <see cref="FiniteField"/> class with the specified prime modulus.
    /// </summary>
    /// <param name="prime">The prime modulus for the field. Must be a prime number greater than or equal to 2.</param>
    /// <exception cref="ArgumentOutOfRangeException"><paramref name="prime"/> is less than 2.</exception>
    /// <exception cref="ArgumentException"><paramref name="prime"/> is composite (including Carmichael numbers).</exception>
    public FiniteField(int prime)
    {
        if (prime < 2)
            throw new ArgumentOutOfRangeException(nameof(prime), prime, "Prime must be >= 2.");
        if (!Primality.IsPrime(prime))
            throw new ArgumentException($"{prime} is not a prime number.", nameof(prime));
        Prime = prime;
    }

    /// <summary>
    /// Adds two elements in the field.
    /// </summary>
    /// <param name="a">The first operand.</param>
    /// <param name="b">The second operand.</param>
    /// <returns>The sum (a + b) modulo <see cref="Prime"/>.</returns>
    public int Add(int a, int b) => Reduce((long)a + b);

    /// <summary>
    /// Subtracts one element from another in the field.
    /// </summary>
    /// <param name="a">The minuend.</param>
    /// <param name="b">The subtrahend.</param>
    /// <returns>The difference (a - b) modulo <see cref="Prime"/>.</returns>
    public int Subtract(int a, int b) => Reduce((long)a - b);

    /// <summary>
    /// Multiplies two elements in the field.
    /// </summary>
    /// <param name="a">The first operand.</param>
    /// <param name="b">The second operand.</param>
    /// <returns>The product (a * b) modulo <see cref="Prime"/>.</returns>
    public int Multiply(int a, int b) => Reduce((long)a * b);

    // Operands may exceed int range or be negative; results are always canonical in [0, Prime).
    private int Reduce(long value)
    {
        var r = value % Prime;
        return (int)(r < 0 ? r + Prime : r);
    }

    /// <summary>
    /// Raises a base value to an exponent in the field.
    /// </summary>
    /// <param name="baseVal">The base value.</param>
    /// <param name="exp">The exponent.</param>
    /// <returns>The result of (baseVal ^ exp) modulo <see cref="Prime"/>.</returns>
    public int Power(int baseVal, int exp)
    {
        var res = 1;
        baseVal %= Prime;
        while (exp > 0)
        {
            if (exp % 2 == 1) res = Multiply(res, baseVal);
            baseVal = Multiply(baseVal, baseVal);
            exp /= 2;
        }
        return res;
    }

    /// <summary>
    /// Computes the multiplicative inverse of an element in the field.
    /// </summary>
    /// <param name="n">The element to invert.</param>
    /// <returns>The multiplicative inverse of <paramref name="n"/> modulo <see cref="Prime"/>.</returns>
    public int Inverse(int n)
    {
        if (n % Prime == 0) throw new ArgumentException("Cannot compute inverse of 0.");
        return Power(n, Prime - 2);
    }

    /// <summary>
    /// Divides one element by another in the field.
    /// </summary>
    /// <param name="a">The dividend.</param>
    /// <param name="b">The divisor.</param>
    /// <returns>The result of (a / b) modulo <see cref="Prime"/>.</returns>
    public int Divide(int a, int b)
    {
        if (b % Prime == 0) throw new ArgumentException("Cannot divide by zero.");
        return Multiply(a, Inverse(b));
    }
}