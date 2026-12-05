using ShamirSecretSharing;

namespace ShamirSecretSharingTests;

[TestClass]
public class ReviewFindingsTests
{
    private const int LargePrime = int.MaxValue; // 2^31 - 1, prime

    [TestMethod]
    public void FiniteField_AddSubtract_LargePrime_DoNotOverflow()
    {
        var ff = new FiniteField(LargePrime);
        Assert.AreEqual(1, ff.Subtract(2, 1));
        Assert.AreEqual(LargePrime - 1, ff.Subtract(1, 2));
        Assert.AreEqual((int)((2_000_000_000L * 2) % LargePrime), ff.Add(2_000_000_000, 2_000_000_000));
    }

    [TestMethod]
    public void FiniteField_Subtract_NegativeMinuend_IsCanonical()
    {
        var ff = new FiniteField(257);
        Assert.AreEqual(254, ff.Subtract(-1, 2));
    }

    [TestMethod]
    public void SplitCombine_LargePrime_RoundTrips()
    {
        var secret = new byte[] { 0, 1, 127, 128, 255 };
        var shares = new SecretSplitter(LargePrime).Split(secret, shareCount: 5, threshold: 3);
        var recovered = new SecretCombiner(LargePrime).Combine([shares[4], shares[0], shares[2]]);
        CollectionAssert.AreEqual(secret, recovered);
    }

    [TestMethod]
    public void FiniteField_InverseAndDivide_OfMultipleOfPrime_Throw()
    {
        var ff = new FiniteField(257);
        Assert.ThrowsExactly<ArgumentException>(() => ff.Inverse(257));
        Assert.ThrowsExactly<ArgumentException>(() => ff.Divide(5, 514));
    }

    [TestMethod]
    [DataRow(0)]
    [DataRow(257)]
    [DataRow(-1)]
    public void Combine_XOutsideField_Throws(int badX)
    {
        var shares = new SecretSplitter().Split([65, 66], shareCount: 3, threshold: 2);
        var forged = new Share(badX, [65, 66]);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new SecretCombiner().Combine([shares[0], shares[1], forged]));
    }

    [TestMethod]
    public void Combine_XCongruentModPrime_Throws()
    {
        var shares = new SecretSplitter().Split([65], shareCount: 3, threshold: 2);
        var alias = new Share(1 + 257, shares[1].YValues);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new SecretCombiner().Combine([shares[0], alias]));
    }

    [TestMethod]
    [DataRow(-1)]
    [DataRow(257)]
    public void Combine_YOutsideField_Throws(int badY)
    {
        var shares = new SecretSplitter().Split([65], shareCount: 3, threshold: 2);
        var bad = new Share(shares[1].X, [badY]);
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(
            () => new SecretCombiner().Combine([shares[0], bad]));
    }

    [TestMethod]
    public void Split_ByteTooLargeForPrime_DoesNotEchoByte()
    {
        var ex = Assert.ThrowsExactly<ArgumentException>(
            () => new SecretSplitter(prime: 251).Split([1, 253], shareCount: 3, threshold: 2));
        Assert.IsFalse(ex.Message.Contains("253", StringComparison.Ordinal), ex.Message);
        StringAssert.Contains(ex.Message, "index 1");
    }

    [TestMethod]
    [DataRow("SECRETMATERIAL")]
    [DataRow("ZZSECRET:0102")]
    [DataRow("01:,SECRET,")]
    public void Parse_Failure_DoesNotEchoInput(string input)
    {
        try
        {
            Share.Parse(input);
        }
        catch (Exception ex) when (ex is ArgumentException or FormatException)
        {
            Assert.IsFalse(ex.Message.Contains("SECRET", StringComparison.Ordinal), ex.Message);
            return;
        }
        Assert.Fail("Parse should have thrown.");
    }
}
