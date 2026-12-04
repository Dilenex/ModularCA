using ModularCA.Core.Services;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// A post-quantum key is named by its own parameter set. Every ML-DSA key used to be named
/// ML-DSA-65 and every SLH-DSA key SLH-DSA-SHA2-128F, whatever its set.
/// </summary>
public sealed class PostQuantumKeyNameTests
{
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-65")]
    [InlineData("ML-DSA-87")]
    [InlineData("SLH-DSA-SHA2-128F")]
    [InlineData("SLH-DSA-SHA2-192F")]
    [InlineData("SLH-DSA-SHAKE-256F")]
    public void A_key_is_named_by_its_parameter_set(string set)
    {
        var keys = new PqcKeyGenerationService().GenerateKeyPair(set);

        Assert.Equal(set, KeyAlgorithmPolicy.DetectKeyAlgorithm(keys.Public));
        Assert.Equal(set, KeyAlgorithmPolicy.DetectKeyAlgorithm(keys.Private));
        Assert.True(KeyAlgorithmPolicy.IsAllowed(set, "0"));
    }

    [Fact]
    public void The_post_quantum_identifiers_are_the_fifteen_pure_sets()
    {
        Assert.Equal(15, KeyAlgorithmPolicy.PostQuantumOids.Count);
        Assert.Contains("2.16.840.1.101.3.4.3.17", KeyAlgorithmPolicy.PostQuantumOids);
        Assert.Contains("2.16.840.1.101.3.4.3.31", KeyAlgorithmPolicy.PostQuantumOids);
        Assert.DoesNotContain("2.16.840.1.101.3.4.3.32", KeyAlgorithmPolicy.PostQuantumOids);
    }
}
