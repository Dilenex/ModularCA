using ModularCA.Bootstrap;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// A new install seeds its end-entity profiles with the signatures their own keys make, not the
/// whole seeded list: a certificate profile's signature list is checked against the request's
/// own signature, so a signature named after a key the profile does not allow (another SLH-DSA
/// set, a composite) has no effect and the console listed it as one.
/// </summary>
public sealed class EndEntitySignatureSeedTests
{
    [Fact]
    public void The_end_entity_signatures_are_those_of_the_end_entity_keys()
    {
        foreach (var lists in new[] { SetupAlgorithmLists.Classical, SetupAlgorithmLists.PqcOnly })
        {
            Assert.All(lists.EndEntitySignatures, s => Assert.Contains(s, lists.Signatures));
            Assert.Contains("SLH-DSA-SHA2-128F", lists.EndEntitySignatures);
            Assert.Contains("ML-DSA-65", lists.EndEntitySignatures);
            Assert.DoesNotContain("SLH-DSA-SHA2-128S", lists.EndEntitySignatures);
            Assert.DoesNotContain("SLH-DSA-SHAKE-256F", lists.EndEntitySignatures);
            Assert.All(KeyAlgorithmPolicy.ConsoleCompositeAlgorithms, c => Assert.DoesNotContain(c, lists.EndEntitySignatures));
        }

        var classical = SetupAlgorithmLists.Classical.EndEntitySignatures;
        Assert.Contains("SHA256withRSA", classical);
        Assert.Contains("SHA384withECDSA", classical);
        Assert.Contains("Ed25519", classical);
        // The CA profiles keep the whole list.
        Assert.Equal(KeyAlgorithmPolicy.SeededSignatureAlgorithms, SetupAlgorithmLists.Classical.Signatures);
    }
}
