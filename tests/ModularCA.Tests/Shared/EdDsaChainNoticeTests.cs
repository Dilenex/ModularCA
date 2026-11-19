using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// The notice for a CA whose chain carries an Ed25519 or Ed448 signature on a host that cannot
/// check one: where the algorithm is found (<see cref="CaKeyPolicy.EdDsaInChain"/>), when the
/// notice is made (<see cref="CaKeyPolicy.ChainAdvisories"/>), and the probe that asks the host
/// (<see cref="PlatformChainBuild.Verifies"/>).
/// </summary>
public class EdDsaChainNoticeTests
{
    private static readonly Guid Root = Guid.NewGuid();
    private static readonly Guid Intermediate = Guid.NewGuid();
    private static readonly Guid Issuing = Guid.NewGuid();

    private static Dictionary<Guid, CaChainLink> Chain(string rootKey, string intermediateKey, string issuingKey) => new()
    {
        [Root] = new CaChainLink(rootKey, rootKey, null),
        [Intermediate] = new CaChainLink(intermediateKey, rootKey, Root),
        [Issuing] = new CaChainLink(issuingKey, intermediateKey, Intermediate),
    };

    [Fact]
    public void A_chain_with_no_EdDSA_key_has_none()
    {
        var links = Chain("RSA", "ECDSA", "ML-DSA-65");
        Assert.Null(CaKeyPolicy.EdDsaInChain(Issuing, links));
        Assert.Null(CaKeyPolicy.EdDsaInChain(Root, links));
    }

    [Theory]
    [InlineData("Ed25519", "Ed25519")]
    [InlineData("ed448", "Ed448")]
    public void The_CAs_own_key_counts_because_it_signs_what_the_CA_issues(string key, string expected)
        => Assert.Equal(expected, CaKeyPolicy.EdDsaInChain(Issuing, Chain("RSA", "ECDSA", key)));

    [Fact]
    public void A_key_higher_in_the_chain_counts_for_every_CA_below_it_and_for_none_above()
    {
        var links = Chain("ECDSA", "Ed25519", "ECDSA");
        Assert.Equal("Ed25519", CaKeyPolicy.EdDsaInChain(Issuing, links));
        Assert.Equal("Ed25519", CaKeyPolicy.EdDsaInChain(Intermediate, links));
        Assert.Null(CaKeyPolicy.EdDsaInChain(Root, links));
    }

    [Fact]
    public void A_parent_that_is_not_listed_still_counts_through_the_signature_it_put_on_its_child()
    {
        var links = new Dictionary<Guid, CaChainLink> { [Issuing] = new CaChainLink("ECDSA", "Ed448", Guid.NewGuid()) };
        Assert.Equal("Ed448", CaKeyPolicy.EdDsaInChain(Issuing, links));
    }

    [Fact]
    public void A_parent_cycle_and_an_unknown_CA_end_the_walk()
    {
        var a = Guid.NewGuid();
        var b = Guid.NewGuid();
        var links = new Dictionary<Guid, CaChainLink>
        {
            [a] = new CaChainLink("RSA", "RSA", b),
            [b] = new CaChainLink("RSA", "RSA", a),
        };
        Assert.Null(CaKeyPolicy.EdDsaInChain(a, links));
        Assert.Null(CaKeyPolicy.EdDsaInChain(Guid.NewGuid(), links));
    }

    [Fact]
    public void No_notice_without_an_EdDSA_chain_or_where_the_host_checks_it()
    {
        Assert.Empty(CaKeyPolicy.ChainAdvisories(null, _ => false));
        Assert.Empty(CaKeyPolicy.ChainAdvisories("Ed25519", _ => true));
    }

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public void One_notice_names_the_algorithm_where_the_host_cannot_check_it(string algorithm)
    {
        var advisory = Assert.Single(CaKeyPolicy.ChainAdvisories(algorithm, _ => false));
        Assert.Equal(CaKeyPolicy.ChainNotVerifiedHere, advisory.Reason);
        Assert.Equal(CaKeyAdvisory.Notice, advisory.Severity);
        Assert.Contains(algorithm, advisory.Message);
        Assert.False(string.IsNullOrWhiteSpace(advisory.Title));
        var words = advisory.Message.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length;
        Assert.InRange(words, 20, 40);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("RSA")]
    [InlineData("ECDSA")]
    [InlineData("ML-DSA-65")]
    public void The_probe_is_asked_only_about_EdDSA(string? algorithm)
        => Assert.True(PlatformChainBuild.Verifies(algorithm));

    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public void The_probe_answers_the_same_each_time_and_on_Windows_the_answer_is_no(string algorithm)
    {
        var first = PlatformChainBuild.Verifies(algorithm);
        Assert.Equal(first, PlatformChainBuild.Verifies(algorithm.ToLowerInvariant()));
        if (OperatingSystem.IsWindows())
            Assert.False(first, $"The Windows chain engine was expected to refuse a chain signed with {algorithm}.");
    }
}
