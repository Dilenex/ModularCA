using ModularCA.Core.Services.Acme;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// Pins how the per-CA allowed-challenge-type setting is read, now that something reads it.
/// </summary>
public class AcmeChallengeTypePolicyTests
{
    [Theory]
    [InlineData("dns-01")]
    [InlineData("DNS-01")]
    [InlineData("[\"dns-01\"]")]
    [InlineData(" dns-01 , ")]
    public void A_single_type_in_any_of_the_accepted_forms_restricts_to_that_type(string raw)
    {
        var allowed = AcmeChallengeTypePolicy.Parse(raw);
        Assert.NotNull(allowed);
        Assert.Equal(["dns-01"], allowed);
    }

    [Fact]
    public void Multiple_types_are_all_kept_once()
    {
        var allowed = AcmeChallengeTypePolicy.Parse("http-01,dns-01,http-01");
        Assert.Equal(["http-01", "dns-01"], allowed);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("[]")]
    public void An_empty_setting_means_no_restriction(string? raw)
    {
        Assert.Null(AcmeChallengeTypePolicy.Parse(raw));
    }

    [Fact]
    public void Unknown_names_are_dropped_and_do_not_become_a_restriction_to_nothing()
    {
        // A typo must not silently disable enrollment on the CA.
        Assert.Null(AcmeChallengeTypePolicy.Parse("dsn-01"));
        Assert.Equal(["dns-01"], AcmeChallengeTypePolicy.Parse("dns-01,dsn-01"));
    }

    [Fact]
    public void Filtering_removes_only_types_outside_the_policy()
    {
        var offered = new[] { "http-01", "dns-01" };
        Assert.Equal(["dns-01"], AcmeChallengeTypePolicy.Filter(offered, ["dns-01"], t => t));
        Assert.Equal(offered, AcmeChallengeTypePolicy.Filter(offered, null, t => t));
    }

    /// <summary>
    /// The console once offered <c>tls-alpn-01</c>, which no challenge is created for. A CA saved
    /// with it alone offered nothing at all; with another type beside it, only that one.
    /// </summary>
    [Theory]
    [InlineData("tls-alpn-01")]
    [InlineData("TLS-ALPN-01")]
    [InlineData("[\"tls-alpn-01\"]")]
    public void A_type_that_nothing_serves_is_dropped_like_an_unknown_name_and_alone_restricts_nothing(string raw)
    {
        Assert.Null(AcmeChallengeTypePolicy.Parse(raw));
        Assert.Equal(["dns-01"], AcmeChallengeTypePolicy.Parse("dns-01," + raw.Trim('[', ']')));
    }

    [Fact]
    public void A_ca_saved_with_only_the_unserved_type_still_offers_challenges()
    {
        var allowed = AcmeChallengeTypePolicy.Parse("tls-alpn-01");

        var plain = AcmeAuthorizationService.CreateChallengesForAuthorization(Guid.NewGuid(), isWildcard: false, allowed);
        var wildcard = AcmeAuthorizationService.CreateChallengesForAuthorization(Guid.NewGuid(), isWildcard: true, allowed);

        Assert.Equal(["http-01", "dns-01"], plain.Select(c => c.Type));
        Assert.Equal(["dns-01"], wildcard.Select(c => c.Type));
    }

    [Fact]
    public void Every_type_the_policy_accepts_is_one_an_authorization_can_offer()
    {
        var offered = AcmeAuthorizationService.CreateChallengesForAuthorization(Guid.NewGuid(), isWildcard: false)
            .Select(c => c.Type).ToHashSet();

        foreach (var type in AcmeChallengeTypePolicy.Served)
            Assert.Contains(type, offered);
        Assert.Equal(offered.Count, AcmeChallengeTypePolicy.Served.Count);
    }
}
