using System.Net;
using System.Reflection;
using ModularCA.Core.Services.Acme;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// Pins the ACME defects that were live on a default deployment.
/// </summary>
public class AcmeHardeningTests
{
    /// <summary>
    /// Invokes the private SSRF filter directly. It is the whole decision — everything else on
    /// the http-01 path is plumbing — and it takes a single IPAddress, so reflection here buys a
    /// real test of the real predicate rather than a reimplementation of it.
    /// </summary>
    private static bool IsPrivate(string address)
    {
        var method = typeof(AcmeChallengeService).GetMethod("IsPrivateAddress",
            BindingFlags.NonPublic | BindingFlags.Static);
        Assert.NotNull(method);
        return (bool)method!.Invoke(null, [IPAddress.Parse(address)])!;
    }

    [Theory]
    // The gap: IPv4-mapped IPv6 reports AddressFamily.InterNetworkV6, so it took the IPv6
    // branch and matched none of its patterns — the entire IPv4 private-range block was skipped.
    [InlineData("::ffff:169.254.169.254")]   // cloud instance metadata
    [InlineData("::ffff:10.0.0.1")]
    [InlineData("::ffff:172.16.5.4")]
    [InlineData("::ffff:192.168.1.1")]
    [InlineData("::ffff:127.0.0.1")]
    [InlineData("::ffff:100.64.0.1")]        // CGNAT
    public void An_ipv4_mapped_private_address_is_recognised_as_private(string address)
    {
        Assert.True(IsPrivate(address), $"{address} must not be reachable from http-01 validation");
    }

    [Theory]
    [InlineData("169.254.169.254")]
    [InlineData("10.0.0.1")]
    [InlineData("127.0.0.1")]
    [InlineData("fc00::1")]                  // ULA — the genuine IPv6 checks were always correct
    [InlineData("fe80::1")]                  // link-local
    public void Plain_private_addresses_are_still_recognised(string address)
    {
        Assert.True(IsPrivate(address));
    }

    [Theory]
    [InlineData("93.184.216.34")]            // example.com
    [InlineData("2606:2800:220:1:248:1893:25c8:1946")]
    [InlineData("::ffff:93.184.216.34")]     // a mapped PUBLIC address must stay reachable
    [InlineData("64:ff9b::5db8:d822")]       // NAT64 of 93.184.216.34
    [InlineData("::ffff:0:5db8:d822")]       // IPv4-translated 93.184.216.34
    [InlineData("2002:5db8:d822::1")]        // 6to4 of 93.184.216.34
    [InlineData("198.20.0.1")]               // just past 198.18.0.0/15
    [InlineData("192.0.1.1")]                // just past 192.0.0.0/24
    [InlineData("223.255.255.254")]          // just below 224.0.0.0/4
    [InlineData("2001:db9::1")]              // just past 2001:db8::/32
    [InlineData("64:ff9b:2::1")]             // just past 64:ff9b:1::/48
    public void Public_addresses_remain_reachable(string address)
    {
        Assert.False(IsPrivate(address), $"{address} is public and http-01 must be able to reach it");
    }

    /// <summary>
    /// The prefixes that carry an IPv4 address, and the reserved IPv4 and IPv6 ranges, which the
    /// filter missed: each address here reached the IPv6 branch and matched nothing, or was an
    /// IPv4 range no rule named.
    /// </summary>
    [Theory]
    // NAT64 64:ff9b::/96 carrying a private IPv4 address
    [InlineData("64:ff9b::a00:1")]           // 10.0.0.1
    [InlineData("64:ff9b::a9fe:a9fe")]       // 169.254.169.254
    [InlineData("64:ff9b::7f00:1")]          // 127.0.0.1
    // local-use NAT64 64:ff9b:1::/48, whatever it carries
    [InlineData("64:ff9b:1::5db8:d822")]
    [InlineData("64:ff9b:1:ffff::1")]
    // 6to4 2002::/16 with the IPv4 address in octets 2 to 5
    [InlineData("2002:a00:1::1")]            // 10.0.0.1
    [InlineData("2002:c0a8:101::1")]         // 192.168.1.1
    [InlineData("2002:7f00:1::")]            // 127.0.0.1
    // IPv4-translated ::ffff:0:0:0/96
    [InlineData("::ffff:0:a00:1")]           // 10.0.0.1
    [InlineData("::ffff:0:a9fe:a9fe")]       // 169.254.169.254
    // IPv4-compatible ::/96 (deprecated)
    [InlineData("::a00:1")]                  // 10.0.0.1
    [InlineData("::")]
    // reserved and special-purpose IPv4
    [InlineData("198.18.0.1")]               // 198.18.0.0/15 benchmarking
    [InlineData("198.19.255.254")]
    [InlineData("192.0.0.8")]                // 192.0.0.0/24 IETF protocol assignments
    [InlineData("192.0.2.1")]                // documentation
    [InlineData("198.51.100.7")]
    [InlineData("203.0.113.9")]
    [InlineData("240.0.0.1")]                // 240.0.0.0/4 reserved
    [InlineData("255.255.255.255")]          // limited broadcast
    [InlineData("224.0.0.1")]                // multicast
    [InlineData("0.1.2.3")]                  // 0.0.0.0/8
    // the same IPv4 ranges reached through a mapped address
    [InlineData("::ffff:198.18.0.1")]
    [InlineData("::ffff:240.0.0.1")]
    // reserved IPv6
    [InlineData("100::1")]                   // 100::/64 discard-only
    [InlineData("2001:db8::1")]              // documentation
    [InlineData("ff02::1")]                  // multicast
    [InlineData("fd00::1")]                  // ULA
    public void Reserved_and_ipv4_carrying_addresses_are_recognised_as_private(string address)
    {
        Assert.True(IsPrivate(address), $"{address} must not be reachable from http-01 validation");
    }

    // ---- finalize must not be able to switch CAs ----

    /// <summary>
    /// Mirrors the guard in AcmeOrderService.FinalizeAsync: the order must have been placed at
    /// the CA the request addresses, which is the account's bound CA on every route. The
    /// behaviour itself is pinned in <see cref="AcmeFinalizeTests"/>.
    /// </summary>
    private static bool FinalizeAllowed(string? addressedLabel, string? orderLabel) =>
        string.Equals(addressedLabel, orderLabel, StringComparison.OrdinalIgnoreCase);

    [Fact]
    public void An_order_cannot_be_finalized_against_a_different_ca()
    {
        // The escalation: validate under a CA whose AcmeAllowPrivateAddressValidation is on,
        // then finalize against production. Ownership was checked by account id, which says
        // nothing about which CA may sign.
        Assert.False(FinalizeAllowed(addressedLabel: "prod", orderLabel: "lab"));
    }

    [Fact]
    public void Finalizing_against_the_orders_own_ca_is_permitted()
    {
        Assert.True(FinalizeAllowed(addressedLabel: "prod", orderLabel: "prod"));
        Assert.True(FinalizeAllowed(addressedLabel: "PROD", orderLabel: "prod"));
    }

    [Fact]
    public void An_order_that_names_no_ca_is_not_finalized_at_a_labelled_one()
    {
        // The label-less routes address the account's CA, so there is no route label to fall
        // back from; an order placed before orders recorded their CA is not finalized elsewhere.
        Assert.False(FinalizeAllowed(addressedLabel: "prod", orderLabel: null));
    }
}
