using System.Net;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// Covers <see cref="ClientAddress"/>: an IPv4 address and its IPv4-mapped IPv6 form are one
/// address, for an exact match and for the /24 and /64 networks, and text that is not an address
/// matches nothing.
/// </summary>
public class ClientAddressTests
{
    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10", true)]
    [InlineData("192.0.2.10", "::ffff:192.0.2.10", true)]
    [InlineData("192.0.2.10", "192.0.2.10", true)]
    [InlineData("2001:db8::5", "2001:db8::5", true)]
    [InlineData(" 192.0.2.10 ", "192.0.2.10", true)]
    [InlineData("::ffff:192.0.2.10", "192.0.2.11", false)]
    [InlineData("2001:db8::5", "192.0.2.10", false)]
    [InlineData("not-an-address", "192.0.2.10", false)]
    [InlineData("", "192.0.2.10", false)]
    [InlineData(null, "192.0.2.10", false)]
    public void Same_compares_addresses_not_text(string? stored, string current, bool same)
        => Assert.Equal(same, ClientAddress.Same(stored, IPAddress.Parse(current)));

    [Fact]
    public void Same_is_false_without_a_current_address()
        => Assert.False(ClientAddress.Same("192.0.2.10", null));

    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.200", true)]
    [InlineData("192.0.2.10", "::ffff:192.0.2.200", true)]
    [InlineData("192.0.2.10", "192.0.3.10", false)]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", true)]
    [InlineData("2001:db8:1:2::1", "2001:db8:1:3::1", false)]
    [InlineData("192.0.2.10", "2001:db8::1", false)]
    [InlineData("garbage", "192.0.2.10", false)]
    public void SameSubnet_uses_24_and_64_bit_networks_in_either_form(string stored, string current, bool same)
        => Assert.Equal(same, ClientAddress.SameSubnet(stored, IPAddress.Parse(current)));

    [Theory]
    [InlineData("::ffff:192.0.2.10", "192.0.2.10")]
    [InlineData("192.0.2.10", "192.0.2.10")]
    [InlineData("2001:db8::5", "2001:db8::5")]
    [InlineData("not-an-address", "not-an-address")]
    public void Text_gives_the_plain_form(string stored, string expected)
        => Assert.Equal(expected, ClientAddress.Text(stored));

    [Fact]
    public void Text_of_an_address_unwraps_the_mapped_form()
    {
        Assert.Equal("192.0.2.10", ClientAddress.Text(IPAddress.Parse("::ffff:192.0.2.10")));
        Assert.Null(ClientAddress.Text((IPAddress?)null));
    }
}
