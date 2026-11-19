using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// A serial as people read it (whole octets, as OpenSSL prints it), which since 0.4.6 is also
/// the form stored, and what a search makes of a serial typed or pasted in any spelling.
/// </summary>
public class SerialDisplayTests
{
    [Theory]
    [InlineData("2C06C00CB8D82FBE8931387809E6DA6", "02C06C00CB8D82FBE8931387809E6DA6")]
    [InlineData("E8790FF9CBADC6BD5C0D3B1F7A82613E", "E8790FF9CBADC6BD5C0D3B1F7A82613E")]
    [InlineData("A", "0A")]
    [InlineData("0", "00")]
    [InlineData("", "")]
    [InlineData(null, "")]
    [InlineData("not-a-serial", "not-a-serial")]
    public void A_serial_is_shown_in_whole_octets(string? stored, string shown)
        => Assert.Equal(shown, CertificateUtil.DisplaySerial(stored));

    [Fact]
    public void A_stored_serial_is_shown_as_it_is_stored()
    {
        foreach (var hex in new[] { "2C06C00", "E879", "A", "10", "FF01", "0" })
        {
            var stored = CertificateUtil.FormatSerialNumber(new Org.BouncyCastle.Math.BigInteger(hex, 16));
            Assert.Equal(stored, CertificateUtil.DisplaySerial(stored));
            // And the minimal form of 0.4.5, which an old record may carry, is shown the same way.
            Assert.Equal(stored, CertificateUtil.DisplaySerial(CertificateUtil.MinimalSerial(stored)));
        }
    }

    /// <summary>
    /// The term is matched as part of a serial, so it carries no leading zeros: the digits after
    /// them are in the stored serial whether the text typed was the minimal form or whole octets.
    /// </summary>
    [Theory]
    [InlineData("02C06C00", "2C06C00")]
    [InlineData("2C06C00", "2C06C00")]
    [InlineData("02:c0:6c:00", "2C06C00")]
    [InlineData("  02 C0 6C 00 ", "2C06C00")]
    [InlineData("c06", "C06")]
    public void A_search_for_hex_matches_part_of_a_stored_serial(string typed, string term)
    {
        Assert.Equal(term, CertificateUtil.SerialSearchTerm(typed));
        Assert.Contains(term, "02C06C00", StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("host.example.test")]
    [InlineData("CN=web")]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(":-")]
    [InlineData(null)]
    public void A_search_that_is_not_hex_is_left_as_typed(string? typed)
        => Assert.Null(CertificateUtil.SerialSearchTerm(typed));
}
