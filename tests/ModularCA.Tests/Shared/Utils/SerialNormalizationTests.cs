using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Shared.Utils;
using Xunit;
using BigInteger = Org.BouncyCastle.Math.BigInteger;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// Pins the one form serial text has in this codebase and the equivalence of every other
/// spelling with it.
/// <para>
/// Every table stores <see cref="CertificateUtil.FormatSerialNumber"/>: upper-case hex in whole
/// octets, what <c>openssl x509 -serial</c> prints. Up to 0.4.5 that was BouncyCastle's
/// <c>BigInteger.ToString(16)</c>, minimal hex with no leading zero, while .NET's
/// <c>X509Certificate2.SerialNumber</c> renders the DER integer octets. The two disagreed
/// whenever the leading nibble is zero, which is about one serial in sixteen. EST re-enrollment
/// compared them directly, and because a miss there reads as "not revoked", a revoked client
/// certificate could renew itself.
/// </para>
/// </summary>
public class SerialNormalizationTests
{
    /// <summary>
    /// Builds a real certificate with a leading-zero serial and shows that the form stored, the
    /// form .NET gives and the minimal form of 0.4.5 all come to the same text.
    /// </summary>
    [Fact]
    public void DotNet_stored_and_minimal_representations_agree_on_a_leading_zero_serial()
    {
        // 0x0A... — high nibble zero.
        var serialBytes = new byte[] { 0x0A, 0x1B, 0x2C, 0x3D };

        using var cert = Certificate(serialBytes);
        var number = new BigInteger(1, serialBytes);
        var stored = CertificateUtil.FormatSerialNumber(number);
        var minimal = number.ToString(16).ToUpperInvariant();

        Assert.Equal("0A1B2C3D", stored);
        Assert.Equal("A1B2C3D", minimal);                                        // what 0.4.5 stored: the premise of the bug
        Assert.Equal(stored, CertificateUtil.NormalizeSerialForLookup(cert.SerialNumber));
        Assert.Equal(stored, CertificateUtil.NormalizeSerialForLookup(minimal));
        Assert.Equal(minimal, CertificateUtil.MinimalSerial(stored));
        Assert.True(CertificateUtil.SameSerial(minimal, cert.SerialNumber));
    }

    /// <summary>
    /// A serial whose top bit is set: DER carries a zero octet in front and .NET renders it, the
    /// stored form does not have it (as OpenSSL prints the serial), and the two still compare.
    /// </summary>
    [Fact]
    public void A_serial_with_the_top_bit_set_is_stored_without_the_der_zero_octet()
    {
        var serialBytes = new byte[] { 0xFF, 0x01, 0x02, 0x03 };

        using var cert = Certificate(serialBytes);
        var stored = CertificateUtil.FormatSerialNumber(new BigInteger(1, serialBytes));

        Assert.Equal("FF010203", stored);
        Assert.Equal(stored, CertificateUtil.NormalizeSerialForLookup(cert.SerialNumber));
        Assert.Equal(stored, CertificateUtil.NormalizeSerialForLookup("00FF010203"));
        Assert.Equal(stored, CertificateUtil.NormalizeSerialForLookup("00:ff:01:02:03"));
    }

    [Theory]
    [InlineData("2C06C00CB8D82FBE8931387809E6DA6", "02C06C00CB8D82FBE8931387809E6DA6")]   // first octet below 0x10
    [InlineData("E8790FF9CBADC6BD5C0D3B1F7A82613E", "E8790FF9CBADC6BD5C0D3B1F7A82613E")]
    [InlineData("1", "01")]
    [InlineData("F", "0F")]
    [InlineData("10", "10")]
    [InlineData("80", "80")]             // top bit set: no zero octet in front
    [InlineData("FFFF", "FFFF")]
    [InlineData("100", "0100")]
    [InlineData("0", "00")]
    public void A_serial_number_is_formatted_in_whole_octets(string minimalHex, string expected)
    {
        var formatted = CertificateUtil.FormatSerialNumber(new BigInteger(minimalHex, 16));

        Assert.Equal(expected, formatted);
        Assert.Equal(0, formatted.Length % 2);
        Assert.Equal(formatted, formatted.ToUpperInvariant());
    }

    [Fact]
    public void Every_first_octet_is_two_digits_and_reads_back_as_the_same_number()
    {
        for (var first = 1; first <= 0xFF; first++)
        {
            var number = new BigInteger(1, [(byte)first, 0xC0, 0x6F]);
            var formatted = CertificateUtil.FormatSerialNumber(number);

            Assert.Equal(6, formatted.Length);
            Assert.Equal(first.ToString("X2"), formatted[..2]);
            Assert.Equal(number, new BigInteger(formatted, 16));
            Assert.Equal(formatted, CertificateUtil.NormalizeSerialForLookup(number.ToString(16)));
        }
    }

    [Fact]
    public void A_negative_serial_keeps_its_sign_in_front_of_whole_octets()
    {
        Assert.Equal("-0A", CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(-10)));
        Assert.Equal("-1A2B", CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(-0x1A2B)));
    }

    [Theory]
    [InlineData("0A1B2C", "0A1B2C")]
    [InlineData("A1B2C", "0A1B2C")]      // the minimal form of 0.4.5
    [InlineData("0a1b2c", "0A1B2C")]
    [InlineData("a1b2c", "0A1B2C")]
    [InlineData("0A:1B:2C", "0A1B2C")]
    [InlineData("0A-1B-2C", "0A1B2C")]
    [InlineData(" 0A 1B 2C ", "0A1B2C")]
    [InlineData("000A1B2C", "0A1B2C")]   // the DER zero octet, on a serial that does not need it
    [InlineData("00FF10", "FF10")]       // the DER zero octet in front of a top-bit serial
    [InlineData("FF10", "FF10")]
    [InlineData("000001", "01")]
    [InlineData("1", "01")]
    [InlineData("00", "00")]             // an all-zero serial must not normalize to an empty string
    [InlineData("0", "00")]
    [InlineData("", "")]
    [InlineData(null, "")]
    public void Normalizes_to_the_stored_form(string? input, string expected)
        => Assert.Equal(expected, CertificateUtil.NormalizeSerialForLookup(input));

    [Fact]
    public void Normalizing_twice_changes_nothing()
    {
        foreach (var input in new[] { "A1B2C", "0A1B2C", "00FF10", "0", "1", "ff", "02:c0:6f" })
        {
            var once = CertificateUtil.NormalizeSerialForLookup(input);
            Assert.Equal(once, CertificateUtil.NormalizeSerialForLookup(once));
        }
    }

    [Theory]
    [InlineData("12G4", "12G4")]
    [InlineData("0x1234", "X1234")]
    public void Text_that_is_not_hex_is_not_padded_into_something_that_could_match_a_row(string input, string expected)
        => Assert.Equal(expected, CertificateUtil.NormalizeSerialForLookup(input));

    [Theory]
    [InlineData("0A1B2C", "A1B2C")]
    [InlineData("A1B2C", "A1B2C")]
    [InlineData("00ff10", "FF10")]
    [InlineData("00", "0")]
    [InlineData("", "")]
    public void The_minimal_form_has_no_leading_zeros(string input, string expected)
        => Assert.Equal(expected, CertificateUtil.MinimalSerial(input));

    [Fact]
    public void Both_forms_are_given_only_when_they_differ()
    {
        Assert.Equal(new[] { "0A1B2C", "A1B2C" }, CertificateUtil.SerialForms("a1b2c"));
        Assert.Equal(new[] { "0A1B2C", "A1B2C" }, CertificateUtil.SerialForms("0A:1B:2C"));
        Assert.Equal(new[] { "FF10" }, CertificateUtil.SerialForms("00FF10"));
        Assert.Equal(new[] { "00", "0" }, CertificateUtil.SerialForms("0"));
        Assert.Empty(CertificateUtil.SerialForms("  "));
        Assert.Empty(CertificateUtil.SerialForms(null));
    }

    [Theory]
    [InlineData("2C06F", "02C06F", true)]
    [InlineData("02c0:6f", "2C06F", true)]
    [InlineData("00FF10", "ff10", true)]
    [InlineData("2C06F", "2C06E", false)]
    [InlineData("2C06F", "2C06F0", false)]
    [InlineData("", "", false)]
    [InlineData(null, "2C06F", false)]
    public void Two_spellings_of_one_serial_are_the_same_serial(string? a, string? b, bool same)
        => Assert.Equal(same, CertificateUtil.SameSerial(a, b));

    /// <summary>
    /// An audit record names a serial a caller typed in its stored form, whatever the case,
    /// leading zeros or separators, so a search for the serial finds the record. Text that is
    /// not a serial is kept exactly as typed, so a refused request stays traceable.
    /// </summary>
    [Theory]
    [InlineData("02C06F", "02C06F")]
    [InlineData("2c06f", "02C06F")]
    [InlineData("0002C06F", "02C06F")]
    [InlineData("02:c0:6f", "02C06F")]
    [InlineData(" 02 C0 6F ", "02C06F")]
    [InlineData("02-C0-6F", "02C06F")]
    [InlineData("00FF10", "FF10")]
    [InlineData("not a serial", "not a serial")]
    [InlineData("0x02C06F", "0x02C06F")]
    [InlineData("", "")]
    [InlineData(null, null)]
    public void An_audit_record_names_a_typed_serial_in_its_stored_form(string? typed, string? recorded)
        => Assert.Equal(recorded, CertificateUtil.SerialForAudit(typed));

    private static X509Certificate2 Certificate(byte[] serial)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest("CN=serial-test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        return req.Create(
            req.SubjectName,
            X509SignatureGenerator.CreateForRSA(key, RSASignaturePadding.Pkcs1),
            new DateTimeOffset(2026, 1, 1, 0, 0, 0, TimeSpan.Zero),
            new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero),
            serial);
    }
}
