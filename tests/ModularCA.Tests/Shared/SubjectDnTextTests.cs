using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// <see cref="SubjectDnText"/> writes a subject so that BouncyCastle's parser
/// (<c>new X509Name(string)</c>, as the CSR service uses it) encodes exactly the values given, and
/// reads text as that parser does. Every value is checked against the DER the parser produces,
/// decoded here without the class under test: through the CSR service's own path, the request
/// profile check, and the readers of the stored request subject.
/// </summary>
public sealed class SubjectDnTextTests
{
    /// <summary>Values a plain join broke or changed: separators, quotes, backslashes, a leading #, spaces at either end, non-ASCII, and several at once.</summary>
    public static TheoryData<string> SpecialValues() => new()
    {
        "Example, Inc.",
        "A+B Corp",
        "The \"Example\" Company",
        "Example\\Lab",
        "\\Example",
        "Example\\",
        "A=B Holdings",
        "Ops; East",
        "<Example>",
        "#1 Cleaners",
        "#",
        "\\#1",
        " leading",
        "trailing ",
        "  both  ",
        "Müller GmbH",
        "Société Générale",
        "日本語の会社",
        "A\\2C B",
        "Zürich, \"Ost\" + #2 <x>; y=z \\w ",
        "#1, \"A+B\" <C>; D=E \\F",
    };

    /// <summary>The attribute types and string values of <paramref name="name"/>'s DER, decoded by hand.</summary>
    internal static List<(string Oid, string Value)> Der(X509Name name)
    {
        var result = new List<(string, string)>();
        foreach (var rdn in (Asn1Sequence)Asn1Object.FromByteArray(name.GetEncoded()))
            foreach (var atv in (Asn1Set)rdn)
            {
                var pair = (Asn1Sequence)atv;
                result.Add((((DerObjectIdentifier)pair[0]).Id, ((IAsn1String)pair[1]).GetString()));
            }
        return result;
    }

    private static readonly string Cn = X509Name.CN.Id, O = X509Name.O.Id, C = X509Name.C.Id;

    [Theory]
    [MemberData(nameof(SpecialValues))]
    public void A_value_written_is_the_value_the_parser_encodes(string value)
    {
        var text = SubjectDnText.Write(("CN", "ca.example.test"), ("O", value), ("C", "US"));

        Assert.Equal([(Cn, "ca.example.test"), (O, value), (C, "US")], Der(new X509Name(text)));
    }

    [Theory]
    [MemberData(nameof(SpecialValues))]
    public void A_value_in_every_attribute_at_once_comes_through(string value)
    {
        var text = SubjectDnText.Write(("CN", value), ("OU", value), ("O", value), ("L", value), ("ST", value), ("C", "US"));

        var der = Der(new X509Name(text));
        Assert.Equal(6, der.Count);
        Assert.All(der.Take(5), a => Assert.Equal(value, a.Value));
    }

    [Theory]
    [MemberData(nameof(SpecialValues))]
    public void The_reader_gives_back_what_was_written(string value)
    {
        var text = SubjectDnText.Write(("CN", "ca.example.test"), ("O", value), ("C", "US"));

        Assert.Equal([new("CN", "ca.example.test"), new("O", value), new("C", "US")], SubjectDnText.Read(text));
        Assert.Equal(value, SubjectDnText.ReadByType(text)["o"]);
        Assert.Null(SubjectDnText.WhyNotCarried("O", value));
    }

    /// <summary>The CSR service's own parser (<c>CsrService</c>, the infrastructure request the console certificate is made from): the request's subject, and the stored row as renewal and issuance read it.</summary>
    [Theory]
    [MemberData(nameof(SpecialValues))]
    public async Task A_value_written_reaches_the_csr_and_the_stored_request_reads_back(string value)
    {
        using var db = InMemoryDbContextFactory.Create();
        var certProfile = new CertProfileEntity { Name = "leaf", KeyUsages = "[]", ExtendedKeyUsages = "[]", AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]" };
        var signingProfile = new SigningProfileEntity { Name = "sp", AllowedAlgorithms = "[]" };
        db.CertProfiles.Add(certProfile);
        db.SigningProfiles.Add(signingProfile);
        db.SaveChanges();
        var service = new CsrService(db, new HeldKeyService(db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));
        var text = SubjectDnText.Write(("CN", "ca.example.test"), ("OU", value), ("O", value), ("C", "US"));

        var (csrId, _) = await service.GenerateInfrastructureCsrAsync(text, "ECDSA", 256, certProfile.Id, signingProfile.Id, ["DNS:ca.example.test"]);

        var row = db.CertificateRequests.Single(r => r.Id == csrId);
        using var reader = new StringReader(row.CSR);
        var csr = (Pkcs10CertificationRequest)new PemReader(reader).ReadObject();
        var expected = new List<(string, string)> { (Cn, "ca.example.test"), (X509Name.OU.Id, value), (O, value), (C, "US") };
        Assert.Equal(expected, Der(csr.GetCertificationRequestInfo().Subject));

        // The stored subject, as issuance and renewal parse it again and as the request profile
        // readers read it.
        Assert.Equal(text, row.Subject);
        Assert.Equal(expected, Der(new X509Name(row.Subject)));
        Assert.Equal(value, RequestProfileValidationService.ParseSubjectDn(row.Subject)["O"]);

        // A reissue under this subject: its fields become overrides (the parse and conversion
        // CertificateIssuanceService does), which issuance applies, trimming each value.
        var overrides = JsonSerializer.Serialize(RequestProfileValidationService.ParseSubjectDn(row.Subject)
            .ToDictionary(f => f.Key, f => SubjectDnText.AsConverterInput(f.Value)));
        Assert.Equal([(Cn, "ca.example.test"), (O, value.Trim()), (X509Name.OU.Id, value.Trim()), (C, "US")],
            Der(CertificateIssuanceService.ApplySubjectOverrides(new X509Name("CN=old,O=old,OU=old,C=US"), overrides)));
    }

    /// <summary>The request profile check reads the values (its pattern sees the value as typed), applies the profile's own values, and writes a subject the parser reads back to all of them.</summary>
    [Theory]
    [MemberData(nameof(SpecialValues))]
    public async Task The_request_profile_check_reads_and_writes_the_value(string value)
    {
        using var db = InMemoryDbContextFactory.Create();
        var rules = new List<SubjectDnFieldRule>
        {
            new() { Field = "O", Requirement = "Required", Regex = "^" + System.Text.RegularExpressions.Regex.Escape(value) + "$", MaxLength = 128 },
            new() { Field = "OU", Requirement = "Optional", DefaultValue = value },
            new() { Field = "L", Requirement = "Optional", FixedValue = value },
        };
        var profile = new RequestProfileEntity { Name = "special", SubjectDnRules = JsonSerializer.Serialize(rules), SanRules = "{}", AllowedCertProfileIds = "[]" };
        db.RequestProfiles.Add(profile);
        db.SaveChanges();
        var service = new RequestProfileValidationService(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var (valid, error, modified) = await service.ValidateAsync(profile.Id,
            SubjectDnText.Write(("CN", "ca.example.test"), ("O", value), ("L", "elsewhere"), ("C", "US")), null);

        Assert.True(valid, error);
        Assert.Equal([(Cn, "ca.example.test"), (X509Name.OU.Id, value), (O, value), (X509Name.L.Id, value), (C, "US")], Der(new X509Name(modified!)));
    }

    [Fact]
    public void The_quoted_form_setup_wrote_before_reads_as_it_did()
    {
        const string stored = "CN=ca.example.test,OU=IT,O=\"Example, Inc.\",C=US";

        Assert.Equal([new("CN", "ca.example.test"), new("OU", "IT"), new("O", "Example, Inc."), new("C", "US")], SubjectDnText.Read(stored));
        Assert.Equal("Example, Inc.", RequestProfileValidationService.ParseSubjectDn(stored)["O"]);
        Assert.Equal("Acme, Inc.", RequestProfileValidationService.ParseSubjectDn("CN=x, O=\"Acme, Inc.\" , C=US")["O"]);
    }

    [Fact]
    public void Text_the_parser_cannot_read_is_read_as_the_old_reader_read_it()
    {
        // A '+' with no attribute after it stays in the value; a part with no '=' is skipped.
        Assert.Equal("A+B Corp", SubjectDnText.ReadByType("CN=x,O=A+B Corp")["O"]);
        Assert.Equal("Example", SubjectDnText.ReadByType("CN=x,O=Example, Inc.")["O"]);
        Assert.Empty(SubjectDnText.Read(null));
        Assert.Empty(SubjectDnText.Read("  "));
        Assert.Equal([new("CN", "x")], SubjectDnText.Read("CN=x,,=y,garbage"));
    }

    /// <summary>For text the parser accepts, the reader gives the values it encodes: BouncyCastle's own text, hex escapes, quotes, multi-valued RDNs, hex-encoded values.</summary>
    [Theory]
    [InlineData("CN=a\\+b,O=Example\\, Inc.,C=US")]
    [InlineData("CN=\\#1 Cleaners")]
    [InlineData("O=A\\2CB")]
    [InlineData("O=\"A+B, Inc.\"")]
    [InlineData("O= \"Spaced\" ")]
    [InlineData("O=The \"X\" Co")]
    [InlineData("CN=x+OU=y,O=z")]
    [InlineData("CN=a, O = b ,C=US")]
    [InlineData("O=\\\\Example")]
    [InlineData("O=#0C03616263")]
    [InlineData("O=x\\ ")]
    [InlineData("O=\\ x")]
    [InlineData("1.2.840.113549.1.9.1=a@example.test,OID.2.5.4.3=b,E=c@example.test,UID=u")]
    public void The_reader_agrees_with_the_parser(string text)
    {
        var parsed = Der(new X509Name(text)).Select(a => a.Value).ToList();

        Assert.Equal(parsed, SubjectDnText.Read(text).Select(a => a.Value).ToList());
    }

    [Fact]
    public void Values_with_no_special_character_are_written_as_a_plain_join()
    {
        Assert.Equal("CN=ca.example.test,OU=Ops & Infra (East),O=Example Inc.,L=St. Louis,ST=Missouri,C=US",
            SubjectDnText.Write(("CN", "ca.example.test"), ("OU", "Ops & Infra (East)"), ("O", "Example Inc."), ("L", "St. Louis"), ("ST", "Missouri"), ("C", "US")));
        Assert.Equal("O=Zürich Société", SubjectDnText.Write(("O", "Zürich Société")));
        Assert.Equal("O=A\\, B\\+C\\\"D\\\"\\\\E\\=F\\;G\\<H\\>", SubjectDnText.Write(("O", "A, B+C\"D\"\\E=F;G<H>")));
        Assert.Equal("O=\\#1,OU=\\ x\\ ,L=\\\\\\\\y", SubjectDnText.Write(("O", "#1"), ("OU", " x "), ("L", "\\y")));
    }

    [Fact]
    public void A_value_in_converter_form_makes_a_name_from_lists_encode_it()
    {
        foreach (var value in new[] { "#1 Cleaners", "\\Example", "plain", "Example, Inc." })
        {
            var name = new X509Name(new List<DerObjectIdentifier> { X509Name.O }, new List<string> { SubjectDnText.AsConverterInput(value) });
            Assert.Equal([(O, value)], Der(name));
        }
    }

    [Fact]
    public void What_the_parser_refuses_is_named()
    {
        Assert.NotNull(SubjectDnText.WhyNotCarried("CN", new string('a', 65)));
        Assert.Null(SubjectDnText.WhyNotCarried("CN", new string('a', 64)));
        Assert.NotNull(SubjectDnText.WhyNotCarried("NOSUCHTYPE", "x"));
    }

    [Fact]
    public void Fields_of_a_name_carry_its_symbols_and_values()
    {
        var name = new X509Name(SubjectDnText.Write(("CN", "#1 Cleaners"), ("ST", "Texas"), ("O", "Example, Inc.")));

        Assert.Equal([new("CN", "#1 Cleaners"), new("ST", "Texas"), new("O", "Example, Inc.")], SubjectDnText.FieldsOf(name));
    }
}
