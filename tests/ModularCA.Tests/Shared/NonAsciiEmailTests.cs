using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// An email address outside ASCII: what the certificate builder writes for one, and the refusal a
/// request made by hand meets instead.
/// </summary>
public class NonAsciiEmailTests
{
    private const string UmlautLocal = "j\u00FCrgen@example.com";
    private const string UmlautDomain = "ops@b\u00FCcher.example";

    /// <summary>
    /// The builder writes an rfc822Name SAN, and the subject's E, as IA5 text with a question mark
    /// for each character outside ASCII, local part and domain alike: the certificate would name
    /// another address. That is why such a value is refused.
    /// </summary>
    [Fact]
    public void The_builder_writes_a_question_mark_for_each_character_outside_ascii()
    {
        Assert.Equal("j?rgen@example.com", Ia5Text(SanGeneralNames.Build("EMAIL", UmlautLocal).Name));
        Assert.Equal("ops@b?cher.example", Ia5Text(SanGeneralNames.Build("EMAIL", UmlautDomain).Name));

        var subject = new X509Name([X509Name.EmailAddress], [UmlautDomain]);
        var encoded = (Asn1Sequence)Asn1Object.FromByteArray(subject.GetEncoded());
        var value = ((Asn1Sequence)((Asn1Set)encoded[0])[0])[1];
        Assert.Equal("ops@b?cher.example", Ia5Text(value));
    }

    /// <summary>The shape check refuses either, naming the A-label form, and passes an ASCII address and an A-label domain.</summary>
    [Fact]
    public void The_shape_check_refuses_an_email_outside_ascii_and_names_the_a_label_form()
    {
        foreach (var value in new[] { UmlautLocal, UmlautDomain })
        {
            var error = SanShapeValidator.ValidateShape("EMAIL", value);
            Assert.NotNull(error);
            Assert.Contains("A-label form (xn--...)", error);
            Assert.Contains("a local part outside ASCII is not supported", error);
            Assert.Equal(error, SanShapeValidator.ValidateShape("RFC822", value));
            Assert.Equal(error, SanShapeValidator.SubjectFieldShape("E", value));
            Assert.Equal(error, SanShapeValidator.SubjectFieldShape("emailAddress", value));
        }
        Assert.Null(SanShapeValidator.ValidateShape("EMAIL", "ops@xn--bcher-kva.example"));
        Assert.Null(SanShapeValidator.SubjectFieldShape("E", "ops@example.com"));
        Assert.Null(SanShapeValidator.SubjectFieldShape("CN", UmlautLocal));
        Assert.NotNull(SanShapeValidator.SubjectFieldShape("DC", "b\u00FCcher"));
    }

    /// <summary>
    /// A request made by hand (the submission helpers every console and self-service request goes
    /// through) with such an address as a SAN or as the subject's E is refused before the request
    /// profile is read; an ASCII one passes.
    /// </summary>
    [Fact]
    public async Task A_request_made_by_hand_with_an_email_outside_ascii_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var open = new RequestProfileEntity { Name = "Open", SanRules = "{\"AllowedTypes\":[\"DNS\",\"Email\"]}" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(leaf, open, signing);
        await db.SaveChangesAsync();
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var san = await Assert.ThrowsAsync<InvalidRequestException>(() =>
            enforcement.SettleSubmissionAsync(open.Id, leaf.Id, signing.Id, selfService: true, [new("CN", "x")], [$"EMAIL:{UmlautDomain}"]));
        Assert.Equal(ErrorCodes.SanOverrideInvalid, san.Code);
        Assert.Contains("A-label form", san.Message);
        var subject = await Assert.ThrowsAsync<InvalidRequestException>(() =>
            enforcement.SettleSubmissionAsync(open.Id, leaf.Id, signing.Id, selfService: false, [new("CN", "x"), new("E", UmlautLocal)], []));
        Assert.Equal(ErrorCodes.SubjectDnOverrideInvalid, subject.Code);

        Assert.Empty(await enforcement.SettleSubmissionAsync(open.Id, leaf.Id, signing.Id, selfService: false,
            [new("CN", "x"), new("E", "ops@example.com")], ["EMAIL:ops@xn--bcher-kva.example"]));
    }

    /// <summary>
    /// A reissue's or approval's name overrides meet the same refusal: the SAN through the shape
    /// check, the subject's E through the override check.
    /// </summary>
    [Fact]
    public void An_override_with_an_email_outside_ascii_is_refused()
    {
        var refused = Assert.Throws<InvalidRequestException>(() => CertificateIssuanceService.EnsureOverrideSanShape("EMAIL", UmlautLocal));
        Assert.Equal(ErrorCodes.SanOverrideInvalid, refused.Code);
        Assert.Contains("a local part outside ASCII is not supported", refused.Message);
    }

    /// <summary>
    /// A subject given as field names and values (the generate-key routes) names each field as a
    /// request profile rule does: an OID, an "OID." name, the domain component's OID, or a name
    /// that smuggles a second field in, is refused with a 400 before anything is checked or built,
    /// so no email address or domain component reaches the certificate past the checks.
    /// </summary>
    [Theory]
    [InlineData("1.2.840.113549.1.9.1")]
    [InlineData("OID.1.2.840.113549.1.9.1")]
    [InlineData("0.9.2342.19200300.100.1.25")]
    [InlineData("O=Foo,E")]
    public async Task A_subject_field_named_any_other_way_than_a_rule_names_it_is_refused(string key)
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var open = new RequestProfileEntity { Name = "Open", SanRules = "{\"AllowedTypes\":[\"DNS\",\"Email\"]}" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(leaf, open, signing);
        await db.SaveChangesAsync();
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => enforcement.SettleKeyRequestAsync(
            open.Id, leaf.Id, signing.Id, selfService: false, new Dictionary<string, string> { ["CN"] = "x", [key] = UmlautLocal }, null));

        Assert.Equal(400, refused.Status);
        Assert.Contains($"'{key}' is not one a certificate request can name", refused.Message);
        Assert.Throws<InvalidRequestException>(() => RequestProfileEnforcement.SubjectDnOf([new("CN", "x"), new(key, "ops@example.com")]));
    }

    /// <summary>
    /// The checks run on the name the fields build: an email given as emailAddress, in any case, is
    /// checked as E is; and a value is escaped when the name is built, so a value that reads like
    /// further fields stays one value of one field.
    /// </summary>
    [Fact]
    public async Task The_checks_run_on_the_built_name_and_a_value_cannot_add_a_field()
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var open = new RequestProfileEntity { Name = "Open", SanRules = "{\"AllowedTypes\":[\"DNS\",\"Email\"]}" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(leaf, open, signing);
        await db.SaveChangesAsync();
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var email = await Assert.ThrowsAsync<InvalidRequestException>(() => enforcement.SettleKeyRequestAsync(
            open.Id, leaf.Id, signing.Id, selfService: false, new Dictionary<string, string> { ["CN"] = "x", ["emailaddress"] = UmlautLocal }, null));
        Assert.Equal(ErrorCodes.SubjectDnOverrideInvalid, email.Code);

        var dn = RequestProfileEnforcement.SubjectDnOf([new("CN", "a,E=evil@example.com+DC=x"), new("O", "Org")]);
        var built = new X509Name(dn);
        Assert.Equal(2, built.GetOidList().Count);
        Assert.Equal(["a,E=evil@example.com+DC=x"], built.GetValueList(X509Name.CN));
        Assert.Empty(built.GetValueList(X509Name.EmailAddress));
        Assert.Equal(["#0c0161"], new X509Name(RequestProfileEnforcement.SubjectDnOf([new("CN", "#0c0161")])).GetValueList(X509Name.CN));
    }

    /// <summary>
    /// A URI SAN outside ASCII is refused the same way, by the shape check and by hand, naming the
    /// ASCII form (percent-encoded, A-label host); an ASCII URI passes.
    /// </summary>
    [Fact]
    public async Task A_uri_outside_ascii_is_refused_naming_its_ascii_form()
    {
        const string uri = "https://b\u00FCcher.example/p\u00E4th";
        var error = SanShapeValidator.ValidateShape("URI", uri);
        Assert.NotNull(error);
        Assert.Contains("percent-encode", error);
        Assert.Contains("A-label form", error);
        Assert.Null(SanShapeValidator.ValidateShape("URI", "https://xn--bcher-kva.example/p%C3%A4th"));

        using var db = InMemoryDbContextFactory.Create();
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var open = new RequestProfileEntity { Name = "Open", SanRules = "{\"AllowedTypes\":[\"DNS\",\"URI\"]}" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(leaf, open, signing);
        await db.SaveChangesAsync();
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() =>
            enforcement.SettleSubmissionAsync(open.Id, leaf.Id, signing.Id, selfService: false, [new("CN", "x")], [$"URI:{uri}"]));
        Assert.Equal(ErrorCodes.SanOverrideInvalid, refused.Code);
    }

    /// <summary>
    /// What BouncyCastle 2.7 does with a value that begins with whitespace and then '#': built from
    /// fields it is text, but the name's string, parsed again to build the CSR, is trimmed and the
    /// rest read as hex-encoded DER. The fields route takes it trimmed and as text, and its
    /// string escapes the '#', so the CSR built from it carries the text.
    /// </summary>
    [Theory]
    [InlineData("\t#0c0161")]
    [InlineData("\u00A0#0c0161")]
    [InlineData(" #0c0161")]
    [InlineData("#0c0161")]
    public void A_value_that_begins_with_hash_is_text_on_the_fields_route(string value)
    {
        Assert.Equal("a", SubjectDnText.EncodedValues(new X509Name("CN=" + value)).Single().Value);

        var dn = RequestProfileEnforcement.SubjectDnOf([new("CN", value)]);
        Assert.Equal("#0c0161", SubjectDnText.EncodedValues(new X509Name(dn)).Single().Value);
        Assert.Equal("#0c0161", SubjectDnText.EncodedValues(RequestProfileEnforcement.SubjectNameOf([new("CN", value)])).Single().Value);
    }

    /// <summary>A value with surrounding whitespace is taken trimmed, so its string reads back as the name checked.</summary>
    [Fact]
    public void A_value_is_taken_trimmed_and_its_string_reads_back_as_built()
    {
        var dn = RequestProfileEnforcement.SubjectDnOf([new("CN", "\thost.example\u00A0"), new("O", " Acme ")]);

        Assert.Equal("CN=host.example,O=Acme", dn);
    }

    /// <summary>
    /// A subject given as a string on the by-hand routes is held to what fields could write: a
    /// hex-encoded value (which would put decoded bytes past the ASCII check of E), a value
    /// beginning with '#', an attribute named by an OID, and a relative name of two attributes
    /// are each refused; a plain name, escapes included, passes.
    /// </summary>
    [Theory]
    [InlineData("CN=x,E=#160161")]
    [InlineData("CN=#0c0161")]
    [InlineData("CN=\\#abc")]
    [InlineData("CN=\t#0c0161")]
    [InlineData("CN=x,1.2.3.4=y")]
    [InlineData("CN=x,2.5.4.3=y+O=z")]
    [InlineData("CN=x+O=y")]
    public async Task A_subject_string_fields_could_not_have_written_is_refused(string subject)
    {
        using var db = InMemoryDbContextFactory.Create();
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var open = new RequestProfileEntity { Name = "Open", SanRules = "{\"AllowedTypes\":[\"DNS\",\"Email\"]}" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(leaf, open, signing);
        await db.SaveChangesAsync();
        var enforcement = new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance));

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => enforcement.SettleSubjectNameAsync(
            open.Id, leaf.Id, signing.Id, selfService: false, subject, null));

        Assert.Equal(ErrorCodes.RequestInvalid, refused.Code);
        Assert.Equal("CN=a\\,b,O=Acme", await enforcement.SettleSubjectNameAsync(
            open.Id, leaf.Id, signing.Id, selfService: false, "CN=a\\,b,O=Acme", null));
    }

    /// <summary>
    /// A CSR with no subject takes its common name from its first DNS name, built from the value
    /// and never parsed as text: a name with ',' '+' or '=' stays one common name and adds no
    /// attribute. The common name a protocol supplies for a profile that requires one is escaped
    /// the same way.
    /// </summary>
    [Fact]
    public void A_common_name_taken_from_a_dns_name_is_one_value_however_it_reads()
    {
        const string hostile = "a,O=evil+OU=x";
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var csr = new Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest(
            new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory("SHA256WITHECDSA", keys.Private, new Org.BouncyCastle.Security.SecureRandom()),
            new X509Name(""), keys.Public, null);
        var row = new CertRequestEntity { SubjectAlternativeNames = System.Text.Json.JsonSerializer.Serialize(new[] { "DNS:" + hostile }) };

        var subject = CertificateBuilderService.SubjectOf(csr, row);

        var (oid, value) = Assert.Single(SubjectDnText.EncodedValues(subject));
        Assert.Equal(X509Name.CN, oid);
        Assert.Equal(hostile, value);
        Assert.Equal([hostile], SubjectDnText.Read("CN=" + SubjectDnText.EscapeValue(hostile)).Select(a => a.Value));
    }

    /// <summary>A request profile that fixes O, and the enforcement over it.</summary>
    private static async Task<(RequestProfileEnforcement Enforcement, Guid Profile, Guid Cert, Guid Signing)> FixedOrganizationAsync(string fixedValue)
    {
        var db = InMemoryDbContextFactory.Create();
        var leaf = new CertProfileEntity { Name = "TLS Server", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.1\"]" };
        var fixedO = new RequestProfileEntity
        {
            Name = "Fixed O", SanRules = "{\"AllowedTypes\":[\"DNS\"]}",
            SubjectDnRules = System.Text.Json.JsonSerializer.Serialize(new[]
            {
                new ModularCA.Shared.Models.RequestProfiles.SubjectDnFieldRule { Field = "O", Requirement = "Optional", FixedValue = fixedValue },
            }),
        };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.AddRange(leaf, fixedO, signing);
        await db.SaveChangesAsync();
        return (new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance)), fixedO.Id, leaf.Id, signing.Id);
    }

    /// <summary>
    /// What BouncyCastle 2.7 does with a quoted or escaped value that begins with a blank and then
    /// '#': the first parse keeps the blank, the name's string loses the quote or escape, and the
    /// second parse trims and reads hex. A DN string route refuses such a value; under a profile
    /// that fixes a field, which returns the rebuilt string, nothing reaches that second parse.
    /// </summary>
    [Theory]
    [InlineData("CN=\"\u00A0#0c0161\"")]
    [InlineData("CN=\\\u00A0#0c0161")]
    [InlineData("CN=\"\t#0c0161\"")]
    public async Task A_quoted_or_escaped_blank_before_a_value_is_refused_on_the_dn_string_routes(string subject)
    {
        var parsed = new X509Name(subject);
        Assert.NotEqual(SubjectDnText.EncodedValues(parsed), SubjectDnText.EncodedValues(new X509Name(parsed.ToString())));
        var (enforcement, profile, cert, signing) = await FixedOrganizationAsync("Acme");

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => enforcement.SettleSubjectNameAsync(
            profile, cert, signing, selfService: false, subject, ["DNS:host.example"]));

        Assert.Equal(ErrorCodes.RequestInvalid, refused.Code);
        Assert.Equal("CN=host.example,O=Acme", await enforcement.SettleSubjectNameAsync(
            profile, cert, signing, selfService: false, "CN=host.example", ["DNS:host.example"]));
    }

    /// <summary>
    /// A value the profile fixes, like any override, is text when it is built in: a fixed value of
    /// a blank and '#' is trimmed and kept as '#' text, never decoded as bytes.
    /// </summary>
    [Fact]
    public async Task A_fixed_value_of_a_blank_and_hash_reads_back_as_text()
    {
        var (enforcement, profile, cert, signing) = await FixedOrganizationAsync("\u00A0#0c0161");

        var settled = await enforcement.SettleSubjectNameAsync(
            profile, cert, signing, selfService: false, "CN=host.example", ["DNS:host.example"]);

        Assert.Equal("#0c0161", SubjectDnText.EncodedValues(new X509Name(settled)).Single(a => a.Key.Equals(X509Name.O)).Value);
    }

    /// <summary>
    /// Overrides in the converter's input form are applied as text, one with a leading blank too,
    /// and the values they leave keep their encoding: a kept value that is the text '#abc' stays
    /// that text, and a kept value that is not a string keeps its DER.
    /// </summary>
    [Fact]
    public void Overrides_are_text_and_kept_values_encode_as_before()
    {
        var original = new X509Name(
            [X509Name.CN, X509Name.OU, X509Name.SerialNumber],
            ["host.example", "\\#abc", "#0403010203"]);
        Assert.Equal("#abc", SubjectDnText.EncodedValues(original)[1].Value);

        var applied = CertificateIssuanceService.ApplySubjectOverrides(original,
            System.Text.Json.JsonSerializer.Serialize(new Dictionary<string, string>
            {
                ["E"] = SubjectDnText.AsConverterInput("#160161"), ["O"] = "\u00A0#0c0161",
            }));

        var values = SubjectDnText.EncodedValues(applied);
        Assert.Equal("host.example", values[0].Value);
        Assert.Equal("#abc", values[1].Value);
        Assert.Equal("#0403010203", values[2].Value);
        Assert.Equal("#160161", values.Single(v => v.Key.Equals(X509Name.EmailAddress)).Value);
        Assert.Equal("#0c0161", values.Single(v => v.Key.Equals(X509Name.O)).Value);
    }

    /// <summary>A field with no value is refused on the DN string routes.</summary>
    [Theory]
    [InlineData("CN=")]
    [InlineData("CN=host.example,O=")]
    public async Task An_empty_value_is_refused_on_the_dn_string_routes(string subject)
    {
        var (enforcement, profile, cert, signing) = await FixedOrganizationAsync("Acme");

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => enforcement.SettleSubjectNameAsync(
            profile, cert, signing, selfService: false, subject, ["DNS:host.example"]));

        Assert.Contains("has no value", refused.Message);
    }

    /// <summary>
    /// An escaped value reads back as given when it begins or ends with any blank character, a tab
    /// or no-break space as well as a space, so a '#' after a leading blank stays text.
    /// </summary>
    [Theory]
    [InlineData("\t#0c0161")]
    [InlineData("\u00A0#0c0161")]
    [InlineData(" #0c0161")]
    [InlineData("host\u00A0")]
    [InlineData("\thost\t")]
    public void An_escaped_value_with_blanks_at_either_end_reads_back_as_given(string value)
    {
        var written = "CN=" + SubjectDnText.EscapeValue(value);

        Assert.Equal(value, SubjectDnText.EncodedValues(new X509Name(written)).Single().Value);
        Assert.Null(SubjectDnText.WhyNotCarried("CN", value));
    }

    private static string Ia5Text(Asn1Encodable value)
        => System.Text.Encoding.ASCII.GetString(((DerIA5String)value.ToAsn1Object()).GetOctets());
}
