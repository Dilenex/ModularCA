using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// A subject value the certificate would carry as something else is refused: a country and a serial
/// number are printable strings, an email address and a domain component IA5 strings, and each
/// character outside ASCII is written as '?'. The request profile's rules read the text the
/// certificate will carry, whatever the shape of the name.
/// </summary>
public sealed class SubjectValuesCarriedTests
{
    /// <summary>Two characters, as a country must be, one of them outside ASCII.</summary>
    private const string NonAscii = "\u00C9U";

    private static readonly (string Field, DerObjectIdentifier Oid)[] NamedFields =
    [
        ("CN", X509Name.CN), ("O", X509Name.O), ("OU", X509Name.OU), ("C", X509Name.C), ("ST", X509Name.ST), ("L", X509Name.L),
        ("E", X509Name.EmailAddress), ("SERIALNUMBER", X509Name.SerialNumber), ("DC", X509Name.DC), ("UID", X509Name.UID),
        ("T", X509Name.T), ("STREET", X509Name.Street),
    ];

    private sealed record Setup(ModularCADbContext Db, RequestProfileEnforcement Enforcement, Guid Profile, Guid Cert, Guid Signing) : IDisposable
    {
        /// <inheritdoc />
        public void Dispose() => Db.Dispose();
    }

    /// <summary>A request profile with <paramref name="rules"/> that needs no SAN, and the enforcement over it.</summary>
    private static async Task<Setup> SeedAsync(params SubjectDnFieldRule[] rules)
    {
        var db = InMemoryDbContextFactory.Create();
        var cert = new CertProfileEntity { Name = "TLS Server" };
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        var profile = new RequestProfileEntity
        {
            Name = "Servers", DefaultCertProfileId = cert.Id, SubjectDnRules = JsonSerializer.Serialize(rules), SanRules = "{\"allowedTypes\":[\"DNS\"]}",
        };
        db.AddRange(cert, signing, profile);
        await db.SaveChangesAsync();
        return new Setup(db, new RequestProfileEnforcement(db, new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance)),
            profile.Id, cert.Id, signing.Id);
    }

    /// <summary>A rule on <paramref name="field"/> the typed character satisfies and '?' does not, as an administrator would write one.</summary>
    private static SubjectDnFieldRule OnlyTheTypedText(string field) => new() { Field = field, Requirement = "Optional", Regex = "^" + NonAscii + "$" };

    /// <summary>A name with one attribute of each given type, each value a UTF8String whatever the type.</summary>
    private static X509Name Utf8Name(params (DerObjectIdentifier Oid, string Value)[] attributes)
        => X509Name.GetInstance(new DerSequence(attributes
            .Select(a => (Asn1Encodable)new DerSet(new DerSequence(a.Oid, new DerUtf8String(a.Value)))).ToArray()));

    private static string CsrPem(X509Name subject)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var csr = new Pkcs10CertificationRequest(new Asn1SignatureFactory("SHA256WITHECDSA", keys.Private, new SecureRandom()), subject, keys.Public, null);
        using var sw = new StringWriter();
        new PemWriter(sw).WriteObject(csr);
        return sw.ToString();
    }

    private static string Carried(X509Name name, DerObjectIdentifier oid)
        => SubjectDnText.EncodedValues(name).Single(a => a.Key.Equals(oid)).Value;

    /// <summary>Of the fields a request can name, C, SERIALNUMBER, E and DC lose a character outside ASCII when encoded; every other carries it.</summary>
    [Fact]
    public void The_builder_writes_a_question_mark_in_c_serialnumber_e_and_dc_only()
    {
        Assert.Equal(RequestProfileRules.SubjectFields.Order(), NamedFields.Select(f => f.Field).Order());
        foreach (var (field, oid) in NamedFields)
        {
            var name = new X509Name([oid], [NonAscii]);
            Assert.Equal(field is "C" or "SERIALNUMBER" or "E" or "DC" ? "?U" : NonAscii, Carried(name, oid));
            Assert.Equal(Carried(name, oid), Assert.Single(RequestProfileEnforcement.FieldsOf(name)).Value);
        }
    }

    /// <summary>Every by-hand route refuses such a value with a 400 that names the field, though a name rule admits the typed text.</summary>
    [Theory]
    [InlineData("C")]
    [InlineData("SERIALNUMBER")]
    public async Task A_by_hand_value_the_certificate_would_not_carry_is_refused_naming_the_field(string field)
    {
        using var s = await SeedAsync(OnlyTheTypedText(field));
        var typed = new Dictionary<string, string> { ["CN"] = "host", [field] = NonAscii };

        void Refusal(InvalidRequestException refused)
        {
            Assert.Equal(400, refused.Status);
            Assert.Equal(ErrorCodes.SubjectDnOverrideInvalid, refused.Code);
            Assert.Contains($"'{field}'", refused.Message);
        }

        Refusal(await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleKeyRequestAsync(s.Profile, s.Cert, s.Signing, true, typed, null)));
        Refusal(await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleUploadAsync(
            s.Profile, s.Cert, s.Signing, true, CsrPem(new X509Name("CN=host")), new() { [field] = NonAscii }, null)));
        Refusal(await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleSubjectNameAsync(
            s.Profile, s.Cert, s.Signing, true, $"CN=host,{field}={NonAscii}", null)));
        Refusal(Assert.Throws<InvalidRequestException>(() => RequestProfileEnforcement.StoredSubjectOverrides(typed, refuseEmpty: false)));
        Refusal(Assert.Throws<InvalidRequestException>(() => RequestProfileEnforcement.SubjectDnOf(typed)));
    }

    /// <summary>A country the certificate cannot hold at all is a 400 that names the field on the fields and override routes, not a server error.</summary>
    [Theory]
    [InlineData("\u00C9")]
    [InlineData("USA")]
    public async Task A_country_that_cannot_be_encoded_is_refused_naming_the_field(string country)
    {
        using var s = await SeedAsync();

        var typed = await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleKeyRequestAsync(
            s.Profile, s.Cert, s.Signing, true, new Dictionary<string, string> { ["CN"] = "host", ["C"] = country }, null));
        var overridden = await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleUploadAsync(
            s.Profile, s.Cert, s.Signing, true, CsrPem(new X509Name("CN=host")), new() { ["C"] = country }, null));

        Assert.All([typed, overridden], refused => Assert.Contains("'C'", refused.Message));
        await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleSubjectNameAsync(
            s.Profile, s.Cert, s.Signing, true, $"CN=host,C={country}", null));
    }

    /// <summary>A value outside ASCII in a field that carries it passes every route, and so does an ASCII country.</summary>
    [Fact]
    public async Task A_value_its_field_carries_is_accepted()
    {
        using var s = await SeedAsync();
        var typed = new Dictionary<string, string> { ["CN"] = NonAscii, ["O"] = "Z\u00FCrich", ["C"] = "CH" };

        var settled = await s.Enforcement.SettleKeyRequestAsync(s.Profile, s.Cert, s.Signing, false, typed, null);
        Assert.Equal("Z\u00FCrich", Carried(new X509Name(RequestProfileEnforcement.SubjectDnOf(settled)), X509Name.O));
        Assert.Equal(3, RequestProfileEnforcement.StoredSubjectOverrides(typed, refuseEmpty: false).Count);
        Assert.Equal("CN=\u00C9,O=Z\u00FCrich,C=CH", await s.Enforcement.SettleSubjectNameAsync(s.Profile, s.Cert, s.Signing, false, "CN=\u00C9,O=Z\u00FCrich,C=CH", null));
    }

    /// <summary>
    /// A CSR that holds a country as a UTF8String keeps it when nothing overrides its subject.
    /// An override, the caller's or one the profile supplies, encodes the kept values again, so
    /// the upload is refused then.
    /// </summary>
    [Fact]
    public async Task A_csrs_own_value_is_refused_only_when_overrides_would_encode_it_again()
    {
        var csr = CsrPem(Utf8Name((X509Name.CN, "host"), (X509Name.C, NonAscii)));
        using var plain = await SeedAsync();
        using var fixes = await SeedAsync(new SubjectDnFieldRule { Field = "O", Requirement = "Optional", FixedValue = "Acme" });

        Assert.Null(await plain.Enforcement.SettleUploadAsync(plain.Profile, plain.Cert, plain.Signing, false, csr, null, null));
        await Assert.ThrowsAsync<InvalidRequestException>(() => plain.Enforcement.SettleUploadAsync(
            plain.Profile, plain.Cert, plain.Signing, false, csr, new() { ["OU"] = "Ops" }, null));
        await Assert.ThrowsAsync<InvalidRequestException>(() => fixes.Enforcement.SettleUploadAsync(
            fixes.Profile, fixes.Cert, fixes.Signing, false, csr, null, null));
    }

    /// <summary>A value the profile itself supplies is held to the same: the request is refused and the refusal names the field.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_supplied_value_the_certificate_would_not_carry_refuses_the_request(bool isFixed)
    {
        using var s = await SeedAsync(new SubjectDnFieldRule
        {
            Field = "C", Requirement = "Optional", FixedValue = isFixed ? NonAscii : null, DefaultValue = isFixed ? null : NonAscii,
        });

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => s.Enforcement.SettleKeyRequestAsync(
            s.Profile, s.Cert, s.Signing, false, new Dictionary<string, string> { ["CN"] = "host" }, null));

        Assert.Equal(ErrorCodes.RequestProfileRefused, refused.Code);
        Assert.Contains("'C'", refused.Message);
    }

    /// <summary>
    /// At approval and issuance a name the certificate would not carry as given is refused, whether
    /// the rule admits the typed text or the '?' in its place; the rules never read one for the other.
    /// </summary>
    [Theory]
    [InlineData("^\u00C9U$")]
    [InlineData("^[ -~]+$")]
    public async Task Issuance_refuses_a_name_its_certificate_would_not_carry(string regex)
    {
        using var s = await SeedAsync(new SubjectDnFieldRule { Field = "C", Requirement = "Optional", Regex = regex });
        var request = new CertRequestEntity { RequestProfileId = s.Profile };

        await Assert.ThrowsAsync<ConfigurationValidationException>(() => s.Enforcement.EnsureSatisfiedAsync(
            request, new X509Name("CN=host,C=" + NonAscii), "[]"));
        // Overrides stored before the check, and those of a protocol that settled the subject.
        var stored = RequestProfileEnforcement.ReplacingSubjectOverrides("CN=host,C=" + NonAscii);
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => s.Enforcement.EnsureSatisfiedAsync(
            request, CertificateIssuanceService.ApplySubjectOverrides(new X509Name("CN=other"), stored), "[]"));
    }

    /// <summary>Issuance itself, with no request profile to ask, refuses a stored override the certificate would not carry; one it carries is issued.</summary>
    [Fact]
    public async Task Issuance_refuses_a_stored_override_the_certificate_would_not_carry()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Carried Root", null, null);

        var issued = await w.IssueLeafAsync(root, "CN=leaf", ["DNS:leaf.example"], subjectOverrides: "{\"O\":\"Z\u00FCrich\",\"C\":\"CH\"}");
        Assert.Equal("Z\u00FCrich", Carried(CertificateUtil.ParseFromPem(issued.Pem).SubjectDN, X509Name.O));

        foreach (var field in new[] { "C", "SERIALNUMBER" })
        {
            var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => w.IssueLeafAsync(
                root, "CN=leaf", ["DNS:leaf.example"], subjectOverrides: JsonSerializer.Serialize(new Dictionary<string, string> { [field] = NonAscii })));
            Assert.Contains($"'{field}'", refused.Message);
        }
    }

    // ---- one value per attribute, and names read from their encoding ---------------------------

    /// <summary>
    /// A twin attribute that holds the same text does not hide a lost value: hex-encoded DER keeps
    /// it, the typed one beside it does not, in relative names of their own or in one.
    /// </summary>
    [Theory]
    [InlineData("SERIALNUMBER=#0c02c3a9,SERIALNUMBER=\u00E9", 1)]
    [InlineData("SERIALNUMBER=\u00E9,SERIALNUMBER=#0c02c3a9", 1)]
    [InlineData("SERIALNUMBER=#0c02c3a9+SERIALNUMBER=\u00E9", 1)]
    [InlineData("SERIALNUMBER=\u00E9,SERIALNUMBER=\u00E9", 2)]
    [InlineData("SERIALNUMBER=\u00E9+SERIALNUMBER=\u00E8", 2)]
    [InlineData("SERIALNUMBER=1,SERIALNUMBER=\u00E9", 1)]
    [InlineData("SERIALNUMBER=\\#\u00E9", 1)]
    [InlineData("O=\u00E9,O=\u00E9", 0)]
    [InlineData("O=\u00E9+OU=\u00E9", 0)]
    [InlineData("SERIALNUMBER=#0c02c3a9", 0)]
    public void A_twin_attribute_does_not_hide_a_value_that_is_lost(string subject, int lost)
    {
        var name = new X509Name(subject);

        Assert.Equal(lost, SubjectDnText.NotCarried(name).Count);
        if (lost > 0)
            Assert.Throws<InvalidRequestException>(() => RequestProfileEnforcement.EnsureCarried(name));
        else
            RequestProfileEnforcement.EnsureCarried(name);
    }

    /// <summary>A name read from its encoding carries what it holds, whatever its string types, twins and first characters.</summary>
    [Fact]
    public void A_name_read_from_its_encoding_is_never_refused()
    {
        foreach (var value in new[] { NonAscii, "\u00C9", "Fran\u00E7a", "#\u00E9", "\\\u00E9", "?" })
        {
            var twins = Utf8Name((X509Name.C, value), (X509Name.C, value), (X509Name.SerialNumber, value), (X509Name.EmailAddress, value), (X509Name.DC, value));
            Assert.Empty(SubjectDnText.NotCarried(twins));
            RequestProfileEnforcement.EnsureCarried(twins);
        }
        var multi = X509Name.GetInstance(new DerSequence(new DerSet(
            new DerSequence(X509Name.C, new DerBmpString(NonAscii)), new DerSequence(X509Name.O, new DerUtf8String(NonAscii)))));
        RequestProfileEnforcement.EnsureCarried(multi);
    }

    /// <summary>
    /// Whatever text a field is given, the answer is a sentence or none, never another exception:
    /// BouncyCastle refuses a value in the converter's input form with an ArgumentException only.
    /// </summary>
    [Fact]
    public void Any_text_in_any_field_is_answered_without_an_exception()
    {
        var random = new Random(28);
        const string special = "#\\+=,\" 0aA";
        var texts = new List<string> { "", "#", "#zz", "#0c05c3", "\\", "\\#", "\uD800", "a\uDC00", "\0", new string('a', 65), "\U0001F600" };
        for (var i = 0; i < 5000; i++)
            texts.Add(new string(Enumerable.Range(0, random.Next(5))
                .Select(_ => random.Next(3) == 0 ? special[random.Next(special.Length)] : (char)random.Next(char.MaxValue + 1)).ToArray()));

        foreach (var (field, _) in NamedFields)
            foreach (var text in texts)
                _ = RequestProfileEnforcement.NotCarriedError(field, text);

        Assert.NotNull(RequestProfileEnforcement.NotCarriedError("O", "\uD800"));
        Assert.NotNull(RequestProfileEnforcement.NotCarriedError("C", "USA"));
    }

    /// <summary>A value written as hex that is no DER, which BouncyCastle refuses with a bare Exception, is the caller's error.</summary>
    [Theory]
    [InlineData("#zz")]
    [InlineData("#0c05c3")]
    [InlineData("#0")]
    public async Task A_subject_string_with_broken_hex_is_the_callers_error(string value)
    {
        using var s = await SeedAsync();

        await Assert.ThrowsAsync<InvalidRequestException>(() => s.Enforcement.SettleSubjectNameAsync(
            s.Profile, s.Cert, s.Signing, true, $"CN=host,SERIALNUMBER={value}", null));
    }

    // ---- subjects encoded from their text, with no overrides ------------------------------------

    /// <summary>An approved request under the leaf profile at <paramref name="ca"/>, holding <paramref name="csr"/>.</summary>
    private static async Task<CertRequestEntity> StoredAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, string csr, string subject)
    {
        var request = new CertRequestEntity
        {
            Id = Guid.NewGuid(), CSR = csr, Subject = subject, SubjectAlternativeNames = "[\"DNS:leaf.example\"]", Status = "Approved",
            KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            CertProfileId = w.LeafProfileId, SigningProfileId = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id,
        };
        w.Db.CertificateRequests.Add(request);
        await w.Db.SaveChangesAsync();
        return request;
    }

    private static string CmpPlaceholder()
        => "-----CMP-PUBKEY-----\n" + Convert.ToBase64String(Org.BouncyCastle.X509.SubjectPublicKeyInfoFactory
            .CreateSubjectPublicKeyInfo(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public).GetDerEncoded()) + "\n-----END CMP-PUBKEY-----";

    /// <summary>A CMP subject is encoded from its text, so issuance refuses one that would lose a character; one in a field that carries it is issued.</summary>
    [Theory]
    [InlineData("C", "\u00C9U")]
    [InlineData("SERIALNUMBER", "\u00E9")]
    [InlineData("E", "\u00E9@example.test")]
    [InlineData("DC", "\u00E9")]
    public async Task A_cmp_subject_that_would_lose_a_character_is_not_issued(string field, string value)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Cmp Text Root", null, null);
        var refusedAtIssue = await StoredAsync(w, root, CmpPlaceholder(), $"CN=plc,{field}={value}");
        var before = w.Db.Certificates.Count();

        var refused = await Assert.ThrowsAsync<InvalidRequestException>(() => w.Issuance.IssueCertificateAsync(refusedAtIssue.Id, null, DateTime.UtcNow.AddDays(30)));
        Assert.Equal(ErrorCodes.SubjectDnOverrideInvalid, refused.Code);
        Assert.Equal(before, w.Db.Certificates.Count());

        var carried = await StoredAsync(w, root, CmpPlaceholder(), "CN=plc,O=Z\u00FCrich");
        var issued = await w.Issuance.IssueCertificateAsync(carried.Id, null, DateTime.UtcNow.AddDays(30));
        Assert.Equal("Z\u00FCrich", Carried(CertificateUtil.ParseFromPem(issued.Pem).SubjectDN, X509Name.O));
    }

    /// <summary>A CSR's own country, a UTF8String outside ASCII, is issued and reissued as the CSR encodes it.</summary>
    [Fact]
    public async Task A_csr_with_a_utf8_country_is_issued_and_reissued_with_it()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Utf8 Root", null, null);
        var request = await StoredAsync(w, root, CsrPem(Utf8Name((X509Name.CN, "leaf"), (X509Name.C, NonAscii))), "CN=leaf,C=" + NonAscii);

        var issued = await w.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30));
        Assert.Equal(NonAscii, Carried(CertificateUtil.ParseFromPem(issued.Pem).SubjectDN, X509Name.C));

        var before = w.Db.Certificates.Select(c => c.CertificateId).ToList();
        await w.Issuance.ReissueCertificateAsync(null, null, request.Id, null, DateTime.UtcNow.AddDays(30));
        var last = w.Db.Certificates.Single(c => !before.Contains(c.CertificateId));
        Assert.Equal(NonAscii, Carried(CertificateUtil.ParseFromPem(last.Pem).SubjectDN, X509Name.C));
    }

    // ---- values a request profile supplies, refused where the profile is saved -------------------

    /// <summary>A fixed or default value no certificate can carry is named with its rule and field; the ASCII one passes.</summary>
    [Theory]
    [InlineData("C", "\u00C9U")]
    [InlineData("SERIALNUMBER", "\u00E9")]
    [InlineData("E", "\u00E9@example.test")]
    [InlineData("DC", "\u00E9")]
    [InlineData("C", "USA")]
    public async Task A_policy_file_cannot_store_a_supplied_value_no_certificate_carries(string field, string value)
    {
        SubjectDnFieldRule Rule(string? f, string? d) => new() { Field = field, Requirement = "Optional", FixedValue = f, DefaultValue = d };
        Assert.Contains($"({field}): fixedValue:", RequestProfileEnforcement.SuppliedValueError([new() { Field = "CN" }, Rule(value, null)]));
        Assert.Contains($"({field}): defaultValue:", RequestProfileEnforcement.SuppliedValueError([Rule(null, value)]));
        Assert.Null(RequestProfileEnforcement.SuppliedValueError([Rule(null, null), new() { Field = "C", FixedValue = "US" }, new() { Field = "O", DefaultValue = "Z\u00FCrich" }]));

        using var db = InMemoryDbContextFactory.Create();
        var result = await new PolicySyncService(db, NullLogger<PolicySyncService>.Instance).SyncFromYamlAsync($$"""
            profiles:
              - name: bad
                subjectDnRules: '[{"field":"{{field}}","requirement":"Optional","fixedValue":"{{value}}"}]'
              - name: good
                subjectDnRules: '[{"field":"C","requirement":"Optional","fixedValue":"US"}]'
            """, "request");

        Assert.Contains(field, Assert.Single(result.Errors));
        Assert.Equal("good", Assert.Single(db.RequestProfiles).Name);
    }

    // ---- relative names with more than one attribute -----------------------------------------

    /// <summary>
    /// Encoding sorts the attributes of a relative name, so the order written is not the order
    /// carried. Each value is read with its own attribute.
    /// </summary>
    [Fact]
    public void Each_attribute_of_a_multi_valued_relative_name_reads_with_its_own_value()
    {
        var name = new X509Name("CN=host,O=Z\u00FCrich+C=US");
        Assert.Equal([X509Name.O, X509Name.C], name.GetOidList().Skip(1));
        Assert.Equal([X509Name.C, X509Name.O], SubjectDnText.EncodedValues(name).Skip(1).Select(a => a.Key));

        Assert.Equal([new("CN", "host"), new("C", "US"), new("O", "Z\u00FCrich")], RequestProfileEnforcement.FieldsOf(name));
    }

    /// <summary>A rule on any attribute of a multi-valued relative name is applied, and one that cannot be carried is refused there too.</summary>
    [Fact]
    public async Task Rules_apply_inside_a_multi_valued_relative_name()
    {
        using var s = await SeedAsync(new SubjectDnFieldRule { Field = "C", Requirement = "Required", Regex = "^US$" });
        var request = new CertRequestEntity { RequestProfileId = s.Profile };

        await s.Enforcement.EnsureSatisfiedAsync(request, new X509Name("CN=host,O=Z\u00FCrich+C=US"), "[]");
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => s.Enforcement.EnsureSatisfiedAsync(
            request, new X509Name("CN=host,O=US+C=DE"), "[]"));
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => s.Enforcement.EnsureSatisfiedAsync(
            request, new X509Name($"CN=host,C=US,SERIALNUMBER={NonAscii}+O=Acme"), "[]"));
    }
}
