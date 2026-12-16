using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Shared;

/// <summary>
/// Every subject that worked when it was joined as text and parsed gives the same encoding now
/// that it is written by <see cref="SubjectDnText"/>: setup's console subject, the request
/// profile check's rewrite, a CA created in the console and the mTLS certificate (the console
/// certificate's reissue is in WebTlsReissueSubjectTests). Each old builder is kept here as it
/// was, and compared byte for byte.
/// </summary>
public sealed class SubjectDnCompatibilityTests
{
    /// <summary>Field sets that parsed before: plain, padded, non-ASCII, punctuation the parser never minded.</summary>
    public static TheoryData<string, string?, string?, string?, string?, string?> PlainFields() => new()
    {
        { "ca.example.test", "Example", "IT", "Austin", "Texas", "US" },
        { "ca.example.test", null, null, null, null, null },
        { "ModularCA Root CA", "ModularCA", "Infrastructure", null, null, "US" },
        { "  ca.example.test  ", " Example ", "", "  ", null, "DE" },
        { "Zürich Wurzel-CA", "Société Générale", "Équipe", "Zürich", "ZH", "CH" },
        { "Example Inc. Root CA", "Example Inc.", "Ops & Infra (East)", "St. Louis", "Missouri", "US" },
        { "host-1.example.test", "Example_Org", "a/b", "x:y", "@home", "GB" },
    };

    // ── setup's console subject ──────────────────────────────────────────────────────────

    /// <summary>BootstrapService.WebTlsSubjectDn before: trimmed values, a value with a comma quoted.</summary>
    private static string OldWebTlsSubjectDn(SetupWebTlsCertificate webTls)
    {
        var parts = new List<string>();
        void Add(string attribute, string? value)
        {
            if (string.IsNullOrWhiteSpace(value)) return;
            var trimmed = value.Trim();
            parts.Add($"{attribute}={(trimmed.Contains(',') ? $"\"{trimmed}\"" : trimmed)}");
        }
        Add("CN", webTls.CommonName);
        Add("OU", webTls.OrganizationalUnit);
        Add("O", webTls.Organization);
        Add("L", webTls.Locality);
        Add("ST", webTls.State);
        Add("C", webTls.Country);
        return string.Join(",", parts);
    }

    private static SetupWebTlsCertificate WebTls(string cn, string? o, string? ou, string? l, string? st, string? c)
        => new() { CommonName = cn, Organization = o!, OrganizationalUnit = ou!, Locality = l!, State = st!, Country = c! };

    [Theory]
    [MemberData(nameof(PlainFields))]
    [InlineData("ca.example.test", "Example, Inc.", "Ops, East", "Austin", "Texas", "US")]
    [InlineData("ca.example.test", "A+B, Inc.", null, null, null, "US")]
    [InlineData("ca.example.test", "A=B, Inc.", null, null, null, "US")]
    public void The_console_subject_encodes_as_before(string cn, string? o, string? ou, string? l, string? st, string? c)
    {
        var webTls = WebTls(cn, o, ou, l, st, c);
        var now = BootstrapService.WebTlsSubjectDn(webTls);

        Assert.Equal(new X509Name(OldWebTlsSubjectDn(webTls)).GetEncoded(), new X509Name(now).GetEncoded());
        if (!(o ?? string.Empty).Contains(',') && !(ou ?? string.Empty).Contains(','))
            Assert.Equal(OldWebTlsSubjectDn(webTls), now);
        BootstrapInputSections.EnsureWebTlsSubjectUsable(webTls);
    }

    [Fact]
    public void The_bootstrap_file_subject_encodes_as_before()
    {
        var httpsApi = new YamlBootstrapLoader.HttpsApiConfig
        {
            CN = "ca.example.test", Organization = "Example, Inc.", OrganizationalUnit = "IT", Locality = "Denver", State = "Colorado", Country = "US",
        };
        var old = OldWebTlsSubjectDn(WebTls(httpsApi.CN, httpsApi.Organization, httpsApi.OrganizationalUnit, httpsApi.Locality, httpsApi.State, httpsApi.Country));

        Assert.Equal(new X509Name(old).GetEncoded(), new X509Name(BootstrapModularCA.PendingWebTlsSubject(httpsApi)).GetEncoded());
    }

    // ── the request profile check ────────────────────────────────────────────────────────

    /// <summary>RequestProfileValidationService.ParseSubjectDn before: split at commas outside quotes, surrounding quotes removed.</summary>
    private static Dictionary<string, string> OldParse(string dn)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(dn)) return result;
        var components = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        foreach (var c in dn)
        {
            if (c == '"') { inQuotes = !inQuotes; current.Append(c); }
            else if (c == ',' && !inQuotes)
            {
                var part = current.ToString().Trim();
                if (!string.IsNullOrEmpty(part)) components.Add(part);
                current.Clear();
            }
            else current.Append(c);
        }
        var lastPart = current.ToString().Trim();
        if (!string.IsNullOrEmpty(lastPart)) components.Add(lastPart);
        foreach (var component in components)
        {
            var eq = component.IndexOf('=');
            if (eq <= 0) continue;
            var key = component[..eq].Trim().ToUpperInvariant();
            var value = component[(eq + 1)..].Trim();
            if (value.Length >= 2 && value.StartsWith('"') && value.EndsWith('"')) value = value[1..^1];
            result[key] = value;
        }
        return result;
    }

    /// <summary>RequestProfileValidationService.RebuildSubjectDn before: standard order, a value with a comma quoted.</summary>
    private static string OldRebuild(Dictionary<string, string> components)
    {
        var orderedFields = new[] { "CN", "OU", "O", "L", "ST", "C", "DC", "E", "SERIALNUMBER" };
        var parts = new List<string>();
        foreach (var field in orderedFields)
            if (components.TryGetValue(field, out var value) && !string.IsNullOrEmpty(value))
                parts.Add($"{field}={(value.Contains(',') ? $"\"{value}\"" : value)}");
        foreach (var kvp in components)
            if (!string.IsNullOrEmpty(kvp.Value) && !orderedFields.Contains(kvp.Key, StringComparer.OrdinalIgnoreCase))
                parts.Add($"{kvp.Key}={(kvp.Value.Contains(',') ? $"\"{kvp.Value}\"" : kvp.Value)}");
        return string.Join(",", parts);
    }

    /// <summary>Subjects the check read and rewrote correctly before, in the forms that reach it: typed, BouncyCastle's own text, setup's quoted form.</summary>
    [Theory]
    [InlineData("CN=ca.example.test,O=Example,C=US")]
    [InlineData("C=US,O=Example,CN=ca.example.test")]
    [InlineData("CN=x, O=\"Acme, Inc.\", C=US")]
    [InlineData("CN=x,O=\"A+B, Inc.\"")]
    [InlineData("CN=a\\+b,O=Acme")]
    [InlineData("CN=\\#1 Cleaners")]
    [InlineData("O=A\\2CB")]
    [InlineData("CN=x;y,O=a<b>")]
    [InlineData("CN=Zürich Wurzel,O=Société Générale")]
    [InlineData("CN=x,E=a@example.test,UID=u,SERIALNUMBER=123,DC=example")]
    [InlineData("  CN = padded ,  O = Example  ")]
    [InlineData("CN=x,OU=one,OU=two")]
    public void The_request_profile_rewrite_encodes_as_before(string subject)
    {
        var old = new X509Name(OldRebuild(OldParse(subject))).GetEncoded();

        Assert.Equal(old, new X509Name(RequestProfileValidationService.RebuildSubjectDn(RequestProfileValidationService.ParseSubjectDn(subject))).GetEncoded());
    }

    // ── a CA created in the console ──────────────────────────────────────────────────────

    /// <summary>CaCreationService.BuildSubjectDN before: joined as text untrimmed, parsed.</summary>
    private static X509Name OldCaSubject(string cn, string? o, string? ou, string? l, string? st, string? c)
    {
        var parts = new List<string> { $"CN={cn}" };
        if (!string.IsNullOrWhiteSpace(o)) parts.Add($"O={o}");
        if (!string.IsNullOrWhiteSpace(ou)) parts.Add($"OU={ou}");
        if (!string.IsNullOrWhiteSpace(l)) parts.Add($"L={l}");
        if (!string.IsNullOrWhiteSpace(st)) parts.Add($"ST={st}");
        if (!string.IsNullOrWhiteSpace(c)) parts.Add($"C={c}");
        return new X509Name(string.Join(",", parts));
    }

    [Theory]
    [MemberData(nameof(PlainFields))]
    public void A_console_ca_subject_encodes_as_before(string cn, string? o, string? ou, string? l, string? st, string? c)
    {
        var old = OldCaSubject(cn, o, ou, l, st, c);

        Assert.Equal(old.GetEncoded(), CaCreationService.BuildSubjectDN(cn, o, ou, l, st, c).GetEncoded());
        // The intermediate's request is made from text: the old name's own text, then; now the text written.
        Assert.Equal(new X509Name(old.ToString()).GetEncoded(), new X509Name(CaCreationService.BuildSubjectDnText(cn, o, ou, l, st, c)).GetEncoded());
        Assert.Equal(old.ToString(), CaCreationService.BuildSubjectDnText(cn, o, ou, l, st, c));
    }

    [Theory]
    [MemberData(nameof(SubjectDnTextTests.SpecialValues), MemberType = typeof(SubjectDnTextTests))]
    public void A_console_ca_subject_carries_any_value(string value)
    {
        var subject = CaCreationService.BuildSubjectDN("Example CA", value, value, value, value, "US");

        Assert.Equal([value.Trim(), value.Trim(), value.Trim(), value.Trim()], SubjectDnTextTests.Der(subject).Skip(1).Take(4).Select(a => a.Value));
    }

    /// <summary>A root and an intermediate created as the console creates them carry such values in their certificates, the intermediate through its request's text.</summary>
    [Fact]
    public async Task A_root_and_an_intermediate_created_in_the_console_carry_the_values_as_given()
    {
        var w = new ModularCA.Tests.Core.Services.NameConstraintIssuanceTests.IssuanceWorld();
        const string organization = "Example, Inc. + #1 \"Cleaners\" \\ Co";
        var root = await w.Creation.CreateRootAsync("Special Root", organization, "Ops, East", null, null, "US", "ECDSA", 256, 5, null, w.SpaceId);
        var rootPem = w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId);
        Assert.Equal([(X509Name.CN.Id, "Special Root"), (X509Name.O.Id, organization), (X509Name.OU.Id, "Ops, East"), (X509Name.C.Id, "US")],
            SubjectDnTextTests.Der(CertificateUtil.ParseFromPem(rootPem.Pem).SubjectDN));

        var sub = await w.Creation.CreateIntermediateAsync(root, rootPem, "Special Sub", "#1 Cleaners", "A+B=C; <D>", null, null, "US", "ECDSA", 256, 2, null, w.SpaceId);
        var subPem = w.Db.Certificates.Single(c => c.CertificateId == sub.CertificateId).Pem;
        Assert.Equal([(X509Name.CN.Id, "Special Sub"), (X509Name.O.Id, "#1 Cleaners"), (X509Name.OU.Id, "A+B=C; <D>"), (X509Name.C.Id, "US")],
            SubjectDnTextTests.Der(CertificateUtil.ParseFromPem(subPem).SubjectDN));
    }

    // ── the mTLS certificate (the console certificate's reissue: WebTlsReissueSubjectTests) ──

    [Theory]
    [InlineData("alice")]
    [InlineData("a.b_c-d")]
    [InlineData("Admin01")]
    public void The_mtls_subject_encodes_as_before(string username)
        => Assert.Equal(new X509Name($"CN={username}, O=ModularCA mTLS").GetEncoded(),
            new X509Name(SubjectDnText.Write(("CN", username), ("O", "ModularCA mTLS"))).GetEncoded());
}
