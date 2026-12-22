using System.Text.Json;
using System.Text.Json.Serialization;
using ModularCA.Bootstrap;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// Setup in PQC Only mode (<c>docs/plans/pqc-only-design.md</c>, section 6), without PostgreSQL:
/// what the wizard's request (<see cref="SetupRequest.PqcOnly"/>) and bootstrap.yaml
/// (<c>CA.PqcOnly</c>) refuse and default, and what the seeders make with the lists setup passes
/// them, called in the order both setup paths call them. <c>PostgresPqcOnlySetupTests</c> runs the
/// real install.
/// </summary>
public sealed class PqcOnlySetupTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "modularca-pqc-only-setup-tests", Guid.NewGuid().ToString("N"));

    /// <inheritdoc />
    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }

    /// <summary>The JSON options the API reads a request body with: camel case, enums by name.</summary>
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };

    private static SetupRequest Request(string rootCaJson, string webTlsJson = """{"keyAlgorithm":"ECDSA","keySize":256}""", string featuresJson = "{}", bool pqcOnly = true)
        => JsonSerializer.Deserialize<SetupRequest>(
            $$"""{"pqcOnly":{{(pqcOnly ? "true" : "false")}},"rootCa":{{rootCaJson}},"webTlsCertificate":{{webTlsJson}},"features":{{featuresJson}}}""", Web)!;

    private static string? CodeOf(Action act)
    {
        try
        {
            act();
            return null;
        }
        catch (RequestValidationException refusal)
        {
            return refusal.Code;
        }
    }

    private static ConfigurationValidationException Refusal(Action act) => Assert.Throws<ConfigurationValidationException>(act);

    // ---- The wizard's request ----------------------------------------------------------------

    [Fact]
    public void A_wizard_request_that_names_no_key_gets_an_ml_dsa_65_root_and_the_post_quantum_default()
    {
        var request = Request("""{"commonName":"Example Root CA"}""");

        PqcOnlySetup.PrepareSetupRequest(request);

        Assert.Equal(DefaultKeyFamily.PostQuantum, request.RootCa.DefaultKeyFamily);
        Assert.Equal("ML-DSA-65", SetupKeySizeParser.ResolveAlgorithm(request.RootCa.Algorithm, request.RootCa.KeySize));
        Assert.Equal(0, SetupKeySizeParser.ParseToInt(request.RootCa.Algorithm, request.RootCa.KeySize));
        // Safe to apply twice: the endpoint checks, and setup checks again.
        PqcOnlySetup.PrepareSetupRequest(request);
        Assert.Equal(DefaultKeyFamily.PostQuantum, request.RootCa.DefaultKeyFamily);
    }

    [Fact]
    public void A_wizard_request_with_an_explicit_classical_default_key_family_is_refused()
    {
        var refusal = Refusal(() => PqcOnlySetup.PrepareSetupRequest(Request("""{"commonName":"Example Root CA","defaultKeyFamily":"Classical","keyAlgorithm":"ML-DSA-65"}""")));

        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal.Code);
        Assert.Equal("PQC Only is on, so the default key family must be PostQuantum, and rootCa.defaultKeyFamily is Classical.", refusal.Message);
        Assert.Equal("Leave rootCa.defaultKeyFamily out, or set it to PostQuantum; nothing was changed.", refusal.Remediation);
        Assert.Null(CodeOf(() => PqcOnlySetup.PrepareSetupRequest(Request("""{"commonName":"Example Root CA","defaultKeyFamily":"PostQuantum"}"""))));
    }

    [Theory]
    [InlineData("ECDSA", "384")]
    [InlineData("RSA", "4096")]
    [InlineData("Ed25519", null)]
    public void A_wizard_request_with_a_classical_root_key_is_refused(string algorithm, string? keySize)
    {
        var size = keySize == null ? "null" : $"\"{keySize}\"";
        var refusal = Refusal(() => PqcOnlySetup.PrepareSetupRequest(
            Request($$"""{"commonName":"Example Root CA","keyAlgorithm":"{{algorithm}}","keySize":{{size}}}""")));

        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refusal.Code);
        Assert.Equal($"PQC Only is on, so the root CA's key must be post-quantum, and rootCa.keyAlgorithm is {algorithm}.", refusal.Message);
        Assert.Contains("ML-DSA (ML-DSA-65 when left out), SLH-DSA or Composite ML-DSA", refusal.Remediation, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("ML-DSA", "87")]
    [InlineData("ML-DSA-65", null)]
    [InlineData("SLH-DSA", "192s")]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, null)]
    public void A_wizard_request_with_a_post_quantum_root_key_is_admitted(string algorithm, string? keySize)
    {
        var size = keySize == null ? "null" : $"\"{keySize}\"";
        Assert.Null(CodeOf(() => PqcOnlySetup.PrepareSetupRequest(
            Request($$"""{"commonName":"Example Root CA","keyAlgorithm":"{{algorithm}}","keySize":{{size}}}"""))));
    }

    [Theory]
    [InlineData("ECDSA", 256, null)]
    [InlineData("ECDSA", 384, null)]
    [InlineData("RSA", 2048, null)]
    [InlineData("ML-DSA-65", 65, null)]
    [InlineData("SLH-DSA-SHA2-128F", 128, null)]
    [InlineData("Ed25519", 256, ErrorCodes.PqcOnlyKeyNotPostQuantum)]
    [InlineData("RSA", 1024, ErrorCodes.PqcOnlyKeyNotPostQuantum)]
    public void The_console_key_is_admitted_inside_the_mode_or_as_its_exception_and_refused_otherwise(string algorithm, int size, string? expected)
    {
        // The wizard sends the Web TLS key as its Review page builds it: the qualified name, and the size as a number (256 for Ed25519).
        var request = Request("""{"commonName":"Example Root CA"}""", $$"""{"keyAlgorithm":"{{algorithm}}","keySize":{{size}}}""");

        Assert.Equal(expected, CodeOf(() => PqcOnlySetup.PrepareSetupRequest(request)));
        if (expected != null)
            Assert.Equal($"PQC Only is on, and the console certificate's key (webTlsCertificate.keyAlgorithm: {algorithm}) is neither post-quantum nor an RSA or ECDSA key, "
                + "the mode's one exception, so the mode would refuse to issue it.", Refusal(() => PqcOnlySetup.PrepareSetupRequest(request)).Message);
    }

    [Fact]
    public void Scep_and_msae_turned_on_are_refused()
    {
        var scep = Refusal(() => PqcOnlySetup.PrepareSetupRequest(Request("""{"commonName":"Example Root CA"}""", featuresJson: """{"enableScep":true}""")));
        var msae = Refusal(() => PqcOnlySetup.PrepareSetupRequest(Request("""{"commonName":"Example Root CA"}""", featuresJson: """{"enableMsae":true}""")));

        Assert.Equal(ErrorCodes.PqcOnlyProtocolUnavailable, scep.Code);
        Assert.Equal("PQC Only is on, and SCEP enrolls RSA keys only, so setup does not turn it on: features.enableScep is true.", scep.Message);
        Assert.Equal(ErrorCodes.PqcOnlyProtocolUnavailable, msae.Code);
        Assert.Equal("PQC Only is on, and Windows autoenrollment (MSAE) starts off in a PQC Only setup: features.enableMsae is true.", msae.Message);
        Assert.Null(CodeOf(() => PqcOnlySetup.PrepareSetupRequest(Request("""{"commonName":"Example Root CA"}""",
            featuresJson: """{"enableAcme":true,"enableEst":true,"enableCmp":true}"""))));
    }

    [Fact]
    public void Out_of_the_mode_a_wizard_request_is_not_touched()
    {
        var request = Request("""{"commonName":"Example Root CA"}""", """{"keyAlgorithm":"Ed25519","keySize":256}""", """{"enableScep":true,"enableMsae":true}""", pqcOnly: false);

        PqcOnlySetup.PrepareSetupRequest(request);

        Assert.False(request.PqcOnly);
        Assert.Equal(DefaultKeyFamily.Classical, request.RootCa.DefaultKeyFamily);
        Assert.Equal("ECDSA", request.RootCa.Algorithm);
        Assert.False(request.RootCa.DefaultKeyFamilyGiven);
    }

    // ---- bootstrap.yaml --------------------------------------------------------------------

    private YamlBootstrapLoader.BootstrapConfig Yaml(string ca, string httpsApi = "", string features = "")
    {
        Directory.CreateDirectory(_dir);
        var path = Path.Combine(_dir, $"bootstrap-{Guid.NewGuid():N}.yaml");
        File.WriteAllText(path, $"""
            CA:
              Subject:
                CN: "Example Root CA"
            {ca}
            HttpsApi:
              CN: "ca.lab.example"
            {httpsApi}
            Features:
              CRL: true
            {features}
            """);
        return YamlBootstrapLoader.Load(path);
    }

    [Fact]
    public void A_bootstrap_yaml_in_the_mode_that_names_no_key_gets_an_ml_dsa_65_root_and_the_post_quantum_default()
    {
        var config = Yaml("  PqcOnly: true");

        PqcOnlySetup.EnsureBootstrapAdmitted(config);

        Assert.True(config.CA.PqcOnly);
        Assert.Equal("ML-DSA-65", config.CA.Algorithm);
        Assert.Equal(0, config.CA.KeySize);
        Assert.Equal(DefaultKeyFamily.PostQuantum, config.CA.DefaultKeyFamily);
        Assert.False(config.CA.DefaultKeyFamilyGiven);
        Assert.Null(config.HttpsApi.KeyAlgorithm);
    }

    [Fact]
    public void A_bootstrap_yaml_in_the_mode_refuses_a_classical_default_a_classical_root_scep_and_msae()
    {
        var family = Refusal(() => PqcOnlySetup.EnsureBootstrapAdmitted(Yaml("  PqcOnly: true\n  DefaultKeyFamily: Classical")));
        var root = Refusal(() => PqcOnlySetup.EnsureBootstrapAdmitted(Yaml("  PqcOnly: true\n  Algorithm: ECDSA\n  KeySize: 384")));
        var scep = Refusal(() => PqcOnlySetup.EnsureBootstrapAdmitted(Yaml("  PqcOnly: true", features: "  SCEP: true")));
        var msae = Refusal(() => PqcOnlySetup.EnsureBootstrapAdmitted(Yaml("  PqcOnly: true", features: "  MSAE: true")));

        Assert.Equal("PQC Only is on, so the default key family must be PostQuantum, and bootstrap.yaml's CA.DefaultKeyFamily is Classical.", family.Message);
        Assert.Equal("PQC Only is on, so the root CA's key must be post-quantum, and bootstrap.yaml's CA.Algorithm is ECDSA.", root.Message);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, root.Code);
        Assert.Equal(ErrorCodes.PqcOnlyProtocolUnavailable, scep.Code);
        Assert.Equal(ErrorCodes.PqcOnlyProtocolUnavailable, msae.Code);
        Assert.Null(CodeOf(() => PqcOnlySetup.EnsureBootstrapAdmitted(Yaml("  PqcOnly: true\n  DefaultKeyFamily: PostQuantum\n  Algorithm: SLH-DSA-SHA2-128F"))));
        Assert.Null(CodeOf(() => PqcOnlySetup.EnsureBootstrapAdmitted(Yaml("  Algorithm: ECDSA\n  KeySize: 384", features: "  SCEP: true"))));
    }

    [Theory]
    [InlineData("ECDSA", null, null, null)]
    [InlineData("RSA", "3072", null, null)]
    [InlineData("ML-DSA-65", null, null, null)]
    [InlineData("Ed25519", null, ErrorCodes.RequestInvalid, ErrorCodes.RequestInvalid)]
    [InlineData("SLH-DSA-SHA2-128F", null, ErrorCodes.RequestInvalid, ErrorCodes.RequestInvalid)]
    public void The_console_key_of_a_bootstrap_yaml_is_one_the_console_certificate_may_have(string algorithm, string? size, string? outOfMode, string? inMode)
    {
        var httpsApi = $"  KeyAlgorithm: {algorithm}" + (size == null ? "" : $"\n  KeySize: {size}");
        var off = Yaml("  Algorithm: ECDSA\n  KeySize: 384", httpsApi);
        var on = Yaml("  PqcOnly: true", httpsApi);

        Assert.Equal(outOfMode, CodeOf(() => PqcOnlySetup.EnsureBootstrapWebTlsKeyUsable(off.HttpsApi)));
        Assert.Equal(inMode, CodeOf(() =>
        {
            PqcOnlySetup.EnsureBootstrapWebTlsKeyUsable(on.HttpsApi);
            PqcOnlySetup.EnsureBootstrapAdmitted(on);
        }));
        Assert.Equal(algorithm, on.HttpsApi.KeyAlgorithm);
        Assert.Equal(size == null ? algorithm switch { "ECDSA" => 256, "RSA" => 2048, _ => 0 } : int.Parse(size), PqcOnlySetup.WebTlsKeySize(algorithm, on.HttpsApi.KeySize));
    }

    [Fact]
    public void Both_shipped_bootstrap_yaml_examples_load_out_of_the_mode_and_document_the_key()
    {
        foreach (var relative in new[] { Path.Combine("config", "bootstrap.yaml.example"), Path.Combine("ModularCA.Bootstrap", "bootstrap.yaml.example") })
        {
            var path = Path.Combine(RepoRoot(), relative);
            var config = YamlBootstrapLoader.Load(path);
            Assert.False(config.CA.PqcOnly);
            Assert.Null(config.HttpsApi.KeyAlgorithm);
            var text = File.ReadAllText(path);
            Assert.Contains("# PqcOnly: true", text, StringComparison.Ordinal);
            Assert.Contains("# KeyAlgorithm: ECDSA", text, StringComparison.Ordinal);
        }
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    [Fact]
    public void The_mode_refuses_a_classical_issuing_ca_key_naming_the_field()
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() => PqcOnlySetup.EnsureIssuingCaKey("RSA", "issuingCa.keyAlgorithm"));
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refused.Code);
        Assert.Contains("issuingCa.keyAlgorithm is RSA", refused.Message);
        PqcOnlySetup.EnsureIssuingCaKey("ML-DSA-65", "issuingCa.keyAlgorithm");
        PqcOnlySetup.EnsureIssuingCaKey("MLDSA65-ECDSA-P384-SHA512", "issuingCa.keyAlgorithm");
    }

    [Fact]
    public void Both_setup_paths_seed_with_the_mode_s_lists_and_start_the_mode()
    {
        foreach (var file in new[] { "BootstrapModularCA.cs", "BootstrapService.cs" })
        {
            var text = File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.Bootstrap", file));
            Assert.Contains("SetupAlgorithmLists.For(", text, StringComparison.Ordinal);
            Assert.Contains("PqcOnlySetup.ApplyMode(dbContext, ", text, StringComparison.Ordinal);
            Assert.Contains("SeedInfrastructureCertProfiles(dbContext, lists)", text, StringComparison.Ordinal);
            // The standard profiles go to the CA that issues: the Issuing CA's signing profile, or the root's without one.
            Assert.Contains("SeedStandardCertProfiles(dbContext, leafSigningProfile, lists)", text, StringComparison.Ordinal);
            Assert.Contains("JsonSerializer.Serialize(lists.RootSigningKeys)", text, StringComparison.Ordinal);
            Assert.Contains("JsonSerializer.Serialize(lists.EndEntityKeys)", text, StringComparison.Ordinal);
            Assert.DoesNotContain("KeyAlgorithmPolicy.SeededKeyAlgorithms", text, StringComparison.Ordinal);
        }
    }

    // ---- What setup seeds ------------------------------------------------------------------

    private static readonly string[] RootCaIssuableUsages = ["Server Authentication", "Client Authentication", "Code Signing", "Email Protection", "Time Stamping", "OCSP Signer"];

    private static List<string> List(string? json) => JsonSerializer.Deserialize<List<string>>(json ?? "[]") ?? [];

    /// <summary>What setup seeds into a fresh database, by the calls both setup paths make, in their order.</summary>
    internal static (SigningProfileEntity RootSigning, CertificateAuthorityEntity Root) SeedLikeSetup(ModularCADbContext db, bool pqcOnly, DateTime since)
    {
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        var lists = SetupAlgorithmLists.For(pqcOnly);
        static string Json(IReadOnlyList<string> list) => JsonSerializer.Serialize(list);
        BootstrapProfileSeeder.CreateCertProfile(db, SystemCertProfiles.MainCa, "Default cert profile for self-signed CA certificates",
            ["Digital Signature", "Key Certificate Signing", "CRL Signing"], [], false, true, Json(lists.CaKeys), Json(lists.CaKeySizes), Json(lists.Signatures), "P5Y", "P25Y");
        BootstrapProfileSeeder.CreateSigningProfile(db, "Example Root CA Signing Profile", "Default signing profile for Example Root CA",
            null, Json(lists.RootSigningKeys), BootstrapProfileSeeder.SetupAllowedExtendedOidsJson(RootCaIssuableUsages, db));
        var signing = BootstrapProfileSeeder.GetSigningProfileFromDb(db, "Example Root CA Signing Profile");
        BootstrapProfileSeeder.CreateCertProfile(db, "Main Certificate Profile", "Default cert profile for non-CA certificates",
            ["Digital Signature", "Key Encipherment"], ["Server Authentication", "Client Authentication", "Email Protection"], false, false,
            Json(lists.EndEntityKeys), Json(lists.EndEntityKeySizes), Json(lists.EndEntitySignatures), "P47D", "P397D");
        var main = BootstrapProfileSeeder.GetCertProfileFromDb(db, "Main Certificate Profile");
        BootstrapProfileSeeder.SeedInfrastructureCertProfiles(db, lists);
        BootstrapProfileSeeder.SeedStandardCertProfiles(db, signing, lists);
        var root = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Example Root CA", Label = "example-root-ca", Type = "Root" };
        db.CertificateAuthorities.Add(root);
        db.SaveChanges();
        var requestProfiles = BootstrapProfileSeeder.SeedDefaultRequestProfiles(db, pqcOnly);
        if (pqcOnly)
            BootstrapProfileSeeder.SeedEncryptionProfiles(db, signing);
        BootstrapProfileSeeder.SeedProtocolConfigs(db, root, signing, main, requestProfiles, false, pqcOnly);
        BootstrapProfileSeeder.SeedSecurityPolicy(db);
        PqcOnlySetup.ApplyMode(db, pqcOnly, since);
        return (signing, root);
    }

    [Fact]
    public void In_the_mode_every_seeded_list_is_post_quantum_but_where_the_console_certificate_is_issued()
    {
        using var db = InMemoryDbContextFactory.Create();
        var since = new DateTime(2026, 12, 5, 9, 0, 0, DateTimeKind.Utc);
        var (signing, root) = SeedLikeSetup(db, pqcOnly: true, since);
        var caKeys = PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms);
        var signatures = PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededSignatureAlgorithms);

        // The design's lists: three ML-DSA sets, twelve SLH-DSA sets and six composites for a CA's own profiles and every signature list.
        Assert.Equal(21, caKeys.Count);
        Assert.Equal(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", .. KeyAlgorithmPolicy.SeededSlhDsaSets, .. KeyAlgorithmPolicy.ConsoleCompositeAlgorithms], caKeys);
        Assert.Equal(caKeys, signatures);
        foreach (var name in new[] { SystemCertProfiles.MainCa, SystemCertProfiles.Tsa, SystemCertProfiles.OcspResponder, SystemCertProfiles.CmpSigner })
        {
            var profile = db.CertProfiles.Single(p => p.Name == name);
            Assert.Equal(caKeys, List(profile.AllowedKeyAlgorithms));
            Assert.Empty(List(profile.AllowedKeySizes));
            Assert.Equal(signatures, List(profile.AllowedSignatureAlgorithms));
        }
        foreach (var name in StandardCertProfiles.All.Select(s => s.Name).Append("Main Certificate Profile"))
        {
            var profile = db.CertProfiles.Single(p => p.Name == name);
            Assert.Equal(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128F"], List(profile.AllowedKeyAlgorithms));
            Assert.Empty(List(profile.AllowedKeySizes));
            // A new install seeds an end-entity profile with the signatures its own keys make.
            Assert.Equal(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHA2-128F"], List(profile.AllowedSignatureAlgorithms));
        }

        // The two exceptions, both for the console certificate (D4): the Web TLS profile and the root's signing profile keep RSA and ECDSA.
        var webTls = db.CertProfiles.Single(p => p.Name == SystemCertProfiles.WebTls);
        Assert.Equal(["RSA", "ECDSA", .. caKeys], List(webTls.AllowedKeyAlgorithms));
        Assert.Equal(KeyAlgorithmPolicy.SeededKeySizes, List(webTls.AllowedKeySizes));
        Assert.Equal(["RSA", "ECDSA"], PqcOnlyPolicy.Classical(List(webTls.AllowedKeyAlgorithms)));
        Assert.All(PqcOnlyPolicy.Classical(List(webTls.AllowedSignatureAlgorithms)), s => Assert.Matches("^SHA(256|384|512)with(RSA|RSAandMGF1|ECDSA)$", s));
        Assert.Equal([.. caKeys, "ML-KEM-768", "ML-KEM-1024", "RSA", "ECDSA"], List(signing.AllowedAlgorithms));
        Assert.Equal(["RSA", "ECDSA"], PqcOnlyPolicy.Classical(List(signing.AllowedAlgorithms)));

        // Every other certificate profile setup made lists nothing classical.
        foreach (var profile in db.CertProfiles.Where(p => p.Name != SystemCertProfiles.WebTls).ToList())
        {
            Assert.Empty(PqcOnlyPolicy.Classical(List(profile.AllowedKeyAlgorithms)));
            Assert.Empty(PqcOnlyPolicy.Classical(List(profile.AllowedSignatureAlgorithms)));
        }

        // The encryption profiles, and no SCEP profile or protocol row; MSAE starts off; the instance is in the mode since setup began.
        var encryption = db.CertProfiles.Single(p => p.Name == "Encryption (ML-KEM)");
        Assert.False(encryption.IsCaProfile);
        Assert.Equal(["keyEncipherment"], List(encryption.KeyUsages));
        Assert.Equal(["1.3.6.1.5.5.7.3.4"], List(encryption.ExtendedKeyUsages));
        Assert.Equal(["ML-KEM-768", "ML-KEM-1024"], List(encryption.AllowedKeyAlgorithms));
        Assert.Equal("P1Y", encryption.ValidityPeriodMax);
        Assert.Single(db.AllowedCertProfileSigningProfiles, l => l.CertProfileId == encryption.Id && l.SigningProfileId == signing.Id);
        var encryptionRequests = db.RequestProfiles.Single(r => r.Name == "Encryption Key (ML-KEM)");
        Assert.Equal(encryption.Id, encryptionRequests.DefaultCertProfileId);
        // Each request under it waits for an approver other than the requester.
        Assert.True(encryptionRequests.RequireApproval);
        Assert.False(db.CaProtocolConfigs.Any(c => c.RequestProfileId == encryptionRequests.Id));
        Assert.False(db.RequestProfiles.Any(r => r.Name == "MDM Device (SCEP)"));
        Assert.Equal(["ACME", "CMP", "EST", "MSAE", "OCSP"], db.CaProtocolConfigs.Where(c => c.CaId == root.Id).Select(c => c.Protocol).OrderBy(p => p).ToList());
        Assert.False(db.CaProtocolConfigs.Single(c => c.CaId == root.Id && c.Protocol == "MSAE").IsEnabled);
        Assert.True(db.CaProtocolConfigs.Single(c => c.CaId == root.Id && c.Protocol == "ACME").IsEnabled);
        Assert.Equal(since, db.SecurityPolicies.Single().PqcOnlySince);
    }

    [Fact]
    public void Out_of_the_mode_setup_seeds_what_it_always_did()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (signing, root) = SeedLikeSetup(db, pqcOnly: false, DateTime.UtcNow);

        Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms, List(signing.AllowedAlgorithms));
        foreach (var name in new[] { SystemCertProfiles.MainCa, SystemCertProfiles.Tsa, SystemCertProfiles.OcspResponder, SystemCertProfiles.CmpSigner, SystemCertProfiles.WebTls })
        {
            var profile = db.CertProfiles.Single(p => p.Name == name);
            Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms, List(profile.AllowedKeyAlgorithms));
            Assert.Equal(KeyAlgorithmPolicy.SeededKeySizes, List(profile.AllowedKeySizes));
            Assert.Equal(KeyAlgorithmPolicy.SeededSignatureAlgorithms, List(profile.AllowedSignatureAlgorithms));
        }
        foreach (var name in StandardCertProfiles.All.Select(s => s.Name).Append("Main Certificate Profile"))
            Assert.Equal(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms, List(db.CertProfiles.Single(p => p.Name == name).AllowedKeyAlgorithms));
        Assert.False(db.CertProfiles.Any(p => p.Name == "Encryption (ML-KEM)"));
        Assert.False(db.RequestProfiles.Any(r => r.Name == "Encryption Key (ML-KEM)"));
        Assert.Single(db.RequestProfiles, r => r.Name == "MDM Device (SCEP)");
        Assert.Equal(["ACME", "CMP", "EST", "MSAE", "OCSP", "SCEP"], db.CaProtocolConfigs.Where(c => c.CaId == root.Id).Select(c => c.Protocol).OrderBy(p => p).ToList());
        Assert.True(db.CaProtocolConfigs.Single(c => c.CaId == root.Id && c.Protocol == "MSAE").IsEnabled);
        Assert.Null(db.SecurityPolicies.Single().PqcOnlySince);
    }
}
