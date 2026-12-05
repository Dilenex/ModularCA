using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Bootstrap;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Settings;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The instance's default key family (roadmap Q1.4): one setting, classical unless it is set,
/// that decides which key is assumed where none is named. Each place it changes is here, and so
/// is each place it must leave alone.
/// </summary>
public class DefaultKeyFamilyTests
{
    private static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);

    [Fact]
    public void The_setting_is_instance_wide_live_stored_in_the_database_and_classical_until_set()
    {
        var definition = SettingsCatalog.Find("CertPolicy_DefaultKeyFamily");
        Assert.NotNull(definition);
        Assert.Equal(("CertPolicy.DefaultKeyFamily", "CertPolicy", typeof(DefaultKeyFamily), SettingClass.InstanceWide, SettingReload.Live, SettingSecretKind.None),
            (definition.Path, definition.Section, definition.ValueType, definition.Class, definition.Reload, definition.Secret));
        Assert.True(definition.StoredInDatabase);
        Assert.False(definition.AllowsNull);

        var config = new SystemConfig();
        Assert.Equal(DefaultKeyFamily.Classical, config.CertPolicy.DefaultKeyFamily);
        Assert.Equal("\"Classical\"", SettingsCatalog.Read(config, definition)!.ToJsonString());

        Assert.Null(SettingsCatalog.Problem(definition, JsonValue.Create("PostQuantum")));
        Assert.NotNull(SettingsCatalog.Problem(definition, JsonValue.Create("Quantum")));
        Assert.NotNull(SettingsCatalog.Problem(definition, null));
        SettingsCatalog.Apply(config, definition, JsonValue.Create("PostQuantum"));
        Assert.Equal(DefaultKeyFamily.PostQuantum, config.CertPolicy.DefaultKeyFamily);
        Assert.Equal("\"PostQuantum\"", SettingsCatalog.CanonicalJson(definition, JsonValue.Create("PostQuantum")));
        Assert.Equal(["Classical", "PostQuantum"], Enum.GetNames<DefaultKeyFamily>());
    }

    [Fact]
    public void The_defaults_are_the_ones_each_place_had_and_ml_dsa_65_once_post_quantum()
    {
        Assert.Equal(("ECDSA", 384), KeyFamilyDefaults.NewCaKey(DefaultKeyFamily.Classical));
        Assert.Equal(("ML-DSA-65", 0), KeyFamilyDefaults.NewCaKey(DefaultKeyFamily.PostQuantum));
        Assert.Equal(("RSA", 4096), KeyFamilyDefaults.BootstrapRootKey(DefaultKeyFamily.Classical));
        Assert.Equal(("ML-DSA-65", 0), KeyFamilyDefaults.BootstrapRootKey(DefaultKeyFamily.PostQuantum));
        Assert.Equal(("ECDSA", "384"), KeyFamilyDefaults.SetupRootKey(DefaultKeyFamily.Classical));
        Assert.Equal(("ML-DSA-65", (string?)null), KeyFamilyDefaults.SetupRootKey(DefaultKeyFamily.PostQuantum));

        // The post-quantum default is a key a new CA may have, with every seeded profile list naming it.
        Assert.True(KeyAlgorithmPolicy.IsAllowed(KeyFamilyDefaults.PostQuantumAlgorithm, 0));
        Assert.Null(CaKeyPolicy.RefusalForNewCa(KeyFamilyDefaults.PostQuantumAlgorithm, 0));
        Assert.Contains(KeyFamilyDefaults.PostQuantumAlgorithm, KeyAlgorithmPolicy.SeededKeyAlgorithms);
        Assert.Contains(KeyFamilyDefaults.PostQuantumAlgorithm, KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms);
        Assert.Contains(KeyFamilyDefaults.PostQuantumAlgorithm, KeyAlgorithmPolicy.SeededSignatureAlgorithms);
    }

    // ---- A new CA whose request names no key: DefaultKeyFamilyEndpointTests, through the API ----

    /// <summary>What a ceremony stores names the key, so its approvers see it and execution reads it back whatever the default has become.</summary>
    [Theory]
    [InlineData(DefaultKeyFamily.Classical, "ECDSA", 384)]
    [InlineData(DefaultKeyFamily.PostQuantum, "ML-DSA-65", 0)]
    public void Ceremony_parameters_that_name_no_key_get_the_default_once_and_store_it(DefaultKeyFamily family, string algorithm, int keySize)
    {
        var ceremony = JsonSerializer.Deserialize<KeyCeremonyParameters>("""{"subjectCN":"Root","scope":"instance"}""", Web)!;
        Assert.Equal(("ECDSA", 384), (ceremony.KeyAlgorithm, ceremony.KeySize));

        ceremony.UseDefaultKeyWhenNoneNamed(family);
        Assert.Equal((algorithm, keySize), (ceremony.KeyAlgorithm, ceremony.KeySize));

        var stored = JsonSerializer.Serialize(ceremony);
        Assert.Contains($"\"KeyAlgorithm\":\"{algorithm}\"", stored);
        var read = CeremonyParametersJson.Read<KeyCeremonyParameters>(stored)!;
        read.UseDefaultKeyWhenNoneNamed(family == DefaultKeyFamily.Classical ? DefaultKeyFamily.PostQuantum : DefaultKeyFamily.Classical);
        Assert.Equal((algorithm, keySize), (read.KeyAlgorithm, read.KeySize));

        // Parameters that name a key keep it under either default.
        foreach (var named in new[] { new KeyCeremonyParameters { KeyAlgorithm = "RSA", KeySize = 4096 }, new KeyCeremonyParameters { KeyAlgorithm = "ECDSA" } })
        {
            var before = (named.KeyAlgorithm, named.KeySize);
            named.UseDefaultKeyWhenNoneNamed(DefaultKeyFamily.PostQuantum);
            Assert.Equal(before, (named.KeyAlgorithm, named.KeySize));
        }
    }

    // ---- Setup ----

    [Fact]
    public void A_setup_request_carries_the_default_and_takes_its_root_key_from_it_only_when_it_names_none()
    {
        var plain = JsonSerializer.Deserialize<SetupRootCa>("""{"commonName":"Root"}""", Web)!;
        Assert.Equal((DefaultKeyFamily.Classical, "ECDSA", "384"), (plain.DefaultKeyFamily, plain.Algorithm, plain.KeySize));
        Assert.Equal(("ECDSA", "384"), (new SetupRootCa().Algorithm, new SetupRootCa().KeySize));

        // Read without the API's global enum converter, as a host that has none would.
        var postQuantum = JsonSerializer.Deserialize<SetupRootCa>("""{"commonName":"Root","defaultKeyFamily":"PostQuantum"}""", Web)!;
        Assert.Equal((DefaultKeyFamily.PostQuantum, "ML-DSA-65", (string?)null), (postQuantum.DefaultKeyFamily, postQuantum.Algorithm, postQuantum.KeySize));
        Assert.Equal("ML-DSA-65", SetupKeySizeParser.ResolveAlgorithm(postQuantum.Algorithm, postQuantum.KeySize));
        Assert.Equal(0, SetupKeySizeParser.ParseToInt(postQuantum.Algorithm, postQuantum.KeySize));
        Assert.Contains("\"defaultKeyFamily\":\"PostQuantum\"", JsonSerializer.Serialize(postQuantum, Web));

        // The wizard names the root key it shows, and that is the key made: the default does not override it.
        var named = JsonSerializer.Deserialize<SetupRootCa>("""{"commonName":"Root","defaultKeyFamily":"PostQuantum","keyAlgorithm":"ECDSA","keySize":"384"}""", Web)!;
        Assert.Equal((DefaultKeyFamily.PostQuantum, "ECDSA", "384"), (named.DefaultKeyFamily, named.Algorithm, named.KeySize));
        var wizard = JsonSerializer.Deserialize<SetupRootCa>("""{"commonName":"Root","defaultKeyFamily":"PostQuantum","keyAlgorithm":"ML-DSA-65","keySize":"65"}""", Web)!;
        Assert.Equal("ML-DSA-65", SetupKeySizeParser.ResolveAlgorithm(wizard.Algorithm, wizard.KeySize));

        Assert.ThrowsAny<JsonException>(() => JsonSerializer.Deserialize<SetupRootCa>("""{"defaultKeyFamily":"Quantum"}""", Web));
    }

    private static YamlBootstrapLoader.BootstrapConfig Bootstrap(string caSection)
    {
        var path = Path.Combine(Path.GetTempPath(), $"bootstrap-{Guid.NewGuid():N}.yaml");
        File.WriteAllText(path, "CA:\n  Subject:\n    CN: \"Test Root\"\n" + caSection);
        try
        {
            return YamlBootstrapLoader.Load(path);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Theory]
    [InlineData("", DefaultKeyFamily.Classical, "RSA", 4096)]
    [InlineData("  DefaultKeyFamily: Classical\n", DefaultKeyFamily.Classical, "RSA", 4096)]
    [InlineData("  DefaultKeyFamily: PostQuantum\n", DefaultKeyFamily.PostQuantum, "ML-DSA-65", 0)]
    [InlineData("  DefaultKeyFamily: PostQuantum\n  Algorithm: ECDSA\n  KeySize: 384\n", DefaultKeyFamily.PostQuantum, "ECDSA", 384)]
    [InlineData("  Algorithm: ECDSA\n  KeySize: 384\n  DefaultKeyFamily: PostQuantum\n", DefaultKeyFamily.PostQuantum, "ECDSA", 384)]
    [InlineData("  Algorithm: ECDSA\n", DefaultKeyFamily.Classical, "ECDSA", 4096)]
    [InlineData("  KeySize: 3072\n", DefaultKeyFamily.Classical, "RSA", 3072)]
    public void Bootstrap_yaml_takes_the_default_and_its_root_key_from_it_only_when_it_names_no_algorithm(
        string caSection, DefaultKeyFamily family, string algorithm, int keySize)
    {
        var ca = Bootstrap(caSection).CA;

        Assert.Equal((family, algorithm, keySize), (ca.DefaultKeyFamily, ca.Algorithm, ca.KeySize));
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>The shipped example keeps the classical default and its ECDSA P-384 root, and says what the other value does.</summary>
    [Theory]
    [InlineData("config/bootstrap.yaml.example")]
    [InlineData("ModularCA.Bootstrap/bootstrap.yaml.example")]
    public void The_example_file_ships_with_the_classical_default(string file)
    {
        var path = Path.Combine(RepoRoot(), file);
        var ca = YamlBootstrapLoader.Load(path).CA;
        Assert.Equal((DefaultKeyFamily.Classical, "ECDSA", 384), (ca.DefaultKeyFamily, ca.Algorithm, ca.KeySize));

        var text = File.ReadAllText(path);
        Assert.Contains("DefaultKeyFamily: Classical", text);
        Assert.Contains("PostQuantum (ML-DSA-65)", text);
        Assert.Contains("few browsers can open the console", text);
        Assert.DoesNotContain("no browser", text);
    }

    [Theory]
    [InlineData(DefaultKeyFamily.Classical)]
    [InlineData(DefaultKeyFamily.PostQuantum)]
    public void Setup_writes_the_default_to_the_configuration_the_first_start_moves_to_the_settings_store(DefaultKeyFamily family)
    {
        var directory = Directory.CreateTempSubdirectory("mca-default-key-family-").FullName;
        try
        {
            var databases = new YamlSetupDatabaseLoader.SetupDatabaseConfig
            {
                SqlApp = new() { Database = "modularca-app", Username = "modularca_app" },
                SqlAudit = new() { Database = "modularca-audit", Username = "modularca_audit" },
            };
            var bootstrap = new YamlBootstrapLoader.BootstrapConfig { CA = new() { DefaultKeyFamily = family } };

            BootstrapDatabaseSetup.WriteConfigFile(directory, databases.SqlRoot, databases, bootstrap, "app-password", "audit-password",
                pfxPassword: "", httpsPort: 8443, publicDomain: "ca.example.test");

            var warnings = new List<string>();
            var written = YamlConfigLoader.Load(Path.Combine(directory, "config.yaml"), warnings.Add);
            Assert.DoesNotContain(warnings, w => w.Contains("CertPolicy", StringComparison.Ordinal));
            Assert.Equal(family, written.CertPolicy.DefaultKeyFamily);
            // Nothing else of the certificate policy is written: the rest keeps its defaults.
            Assert.Equal(new CertPolicyConfig().ForbiddenAlgorithms, written.CertPolicy.ForbiddenAlgorithms);
            Assert.True(written.CertPolicy.Enabled);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    // ---- A key the server generates for a certificate ----

    private static readonly IssuanceValidationService Validation = new(null!, NullLogger<IssuanceValidationService>.Instance);

    private static ServerKeyOptions Options(string allowedKeyAlgorithms)
    {
        var stored = new CertProfileEntity { Name = "profile", AllowedKeyAlgorithms = allowedKeyAlgorithms, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]" };
        var effective = new EffectiveCertProfile
        {
            Name = "profile", AllowedKeyAlgorithms = allowedKeyAlgorithms, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]",
        };
        return ServerKeyOptionsResolver.Resolve(new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" }, stored, effective, Validation);
    }

    [Fact]
    public void The_preferred_key_is_ml_dsa_65_where_the_profile_allows_it_and_the_profile_s_first_key_where_it_does_not()
    {
        var seeded = Options(JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms)).Options;
        var first = seeded[0];
        Assert.Equal(("RSA", "2048"), (first.Algorithm, first.KeySize));
        Assert.Equal(first, ServerKeyOptionsResolver.PreferredOf(seeded, DefaultKeyFamily.Classical));
        Assert.Equal("ML-DSA-65", ServerKeyOptionsResolver.PreferredOf(seeded, DefaultKeyFamily.PostQuantum)!.Algorithm);

        // A profile that does not allow ML-DSA-65 keeps its own first key: the default never overrides a profile.
        var classicalOnly = Options("[\"ECDSA\",\"Ed25519\"]").Options;
        Assert.DoesNotContain(classicalOnly, o => o.Algorithm == "ML-DSA-65");
        Assert.Equal(("ECDSA", "P-256"), (classicalOnly[0].Algorithm, classicalOnly[0].KeySize));
        Assert.Equal(classicalOnly[0], ServerKeyOptionsResolver.PreferredOf(classicalOnly, DefaultKeyFamily.PostQuantum));
        Assert.Equal(classicalOnly[0], ServerKeyOptionsResolver.PreferredOf(classicalOnly, DefaultKeyFamily.Classical));

        // Another post-quantum key is not a stand-in for the default: with ML-DSA-87 alone allowed, the first key stays first.
        var otherLevel = Options("[\"RSA\",\"ML-DSA-87\"]").Options;
        Assert.Equal("RSA", ServerKeyOptionsResolver.PreferredOf(otherLevel, DefaultKeyFamily.PostQuantum)!.Algorithm);

        Assert.Null(ServerKeyOptionsResolver.PreferredOf([], DefaultKeyFamily.PostQuantum));
        // The accepted keys themselves, and their order, do not depend on the default.
        Assert.Equal(seeded, Options(JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms)).Options);
    }

    /// <summary>
    /// A request form is offered an SLH-DSA set beyond SLH-DSA-SHA2-128F exactly when the
    /// certificate profile lists it, as a composite is: all twelve can be generated.
    /// </summary>
    [Fact]
    public void A_profile_that_lists_another_slh_dsa_set_is_offered_it_for_a_generated_key()
    {
        var seeded = Options(JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms));
        Assert.Equal(["SLH-DSA-SHA2-128F"], seeded.Options.Where(o => o.Algorithm.StartsWith("SLH-DSA", StringComparison.Ordinal)).Select(o => o.Algorithm));
        Assert.DoesNotContain(seeded.Refused, r => r.Algorithm.StartsWith("SLH-DSA", StringComparison.Ordinal));

        var all = Options(JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms));
        Assert.Equal(KeyAlgorithmPolicy.SeededSlhDsaSets, all.Options.Where(o => o.Algorithm.StartsWith("SLH-DSA", StringComparison.Ordinal)).Select(o => o.Algorithm));
        Assert.All(all.Options.Where(o => o.Algorithm.StartsWith("SLH-DSA", StringComparison.Ordinal)), o =>
        {
            Assert.Null(o.KeySize);
            Assert.Equal(o.Algorithm, o.SignatureAlgorithm);
        });

        var two = Options("[\"ECDSA\",\"SLH-DSA-SHAKE-192F\",\"SLH-DSA-SHA2-256S\"]");
        Assert.Equal(["SLH-DSA-SHA2-256S", "SLH-DSA-SHAKE-192F"], two.Options.Where(o => o.Algorithm.StartsWith("SLH-DSA", StringComparison.Ordinal)).Select(o => o.Algorithm));
    }

    // ---- What the default does not touch ----

    [Fact]
    public void The_default_leaves_the_web_tls_certificate_the_seeded_lists_and_the_helper_key_rule_alone()
    {
        // The console's own certificate defaults to ECDSA whatever the default key family: ML-DSA-65 is
        // a key an administrator may choose for it, not one the default gives it, and its rule names no default key family.
        Assert.Equal(("ECDSA", 256), (new SetupWebTlsCertificate().KeyAlgorithm, new SetupWebTlsCertificate().KeySize));
        Assert.Equal((ModularCA.Core.Services.SchedulerJobs.TlsRenewalJob.DefaultKeyAlgorithm, ModularCA.Core.Services.SchedulerJobs.TlsRenewalJob.DefaultKeySize), ("ECDSA", 256));
        Assert.False(WebTlsKeyPolicy.IsClassical(KeyFamilyDefaults.PostQuantumAlgorithm, 0));
        Assert.True(WebTlsKeyPolicy.IsAllowed(KeyFamilyDefaults.PostQuantumAlgorithm, 0));
        Assert.True(WebTlsKeyPolicy.IsPostQuantum(KeyFamilyDefaults.PostQuantumAlgorithm));
        Assert.True(WebTlsKeyPolicy.IsAllowed("ECDSA", 256));
        Assert.DoesNotContain("DefaultKeyFamily", File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.Core", "Services", "WebTlsKeyPolicy.cs")));

        // The seeded lists are static: no default is asked when a profile is seeded.
        foreach (var file in new[] { "BootstrapProfileSeeder.cs", "BootstrapCertCreator.cs" })
            Assert.DoesNotContain("DefaultKeyFamily", File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.Bootstrap", file)));
        Assert.DoesNotContain("DefaultKeyFamily", File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.Shared", "Utils", "KeyAlgorithmPolicy.cs")));

        // A CA's helper keys follow the CA's key, not the default, and SSH has no part in it.
        Assert.DoesNotContain("DefaultKeyFamily", File.ReadAllText(Path.Combine(RepoRoot(), "ModularCA.Core", "Services", "CaCreationService.cs")));
        foreach (var file in Directory.EnumerateFiles(Path.Combine(RepoRoot(), "ModularCA.Ssh"), "*.cs", SearchOption.AllDirectories))
        {
            if (!file.Contains($"{Path.DirectorySeparatorChar}obj{Path.DirectorySeparatorChar}") && !file.Contains($"{Path.DirectorySeparatorChar}bin{Path.DirectorySeparatorChar}"))
                Assert.DoesNotContain("DefaultKeyFamily", File.ReadAllText(file));
        }
    }
}

/// <summary>
/// Finding F6 of the post-quantum roadmap: an ML-DSA or SLH-DSA CA gives its OCSP responder and
/// its timestamp signer a key of its own parameter set. It used to be ML-DSA-65 under every
/// ML-DSA CA and SLH-DSA-SHA2-128F under every SLH-DSA CA, whatever the CA's level.
/// </summary>
public class InfrastructureKeyLevelTests
{
    public static TheoryData<string> FastSets() =>
        ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87", .. KeyAlgorithmPolicy.SeededSlhDsaSets.Where(s => s.EndsWith('F'))];

    public static TheoryData<string> SmallSets() => [.. KeyAlgorithmPolicy.SeededSlhDsaSets.Where(s => s.EndsWith('S'))];

    private static void The_helper_key_is_of_the_ca_s_own_set(string algorithm)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(algorithm, 0);
        foreach (var key in new[] { keys.Public, keys.Private })
        {
            Assert.Equal(algorithm, CaCreationService.PostQuantumInfrastructureKeyAlgorithm(key));
            Assert.Null(CaCreationService.CompositeInfrastructureKeyAlgorithm(key));
        }
        var helper = BootstrapCertCreator.GenerateInfrastructureKeyPair(keys.Public).Public;
        Assert.Equal(algorithm, KeyAlgorithmPolicy.DetectKeyAlgorithm(helper));
    }

    [Theory]
    [MemberData(nameof(FastSets))]
    public void A_post_quantum_ca_s_helper_key_is_of_its_own_set(string algorithm) => The_helper_key_is_of_the_ca_s_own_set(algorithm);

    /// <summary>The "S" sets take seconds per key, so these are out of the fast tier.</summary>
    [Theory]
    [Trait(TestTier.Name, TestTier.Slow)]
    [MemberData(nameof(SmallSets))]
    public void An_slh_dsa_small_set_ca_s_helper_key_is_of_its_own_set(string algorithm) => The_helper_key_is_of_the_ca_s_own_set(algorithm);

    [Fact]
    public void The_two_theories_cover_all_fifteen_sets_and_a_classical_ca_has_no_post_quantum_helper()
    {
        Assert.Equal(9, FastSets().Cast<object>().Count());
        Assert.Equal(6, SmallSets().Cast<object>().Count());

        foreach (var (algorithm, size) in new[] { ("RSA", "3072"), ("ECDSA", "P-384"), ("Ed25519", "") })
            Assert.Null(CaCreationService.PostQuantumInfrastructureKeyAlgorithm(KeyAlgorithmPolicy.GenerateKeyPair(algorithm, size).Public));
        // Under a composite it is ML-DSA of the composite's level, as before.
        var composite = KeyAlgorithmPolicy.GenerateKeyPair("MLDSA87-ECDSA-P384-SHA512", 0).Public;
        Assert.Equal("ML-DSA-87", CaCreationService.PostQuantumInfrastructureKeyAlgorithm(composite));
        Assert.Equal("ML-DSA-87", CaCreationService.CompositeInfrastructureKeyAlgorithm(composite));
    }

    /// <summary>Through CA creation: the certificates an ML-DSA-44 and an ML-DSA-87 CA issue to themselves carry keys of those levels.</summary>
    [Theory]
    [InlineData("ML-DSA-44")]
    [InlineData("ML-DSA-87")]
    public async Task An_ml_dsa_ca_of_another_level_issues_its_helper_certificates_at_that_level(string algorithm)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.Creation.CreateRootAsync($"Root {algorithm}", "Acme", null, null, null, "US", algorithm, 0, 5, null, w.SpaceId);
        var rootCertificate = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId).Pem);

        Assert.Equal(algorithm, CaCreationService.InfrastructureKeyFor(rootCertificate));
        Assert.NotNull(root.OcspResponderCertificateId);
        Assert.NotNull(root.TsaCertificateId);
        foreach (var id in new[] { root.OcspResponderCertificateId, root.TsaCertificateId })
        {
            var helper = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == id).Pem);
            Assert.Equal(algorithm, Assert.IsType<MLDsaPublicKeyParameters>(helper.GetPublicKey()).Parameters.Name, ignoreCase: true);
            helper.Verify(rootCertificate.GetPublicKey());
        }
    }

    /// <summary>
    /// What the fix costs an install whose infrastructure certificate profiles predate a set: a
    /// profile is never rewritten, so one that lists SLH-DSA-SHA2-128F alone used to serve every
    /// SLH-DSA CA (each got a 128F helper key) and now refuses the helper key of a CA with another
    /// set. The refusal names the algorithm. Creation runs in a database transaction, which the
    /// in-memory database of this test does not have, so that the rows are rolled back is not
    /// shown here.
    /// </summary>
    [Fact]
    public async Task An_infrastructure_profile_that_does_not_list_the_ca_s_set_refuses_the_helper_key_and_fails_the_creation()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        foreach (var profile in w.Db.CertProfiles.Where(p => p.Name == "TSA Certificate Profile" || p.Name == "OCSP Responder Certificate Profile"))
            profile.AllowedKeyAlgorithms = "[\"RSA\",\"ECDSA\",\"Ed25519\",\"Ed448\",\"ML-DSA-44\",\"ML-DSA-65\",\"ML-DSA-87\",\"SLH-DSA-SHA2-128F\"]";
        w.Db.SaveChanges();

        var refused = await Assert.ThrowsAnyAsync<Exception>(() =>
            w.Creation.CreateRootAsync("Root 192F", "Acme", null, null, null, "US", "SLH-DSA-SHA2-192F", 0, 5, null, w.SpaceId));

        Assert.Contains("SLH-DSA-SHA2-192F", refused.Message, StringComparison.OrdinalIgnoreCase);

        // The set the old profiles list is made as before.
        var listed = await w.Creation.CreateRootAsync("Root 128F", "Acme", null, null, null, "US", "SLH-DSA-SHA2-128F", 0, 5, null, w.SpaceId);
        Assert.NotNull(listed.OcspResponderCertificateId);
    }
}
