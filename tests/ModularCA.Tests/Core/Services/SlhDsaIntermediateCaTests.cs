using System.Text.Json;
using System.Text.RegularExpressions;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// An intermediate CA with each of the six SLH-DSA SHA2 sets is created under a root through
/// <see cref="CaCreationService"/>. The intermediate's key is the subject key of a certificate its
/// parent signs, so it is checked against the parent's signing profile (<c>AllowedAlgorithms</c>)
/// and the CA certificate profile (<c>AllowedKeyAlgorithms</c>, <c>AllowedSignatureAlgorithms</c>).
/// Both used to be seeded with SLH-DSA-SHA2-128F alone, so a root could hold any set and an
/// intermediate only that one.
/// </summary>
public sealed class SlhDsaIntermediateCaTests
{
    /// <summary>A world whose CA certificate profile carries the seeded lists, as bootstrap writes it.</summary>
    private static NameConstraintIssuanceTests.IssuanceWorld SeededWorld()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var caProfile = w.Db.CertProfiles.Single(p => p.Name == "Main CA Certificate Profile");
        caProfile.AllowedKeyAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms);
        caProfile.AllowedKeySizes = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes);
        caProfile.AllowedSignatureAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms);
        w.Db.SaveChanges();
        return w;
    }

    private static async Task An_intermediate_is_created_with(string set)
    {
        var w = SeededWorld();
        var root = await w.Creation.CreateRootAsync("Slh Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId);
        var rootRow = w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId);

        var issuing = await w.Creation.CreateIntermediateAsync(
            root, rootRow, $"Slh Issuing {set}", "Acme", null, null, null, "US", set, 0, 2, null, w.SpaceId);

        var issued = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == issuing.CertificateId).Pem);
        var key = Assert.IsType<SlhDsaPublicKeyParameters>(issued.GetPublicKey());
        Assert.Equal(set, key.Parameters.Name, ignoreCase: true);
        issued.Verify(CertificateUtil.ParseFromPem(rootRow.Pem).GetPublicKey());

        // The new CA's own signing profile is seeded with the six as well.
        var seeded = JsonSerializer.Deserialize<List<string>>(
            w.Db.SigningProfiles.Single(p => p.IssuerId == issuing.CertificateId).AllowedAlgorithms)!;
        Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms, seeded);
    }

    [Theory]
    [InlineData("SLH-DSA-SHA2-128F")]
    [InlineData("SLH-DSA-SHA2-192F")]
    [InlineData("SLH-DSA-SHA2-256F")]
    public Task An_intermediate_with_a_fast_set_is_created_under_a_root(string set) => An_intermediate_is_created_with(set);

    /// <summary>The "S" sets take seconds per key and per signature, so these are out of the fast tier.</summary>
    [Theory]
    [Trait(TestTier.Name, TestTier.Slow)]
    [InlineData("SLH-DSA-SHA2-128S")]
    [InlineData("SLH-DSA-SHA2-192S")]
    [InlineData("SLH-DSA-SHA2-256S")]
    public Task An_intermediate_with_a_small_set_is_created_under_a_root(string set) => An_intermediate_is_created_with(set);

    [Fact]
    public void The_tests_above_cover_every_seeded_set()
    {
        var covered = new[] { nameof(An_intermediate_with_a_fast_set_is_created_under_a_root), nameof(An_intermediate_with_a_small_set_is_created_under_a_root) }
            .SelectMany(m => typeof(SlhDsaIntermediateCaTests).GetMethod(m)!.GetCustomAttributesData())
            .Where(a => a.AttributeType == typeof(InlineDataAttribute))
            .SelectMany(a => ((IEnumerable<System.Reflection.CustomAttributeTypedArgument>)a.ConstructorArguments[0].Value!).Select(v => (string)v.Value!))
            .Order().ToList();

        Assert.Equal(KeyAlgorithmPolicy.SeededSlhDsaSets.Order().ToList(), covered);
    }

    /// <summary>
    /// What the seeded list governs: the subject keys a CA may sign, not the key the CA holds. A
    /// root is created with a SHAKE set, which no profile is seeded with; an intermediate with
    /// that set is refused under it, by the root's signing profile.
    /// </summary>
    [Fact]
    public async Task The_signing_profile_list_limits_the_keys_a_ca_signs_and_not_the_key_it_holds()
    {
        var w = SeededWorld();
        var root = await w.Creation.CreateRootAsync("Shake Root", "Acme", null, null, null, "US", "SLH-DSA-SHAKE-128F", 0, 5, null, w.SpaceId);
        var rootRow = w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId);
        Assert.Equal("SLH-DSA-SHAKE-128F",
            Assert.IsType<SlhDsaPublicKeyParameters>(CertificateUtil.ParseFromPem(rootRow.Pem).GetPublicKey()).Parameters.Name, ignoreCase: true);

        var refused = await Assert.ThrowsAnyAsync<Exception>(() => w.Creation.CreateIntermediateAsync(
            root, rootRow, "Shake Issuing", "Acme", null, null, null, "US", "SLH-DSA-SHAKE-128F", 0, 2, null, w.SpaceId));

        Assert.Contains("SLH-DSA-SHAKE-128F", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(w.Db.CertificateAuthorities.Select(c => c.Name).ToList(), name => name == "Shake Issuing");
    }

    /// <summary>
    /// A profile that already exists is not rewritten: under a parent whose signing profile still
    /// holds the list an earlier version seeded, an intermediate with another set is refused.
    /// </summary>
    [Fact]
    public async Task A_parent_whose_signing_profile_predates_the_six_still_refuses_the_other_sets()
    {
        var w = SeededWorld();
        var root = await w.Creation.CreateRootAsync("Old Root", "Acme", null, null, null, "US", "ECDSA", 384, 5, null, w.SpaceId);
        var rootRow = w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId);
        var profile = w.Db.SigningProfiles.Single(p => p.IssuerId == root.CertificateId);
        profile.AllowedAlgorithms = "[\"RSA\",\"ECDSA\",\"Ed25519\",\"Ed448\",\"ML-DSA-44\",\"ML-DSA-65\",\"ML-DSA-87\",\"SLH-DSA-SHA2-128F\"]";
        w.Db.SaveChanges();

        var refused = await Assert.ThrowsAnyAsync<Exception>(() => w.Creation.CreateIntermediateAsync(
            root, rootRow, "Old Issuing", "Acme", null, null, null, "US", "SLH-DSA-SHA2-192F", 0, 2, null, w.SpaceId));

        Assert.Contains("SLH-DSA-SHA2-192F", refused.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("signing profile", refused.Message, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// The SLH-DSA sets are one list on the server (<see cref="KeyAlgorithmPolicy.SeededSlhDsaSets"/>)
/// and one in the front ends (<c>shared/common/src/slhDsa.ts</c>), and the two are equal. The
/// console's CA form, the profile editor's catalog and the setup wizard take theirs from the
/// shared module instead of spelling the sets out.
/// </summary>
public sealed class SlhDsaSetListTests
{
    private static string RepoFile(params string[] parts)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        var path = Path.Combine([dir!.FullName, .. parts]);
        Assert.True(File.Exists(path), $"expected source file at {path}");
        return File.ReadAllText(path);
    }

    /// <summary>The sets the shared front-end module lists, in its order.</summary>
    internal static List<string> SharedFrontEndSets()
    {
        var source = RepoFile("shared", "common", "src", "slhDsa.ts");
        var declaration = Regex.Match(source, @"export const SLH_DSA_SHA2_SETS = \[(?<body>[^\]]*)\]");
        Assert.True(declaration.Success, "SLH_DSA_SHA2_SETS was renamed and this guard went blind");
        return Regex.Matches(declaration.Groups["body"].Value, "'([^']+)'").Select(m => m.Groups[1].Value).ToList();
    }

    [Fact]
    public void The_front_end_list_equals_the_seeded_list()
    {
        Assert.Equal(KeyAlgorithmPolicy.SeededSlhDsaSets, SharedFrontEndSets());
        Assert.Equal(6, KeyAlgorithmPolicy.SeededSlhDsaSets.Count);
    }

    [Theory]
    [InlineData("modularca.adminui", "src", "pages", "CaManagement.tsx")]
    [InlineData("modularca.adminui", "src", "pages", "profiles", "keyPolicy.ts")]
    [InlineData("modularca.setupui", "src", "pages", "RootCaConfig.tsx")]
    public void A_form_takes_the_sets_from_the_shared_list(params string[] file)
    {
        var source = RepoFile(file);
        Assert.Contains("from '@shared/slhDsa'", source);
        // No set spelled out as an option or a catalog entry beside the shared list. The preset and
        // the comments in keyPolicy.ts name SLH-DSA-SHA2-128F, which is not a list of what is offered.
        Assert.DoesNotMatch(@"SLH-DSA-SHA2-(128S|192F|192S|256F|256S)", source);
        Assert.DoesNotMatch(@"'(128s|192f|192s|256f|256s)'", source);
    }

    [Fact]
    public void Every_seeded_set_is_allowed_and_is_what_the_wizard_variant_resolves_to()
    {
        foreach (var set in KeyAlgorithmPolicy.SeededSlhDsaSets)
        {
            Assert.True(KeyAlgorithmPolicy.IsAllowed(set, (string?)null));
            Assert.Equal(set, KeyAlgorithmPolicy.ResolveSignatureAlgorithm(set, (string?)null));
            Assert.Contains(set, KeyAlgorithmPolicy.SeededKeyAlgorithms);
            Assert.Contains(set, KeyAlgorithmPolicy.SeededSignatureAlgorithms);
            var variant = set["SLH-DSA-SHA2-".Length..].ToLowerInvariant();
            Assert.Equal(set, SetupKeySizeParser.ResolveAlgorithm("SLH-DSA", variant));
        }
        Assert.Equal("SLH-DSA-SHA2-128F", SetupKeySizeParser.ResolveAlgorithm("SLH-DSA", "not-a-set"));
    }

    [Fact]
    public void The_api_still_accepts_the_shake_sets_that_no_profile_is_seeded_with()
    {
        foreach (var size in new[] { "128", "192", "256" })
            foreach (var form in new[] { "F", "S" })
            {
                var shake = $"SLH-DSA-SHAKE-{size}{form}";
                Assert.True(KeyAlgorithmPolicy.IsAllowed(shake, (string?)null));
                Assert.DoesNotContain(shake, KeyAlgorithmPolicy.SeededKeyAlgorithms);
            }
    }

    /// <summary>
    /// The six sets are for the keys a CA holds. An end-entity profile is seeded with one,
    /// SLH-DSA-SHA2-128F, and with every signature a CA holding any of the six signs with, so
    /// such a CA can issue under it.
    /// </summary>
    [Fact]
    public void An_end_entity_profile_is_seeded_with_one_slh_dsa_key_set_and_all_six_signatures()
    {
        var endEntity = KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms;
        Assert.Equal(["SLH-DSA-SHA2-128F"], endEntity.Where(a => a.StartsWith("SLH-DSA", StringComparison.Ordinal)).ToList());
        // Beside the SLH-DSA sets, the end-entity list is the CA list without the Composite ML-DSA
        // algorithms, which are for the keys a CA holds too (CompositeConsoleListTests).
        Assert.Equal(
            KeyAlgorithmPolicy.SeededKeyAlgorithms
                .Where(a => !a.StartsWith("SLH-DSA", StringComparison.Ordinal) && !KeyAlgorithmPolicy.ConsoleCompositeAlgorithms.Contains(a)).ToList(),
            endEntity.Where(a => !a.StartsWith("SLH-DSA", StringComparison.Ordinal)).ToList());
        foreach (var set in KeyAlgorithmPolicy.SeededSlhDsaSets)
            Assert.Contains(set, KeyAlgorithmPolicy.SeededSignatureAlgorithms);

        // The three places an end-entity profile is seeded take that list.
        foreach (var file in new[] { "BootstrapProfileSeeder.cs", "BootstrapService.cs", "BootstrapModularCA.cs" })
            Assert.Contains("JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms)",
                RepoFile("ModularCA.Bootstrap", file));
    }
}
