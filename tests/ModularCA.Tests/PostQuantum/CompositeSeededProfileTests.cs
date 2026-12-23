using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// A CA with a Composite ML-DSA key (RFC 10073) made on an install as setup leaves it: the
/// profiles carry the seeded lists of <see cref="KeyAlgorithmPolicy"/> and nothing else, and no
/// test hook opens anything. A root and an intermediate are created through
/// <see cref="CaCreationService"/> with each algorithm the console offers, the root is renewed,
/// and the intermediate issues. An end-entity profile lists no composite subject key until an
/// administrator adds one. The profiles here are the issuance world's own rows given the seeded
/// lists by role; <c>PostgresCompositeSetupTests</c> runs the bootstrap seeder itself.
/// </summary>
public sealed class CompositeSeededProfileTests
{
    /// <summary>The lists every profile had before 0.4.7 named a composite.</summary>
    private static readonly string[] KeysBefore047 = [.. KeyAlgorithmPolicy.SeededKeyAlgorithms.Where(a => CompositeMlDsaAlgorithm.FindByName(a) is null)];
    private static readonly string[] SignaturesBefore047 = [.. KeyAlgorithmPolicy.SeededSignatureAlgorithms.Where(a => CompositeMlDsaAlgorithm.FindByName(a) is null)];

    /// <summary>
    /// A world whose profiles carry the seeded lists by role: the CA certificate profile and the
    /// infrastructure profiles <see cref="KeyAlgorithmPolicy.SeededKeyAlgorithms"/>, the
    /// end-entity profile <see cref="KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms"/>.
    /// </summary>
    private static NameConstraintIssuanceTests.IssuanceWorld SeededWorld()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        foreach (var profile in w.Db.CertProfiles.ToList())
        {
            var endEntity = profile.Id == w.LeafProfileId;
            profile.AllowedKeyAlgorithms = JsonSerializer.Serialize(endEntity ? KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms : KeyAlgorithmPolicy.SeededKeyAlgorithms);
            profile.AllowedKeySizes = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes);
            profile.AllowedSignatureAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms);
        }
        w.Db.SaveChanges();
        return w;
    }

    private static X509Certificate CertificateOf(NameConstraintIssuanceTests.IssuanceWorld w, Guid? certificateId)
        => CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == certificateId).Pem);

    private static CertificateEntity RowOf(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca)
        => w.Db.Certificates.Single(c => c.CertificateId == ca.CertificateId);

    private static Task<CertificateAuthorityEntity> RootAsync(NameConstraintIssuanceTests.IssuanceWorld w, string algorithm, string name = "Seeded Composite Root")
        => w.Creation.CreateRootAsync(name, "Example Lab", null, null, null, "US", algorithm, 0, 10, null, w.SpaceId);

    private static Task<CertificateAuthorityEntity> IssuingAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity root, string algorithm, string name = "Seeded Composite Issuing")
        => w.Creation.CreateIntermediateAsync(root, RowOf(w, root), name, "Example Lab", null, null, null, "US", algorithm, 0, 5, null, w.SpaceId);

    private static async Task A_hierarchy_is_created_and_issues(string rootAlgorithm, string issuingAlgorithm)
    {
        var w = SeededWorld();

        var root = await RootAsync(w, rootAlgorithm);
        var rootCertificate = CertificateOf(w, root.CertificateId);
        CompositeLane.AssertSubjectKey(rootAlgorithm, rootCertificate);
        CompositeLane.AssertSignedWith(rootAlgorithm, rootCertificate);
        SignatureVerification.VerifyCertificate(rootCertificate, KeyCodec.PublicKeyOf(rootCertificate));

        var issuing = await IssuingAsync(w, root, issuingAlgorithm);
        var issuingCertificate = CertificateOf(w, issuing.CertificateId);
        CompositeLane.AssertSubjectKey(issuingAlgorithm, issuingCertificate);
        CompositeLane.AssertSignedWith(rootAlgorithm, issuingCertificate);
        SignatureVerification.VerifyCertificate(issuingCertificate, KeyCodec.PublicKeyOf(rootCertificate));

        // Each CA has its responder and its timestamp signer, issued under the seeded infrastructure profiles.
        foreach (var ca in new[] { root, issuing })
        {
            Assert.NotNull(ca.OcspResponderCertificateId);
            Assert.NotNull(ca.TsaCertificateId);
            Assert.Equal(KeyAlgorithmPolicy.SeededKeyAlgorithms,
                JsonSerializer.Deserialize<List<string>>(w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).AllowedAlgorithms)!);
        }

        // A leaf with a classical key, under the seeded end-entity profile.
        var issued = await w.IssueLeafAsync(issuing, "CN=device-01.example.test", ["DNS:device-01.example.test"]);
        var leaf = CertificateUtil.ParseFromPem(issued.Pem);
        CompositeLane.AssertSignedWith(issuingAlgorithm, leaf);
        SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(issuingCertificate));
    }

    /// <summary>The console's composites that generate in milliseconds, each as a root and as the intermediate under it.</summary>
    [Theory]
    [InlineData("MLDSA65-ECDSA-P256-SHA512")]
    [InlineData("MLDSA65-ECDSA-P384-SHA512")]
    [InlineData("MLDSA87-ECDSA-P384-SHA512")]
    [InlineData("MLDSA65-Ed25519-SHA512")]
    public Task A_root_and_an_intermediate_are_created_under_seeded_profiles_and_issue(string algorithm)
        => A_hierarchy_is_created_and_issues(algorithm, algorithm);

    /// <summary>
    /// The two with an RSA half, each key generated once: RSA 3072 as the root and RSA 4096 as the
    /// intermediate under it. The two RSA keys take about ten seconds to generate, so this is out
    /// of the fast tier.
    /// </summary>
    [Theory]
    [Trait(TestTier.Name, TestTier.Slow)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", "MLDSA65-RSA4096-PSS-SHA512")]
    public Task A_root_and_an_intermediate_with_an_rsa_half_are_created_under_seeded_profiles_and_issue(string rootAlgorithm, string issuingAlgorithm)
        => A_hierarchy_is_created_and_issues(rootAlgorithm, issuingAlgorithm);

    [Fact]
    public void The_tests_above_cover_every_algorithm_the_console_offers()
    {
        var covered = new[]
            {
                nameof(A_root_and_an_intermediate_are_created_under_seeded_profiles_and_issue),
                nameof(A_root_and_an_intermediate_with_an_rsa_half_are_created_under_seeded_profiles_and_issue),
            }
            .SelectMany(m => typeof(CompositeSeededProfileTests).GetMethod(m)!.GetCustomAttributesData())
            .Where(a => a.AttributeType == typeof(InlineDataAttribute))
            .SelectMany(a => ((IEnumerable<System.Reflection.CustomAttributeTypedArgument>)a.ConstructorArguments[0].Value!).Select(v => (string)v.Value!))
            .Order().ToList();

        Assert.Equal(KeyAlgorithmPolicy.ConsoleCompositeAlgorithms.Order().ToList(), covered);
    }

    /// <summary>The root of a seeded install is renewed over its composite key; the intermediate under it still verifies.</summary>
    [Fact]
    public async Task A_composite_root_is_renewed_under_seeded_profiles()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var w = SeededWorld();
        var root = await RootAsync(w, algorithm);
        var issuing = await IssuingAsync(w, root, algorithm);
        var before = CertificateOf(w, root.CertificateId);

        var crls = new CrlService(w.Db, w.World.Keystore, NullLogger<CrlService>.Instance, new RecordingAuditService(),
            InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(), InstanceCeremonyEndpointTests.Fake<ILdapSecretProtector>.Create(), w.Signer);
        var renewal = new CaCertificateRenewalService(w.Db, w.Signer, w.World.Keystore,
            InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(), crls, NullLogger<CaCertificateRenewalService>.Instance);
        var plan = await renewal.PlanAsync(root.Id, 20, DateTime.UtcNow);
        var renewed = (await renewal.RenewAsync(root.Id, plan.NotAfter, null, "tester")).Certificate;

        Assert.Equal(before.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded(), renewed.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded());
        CompositeLane.AssertSubjectKey(algorithm, renewed);
        CompositeLane.AssertSignedWith(algorithm, renewed);
        Assert.NotEqual(before.SerialNumber, renewed.SerialNumber);
        Assert.True(renewed.NotAfter > before.NotAfter);
        SignatureVerification.VerifyCertificate(renewed, KeyCodec.PublicKeyOf(before));
        SignatureVerification.VerifyCertificate(CertificateOf(w, issuing.CertificateId), KeyCodec.PublicKeyOf(renewed));

        // The renewed root signs another intermediate, and the seeded lists still admit it.
        var second = await IssuingAsync(w, w.Db.CertificateAuthorities.Single(c => c.Id == root.Id), CompositeLane.MlDsa65Ed25519, "Seeded Composite Issuing Two");
        SignatureVerification.VerifyCertificate(CertificateOf(w, second.CertificateId), KeyCodec.PublicKeyOf(renewed));
    }

    private static (CsrService Requests, UserEntity Requester) Desk(NameConstraintIssuanceTests.IssuanceWorld w)
    {
        var user = new UserEntity { Id = Guid.NewGuid(), Username = $"requester-{Guid.NewGuid():N}", Email = "requester@example.test" };
        w.Db.Users.Add(user);
        w.Db.SaveChanges();
        return (new CsrService(w.Db, new HeldKeyService(w.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService())), user);
    }

    private static async Task<Guid> SubmitAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, string algorithm, string dnsName)
    {
        var (requests, user) = Desk(w);
        var pem = CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(algorithm), dnsName));
        await requests.UploadCsrAsync(pem, w.LeafProfileId, w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id, user.Id);
        var request = w.Db.CertificateRequests.Single(r => r.CSR == pem);
        request.Status = "Approved";
        w.Db.SaveChanges();
        return request.Id;
    }

    /// <summary>
    /// The seeded end-entity profile lists no composite subject key. A request with one is
    /// refused when it is issued, by the certificate profile, with the algorithm, what the profile
    /// allows and where to add it; once an administrator lists the algorithm the same kind of
    /// request is issued.
    /// </summary>
    [Fact]
    public async Task A_composite_subject_key_is_refused_under_the_seeded_end_entity_profile_and_accepted_once_it_is_listed()
    {
        const string subject = CompositeLane.MlDsa65EcdsaP256;
        var w = SeededWorld();
        var root = await RootAsync(w, CompositeLane.MlDsa65EcdsaP384);
        var issuing = await IssuingAsync(w, root, CompositeLane.MlDsa65EcdsaP384);

        var first = await SubmitAsync(w, issuing, subject, "composite-01.example.test");
        var refused = await Assert.ThrowsAsync<ProfileValidationException>(() => w.Issuance.IssueCertificateAsync(first, null, DateTime.UtcNow.AddDays(30)));

        Assert.Equal("Key algorithm", refused.Parameter);
        Assert.Equal(subject, refused.SuppliedValue);
        Assert.Equal(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms, refused.AllowedValues);
        Assert.Contains($"Key algorithm \"{subject}\" is not permitted by the certificate profile", refused.Message);
        Assert.Contains($"add {subject} to the key algorithms and to the signature algorithms of the certificate profile \"NC Leaf\"", refused.Remediation);
        Assert.DoesNotContain(w.Db.Certificates.ToList(), c => c.SubjectDN.Contains("composite-01"));

        // An administrator lists it; the signature list is seeded with it already.
        var leafProfile = w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId);
        leafProfile.AllowedKeyAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms.Append(subject));
        w.Db.SaveChanges();

        var second = await SubmitAsync(w, issuing, subject, "composite-02.example.test");
        var leaf = CertificateUtil.ParseFromPem((await w.Issuance.IssueCertificateAsync(second, null, DateTime.UtcNow.AddDays(30))).Pem);
        CompositeLane.AssertSubjectKey(subject, leaf);
        CompositeLane.AssertSignedWith(CompositeLane.MlDsa65EcdsaP384, leaf);
        SignatureVerification.VerifyCertificate(leaf, KeyCodec.PublicKeyOf(CertificateOf(w, issuing.CertificateId)));

        // A composite outside the console's six is not in the CA's signing profile either: refused when it is submitted.
        var (requests, user) = Desk(w);
        var outside = CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.MlDsa44EcdsaP256), "composite-03.example.test"));
        var atIntake = await Assert.ThrowsAsync<ProfileValidationException>(() => requests.UploadCsrAsync(
            outside, w.LeafProfileId, w.Db.SigningProfiles.Single(p => p.IssuerId == issuing.CertificateId).Id, user.Id));
        Assert.Contains(CompositeLane.MlDsa44EcdsaP256, atIntake.Message);
        Assert.Contains("signing profile", atIntake.Message);
    }

    /// <summary>
    /// An install made before 0.4.7: its profiles hold the lists of that time, which name no
    /// composite, and are never rewritten. A composite root is created all the same, since a root
    /// is held to no profile. A composite intermediate is refused before any key is generated,
    /// and each refusal names the profile and the list to change: first the parent's signing
    /// profile, then the CA certificate profile's key algorithms and its signature algorithms.
    /// With the three lists changed the intermediate is created and issues.
    /// </summary>
    [Fact]
    public async Task An_install_whose_profiles_predate_composite_is_told_which_profile_and_list_to_change()
    {
        const string algorithm = CompositeLane.MlDsa65EcdsaP384;
        var w = SeededWorld();
        foreach (var profile in w.Db.CertProfiles.ToList())
        {
            profile.AllowedKeyAlgorithms = JsonSerializer.Serialize(profile.Id == w.LeafProfileId ? KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms : KeysBefore047);
            profile.AllowedSignatureAlgorithms = JsonSerializer.Serialize(SignaturesBefore047);
        }
        w.Db.SaveChanges();
        var root = await RootAsync(w, algorithm, "Older Install Root");
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == root.CertificateId);
        signing.AllowedAlgorithms = JsonSerializer.Serialize(KeysBefore047);
        w.Db.SaveChanges();
        var caProfile = w.Db.CertProfiles.Single(p => p.IsCaProfile);
        var certificatesBefore = w.Db.Certificates.Count();

        async Task<ProfileValidationException> RefusedAsync()
        {
            // What a ceremony asks before anyone approves, and what creation asks before it generates a key.
            var asked = await Assert.ThrowsAsync<ProfileValidationException>(() => w.Creation.EnsureProfilesAdmitCaKeyAsync(root.Id, null, algorithm, 0));
            var refused = await Assert.ThrowsAsync<ProfileValidationException>(() => IssuingAsync(w, root, algorithm, "Older Install Issuing"));
            Assert.Equal(asked.Message, refused.Message);
            Assert.Equal(asked.Remediation, refused.Remediation);
            Assert.Equal(ErrorCodes.KeyParametersNotPermitted, refused.Code);
            Assert.DoesNotContain(w.Db.CertificateAuthorities.ToList(), ca => ca.Name == "Older Install Issuing");
            Assert.Equal(certificatesBefore, w.Db.Certificates.Count());
            return refused;
        }

        var bySigningProfile = await RefusedAsync();
        Assert.Contains($"Key algorithm \"{algorithm}\" is not permitted by the signing profile \"Older Install Root Signing Profile\"", bySigningProfile.Message);
        Assert.Contains("parent CA \"Older Install Root\"", bySigningProfile.Remediation);
        Assert.Contains($"add {algorithm} to its allowed algorithms (AllowedAlgorithms)", bySigningProfile.Remediation);

        signing.AllowedAlgorithms = JsonSerializer.Serialize(KeysBefore047.Append(algorithm));
        w.Db.SaveChanges();
        var byKeyList = await RefusedAsync();
        Assert.Contains($"Key algorithm \"{algorithm}\" is not permitted by the CA certificate profile \"{caProfile.Name}\"", byKeyList.Message);
        Assert.Contains("(AllowedKeyAlgorithms)", byKeyList.Remediation);
        Assert.Contains($"{algorithm} to its signature algorithms (AllowedSignatureAlgorithms)", byKeyList.Remediation);

        caProfile.AllowedKeyAlgorithms = JsonSerializer.Serialize(KeysBefore047.Append(algorithm));
        w.Db.SaveChanges();
        var bySignatureList = await RefusedAsync();
        Assert.Contains($"Signature algorithm \"{algorithm}\" is not permitted by the CA certificate profile \"{caProfile.Name}\"", bySignatureList.Message);
        Assert.Contains("(AllowedSignatureAlgorithms)", bySignatureList.Remediation);

        caProfile.AllowedSignatureAlgorithms = JsonSerializer.Serialize(SignaturesBefore047.Append(algorithm));
        w.Db.SaveChanges();
        await w.Creation.EnsureProfilesAdmitCaKeyAsync(root.Id, null, algorithm, 0);
        var issuing = await IssuingAsync(w, root, algorithm, "Older Install Issuing");
        CompositeLane.AssertSubjectKey(algorithm, CertificateOf(w, issuing.CertificateId));
        var leaf = CertificateUtil.ParseFromPem((await w.IssueLeafAsync(issuing, "CN=device-02.example.test", ["DNS:device-02.example.test"])).Pem);
        CompositeLane.AssertSignedWith(algorithm, leaf);
    }

    /// <summary>The check is the same for every algorithm: an ECDSA intermediate under profiles that list it is not refused, and a list that restricts nothing admits any key.</summary>
    [Fact]
    public void The_profile_check_admits_what_the_lists_name_and_everything_under_an_empty_list()
    {
        var signing = new SigningProfileEntity { Name = "Parent Signing Profile", AllowedAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms) };
        var caProfile = new CertProfileEntity
        {
            Name = "Main CA Certificate Profile", IsCaProfile = true,
            AllowedKeyAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms),
            AllowedSignatureAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms),
        };

        CaCreationService.EnsureProfilesAdmitCaKey("ECDSA", 384, "Parent", signing, caProfile);
        CaCreationService.EnsureProfilesAdmitCaKey("RSA", 4096, "Parent", signing, caProfile);
        CaCreationService.EnsureProfilesAdmitCaKey("ML-DSA-65", 0, "Parent", signing, caProfile);
        foreach (var algorithm in KeyAlgorithmPolicy.ConsoleCompositeAlgorithms)
        {
            CaCreationService.EnsureProfilesAdmitCaKey(algorithm, 0, "Parent", signing, caProfile);
            CaCreationService.EnsureProfilesAdmitCaKey("id-" + algorithm, 0, "Parent", signing, caProfile);
        }
        Assert.Throws<ProfileValidationException>(() => CaCreationService.EnsureProfilesAdmitCaKey("MLDSA87-Ed448-SHAKE256", 0, "Parent", signing, caProfile));

        var open = new SigningProfileEntity { Name = "Open", AllowedAlgorithms = "[]" };
        var openProfile = new CertProfileEntity { Name = "Open CA Profile", IsCaProfile = true, AllowedKeyAlgorithms = "[]", AllowedSignatureAlgorithms = "[]" };
        CaCreationService.EnsureProfilesAdmitCaKey("MLDSA87-Ed448-SHAKE256", 0, "Parent", open, openProfile);
    }
}

/// <summary>
/// The Composite ML-DSA algorithms the console and the setup wizard offer for a CA are one list
/// on the server (<see cref="KeyAlgorithmPolicy.ConsoleCompositeAlgorithms"/>) and one in the
/// front ends (<c>shared/common/src/compositeMlDsa.ts</c>), and the two are equal. The console's
/// CA form, the profile editor's catalog and the wizard's root step take theirs from the shared
/// module instead of spelling the names out.
/// </summary>
public sealed class CompositeConsoleListTests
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

    /// <summary>The algorithms the shared front-end module lists, in its order.</summary>
    internal static List<string> SharedFrontEndList()
    {
        var source = RepoFile("shared", "common", "src", "compositeMlDsa.ts");
        var declaration = Regex.Match(source, @"export const CONSOLE_COMPOSITE_ALGORITHMS = \[(?<body>[^\]]*)\]");
        Assert.True(declaration.Success, "CONSOLE_COMPOSITE_ALGORITHMS was renamed and this guard went blind");
        return Regex.Matches(declaration.Groups["body"].Value, "'([^']+)'").Select(m => m.Groups[1].Value).ToList();
    }

    [Fact]
    public void The_front_end_list_equals_the_server_list()
    {
        Assert.Equal(KeyAlgorithmPolicy.ConsoleCompositeAlgorithms, SharedFrontEndList());
        Assert.Equal(6, KeyAlgorithmPolicy.ConsoleCompositeAlgorithms.Count);
    }

    [Fact]
    public void The_front_end_pre_selects_what_the_server_names_as_the_default_and_filters_by_the_server_s_family_name()
    {
        var source = RepoFile("shared", "common", "src", "compositeMlDsa.ts");
        Assert.Contains($"DEFAULT_COMPOSITE_ALGORITHM: ConsoleCompositeAlgorithm = '{KeyAlgorithmPolicy.DefaultConsoleCompositeAlgorithm}'", source);
        Assert.Contains(KeyAlgorithmPolicy.DefaultConsoleCompositeAlgorithm, KeyAlgorithmPolicy.ConsoleCompositeAlgorithms);
        Assert.Contains($"COMPOSITE_FAMILY = '{KeyAlgorithmPolicy.CompositeFamilyName}'", source);
    }

    [Theory]
    [InlineData("modularca.adminui", "src", "pages", "CaManagement.tsx")]
    [InlineData("modularca.adminui", "src", "pages", "profiles", "keyPolicy.ts")]
    [InlineData("modularca.adminui", "src", "pages", "settingsLists.ts")]
    [InlineData("modularca.setupui", "src", "pages", "rootKey.ts")]
    public void A_form_takes_the_algorithms_from_the_shared_list(params string[] file)
    {
        var source = RepoFile(file);
        Assert.Contains("from '@shared/compositeMlDsa'", source);
        Assert.DoesNotMatch(@"MLDSA(44|65|87)-", source);
    }

    /// <summary>
    /// Each offered algorithm is one the library supports and a new CA may have, is named by its
    /// product name, signs under that name, and is seeded for the keys a CA holds and for request
    /// signatures, and not for an end-entity key.
    /// </summary>
    [Fact]
    public void Every_offered_algorithm_is_supported_allowed_for_a_new_ca_and_seeded_for_ca_keys_only()
    {
        foreach (var name in KeyAlgorithmPolicy.ConsoleCompositeAlgorithms)
        {
            var algorithm = CompositeMlDsaAlgorithm.FindByName(name);
            Assert.NotNull(algorithm);
            Assert.Equal(name, algorithm.ProductName);
            Assert.True(algorithm.IsSupported);
            Assert.True(KeyAlgorithmPolicy.IsAllowed(name, (string?)null));
            Assert.Null(CaKeyPolicy.RefusalForNewCa(name, 0));
            Assert.Equal(name, KeyAlgorithmPolicy.ResolveSignatureAlgorithm(name, (string?)null));
            Assert.Contains(name, KeyAlgorithmPolicy.SeededKeyAlgorithms);
            Assert.Contains(name, KeyAlgorithmPolicy.SeededSignatureAlgorithms);
            Assert.DoesNotContain(name, KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms);
        }
        Assert.Equal(KeyAlgorithmPolicy.ConsoleCompositeAlgorithms.Count, KeyAlgorithmPolicy.ConsoleCompositeAlgorithms.Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.DoesNotContain(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms, name => CompositeMlDsaAlgorithm.FindByName(name) is not null);
        Assert.Contains("Composite ML-DSA", KeyAlgorithmPolicy.AllowedPublicKeysText);
        Assert.Contains("Composite ML-DSA", KeyAlgorithmPolicy.AllowedCaKeysText);
    }

    /// <summary>The places a CA's own profiles are seeded take the list that names the composites.</summary>
    [Theory]
    // Setup seeds from SetupAlgorithmLists: the certificate profiles take the seeded lists, and in PQC Only the signing profiles their post-quantum part.
    [InlineData("ModularCA.Bootstrap", "BootstrapService.cs", "var KeyAlgorithmsJson = JsonSerializer.Serialize(lists.CaKeys);")]
    [InlineData("ModularCA.Bootstrap", "BootstrapModularCA.cs", "var KeyAlgorithmsJson = JsonSerializer.Serialize(lists.CaKeys);")]
    [InlineData("ModularCA.Bootstrap", "BootstrapProfileSeeder.cs", "var keyAlgorithms = JsonSerializer.Serialize(lists.CaKeys);")]
    [InlineData("ModularCA.Bootstrap", "PqcOnlySetup.cs", "KeyAlgorithmPolicy.SeededKeyAlgorithms, KeyAlgorithmPolicy.SeededKeySizes, KeyAlgorithmPolicy.SeededSignatureAlgorithms,")]
    [InlineData("ModularCA.Bootstrap", "PqcOnlySetup.cs", "var signingKeys = PqcOnlyPolicy.Narrow(KeyAlgorithmPolicy.SeededKeyAlgorithms);")]
    // Outside PQC Only the per-CA signing profile takes the seeded list; in the mode, its post-quantum part.
    [InlineData("ModularCA.Core", "Services", "CaCreationService.cs", ": KeyAlgorithmPolicy.SeededKeyAlgorithms;")]
    public void A_ca_s_own_profiles_are_seeded_from_the_list_that_names_them(params string[] fileThenSource)
    {
        Assert.Contains(fileThenSource[^1], RepoFile(fileThenSource[..^1]));
    }

    /// <summary>The certificate list's filter: the family name finds every composite key and nothing else, and ML-DSA finds none of them.</summary>
    [Fact]
    public void The_certificate_list_filter_finds_composite_keys_by_the_family_name()
    {
        var matches = Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCertificateController")
            .GetMethod("KeyAlgorithmMatches", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        bool Matches(string algorithm, string filter) => (bool)matches.Invoke(null, [algorithm, filter])!;

        foreach (var algorithm in CompositeMlDsaAlgorithm.All)
        {
            Assert.True(Matches(algorithm.ProductName, KeyAlgorithmPolicy.CompositeFamilyName));
            Assert.True(Matches(algorithm.ProductName, "composite ml-dsa"));
            Assert.True(Matches(algorithm.ProductName, algorithm.ProductName));
            Assert.False(Matches(algorithm.ProductName, "ML-DSA"));
            Assert.False(Matches(algorithm.ProductName, "RSA"));
            Assert.False(Matches(algorithm.ProductName, "ECDSA"));
        }
        foreach (var other in new[] { "RSA", "ECDSA", "Ed25519", "Ed448", "ML-DSA-65", "SLH-DSA-SHA2-128F", "" })
            Assert.False(Matches(other, KeyAlgorithmPolicy.CompositeFamilyName));
        Assert.True(Matches("ML-DSA-65", "ML-DSA"));
        Assert.True(Matches("SLH-DSA-SHA2-128F", "SLH-DSA"));
    }
}
