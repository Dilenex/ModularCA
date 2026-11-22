using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// An end-entity certificate profile whose key usages leave every key its policy allows nothing
/// it can perform is refused when it is saved, with <c>MCA-CFG-024</c>: from the console or the
/// API on create and on update, and from a policy file. It could issue no certificate: each
/// would be refused when it is built, which is where the refusal used to be found first. The
/// profile is judged after inheritance and with its usages read through the OID catalog, as
/// issuance reads them. A profile that leaves only some of its keys nothing is saved. Every
/// profile a new install is seeded with passes.
/// </summary>
public sealed class CertProfileKeyUsageCheckTests
{
    private static readonly string EndEntityKeys = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms);

    /// <summary>A database whose catalog is the one a new install gets.</summary>
    private static ModularCADbContext Catalogued()
    {
        var db = InMemoryDbContextFactory.Create();
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        return db;
    }

    private static CreateCertProfileRequest Create(string keyUsages, string allowedKeyAlgorithms, Guid? inheritsFrom = null) => new()
    {
        Name = $"profile-{Guid.NewGuid():N}",
        KeyUsages = keyUsages,
        ExtendedKeyUsages = "",
        AllowedKeyAlgorithms = allowedKeyAlgorithms,
        ValidityPeriodMax = "P1Y",
        InheritsFromId = inheritsFrom,
        InheritanceEnabled = inheritsFrom != null,
    };

    private static UpdateCertProfileRequest Update(CertProfileEntity p, string keyUsages, string allowedKeyAlgorithms) => new()
    {
        Name = p.Name,
        Description = p.Description,
        IsCaProfile = p.IsCaProfile,
        KeyUsages = keyUsages,
        ExtendedKeyUsages = p.ExtendedKeyUsages,
        ValidityPeriodMin = p.ValidityPeriodMin,
        ValidityPeriodMax = p.ValidityPeriodMax,
        AllowedKeyAlgorithms = allowedKeyAlgorithms,
        AllowedKeySizes = p.AllowedKeySizes,
        AllowedSignatureAlgorithms = p.AllowedSignatureAlgorithms,
        CertificateAuthorityId = p.CertificateAuthorityId,
        InheritsFromId = p.InheritsFromId,
        InheritanceEnabled = p.InheritanceEnabled,
    };

    private static async Task<ConfigurationValidationException> RefusedAsync(Func<Task> act)
    {
        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(act);
        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, ex.Code);
        Assert.Equal("MCA-CFG-024", ex.Code);
        Assert.Contains("digitalSignature", ex.Remediation);
        return ex;
    }

    // ── create ───────────────────────────────────────────────────────────

    /// <summary>The usages in every form a profile may carry them: names in either vocabulary, an OID, a JSON array or a comma list.</summary>
    [Theory]
    [InlineData("keyEncipherment", "[\"ECDSA\"]")]
    [InlineData("Key Encipherment, Data Encipherment", "[\"ECDSA\",\"Ed25519\",\"ML-DSA-65\"]")]
    [InlineData("[\"2.5.29.15.2\"]", "[\"ECDSA\"]")]
    [InlineData("keyEncipherment, keyAgreement", "[\"Ed25519\",\"SLH-DSA-SHA2-128F\"]")]
    public async Task A_profile_that_leaves_every_allowed_key_nothing_is_not_created(string keyUsages, string algorithms)
    {
        using var db = Catalogued();

        var ex = await RefusedAsync(() => new CertProfileService(db).CreateAsync(Create(keyUsages, algorithms)));

        Assert.Contains("leave every key it allows", ex.Message);
        Assert.Empty(db.CertProfiles);
    }

    /// <summary>
    /// The usages leave some allowed key something (RSA enciphers, ECDSA agrees a key, every key
    /// signs), any key is allowed, or there is no usage at all: saved. A certificate for a key
    /// the usages leave nothing is still refused when it is built.
    /// </summary>
    [Theory]
    [InlineData("keyEncipherment", "[\"RSA\",\"ECDSA\"]")]
    [InlineData("keyEncipherment, keyAgreement", "[\"ECDSA\",\"Ed25519\"]")]
    [InlineData("digitalSignature, keyEncipherment", "[\"ECDSA\"]")]
    [InlineData("keyEncipherment", "[]")]
    [InlineData("keyEncipherment", "")]
    [InlineData("", "[\"ECDSA\"]")]
    public async Task A_profile_that_leaves_some_allowed_key_something_is_created(string keyUsages, string algorithms)
    {
        using var db = Catalogued();

        var created = await new CertProfileService(db).CreateAsync(Create(keyUsages, algorithms));

        Assert.Single(db.CertProfiles, p => p.Id == created.Id);
    }

    [Fact]
    public async Task A_ca_profile_is_not_judged_by_the_end_entity_rule()
    {
        using var db = Catalogued();
        var request = Create("keyEncipherment", "[\"ECDSA\"]");
        request.IsCaProfile = true;

        var created = await new CertProfileService(db).CreateAsync(request);

        Assert.Single(db.CertProfiles, p => p.Id == created.Id);
    }

    // ── update ───────────────────────────────────────────────────────────

    [Fact]
    public async Task An_update_that_leaves_every_allowed_key_nothing_is_refused_and_the_profile_is_left_as_it_was()
    {
        using var db = Catalogued();
        var service = new CertProfileService(db);
        var created = await service.CreateAsync(Create("digitalSignature, keyEncipherment", "[\"RSA\",\"ECDSA\"]"));
        var profile = db.CertProfiles.Single(p => p.Id == created.Id);
        var before = (profile.KeyUsages, profile.AllowedKeyAlgorithms);

        // Dropping digitalSignature is fine while RSA is allowed; dropping RSA as well is not.
        await service.UpdateAsync(profile.Id, Update(profile, "keyEncipherment", "[\"RSA\",\"ECDSA\"]"));
        profile = db.CertProfiles.Single(p => p.Id == created.Id);
        before = (profile.KeyUsages, profile.AllowedKeyAlgorithms);
        await RefusedAsync(() => service.UpdateAsync(profile.Id, Update(profile, "keyEncipherment", "[\"ECDSA\"]")));

        db.ChangeTracker.Clear();
        var after = db.CertProfiles.Single(p => p.Id == created.Id);
        Assert.Equal(before, (after.KeyUsages, after.AllowedKeyAlgorithms));
    }

    // ── inheritance ──────────────────────────────────────────────────────

    /// <summary>
    /// A child that leaves its key algorithms empty inherits its parent's, and one that leaves its
    /// usages empty inherits the parent's: each is judged on what issuance would use.
    /// </summary>
    [Fact]
    public async Task A_profile_is_judged_after_inheritance()
    {
        using var db = Catalogued();
        var service = new CertProfileService(db);
        var ecdsaOnly = await service.CreateAsync(Create("digitalSignature, keyEncipherment, keyAgreement", "[\"ECDSA\"]"));
        var encipherOnly = await service.CreateAsync(Create("keyEncipherment, keyAgreement", "[\"RSA\",\"ECDSA\",\"Ed25519\"]"));

        // Its own usages, the parent's keys.
        await RefusedAsync(() => service.CreateAsync(Create("keyEncipherment", "[]", ecdsaOnly.Id)));
        Assert.NotNull(await service.CreateAsync(Create("keyAgreement", "[]", ecdsaOnly.Id)));

        // The parent's usages, its own keys.
        await RefusedAsync(() => service.CreateAsync(Create("", "[\"Ed25519\"]", encipherOnly.Id)));
        Assert.NotNull(await service.CreateAsync(Create("", "[\"ECDSA\"]", encipherOnly.Id)));
    }

    // ── a policy file ────────────────────────────────────────────────────

    [Fact]
    public async Task A_policy_file_entry_that_leaves_every_allowed_key_nothing_is_skipped_with_the_code()
    {
        using var db = Catalogued();
        var sync = new PolicySyncService(db, NullLogger<PolicySyncService>.Instance);

        var result = await sync.SyncFromYamlAsync("""
            profiles:
              - name: Encipher only
                keyUsages: '["keyEncipherment"]'
                allowedKeyAlgorithms: '["ECDSA","Ed25519"]'
              - name: Signs too
                keyUsages: '["digitalSignature","keyEncipherment"]'
                allowedKeyAlgorithms: '["ECDSA","Ed25519"]'
            """, "cert");

        Assert.Equal(1, result.Created);
        var error = Assert.Single(result.Errors);
        Assert.Contains("'Encipher only' was not synced", error);
        Assert.Contains("(MCA-CFG-024)", error);
        Assert.Equal(["Signs too"], db.CertProfiles.Select(p => p.Name).ToArray());

        result = await sync.SyncFromYamlAsync("""
            profiles:
              - name: Signs too
                keyUsages: '["keyEncipherment"]'
                allowedKeyAlgorithms: '["ECDSA","Ed25519"]'
            """, "cert");

        Assert.Equal(0, result.Updated);
        Assert.Contains("'Signs too' was not updated", Assert.Single(result.Errors));
        Assert.Contains("digitalSignature", db.CertProfiles.Single().KeyUsages);
    }

    // ── what a new install is seeded with ────────────────────────────────

    /// <summary>
    /// Every certificate profile the bootstrap seeds, with the key algorithms it seeds them with,
    /// passes the check as stored and when the console saves it back unchanged.
    /// </summary>
    [Fact]
    public async Task Every_profile_the_bootstrap_seeds_passes_the_check()
    {
        using var db = Catalogued();
        // The same calls, with the same usage arrays and key algorithms, as BootstrapModularCA makes.
        BootstrapProfileSeeder.CreateCertProfile(db, "Main CA Certificate Profile", "ca",
            ["Digital Signature", "Key Certificate Signing", "CRL Signing"], [], false, true,
            JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms), "[]", "[]", "P5Y", "P25Y");
        BootstrapProfileSeeder.CreateCertProfile(db, "Main Certificate Profile", "leaf",
            ["Digital Signature", "Key Encipherment"], ["Server Authentication", "Client Authentication", "Email Protection"], false, false,
            EndEntityKeys, "[]", "[]", "P47D", "P397D");
        var signing = new SigningProfileEntity { Name = "signing", AllowedAlgorithms = "[]" };
        db.SigningProfiles.Add(signing);
        db.SaveChanges();
        BootstrapProfileSeeder.SeedInfrastructureCertProfiles(db);
        BootstrapProfileSeeder.SeedStandardCertProfiles(db, signing);

        var seeded = db.CertProfiles.AsEnumerable().ToList();
        Assert.True(seeded.Count >= 2 + 4 + StandardCertProfiles.All.Count, $"only {seeded.Count} profiles seeded");
        Assert.Contains(seeded, p => !p.IsCaProfile && p.AllowedKeyAlgorithms == EndEntityKeys);
        var service = new CertProfileService(db);
        foreach (var profile in seeded)
        {
            Assert.Null(await CertProfileKeyUsageCheck.RefusalAsync(db, profile));
            await service.UpdateAsync(profile.Id, Update(profile, profile.KeyUsages, profile.AllowedKeyAlgorithms));
        }
    }
}
