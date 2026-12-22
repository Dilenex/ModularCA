using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Bootstrap;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The shapes a stored key usage or extended key usage list can take that are not a list of usages.
/// Blank text and a JSON <c>null</c> are no list: a policy file cannot store them, a child is held
/// to a parent's, and issuance refuses. An array with no entries, however it is spaced, is an empty
/// list: it restricts nothing, and a child's own list stands.
/// </summary>
public sealed class UsageListShapeTests
{
    private const string ClientAuth = "1.3.6.1.5.5.7.3.2";

    /// <summary>A database whose catalog is the one a new install gets.</summary>
    private static ModularCADbContext Catalogued()
    {
        var db = InMemoryDbContextFactory.Create();
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        return db;
    }

    private static ProfileResolutionService Profiles(ModularCADbContext db) => new(db, NullLogger<ProfileResolutionService>.Instance);

    private static IssuanceValidationService Issuance(ModularCADbContext db) => new(db, NullLogger<IssuanceValidationService>.Instance);

    /// <summary>The effective profile of a child with <paramref name="child"/>'s usages under a parent with <paramref name="parent"/>'s, both lists alike.</summary>
    private static async Task<(EffectiveCertProfile Effective, List<string> InheritanceErrors)> InheritAsync(
        ModularCADbContext db, (string Ku, string Eku) parent, (string Ku, string Eku) child)
    {
        var p = new CertProfileEntity { Id = Guid.NewGuid(), Name = "parent", KeyUsages = parent.Ku, ExtendedKeyUsages = parent.Eku };
        var c = new CertProfileEntity
        {
            Id = Guid.NewGuid(), Name = "child", InheritanceEnabled = true, InheritsFromId = p.Id, KeyUsages = child.Ku, ExtendedKeyUsages = child.Eku,
        };
        db.CertProfiles.AddRange(p, c);
        await db.SaveChangesAsync();
        return (await Profiles(db).ResolveCertProfileAsync(c.Id), await Profiles(db).ValidateCertProfileInheritanceAsync(c.Id));
    }

    private static readonly (string Ku, string Eku) Listed = ("[\"digitalSignature\"]", $"[\"{ClientAuth}\"]");

    private static void RefusesBoth(ModularCADbContext db, EffectiveCertProfile effective)
    {
        Assert.Equal(ErrorCodes.ConfigurationRefused,
            Assert.Throws<ConfigurationValidationException>(() => Issuance(db).SetupAllowedStandardOids(effective.KeyUsages)).Code);
        Assert.Equal(ErrorCodes.ConfigurationRefused,
            Assert.Throws<ConfigurationValidationException>(() => Issuance(db).SetupAllowedExtendedOids(effective.ExtendedKeyUsages, "[]", allowNoExtendedKeyUsage: true)).Code);
    }

    [Theory]
    [InlineData(" ")]
    [InlineData("\t\n")]
    [InlineData("null")]
    [InlineData(" null ")]
    public async Task A_child_of_a_parent_whose_usages_are_no_list_is_refused_at_issuance(string shape)
    {
        using var db = Catalogued();

        var (effective, errors) = await InheritAsync(db, (shape, shape), Listed);

        RefusesBoth(db, effective);
        Assert.Contains(errors, e => e.StartsWith("KeyUsages:", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.StartsWith("ExtendedKeyUsages:", StringComparison.Ordinal));
    }

    /// <summary>The profile's own list in such a shape: refused alone and under a parent that lists nothing, and replaced by the parent's usages when it lists some.</summary>
    [Theory]
    [InlineData(" ")]
    [InlineData("null")]
    public async Task A_profile_whose_own_usages_are_no_list_never_issues_without_the_extensions(string shape)
    {
        using var db = Catalogued();
        var alone = new CertProfileEntity { Id = Guid.NewGuid(), Name = "alone", KeyUsages = shape, ExtendedKeyUsages = shape };
        db.CertProfiles.Add(alone);
        await db.SaveChangesAsync();

        RefusesBoth(db, await Profiles(db).ResolveCertProfileAsync(alone.Id));
        RefusesBoth(db, (await InheritAsync(db, ("[]", "[]"), (shape, shape))).Effective);

        var inherited = (await InheritAsync(db, Listed, (shape, shape))).Effective;
        Assert.Equal(["digitalSignature"], Issuance(db).SetupAllowedStandardOids(inherited.KeyUsages));
        Assert.Equal([ClientAuth], Issuance(db).SetupAllowedExtendedOids(inherited.ExtendedKeyUsages, "[]"));
    }

    /// <summary>An empty array restricts nothing however it is spaced: the child's own usages are issued, not the parent's none.</summary>
    [Theory]
    [InlineData("[]")]
    [InlineData("[ ]")]
    [InlineData(" [\n] ")]
    public async Task A_child_of_a_parent_with_an_empty_array_keeps_its_own_usages(string empty)
    {
        using var db = Catalogued();

        var (effective, errors) = await InheritAsync(db, (empty, empty), Listed);

        Assert.Empty(errors);
        Assert.Equal(["digitalSignature"], Issuance(db).SetupAllowedStandardOids(effective.KeyUsages));
        Assert.Equal([ClientAuth], Issuance(db).SetupAllowedExtendedOids(effective.ExtendedKeyUsages, "[]"));
    }

    /// <summary>An empty array still means a certificate with neither extension, for a profile that lists no usages on purpose.</summary>
    [Theory]
    [InlineData("[]")]
    [InlineData("[ ]")]
    public void An_empty_array_still_asks_for_no_usages(string empty)
    {
        using var db = Catalogued();

        Assert.Empty(Issuance(db).SetupAllowedStandardOids(empty));
        Assert.Empty(Issuance(db).SetupAllowedExtendedOids(empty, "[]"));
        Assert.Empty(Issuance(db).SetupAllowedExtendedOids("", "[]"));
    }

    /// <summary>The key lists share the clamp: a parent's empty list, however it is written, leaves the child's restriction in place.</summary>
    [Theory]
    [InlineData("[ ]")]
    [InlineData("null")]
    public async Task A_parents_empty_key_list_does_not_replace_the_childs(string empty)
    {
        using var db = Catalogued();
        var certProfile = Guid.NewGuid().ToString();
        var parent = new CertProfileEntity { Id = Guid.NewGuid(), Name = "p", AllowedKeyAlgorithms = empty, AllowedKeySizes = empty, AllowedSignatureAlgorithms = empty };
        var child = new CertProfileEntity
        {
            Id = Guid.NewGuid(), Name = "c", InheritanceEnabled = true, InheritsFromId = parent.Id,
            AllowedKeyAlgorithms = "[\"RSA\"]", AllowedKeySizes = "[\"4096\"]", AllowedSignatureAlgorithms = "[\"SHA256withRSA\"]",
        };
        var requestParent = new RequestProfileEntity { Id = Guid.NewGuid(), Name = "rp", AllowedCertProfileIds = empty };
        var requestChild = new RequestProfileEntity
        {
            Id = Guid.NewGuid(), Name = "rc", InheritanceEnabled = true, InheritsFromId = requestParent.Id, AllowedCertProfileIds = $"[\"{certProfile}\"]",
        };
        db.AddRange(parent, child, requestParent, requestChild);
        await db.SaveChangesAsync();

        var effective = await Profiles(db).ResolveCertProfileAsync(child.Id);
        Assert.Equal("[\"RSA\"]", effective.AllowedKeyAlgorithms);
        Assert.Equal("[\"4096\"]", effective.AllowedKeySizes);
        Assert.Equal("[\"SHA256withRSA\"]", effective.AllowedSignatureAlgorithms);
        Assert.Equal($"[\"{certProfile}\"]", (await Profiles(db).ResolveRequestProfileAsync(requestChild.Id)).AllowedCertProfileIds);
    }

    // ---- the doors -----------------------------------------------------------------------------

    private static Task<PolicySyncResult> SyncAsync(ModularCADbContext db, string yaml)
        => new PolicySyncService(db, NullLogger<PolicySyncService>.Instance).SyncFromYamlAsync(yaml, "cert");

    [Theory]
    [InlineData("keyUsages", " ")]
    [InlineData("keyUsages", "null")]
    [InlineData("extendedKeyUsages", " ")]
    [InlineData("extendedKeyUsages", "null")]
    public async Task A_policy_file_cannot_store_a_usage_list_that_is_no_list(string key, string shape)
    {
        using var db = Catalogued();
        var other = key == "keyUsages" ? "extendedKeyUsages" : "keyUsages";
        db.CertProfiles.Add(new CertProfileEntity { Name = "Stored", KeyUsages = "[\"digitalSignature\"]", ExtendedKeyUsages = $"[\"{ClientAuth}\"]" });
        await db.SaveChangesAsync();

        var result = await SyncAsync(db, $"""
            profiles:
              - name: Stored
                {key}: '{shape}'
                {other}: '[]'
              - name: New
                {key}: '{shape}'
                {other}: '[]'
            """);

        Assert.Equal(2, result.Errors.Count);
        Assert.All(result.Errors, e => Assert.Contains(key, e));
        var kept = Assert.Single(db.CertProfiles.ToList());
        Assert.Equal(("[\"digitalSignature\"]", $"[\"{ClientAuth}\"]"), (kept.KeyUsages, kept.ExtendedKeyUsages));
    }

    [Fact]
    public async Task A_policy_file_stores_an_empty_array_one_way_and_a_second_sync_changes_nothing()
    {
        using var db = Catalogued();
        const string yaml = """
            profiles:
              - name: None
                keyUsages: '[ ]'
                extendedKeyUsages: ' [ ] '
              - name: Left out
              - name: List
                keyUsages: 'Digital Signature, Key Encipherment'
                extendedKeyUsages: 'null'
            """;
        var first = await SyncAsync(db, yaml.Replace("'null'", "null"));

        Assert.Empty(first.Errors);
        var none = db.CertProfiles.Single(p => p.Name == "None");
        Assert.Equal(("[]", "[]"), (none.KeyUsages, none.ExtendedKeyUsages));
        Assert.Equal("Digital Signature, Key Encipherment", db.CertProfiles.Single(p => p.Name == "List").KeyUsages);
        Assert.Equal(3, (await SyncAsync(db, yaml.Replace("'null'", "null"))).Unchanged);
    }

    /// <summary>The console's create stores each of these shapes as the empty list it means there.</summary>
    [Theory]
    [InlineData(" ")]
    [InlineData("null")]
    [InlineData("[ ]")]
    public async Task The_console_stores_an_empty_usage_list_one_way(string shape)
    {
        using var db = Catalogued();

        await new CertProfileService(db).CreateAsync(new CreateCertProfileRequest
        {
            Name = "console", KeyUsages = shape, ExtendedKeyUsages = shape, ValidityPeriodMax = "P365D",
        });

        var stored = Assert.Single(db.CertProfiles.ToList());
        Assert.Equal(("[]", "[]"), (stored.KeyUsages, stored.ExtendedKeyUsages));
    }

    /// <summary>
    /// The save check reads the shapes as issuance does: a child of a profile whose list is no list
    /// is refused, one under an empty array is not, and so is a stored candidate's own.
    /// </summary>
    [Theory]
    [InlineData(" ", false)]
    [InlineData("null", false)]
    [InlineData("Digital Signature, Key Encipherment", false)]
    [InlineData("[ ]", true)]
    public async Task The_save_check_refuses_a_list_issuance_cannot_read(string shape, bool saves)
    {
        foreach (var keyUsages in new[] { true, false })
        {
            using var db = Catalogued();
            var parent = new CertProfileEntity
            {
                Id = Guid.NewGuid(), Name = "parent", KeyUsages = keyUsages ? shape : "[]", ExtendedKeyUsages = keyUsages ? "[]" : shape,
            };
            db.CertProfiles.Add(parent);
            await db.SaveChangesAsync();
            Task Create() => new CertProfileService(db).CreateAsync(new CreateCertProfileRequest
            {
                Name = "child", KeyUsages = Listed.Ku, ExtendedKeyUsages = Listed.Eku, ValidityPeriodMax = "P365D",
                InheritsFromId = parent.Id, InheritanceEnabled = true,
            });

            if (saves)
                await Create();
            else
                Assert.Equal(ErrorCodes.ConfigurationRefused, (await Assert.ThrowsAsync<ConfigurationValidationException>(Create)).Code);
        }

        using var own = Catalogued();
        var candidate = new CertProfileEntity { Name = "own", KeyUsages = shape, ExtendedKeyUsages = "[]" };
        // A comma-separated list of its own is what a policy file may write; issuance refuses it.
        Assert.Equal(saves || shape.Contains(','), await CertProfileKeyUsageCheck.RefusalAsync(own, candidate) == null);
    }

    // ---- end to end ------------------------------------------------------------------------------

    /// <summary>
    /// Issuance under a child whose parent's lists are not lists signs nothing, and under a
    /// parent with an empty array the certificate carries the child's usages.
    /// </summary>
    [Theory]
    [InlineData(" ", false)]
    [InlineData("null", false)]
    [InlineData("[ ]", true)]
    public async Task No_certificate_is_issued_without_the_usage_extensions_its_profile_lists(string parentList, bool issues)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("Usage Root", null, null);
        w.Db.SigningProfiles.Single(p => p.IssuerId == root.CertificateId).AllowedEKUs = "[]";
        var parent = new CertProfileEntity
        {
            Name = "usage-parent", KeyUsages = parentList, ExtendedKeyUsages = parentList,
            AllowedKeySizes = "[]", AllowedSignatureAlgorithms = "[]", ValidityPeriodMax = "P10Y",
        };
        w.Db.CertProfiles.Add(parent);
        var leaf = w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId);
        (leaf.InheritanceEnabled, leaf.InheritsFromId, leaf.KeyUsages) = (true, parent.Id, "[\"digitalSignature\"]");
        await w.Db.SaveChangesAsync();
        var before = w.Db.Certificates.Count();

        if (!issues)
        {
            var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => w.IssueLeafAsync(root, "CN=leaf", ["DNS:leaf.example"]));
            Assert.Equal(ErrorCodes.ConfigurationRefused, refused.Code);
            Assert.Equal(before, w.Db.Certificates.Count());
            return;
        }
        var cert = CertificateUtil.ParseFromPem((await w.IssueLeafAsync(root, "CN=leaf", ["DNS:leaf.example"])).Pem);
        Assert.Equal([ClientAuth], cert.GetExtendedKeyUsage().Select(o => o.Id));
        Assert.NotNull(cert.GetExtensionValue(X509Extensions.KeyUsage));
    }
}
