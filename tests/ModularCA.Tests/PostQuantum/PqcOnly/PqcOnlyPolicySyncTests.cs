using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Bootstrap;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The policy sync (the YAML import, <see cref="PolicySyncService"/>) applies PQC Only's profile
/// save rule as the console's saves do: in a scope in the mode, an entry that adds a classical key
/// or signature algorithm to a profile, or creates a profile with a classical or empty key list, is
/// skipped with the rule's refusal and its code (<c>MCA-POL-006</c>); the other entries are synced;
/// classical entries a profile already lists are kept; and outside the mode nothing changes.
/// </summary>
public sealed class PqcOnlyPolicySyncTests
{
    private static ModularCADbContext Catalogued(bool instanceInMode)
    {
        var db = InMemoryDbContextFactory.Create();
        BootstrapProfileSeeder.LoadOidsToDb(db, YamlOIDLoader.GetDefaultOIDConfig());
        db.SecurityPolicies.Add(new SecurityPolicyEntity { PqcOnlySince = instanceInMode ? PqcOnlyWorld.Since : null });
        db.SaveChanges();
        return db;
    }

    private static Task<PolicySyncResult> SyncAsync(ModularCADbContext db, string yaml, string type = "cert")
        => new PolicySyncService(db, NullLogger<PolicySyncService>.Instance).SyncFromYamlAsync(yaml, type);

    private static CertProfileEntity Profile(ModularCADbContext db, string name, string keys, string signatures = "[]", Guid? spaceId = null)
    {
        var profile = new CertProfileEntity
        {
            Name = name, KeyUsages = "[\"digitalSignature\"]", ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.2\"]",
            AllowedKeyAlgorithms = keys, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = signatures, ValidityPeriodMax = "P1Y", SpaceId = spaceId,
        };
        db.CertProfiles.Add(profile);
        db.SaveChanges();
        return profile;
    }

    private static string Entry(string name, string keys, string signatures = "[]") => $"""
          - name: {name}
            keyUsages: '["digitalSignature"]'
            extendedKeyUsages: '["1.3.6.1.5.5.7.3.2"]'
            allowedKeyAlgorithms: '{keys}'
            allowedSignatureAlgorithms: '{signatures}'
            validityPeriodMax: P1Y
        """;

    [Fact]
    public async Task An_import_that_adds_a_classical_algorithm_under_the_instance_mode_is_refused_and_the_rest_is_synced()
    {
        using var db = Catalogued(instanceInMode: true);
        var existing = Profile(db, "Client PQ", "[\"ML-DSA-65\"]", "[\"ML-DSA-65\"]");
        var legacy = Profile(db, "Client Legacy", "[\"RSA\",\"ML-DSA-65\"]", "[\"ML-DSA-65\"]");

        var result = await SyncAsync(db, "profiles:\n"
            + Entry("Client PQ", "[\"ML-DSA-65\",\"RSA\"]", "[\"ML-DSA-65\"]") + "\n"
            + Entry("Client PQ Signatures", "[\"ML-DSA-65\"]", "[\"SHA256withECDSA\"]") + "\n"
            + Entry("Client Legacy", "[\"RSA\",\"ML-DSA-65\",\"ML-DSA-87\"]", "[\"ML-DSA-65\"]") + "\n"
            + Entry("New Classical", "[\"ECDSA\"]") + "\n"
            + Entry("New Empty", "[]") + "\n"
            + Entry("New PQ", "[\"ML-DSA-44\",\"SLH-DSA-SHA2-128F\"]", "[\"ML-DSA-44\"]"));

        // Refused: a classical key added to a stored profile, a classical signature on a new one, a new classical or empty key list.
        Assert.Contains(result.Errors, e => e.Contains("'Client PQ' was not updated", StringComparison.Ordinal)
            && e.Contains("RSA (key algorithms)", StringComparison.Ordinal) && e.Contains(ErrorCodes.PqcOnlyProfileClassical, StringComparison.Ordinal));
        Assert.Contains(result.Errors, e => e.Contains("'Client PQ Signatures' was not synced", StringComparison.Ordinal)
            && e.Contains("SHA256withECDSA (signature algorithms)", StringComparison.Ordinal));
        Assert.Contains(result.Errors, e => e.Contains("'New Classical' was not synced", StringComparison.Ordinal) && e.Contains("PQC Only", StringComparison.Ordinal));
        Assert.Contains(result.Errors, e => e.Contains("'New Empty' was not synced", StringComparison.Ordinal) && e.Contains("must list its key algorithms", StringComparison.Ordinal));
        Assert.Equal(4, result.Errors.Count);
        Assert.Equal("[\"ML-DSA-65\"]", db.CertProfiles.Single(p => p.Id == existing.Id).AllowedKeyAlgorithms);
        Assert.False(db.CertProfiles.Any(p => p.Name == "New Classical" || p.Name == "New Empty" || p.Name == "Client PQ Signatures"));

        // Synced: a classical entry the profile already had is kept, a post-quantum one is added; a new post-quantum profile is created.
        Assert.Equal("[\"RSA\",\"ML-DSA-65\",\"ML-DSA-87\"]", db.CertProfiles.Single(p => p.Id == legacy.Id).AllowedKeyAlgorithms);
        Assert.Single(db.CertProfiles, p => p.Name == "New PQ");
        Assert.Equal(1, result.Created);
        Assert.Equal(1, result.Updated);
    }

    [Fact]
    public async Task A_profile_of_a_space_in_the_mode_is_refused_and_one_of_a_space_out_of_it_is_synced()
    {
        using var db = Catalogued(instanceInMode: false);
        var inMode = new SpaceEntity { Name = "PQ Space", Slug = "pq-space", PqcOnlySince = PqcOnlyWorld.Since };
        var outOfMode = new SpaceEntity { Name = "Classical Space", Slug = "classical-space" };
        db.Spaces.AddRange(inMode, outOfMode);
        db.SaveChanges();
        Profile(db, "Space PQ", "[\"ML-DSA-65\"]", spaceId: inMode.Id);
        var classical = Profile(db, "Space Classical", "[\"ML-DSA-65\"]", spaceId: outOfMode.Id);

        var result = await SyncAsync(db, "profiles:\n"
            + Entry("Space PQ", "[\"ML-DSA-65\",\"ECDSA\"]") + "\n"
            + Entry("Space Classical", "[\"ML-DSA-65\",\"ECDSA\"]") + "\n"
            + Entry("Instance Classical", "[\"RSA\"]"));

        var error = Assert.Single(result.Errors);
        Assert.Contains("'Space PQ' was not updated", error, StringComparison.Ordinal);
        Assert.Contains("space 'PQ Space' is PQC Only", error, StringComparison.Ordinal);
        Assert.Contains(ErrorCodes.PqcOnlyProfileClassical, error, StringComparison.Ordinal);
        Assert.Equal("[\"ML-DSA-65\",\"ECDSA\"]", db.CertProfiles.Single(p => p.Id == classical.Id).AllowedKeyAlgorithms);
        Assert.Single(db.CertProfiles, p => p.Name == "Instance Classical");
    }

    [Fact]
    public async Task A_signing_profile_of_a_ca_in_the_mode_gains_no_classical_key_from_an_import()
    {
        using var db = Catalogued(instanceInMode: false);
        var space = new SpaceEntity { Name = "PQ Space", Slug = "pq-space", PqcOnlySince = PqcOnlyWorld.Since };
        db.Spaces.Add(space);
        var certificateId = Guid.NewGuid();
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "PQ Root", Label = "pq-root", Type = "Root", SpaceId = space.Id, CertificateId = certificateId });
        db.SigningProfiles.Add(new SigningProfileEntity { Name = "PQ Root Signing", AllowedAlgorithms = "[\"ML-DSA-65\"]", AllowedEKUs = "[]", IssuerId = certificateId });
        db.SigningProfiles.Add(new SigningProfileEntity { Name = "Unbound Signing", AllowedAlgorithms = "[\"ML-DSA-65\"]", AllowedEKUs = "[]" });
        db.SaveChanges();

        var result = await SyncAsync(db, """
            profiles:
              - name: PQ Root Signing
                allowedAlgorithms: '["ML-DSA-65","RSA"]'
                allowedEKUs: '[]'
              - name: Unbound Signing
                allowedAlgorithms: '["ML-DSA-65","RSA"]'
                allowedEKUs: '[]'
            """, "signing");

        var error = Assert.Single(result.Errors);
        Assert.Contains("Signing profile 'PQ Root Signing' not synced", error, StringComparison.Ordinal);
        Assert.Contains("RSA (key algorithms)", error, StringComparison.Ordinal);
        Assert.Contains(ErrorCodes.PqcOnlyProfileClassical, error, StringComparison.Ordinal);
        Assert.Equal("[\"ML-DSA-65\"]", db.SigningProfiles.Single(p => p.Name == "PQ Root Signing").AllowedAlgorithms);
        // A profile no CA issues from belongs to no scope, as in the console.
        Assert.Equal("[\"ML-DSA-65\",\"RSA\"]", db.SigningProfiles.Single(p => p.Name == "Unbound Signing").AllowedAlgorithms);
    }

    [Fact]
    public async Task Out_of_the_mode_an_import_adds_classical_algorithms_as_before()
    {
        using var db = Catalogued(instanceInMode: false);
        var profile = Profile(db, "Client", "[\"ML-DSA-65\"]");

        var result = await SyncAsync(db, "profiles:\n" + Entry("Client", "[\"ML-DSA-65\",\"RSA\"]") + "\n" + Entry("New Classical", "[\"ECDSA\"]"));

        Assert.Empty(result.Errors);
        Assert.Equal("[\"ML-DSA-65\",\"RSA\"]", db.CertProfiles.Single(p => p.Id == profile.Id).AllowedKeyAlgorithms);
        Assert.Single(db.CertProfiles, p => p.Name == "New Classical");
    }
}
