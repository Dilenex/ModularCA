using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Models.SigningProfiles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The PQC Only save rule for profiles (design section 3, "Profile save"): for a profile owned by a
/// scope in the mode, a save that adds a classical key or signature algorithm, creates a profile
/// with no key algorithm, or moves a profile with classical entries into the scope is refused with
/// <c>MCA-POL-006</c>; classical entries already stored are kept; an instance-wide profile used from
/// a space in the mode is not refused.
/// </summary>
public sealed class PqcOnlyProfileSaveTests
{
    private sealed class Desk
    {
        public ModularCADbContext Db { get; } = InMemoryDbContextFactory.Create();
        public Guid InMode { get; } = Guid.NewGuid();
        public Guid Off { get; } = Guid.NewGuid();
        public Guid CaInMode { get; } = Guid.NewGuid();
        public Guid CaOff { get; } = Guid.NewGuid();
        public Guid CertInMode { get; } = Guid.NewGuid();
        public Guid CertOff { get; } = Guid.NewGuid();

        public Desk(bool instanceInMode = false)
        {
            Db.SecurityPolicies.Add(new SecurityPolicyEntity { PqcOnlySince = instanceInMode ? PqcOnlyWorld.Since : null });
            Db.Spaces.Add(new SpaceEntity { Id = InMode, Name = "Quantum", Slug = "quantum", PqcOnlySince = PqcOnlyWorld.Since });
            Db.Spaces.Add(new SpaceEntity { Id = Off, Name = "Legacy", Slug = "legacy" });
            Db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = CaInMode, Name = "Quantum CA", Label = "quantum-ca", SpaceId = InMode, CertificateId = CertInMode });
            Db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = CaOff, Name = "Legacy CA", Label = "legacy-ca", SpaceId = Off, CertificateId = CertOff });
            Db.SaveChanges();
        }

        public CertProfileService CertProfiles => new(Db);

        public SigningProfileService SigningProfiles => new(Db);

        public static CreateCertProfileRequest Cert(string keys, string signatures = "[]", Guid? ca = null) => new()
        {
            Name = $"profile {Guid.NewGuid():N}"[..20], KeyUsages = "[]", ExtendedKeyUsages = "[]",
            AllowedKeyAlgorithms = keys, AllowedKeySizes = "[]", AllowedSignatureAlgorithms = signatures, CertificateAuthorityId = ca,
        };

        public static UpdateCertProfileRequest Update(CertProfileEntity stored, string keys, string? signatures = null, Guid? ca = null) => new()
        {
            Name = stored.Name, KeyUsages = "[]", ExtendedKeyUsages = "[]", AllowedKeyAlgorithms = keys, AllowedKeySizes = "[]",
            AllowedSignatureAlgorithms = signatures ?? stored.AllowedSignatureAlgorithms, CertificateAuthorityId = ca ?? stored.CertificateAuthorityId,
        };

        public CertProfileEntity Stored(string keys, Guid? space, Guid? ca = null)
        {
            var profile = new CertProfileEntity
            {
                Name = $"stored {Guid.NewGuid():N}"[..20], KeyUsages = "[]", ExtendedKeyUsages = "[]", AllowedKeyAlgorithms = keys,
                AllowedSignatureAlgorithms = "[]", SpaceId = space, CertificateAuthorityId = ca,
            };
            Db.CertProfiles.Add(profile);
            Db.SaveChanges();
            Db.ChangeTracker.Clear();
            return profile;
        }
    }

    private static async Task<string?> CodeOfAsync(Func<Task> act) => await PqcOnlyWorld.RefusalOfAsync(act);

    [Theory]
    [InlineData("[\"RSA\",\"ML-DSA-65\"]", "[]", true)]
    [InlineData("[\"ML-DSA-65\"]", "[\"SHA256withRSA\"]", true)]
    [InlineData("[]", "[]", true)]
    [InlineData("[\"ML-DSA-65\",\"MLDSA65-ECDSA-P256-SHA512\",\"SLH-DSA-SHA2-128F\"]", "[\"ML-DSA-65\"]", false)]
    public async Task A_new_certificate_profile_of_a_space_in_the_mode_lists_only_post_quantum_algorithms(string keys, string signatures, bool refused)
    {
        var desk = new Desk();

        var code = await CodeOfAsync(() => desk.CertProfiles.CreateAsync(Desk.Cert(keys, signatures), desk.InMode));
        var elsewhere = await CodeOfAsync(() => desk.CertProfiles.CreateAsync(Desk.Cert(keys, signatures), desk.Off));

        Assert.Equal(refused ? ErrorCodes.PqcOnlyProfileClassical : null, code);
        Assert.Null(elsewhere);
    }

    [Fact]
    public async Task The_refusal_names_the_classical_algorithms_and_what_to_do()
    {
        var desk = new Desk();
        var refusal = await Assert.ThrowsAsync<ConfigurationValidationException>(() =>
            desk.CertProfiles.CreateAsync(Desk.Cert("[\"RSA\",\"ECDSA\",\"ML-DSA-65\"]"), desk.InMode));

        Assert.Contains("RSA, ECDSA (key algorithms)", refusal.Message);
        Assert.Contains("space 'Quantum' is PQC Only", refusal.Message);
        Assert.Contains("ML-DSA, SLH-DSA or Composite ML-DSA", refusal.Remediation);
        Assert.Empty(desk.Db.CertProfiles);
    }

    [Fact]
    public async Task A_new_profile_that_inherits_may_leave_its_key_list_empty()
    {
        var desk = new Desk();
        var parent = desk.Stored("[\"ML-DSA-65\"]", null);
        var request = Desk.Cert("[]");
        request.InheritsFromId = parent.Id;
        request.InheritanceEnabled = true;

        Assert.Null(await CodeOfAsync(() => desk.CertProfiles.CreateAsync(request, desk.InMode)));
    }

    [Fact]
    public async Task An_update_keeps_the_classical_entries_stored_but_cannot_add_one()
    {
        var desk = new Desk();
        var stored = desk.Stored("[\"RSA\",\"ML-DSA-65\"]", desk.InMode);

        Assert.Null(await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(stored.Id, Desk.Update(stored, "[\"RSA\",\"ML-DSA-65\",\"ML-DSA-87\"]"))));
        desk.Db.ChangeTracker.Clear();
        Assert.Equal(ErrorCodes.PqcOnlyProfileClassical,
            await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(stored.Id, Desk.Update(stored, "[\"RSA\",\"ECDSA\",\"ML-DSA-65\"]"))));
        desk.Db.ChangeTracker.Clear();
        Assert.Equal(ErrorCodes.PqcOnlyProfileClassical,
            await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(stored.Id, Desk.Update(stored, "[\"RSA\",\"ML-DSA-65\"]", "[\"SHA384withECDSA\"]"))));
        desk.Db.ChangeTracker.Clear();
        Assert.Null(await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(stored.Id, Desk.Update(stored, "[\"ML-DSA-65\"]"))));
        desk.Db.ChangeTracker.Clear();
        Assert.Equal("[\"ML-DSA-65\"]", (await desk.Db.CertProfiles.AsNoTracking().SingleAsync()).AllowedKeyAlgorithms);
    }

    [Fact]
    public async Task Moving_a_profile_with_classical_entries_into_a_scope_in_the_mode_is_refused()
    {
        var desk = new Desk();
        var instanceWide = desk.Stored("[\"RSA\",\"ML-DSA-65\"]", null);
        var postQuantum = desk.Stored("[\"ML-DSA-65\"]", null);

        Assert.Equal(ErrorCodes.PqcOnlyProfileClassical,
            await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(instanceWide.Id, Desk.Update(instanceWide, instanceWide.AllowedKeyAlgorithms, ca: desk.CaInMode))));
        desk.Db.ChangeTracker.Clear();
        Assert.Null((await desk.Db.CertProfiles.AsNoTracking().SingleAsync(p => p.Id == instanceWide.Id)).CertificateAuthorityId);
        Assert.Null(await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(postQuantum.Id, Desk.Update(postQuantum, postQuantum.AllowedKeyAlgorithms, ca: desk.CaInMode))));
        desk.Db.ChangeTracker.Clear();
        Assert.Null(await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(instanceWide.Id, Desk.Update(instanceWide, instanceWide.AllowedKeyAlgorithms, ca: desk.CaOff))));
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(true, ErrorCodes.PqcOnlyProfileClassical)]
    public async Task An_instance_wide_profile_is_refused_only_under_the_instances_own_mode(bool instanceInMode, string? expected)
    {
        var desk = new Desk(instanceInMode);
        var stored = desk.Stored("[\"ML-DSA-65\"]", null);

        Assert.Equal(expected, await CodeOfAsync(() => desk.CertProfiles.UpdateAsync(stored.Id, Desk.Update(stored, "[\"ML-DSA-65\",\"RSA\"]"))));
        desk.Db.ChangeTracker.Clear();
        Assert.Equal(expected, await CodeOfAsync(() => desk.CertProfiles.CreateAsync(Desk.Cert("[\"ECDSA\"]"), null)));
    }

    [Fact]
    public async Task A_profile_of_a_space_that_no_longer_exists_is_not_judged()
    {
        var desk = new Desk();
        Assert.Null(await CodeOfAsync(() => desk.CertProfiles.CreateAsync(Desk.Cert("[\"RSA\"]"), Guid.NewGuid())));
    }

    [Theory]
    [InlineData("[\"RSA\",\"ML-DSA-65\"]", true)]
    [InlineData("[]", true)]
    [InlineData("[\"ML-DSA-65\",\"SLH-DSA-SHA2-128F\"]", false)]
    public async Task A_new_signing_profile_of_a_ca_in_the_mode_lists_only_post_quantum_keys(string keys, bool refused)
    {
        var desk = new Desk();

        var code = await CodeOfAsync(() => desk.SigningProfiles.CreateAsync(new CreateSigningProfileRequest { Name = "in mode", AllowedAlgorithms = keys, IssuerId = desk.CertInMode }));
        var elsewhere = await CodeOfAsync(() => desk.SigningProfiles.CreateAsync(new CreateSigningProfileRequest { Name = "off", AllowedAlgorithms = keys, IssuerId = desk.CertOff }));
        var issuerless = await CodeOfAsync(() => desk.SigningProfiles.CreateAsync(new CreateSigningProfileRequest { Name = "none", AllowedAlgorithms = keys }));

        Assert.Equal(refused ? ErrorCodes.PqcOnlyProfileClassical : null, code);
        Assert.Null(elsewhere);
        Assert.Null(issuerless);
    }

    [Fact]
    public async Task A_signing_profile_update_keeps_stored_classical_keys_cannot_add_one_and_cannot_move_classical_keys_in()
    {
        var desk = new Desk();
        var inMode = new SigningProfileEntity { Name = "in mode", AllowedAlgorithms = "[\"RSA\",\"ML-DSA-65\"]", IssuerId = desk.CertInMode };
        var off = new SigningProfileEntity { Name = "off", AllowedAlgorithms = "[\"RSA\"]", IssuerId = desk.CertOff };
        desk.Db.SigningProfiles.AddRange(inMode, off);
        await desk.Db.SaveChangesAsync();
        UpdateSigningProfileRequest Update(SigningProfileEntity p, string keys, Guid? issuer) => new() { Name = p.Name, AllowedAlgorithms = keys, IssuerId = issuer };

        Assert.Null(await CodeOfAsync(() => desk.SigningProfiles.UpdateAsync(inMode.Id, Update(inMode, "[\"RSA\",\"ML-DSA-65\"]", desk.CertInMode))));
        Assert.Equal(ErrorCodes.PqcOnlyProfileClassical,
            await CodeOfAsync(() => desk.SigningProfiles.UpdateAsync(inMode.Id, Update(inMode, "[\"RSA\",\"ECDSA\",\"ML-DSA-65\"]", desk.CertInMode))));
        Assert.Equal(ErrorCodes.PqcOnlyProfileClassical,
            await CodeOfAsync(() => desk.SigningProfiles.UpdateAsync(off.Id, Update(off, "[\"RSA\"]", desk.CertInMode))));
        Assert.Null(await CodeOfAsync(() => desk.SigningProfiles.UpdateAsync(off.Id, Update(off, "[\"RSA\",\"ECDSA\"]", desk.CertOff))));
    }
}
