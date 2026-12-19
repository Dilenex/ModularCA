using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.ProfileUsage;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// One place answers what uses a profile, for the six kinds, and every delete goes through it: a
/// profile anything still uses, or one with history, is refused (409) naming the users the
/// caller may see, at most five, and counting the rest; a user in a space the caller cannot see
/// is counted, never named. Nothing the database would cascade or null is reached first.
/// </summary>
public sealed class ProfileUsageTests
{
    private static CertProfileEntity CertProfile(string name, Guid? spaceId = null, Guid? caId = null, Guid? parent = null, bool inherits = true) => new()
    {
        Name = name, KeyUsages = "[]", ExtendedKeyUsages = "[]", SpaceId = spaceId, CertificateAuthorityId = caId,
        InheritsFromId = parent, InheritanceEnabled = parent != null && inherits,
    };

    private static (CertificateAuthorityEntity Ca, Guid CertId) Ca(ModularCADbContext db, string name, Guid? spaceId = null)
    {
        var certId = Guid.NewGuid();
        var ca = new CertificateAuthorityEntity { Name = name, Label = name.ToLowerInvariant().Replace(' ', '-'), SpaceId = spaceId, CertificateId = certId, IsEnabled = true };
        db.CertificateAuthorities.Add(ca);
        return (ca, certId);
    }

    [Fact]
    public async Task A_certificate_profile_in_use_is_not_deleted_and_names_its_users()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, caCert) = Ca(db, "Issuing CA");
        var profile = CertProfile("Servers");
        db.CertProfiles.Add(profile);
        var signing = new SigningProfileEntity { Name = "Issuing signing", IssuerId = caCert };
        db.SigningProfiles.Add(signing);
        db.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity { CertProfileId = profile.Id, SigningProfileId = signing.Id });
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "ACME", CertProfileId = profile.Id });
        db.ProtocolDefaults.Add(new ProtocolDefaultEntity { Protocol = "EST", CertProfileId = profile.Id });
        db.CertificateTemplates.Add(new CertificateTemplateEntity { Name = "Web Server", CaId = ca.Id, CertProfileId = profile.Id, SigningProfileId = signing.Id });
        db.RequestProfiles.Add(new RequestProfileEntity { Name = "Web requests", AllowedCertProfileIds = $"[\"{profile.Id}\"]" });
        db.CertProfiles.Add(CertProfile("Short servers", parent: profile.Id));
        db.EnrollmentTokens.Add(new EnrollmentTokenEntity { Token = "h", ExpiresAt = DateTime.UtcNow.AddDays(1), UsesRemaining = 1, CertProfileId = profile.Id });
        db.CertificateRequests.Add(new CertRequestEntity { CSR = "x", Subject = "CN=a", Status = "PendingApproval", CertProfileId = profile.Id });
        await db.SaveChangesAsync();

        var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Certificate, profile.Id))!;
        Assert.Equal(
            [ProfileUserKinds.Protocol, ProfileUserKinds.ProtocolDefault, ProfileUserKinds.Template, ProfileUserKinds.RequestProfile, ProfileUserKinds.SigningProfile, ProfileUserKinds.ChildCertProfile],
            usage.Users.Select(u => u.Kind));
        Assert.Equal(1, usage.EnrollmentTokens);
        Assert.Equal(1, usage.OpenRequests);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => new CertProfileService(db).DeleteAsync(profile.Id));
        Assert.Equal(ErrorCodes.CertProfileInUse, refused.Code);
        Assert.Contains("ACME on Issuing CA", refused.Message);
        Assert.Contains("template 'Web Server'", refused.Message);
        Assert.Contains("request profile 'Web requests'", refused.Message);
        Assert.Contains("1 more", refused.Message);
        Assert.Contains("1 enrollment credential", refused.Message);
        Assert.Contains("1 request waiting for approval or issuance", refused.Message);
        Assert.Contains(db.CertProfiles, p => p.Id == profile.Id);
        Assert.Single(db.CertificateTemplates);
        Assert.Equal(profile.Id, db.CertProfiles.Single(p => p.Name == "Short servers").InheritsFromId);
    }

    [Fact]
    public async Task A_child_with_inheritance_off_still_counts_and_says_so()
    {
        using var db = InMemoryDbContextFactory.Create();
        var parent = CertProfile("Parent");
        db.CertProfiles.AddRange(parent, CertProfile("Dormant child", parent: parent.Id, inherits: false));
        await db.SaveChangesAsync();

        var user = Assert.Single((await ProfileUsage.ForAsync(db, ProfileKind.Certificate, parent.Id))!.Users);
        Assert.Equal("inheritance off", user.Detail);
        await Assert.ThrowsAsync<ResourceConflictException>(() => new CertProfileService(db).DeleteAsync(parent.Id));
    }

    [Fact]
    public async Task A_user_in_a_space_the_caller_cannot_see_is_counted_not_named()
    {
        using var db = InMemoryDbContextFactory.Create();
        var mine = Guid.NewGuid();
        var theirs = Guid.NewGuid();
        var (ownCa, _) = Ca(db, "Own CA", mine);
        var (otherCa, _) = Ca(db, "Secret CA", theirs);
        var profile = CertProfile("Shared");
        db.CertProfiles.Add(profile);
        db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = ownCa.Id, Protocol = "EST", CertProfileId = profile.Id },
            new CaProtocolConfigEntity { CaId = otherCa.Id, Protocol = "ACME", CertProfileId = profile.Id });
        db.RequestProfiles.Add(new RequestProfileEntity { Name = "Secret requests", CertificateAuthorityId = otherCa.Id, DefaultCertProfileId = profile.Id });
        await db.SaveChangesAsync();
        bool Sees(Guid? space) => space == mine;

        var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Certificate, profile.Id, Sees))!;
        Assert.Equal("Own CA", Assert.Single(usage.Users).Name);
        Assert.Equal(2, usage.HiddenUsers);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => new CertProfileService(db).DeleteAsync(profile.Id, Sees));
        Assert.Contains("EST on Own CA", refused.Message);
        Assert.Contains("2 in spaces you cannot see", refused.Message);
        Assert.DoesNotContain("Secret", refused.Message);
    }

    [Fact]
    public async Task A_refusal_names_five_users_then_says_how_many_more()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profile = CertProfile("Popular");
        db.CertProfiles.Add(profile);
        for (var i = 1; i <= 8; i++)
            db.RequestProfiles.Add(new RequestProfileEntity { Name = $"Requests {i}", DefaultCertProfileId = profile.Id });
        await db.SaveChangesAsync();

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => new CertProfileService(db).DeleteAsync(profile.Id));
        Assert.Equal(5, refused.Message.Split("request profile '").Length - 1);
        Assert.Contains("and 3 more", refused.Message);
    }

    [Fact]
    public async Task A_profile_with_history_is_kept_and_one_with_none_is_deleted()
    {
        using var db = InMemoryDbContextFactory.Create();
        var used = CertProfile("Used once");
        var unused = CertProfile("Never used");
        db.CertProfiles.AddRange(used, unused);
        db.CertificateRequests.Add(new CertRequestEntity { CSR = "x", Subject = "CN=a", Status = "Issued", CertProfileId = used.Id });
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "01", SubjectDN = "CN=a", Issuer = "CN=CA", Pem = "x",
            NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(1), CertProfileId = used.Id,
        });
        await db.SaveChangesAsync();
        var service = new CertProfileService(db);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => service.DeleteAsync(used.Id));
        Assert.Contains("1 past request and 1 certificate name it", refused.Message);
        Assert.Contains("history", refused.Message);
        Assert.Contains(db.CertProfiles, p => p.Id == used.Id);

        await service.DeleteAsync(unused.Id);
        Assert.DoesNotContain(db.CertProfiles, p => p.Id == unused.Id);
        Assert.Null(await ProfileUsage.ForAsync(db, ProfileKind.Certificate, unused.Id));
    }

    [Fact]
    public async Task A_signing_profile_a_template_names_or_a_ca_needs_is_not_deleted()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, caCert) = Ca(db, "Issuing CA");
        var only = new SigningProfileEntity { Name = "Only one", IssuerId = caCert };
        db.SigningProfiles.Add(only);
        var cert = CertProfile("Leaf");
        db.CertProfiles.Add(cert);
        await db.SaveChangesAsync();
        var service = new SigningProfileService(db);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => service.DeleteAsync(only.Id));
        Assert.Equal(ErrorCodes.ProfileInUse, refused.Code);
        Assert.Contains("Issuing CA, as its only signing profile", refused.Message);

        var second = new SigningProfileEntity { Name = "Second", IssuerId = caCert };
        db.SigningProfiles.Add(second);
        db.CertificateTemplates.Add(new CertificateTemplateEntity { Name = "Workstation", CaId = ca.Id, CertProfileId = cert.Id, SigningProfileId = only.Id });
        await db.SaveChangesAsync();
        refused = await Assert.ThrowsAsync<ResourceConflictException>(() => service.DeleteAsync(only.Id));
        Assert.Contains("template 'Workstation'", refused.Message);
        Assert.DoesNotContain("only signing profile", refused.Message);
        Assert.Single(db.CertificateTemplates);

        db.CertificateTemplates.RemoveRange(db.CertificateTemplates);
        await db.SaveChangesAsync();
        await service.DeleteAsync(only.Id);
        Assert.DoesNotContain(db.SigningProfiles, p => p.Id == only.Id);
    }

    [Fact]
    public async Task A_request_profile_a_protocol_or_a_child_names_is_not_deleted()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = Ca(db, "Issuing CA");
        var parent = new RequestProfileEntity { Name = "Base" };
        var child = new RequestProfileEntity { Name = "Servers", InheritsFromId = parent.Id, InheritanceEnabled = true };
        db.RequestProfiles.AddRange(parent, child);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "EST", RequestProfileId = child.Id });
        await db.SaveChangesAsync();
        var service = new RequestProfileService(db);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => service.DeleteAsync(parent.Id));
        Assert.Contains("request profile 'Servers', which inherits from it", refused.Message);
        refused = await Assert.ThrowsAsync<ResourceConflictException>(() => service.DeleteAsync(child.Id));
        Assert.Contains("EST on Issuing CA", refused.Message);
        Assert.Equal(2, db.RequestProfiles.Count());
    }

    /// <summary>
    /// A request profile a protocol default for new CAs names is in use: deleting it would leave
    /// CAs created later taking any names without approval. The instance's default is named; a
    /// space's is named to a caller of that space and counted for anyone else.
    /// </summary>
    [Fact]
    public async Task A_request_profile_a_protocol_default_names_is_listed_and_not_deleted()
    {
        using var db = InMemoryDbContextFactory.Create();
        var mine = Guid.NewGuid();
        var theirs = Guid.NewGuid();
        db.Spaces.AddRange(new SpaceEntity { Id = mine, Name = "Staging", Slug = "staging" }, new SpaceEntity { Id = theirs, Name = "Secret Space", Slug = "secret" });
        var profile = new RequestProfileEntity { Name = "Devices" };
        db.RequestProfiles.Add(profile);
        db.ProtocolDefaults.AddRange(
            new ProtocolDefaultEntity { Protocol = "EST", RequestProfileId = profile.Id },
            new ProtocolDefaultEntity { Protocol = "SCEP", SpaceId = mine, RequestProfileId = profile.Id },
            new ProtocolDefaultEntity { Protocol = "CMP", SpaceId = theirs, RequestProfileId = profile.Id });
        await db.SaveChangesAsync();
        bool Sees(Guid? space) => space == null || space == mine;

        var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Request, profile.Id, Sees))!;
        Assert.All(usage.Users, u => Assert.Equal(ProfileUserKinds.ProtocolDefault, u.Kind));
        Assert.Equal(["Staging/SCEP", "the instance/EST"], usage.Users.Select(u => $"{u.Name}/{u.Detail}").Order(StringComparer.Ordinal));
        Assert.Equal(1, usage.HiddenUsers);

        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => new RequestProfileService(db).DeleteAsync(profile.Id, Sees));
        Assert.Contains("the EST default for new CAs of the instance", refused.Message);
        Assert.Contains("the SCEP default for new CAs of Staging", refused.Message);
        Assert.Contains("1 in spaces you cannot see", refused.Message);
        Assert.DoesNotContain("Secret", refused.Message);
        Assert.Single(db.RequestProfiles);
    }

    [Fact]
    public async Task An_ssh_profile_an_ssh_request_profile_names_is_not_deleted_and_a_leftover_template_row_does_not_keep_one()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = Ca(db, "Ops SSH");
        var key = new SshCaKeyEntity { Name = "Ops SSH", PublicKey = "ssh-ed25519 AAAA", CertificateAuthorityId = ca.Id };
        db.SshCaKeys.Add(key);
        var signing = new SshSigningProfileEntity { Name = "ssh-signing", SshCaKeyId = key.Id };
        var cert = new SshCertProfileEntity { Name = "ssh-cert" };
        var request = new SshRequestProfileEntity { Name = "ssh-request", AllowedSshSigningProfileIds = $"[\"{signing.Id.ToString().ToUpperInvariant()}\"]", AllowedSshCertProfileIds = "[]" };
        db.AddRange(signing, cert, request);
        db.SshCertificateTemplates.Add(new SshCertificateTemplateEntity { Name = "ssh-template", SshCaKeyId = key.Id, SshSigningProfileId = signing.Id, SshCertProfileId = cert.Id, SshRequestProfileId = request.Id });
        await db.SaveChangesAsync();

        Task Delete(ProfileKind kind, Guid id) => ProfileUsage.DeleteAsync(db, kind, id, () => Task.CompletedTask, null, ErrorCodes.ProfileInUse);
        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => Delete(ProfileKind.SshSigning, signing.Id));
        Assert.Contains("SSH request profile 'ssh-request'", refused.Message);
        Assert.DoesNotContain("ssh-template", refused.Message);
        await Delete(ProfileKind.SshCertificate, cert.Id);
        Assert.Null((await ProfileUsage.ForAsync(db, ProfileKind.SshRequest, request.Id))!.DeleteBlockedReason);
    }

    [Fact]
    public async Task An_unbound_request_profile_is_named_to_a_space_caller_and_a_used_up_token_does_not_count()
    {
        using var db = InMemoryDbContextFactory.Create();
        var profile = CertProfile("Shared");
        db.CertProfiles.Add(profile);
        db.RequestProfiles.Add(new RequestProfileEntity { Name = "Everyone's requests", DefaultCertProfileId = profile.Id });
        db.EnrollmentTokens.AddRange(
            new EnrollmentTokenEntity { Token = "spent", ExpiresAt = DateTime.UtcNow.AddDays(1), UsesRemaining = 0, CertProfileId = profile.Id },
            new EnrollmentTokenEntity { Token = "expired", ExpiresAt = DateTime.UtcNow.AddDays(-1), UsesRemaining = 1, CertProfileId = profile.Id },
            new EnrollmentTokenEntity { Token = "revoked", ExpiresAt = DateTime.UtcNow.AddDays(1), UsesRemaining = 1, IsRevoked = true, CertProfileId = profile.Id });
        await db.SaveChangesAsync();

        var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Certificate, profile.Id, _ => false))!;
        Assert.Equal("Everyone's requests", Assert.Single(usage.Users).Name);
        Assert.Equal(0, usage.HiddenUsers);
        Assert.Equal(0, usage.EnrollmentTokens);
    }

    [Fact]
    public async Task A_usable_token_with_no_use_limit_keeps_its_request_profile_from_being_deleted()
    {
        using var db = InMemoryDbContextFactory.Create();
        var request = new RequestProfileEntity { Name = "Kiosk requests" };
        db.RequestProfiles.Add(request);
        db.EnrollmentTokens.Add(new EnrollmentTokenEntity { Token = "unlimited", ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 0, UsesRemaining = 0, RequestProfileId = request.Id });
        await db.SaveChangesAsync();

        var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Request, request.Id))!;
        Assert.Equal(1, usage.EnrollmentTokens);
        Assert.Contains("1 enrollment credential", usage.DeleteBlockedReason);
    }

    [Fact]
    public async Task OCSP_is_no_user_and_a_protocol_switched_off_is_marked_off_but_still_keeps_the_profile()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, _) = Ca(db, "Root");
        var ocspOnly = CertProfile("Named by OCSP");
        var main = CertProfile("Main");
        db.CertProfiles.AddRange(ocspOnly, main);
        db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "OCSP", CertProfileId = ocspOnly.Id },
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "EST", CertProfileId = main.Id },
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "SCEP", CertProfileId = main.Id, IsEnabled = false },
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "MSAE", CertProfileId = main.Id });
        db.ProtocolDefaults.Add(new ProtocolDefaultEntity { Protocol = "MSAE", CertProfileId = main.Id });
        await db.SaveChangesAsync();

        var none = (await ProfileUsage.ForAsync(db, ProfileKind.Certificate, ocspOnly.Id))!;
        Assert.Empty(none.Users);
        Assert.Null(none.DeleteBlockedReason);

        var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Certificate, main.Id, protocolOn: p => p != "MSAE"))!;
        Assert.Equal(
            [("EST", false), ("SCEP", true), ("MSAE", true), ("MSAE", true)],
            usage.Users.Select(u => (u.Detail!, u.Off)));
        Assert.Contains("SCEP on Root (off)", usage.DeleteBlockedReason);
        Assert.Contains("the MSAE default for new CAs of the instance (off)", usage.DeleteBlockedReason);

        // Switched off for the CA alone still keeps the profile from deletion.
        db.CaProtocolConfigs.RemoveRange(db.CaProtocolConfigs.Where(c => c.Protocol != "SCEP"));
        db.ProtocolDefaults.RemoveRange(db.ProtocolDefaults);
        await db.SaveChangesAsync();
        var refused = await Assert.ThrowsAsync<ResourceConflictException>(() => new CertProfileService(db).DeleteAsync(main.Id));
        Assert.Contains("SCEP on Root", refused.Message);
    }

    [Fact]
    public async Task The_list_mark_counts_every_live_user_and_leaves_out_history_and_OCSP()
    {
        using var db = InMemoryDbContextFactory.Create();
        var (ca, caCert) = Ca(db, "Issuing CA");
        var byProtocol = CertProfile("By protocol");
        var byOffProtocol = CertProfile("By an off protocol");
        var byOcsp = CertProfile("By OCSP");
        var byRequestList = CertProfile("By a request profile");
        var withHistory = CertProfile("History only");
        var unused = CertProfile("Unused");
        var system = CertProfile(ModularCA.Shared.Utils.SystemCertProfiles.Names.First());
        db.CertProfiles.AddRange(byProtocol, byOffProtocol, byOcsp, byRequestList, withHistory, unused, system);
        db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "EST", CertProfileId = byProtocol.Id },
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "CMP", CertProfileId = byOffProtocol.Id, IsEnabled = false },
            new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "OCSP", CertProfileId = byOcsp.Id });
        db.RequestProfiles.Add(new RequestProfileEntity { Name = "Requests", AllowedCertProfileIds = $"[\"{byRequestList.Id}\"]" });
        db.CertificateRequests.Add(new CertRequestEntity { CSR = "x", Subject = "CN=a", Status = "Issued", CertProfileId = withHistory.Id });

        var only = new SigningProfileEntity { Name = "Only one", IssuerId = caCert };
        var spare = new SigningProfileEntity { Name = "No issuer" };
        db.SigningProfiles.AddRange(only, spare);
        await db.SaveChangesAsync();

        var all = new[] { byProtocol, byOffProtocol, byOcsp, byRequestList, withHistory, unused, system }.Select(p => p.Id).ToList();
        var used = await ProfileUsage.InUseAsync(db, ProfileKind.Certificate, all);
        Assert.Equal(new[] { byProtocol.Id, byOffProtocol.Id, byRequestList.Id, system.Id }.ToHashSet(), used);
        foreach (var id in all)
        {
            var usage = (await ProfileUsage.ForAsync(db, ProfileKind.Certificate, id))!;
            Assert.Equal(used.Contains(id), ProfileUsageHasLiveUsers(usage));
        }

        var signing = await ProfileUsage.InUseAsync(db, ProfileKind.Signing, [only.Id, spare.Id]);
        Assert.Equal([only.Id], signing);
        Assert.Empty(await ProfileUsage.InUseAsync(db, ProfileKind.Request, []));
    }

    private static bool ProfileUsageHasLiveUsers(ProfileUsageModel u) =>
        u.Users.Count + u.HiddenUsers + u.OpenRequests + u.EnrollmentTokens + u.BulkReissueRuns > 0 || u.SystemPurpose != null;
}
