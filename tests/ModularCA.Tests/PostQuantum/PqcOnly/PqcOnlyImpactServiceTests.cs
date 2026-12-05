using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.PqcOnly;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// <see cref="PqcOnlyImpactService.PreviewAsync"/> lists what turning the mode on stops (design
/// section 4), over <see cref="PqcOnlyWorld"/>: an ML-DSA-65 root with an ML-DSA-65 issuing CA, and
/// an ECDSA root with an ML-DSA-65 issuing CA, in one space. The signer test world underneath adds
/// classical CAs of its own to both spaces and instance SSH CAs, so the assertions name the rows
/// they are about.
/// </summary>
public sealed class PqcOnlyImpactServiceTests
{
    private static async Task<(PqcOnlyWorld World, SystemConfig Config)> WorldAsync(bool autoRenewal = false)
    {
        var world = await PqcOnlyWorld.CreateAsync();
        world.SetMode(PqcScope.Off);
        var config = new SystemConfig();
        config.AutoRenewal.Enabled = autoRenewal;
        return (world, config);
    }

    /// <summary>The certificate row an issuance wrote, found by its DER.</summary>
    private static CertificateEntity RowOf(PqcOnlyWorld world, ModularCA.Shared.Models.IssuanceResult issued)
    {
        var der = CertificateUtil.ParseFromPem(issued.Pem).GetEncoded();
        return world.W.Db.Certificates.AsNoTracking().AsEnumerable()
            .Single(c => (c.RawCertificate is { Length: > 0 } raw ? raw : CertificateUtil.ParseFromPem(c.Pem).GetEncoded()).SequenceEqual(der));
    }

    private static Task<PqcOnlyImpact> PreviewAsync(PqcOnlyWorld world, Guid? spaceId, SystemConfig? config = null)
        => new PqcOnlyImpactService(world.W.Db, config: config).PreviewAsync(spaceId);

    [Fact]
    public async Task A_space_preview_lists_the_classical_ca_with_its_responder_expiry_and_the_ca_under_it()
    {
        var (world, _) = await WorldAsync();

        var impact = await PreviewAsync(world, world.ThisSpace);

        Assert.False(impact.AlreadyInMode);
        var classical = Assert.Single(impact.ClassicalCas, c => c.CaId == world.ClassicalRoot.Id);
        Assert.StartsWith("ECDSA", classical.Key);
        Assert.Null(classical.ClassicalAbove);
        var responder = world.W.Db.CertificateAuthorities.AsNoTracking().Single(c => c.Id == world.ClassicalRoot.Id).OcspResponderCertificateId;
        Assert.Equal(responder == null ? null : world.W.Db.Certificates.Single(c => c.CertificateId == responder).NotAfter, classical.OcspResponderNotAfter);
        var chain = Assert.Single(impact.ClassicalChainCas);
        Assert.Equal(world.PqUnderClassical.Id, chain.CaId);
        Assert.All(impact.ClassicalCas.Concat(impact.ClassicalChainCas), c => Assert.Equal(world.ThisSpace, c.SpaceId));
        Assert.Contains("Classical Root", chain.ClassicalAbove);
        Assert.DoesNotContain(impact.ClassicalCas.Concat(impact.ClassicalChainCas), c => c.CaId == world.PqRoot.Id || c.CaId == world.PqIssuing.Id);
        Assert.Equal(impact.ClassicalCas.Count, impact.ClassicalCaCount);
        Assert.Equal(1, impact.ClassicalChainCaCount);
        Assert.Contains(PqcOnlyImpactReasons.ClassicalCas, impact.Reasons);
        Assert.Contains(PqcOnlyImpactReasons.ClassicalChainCas, impact.Reasons);
        Assert.DoesNotContain(PqcOnlyImpactReasons.SshCas, impact.Reasons);
        Assert.Empty(impact.SshCas);
    }

    [Fact]
    public async Task Another_spaces_preview_holds_none_of_this_spaces_rows_and_a_scope_already_in_the_mode_asks_for_no_acknowledgment()
    {
        var (world, _) = await WorldAsync();
        var other = await PreviewAsync(world, world.OtherSpace);
        Assert.All(other.ClassicalCas.Concat(other.ClassicalChainCas), c => Assert.Equal(world.OtherSpace, c.SpaceId));
        Assert.DoesNotContain(other.ClassicalCas, c => c.CaId == world.ClassicalRoot.Id);

        world.SetMode(PqcScope.ThisSpace);
        var again = await PreviewAsync(world, world.ThisSpace);
        Assert.True(again.AlreadyInMode);
        Assert.Empty(again.Reasons);
        Assert.Contains(again.ClassicalCas, c => c.CaId == world.ClassicalRoot.Id);

        // The instance's preview leaves out a space already in the mode on its own.
        var instance = await PreviewAsync(world, null);
        Assert.False(instance.AlreadyInMode);
        Assert.DoesNotContain(instance.ClassicalCas, c => c.CaId == world.ClassicalRoot.Id);
    }

    [Fact]
    public async Task Pending_requests_with_a_classical_key_or_under_a_ca_that_stops_are_listed()
    {
        var (world, _) = await WorldAsync();
        var classicalUnderPq = world.AddApprovedRequest(world.PqIssuing, SubjectFamily.Classical, "classical-under-pq");
        var pqUnderPq = world.AddApprovedRequest(world.PqIssuing, SubjectFamily.MlDsa, "pq-under-pq");
        var pqUnderClassical = world.AddApprovedRequest(world.PqUnderClassical, SubjectFamily.MlDsa, "pq-under-classical");

        var impact = await PreviewAsync(world, world.ThisSpace);

        var listed = impact.PendingRequests.Select(r => r.RequestId).ToList();
        Assert.Contains(classicalUnderPq, listed);
        Assert.Contains(pqUnderClassical, listed);
        Assert.DoesNotContain(pqUnderPq, listed);
        Assert.Equal(impact.PendingRequests.Count, impact.PendingRequestCount);
        Assert.Contains(PqcOnlyImpactReasons.PendingRequests, impact.Reasons);
    }

    [Fact]
    public async Task Enabled_protocols_are_listed_with_what_the_mode_does_to_them()
    {
        var (world, _) = await WorldAsync();
        // CA creation configures protocols of its own; this test sets them.
        world.W.Db.CaProtocolConfigs.RemoveRange(world.W.Db.CaProtocolConfigs.Where(c => c.CaId == world.PqIssuing.Id || c.CaId == world.ClassicalRoot.Id));
        await world.W.Db.SaveChangesAsync();
        world.W.Db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = world.PqIssuing.Id, Protocol = "ACME", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = world.PqIssuing.Id, Protocol = "MSAE", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = world.PqIssuing.Id, Protocol = "EST", IsEnabled = false },
            new CaProtocolConfigEntity { CaId = world.PqIssuing.Id, Protocol = "OCSP", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = world.ClassicalRoot.Id, Protocol = "SCEP", IsEnabled = true });
        await world.W.Db.SaveChangesAsync();

        var impact = await PreviewAsync(world, world.ThisSpace);

        var mine = impact.Protocols.Where(p => p.CaId == world.PqIssuing.Id || p.CaId == world.ClassicalRoot.Id).ToList();
        Assert.Equal(3, mine.Count);
        Assert.Equal(PqcOnlyImpactService.ProtocolEffect("ACME", false), Assert.Single(mine, p => p.Protocol == "ACME").Effect);
        Assert.Contains("Windows clients", Assert.Single(mine, p => p.Protocol == "MSAE").Effect);
        Assert.Contains("classical, so every SCEP request is refused", Assert.Single(mine, p => p.Protocol == "SCEP").Effect);
        Assert.DoesNotContain(mine, p => p.Protocol is "EST" or "OCSP");
        Assert.Equal(impact.Protocols.Count, impact.ProtocolCount);
        Assert.Contains(PqcOnlyImpactReasons.ProtocolsRefuseClassical, impact.Reasons);
    }

    [Fact]
    public async Task Open_ca_creation_ceremonies_that_the_mode_will_refuse_are_listed()
    {
        var (world, _) = await WorldAsync();
        Guid Ceremony(string operation, string algorithm, Guid? parent, Guid? space, string status = "Pending")
        {
            var row = new KeyCeremonyEntity
            {
                OperationType = operation, Status = status, ExpiresAt = DateTime.UtcNow.AddDays(1),
                ParametersJson = System.Text.Json.JsonSerializer.Serialize(new KeyCeremonyParameters
                {
                    SubjectCN = $"{algorithm} {Guid.NewGuid():N}", KeyAlgorithm = algorithm, KeySize = 0, SpaceId = space, ParentCaId = parent,
                }),
            };
            world.W.Db.KeyCeremonies.Add(row);
            world.W.Db.SaveChanges();
            return row.Id;
        }
        var classicalRoot = Ceremony("CreateRootCA", "ECDSA", null, world.ThisSpace);
        var underClassical = Ceremony("CreateIntermediateCA", "ML-DSA-65", world.ClassicalRoot.Id, world.ThisSpace, "Approved");
        var underPq = Ceremony("CreateIntermediateCA", "ML-DSA-65", world.PqRoot.Id, world.ThisSpace);
        var elsewhere = Ceremony("CreateRootCA", "ECDSA", null, world.OtherSpace);
        var kemRoot = Ceremony("CreateRootCA", "ML-KEM-768", null, world.ThisSpace);
        var done = Ceremony("CreateRootCA", "ECDSA", null, world.ThisSpace, "Executed");

        var impact = await PreviewAsync(world, world.ThisSpace);

        var listed = impact.Ceremonies.Select(c => c.CeremonyId).ToList();
        Assert.Contains(classicalRoot, listed);
        Assert.Contains(underClassical, listed);
        Assert.Contains(kemRoot, listed);
        Assert.DoesNotContain(underPq, listed);
        Assert.DoesNotContain(elsewhere, listed);
        Assert.DoesNotContain(done, listed);
        Assert.Contains("classical key", Assert.Single(impact.Ceremonies, c => c.CeremonyId == underClassical).Reason);
        Assert.Contains(PqcOnlyImpactReasons.CaCeremonies, impact.Reasons);
    }

    [Fact]
    public async Task Profiles_left_with_no_post_quantum_key_are_listed_where_the_scope_uses_them()
    {
        var (world, _) = await WorldAsync();
        var db = world.W.Db;
        CertProfileEntity Profile(string name, string keys, Guid? space = null, Guid? ca = null)
        {
            var p = new CertProfileEntity { Name = name, KeyUsages = "[]", ExtendedKeyUsages = "[]", AllowedKeyAlgorithms = keys, SpaceId = space, CertificateAuthorityId = ca };
            db.CertProfiles.Add(p);
            return p;
        }
        var ownClassical = Profile("own classical", "[\"RSA\",\"ECDSA\"]", world.ThisSpace);
        var ownMixed = Profile("own mixed", "[\"RSA\",\"ML-DSA-65\"]", world.ThisSpace);
        var ofStoppedCa = Profile("of the classical root", "[\"RSA\"]", world.ThisSpace, world.ClassicalRoot.Id);
        var instanceLinked = Profile("instance linked", "[\"ECDSA\"]");
        var instanceUnlinked = Profile("instance unlinked", "[\"ECDSA\"]");
        var openList = Profile("instance open", "[]");
        await db.SaveChangesAsync();
        db.AllowedCertProfileSigningProfiles.Add(new AllowedCertProfileSigningProfileEntity
        {
            SigningProfileId = world.SigningProfileOf(world.PqIssuing).Id, CertProfileId = instanceLinked.Id,
        });
        var signing = world.SigningProfileOf(world.PqIssuing);
        var classicalSigning = new SigningProfileEntity { Name = "pq issuing classical", AllowedAlgorithms = "[\"RSA\"]", IssuerId = signing.IssuerId };
        db.SigningProfiles.Add(classicalSigning);
        await db.SaveChangesAsync();

        var space = await PreviewAsync(world, world.ThisSpace);
        var instance = await PreviewAsync(world, null);

        var listed = space.Profiles.Select(p => p.ProfileId).ToList();
        Assert.Contains(ownClassical.Id, listed);
        Assert.Contains(instanceLinked.Id, listed);
        Assert.Contains(classicalSigning.Id, listed);
        Assert.DoesNotContain(ownMixed.Id, listed);
        Assert.DoesNotContain(ofStoppedCa.Id, listed);
        Assert.DoesNotContain(instanceUnlinked.Id, listed);
        Assert.DoesNotContain(openList.Id, listed);
        Assert.DoesNotContain(listed, id => id == world.WebTlsProfileId);
        Assert.Equal("signing", Assert.Single(space.Profiles, p => p.ProfileId == classicalSigning.Id).Kind);
        Assert.Contains(PqcOnlyImpactReasons.ProfilesWithoutKey, space.Reasons);
        Assert.Contains(instance.Profiles, p => p.ProfileId == instanceUnlinked.Id);
    }

    [Fact]
    public async Task Due_automatic_renewals_that_will_fail_are_listed_only_while_automatic_renewal_is_on()
    {
        var (world, config) = await WorldAsync(autoRenewal: true);
        var classical = RowOf(world, await world.IssueAsync(world.AddApprovedRequest(world.PqIssuing, SubjectFamily.Classical, "renew-classical")));
        var pq = RowOf(world, await world.IssueAsync(world.AddApprovedRequest(world.PqIssuing, SubjectFamily.MlDsa, "renew-pq")));
        var underClassical = RowOf(world, await world.IssueAsync(world.AddApprovedRequest(world.PqUnderClassical, SubjectFamily.MlDsa, "renew-under-classical")));

        var impact = await PreviewAsync(world, world.ThisSpace, config);

        Assert.True(impact.AutoRenewalEnabled);
        var serials = impact.AutoRenewals.Select(r => r.SerialNumber).ToList();
        Assert.Contains(classical.SerialNumber, serials);
        Assert.Contains(underClassical.SerialNumber, serials);
        Assert.DoesNotContain(pq.SerialNumber, serials);
        Assert.Contains("not post-quantum", Assert.Single(impact.AutoRenewals, r => r.SerialNumber == classical.SerialNumber).Reason);
        Assert.Contains(PqcOnlyImpactReasons.AutoRenewals, impact.Reasons);

        config.AutoRenewal.Enabled = false;
        var off = await PreviewAsync(world, world.ThisSpace, config);
        Assert.False(off.AutoRenewalEnabled);
        Assert.Empty(off.AutoRenewals);
        Assert.DoesNotContain(PqcOnlyImpactReasons.AutoRenewals, off.Reasons);
    }

    [Fact]
    public async Task The_console_certificate_is_listed_as_the_exception_and_asks_for_no_acknowledgment()
    {
        var (world, _) = await WorldAsync();
        var issued = RowOf(world, await world.IssueAsync(world.AddApprovedRequest(world.PqIssuing, SubjectFamily.Classical, "console")));
        var row = await world.W.Db.Certificates.SingleAsync(c => c.CertificateId == issued.CertificateId);
        row.CertProfileId = world.WebTlsProfileId;
        await world.W.Db.SaveChangesAsync();

        var space = await PreviewAsync(world, world.ThisSpace);
        var instance = await PreviewAsync(world, null);
        var other = await PreviewAsync(world, world.OtherSpace);

        Assert.Equal(row.CertificateId, space.ConsoleCertificate!.CertificateId);
        Assert.Equal(world.PqIssuing.Name, space.ConsoleCertificate.CaName);
        Assert.StartsWith("ECDSA", space.ConsoleCertificate.Key);
        Assert.Equal(row.CertificateId, instance.ConsoleCertificate!.CertificateId);
        Assert.Null(other.ConsoleCertificate);
    }

    [Fact]
    public async Task The_instance_preview_lists_the_ssh_ca_keys()
    {
        var (world, _) = await WorldAsync();
        var ssh = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Ops SSH", Label = "ops-ssh", IsSshCa = true, Type = "SSH" };
        world.W.Db.CertificateAuthorities.Add(ssh);
        world.W.Db.SshCaKeys.Add(new SshCaKeyEntity { Name = "Ops SSH", KeyType = "ed25519", PublicKey = "ssh-ed25519 AAAA", CertificateAuthorityId = ssh.Id });
        await world.W.Db.SaveChangesAsync();

        var instance = await PreviewAsync(world, null);
        var space = await PreviewAsync(world, world.ThisSpace);

        Assert.Contains(instance.SshCas, k => k.Name == "Ops SSH");
        Assert.Contains(PqcOnlyImpactReasons.SshCas, instance.Reasons);
        Assert.Empty(space.SshCas);
        Assert.DoesNotContain(instance.ClassicalCas, c => c.CaId == ssh.Id);
    }

    [Fact]
    public void Unacknowledged_names_every_listed_reason_the_request_left_out_in_any_case()
    {
        var impact = new PqcOnlyImpact { Reasons = [PqcOnlyImpactReasons.ClassicalCas, PqcOnlyImpactReasons.SshCas] };

        Assert.Equal(impact.Reasons, PqcOnlyImpactService.Unacknowledged(impact, null));
        Assert.Equal([PqcOnlyImpactReasons.SshCas], PqcOnlyImpactService.Unacknowledged(impact, ["classicalcas", "Unrelated"]));
        Assert.Empty(PqcOnlyImpactService.Unacknowledged(impact, [" SshCas ", "ClassicalCas"]));
    }

    [Fact]
    public async Task An_unknown_space_is_not_found()
    {
        var (world, _) = await WorldAsync();
        await Assert.ThrowsAsync<ModularCA.Shared.Errors.ResourceNotFoundException>(() => PreviewAsync(world, Guid.NewGuid()));
    }
}
