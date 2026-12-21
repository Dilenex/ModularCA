using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// Revoking a certificate flags for review the live certificates renewed from it, directly or
/// through other renewals (a <c>RenewedFromRevoked</c> compliance finding on each), and, when the
/// revocation makes its key compromised, every other live certificate over that key under any CA
/// (<c>SharesCompromisedKey</c>): critical for a compromise, a warning otherwise. Nothing is
/// revoked by it. A hold and superseded flag nothing. The stored description names no
/// certificate; the revoked one is shown only to a reader who may see it. A renewal of a flagged
/// certificate carries the flag; a cleared flag is not carried. The scan keeps a flag through a
/// hold and raises flags a revocation missed. The flag is audited and told to those told of
/// revocations, and an operator clears it with a reason.
/// </summary>
public sealed class RenewalFlagTests
{
    /// <summary>Records the notices of flagged renewals.</summary>
    private sealed class RecordingNotifications : NoopNotificationService, INotificationService
    {
        public List<(string Revoked, string Reason, int Count)> Flagged { get; } = [];

        public Task NotifyRenewalsFlaggedAsync(string revokedSerial, string reason, IReadOnlyList<string> flaggedSerials, int flaggedCount)
        {
            Flagged.Add((revokedSerial, reason, flaggedCount));
            return Task.CompletedTask;
        }
    }

    /// <summary>A root, real issuance, and the real revocation service over them.</summary>
    private sealed class World
    {
        public NameConstraintIssuanceTests.IssuanceWorld W { get; } = new();
        public RecordingNotifications Notifications { get; } = new();
        public RecordingAuditService Audit { get; } = new();
        public CertificateAuthorityEntity Ca { get; private set; } = null!;

        public static async Task<World> CreateAsync()
        {
            var world = new World();
            world.Ca = await world.W.CreateRootAsync("Renewal Root", null, null);
            return world;
        }

        public CertificateRevocationService Revocation()
        {
            W.Db.ChangeTracker.Clear();
            return new CertificateRevocationService(W.Db, W.World.Keystore, new CertificateStore(W.Db), Notifications,
                InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), NullLogger<CertificateRevocationService>.Instance, null, Audit);
        }

        /// <summary>Issues a leaf over <paramref name="keys"/> (a fresh key when null), recorded as a renewal of <paramref name="renewalOf"/> when given.</summary>
        public async Task<CertificateEntity> IssueAsync(string name, Guid? renewalOf = null, AsymmetricCipherKeyPair? keys = null, CertificateAuthorityEntity? ca = null)
        {
            ca ??= Ca;
            keys ??= KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
            var csr = new Pkcs10CertificationRequest(new Asn1SignatureFactory("SHA256WITHECDSA", keys.Private, new SecureRandom()),
                new X509Name($"CN={name}"), keys.Public, null);
            using var sw = new StringWriter();
            new Org.BouncyCastle.OpenSsl.PemWriter(sw).WriteObject(csr);
            var request = new CertRequestEntity
            {
                Id = Guid.NewGuid(), CSR = sw.ToString(), Subject = $"CN={name}",
                SubjectAlternativeNames = JsonSerializer.Serialize(new[] { $"DNS:{name}.acme.test" }),
                Status = "Approved", KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
                CertProfileId = W.LeafProfileId, SigningProfileId = W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id,
                RenewalOfCertificateId = renewalOf,
            };
            W.Db.CertificateRequests.Add(request);
            W.Db.SaveChanges();
            await W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30));
            var id = W.Db.CertificateRequests.AsNoTracking().Single(r => r.Id == request.Id).IssuedCertificateId!.Value;
            return W.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == id);
        }

        public List<CertComplianceFindingEntity> Flags(Guid certificateId, string type = RenewalFlags.FindingType)
            => W.Db.CertComplianceFindings.AsNoTracking().Where(f => f.CertificateId == certificateId && f.Type == type).ToList();
    }

    [Fact]
    public async Task Revoking_for_key_compromise_flags_every_live_renewal_transitively_and_revokes_none()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        var c = await world.IssueAsync("c", b.CertificateId);
        var unrelated = await world.IssueAsync("unrelated");

        var result = await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.KeyCompromise,
            null, new RevocationActor(Guid.NewGuid(), "alice"));

        Assert.Equal(2, result.RenewalsFlagged);
        foreach (var renewed in new[] { b, c })
        {
            var flag = Assert.Single(world.Flags(renewed.CertificateId));
            Assert.Equal("Critical", flag.Severity);
            Assert.Equal(RenewalFlags.RenewedDescription, flag.Description);
            Assert.DoesNotContain(a.SerialNumber, flag.Description);
            Assert.Equal(a.CertificateId, flag.SourceCertificateId);
            Assert.False(world.W.Db.Certificates.AsNoTracking().Single(x => x.CertificateId == renewed.CertificateId).Revoked);
        }
        Assert.Empty(world.Flags(unrelated.CertificateId));
        var audited = Assert.Single(world.Audit.Entries, e => e.Action == AuditActionType.CertificateRenewalsFlagged);
        Assert.Contains(b.SerialNumber, JsonSerializer.Serialize(audited.Details));
        Assert.Equal((a.SerialNumber, "KeyCompromise", 2), Assert.Single(world.Notifications.Flagged));
    }

    [Fact]
    public async Task A_renewal_with_a_new_key_is_flagged_and_one_with_the_same_key_says_so()
    {
        var world = await World.CreateAsync();
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var a = await world.IssueAsync("a", keys: keys);
        var sameKey = await world.IssueAsync("same", a.CertificateId, keys);
        var newKey = await world.IssueAsync("new", a.CertificateId);

        await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.KeyCompromise);
        var flags = await RenewalFlags.OpenFlagsAsync(world.W.Db, [sameKey.CertificateId, newKey.CertificateId], DateTime.UtcNow, _ => true);

        Assert.True(flags[sameKey.CertificateId].SameKey);
        Assert.False(flags[newKey.CertificateId].SameKey);
        Assert.Equal(RenewalFlags.SameKeyDescription, Assert.Single(world.Flags(sameKey.CertificateId, RenewalFlags.SameKeyType)).Description);
        Assert.Empty(world.Flags(newKey.CertificateId, RenewalFlags.SameKeyType));
    }

    /// <summary>
    /// A compromise reaches every live certificate over the key, under any CA and with no renewal
    /// link (an ACME renewal records none); another reason, and CA compromise of an end-entity
    /// certificate, reach only the renewals.
    /// </summary>
    [Fact]
    public async Task A_compromise_flags_every_live_certificate_over_the_key_under_any_CA_without_a_renewal_link()
    {
        var world = await World.CreateAsync();
        var other = await world.W.CreateRootAsync("Other Renewal Root", null, null);
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var a = await world.IssueAsync("a", keys: keys);
        var elsewhere = await world.IssueAsync("elsewhere", keys: keys, ca: other);
        var b = await world.IssueAsync("b", keys: keys);

        var result = await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.KeyCompromise);

        Assert.Equal(2, result.RenewalsFlagged);
        foreach (var holder in new[] { elsewhere, b })
        {
            var flag = Assert.Single(world.Flags(holder.CertificateId, RenewalFlags.SameKeyType));
            Assert.Equal(("Critical", RenewalFlags.SameKeyDescription, a.CertificateId), (flag.Severity, flag.Description, flag.SourceCertificateId));
            Assert.Empty(world.Flags(holder.CertificateId));
        }
        // The row under the revoked certificate's CA lists its own flagged certificates and counts
        // the others; the other CA's row lists its own and names the revoked one only as another CA's.
        var rows = world.Audit.Scoped.Where(e => e.Action == AuditActionType.CertificateRenewalsFlagged).ToList();
        Assert.Equal(2, rows.Count);
        var ownRow = JsonSerializer.Serialize(Assert.Single(rows, r => r.CaId == world.Ca.Id).Details);
        Assert.Contains(b.SerialNumber, ownRow);
        Assert.DoesNotContain(elsewhere.SerialNumber, ownRow);
        Assert.Contains("\"UnderOtherCas\":1", ownRow);
        var otherRow = JsonSerializer.Serialize(Assert.Single(rows, r => r.CaId == other.Id).Details);
        Assert.Contains(elsewhere.SerialNumber, otherRow);
        Assert.DoesNotContain(a.SerialNumber, otherRow);
        Assert.DoesNotContain(b.SerialNumber, otherRow);
    }

    /// <summary>A certificate adopted already revoked for key compromise flags the live certificates over its key, as a revocation does.</summary>
    [Fact]
    public async Task Adopting_a_certificate_revoked_for_key_compromise_flags_the_others_over_its_key()
    {
        var world = await World.CreateAsync();
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var lost = await world.IssueAsync("lost", keys: keys);
        var b = await world.IssueAsync("b", keys: keys);
        var pem = CertificateUtil.ConvertDerToPem(lost.RawCertificate!, "CERTIFICATE");
        world.W.Db.ChangeTracker.Clear();
        foreach (var request in world.W.Db.CertificateRequests.Where(r => r.IssuedCertificateId == lost.CertificateId).ToList())
            world.W.Db.CertificateRequests.Remove(request);
        world.W.Db.Certificates.Remove(world.W.Db.Certificates.Single(c => c.CertificateId == lost.CertificateId));
        world.W.Db.SaveChanges();
        world.W.Db.ChangeTracker.Clear();

        var adopted = await new RevokedSerialService(world.W.Db, InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), NullLogger<RevokedSerialService>.Instance)
            .AdoptCertificateAsync(world.Ca.Id, pem, "found on a backup", RevocationReason.KeyCompromise, null, "admin");

        Assert.True(adopted.Revoked);
        var flag = Assert.Single(world.Flags(b.CertificateId, RenewalFlags.SameKeyType));
        Assert.Equal(adopted.Certificate.CertificateId, flag.SourceCertificateId);
    }

    /// <summary>
    /// Reconciliation looks at certificates adopted in its window as well as those revoked in it:
    /// an adopted certificate keeps its earlier revocation date.
    /// </summary>
    [Fact]
    public async Task Reconciliation_reaches_a_certificate_adopted_recently_with_an_old_revocation()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        var row = world.W.Db.Certificates.Single(x => x.CertificateId == a.CertificateId);
        row.Revoked = true;
        row.RevocationReason = nameof(RevocationReason.KeyCompromise);
        row.RevocationDate = DateTime.UtcNow.AddDays(-90);
        row.AdoptedAt = DateTime.UtcNow.AddHours(-1);
        world.W.Db.SaveChanges();

        Assert.Equal(1, await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow));
        Assert.Single(world.Flags(b.CertificateId));
    }

    /// <summary>
    /// A burst of superseded revocations newer than a compromise does not push the compromise out
    /// of reconciliation: hold and superseded are left out by the query and compromises come first.
    /// </summary>
    [Fact]
    public async Task Reconciliation_reaches_a_compromise_behind_more_than_two_thousand_newer_superseded_revocations()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        var row = world.W.Db.Certificates.Single(x => x.CertificateId == a.CertificateId);
        row.Revoked = true;
        row.RevocationReason = nameof(RevocationReason.KeyCompromise);
        row.RevocationDate = DateTime.UtcNow.AddDays(-5);
        foreach (var i in Enumerable.Range(0, 2100))
            world.W.Db.Certificates.Add(new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = $"5E{i:X6}", SubjectDN = $"CN=old{i}", Issuer = "CN=Renewal Root",
                NotBefore = DateTime.UtcNow.AddDays(-30), NotAfter = DateTime.UtcNow.AddDays(30),
                Revoked = true, RevocationReason = nameof(RevocationReason.Superseded), RevocationDate = DateTime.UtcNow.AddMinutes(-i),
            });
        world.W.Db.SaveChanges();

        Assert.Equal(1, await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow));
        Assert.Single(world.Flags(b.CertificateId));
    }

    /// <summary>Within a small budget, compromises come first and the next passes go on where the last stopped until every flagging revocation is reached.</summary>
    [Fact]
    public async Task Reconciliation_pages_through_every_flagging_revocation_within_its_budget()
    {
        var world = await World.CreateAsync();
        var sources = new List<(CertificateEntity Revoked, CertificateEntity Renewal, string Reason)>();
        foreach (var (name, reason, minutes) in new[] { ("x", "AffiliationChanged", 1), ("y", "KeyCompromise", 30), ("z", "CessationOfOperation", 2) })
        {
            var revoked = await world.IssueAsync(name);
            var renewal = await world.IssueAsync(name + "2", revoked.CertificateId);
            var row = world.W.Db.Certificates.Single(c => c.CertificateId == revoked.CertificateId);
            row.Revoked = true;
            row.RevocationReason = reason;
            row.RevocationDate = DateTime.UtcNow.AddMinutes(-minutes);
            world.W.Db.SaveChanges();
            sources.Add((revoked, renewal, reason));
        }

        Assert.Equal(1, await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow, maxSources: 1));
        Assert.Single(world.Flags(sources.Single(s => s.Reason == "KeyCompromise").Renewal.CertificateId));
        await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow, maxSources: 1);
        await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow, maxSources: 1);
        await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow, maxSources: 1);

        Assert.All(sources, s => Assert.Single(world.Flags(s.Renewal.CertificateId)));
    }

    /// <summary>A cleared flag stays cleared: reconciliation does not raise a new one on what was renewed from the cleared certificate.</summary>
    [Fact]
    public async Task Reconciliation_does_not_flag_a_renewal_of_a_certificate_whose_flag_was_cleared()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.KeyCompromise);
        var flag = world.W.Db.CertComplianceFindings.Single(f => f.CertificateId == b.CertificateId);
        flag.AcceptedAt = DateTime.UtcNow;
        flag.AcceptReason = "new key on a rebuilt host";
        world.W.Db.SaveChanges();
        var c = await world.IssueAsync("c", b.CertificateId);
        var d = await world.IssueAsync("d", c.CertificateId);

        Assert.Equal(0, await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow));

        Assert.Empty(world.Flags(c.CertificateId));
        Assert.Empty(world.Flags(d.CertificateId));
    }

    [Theory]
    [InlineData(RevocationReason.AffiliationChanged)]
    [InlineData(RevocationReason.CACompromise)]
    [InlineData(RevocationReason.AaCompromise)]
    public async Task A_revocation_that_does_not_make_the_key_compromised_flags_no_other_certificate_over_it(RevocationReason reason)
    {
        var world = await World.CreateAsync();
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var a = await world.IssueAsync("a", keys: keys);
        var b = await world.IssueAsync("b", keys: keys);

        await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, reason);

        Assert.Empty(world.Flags(b.CertificateId, RenewalFlags.SameKeyType));
    }

    [Theory]
    [InlineData(RevocationReason.Superseded)]
    [InlineData(RevocationReason.CertificateHold)]
    public async Task A_hold_or_a_superseded_revocation_flags_nothing(RevocationReason reason)
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);

        var result = reason == RevocationReason.CertificateHold
            ? await world.Revocation().HoldCertificateAsync(a.CertificateId, null)
            : await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, reason);

        Assert.Equal(0, result.RenewalsFlagged);
        Assert.Empty(world.Flags(b.CertificateId));
        Assert.Empty(world.Notifications.Flagged);
    }

    [Fact]
    public async Task Another_reason_flags_as_a_warning_and_a_revoked_renewal_is_walked_through_but_not_flagged()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        var c = await world.IssueAsync("c", b.CertificateId);
        await world.Revocation().RevokeCertificateAsync(b.CertificateId, null, RevocationReason.Superseded);

        var result = await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.AffiliationChanged);

        Assert.Equal(1, result.RenewalsFlagged);
        Assert.Empty(world.Flags(b.CertificateId));
        Assert.Equal("Warning", Assert.Single(world.Flags(c.CertificateId)).Severity);
    }

    [Fact]
    public async Task A_renewal_of_a_flagged_certificate_carries_the_flag_unless_it_was_cleared()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        var cleared = await world.IssueAsync("cleared", a.CertificateId);
        await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.KeyCompromise);
        var clearedFlag = world.W.Db.CertComplianceFindings.Single(f => f.CertificateId == cleared.CertificateId);
        clearedFlag.AcceptedAt = DateTime.UtcNow;
        clearedFlag.AcceptReason = "checked";
        world.W.Db.SaveChanges();

        var d = await world.IssueAsync("d", b.CertificateId);
        var e = await world.IssueAsync("e", cleared.CertificateId);

        var carried = Assert.Single(world.Flags(d.CertificateId));
        Assert.Equal("Critical", carried.Severity);
        Assert.Equal(a.CertificateId, carried.SourceCertificateId);
        Assert.Equal(RenewalFlags.RenewedDescription, carried.Description);
        Assert.Empty(world.Flags(e.CertificateId));
    }

    [Fact]
    public async Task The_flag_names_the_revoked_certificate_up_the_renewal_links_and_is_not_raised_twice()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        var b = await world.IssueAsync("b", a.CertificateId);
        var c = await world.IssueAsync("c", b.CertificateId);
        await world.Revocation().RevokeCertificateAsync(a.CertificateId, null, RevocationReason.KeyCompromise);
        var revoked = world.W.Db.Certificates.AsNoTracking().Single(x => x.CertificateId == a.CertificateId);

        var again = await RenewalFlags.FlagAsync(world.W.Db, revoked, RevocationReason.KeyCompromise, revoked.RevocationDate!.Value);
        var reconciled = await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow);
        var source = (await RenewalFlags.OpenFlagsAsync(world.W.Db, [c.CertificateId], DateTime.UtcNow, _ => true))[c.CertificateId];
        var hidden = (await RenewalFlags.OpenFlagsAsync(world.W.Db, [c.CertificateId], DateTime.UtcNow, _ => false))[c.CertificateId];

        Assert.Empty(again.Flagged);
        Assert.Equal(0, reconciled);
        Assert.Single(world.Flags(c.CertificateId));
        Assert.Equal(a.CertificateId, source.RevokedCertificateId);
        Assert.Equal(a.SerialNumber, source.RevokedSerialNumber);
        Assert.Equal("KeyCompromise", source.RevocationReason);
        Assert.False(source.SameKey);
        Assert.Equal((RenewalFlags.FindingType, "Critical", RenewalFlags.RenewedDescription), (hidden.Type, hidden.Severity, hidden.Description));
        Assert.Null(hidden.RevokedCertificateId);
        Assert.Null(hidden.RevokedSerialNumber);
        Assert.Null(hidden.RevocationReason);
        Assert.Null(hidden.RevokedAt);
        Assert.Null(hidden.SameKey);
    }

    /// <summary>
    /// A revocation whose flagging did not happen (it failed after the revocation committed) is
    /// flagged from by the scan's reconciliation, once.
    /// </summary>
    [Fact]
    public async Task Reconciliation_raises_the_flags_a_revocation_missed_and_only_once()
    {
        var world = await World.CreateAsync();
        var keys = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
        var a = await world.IssueAsync("a", keys: keys);
        var b = await world.IssueAsync("b", a.CertificateId);
        var sameKey = await world.IssueAsync("same", keys: keys);
        var row = world.W.Db.Certificates.Single(x => x.CertificateId == a.CertificateId);
        row.Revoked = true;
        row.RevocationReason = nameof(RevocationReason.KeyCompromise);
        row.RevocationDate = DateTime.UtcNow.AddHours(-1);
        world.W.Db.SaveChanges();

        Assert.Equal(2, await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow));
        Assert.Equal(0, await RenewalFlags.ReconcileAsync(world.W.Db, DateTime.UtcNow));

        Assert.Single(world.Flags(b.CertificateId));
        Assert.Single(world.Flags(sameKey.CertificateId, RenewalFlags.SameKeyType));
    }

    [Fact]
    public async Task The_walk_stops_at_its_cap_and_says_so()
    {
        var world = await World.CreateAsync();
        var a = await world.IssueAsync("a");
        await world.IssueAsync("b", a.CertificateId);
        await world.IssueAsync("c", a.CertificateId);

        var (live, truncated) = await RenewalFlags.LiveRenewalsAsync(world.W.Db, a.CertificateId, DateTime.UtcNow, cap: 1);

        Assert.Single(live);
        Assert.True(truncated);
    }

    [Theory]
    [InlineData("KeyCompromise", true)]
    [InlineData("AffiliationChanged", true)]
    [InlineData("Unspecified", true)]
    [InlineData("SomethingNew", true)]
    [InlineData("Superseded", false)]
    [InlineData("CertificateHold", false)]
    [InlineData(null, false)]
    public void Every_reason_flags_but_a_hold_and_superseded(string? reason, bool flags)
        => Assert.Equal(flags, RenewalFlags.Flags(reason));

    // ── the console's endpoints ────────────────────────────────────────────────────────────────

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class AccessStub(Func<Guid, bool> canView) : ICertificateAccessEvaluator
    {
        public bool CanViewCertificate(Guid userId, Guid certificateId) => canView(certificateId);
        public bool CanManageCertificate(Guid userId, Guid certificateId) => false;
    }

    private static (ControllerBase Controller, RecordingAuditService Audit) Controller(ModularCADbContext db, Func<Guid, bool> canView)
    {
        var audit = new RecordingAuditService();
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminCertificateController"),
            new CertificateStore(db), new CurrentUserStub(Guid.NewGuid()), new AccessStub(canView), db, null,
            new RecordingAlertService(), null, audit, null)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        return (controller, audit);
    }

    private static CertificateEntity Row(ModularCADbContext db, string cn, bool revoked = false, string? reason = null)
    {
        var row = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..20].ToUpperInvariant(), SubjectDN = $"CN={cn}",
            Issuer = "CN=Root", NotBefore = DateTime.UtcNow.AddDays(-10), NotAfter = DateTime.UtcNow.AddDays(30),
            Revoked = revoked, RevocationReason = reason, RevocationDate = revoked ? DateTime.UtcNow : null,
        };
        db.Certificates.Add(row);
        db.SaveChanges();
        return row;
    }

    private static object ClearRequest(string? reason)
    {
        var request = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.ClearRenewalFlagRequest"))!;
        request.GetType().GetProperty("Reason")!.SetValue(request, reason);
        return request;
    }

    [Fact]
    public async Task The_detail_read_shows_the_flag_and_its_source_and_clearing_it_needs_a_reason_and_is_audited()
    {
        using var db = InMemoryDbContextFactory.Create();
        var a = Row(db, "a", revoked: true, reason: "KeyCompromise");
        var b = Row(db, "b");
        db.CertificateRequests.Add(new CertRequestEntity { Id = Guid.NewGuid(), CSR = "", Subject = "CN=b", Status = "Issued", IssuedCertificateId = b.CertificateId, RenewalOfCertificateId = a.CertificateId });
        db.SaveChanges();
        await RenewalFlags.FlagAsync(db, a, "KeyCompromise", DateTime.UtcNow);
        var (controller, audit) = Controller(db, _ => true);
        Task<IActionResult> Clear(string serial, string? reason)
            => (Task<IActionResult>)controller.GetType().GetMethod("ClearRenewalFlag")!.Invoke(controller, [serial, ClearRequest(reason)])!;

        var detail = await (Task<ActionResult<CertificateInfoModel>>)controller.GetType().GetMethod("GetCertificateInfo")!.Invoke(controller, [b.SerialNumber])!;
        var flag = Assert.IsType<CertificateInfoModel>(Assert.IsType<OkObjectResult>(detail.Result).Value).RenewalFlag;
        Assert.NotNull(flag);
        Assert.Equal(a.SerialNumber, flag!.RevokedSerialNumber);
        Assert.Equal("Critical", flag.Severity);
        Assert.Equal(RenewalFlags.RenewedDescription, flag.Description);

        Assert.IsType<BadRequestObjectResult>(await Clear(b.SerialNumber, "  "));
        Assert.IsType<BadRequestObjectResult>(await Clear(b.SerialNumber, new string('x', 501)));
        Assert.IsType<NotFoundObjectResult>(await Clear(a.SerialNumber, "no flag here"));
        Assert.IsType<OkObjectResult>(await Clear(b.SerialNumber, "new key on a rebuilt host"));

        var stored = db.CertComplianceFindings.AsNoTracking().Single(f => f.CertificateId == b.CertificateId);
        Assert.NotNull(stored.AcceptedAt);
        Assert.Null(stored.AcceptedUntil);
        Assert.Equal("new key on a rebuilt host", stored.AcceptReason);
        Assert.Single(audit.Entries, e => e.Action == AuditActionType.ComplianceFindingAccepted);
        Assert.IsType<NotFoundObjectResult>(await Clear(b.SerialNumber, "again"));
    }

    [Fact]
    public async Task A_caller_who_cannot_view_the_revoked_certificate_sees_the_flag_but_not_its_source()
    {
        using var db = InMemoryDbContextFactory.Create();
        var a = Row(db, "a", revoked: true, reason: "KeyCompromise");
        var b = Row(db, "b");
        db.CertificateRequests.Add(new CertRequestEntity { Id = Guid.NewGuid(), CSR = "", Subject = "CN=b", Status = "Issued", IssuedCertificateId = b.CertificateId, RenewalOfCertificateId = a.CertificateId });
        db.SaveChanges();
        await RenewalFlags.FlagAsync(db, a, "KeyCompromise", DateTime.UtcNow);
        var (controller, _) = Controller(db, id => id == b.CertificateId);

        var detail = await (Task<ActionResult<CertificateInfoModel>>)controller.GetType().GetMethod("GetCertificateInfo")!.Invoke(controller, [b.SerialNumber])!;
        var flag = Assert.IsType<CertificateInfoModel>(Assert.IsType<OkObjectResult>(detail.Result).Value).RenewalFlag;

        Assert.NotNull(flag);
        Assert.Null(flag!.RevokedCertificateId);
        Assert.Null(flag.RevokedSerialNumber);
        Assert.Null(flag.RevocationReason);
        Assert.Null(flag.RevokedAt);
        Assert.DoesNotContain(a.SerialNumber, flag.Description);
        Assert.DoesNotContain(a.SerialNumber, JsonSerializer.Serialize(flag));
        Assert.DoesNotContain(a.SerialNumber, db.CertComplianceFindings.AsNoTracking().Single(f => f.CertificateId == b.CertificateId).Description);
    }

    // ── the compliance scan ────────────────────────────────────────────────────────────────────

    private static readonly TestCaMaterial ScanCa = TestCaMaterial.CreateCa("CN=Renewal Flag Scan CA");

    private static CertificateEntity ScanLeaf(int serial)
    {
        var certificate = ScanCa.Issue(Org.BouncyCastle.Math.BigInteger.ValueOf(serial), $"CN=host{serial}.example.test");
        return new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), RawCertificate = certificate.GetEncoded(),
            NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
            ExpiryWarningAt = certificate.NotAfter.ToUniversalTime(), ExpiryAlertAt = certificate.NotAfter.ToUniversalTime(),
            SubjectAlternativeNamesJson = $"[\"DNS:host{serial}.example.test\"]", ExtendedKeyUsagesJson = "[]",
        };
    }

    private static ModularCA.Core.Services.SchedulerJobs.ComplianceScanJob ScanJob(ModularCADbContext db)
    {
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.ComplianceScan.WarnOverValidityDays = 100_000;
        config.ComplianceScan.MinRsaKeySize = 4096;
        var sp = new ServiceCollection().BuildServiceProvider();
        return new ModularCA.Core.Services.SchedulerJobs.ComplianceScanJob(sp, db, new RecordingAlertService(), config,
            NullLogger<ModularCA.Core.Services.SchedulerJobs.ComplianceScanJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
    }

    /// <summary>
    /// A hold is released as often as not: the scan keeps a flagged certificate's flag while it is
    /// on hold (closing its other findings) and the flag is still there after the release. The scan
    /// also raises the flag a revocation missed.
    /// </summary>
    [Fact]
    public async Task The_scan_keeps_a_flag_through_a_hold_and_raises_one_a_revocation_missed()
    {
        using var db = InMemoryDbContextFactory.Create();
        var a = ScanLeaf(2);
        var b = ScanLeaf(3);
        db.Certificates.AddRange(a, b);
        db.CertificateRequests.Add(new CertRequestEntity { Id = Guid.NewGuid(), CSR = "", Subject = b.SubjectDN, Status = "Issued", IssuedCertificateId = b.CertificateId, RenewalOfCertificateId = a.CertificateId });
        db.SaveChanges();
        await ScanJob(db).RunAsync(CancellationToken.None);
        Assert.Single(db.CertComplianceFindings.AsNoTracking().Where(f => f.CertificateId == b.CertificateId && f.Type == ComplianceScanJob.WeakKeyType && !f.IsResolved));

        var revoked = db.Certificates.Single(c => c.CertificateId == a.CertificateId);
        revoked.Revoked = true;
        revoked.RevocationReason = nameof(RevocationReason.KeyCompromise);
        revoked.RevocationDate = DateTime.UtcNow;
        var held = db.Certificates.Single(c => c.CertificateId == b.CertificateId);
        held.Revoked = true;
        held.RevocationReason = nameof(RevocationReason.CertificateHold);
        held.RevocationDate = DateTime.UtcNow;
        db.SaveChanges();
        db.ChangeTracker.Clear();

        await ScanJob(db).RunAsync(CancellationToken.None);
        var open = db.CertComplianceFindings.AsNoTracking().Where(f => f.CertificateId == b.CertificateId && !f.IsResolved).ToList();
        Assert.Equal(RenewalFlags.FindingType, Assert.Single(open).Type);

        var released = db.Certificates.Single(c => c.CertificateId == b.CertificateId);
        released.Revoked = false;
        released.RevocationReason = null;
        released.RevocationDate = null;
        db.SaveChanges();
        db.ChangeTracker.Clear();
        await ScanJob(db).RunAsync(CancellationToken.None);

        Assert.Single(db.CertComplianceFindings.AsNoTracking().Where(f => f.CertificateId == b.CertificateId && f.Type == RenewalFlags.FindingType && !f.IsResolved));
    }
}
