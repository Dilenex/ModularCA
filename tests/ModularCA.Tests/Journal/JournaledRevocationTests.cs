using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Journal;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Revocation;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Journal;

/// <summary>
/// A revocation, a hold or a release that someone asks for takes effect only once the signer's
/// journal has recorded it (<see cref="JournaledRevocation"/>): its facts are offered inside the
/// transaction, after the save and before the commit, and a signer that does not take them all
/// (refuses, fails, does not answer in time, or takes some) leaves nothing changed and the request
/// refused with 503. A signer that keeps no journal refuses nothing; a revocation the product
/// makes by itself keeps the queue. SQLite, so a refused change is rolled back as on PostgreSQL.
/// </summary>
public sealed class JournaledRevocationTests
{
    /// <summary>A signer whose answer to each fact a test decides, possibly late or never; it keeps what it took.</summary>
    public class JournalSigner : DispatchProxy
    {
        /// <summary>The answer for one fact: null to take it, or what to throw. May wait.</summary>
        public Func<ushort, byte[], CancellationToken, Task<Exception?>> Answer { get; set; } = (_, _, _) => Task.FromResult<Exception?>(null);

        /// <summary>The facts taken.</summary>
        public List<(ushort Type, byte[] Payload)> Taken { get; } = [];

        /// <summary>How many facts were offered, taken or not.</summary>
        public int Offered;

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(ISigningService.RecordFactAsync))
                throw new NotSupportedException(targetMethod.Name);
            return Record((ushort)args![0]!, (byte[])args[1]!, args.Length > 3 && args[3] is CancellationToken ct ? ct : default);
        }

        private async Task<ulong> Record(ushort type, byte[] payload, CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref Offered);
            if (await Answer(type, payload, cancellationToken) is { } failure)
                throw failure;
            lock (Taken)
            {
                Taken.Add((type, payload));
                return (ulong)Taken.Count;
            }
        }

        /// <summary>Makes one.</summary>
        public static (ISigningService Signer, JournalSigner Answers) Create()
        {
            var signer = Create<ISigningService, JournalSigner>();
            return (signer, (JournalSigner)(object)signer);
        }

        /// <summary>An answer that refuses every fact with <paramref name="reason"/>.</summary>
        public static Func<ushort, byte[], CancellationToken, Task<Exception?>> Refusing(SigningRefusalReason reason)
            => (_, _, _) => Task.FromResult<Exception?>(new SigningRefusedException(reason, $"refused: {reason}"));
    }

    /// <summary>Records the CA certificates a CRL is regenerated for.</summary>
    private sealed class RecordingCrls : ICrlService
    {
        public List<Guid> Generated { get; } = [];
        public Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        {
            Generated.Add(caCertificateId);
            return Task.FromResult("");
        }
        public Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult("");
        public Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
        public Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
    }

    /// <summary>Records the serials revocation notifications were sent for.</summary>
    private sealed class RecordingNotifications : NoopNotificationService
    {
        public List<string> Revoked { get; } = [];
        public override Task NotifyCertRevokedAsync(string subjectDN, string serial, string reason)
        {
            Revoked.Add(serial);
            return Task.CompletedTask;
        }
    }

    /// <summary>
    /// A CA with two certificates over one key (the earlier one and its renewal, which the CA row
    /// names), and two leaves the renewal issued. SQLite in memory, one connection.
    /// </summary>
    private sealed class World : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new("DataSource=:memory:");
        public Guid CaId { get; } = Guid.NewGuid();
        public Guid EarlierCaCertificateId { get; } = Guid.NewGuid();
        public Guid CaCertificateId { get; } = Guid.NewGuid();
        public Guid LeafId { get; } = Guid.NewGuid();
        public Guid OtherLeafId { get; } = Guid.NewGuid();
        public RecordingCrls Crls { get; } = new();
        public RecordingNotifications Notifications { get; } = new();
        public RecordingAuditService Audit { get; } = new();

        public World()
        {
            _connection.Open();
            using var db = Db();
            db.Database.EnsureCreated();

            using var caKey = RSA.Create(2048);
            X509Certificate2 CaCertificate(int daysBack)
            {
                var request = new CertificateRequest("CN=Journal Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
                return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-daysBack), DateTimeOffset.UtcNow.AddYears(2));
            }
            using var earlier = CaCertificate(30);
            using var ca = CaCertificate(1);
            db.Certificates.Add(Row(EarlierCaCertificateId, earlier, "0A01", isCa: true));
            db.Certificates.Add(Row(CaCertificateId, ca, "0A02", isCa: true));
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = CaId, Name = "Journal Test CA", Label = "journal-test", Type = "Root", CertificateId = CaCertificateId });

            foreach (var (id, serial, name) in new[] { (LeafId, "0B01", "one"), (OtherLeafId, "0B02", "two") })
            {
                using var leafKey = RSA.Create(2048);
                var leafRequest = new CertificateRequest($"CN={name}.journal.test", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                using var leaf = leafRequest.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1), RandomNumberGenerator.GetBytes(16));
                db.Certificates.Add(Row(id, leaf, serial, isCa: false, issuerId: CaCertificateId));
            }
            db.SaveChanges();
        }

        private static CertificateEntity Row(Guid id, X509Certificate2 cert, string serial, bool isCa, Guid? issuerId = null) => new()
        {
            CertificateId = id,
            SerialNumber = serial,
            SubjectDN = cert.Subject,
            Issuer = cert.Issuer,
            Pem = cert.ExportCertificatePem(),
            RawCertificate = cert.RawData,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            Thumbprints = "{}",
            IsCA = isCa,
            IssuerCertificateId = issuerId,
            SubjectAlternativeNamesJson = "[]",
            KeyUsagesJson = "[]",
            ExtendedKeyUsagesJson = "[]",
        };

        public ModularCADbContext Db() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

        public CertificateRevocationService Service(ModularCADbContext db, ISigningService? signer)
            => new(db, null!, null!, Notifications, Crls, NullLogger<CertificateRevocationService>.Instance, null, Audit, signer);

        public CertificateEntity Certificate(Guid id)
        {
            using var db = Db();
            return db.Certificates.AsNoTracking().Single(c => c.CertificateId == id);
        }

        public List<SignerFactEntity> Queue()
        {
            using var db = Db();
            return db.SignerFacts.AsNoTracking().OrderBy(f => f.Id).ToList();
        }

        /// <summary>Puts a leaf on hold directly, with its fact queued and then let go, so a release can be tried.</summary>
        public void HoldDirectly(Guid id)
        {
            using var db = Db();
            var row = db.Certificates.Single(c => c.CertificateId == id);
            row.Revoked = true;
            row.RevocationReason = nameof(RevocationReason.CertificateHold);
            row.RevocationDate = DateTime.UtcNow;
            db.SuppressSignerFacts = true;
            db.SaveChanges();
        }

        public void Dispose() => _connection.Dispose();
    }

    private static void AssertRefusal(RevocationNotJournaledException refusal, bool mayReappear)
    {
        Assert.Equal(503, refusal.Status);
        Assert.Equal(ErrorCodes.RevocationNotJournaled, refusal.Code);
        Assert.Equal(mayReappear, refusal.MayReappear);
        if (!mayReappear)
            Assert.StartsWith("Nothing was changed", refusal.Message, StringComparison.Ordinal);
    }

    // ── Recorded before the commit ─────────────────────────────────────────

    [Fact]
    public async Task A_revocation_the_journal_records_commits_and_leaves_nothing_queued()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        using var db = world.Db();

        var result = await world.Service(db, signer).RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise);

        Assert.Equal("0B01", result.SerialNumber);
        Assert.True(world.Certificate(world.LeafId).Revoked);
        var (type, payload) = Assert.Single(answers.Taken);
        Assert.Equal(RecordType.Revocation, type);
        Assert.Equal(new byte[] { 0x0b, 0x01 }, RevocationPayload.Decode(payload).Serial);
        Assert.Empty(world.Queue());
        Assert.Equal([world.CaCertificateId], world.Crls.Generated);
        Assert.Equal(["0B01"], world.Notifications.Revoked);
    }

    [Theory]
    [InlineData(SigningRefusalReason.JournalUnavailable)]
    [InlineData(SigningRefusalReason.SignerUnavailable)]
    [InlineData(SigningRefusalReason.SignerLocked)]
    [InlineData(SigningRefusalReason.FactNotAccepted)]
    public async Task A_revocation_the_journal_does_not_record_is_refused_and_changes_nothing(SigningRefusalReason reason)
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(reason);
        using var db = world.Db();

        var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(
            () => world.Service(db, signer).RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise));

        AssertRefusal(refusal, mayReappear: false);
        Assert.Equal(reason, refusal.SignerReason);
        Assert.Contains("revocation", refusal.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("refused: ", refusal.Message, StringComparison.Ordinal);   // the signer's own words go to the log
        var row = world.Certificate(world.LeafId);
        Assert.False(row.Revoked);
        Assert.Null(row.RevocationReason);
        Assert.Empty(world.Queue());
        Assert.Empty(world.Crls.Generated);
        Assert.Empty(world.Notifications.Revoked);
        Assert.DoesNotContain(world.Audit.Entries, e => e.Action == AuditActionType.CertificateRevoked);
    }

    [Fact]
    public async Task A_signer_call_that_fails_on_the_way_is_a_refusal()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = (_, _, _) => Task.FromResult<Exception?>(new IOException("connection reset"));
        using var db = world.Db();

        var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(
            () => world.Service(db, signer).RevokeCertificateAsync(world.LeafId, null, RevocationReason.Superseded));

        AssertRefusal(refusal, mayReappear: false);
        Assert.Null(refusal.SignerReason);
        Assert.False(world.Certificate(world.LeafId).Revoked);
    }

    [Theory]
    [InlineData(true)]    // watches its token
    [InlineData(false)]   // does not, as the in-process journal's flush does not
    public async Task A_signer_that_does_not_answer_in_time_is_a_refusal_that_may_reappear(bool watchesToken)
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        var never = new TaskCompletionSource<Exception?>();
        answers.Answer = async (_, _, ct) =>
        {
            if (watchesToken) await Task.Delay(Timeout.Infinite, ct);
            return await never.Task;
        };
        JournaledRevocation.WaitInTest.Value = TimeSpan.FromMilliseconds(300);
        using var db = world.Db();

        var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(
            () => world.Service(db, signer).RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise));

        AssertRefusal(refusal, mayReappear: true);
        Assert.Contains("may reappear", refusal.Message, StringComparison.Ordinal);
        Assert.False(world.Certificate(world.LeafId).Revoked);
        Assert.Empty(world.Queue());
        never.TrySetResult(null);
    }

    [Fact]
    public void The_wait_for_the_signer_is_ten_seconds()
        => Assert.Equal(TimeSpan.FromSeconds(10), JournaledRevocation.SignerWait);

    [Fact]
    public async Task A_signer_that_keeps_no_journal_refuses_nothing_and_the_fact_stays_queued()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.OperationUnsupported);
        using var db = world.Db();

        await world.Service(db, signer).RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise);

        Assert.True(world.Certificate(world.LeafId).Revoked);
        Assert.Equal(RecordType.Revocation, Assert.Single(world.Queue()).Type);
        Assert.Equal(1, answers.Offered);
    }

    [Fact]
    public async Task An_in_process_signer_with_no_journal_answers_locked_while_locked_and_unsupported_once_unlocked()
    {
        var context = new SigningContext("test", SigningPurpose.JournalFact, null, null);
        var scopes = TestSigner.ScopesFor($"locked-{Guid.NewGuid():N}");
        var keystore = new TestKeystore();
        ISigningService Signer(bool unlocked) => new ModularCA.Keystore.Signing.InProcessSigningService(keystore, scopes,
            new ModularCA.Keystore.Signing.DatabaseSignerAuditSink(scopes), new InMemorySignerKeyPersistence(),
            NullLogger<ModularCA.Keystore.Signing.InProcessSigningService>.Instance, unlocked: unlocked);

        var locked = await Assert.ThrowsAsync<SigningRefusedException>(() => Signer(false).RecordFactAsync(RecordType.Revocation, [1], context));
        var none = await Assert.ThrowsAsync<SigningRefusedException>(() => Signer(true).RecordFactAsync(RecordType.Revocation, [1], context));

        Assert.Equal(SigningRefusalReason.SignerLocked, locked.Reason);
        Assert.Equal(SigningRefusalReason.OperationUnsupported, none.Reason);
    }

    // ── Hold and release ───────────────────────────────────────────────────

    [Fact]
    public async Task A_hold_the_journal_does_not_record_is_refused_and_a_recorded_one_commits()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);
        using (var db = world.Db())
        {
            var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(() => world.Service(db, signer).HoldCertificateAsync(world.LeafId, null));
            AssertRefusal(refusal, mayReappear: false);
            Assert.Contains("hold", refusal.Message, StringComparison.Ordinal);
        }
        Assert.False(world.Certificate(world.LeafId).Revoked);

        answers.Answer = (_, _, _) => Task.FromResult<Exception?>(null);
        using (var db = world.Db())
            await world.Service(db, signer).HoldCertificateAsync(world.LeafId, null);
        Assert.Equal(nameof(RevocationReason.CertificateHold), world.Certificate(world.LeafId).RevocationReason);
        Assert.Equal(RevocationForm.Hold, RevocationPayload.Decode(Assert.Single(answers.Taken).Payload).Form);
        Assert.Empty(world.Queue());
    }

    [Fact]
    public async Task A_release_the_journal_does_not_record_leaves_the_certificate_on_hold()
    {
        using var world = new World();
        world.HoldDirectly(world.LeafId);
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);
        using var db = world.Db();

        var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(() => world.Service(db, signer).UnholdCertificateAsync(world.LeafId, null));

        AssertRefusal(refusal, mayReappear: false);
        Assert.Contains("release of the hold", refusal.Message, StringComparison.Ordinal);
        Assert.Equal(nameof(RevocationReason.CertificateHold), world.Certificate(world.LeafId).RevocationReason);
        Assert.Empty(world.Queue());
    }

    [Fact]
    public async Task A_release_that_may_have_been_recorded_says_the_certificate_stays_on_hold()
    {
        using var world = new World();
        world.HoldDirectly(world.LeafId);
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = async (_, _, ct) => { await Task.Delay(Timeout.Infinite, ct); return null; };
        JournaledRevocation.WaitInTest.Value = TimeSpan.FromMilliseconds(200);
        using var db = world.Db();

        var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(() => world.Service(db, signer).UnholdCertificateAsync(world.LeafId, null));

        Assert.True(refusal.MayReappear);
        Assert.Contains("stays on hold", refusal.Message, StringComparison.Ordinal);
        Assert.True(world.Certificate(world.LeafId).Revoked);
    }

    // ── The same-key cascade ───────────────────────────────────────────────

    [Fact]
    public async Task The_cascade_is_recorded_with_the_revocation_and_refused_with_it()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        // The first fact is taken and the second refused: the journal holds part of the request.
        var seen = 0;
        answers.Answer = (_, _, _) => Task.FromResult<Exception?>(Interlocked.Increment(ref seen) == 2
            ? new SigningRefusedException(SigningRefusalReason.JournalUnavailable, "full")
            : null);
        using (var db = world.Db())
        {
            var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(
                () => world.Service(db, signer).RevokeCertificateAsync(world.CaCertificateId, null, RevocationReason.KeyCompromise));
            AssertRefusal(refusal, mayReappear: true);
            Assert.Contains("may reappear", refusal.Message, StringComparison.Ordinal);
        }
        Assert.Equal(2, answers.Offered);
        Assert.False(world.Certificate(world.CaCertificateId).Revoked);
        Assert.False(world.Certificate(world.EarlierCaCertificateId).Revoked);
        Assert.Empty(world.Queue());

        answers.Answer = (_, _, _) => Task.FromResult<Exception?>(null);
        answers.Taken.Clear();
        using (var db = world.Db())
        {
            var result = await world.Service(db, signer).RevokeCertificateAsync(world.CaCertificateId, null, RevocationReason.KeyCompromise);
            Assert.Equal(["0A01"], result.AlsoSerialNumbers);
        }
        Assert.True(world.Certificate(world.CaCertificateId).Revoked);
        Assert.True(world.Certificate(world.EarlierCaCertificateId).Revoked);
        Assert.Equal(2, answers.Taken.Count);
        Assert.Empty(world.Queue());
    }

    // ── What keeps the queue ───────────────────────────────────────────────

    [Fact]
    public async Task A_revocation_the_product_makes_by_itself_keeps_the_queue_whatever_the_signer_says()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);
        using var db = world.Db();
        ICertificateRevocationService service = world.Service(db, signer);

        await service.RevokeQuietlyAsync(world.LeafId, RevocationReason.Superseded, new RevocationActor(null, "system"), RevocationJournaling.Queued);
        db.ChangeTracker.Clear();
        await service.RevokeCertificateAsync(world.OtherLeafId, null, RevocationReason.Superseded, null, new RevocationActor(null, "system"), RevocationJournaling.Queued);

        Assert.True(world.Certificate(world.LeafId).Revoked);
        Assert.True(world.Certificate(world.OtherLeafId).Revoked);
        Assert.Equal(0, answers.Offered);
        Assert.Equal(2, world.Queue().Count(f => f.Type == RecordType.Revocation));
    }

    [Fact]
    public async Task A_service_with_no_signer_keeps_the_queue_as_before()
    {
        using var world = new World();
        using var db = world.Db();

        await world.Service(db, signer: null).RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise);

        Assert.True(world.Certificate(world.LeafId).Revoked);
        Assert.Single(world.Queue());
    }

    [Fact]
    public async Task A_refused_save_is_put_back_so_the_same_context_can_ask_again()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);
        using var db = world.Db();
        var service = world.Service(db, signer);
        await Assert.ThrowsAsync<RevocationNotJournaledException>(() => service.RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise));

        // The tracked row is as it was and no fact of the refused save is left to ride on the next one.
        var tracked = db.Certificates.Local.Single(c => c.CertificateId == world.LeafId);
        Assert.False(tracked.Revoked);
        Assert.Empty(db.ChangeTracker.Entries<SignerFactEntity>());

        answers.Answer = (_, _, _) => Task.FromResult<Exception?>(null);
        await service.RevokeCertificateAsync(world.LeafId, null, RevocationReason.KeyCompromise);
        Assert.Single(answers.Taken);
        Assert.True(world.Certificate(world.LeafId).Revoked);
        Assert.Empty(world.Queue());
    }

    [Fact]
    public async Task A_save_that_queues_no_fact_commits_with_nothing_to_record()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        using var db = world.Db();
        await using var transaction = await JournaledRevocation.BeginAsync(db);
        db.Certificates.Single(c => c.CertificateId == world.LeafId).SubjectDN = "CN=renamed";

        var outcome = await JournaledRevocation.SaveAndCommitAsync(db, transaction, signer, "revocation", NullLogger.Instance);

        Assert.Equal(JournalingOutcome.NothingToRecord, outcome);
        Assert.Equal(0, answers.Offered);
        Assert.Equal("CN=renamed", world.Certificate(world.LeafId).SubjectDN);
    }

    // ── The drain's waves, shared ──────────────────────────────────────────

    [Fact]
    public void A_wave_holds_one_fact_of_a_serial_and_stops_at_a_fact_of_another_kind()
    {
        static SignerFactEntity Revocation(long id, byte serial) => new()
        {
            Id = id, Type = RecordType.Revocation,
            Payload = new RevocationPayload([serial], new byte[32], null, 1, 1, Known: true, RevocationForm.Revoked).Encode(),
        };
        var facts = new List<SignerFactEntity>
        {
            Revocation(1, 0x01), Revocation(2, 0x02), Revocation(3, 0x01),
            new() { Id = 4, Type = RecordType.Disabled, Payload = new DisabledPayload(DisabledKind.Space, "s", 1).Encode() },
            Revocation(5, 0x03),
        };
        var index = 0;

        Assert.Equal([1L, 2L], SignerFactWaves.NextWave(facts, ref index).Select(f => f.Id));
        Assert.Equal([3L], SignerFactWaves.NextWave(facts, ref index).Select(f => f.Id));
        Assert.Equal([4L], SignerFactWaves.NextWave(facts, ref index).Select(f => f.Id));
        Assert.Equal([5L], SignerFactWaves.NextWave(facts, ref index).Select(f => f.Id));
        Assert.Equal(facts.Count, index);
    }

    // ── Serials without a certificate ──────────────────────────────────────

    [Fact]
    public async Task Serials_recorded_together_stop_at_the_first_the_journal_does_not_record()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        var seen = 0;
        answers.Answer = (_, _, _) => Task.FromResult<Exception?>(Interlocked.Increment(ref seen) >= 2
            ? new SigningRefusedException(SigningRefusalReason.JournalUnavailable, "full")
            : null);
        using var db = world.Db();
        var service = new RevokedSerialService(db, world.Crls, NullLogger<RevokedSerialService>.Instance, signer);

        var (outcomes, _) = await service.RecordTombstonesAsync(world.CaId,
            [("0C01", RevocationReason.KeyCompromise), ("0C02", RevocationReason.KeyCompromise), ("0C03", RevocationReason.KeyCompromise)],
            "lost in a roll-back", null, "operator");

        Assert.Equal("0C01", outcomes[0].Tombstone?.SerialNumber);
        Assert.False(outcomes[0].JournalRefused);
        Assert.True(outcomes[1].JournalRefused);
        Assert.StartsWith("Nothing was changed", outcomes[1].Refusal, StringComparison.Ordinal);
        Assert.True(outcomes[2].JournalRefused);
        Assert.StartsWith("Not tried", outcomes[2].Refusal, StringComparison.Ordinal);
        Assert.Equal(2, answers.Offered);   // the third is not offered
        using var check = world.Db();
        Assert.Equal(["0C01"], check.RevokedSerialTombstones.Select(t => t.SerialNumber).ToList());
        Assert.Empty(world.Queue());
    }

    [Fact]
    public async Task A_set_of_serials_the_journal_does_not_record_is_not_saved_and_the_sets_after_it_are_not_tried()
    {
        using var world = new World();
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);
        using var db = world.Db();
        var service = new RevokedSerialService(db, world.Crls, NullLogger<RevokedSerialService>.Instance, signer);
        var serials = Enumerable.Range(1, RevokedSerialService.SetSize + 2).Select(i => (i.ToString("X6"), RevocationReason.KeyCompromise)).ToList();

        var (recorded, refused, crl) = await service.RecordTombstonesInSetsAsync(world.CaId, serials, "lost", null, "operator");

        Assert.Equal(0, recorded);
        Assert.Null(crl);
        Assert.Equal(serials.Count, refused.Count);
        Assert.All(refused, r => Assert.True(r.JournalRefused));
        Assert.Equal(2, refused.Count(r => r.Refusal!.StartsWith("Not tried", StringComparison.Ordinal)));
        using var check = world.Db();
        Assert.Empty(check.RevokedSerialTombstones);
        Assert.Empty(world.Queue());
    }

    // ── What a caller is answered ──────────────────────────────────────────

    /// <summary>A revocation service whose revocations the journal records until <see cref="RefuseFrom"/>.</summary>
    private sealed class RefusingFrom : ICertificateRevocationService
    {
        public int RefuseFrom { get; init; } = 1;
        public int Calls { get; private set; }

        public Task<RevocationResult> RevokeCertificateAsync(Guid? certificateId, string? certificateSerialNumber, RevocationReason reason, DateTime? invalidityDate = null)
        {
            Calls++;
            if (Calls >= RefuseFrom)
                throw new RevocationNotJournaledException("Nothing was changed: the signer's journal could not record the revocation. The signer could not be reached.",
                    SigningRefusalReason.SignerUnavailable);
            return Task.FromResult(new RevocationResult(certificateId ?? Guid.Empty, "x", "Revoked", reason, DateTime.UtcNow, null));
        }
        [Obsolete("Not used by these tests.")]
        public Task ReissueCertificateAsync(Guid certificateId, DateTime notBefore, DateTime notAfter) => throw new NotSupportedException();
        public Task<RevocationResult> HoldCertificateAsync(Guid? certificateId, string? certificateSerialNumber) => throw new NotSupportedException();
        public Task<RevocationResult> UnholdCertificateAsync(Guid? certificateId, string? certificateSerialNumber) => throw new NotSupportedException();
    }

    private sealed class CurrentUserStub(Guid id) : ModularCA.Auth.Interfaces.ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    [Fact]
    public async Task A_bulk_revoke_stops_at_the_first_refusal_and_says_why()
    {
        using var db = InMemoryDbContextFactory.Create();
        foreach (var serial in new[] { "0D01", "0D02", "0D03" })
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = serial, SubjectDN = "CN=bulk.example", Issuer = "CN=Bulk CA", Pem = "x",
                NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
            });
        db.SaveChanges();
        var actor = Guid.NewGuid();
        IDistributedCache cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        cache.SetString($"mfa-stepup:{actor}:{StepUpOps.RevokeCert}", "token");
        var revocations = new RefusingFrom { RefuseFrom = 2 };
        var audit = new RecordingAuditService();
        var controller = (ControllerBase)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminRevocationController"),
            revocations, new CurrentUserStub(actor), audit, cache, new RecordingAlertService(), db, null)!;
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.ToString())], "test")) };
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
        controller.ControllerContext = new ControllerContext { HttpContext = http };

        var request = new BulkRevokeRequest { SerialNumbers = ["0D01", "0D02", "0D03"], Reason = RevocationReason.KeyCompromise };
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("BulkRevoke")!.Invoke(controller, [request, "token"])!;

        var body = JsonDocument.Parse(JsonSerializer.Serialize(Assert.IsType<OkObjectResult>(result).Value)).RootElement;
        Assert.Equal(2, revocations.Calls);    // the third is not tried
        Assert.Equal(1, body.GetProperty("revoked").GetInt32());
        Assert.Equal(2, body.GetProperty("failed").GetInt32());
        Assert.Equal(["revoked", "journal_refused", "journal_refused"],
            body.GetProperty("results").EnumerateArray().Select(r => r.GetProperty("status").GetString()));
        Assert.StartsWith("Nothing was changed", body.GetProperty("journalRefusal").GetString(), StringComparison.Ordinal);
        Assert.Equal(ErrorCodes.RevocationNotJournaled, body.GetProperty("journalRefusalCode").GetString());
        // The refused one is audited as an unsuccessful revocation; nothing says the untried ones were revoked.
        Assert.Equal(2, audit.Entries.Count(e => e.Action == AuditActionType.CertificateRevoked));
    }

    [Fact]
    public async Task The_refusal_is_answered_503_with_its_code_and_a_retry_after()
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.RequestValidationMiddleware");
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null);
        RequestDelegate next = _ => throw new RevocationNotJournaledException("Nothing was changed: the signer's journal could not record the hold.",
            SigningRefusalReason.JournalUnavailable);
        var middleware = Activator.CreateInstance(type, next, logger)!;
        var http = new DefaultHttpContext();
        http.Response.Body = new MemoryStream();

        await (Task)type.GetMethod("InvokeAsync")!.Invoke(middleware, [http])!;

        Assert.Equal(503, http.Response.StatusCode);
        Assert.Equal("30", http.Response.Headers.RetryAfter.ToString());
        Assert.Equal("application/problem+json", http.Response.ContentType);
        http.Response.Body.Position = 0;
        using var body = await JsonDocument.ParseAsync(http.Response.Body);
        Assert.Equal(ErrorCodes.RevocationNotJournaled, body.RootElement.GetProperty("code").GetString());
        Assert.StartsWith("Nothing was changed", body.RootElement.GetProperty("detail").GetString(), StringComparison.Ordinal);
        Assert.False(body.RootElement.GetProperty("mayReappear").GetBoolean());
        Assert.False(string.IsNullOrWhiteSpace(body.RootElement.GetProperty("remediation").GetString()));
    }

    // ── Health ─────────────────────────────────────────────────────────────

    [Fact]
    public void A_revocation_waiting_more_than_five_minutes_for_a_journal_that_takes_records_makes_the_node_not_ready()
    {
        var now = DateTime.UtcNow;
        var fine = new SignerJournalInfo(true, null, 100, new string('a', 64), now.AddSeconds(-2), 0, 3L << 20, 50L << 30);

        Assert.Equal(TimeSpan.FromMinutes(5), SignerJournalState.RevocationFactWaitLimit);
        Assert.Equal(SignerJournalState.Ok, SignerJournalState.Assess(fine, now, now.AddMinutes(-4)).Status);
        var (status, message) = SignerJournalState.Assess(fine, now, now.AddMinutes(-6));
        Assert.Equal(SignerJournalState.RevocationsWaiting, status);
        Assert.Contains("6 minute(s)", message, StringComparison.Ordinal);
        Assert.True(SignerJournalState.FailsReadiness(status));
        // Louder states keep their place; a signer that keeps no journal leaves its facts queued, and that is not reported.
        Assert.Equal(SignerJournalState.Unavailable, SignerJournalState.Assess(fine with { Available = false }, now, now.AddHours(-1)).Status);
        Assert.Equal(SignerJournalState.None, SignerJournalState.Assess(null, now, now.AddHours(-1)).Status);
        // It comes before the warnings.
        Assert.Equal(SignerJournalState.RevocationsWaiting, SignerJournalState.Assess(fine with { FreeBytes = 1L << 20 }, now, now.AddMinutes(-6)).Status);
    }

    // ── A CA out of service keeps revoking ─────────────────────────────────

    /// <summary>A kid-signed JWS that says what the test wants: the account and the payload.</summary>
    private sealed class FixedJws(Guid accountId, string payload) : IAcmeJwsService
    {
        public Task<ModularCA.Shared.Models.Acme.AcmeJwsPayload> ParseAndVerifyAsync(string rawBody, string requestUrl)
            => Task.FromResult(new ModularCA.Shared.Models.Acme.AcmeJwsPayload
            {
                AccountId = accountId, Kid = $"https://ca.example/acme/account/{accountId}", Payload = payload,
            });
        public string ComputeThumbprint(string jwkJson) => "thumb";
        public void VerifySignature(string protectedB64, string payloadB64, string signatureB64, string jwkJson) { }
    }

    private sealed class Nonces : IAcmeNonceService
    {
        public Task<string> GenerateAsync() => Task.FromResult("nonce");
        public Task<bool> ConsumeAsync(string nonce) => Task.FromResult(true);
        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> HasExpiredNoncesAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    /// <summary>The order service, of which revoke-cert asks only who ordered the certificate: the given account.</summary>
    public class OrderedBy : DispatchProxy
    {
        public Guid Account { get; set; }

        /// <inheritdoc />
        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => targetMethod!.Name == nameof(IAcmeOrderService.GetAccountIdForCertificateSerialAsync)
                ? Task.FromResult<Guid?>(Account)
                : throw new NotSupportedException(targetMethod.Name);
    }

    /// <summary>Takes the world's CA out of service: disabled itself, or its space disabled.</summary>
    private static void TakeOutOfService(World world, string state)
    {
        using var db = world.Db();
        var ca = db.CertificateAuthorities.Single(c => c.Id == world.CaId);
        if (state == "disabled")
            ca.IsEnabled = false;
        else
        {
            var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Branch", Slug = "branch", IsEnabled = false };
            db.Spaces.Add(space);
            ca.SpaceId = space.Id;
        }
        db.SaveChanges();
    }

    /// <summary>
    /// Posts revoke-cert for the world's first leaf through the real ACME JWS filter, with the
    /// action's own attributes, and the real action over the real revocation service. The leaf's
    /// row is given the certificate's own serial first, as issuance would have stored it.
    /// </summary>
    private static async Task<IActionResult> AcmeRevokeAsync(World world, ModularCADbContext db, ISigningService signer)
    {
        var leaf = db.Certificates.Single(c => c.CertificateId == world.LeafId);
        using (var cert = X509CertificateLoader.LoadCertificate(leaf.RawCertificate!))
            leaf.SerialNumber = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(new Org.BouncyCastle.Math.BigInteger(cert.SerialNumber, 16));
        var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = Guid.NewGuid().ToString("N"), CertificateAuthorityId = world.CaId };
        db.AcmeAccounts.Add(account);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = world.CaId, Protocol = "ACME", IsEnabled = true });
        db.SaveChanges();

        var payload = JsonSerializer.Serialize(new { certificate = Convert.ToBase64String(leaf.RawCertificate!).TrimEnd('=').Replace('+', '-').Replace('/', '_'), reason = 1 });
        var config = new ModularCA.Shared.Models.Config.SystemConfig();
        config.Https.PublicDomain = "ca.example";
        var filterType = ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeJwsActionFilter");
        var filter = (Microsoft.AspNetCore.Mvc.Filters.IAsyncActionFilter)Activator.CreateInstance(filterType,
            new FixedJws(account.Id, payload), new Nonces(), new ModularCA.Core.Services.Acme.AcmeAccountService(db), new CaResolverService(db), db, config, false, true)!;

        var controllerType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeOrderController");
        var action = controllerType.GetMethod("RevokeCert")!;
        var http = new DefaultHttpContext();
        http.Request.ContentType = "application/jose+json";
        http.Request.RouteValues["caLabel"] = "journal-test";
        var descriptor = new Microsoft.AspNetCore.Mvc.Abstractions.ActionDescriptor
        {
            EndpointMetadata = [.. controllerType.GetCustomAttributes(true), .. action.GetCustomAttributes(true)],
        };
        var actionContext = new ActionContext(http, new Microsoft.AspNetCore.Routing.RouteData(), descriptor);
        var executing = new Microsoft.AspNetCore.Mvc.Filters.ActionExecutingContext(actionContext, [], new Dictionary<string, object?>(), new object());
        var ran = false;
        await filter.OnActionExecutionAsync(executing, () =>
        {
            ran = true;
            return Task.FromResult(new Microsoft.AspNetCore.Mvc.Filters.ActionExecutedContext(actionContext, [], new object()));
        });
        if (!ran)
            return executing.Result!;

        var orders = DispatchProxy.Create<IAcmeOrderService, OrderedBy>();
        ((OrderedBy)(object)orders).Account = account.Id;
        var controller = (ControllerBase)Activator.CreateInstance(controllerType,
            orders,
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<IAcmeAuthorizationService>.Create(),
            world.Service(db, signer),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create(),
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<IAcmeAccountRateLimiter>.Create(),
            world.Audit,
            Activator.CreateInstance(typeof(NullLogger<>).MakeGenericType(controllerType)),
            config,
            db)!;
        controller.ControllerContext = new ControllerContext { HttpContext = http };
        return await (Task<IActionResult>)action.Invoke(controller, [])!;
    }

    /// <summary>
    /// "A disabled CA stops issuing, but continues responding and revoking through the protocols it
    /// has enabled." A subscriber revokes its certificate over ACME at a CA that is disabled, or in a
    /// disabled space: the revocation is journaled, committed, and the CA's CRL is regenerated.
    /// </summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task Acme_revoke_cert_at_a_ca_out_of_service_is_journaled_and_published(string state)
    {
        using var world = new World();
        TakeOutOfService(world, state);
        var (signer, answers) = JournalSigner.Create();
        using var db = world.Db();

        Assert.IsType<OkResult>(await AcmeRevokeAsync(world, db, signer));

        Assert.True(world.Certificate(world.LeafId).Revoked);
        Assert.Equal(RecordType.Revocation, Assert.Single(answers.Taken).Type);
        Assert.Equal([world.CaCertificateId], world.Crls.Generated);
    }

    /// <summary>At a CA out of service, a revocation the journal cannot record is refused with 503 and changes nothing, as anywhere.</summary>
    [Theory]
    [InlineData("disabled")]
    [InlineData("space-disabled")]
    public async Task Acme_revoke_cert_at_a_ca_out_of_service_is_refused_when_the_journal_cannot_record_it(string state)
    {
        using var world = new World();
        TakeOutOfService(world, state);
        var (signer, answers) = JournalSigner.Create();
        answers.Answer = JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);
        using var db = world.Db();

        var answer = Assert.IsType<ObjectResult>(await AcmeRevokeAsync(world, db, signer));

        Assert.Equal(503, answer.StatusCode);
        Assert.False(world.Certificate(world.LeafId).Revoked);
        Assert.Empty(world.Crls.Generated);
    }
}
