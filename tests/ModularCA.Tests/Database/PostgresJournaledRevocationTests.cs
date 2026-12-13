using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Journal;
using ModularCA.Database;
using ModularCA.Journal;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Journal;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// A revocation someone asks for is recorded by the signer's journal before its commit
/// (<see cref="JournaledRevocation"/>), on PostgreSQL: a refused one leaves the certificate's row
/// and the fact queue as they were; the drain, reading the queue with <c>FOR UPDATE SKIP
/// LOCKED</c>, never offers a fact a request has saved and not yet committed, by a tracked save
/// or by the raw-SQL insert; and two revocations of one certificate resolve under its row lock,
/// the second waiting through the first's wait for the journal and then refusing. Each test takes
/// a throwaway copy of the migrated template database. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.One)]
public class PostgresJournaledRevocationTests
{
    private static CertificateRevocationService Revocation(ModularCADbContext db, ISigningService signer) => new(db,
        InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(),
        InstanceCeremonyEndpointTests.Fake<ICertificateStore>.Create(),
        new NoopNotificationService(), InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(),
        NullLogger<CertificateRevocationService>.Instance, null, null, signer);

    private static async Task<CertificateEntity> SeedLeafAsync(string connection, PostgresCaFixture.SeededCa ca, long serial)
    {
        await using var db = PostgresCaFixture.Open(connection);
        var leaf = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(),
            SerialNumber = CertificateUtil.FormatSerialNumber(BigInteger.ValueOf(serial)),
            SubjectDN = $"CN=leaf-{serial}.example.test",
            Issuer = ca.Material.SubjectDn,
            IssuerCertificateId = ca.CaCertificateId,
            Pem = "x",
            NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddDays(30),
        };
        db.Certificates.Add(leaf);
        await db.SaveChangesAsync();
        return leaf;
    }

    private static async Task<(CertificateEntity Row, int Queued)> StoredAsync(string connection, Guid id)
    {
        await using var db = PostgresCaFixture.Open(connection);
        return (await db.Certificates.AsNoTracking().SingleAsync(c => c.CertificateId == id), await db.SignerFacts.CountAsync());
    }

    private static async Task<int> DrainAsync(string connection, ISigningService signer)
    {
        await using var db = PostgresCaFixture.Open(connection);
        return await SignerFactDrain.DrainOnceAsync(db, signer, NullLogger.Instance);
    }

    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_refused_revocation_leaves_the_row_and_the_queue_untouched()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revjournal_refused", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "revjournal-refused");
            var leaf = await SeedLeafAsync(connection, ca, 0x2001);
            var (signer, answers) = JournaledRevocationTests.JournalSigner.Create();
            answers.Answer = JournaledRevocationTests.JournalSigner.Refusing(SigningRefusalReason.JournalUnavailable);

            await using (var db = PostgresCaFixture.Open(connection))
            {
                var refusal = await Assert.ThrowsAsync<RevocationNotJournaledException>(
                    () => Revocation(db, signer).RevokeCertificateAsync(leaf.CertificateId, null, RevocationReason.KeyCompromise));
                Assert.False(refusal.MayReappear);
            }

            var (row, queued) = await StoredAsync(connection, leaf.CertificateId);
            Assert.False(row.Revoked);
            Assert.Null(row.RevocationReason);
            Assert.Null(row.RevocationDate);
            Assert.Equal(0, queued);
            Assert.Equal(1, answers.Offered);
        });

    /// <summary>
    /// The request's fact is saved and uncommitted while its signer has not answered; a drain
    /// pass meanwhile finds nothing to offer. Once the signer takes the fact the request removes
    /// it and commits, and the queue is empty.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_drain_never_offers_a_fact_a_revocation_has_not_committed()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revjournal_drain", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "revjournal-drain");
            var leaf = await SeedLeafAsync(connection, ca, 0x2002);
            var (signer, answers) = JournaledRevocationTests.JournalSigner.Create();
            var offered = new TaskCompletionSource();
            var gate = new TaskCompletionSource<Exception?>();
            answers.Answer = (_, _, _) => { offered.TrySetResult(); return gate.Task; };
            var (drainSigner, drained) = JournaledRevocationTests.JournalSigner.Create();
            JournaledRevocation.WaitInTest.Value = TimeSpan.FromSeconds(60);

            var revoking = Task.Run(async () =>
            {
                await using var db = PostgresCaFixture.Open(connection);
                await Revocation(db, signer).RevokeCertificateAsync(leaf.CertificateId, null, RevocationReason.KeyCompromise);
            });
            await offered.Task.WaitAsync(TimeSpan.FromSeconds(30));

            Assert.Equal(0, await DrainAsync(connection, drainSigner));
            Assert.Equal(0, drained.Offered);

            gate.SetResult(null);
            await revoking;
            var (row, queued) = await StoredAsync(connection, leaf.CertificateId);
            Assert.True(row.Revoked);
            Assert.Equal(0, queued);
            Assert.Equal(RecordType.Revocation, Assert.Single(answers.Taken).Type);
            Assert.Equal(0, drained.Offered);
        });

    /// <summary>
    /// A fact queued by the raw-SQL insert inside a transaction is not offered by the drain
    /// until that transaction commits, and then it is.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task A_drain_never_offers_a_fact_inserted_by_statement_before_its_commit()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revjournal_rawsql", async connection =>
        {
            var (drainSigner, drained) = JournaledRevocationTests.JournalSigner.Create();
            await using var writer = PostgresCaFixture.Open(connection);
            await using var transaction = await writer.Database.BeginTransactionAsync();
            await writer.QueueSignerFactNowAsync(RecordType.Revocation,
                new RevocationPayload([0x20, 0x03], new byte[32], null, 1, 1, Known: false, RevocationForm.Revoked).Encode());

            Assert.Equal(0, await DrainAsync(connection, drainSigner));
            Assert.Equal(0, drained.Offered);

            await transaction.CommitAsync();
            Assert.Equal(1, await DrainAsync(connection, drainSigner));
            Assert.Single(drained.Taken);
        });

    /// <summary>
    /// Two revocations of one certificate at once: the first holds the row through its wait for
    /// the journal, the second waits for the row and then refuses as already revoked. One fact
    /// is recorded, and nothing is left queued.
    /// </summary>
    [RequiresEnvironmentFact(PostgresCaFixture.ServerVariable)]
    public Task Two_revocations_of_one_certificate_at_once_resolve_under_its_row_lock()
        => PostgresCaFixture.WithDatabaseAsync("modularca_revjournal_race", async connection =>
        {
            PostgresCaFixture.SeededCa ca;
            await using (var seed = PostgresCaFixture.Open(connection))
                ca = await PostgresCaFixture.SeedCaAsync(seed, "revjournal-race");
            var leaf = await SeedLeafAsync(connection, ca, 0x2004);
            var (signer, answers) = JournaledRevocationTests.JournalSigner.Create();
            answers.Answer = async (_, _, ct) => { await Task.Delay(TimeSpan.FromSeconds(1), ct); return null; };

            Task Revoke(RevocationReason reason) => Task.Run(async () =>
            {
                await using var db = PostgresCaFixture.Open(connection);
                await Revocation(db, signer).RevokeCertificateAsync(leaf.CertificateId, null, reason);
            });
            var first = Revoke(RevocationReason.KeyCompromise);
            var second = Revoke(RevocationReason.Superseded);
            var outcome = await Task.WhenAll(first.ContinueWith(t => t.Exception?.InnerException), second.ContinueWith(t => t.Exception?.InnerException));

            Assert.Single(outcome, e => e == null);
            Assert.IsType<CertificateRevocationStateException>(Assert.Single(outcome, e => e != null));
            var (row, queued) = await StoredAsync(connection, leaf.CertificateId);
            Assert.True(row.Revoked);
            Assert.Equal(0, queued);
            Assert.Single(answers.Taken);
            Assert.Equal(1, answers.Offered);
        });
}
