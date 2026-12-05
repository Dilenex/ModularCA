using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum.Kem;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The two forms of a held key's one delivery, PKCS#12 and CMS to an ML-KEM certificate, racing
/// against a real PostgreSQL database, where the <c>xmin</c> concurrency token on the request row
/// is enforced (the in-memory provider ignores it). The race is interleaved by hand, as
/// <see cref="PostgresCeremonyRaceTests"/> does: the loser's context reads the request first,
/// the winner delivers and commits, then the loser delivers from what it read. Exactly one file
/// leaves, one audit record is written, and the loser answers "already delivered". Opt-in through
/// <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Two)]
public class PostgresHeldKeyDeliveryRaceTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string Password = "correct horse battery";

    [RequiresEnvironmentTheory(ServerVariable)]
    [InlineData(true)]
    [InlineData(false)]
    public Task A_pkcs12_and_a_cms_delivery_that_race_hand_out_one_file(bool pkcs12First) =>
        OnPostgresAsync(async open =>
        {
            var seed = await SeedAsync(open);
            var requester = new HeldKeyRequester(seed.UserId, "holder", null, MustOwnRequest: true);

            await using var winnerDb = open();
            await using var loserDb = open();
            await loserDb.CertificateRequests.Include(r => r.IssuedCertificate!).ThenInclude(c => c.SigningProfile).SingleAsync(r => r.Id == seed.RequestId);

            var winnerAudit = new RecordingAuditService();
            var loserAudit = new RecordingAuditService();
            var winner = new HeldKeyService(winnerDb, seed.Protection, winnerAudit);
            var loser = new HeldKeyService(loserDb, seed.Protection, loserAudit);

            HeldKeyDelivery won, lost;
            if (pkcs12First)
            {
                won = await winner.DeliverAsync(seed.RequestId, Password, requester);
                lost = await loser.DeliverToRecipientAsync(seed.RequestId, seed.RecipientSerial, requester);
            }
            else
            {
                won = await winner.DeliverToRecipientAsync(seed.RequestId, seed.RecipientSerial, requester);
                lost = await loser.DeliverAsync(seed.RequestId, Password, requester);
            }

            Assert.Equal(HeldKeyDeliveryOutcome.Delivered, won.Outcome);
            Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, lost.Outcome);
            Assert.Null(lost.Pkcs12);
            Assert.Null(lost.Cms);
            if (!pkcs12First)
                Assert.Equal(CmsKemEnvelope.AsymmetricKeyPackageOid, CmsKemEnvelope.Open(seed.Holder, won.Cms!).ContentType);

            await using var check = open();
            var stored = await check.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == seed.RequestId);
            Assert.Null(stored.HeldPrivateKey);
            Assert.NotNull(stored.HeldKeyDeliveredAt);
            Assert.Single(winnerAudit.Entries, e => e.Action == AuditActionType.HeldKeyDelivered);
            Assert.Empty(loserAudit.Entries);
        });

    private sealed record Seed(Guid UserId, Guid RequestId, string RecipientSerial, MLKemPrivateKeyParameters Holder, IDataProtectionProvider Protection);

    /// <summary>
    /// A user; an issued request whose ML-KEM-768 key the CA holds; and the user's own
    /// challenge-proven ML-KEM-768 certificate to deliver it to.
    /// </summary>
    private static async Task<Seed> SeedAsync(Func<ModularCADbContext> open)
    {
        var protection = new EphemeralDataProtectionProvider();
        var user = new UserEntity { Id = Guid.NewGuid(), Username = $"holder-{Guid.NewGuid():N}"[..20], Email = "holder@example.test" };
        var held = MlKem.GenerateKeyPair("ML-KEM-768");
        var holder = MlKem.GenerateKeyPair("ML-KEM-768");
        CertificateEntity Row(Org.BouncyCastle.X509.X509Certificate c) => new()
        {
            CertificateId = Guid.NewGuid(), SerialNumber = c.SerialNumber.ToString(16).ToUpperInvariant(), Pem = CertificateUtil.ExportCertificateToPem(c),
            SubjectDN = c.SubjectDN.ToString(), Issuer = c.IssuerDN.ToString(), NotBefore = c.NotBefore, NotAfter = c.NotAfter,
        };
        var leaf = Row(CmsKemEnvelopeTests.KemCertificate(held.Public));
        var recipient = Row(CmsKemEnvelopeTests.KemCertificate(holder.Public));
        var request = new CertRequestEntity
        {
            Subject = leaf.SubjectDN, CSR = "", Status = "Issued", KeyAlgorithm = "ML-KEM-768", KeySize = "", RequestorUserId = user.Id,
            IssuedCertificateId = leaf.CertificateId, ProofOfPossession = RequestKeyProof.ServerGenerated,
        };
        await using (var holdDb = open())
            new HeldKeyService(holdDb, protection, new RecordingAuditService()).Hold(request, held.Private, "ML-KEM-768");
        var recipientRequest = new CertRequestEntity
        {
            Subject = recipient.SubjectDN, CSR = "", Status = "Issued", KeyAlgorithm = "ML-KEM-768", KeySize = "", RequestorUserId = user.Id,
            IssuedCertificateId = recipient.CertificateId, ProofOfPossession = RequestKeyProof.KemChallenge,
        };
        await using var db = open();
        db.AddRange(user, leaf, recipient, request, recipientRequest);
        await db.SaveChangesAsync();
        return new Seed(user.Id, request.Id, recipient.SerialNumber, (MLKemPrivateKeyParameters)holder.Private, protection);
    }

    /// <summary>
    /// Copies the run's migrated template to a new database on the <c>MODULARCA_TEST_PG</c> server, runs
    /// <paramref name="scenario"/> with a way to open contexts over it, and drops it, whatever the outcome.
    /// </summary>
    private static async Task OnPostgresAsync(Func<Func<ModularCADbContext>, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_heldkey");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);
            await scenario(Open);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await using var connection = new NpgsqlConnection(server);
            await connection.OpenAsync();
            await using var command = new NpgsqlCommand($"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)", connection);
            await command.ExecuteNonQueryAsync();
        }
    }
}
