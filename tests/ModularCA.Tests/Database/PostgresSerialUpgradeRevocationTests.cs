using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.EntityFrameworkCore.Migrations.Operations;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services.Msae;
using ModularCA.Tests.Core.Services.Ocsp;
using ModularCA.Tests.Enrollment;
using ModularCA.Tests.Middleware;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;
using static ModularCA.Tests.Database.PostgresCaFixture;

namespace ModularCA.Tests.Database;

/// <summary>
/// A revoked certificate is reported revoked after the upgrade to 0.4.6 by every path that asks
/// for its serial in the stored form alone: OCSP, EST re-enrollment, the mTLS gate, SCEP renewal
/// and MSAE renewal. The case is the one the serial migration could have got wrong: the
/// certificate recorded twice under one issuer, revoked on a row in the minimal form of 0.4.5
/// (<c>2C06F…</c>) and good on a row in whole octets (<c>02C06F…</c>). Left like that, each of
/// these paths finds the second row and answers "not revoked", which every test here shows first.
/// <para>
/// The migration does not leave it like that. Each path's own fixture is taken through the
/// migration's real SQL on PostgreSQL: its certificate rows are copied into a migrated database,
/// the migration refuses and names the two rows, the remedy its message gives is applied (one
/// row of the pair is deleted, and the row kept is the revoked one), the migration then runs,
/// and what it wrote is carried back into the fixture. The path then reports the certificate
/// revoked. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </para>
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresSerialUpgradeRevocationTests
{
    private const string Migration = "SerialNumbersInWholeOctets";

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Ocsp_reports_it_revoked()
        => AssertRevokedOnlyAfter(await OcspResponderTests.RevokedAcrossAsync(UpgradeAsync));

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Est_reenrollment_rejects_it()
        => AssertRevokedOnlyAfter(await EstIntermediateRevocationTests.RejectedAcrossAsync(UpgradeAsync));

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_mtls_gate_refuses_it()
        => AssertRevokedOnlyAfter(await MtlsMiddlewareRevocationTests.RefusedAcrossAsync(UpgradeAsync));

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Scep_renewal_refuses_it()
        => AssertRevokedOnlyAfter(await ScepPkiOperationTests.RenewalRefusedAcrossAsync(UpgradeAsync));

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Msae_renewal_refuses_it()
        => AssertRevokedOnlyAfter(await MsaeEnrollmentServiceTests.RenewalRefusedAcrossAsync(UpgradeAsync));

    /// <summary>
    /// Before the upgrade the path missed the revocation, which is the hazard and what makes the
    /// second half mean something; after it the certificate is reported revoked.
    /// </summary>
    private static void AssertRevokedOnlyAfter((bool Before, bool After) reported)
    {
        Assert.False(reported.Before, "The path found the revocation with the certificate recorded twice; the test no longer shows the hazard.");
        Assert.True(reported.After, "After the upgrade the revoked certificate was not reported revoked.");
    }

    /// <summary>
    /// The upgrade, on PostgreSQL, for the certificate rows of <paramref name="memory"/>: the
    /// migration refuses while the certificate is recorded twice and writes nothing; with the
    /// unrevoked duplicate deleted it runs; and the fixture's rows are left as it left them.
    /// </summary>
    private static Task UpgradeAsync(ModularCADbContext memory, Guid revokedRowId, Guid duplicateRowId)
        => WithDatabaseAsync("modularca_serial_twice", async connection =>
        {
            await using var pg = Open(connection);
            pg.SuppressSignerFacts = true;

            // The rows as they are, without the links to rows of other tables this database does not have.
            var links = pg.Model.FindEntityType(typeof(CertificateEntity))!.GetForeignKeys()
                .SelectMany(k => k.Properties).Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
            var rows = await memory.Certificates.IgnoreQueryFilters().ToListAsync();
            foreach (var row in rows)
            {
                var entry = pg.Certificates.Add((CertificateEntity)memory.Entry(row).CurrentValues.ToObject());
                foreach (var link in links)
                    entry.Property(link).CurrentValue = null;
            }
            await pg.SaveChangesAsync();
            pg.ChangeTracker.Clear();
            var before = rows.ToDictionary(r => r.CertificateId, r => r.SerialNumber);

            var assembly = pg.GetService<IMigrationsAssembly>();
            var (_, type) = assembly.Migrations.Single(m => m.Key.EndsWith("_" + Migration, StringComparison.Ordinal));
            var up = assembly.CreateMigration(type, pg.Database.ProviderName!).UpOperations.OfType<SqlOperation>().Select(o => o.Sql).ToList();

            // Recorded twice: refused, both rows named with what each holds, nothing written.
            var refusal = (await Assert.ThrowsAsync<PostgresException>(() => RunAsync(pg, up))).MessageText;
            Assert.Contains("The Certificates table holds 1 serial number(s) stored more than once under one issuer", refusal);
            Assert.Contains($"{revokedRowId} ({before[revokedRowId]})", refusal);
            Assert.Contains($"{duplicateRowId} ({before[duplicateRowId]})", refusal);
            foreach (var row in await pg.Certificates.AsNoTracking().IgnoreQueryFilters().ToListAsync())
                Assert.Equal(before[row.CertificateId], row.SerialNumber);

            // What the message says to do: keep one row of the pair, and the revoked one if either is.
            Assert.Equal(1, await pg.Certificates.IgnoreQueryFilters().Where(c => c.CertificateId == duplicateRowId).ExecuteDeleteAsync());
            await RunAsync(pg, up);

            var after = await pg.Certificates.AsNoTracking().IgnoreQueryFilters().ToDictionaryAsync(c => c.CertificateId);
            Assert.True(after[revokedRowId].Revoked);
            foreach (var row in rows)
            {
                if (!after.TryGetValue(row.CertificateId, out var written))
                {
                    Assert.Equal(duplicateRowId, row.CertificateId);
                    memory.Certificates.Remove(row);
                    continue;
                }
                Assert.Equal(CertificateUtil.NormalizeSerialForLookup(row.SerialNumber), written.SerialNumber);
                row.SerialNumber = written.SerialNumber;
                row.Revoked = written.Revoked;
            }
            await memory.SaveChangesAsync();
        });

    /// <summary>Runs the migration's statements in one transaction, as the migrator does.</summary>
    private static async Task RunAsync(ModularCADbContext db, IReadOnlyList<string> statements)
    {
        await using var transaction = await db.Database.BeginTransactionAsync();
        foreach (var statement in statements)
            await db.Database.ExecuteSqlRawAsync(statement);
        await transaction.CommitAsync();
    }
}
