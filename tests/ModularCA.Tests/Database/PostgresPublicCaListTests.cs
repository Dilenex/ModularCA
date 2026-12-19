using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Tests.Api;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The anonymous CA list's latest-CRL lookup, a grouped join over <c>Crls</c> and
/// <c>CrlConfigurations</c>, with the entry count read from the latest full CRL's bytes and the
/// full schedule's interval, on a real PostgreSQL database migrated to the latest migration.
/// <see cref="PublicDisclosureEndpointTests"/> shows the same on the in-memory provider, which
/// would also evaluate a query the server cannot translate. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresPublicCaListTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_list_reads_each_listed_cas_latest_full_and_delta_crl_its_entry_count_and_interval()
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_publiclist");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name }.ConnectionString;
            await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);
            var now = DateTime.UtcNow;
            var (fresh, _) = PublicDisclosureEndpointTests.SeedCa(db, "Fresh", "fresh", space: null, acme: null);
            var (stale, _) = PublicDisclosureEndpointTests.SeedCa(db, "Stale", "stale", space: null, acme: null);
            PublicDisclosureEndpointTests.SeedCa(db, "None", "none", space: null, acme: null);
            PublicDisclosureEndpointTests.SeedCrls(db, fresh, 42, now.AddMinutes(-10), now.AddMinutes(50), deltaNextUpdate: now.AddMinutes(20));
            PublicDisclosureEndpointTests.SeedCrls(db, stale, 7, now.AddDays(-2), now.AddDays(-1), deltaNextUpdate: now.AddMinutes(-5));
            var schedule = db.CrlConfigurations.Single(c => c.CaCertificateId == fresh.CertificateId && !c.IsDelta);
            schedule.UpdateInterval = "*/30 * * * *";
            db.Crls.Single(c => c.TaskId == schedule.TaskId && c.CrlNumber == 42).RawData = PublicDisclosureEndpointTests.SignedCrl(3);
            db.SaveChanges();
            db.ChangeTracker.Clear();

            var list = await PublicDisclosureEndpointTests.PublicCaListAsync(db);

            var first = PublicDisclosureEndpointTests.Row(list, "Fresh");
            Assert.Equal(42, first.GetProperty("crlNumber").GetInt64());
            Assert.False(first.GetProperty("crlStale").GetBoolean());
            Assert.True(first.GetProperty("deltaCrlAvailable").GetBoolean());
            Assert.Equal(3, first.GetProperty("crlEntryCount").GetInt32());
            Assert.Equal(30, first.GetProperty("crlIntervalMinutes").GetInt32());

            var second = PublicDisclosureEndpointTests.Row(list, "Stale");
            Assert.Equal(7, second.GetProperty("crlNumber").GetInt64());
            Assert.True(second.GetProperty("crlStale").GetBoolean());
            Assert.False(second.GetProperty("deltaCrlAvailable").GetBoolean());
            Assert.Equal(System.Text.Json.JsonValueKind.Null, second.GetProperty("crlEntryCount").ValueKind);
            Assert.Equal(System.Text.Json.JsonValueKind.Null, second.GetProperty("crlIntervalMinutes").ValueKind);

            var third = PublicDisclosureEndpointTests.Row(list, "None");
            Assert.Equal(System.Text.Json.JsonValueKind.Null, third.GetProperty("crlNumber").ValueKind);
            Assert.False(third.GetProperty("deltaCrlAvailable").GetBoolean());
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }
}
