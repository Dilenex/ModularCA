using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Tests.PostQuantum.PqcOnly;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The PQC Only breach scan and the readiness report's PQC Only group against a real PostgreSQL
/// database migrated to the latest migration: the scan's candidate query, the report's two
/// aggregates and its finding join translated for real, with the same rows and answers as
/// <see cref="PqcOnlyScanScenarioTests"/>. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.One)]
public class PostgresPqcOnlyBreachScanTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_scan_and_the_report_read_the_mode_from_the_rows()
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_pqcscan");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);
            await PqcOnlyScanScenarios.The_scan_and_the_report_read_the_mode_from_the_rows(db);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }
}
