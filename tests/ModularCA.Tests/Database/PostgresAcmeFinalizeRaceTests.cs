using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// One order is moved from ready to processing once when several finalize requests read it ready
/// at the same moment, on a real PostgreSQL database migrated to the latest migration, each
/// request with its own context and connection as in production. The deterministic interleaving
/// is shown on SQLite by <c>AcmeFinalizeTests</c>. Opt-in through <c>MODULARCA_TEST_PG</c>, as
/// <see cref="PostgresAcmeEabTests"/>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresAcmeFinalizeRaceTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const int Requests = 12;

    /// <summary>
    /// The finding: finalize saved the order as processing after reading it ready, so concurrent
    /// finalizes that all read ready all went on to issue. Exactly one claims the order now; every
    /// other one sees the stored status and is refused before issuing.
    /// </summary>
    [RequiresEnvironmentFact(ServerVariable)]
    public async Task Concurrent_finalizes_of_one_order_claim_it_once()
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_finalize");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, MaxPoolSize = Requests + 4 }.ConnectionString;
            ModularCADbContext Open() => new(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);

            var orderId = Guid.NewGuid();
            await using (var db = Open())
            {
                var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = $"t-{Guid.NewGuid():N}" };
                db.AcmeAccounts.Add(account);
                db.AcmeOrders.Add(new AcmeOrderEntity
                {
                    Id = orderId, AccountId = account.Id, Status = nameof(AcmeOrderStatus.Ready),
                    IdentifiersJson = "[]", ExpiresAt = DateTime.UtcNow.AddHours(1), CreatedAt = DateTime.UtcNow,
                });
                await db.SaveChangesAsync();
            }

            using var start = new Barrier(Requests);
            var claims = await Task.WhenAll(Enumerable.Range(0, Requests).Select(_ => Task.Run(async () =>
            {
                await using var db = Open();
                var order = await db.AcmeOrders.SingleAsync(o => o.Id == orderId);
                Assert.Equal(nameof(AcmeOrderStatus.Ready), order.Status);
                start.SignalAndWait();
                var claimed = await AcmeOrderService.TryBeginProcessingAsync(db, order);
                Assert.Equal(nameof(AcmeOrderStatus.Processing), order.Status);
                return claimed;
            })));

            Assert.Equal(1, claims.Count(c => c));
            await using var read = Open();
            Assert.Equal(nameof(AcmeOrderStatus.Processing), (await read.AcmeOrders.SingleAsync(o => o.Id == orderId)).Status);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await ExecAsync(server, $"DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)");
        }
    }

    private static async Task ExecAsync(string server, string sql)
    {
        await using var connection = new NpgsqlConnection(server);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand(sql, connection);
        await command.ExecuteNonQueryAsync();
    }
}
