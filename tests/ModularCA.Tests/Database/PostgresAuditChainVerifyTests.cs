using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// Audit chain verification on PostgreSQL: the keyset-paged batches translate and read the chain
/// in its own order across many batches, a prune marker near the end of the chain excuses the
/// pruned start, appends and a prune while the walk runs read as no break, and a real tamper is
/// still reported. Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Six)]
public sealed class PostgresAuditChainVerifyTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentTheory(ServerVariable)]
    [InlineData(OwnershipLayout.Fresh)]
    public async Task The_whole_chain_verifies_in_batches_with_a_late_marker_and_appends_and_a_prune_during_the_walk(OwnershipLayout layout)
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, layout);
        AuditDbContext AuditDb() => new(new DbContextOptionsBuilder<AuditDbContext>()
            .UseNpgsql(f.RuntimeConnectionString(f.Audit, f.AuditDatabase)).Options);
        var chain = new AuditHashChainService { VerifyBatchSize = 100 };

        async Task AppendAsync(int count)
        {
            await using var db = AuditDb();
            for (var i = 0; i < count; i++)
                await chain.AppendAsync(db, new AuditLogEntity { ActionType = "Issued", ActorUsername = "admin", Success = true });
        }

        // Deletes the oldest records as retention does, by ctid, then writes the prune marker. A
        // fresh audit database holds the instance chain only.
        async Task PruneOldestAsync(int count)
        {
            await f.ExecuteAsync(f.AuditDatabase,
                "DELETE FROM \"AuditLogs\" WHERE ctid IN (SELECT ctid FROM \"AuditLogs\" "
                + $"ORDER BY \"Timestamp\", \"Id\" LIMIT {count})");
            await using var db = AuditDb();
            var anchor = await db.AuditLogs.OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
                .Select(a => a.Timestamp).FirstAsync();
            await chain.RecordPruneAsync(db, null, anchor);
        }

        await AppendAsync(1200);
        await PruneOldestAsync(300);
        await AppendAsync(50);

        await using (var db = AuditDb())
        {
            var settled = await chain.VerifyAsync(db, null);
            Assert.Empty(settled.Breaks);
            Assert.True(settled.Pruned);
            Assert.False(settled.Truncated);
            Assert.Equal(951, settled.TotalRecords);
            Assert.Equal(951, settled.RecordsVerified);

            // The marker sits past the limit: believed, and the walk says it stopped short.
            var partial = await chain.VerifyAsync(db, null, limit: 250);
            Assert.Empty(partial.Breaks);
            Assert.True(partial.Pruned);
            Assert.True(partial.Truncated);
            Assert.Equal(250, partial.RecordsVerified);
            Assert.Equal(951, partial.TotalRecords);
        }

        // After two batches (200 records read) retention deletes 400, half of them not yet read,
        // and after four, 20 records are appended past the walk's end.
        var appended = false;
        var pruned = false;
        chain.BeforeNextVerifyBatch = async batches =>
        {
            if (batches == 2 && !pruned)
            {
                pruned = true;
                using (chain.BeginPrune(null))
                    await PruneOldestAsync(400);
            }
            else if (batches == 4 && !appended)
            {
                appended = true;
                await AppendAsync(20);
            }
        };
        await using (var db = AuditDb())
        {
            var during = await chain.VerifyAsync(db, null);
            Assert.True(appended && pruned);
            Assert.Empty(during.Breaks);
            Assert.True(during.Pruned);
            Assert.False(during.Truncated);
        }
        chain.BeforeNextVerifyBatch = null;

        Guid rewritten;
        await using (var db = AuditDb())
            rewritten = await db.AuditLogs.OrderBy(a => a.Timestamp).ThenBy(a => a.Id)
                .Skip(333).Select(a => a.Id).FirstAsync();
        await f.ExecuteAsync(f.AuditDatabase, $"UPDATE \"AuditLogs\" SET \"ActorUsername\" = 'rewritten' WHERE \"Id\" = '{rewritten}'");
        await using (var db = AuditDb())
        {
            var tampered = await chain.VerifyAsync(db, null);
            Assert.True(tampered.Pruned);
            Assert.Equal(1, tampered.BreakCount);
            var only = Assert.Single(tampered.Breaks);
            Assert.Equal(rewritten, only.RecordId);
            Assert.StartsWith("RecordHash tampered", only.Issue);
        }
    }
}
