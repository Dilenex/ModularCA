using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using Xunit;

namespace ModularCA.Tests.Core;

/// <summary>
/// Verification reads the whole chain in keyset-paged batches. A batch boundary must change
/// nothing, a prune marker must be honored wherever it sits, appends and prunes during the walk
/// must not read as breaks, and a real tamper must still be reported in every one of those shapes.
/// </summary>
public class AuditChainBatchedVerifyTests
{
    private static AuditDbContext Context(string name) =>
        new(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase(name).Options);

    /// <summary>A clock that moves one second on every read, so records sit a known distance apart.</summary>
    private sealed class SteppingClock : TimeProvider
    {
        private DateTimeOffset _now = new(2026, 12, 1, 0, 0, 0, TimeSpan.Zero);
        public override DateTimeOffset GetUtcNow() => _now = _now.AddSeconds(1);
    }

    private static AuditHashChainService NewChain(int batchSize) =>
        new(new SteppingClock()) { VerifyBatchSize = batchSize };

    private static async Task AppendAsync(string name, AuditHashChainService chain, int count, Guid? space = null)
    {
        for (var i = 0; i < count; i++)
        {
            await using var db = Context(name);
            await chain.AppendAsync(db, new AuditLogEntity { ActionType = "Issued", ActorUsername = "admin", Success = true, TenantId = space });
        }
    }

    private static async Task<List<AuditLogEntity>> OrderedAsync(string name, Guid? space = null)
    {
        await using var db = Context(name);
        return await db.AuditLogs.AsNoTracking().Where(a => a.TenantId == space)
            .OrderBy(a => a.Timestamp).ThenBy(a => a.Id).ToListAsync();
    }

    private static async Task DeleteAsync(string name, IEnumerable<Guid> ids)
    {
        var set = ids.ToHashSet();
        await using var db = Context(name);
        db.AuditLogs.RemoveRange(await db.AuditLogs.Where(a => set.Contains(a.Id)).ToListAsync());
        await db.SaveChangesAsync();
    }

    private static async Task TamperAsync(string name, Guid id)
    {
        await using var db = Context(name);
        (await db.AuditLogs.SingleAsync(a => a.Id == id)).ActorUsername = "rewritten";
        await db.SaveChangesAsync();
    }

    /// <summary>Deletes the oldest <paramref name="count"/> records and writes the prune marker, as retention does.</summary>
    private static async Task PruneOldestAsync(string name, AuditHashChainService chain, int count, Guid? space = null)
    {
        var ordered = await OrderedAsync(name, space);
        await DeleteAsync(name, ordered.Take(count).Select(a => a.Id));
        await using var db = Context(name);
        await chain.RecordPruneAsync(db, space, ordered[count].Timestamp);
    }

    private static async Task<HashChainVerificationResult> VerifyAsync(
        string name, AuditHashChainService chain, Guid? space = null, int? limit = null, int maxBreaks = AuditHashChainService.DefaultMaxBreaksReported)
    {
        await using var db = Context(name);
        return await chain.VerifyAsync(db, space, limit, maxBreaks);
    }

    private static string[] Describe(HashChainVerificationResult result) =>
        result.Breaks.Select(b => $"{b.RecordId}:{b.Issue}").ToArray();

    [Theory]
    [InlineData(1)]
    [InlineData(7)]
    [InlineData(10)]
    [InlineData(25)]
    [InlineData(1000)]
    public async Task A_clean_chain_verifies_whole_whatever_the_batch_size(int batchSize)
    {
        var name = $"clean-{Guid.NewGuid():N}";
        var chain = NewChain(batchSize);
        await AppendAsync(name, chain, 25);

        var result = await VerifyAsync(name, chain);

        Assert.Empty(result.Breaks);
        Assert.Equal(25, result.RecordsVerified);
        Assert.Equal(25, result.TotalRecords);
        Assert.False(result.Truncated);
        var ordered = await OrderedAsync(name);
        Assert.Equal(ordered[0].Timestamp, result.FirstRecord);
        Assert.Equal(ordered[^1].Timestamp, result.LastRecord);
    }

    [Fact]
    public async Task A_record_missing_exactly_at_a_batch_boundary_is_one_break_whatever_the_batch_size()
    {
        var name = $"gap-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 25);
        var ordered = await OrderedAsync(name);
        await DeleteAsync(name, [ordered[10].Id]);

        // With 10 a batch, the first batch ends at record 9 and the next begins at record 11.
        var atBoundary = await VerifyAsync(name, chain);
        var single = Assert.Single(atBoundary.Breaks);
        Assert.Equal(ordered[11].Id, single.RecordId);
        Assert.Contains("PreviousRecordHash", single.Issue);

        foreach (var size in new[] { 1, 9, 11, 1000 })
        {
            chain.VerifyBatchSize = size;
            Assert.Equal(Describe(atBoundary), Describe(await VerifyAsync(name, chain)));
        }
    }

    [Fact]
    public async Task A_rewritten_record_on_either_side_of_a_batch_boundary_is_reported_once()
    {
        var name = $"rewrite-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 25);
        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[9].Id);
        await TamperAsync(name, ordered[10].Id);

        var result = await VerifyAsync(name, chain);

        Assert.Equal(2, result.BreakCount);
        Assert.Equal([ordered[9].Id, ordered[10].Id], result.Breaks.Select(b => b.RecordId));
        Assert.All(result.Breaks, b => Assert.StartsWith("RecordHash tampered", b.Issue));
    }

    [Theory]
    [InlineData(3)]
    [InlineData(4)]
    [InlineData(1000)]
    public async Task A_marker_early_in_the_chain_is_honored_and_a_later_tamper_still_reported(int batchSize)
    {
        var name = $"early-{Guid.NewGuid():N}";
        var chain = NewChain(batchSize);
        await AppendAsync(name, chain, 6);
        await PruneOldestAsync(name, chain, 3);
        await AppendAsync(name, chain, 20);

        var clean = await VerifyAsync(name, chain);
        Assert.Empty(clean.Breaks);
        Assert.True(clean.Pruned);
        Assert.Equal(1, clean.Epochs);
        Assert.Equal(24, clean.RecordsVerified);

        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[15].Id);
        var tampered = await VerifyAsync(name, chain);
        Assert.True(tampered.Pruned);
        var only = Assert.Single(tampered.Breaks);
        Assert.Equal(ordered[15].Id, only.RecordId);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(5)]
    [InlineData(1000)]
    public async Task A_marker_late_in_the_chain_is_honored_and_an_earlier_tamper_still_reported(int batchSize)
    {
        var name = $"late-{Guid.NewGuid():N}";
        var chain = NewChain(batchSize);
        await AppendAsync(name, chain, 23);
        await PruneOldestAsync(name, chain, 3);

        var clean = await VerifyAsync(name, chain);
        Assert.Empty(clean.Breaks);
        Assert.True(clean.Pruned);
        Assert.Equal(21, clean.RecordsVerified);

        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[4].Id);
        var tampered = await VerifyAsync(name, chain);
        Assert.True(tampered.Pruned);
        Assert.Equal(ordered[4].Id, Assert.Single(tampered.Breaks).RecordId);
    }

    [Theory]
    [InlineData(3)]
    [InlineData(1000)]
    public async Task A_late_marker_whose_hash_is_tampered_excuses_nothing(int batchSize)
    {
        var name = $"late-forged-{Guid.NewGuid():N}";
        var chain = NewChain(batchSize);
        await AppendAsync(name, chain, 23);
        await PruneOldestAsync(name, chain, 3);
        var ordered = await OrderedAsync(name);
        var marker = ordered[^1];
        await TamperAsync(name, marker.Id);

        var result = await VerifyAsync(name, chain);

        Assert.False(result.Pruned);
        Assert.Equal(ordered[0].Id, result.Breaks[0].RecordId);
        Assert.Contains("PreviousRecordHash", result.Breaks[0].Issue);
        Assert.Contains(result.Breaks, b => b.RecordId == marker.Id && b.Issue.StartsWith("RecordHash tampered"));
    }

    /// <summary>
    /// A correctly hashed marker slipped in between two records links to the record before it,
    /// but the record after it does not link to it. Past a limit it is not believed; a full walk
    /// honors it as the walk reaches it and still reports the record after it.
    /// </summary>
    [Fact]
    public async Task A_marker_inserted_mid_chain_is_not_believed_past_a_limit_and_breaks_the_full_walk()
    {
        var name = $"inserted-{Guid.NewGuid():N}";
        var chain = NewChain(2);
        await AppendAsync(name, chain, 8);
        var original = await OrderedAsync(name);
        await DeleteAsync(name, original.Take(3).Select(a => a.Id));
        var survivors = await OrderedAsync(name);
        var anchor = survivors[0];
        var before = survivors[2];
        var marker = new AuditLogEntity
        {
            ActionType = AuditHashChainService.ChainPrunedAction,
            ActorUsername = AuditHashChainService.SystemActor,
            TargetEntityType = "AuditChain",
            TargetEntityId = "__system__",
            Success = true,
            Timestamp = before.Timestamp.AddMilliseconds(500),
            DetailsJson = System.Text.Json.JsonSerializer.Serialize(new
            {
                Reason = "forged",
                Cutoff = anchor.Timestamp,
                AnchorRecordId = (Guid?)anchor.Id,
                AnchorPreviousHash = anchor.PreviousRecordHash,
            }),
            PreviousRecordHash = before.RecordHash,
            HashVersion = AuditHashChainService.CurrentHashVersion,
        };
        marker.RecordHash = AuditHashChainService.ComputeHash(marker, marker.PreviousRecordHash);
        await using (var db = Context(name))
        {
            db.AuditLogs.Add(marker);
            await db.SaveChangesAsync();
        }

        var partial = await VerifyAsync(name, chain, limit: 3);
        Assert.True(partial.Truncated);
        Assert.False(partial.Pruned);
        Assert.Equal(anchor.Id, Assert.Single(partial.Breaks).RecordId);

        var full = await VerifyAsync(name, chain);
        Assert.Contains(full.Breaks, b => b.RecordId == survivors[3].Id && b.Issue.Contains("PreviousRecordHash"));
    }

    [Fact]
    public async Task A_limit_bounds_the_walk_and_says_so_and_a_tamper_inside_it_is_reported()
    {
        var name = $"limit-{Guid.NewGuid():N}";
        var chain = NewChain(5);
        await AppendAsync(name, chain, 25);
        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[7].Id);
        await TamperAsync(name, ordered[20].Id);

        var partial = await VerifyAsync(name, chain, limit: 12);

        Assert.True(partial.Truncated);
        Assert.Equal(12, partial.RecordsVerified);
        Assert.Equal(25, partial.TotalRecords);
        Assert.Equal(ordered[11].Timestamp, partial.LastRecord);
        Assert.Equal(ordered[7].Id, Assert.Single(partial.Breaks).RecordId);

        var exact = await VerifyAsync(name, chain, limit: 25);
        Assert.False(exact.Truncated);
        Assert.Equal(2, exact.BreakCount);
    }

    [Fact]
    public async Task A_limit_below_one_is_refused()
    {
        var name = $"limit0-{Guid.NewGuid():N}";
        var chain = NewChain(5);
        await AppendAsync(name, chain, 2);
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => VerifyAsync(name, chain, limit: 0));
    }

    [Fact]
    public async Task Breaks_are_listed_up_to_the_cap_and_counted_in_full()
    {
        var name = $"cap-{Guid.NewGuid():N}";
        var chain = NewChain(40);
        await AppendAsync(name, chain, 130);
        var ordered = await OrderedAsync(name);
        await DeleteAsync(name, [ordered[0].Id]);
        foreach (var record in ordered.Skip(1))
            await TamperAsync(name, record.Id);

        var result = await VerifyAsync(name, chain);

        Assert.Equal(130, result.BreakCount);
        Assert.Equal(AuditHashChainService.DefaultMaxBreaksReported, result.Breaks.Count);
        Assert.Equal(ordered[1].Id, result.Breaks[0].RecordId);
        Assert.Contains("PreviousRecordHash", result.Breaks[0].Issue);

        var all = await VerifyAsync(name, chain, maxBreaks: int.MaxValue);
        Assert.Equal(130, all.Breaks.Count);
    }

    [Fact]
    public async Task Records_appended_during_the_walk_are_not_read_and_break_nothing()
    {
        var name = $"append-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 25);
        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[18].Id);
        chain.BeforeNextVerifyBatch = async _ => await AppendAsync(name, chain, 4);

        var result = await VerifyAsync(name, chain);

        Assert.Equal(25, result.RecordsVerified);
        Assert.Equal(25, result.TotalRecords);
        Assert.Equal(ordered[^1].Timestamp, result.LastRecord);
        Assert.False(result.Truncated);
        Assert.Equal(ordered[18].Id, Assert.Single(result.Breaks).RecordId);
    }

    [Fact]
    public async Task A_prune_in_this_process_during_the_walk_reads_as_no_break_and_a_tamper_still_shows()
    {
        var name = $"prune-walk-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 30);
        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[25].Id);
        var pruned = false;
        chain.BeforeNextVerifyBatch = async _ =>
        {
            if (pruned) return;
            pruned = true;
            using (chain.BeginPrune(null))
                await PruneOldestAsync(name, chain, 15);
        };

        var result = await VerifyAsync(name, chain);

        Assert.True(result.Pruned);
        var only = Assert.Single(result.Breaks);
        Assert.Equal(ordered[25].Id, only.RecordId);
        Assert.StartsWith("RecordHash tampered", only.Issue);
    }

    [Fact]
    public async Task A_prune_by_another_process_during_the_walk_reads_as_no_break()
    {
        var name = $"prune-other-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 30);
        var other = new AuditHashChainService(new SteppingClock());
        var pruned = false;
        chain.BeforeNextVerifyBatch = async _ =>
        {
            if (pruned) return;
            pruned = true;
            await PruneOldestAsync(name, other, 15);
        };

        var result = await VerifyAsync(name, chain);

        Assert.Empty(result.Breaks);
        Assert.True(result.Pruned);
    }

    [Fact]
    public async Task A_verification_waits_for_a_prune_running_in_this_process()
    {
        var name = $"prune-wait-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 30);
        var ordered = await OrderedAsync(name);
        Task<HashChainVerificationResult> verifying;
        using (chain.BeginPrune(null))
        {
            await DeleteAsync(name, ordered.Take(7).Select(a => a.Id));
            verifying = VerifyAsync(name, chain);
            await Task.Delay(200);
            Assert.False(verifying.IsCompleted);
            await DeleteAsync(name, ordered.Skip(7).Take(8).Select(a => a.Id));
            await using var db = Context(name);
            await chain.RecordPruneAsync(db, null, ordered[15].Timestamp);
        }

        var result = await verifying;
        Assert.Empty(result.Breaks);
        Assert.True(result.Pruned);
    }

    [Fact]
    public async Task Records_deleted_mid_chain_during_the_walk_without_a_marker_are_still_a_break()
    {
        var name = $"delete-walk-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 30);
        var ordered = await OrderedAsync(name);
        var deleted = false;
        chain.BeforeNextVerifyBatch = async _ =>
        {
            if (deleted) return;
            deleted = true;
            await DeleteAsync(name, ordered.Skip(12).Take(3).Select(a => a.Id));
        };

        var result = await VerifyAsync(name, chain);

        var only = Assert.Single(result.Breaks);
        Assert.Equal(ordered[15].Id, only.RecordId);
        Assert.Contains("PreviousRecordHash", only.Issue);
    }

    [Fact]
    public async Task A_cancelled_request_stops_the_walk()
    {
        var name = $"cancel-{Guid.NewGuid():N}";
        var chain = NewChain(5);
        await AppendAsync(name, chain, 20);
        using var cts = new CancellationTokenSource();
        var batches = 0;
        chain.BeforeNextVerifyBatch = n =>
        {
            batches = n;
            cts.Cancel();
            return Task.CompletedTask;
        };

        await using var db = Context(name);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => chain.VerifyAsync(db, null, ct: cts.Token));
        Assert.Equal(1, batches);
    }

    [Fact]
    public async Task The_endpoint_refuses_a_limit_below_one_and_reports_the_full_break_count()
    {
        var name = $"endpoint-{Guid.NewGuid():N}";
        var chain = NewChain(10);
        await AppendAsync(name, chain, 3);
        var ordered = await OrderedAsync(name);
        await TamperAsync(name, ordered[1].Id);

        await using var db = Context(name);
        using var mainDb = ModularCA.Tests.TestUtils.InMemoryDbContextFactory.Create();
        var controller = Activator.CreateInstance(
            ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminAuditController"),
            mainDb, null, null, db, chain)!;
        Task<Microsoft.AspNetCore.Mvc.IActionResult> Verify(int? limit) =>
            (Task<Microsoft.AspNetCore.Mvc.IActionResult>)controller.GetType().GetMethod("VerifyAllChains")!.Invoke(controller, [limit, CancellationToken.None])!;

        Assert.IsType<Microsoft.AspNetCore.Mvc.BadRequestObjectResult>(await Verify(0));
        var ok = Assert.IsType<Microsoft.AspNetCore.Mvc.OkObjectResult>(await Verify(null));
        using var report = System.Text.Json.JsonDocument.Parse(System.Text.Json.JsonSerializer.Serialize(ok.Value));
        var instance = report.RootElement.EnumerateArray().First();
        Assert.Equal("TAMPERED", instance.GetProperty("Integrity").GetString());
        Assert.Equal(1, instance.GetProperty("BreakCount").GetInt32());
        Assert.Equal(3, instance.GetProperty("TotalRecords").GetInt32());
        Assert.False(instance.GetProperty("Truncated").GetBoolean());
    }

    /// <summary>
    /// Both verify endpoints answer 503 with the other audit reads' body when no audit database is
    /// configured; they answered 400, as if the request were at fault.
    /// </summary>
    [Fact]
    public async Task The_verify_endpoints_answer_503_without_an_audit_database()
    {
        using var mainDb = ModularCA.Tests.TestUtils.InMemoryDbContextFactory.Create();
        var controller = Activator.CreateInstance(
            ModularCA.Tests.Roles.ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminAuditController"),
            mainDb, null, null, null, null)!;

        foreach (var (action, args) in new (string, object?[])[] { ("VerifyAllChains", [null, CancellationToken.None]), ("VerifyHashChain", [null, null, CancellationToken.None]) })
        {
            var result = await (Task<Microsoft.AspNetCore.Mvc.IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, args)!;
            var refused = Assert.IsType<Microsoft.AspNetCore.Mvc.ObjectResult>(result);
            Assert.Equal(503, refused.StatusCode);
            Assert.Equal("Audit database is not configured", refused.Value!.GetType().GetProperty("error")!.GetValue(refused.Value));
        }
    }
}
