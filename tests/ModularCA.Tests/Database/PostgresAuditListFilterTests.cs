using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Hub;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The audit list's view filters as PostgreSQL runs them. The in-memory provider evaluates the
/// predicates in C#; here they are translated to SQL: the escaped <c>LIKE</c> of the partial
/// actor and target matches, whose <c>%</c> and <c>_</c> must match only themselves, and the
/// negated routine predicate, which must keep a row whose actor or target is NULL (three-valued
/// logic would otherwise drop it). Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Five)]
public sealed class PostgresAuditListFilterTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";

    [RequiresEnvironmentFact(ServerVariable)]
    public async Task The_view_filters_translate_to_sql_that_keeps_their_meaning()
    {
        await using var f = await OwnershipFixture.CreateAsync(Environment.GetEnvironmentVariable(ServerVariable)!, OwnershipLayout.Fresh);
        await using var db = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>()
            .UseNpgsql(f.RuntimeConnectionString(f.Audit, f.AuditDatabase)).Options);

        AuditLogEntity Row(string action, string? actor, bool success = true, string? target = null) => new()
        {
            ActionType = action, ActorUsername = actor, Success = success, TargetEntityId = target, TargetEntityType = "T",
        };
        var routine = new[]
        {
            Row(AuditActionType.CrlGenerated, SchedulerService.AuditActor),
            Row(AuditActionType.HubRequestServed, NodeHubOperations.Actor, target: "reads"),
            Row(AuditActionType.BackupListed, "bob"),
        };
        var kept = new[]
        {
            Row(AuditActionType.CrlGenerated, null),
            Row(AuditActionType.CrlGenerated, SchedulerService.AuditActor, success: false),
            Row(AuditActionType.HubRequestServed, NodeHubOperations.Actor, target: null),
            Row(AuditActionType.UserLogin, "a%b", target: "50%"),
            Row(AuditActionType.UserLogin, "axb", target: "500"),
            Row(AuditActionType.UserLogin, "a_b", target: "02C06F"),
            Row(AuditActionType.UserLogin, "Alice", target: "0.4.7-dev.1.7"),
            Row(AuditActionType.UserLogin, @"a\b"),
            Row(AuditActionType.UserLogin, "ab"),
        };
        db.AuditLogs.AddRange([.. routine, .. kept]);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();

        var shown = await db.AuditLogs.AsNoTracking().Where(AuditRoutine.IsNotRoutine).Select(a => a.Id).ToListAsync();
        Assert.Equal(kept.Select(r => r.Id).Order(), shown.Order());
        Assert.Equal(routine.Length, await db.AuditLogs.CountAsync(AuditRoutine.IsRoutine));

        async Task<List<string?>> Actors(string text) => await db.AuditLogs.AsNoTracking().WhereActorContains(text).Select(a => a.ActorUsername).OrderBy(a => a).ToListAsync();
        async Task<List<string?>> Targets(string text) => await db.AuditLogs.AsNoTracking().WhereTargetContains(text).Select(a => a.TargetEntityId).OrderBy(a => a).ToListAsync();

        Assert.Equal(["a%b"], await Actors("%"));
        Assert.Equal(["a_b"], await Actors("_"));
        Assert.Equal(["Alice"], await Actors("ALI"));
        Assert.Equal([@"a\b"], await Actors(@"a\b"));
        Assert.Equal(["50%"], await Targets("50%"));
        Assert.Equal(["02C06F"], await Targets("02:c0:6f"));
        Assert.Equal(["0.4.7-dev.1.7"], await Targets("0.4.7"));
    }
}
