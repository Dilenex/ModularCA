using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Hub;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// The audit list's view filters: <c>excludeRoutine</c>, which leaves out the frequent machine
/// and read rows <see cref="AuditRoutine"/> defines and counts them, and the partial actor and
/// target matches. Each request goes through the real policy set and the action, as
/// <see cref="SpaceIsolationMatrixTests.SendAsync"/> sends it, over an in-memory audit database.
/// </summary>
public sealed class AuditListFilterTests
{
    private const string Audit = "Admin.AdminAuditController";

    private static (World World, Guid Auditor, AuditDbContext Db) Seed(params AuditLogEntity[] rows)
    {
        var w = new World();
        var db = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase($"audit-{Guid.NewGuid():N}").Options);
        db.AuditLogs.AddRange(rows);
        db.SaveChanges();
        w.Services[typeof(AuditDbContext)] = db;
        var auditor = w.User("sys-auditor", w.Group("system-auditor", null, null, Capabilities.AuditorTemplate, system: true));
        return (w, auditor, db);
    }

    private static AuditLogEntity Row(string action, string? actor, bool success = true, string? targetId = null, string? targetType = null, int minutesAgo = 0) => new()
    {
        ActionType = action, ActorUsername = actor, Success = success, TargetEntityId = targetId, TargetEntityType = targetType,
        Timestamp = DateTime.UtcNow.AddMinutes(-minutesAgo),
    };

    private static async Task<JsonDocument> ListAsync(World w, Guid user, params (string Name, object? Value)[] args)
    {
        var (status, body) = await SendAsync(w, user, Get(Audit, "GetAuditLogs", "/api/v1/admin/audit", args));
        Assert.Equal(200, status);
        return JsonDocument.Parse(body);
    }

    /// <summary>The routine rows the scenarios use, and the rows beside them that only look routine.</summary>
    private static (AuditLogEntity[] Routine, AuditLogEntity[] Kept) Mixed()
    {
        AuditLogEntity[] routine =
        [
            Row(AuditActionType.CrlGenerated, SchedulerService.AuditActor, minutesAgo: 1),
            Row(AuditActionType.CrlExported, SchedulerService.AuditActor, minutesAgo: 2),
            Row(AuditActionType.AcmeCleanupCompleted, SchedulerService.AuditActor, minutesAgo: 3),
            Row(AuditActionType.HubRequestServed, NodeHubOperations.Actor, targetId: "reads", targetType: "HubRequest", minutesAgo: 4),
            Row(AuditActionType.SessionRefreshNotice, "alice", minutesAgo: 5),
            Row(AuditActionType.BackupListed, "bob", minutesAgo: 6),
        ];
        AuditLogEntity[] kept =
        [
            // A failure is never routine.
            Row(AuditActionType.CrlGenerated, SchedulerService.AuditActor, success: false, minutesAgo: 7),
            Row(AuditActionType.BackupListed, "bob", success: false, minutesAgo: 8),
            // The same action by another actor, or with no actor at all, is not the scheduler's.
            Row(AuditActionType.CrlGenerated, "carol", minutesAgo: 9),
            Row(AuditActionType.CrlGenerated, null, minutesAgo: 10),
            // A hub write is not the hub's read count.
            Row(AuditActionType.HubRequestServed, NodeHubOperations.Actor, targetId: "POST /api/v1/hub/backup", targetType: "HubRequest", minutesAgo: 11),
            Row(AuditActionType.HubRequestServed, NodeHubOperations.Actor, targetId: null, minutesAgo: 12),
            Row(AuditActionType.CertificateIssued, "alice", minutesAgo: 13),
            // Every session ended for refresh-token reuse: never hidden.
            Row(AuditActionType.RefreshTokenReuse, "alice", success: false, minutesAgo: 14),
        ];
        return (routine, kept);
    }

    [Fact]
    public void A_row_is_routine_when_it_succeeded_and_matches_a_rule()
    {
        var (routine, kept) = Mixed();

        Assert.All(routine, r => Assert.True(AuditRoutine.Matches(r), r.ActionType));
        Assert.All(kept, r => Assert.False(AuditRoutine.Matches(r), $"{r.ActionType} {r.ActorUsername} {r.TargetEntityId} {r.Success}"));
    }

    /// <summary>The set is the agreed one; a change to it is a change to what the console hides by default.</summary>
    [Fact]
    public void The_routine_rules_are_the_agreed_set()
    {
        var rules = AuditRoutine.Rules.Select(r => $"{r.ActionType}|{r.ActorUsername}|{r.TargetEntityId}").ToList();

        Assert.Equal(
        [
            "CrlGenerated|scheduler|", "CrlExported|scheduler|", "AcmeCleanupCompleted|scheduler|",
            "HubRequestServed|hub|reads", "SessionRefreshNotice||", "BackupListed||",
        ], rules);
        Assert.All(AuditRoutine.Rules, r => Assert.Contains(r.ActionType, AuditActionType.All));
        Assert.All(AuditRoutine.Rules, r => Assert.False(string.IsNullOrWhiteSpace(r.Description)));
    }

    /// <summary>
    /// With routine rows left out, every page holds only the other rows, the pages together hold
    /// each of them once, the total counts what is returned, and <c>routineHidden</c> counts what
    /// was left out. Failed rows are returned.
    /// </summary>
    [Fact]
    public async Task Leaving_out_routine_rows_pages_and_counts_the_rest_and_says_how_many_were_hidden()
    {
        var (routine, kept) = Mixed();
        var (w, auditor, _) = Seed([.. routine, .. kept]);

        var seen = new List<Guid>();
        for (var page = 1; page <= 4; page++)
        {
            using var json = await ListAsync(w, auditor, ("excludeRoutine", true), ("page", page), ("pageSize", 3));
            Assert.Equal(kept.Length, Property(json.RootElement, "total").GetInt32());
            Assert.Equal(routine.Length, Property(json.RootElement, "routineHidden").GetInt32());
            Assert.Equal(3, Property(json.RootElement, "totalPages").GetInt32());
            seen.AddRange(Rows(json.RootElement).Select(r => Property(r, "Id").GetGuid()));
        }

        Assert.Equal(kept.Select(r => r.Id).Order(), seen.Order());
        Assert.Equal(seen.Count, seen.Distinct().Count());
    }

    [Fact]
    public async Task Without_the_filter_every_row_is_returned_and_nothing_is_counted_as_hidden()
    {
        var (routine, kept) = Mixed();
        var (w, auditor, _) = Seed([.. routine, .. kept]);

        using var json = await ListAsync(w, auditor, ("page", 1), ("pageSize", 50));

        Assert.Equal(routine.Length + kept.Length, Property(json.RootElement, "total").GetInt32());
        Assert.Equal(JsonValueKind.Null, Property(json.RootElement, "routineHidden").ValueKind);
    }

    /// <summary>The hidden count follows the other filters: it is the routine rows among those that matched.</summary>
    [Fact]
    public async Task The_hidden_count_counts_only_rows_the_other_filters_matched()
    {
        var (routine, kept) = Mixed();
        var (w, auditor, _) = Seed([.. routine, .. kept]);

        using var json = await ListAsync(w, auditor, ("excludeRoutine", true), ("actionType", AuditActionType.CrlGenerated), ("page", 1), ("pageSize", 50));

        Assert.Equal(1, Property(json.RootElement, "routineHidden").GetInt32());
        Assert.Equal(3, Property(json.RootElement, "total").GetInt32());
    }

    [Fact]
    public async Task The_routine_rules_are_served_to_the_console()
    {
        var (w, auditor, _) = Seed();

        var (status, body) = await SendAsync(w, auditor, Get(Audit, "GetRoutineRules", "/api/v1/admin/audit/routine"));

        Assert.Equal(200, status);
        using var json = JsonDocument.Parse(body);
        var served = json.RootElement.EnumerateArray().Select(r => Property(r, "ActionType").GetString()).ToList();
        Assert.Equal(AuditRoutine.Rules.Select(r => r.ActionType), served);
    }

    [Theory]
    [InlineData("LIC", new[] { "Alice", "malice" })]
    [InlineData("alice", new[] { "Alice", "malice" })]
    [InlineData("a%b", new[] { "a%b" })]
    [InlineData("a_b", new[] { "a_b" })]
    [InlineData("%", new[] { "a%b" })]
    [InlineData("_", new[] { "a_b" })]
    public async Task The_user_filter_matches_part_of_a_username_ignoring_case_and_wildcards(string typed, string[] expected)
    {
        // A backslash, the escape character, is escaped too; the in-memory provider's LIKE drops
        // escape characters, so that case is left to PostgresAuditListFilterTests.
        string[] names = ["Alice", "malice", "bob", "a%b", "axb", "a_b", "ayb"];
        var (w, auditor, _) = Seed([.. names.Select(n => Row(AuditActionType.UserLogin, n)), Row(AuditActionType.CrlGenerated, null)]);

        using var json = await ListAsync(w, auditor, ("actorContains", typed), ("page", 1), ("pageSize", 50));

        var found = Rows(json.RootElement).Select(r => Property(r, "ActorUsername").GetString()).Order().ToList();
        Assert.Equal(expected.Order(), found);
    }

    [Theory]
    [InlineData("0.4.7", "0.4.7-dev.1.7")]
    [InlineData("SOFTWAREupdate", "0.4.7-dev.1.7")]
    [InlineData("02:c0:6f", "02C06F")]
    [InlineData("2c06f", "02C06F")]
    [InlineData("50%", "50%")]
    public async Task The_target_filter_matches_part_of_a_target_id_or_type(string typed, string expectedId)
    {
        var (w, auditor, _) = Seed(
            Row(AuditActionType.UpdateStaged, "alice", targetId: "0.4.7-dev.1.7", targetType: "SoftwareUpdate"),
            Row(AuditActionType.CertificateRevoked, "alice", targetId: "02C06F", targetType: "Certificate"),
            Row(AuditActionType.QuotaUpdated, "alice", targetId: "50%", targetType: "Quota"),
            Row(AuditActionType.QuotaUpdated, "alice", targetId: "500", targetType: "Quota"),
            Row(AuditActionType.CrlGenerated, SchedulerService.AuditActor));

        using var json = await ListAsync(w, auditor, ("targetContains", typed), ("page", 1), ("pageSize", 50));

        var found = Rows(json.RootElement).Select(r => Property(r, "TargetEntityId").GetString()).ToList();
        Assert.Equal([expectedId], found);
    }

    [Theory]
    [InlineData("actorContains")]
    [InlineData("targetContains")]
    public async Task A_filter_text_over_255_characters_is_refused(string name)
    {
        var (w, auditor, _) = Seed(Row(AuditActionType.UserLogin, "alice"));

        var (status, _) = await SendAsync(w, auditor, Get(Audit, "GetAuditLogs", "/api/v1/admin/audit", (name, new string('a', 256)), ("page", 1), ("pageSize", 50)));

        Assert.Equal(400, status);
    }

    [Theory]
    [InlineData("abc", "abc")]
    [InlineData("50%", @"50\%")]
    [InlineData("a_b", @"a\_b")]
    [InlineData(@"a\b", @"a\\b")]
    [InlineData(@"\%_", @"\\\%\_")]
    public void Wildcards_and_the_escape_character_are_escaped(string text, string escaped)
    {
        Assert.Equal(escaped, AuditTextSearch.EscapeLike(text));
        Assert.Equal("%" + escaped.ToLowerInvariant() + "%", AuditTextSearch.ContainsPattern("  " + text.ToUpperInvariant() + " "));
    }

    /// <summary>
    /// The audit lists hold page and page size as the other lists do: a page below 1 reads as 1,
    /// a page size outside 1 to 500 as the nearer bound, and a page far past the end is empty
    /// rather than an overflow. They took any value: a page size of 0 divided by zero for
    /// <c>totalPages</c>, a huge one read the whole log in one request, and a huge page overflowed.
    /// </summary>
    [Theory]
    [InlineData("GetAuditLogs", "/api/v1/admin/audit")]
    [InlineData("GetEstAudit", "/api/v1/admin/audit/est")]
    [InlineData("GetScepAudit", "/api/v1/admin/audit/scep")]
    [InlineData("GetCmpAudit", "/api/v1/admin/audit/cmp")]
    [InlineData("GetAcmeAudit", "/api/v1/admin/audit/acme")]
    [InlineData("GetMsaeAudit", "/api/v1/admin/audit/msae")]
    [InlineData("GetNetworkAudit", "/api/v1/admin/audit/network")]
    public async Task An_audit_list_holds_page_and_page_size_in_bounds(string action, string path)
    {
        var (w, auditor, _) = Seed(Row(AuditActionType.UserLogin, "alice", minutesAgo: 1), Row(AuditActionType.UserLogin, "bob", minutesAgo: 2),
            Row(AuditActionType.UserLogin, "carol", minutesAgo: 3));
        async Task<JsonElement> Page(int page, int pageSize)
        {
            var (status, body) = await SendAsync(w, auditor, Get(Audit, action, path, ("page", page), ("pageSize", pageSize)));
            Assert.Equal(200, status);
            return JsonDocument.Parse(body).RootElement;
        }

        var low = await Page(0, 0);
        Assert.Equal(1, Property(low, "page").GetInt32());
        Assert.Equal(1, Property(low, "pageSize").GetInt32());
        Assert.True(Property(low, "totalPages").GetInt32() >= 0);

        var negative = await Page(-5, -5);
        Assert.Equal(1, Property(negative, "page").GetInt32());
        Assert.Equal(1, Property(negative, "pageSize").GetInt32());

        var huge = await Page(1, 1_000_000);
        Assert.Equal(500, Property(huge, "pageSize").GetInt32());

        var far = await Page(int.MaxValue, 500);
        Assert.Equal(int.MaxValue, Property(far, "page").GetInt32());
        Assert.Empty(Rows(far));
    }

    [Fact]
    public async Task The_general_audit_list_pages_by_the_held_size()
    {
        var (w, auditor, _) = Seed(Row(AuditActionType.UserLogin, "alice", minutesAgo: 1), Row(AuditActionType.UserLogin, "bob", minutesAgo: 2),
            Row(AuditActionType.UserLogin, "carol", minutesAgo: 3));

        using var doc = await ListAsync(w, auditor, ("page", 0), ("pageSize", 0));
        Assert.Equal(3, Property(doc.RootElement, "totalPages").GetInt32());
        Assert.Equal("alice", Property(Assert.Single(Rows(doc.RootElement)), "actorUsername").GetString());
    }

    /// <summary>The rows of a list response.</summary>
    private static IEnumerable<JsonElement> Rows(JsonElement root)
        => root.EnumerateObject().Single(p => p.Value.ValueKind == JsonValueKind.Array).Value.EnumerateArray().ToList();

    /// <summary>A property by name, whatever case the serializer gave it.</summary>
    private static JsonElement Property(JsonElement row, string name)
        => row.EnumerateObject().Single(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Value;
}
