using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// A canceled ceremony was audited as <c>KeyCeremonyCancelled</c> before 0.4.6 and is audited as
/// <c>KeyCeremonyCanceled</c> since. Recorded rows are not rewritten, because the action name is
/// part of each record's hash, so the audit search treats the two names as one action.
/// </summary>
public sealed class AuditActionRespellingTests
{
    private const string Audit = "Admin.AdminAuditController";

    [Fact]
    public async Task Canceling_a_ceremony_is_audited_under_the_current_spelling()
    {
        using var db = InMemoryDbContextFactory.Create();
        var initiator = Guid.NewGuid();
        var ceremony = new KeyCeremonyEntity
        {
            OperationType = "RevokeCa", TargetEntityId = Guid.NewGuid().ToString(),
            InitiatedByUserId = initiator, InitiatedByUsername = "initiator", ExpiresAt = DateTime.UtcNow.AddDays(1),
        };
        db.KeyCeremonies.Add(ceremony);
        db.SaveChanges();
        var audit = new RecordingAuditService();

        await new KeyCeremonyService(db, audit).CancelAsync(ceremony.Id, initiator);

        var entry = Assert.Single(audit.Entries);
        Assert.Equal("KeyCeremonyCanceled", entry.Action);
        Assert.Equal(ceremony.Id.ToString(), entry.TargetId);
    }

    /// <summary>
    /// The reason recorded rows keep the old name: a record's hash covers its action name, so a
    /// row rewritten to the new spelling would no longer match the hash stored with it.
    /// </summary>
    [Fact]
    public void Respelling_a_recorded_row_would_change_its_hash()
    {
        var recorded = new AuditLogEntity { ActionType = AuditActionType.RetiredKeyCeremonyCancelled, ActorUsername = "initiator", TargetEntityType = "KeyCeremony" };
        var rewritten = new AuditLogEntity
        {
            Id = recorded.Id, Timestamp = recorded.Timestamp, ActionType = AuditActionType.KeyCeremonyCanceled,
            ActorUsername = recorded.ActorUsername, TargetEntityType = recorded.TargetEntityType,
        };

        Assert.NotEqual(AuditHashChainService.ComputeHash(recorded, null), AuditHashChainService.ComputeHash(rewritten, null));
    }

    [Theory]
    [InlineData("KeyCeremonyCanceled")]
    [InlineData("KeyCeremonyCancelled")]
    public async Task An_audit_search_for_either_spelling_returns_the_rows_of_both(string asked)
    {
        var w = new World();
        var audit = new AuditDbContext(new DbContextOptionsBuilder<AuditDbContext>().UseInMemoryDatabase($"audit-{Guid.NewGuid():N}").Options);
        var before = new AuditLogEntity { ActionType = "KeyCeremonyCancelled", Timestamp = DateTime.UtcNow.AddDays(-30) };
        var since = new AuditLogEntity { ActionType = "KeyCeremonyCanceled" };
        var other = new AuditLogEntity { ActionType = AuditActionType.KeyCeremonyRejected };
        audit.AuditLogs.AddRange(before, since, other);
        audit.SaveChanges();
        w.Services[typeof(AuditDbContext)] = audit;
        var auditor = w.User("sys-auditor", w.Group("system-auditor", null, null, Capabilities.AuditorTemplate, system: true));

        var (status, body) = await SendAsync(w, auditor, Get(Audit, "GetAuditLogs", "/api/v1/admin/audit", ("actionType", asked), ("page", 1), ("pageSize", 50)));

        Assert.Equal(200, status);
        using var json = JsonDocument.Parse(body);
        var names = Rows(json.RootElement).ToDictionary(r => Property(r, "Id").GetGuid(), r => Property(r, "ActionType").GetString());
        Assert.Equal(2, names.Count);
        // Each row is shown under the name it was recorded with.
        Assert.Equal("KeyCeremonyCancelled", names[before.Id]);
        Assert.Equal("KeyCeremonyCanceled", names[since.Id]);
    }

    [Fact]
    public async Task The_list_of_actions_offers_only_the_current_spelling()
    {
        var w = new World();
        var auditor = w.User("sys-auditor", w.Group("system-auditor", null, null, Capabilities.AuditorTemplate, system: true));

        var (status, body) = await SendAsync(w, auditor, Get(Audit, "GetActionTypes", "/api/v1/admin/audit/action-types"));

        Assert.Equal(200, status);
        var names = JsonSerializer.Deserialize<string[]>(body)!;
        Assert.Contains("KeyCeremonyCanceled", names);
        Assert.DoesNotContain("KeyCeremonyCancelled", names);
        Assert.Equal(names.Distinct().Count(), names.Length);
    }

    /// <summary>The rows of a list response, whether it is an array or an object that holds one.</summary>
    private static IEnumerable<JsonElement> Rows(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array) return root.EnumerateArray().ToList();
        return root.EnumerateObject().Single(p => p.Value.ValueKind == JsonValueKind.Array).Value.EnumerateArray().ToList();
    }

    /// <summary>A property by name, whatever case the serializer gave it.</summary>
    private static JsonElement Property(JsonElement row, string name)
        => row.EnumerateObject().Single(p => string.Equals(p.Name, name, StringComparison.OrdinalIgnoreCase)).Value;
}
