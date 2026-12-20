using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Modes;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The compliance findings endpoints of 0.4.7: accept (a reason, an optional end date ahead) and
/// reopen replace resolve, are fenced like the list and audited; the list takes a state (open,
/// accepted, closed) and orders by severity, then newest; the summary counts open findings by
/// severity, accepted and closed ones, and reports the scan's switch and last run. The list and
/// the summary run on SQLite here, so their queries are proved to translate on a relational
/// provider; <c>PostgresComplianceFindingTests</c> proves the same on PostgreSQL.
/// </summary>
public sealed class ComplianceFindingEndpointTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminComplianceController";
    private const string RequestName = "ModularCA.API.Controllers.v1.Admin.ComplianceFindingAcceptRequest";

    private sealed class CurrentUserStub : ICurrentUserService
    {
        public Guid? UserId => User.Id;
        public UserEntity User { get; } = new() { Id = Guid.NewGuid(), Username = "operator" };
        UserEntity? ICurrentUserService.User => User;
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private sealed class Desk : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection;
        public ModularCADbContext Db { get; }
        public RecordingAuditService Audit { get; } = new();
        public CurrentUserStub User { get; } = new();
        public SystemConfig Config { get; } = new();
        public FixedTimeProvider Clock { get; } = new(new DateTimeOffset(2026, 12, 16, 12, 0, 0, TimeSpan.Zero));
        public object Controller { get; }

        public Desk()
        {
            _connection = new Microsoft.Data.Sqlite.SqliteConnection("DataSource=:memory:");
            _connection.Open();
            Db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);
            Db.Database.EnsureCreated();
            Controller = Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName), null, User, Db, Audit, Config, Clock)!;
        }

        public DateTime Now => Clock.Now.UtcDateTime;

        public async Task<IActionResult> CallAsync(string action, params object?[] args)
            => await (Task<IActionResult>)Controller.GetType().GetMethod(action)!.Invoke(Controller, args)!;

        public Task<IActionResult> AcceptAsync(Guid id, string? reason, DateTimeOffset? until)
        {
            var body = Activator.CreateInstance(ApiAssembly.TypeNamed(RequestName))!;
            body.GetType().GetProperty("Reason")!.SetValue(body, reason);
            body.GetType().GetProperty("Until")!.SetValue(body, until);
            return CallAsync("Accept", id, body);
        }

        public CertComplianceFindingEntity Add(string severity, DateTime detectedAt, Action<CertComplianceFindingEntity>? shape = null)
        {
            var finding = new CertComplianceFindingEntity
            {
                CertificateId = Guid.NewGuid(), Severity = severity, Type = "WeakKey", Description = "d", DetectedAt = detectedAt,
            };
            shape?.Invoke(finding);
            Db.CertComplianceFindings.Add(finding);
            Db.SaveChanges();
            return finding;
        }

        public CertComplianceFindingEntity Stored(Guid id)
        {
            Db.ChangeTracker.Clear();
            return Db.CertComplianceFindings.AsNoTracking().Single(f => f.Id == id);
        }

        public void Dispose()
        {
            Db.Dispose();
            _connection.Dispose();
        }
    }

    private static JsonElement Json(IActionResult result)
        => JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value, new JsonSerializerOptions(JsonSerializerDefaults.Web));

    private static List<Guid> Ids(IActionResult result)
        => Json(result).GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()).ToList();

    private static Task<IActionResult> ListAsync(Desk desk, string? state = null, string? severity = null, string? sort = null, int page = 1, int pageSize = 50)
        => desk.CallAsync("GetFindings", state, severity, null, page, pageSize, sort, null, null);

    [Fact]
    public async Task Accept_records_who_when_why_and_until_and_is_audited()
    {
        using var desk = new Desk();
        var finding = desk.Add(AlertSeverity.Critical, desk.Now.AddDays(-2));
        var until = new DateTimeOffset(2027, 3, 1, 0, 0, 0, TimeSpan.FromHours(2));

        Json(await desk.AcceptAsync(finding.Id, "  Replacement in the March window  ", until));

        var stored = desk.Stored(finding.Id);
        Assert.False(stored.IsResolved);
        Assert.Equal(desk.Now, stored.AcceptedAt);
        Assert.Equal(desk.User.User.Id, stored.AcceptedByUserId);
        Assert.Equal("operator", stored.AcceptedByUsername);
        Assert.Equal("Replacement in the March window", stored.AcceptReason);
        Assert.Equal(until.UtcDateTime, stored.AcceptedUntil);
        var entry = Assert.Single(desk.Audit.Entries);
        Assert.Equal(AuditActionType.ComplianceFindingAccepted, entry.Action);
        Assert.Equal(finding.Id.ToString(), entry.TargetId);
        var details = JsonSerializer.SerializeToElement(entry.Details);
        Assert.Equal("Replacement in the March window", details.GetProperty("Reason").GetString());
        Assert.Equal(until.UtcDateTime, details.GetProperty("Until").GetDateTime());

        // Accepting again replaces the reason and the end date; no end date is allowed.
        Json(await desk.AcceptAsync(finding.Id, "Kept for the lab", null));
        stored = desk.Stored(finding.Id);
        Assert.Equal("Kept for the lab", stored.AcceptReason);
        Assert.Null(stored.AcceptedUntil);
        Assert.Equal(2, desk.Audit.Entries.Count(e => e.Action == AuditActionType.ComplianceFindingAccepted));
    }

    [Fact]
    public async Task Accept_refuses_a_missing_or_long_reason_an_end_date_not_ahead_an_unknown_finding_and_a_closed_one()
    {
        using var desk = new Desk();
        var finding = desk.Add(AlertSeverity.Warning, desk.Now);
        var closed = desk.Add(AlertSeverity.Warning, desk.Now, f => { f.IsResolved = true; f.ResolvedAt = desk.Now; });

        Assert.IsType<BadRequestObjectResult>(await desk.AcceptAsync(finding.Id, null, null));
        Assert.IsType<BadRequestObjectResult>(await desk.AcceptAsync(finding.Id, "   ", null));
        Assert.IsType<BadRequestObjectResult>(await desk.AcceptAsync(finding.Id, new string('x', 501), null));
        Assert.IsType<BadRequestObjectResult>(await desk.AcceptAsync(finding.Id, "ok", desk.Clock.Now.AddMinutes(-1)));
        Assert.IsType<BadRequestObjectResult>(await desk.AcceptAsync(finding.Id, "ok", desk.Clock.Now));
        Assert.IsType<NotFoundObjectResult>(await desk.AcceptAsync(Guid.NewGuid(), "ok", null));
        Assert.IsType<ConflictObjectResult>(await desk.AcceptAsync(closed.Id, "ok", null));
        Assert.Null(desk.Stored(finding.Id).AcceptedAt);
        Assert.Empty(desk.Audit.Entries);

        Json(await desk.AcceptAsync(finding.Id, new string('x', 500), null));
    }

    [Fact]
    public async Task Reopen_undoes_an_acceptance_and_is_audited_with_what_it_ended()
    {
        using var desk = new Desk();
        var finding = desk.Add(AlertSeverity.Critical, desk.Now);
        var open = desk.Add(AlertSeverity.Critical, desk.Now);
        var closed = desk.Add(AlertSeverity.Critical, desk.Now, f => { f.IsResolved = true; f.AcceptedAt = desk.Now; f.AcceptReason = "old"; });
        Json(await desk.AcceptAsync(finding.Id, "For now", null));
        desk.Audit.Entries.Clear();

        Json(await desk.CallAsync("Reopen", finding.Id));

        var stored = desk.Stored(finding.Id);
        Assert.False(stored.IsResolved);
        Assert.Null(stored.AcceptedAt);
        Assert.Null(stored.AcceptedByUserId);
        Assert.Null(stored.AcceptedByUsername);
        Assert.Null(stored.AcceptReason);
        Assert.Null(stored.AcceptedUntil);
        var entry = Assert.Single(desk.Audit.Entries);
        Assert.Equal(AuditActionType.ComplianceFindingReopened, entry.Action);
        Assert.Equal("For now", JsonSerializer.SerializeToElement(entry.Details).GetProperty("Ended").GetProperty("AcceptReason").GetString());

        // An open finding: nothing to undo, nothing recorded. A closed one: 409, and its history stays.
        Json(await desk.CallAsync("Reopen", open.Id));
        Assert.IsType<ConflictObjectResult>(await desk.CallAsync("Reopen", closed.Id));
        Assert.IsType<NotFoundObjectResult>(await desk.CallAsync("Reopen", Guid.NewGuid()));
        Assert.Single(desk.Audit.Entries);
        Assert.Equal("old", desk.Stored(closed.Id).AcceptReason);
    }

    [Fact]
    public void Accept_and_reopen_are_fenced_like_the_list_and_resolve_is_gone()
    {
        var type = ApiAssembly.TypeNamed(ControllerName);
        Assert.Equal("SystemAuditor", Assert.Single(type.GetCustomAttributes<AuthorizeAttribute>()).Policy);
        Assert.Null(type.GetMethod("Resolve"));
        foreach (var (name, route) in new[] { ("Accept", "{id}/accept"), ("Reopen", "{id}/reopen") })
        {
            var action = type.GetMethod(name)!;
            Assert.Equal("SystemOperator", Assert.Single(action.GetCustomAttributes<AuthorizeAttribute>()).Policy);
            Assert.Equal(ModeOperation.Fact, Assert.Single(action.GetCustomAttributes<ModeGateAttribute>()).Operation);
            Assert.Equal(route, Assert.Single(action.GetCustomAttributes<HttpPostAttribute>()).Template);
        }
        // The list and the summary carry no policy of their own: the class policy is theirs, so
        // whoever can accept or reopen a finding can also list it.
        Assert.Empty(type.GetMethod("GetFindings")!.GetCustomAttributes<AuthorizeAttribute>());
        Assert.Empty(type.GetMethod("GetSummary")!.GetCustomAttributes<AuthorizeAttribute>());
        Assert.DoesNotContain(type.GetMethod("GetFindings")!.GetParameters(), p => p.Name == "includeResolved");
    }

    [Fact]
    public async Task The_list_filters_by_state_and_puts_critical_first_then_the_newest()
    {
        using var desk = new Desk();
        var now = desk.Now;
        var infoNew = desk.Add(AlertSeverity.Info, now.AddHours(-1));
        var warnOld = desk.Add(AlertSeverity.Warning, now.AddDays(-5));
        var critOld = desk.Add(AlertSeverity.Critical, now.AddDays(-9));
        var warnNew = desk.Add(AlertSeverity.Warning, now.AddHours(-2));
        var critNew = desk.Add(AlertSeverity.Critical, now.AddHours(-3));
        var lapsed = desk.Add(AlertSeverity.Info, now.AddDays(-20), f => { f.AcceptedAt = now.AddDays(-10); f.AcceptReason = "x"; f.AcceptedUntil = now.AddMinutes(-1); });
        var accepted = desk.Add(AlertSeverity.Critical, now.AddDays(-1), f => { f.AcceptedAt = now.AddHours(-5); f.AcceptReason = "x"; });
        var acceptedUntil = desk.Add(AlertSeverity.Warning, now.AddDays(-1), f => { f.AcceptedAt = now.AddHours(-5); f.AcceptReason = "x"; f.AcceptedUntil = now.AddDays(1); });
        var closed = desk.Add(AlertSeverity.Critical, now.AddDays(-30), f => { f.IsResolved = true; f.ResolvedAt = now.AddDays(-2); });

        var open = Ids(await ListAsync(desk));
        Assert.Equal(new[] { critNew.Id, critOld.Id, warnNew.Id, warnOld.Id, infoNew.Id, lapsed.Id }, open);
        Assert.Equal(open, Ids(await ListAsync(desk, state: "open")));
        Assert.Equal(new[] { accepted.Id, acceptedUntil.Id }, Ids(await ListAsync(desk, state: "accepted")));
        Assert.Equal(new[] { closed.Id }, Ids(await ListAsync(desk, state: "CLOSED")));
        Assert.Equal(new[] { critNew.Id, critOld.Id }, Ids(await ListAsync(desk, severity: AlertSeverity.Critical)));
        Assert.IsType<BadRequestObjectResult>(await ListAsync(desk, state: "resolved"));

        // Reversed, the least severe come first; by detection, the oldest.
        Assert.Equal(new[] { infoNew.Id, lapsed.Id, warnNew.Id, warnOld.Id, critNew.Id, critOld.Id }, Ids(await ListAsync(desk, sort: "-severity")));
        Assert.Equal(new[] { lapsed.Id, critOld.Id, warnOld.Id, critNew.Id, warnNew.Id, infoNew.Id }, Ids(await ListAsync(desk, sort: "detectedAt")));

        // Each row says its state, and an accepted one who, why and until.
        var acceptedRow = Json(await ListAsync(desk, state: "accepted")).GetProperty("items")[1];
        Assert.Equal("accepted", acceptedRow.GetProperty("state").GetString());
        Assert.Equal("x", acceptedRow.GetProperty("acceptReason").GetString());
        Assert.Equal(now.AddDays(1), acceptedRow.GetProperty("acceptedUntil").GetDateTime().ToUniversalTime());
        Assert.Equal("open", Json(await ListAsync(desk)).GetProperty("items")[5].GetProperty("state").GetString());

        // Pages neither repeat nor skip a row.
        var paged = new List<Guid>();
        for (var page = 1; page <= 3; page++)
        {
            var json = Json(await ListAsync(desk, page: page, pageSize: 2));
            Assert.Equal(6, json.GetProperty("totalCount").GetInt32());
            Assert.Equal(3, json.GetProperty("totalPages").GetInt32());
            paged.AddRange(json.GetProperty("items").EnumerateArray().Select(i => i.GetProperty("id").GetGuid()));
        }
        Assert.Equal(open, paged);

        // A page whose row offset overflows is empty rather than the first page again.
        var far = Json(await ListAsync(desk, page: int.MaxValue, pageSize: 200));
        Assert.Empty(far.GetProperty("items").EnumerateArray());
        Assert.Equal(6, far.GetProperty("totalCount").GetInt32());
        Assert.Equal(200, far.GetProperty("pageSize").GetInt32());
    }

    [Fact]
    public async Task The_summary_counts_open_findings_by_severity_and_accepted_and_closed_ones()
    {
        using var desk = new Desk();
        var now = desk.Now;
        desk.Add(AlertSeverity.Critical, now);
        desk.Add(AlertSeverity.Critical, now, f => { f.AcceptedAt = now; f.AcceptReason = "x"; });
        desk.Add(AlertSeverity.Critical, now, f => { f.AcceptedAt = now.AddDays(-3); f.AcceptReason = "x"; f.AcceptedUntil = now.AddDays(-1); });
        desk.Add(AlertSeverity.Warning, now);
        desk.Add(AlertSeverity.Info, now, f => { f.IsResolved = true; });
        desk.Add(AlertSeverity.Warning, now, f => { f.IsResolved = true; f.AcceptedAt = now; f.AcceptReason = "x"; });

        var summary = Json(await desk.CallAsync("GetSummary", null, null));

        Assert.Equal(2, summary.GetProperty("critical").GetInt32());
        Assert.Equal(1, summary.GetProperty("warning").GetInt32());
        Assert.Equal(0, summary.GetProperty("info").GetInt32());
        Assert.Equal(1, summary.GetProperty("accepted").GetInt32());
        Assert.Equal(2, summary.GetProperty("closed").GetInt32());
        Assert.False(summary.TryGetProperty("resolved", out _));
    }

    [Fact]
    public async Task The_summary_says_whether_the_scan_is_on_and_when_it_last_ran()
    {
        using var desk = new Desk();

        var scan = Json(await desk.CallAsync("GetSummary", null, null)).GetProperty("scan");
        Assert.True(scan.GetProperty("enabled").GetBoolean());
        Assert.Equal(JsonValueKind.Null, scan.GetProperty("lastRunAt").ValueKind);
        Assert.Equal(JsonValueKind.Null, scan.GetProperty("lastResult").ValueKind);

        var ran = new DateTime(2026, 12, 16, 3, 0, 0, DateTimeKind.Utc);
        desk.Db.SchedulerJobStates.Add(new SchedulerJobStateEntity { JobName = "Compliance", LastRunUtc = ran, LastResult = "success" });
        desk.Db.SaveChanges();
        desk.Config.ComplianceScan.Enabled = false;

        scan = Json(await desk.CallAsync("GetSummary", null, null)).GetProperty("scan");
        Assert.False(scan.GetProperty("enabled").GetBoolean());
        Assert.Equal(ran, scan.GetProperty("lastRunAt").GetDateTime().ToUniversalTime());
        Assert.Equal("success", scan.GetProperty("lastResult").GetString());
    }

    [Fact]
    public async Task The_summary_counts_the_certificates_in_scope_as_the_report_does()
    {
        using var desk = new Desk();
        var now = desk.Now;
        CertificateEntity Cert(bool ca, bool revoked, int days) => new()
        {
            CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N"), SubjectDN = "CN=x", Issuer = "CN=x",
            IsCA = ca, Revoked = revoked, NotBefore = now.AddDays(-400), NotAfter = now.AddDays(days),
        };
        desk.Db.Certificates.AddRange(Cert(false, false, 10), Cert(false, false, 20), Cert(false, false, -1), Cert(false, true, -5), Cert(true, false, 900));
        desk.Db.SaveChanges();

        var summary = Json(await desk.CallAsync("GetSummary", null, null));

        var inventory = summary.GetProperty("inventory");
        Assert.Equal((4, 2, 1, 1), (inventory.GetProperty("total").GetInt32(), inventory.GetProperty("active").GetInt32(),
            inventory.GetProperty("expired").GetInt32(), inventory.GetProperty("revoked").GetInt32()));
        var cas = summary.GetProperty("caCertificates");
        Assert.Equal((1, 1), (cas.GetProperty("total").GetInt32(), cas.GetProperty("active").GetInt32()));
    }
}
