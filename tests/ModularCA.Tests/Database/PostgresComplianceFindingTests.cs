using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Npgsql;
using Org.BouncyCastle.Math;
using Xunit;

namespace ModularCA.Tests.Database;

/// <summary>
/// The compliance findings of 0.4.7 on PostgreSQL, on a database migrated through
/// <c>ComplianceFindingAcceptance</c>: the list's state filter, its severity order (Critical,
/// Warning, Info, not alphabetical) and its paging translate and hold; the summary's counts
/// translate; and the scan keeps an accepted finding over a second run with no alert, opens it
/// again with its alert once the end date has passed, and closes it when the problem is gone.
/// Opt-in through <c>MODULARCA_TEST_PG</c>.
/// </summary>
[Trait("Category", "PostgreSQL")]
[Trait(TestTier.Name, TestTier.Slow)]
[Collection(PostgresLane.Four)]
public class PostgresComplianceFindingTests
{
    private const string ServerVariable = "MODULARCA_TEST_PG";
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminComplianceController";

    private static object Controller(ModularCADbContext db, DateTime now)
        => Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName), null, null, db, new RecordingAuditService(), new SystemConfig(),
            new FixedTimeProvider(new DateTimeOffset(now)))!;

    private static async Task<JsonElement> CallAsync(object controller, string action, params object?[] args)
    {
        var result = await (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, args)!;
        return JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value, new JsonSerializerOptions(JsonSerializerDefaults.Web));
    }

    [RequiresEnvironmentFact(ServerVariable)]
    public Task The_list_filters_by_state_orders_by_severity_and_pages_without_repeats_or_gaps() =>
        OnPostgresAsync(async db =>
        {
            var now = new DateTime(2026, 12, 16, 12, 0, 0, DateTimeKind.Utc);
            var detected = new DateTime(2026, 12, 15, 3, 0, 0, DateTimeKind.Utc);
            var severities = new[] { AlertSeverity.Info, AlertSeverity.Warning, AlertSeverity.Critical };
            var open = new List<CertComplianceFindingEntity>();
            for (var i = 0; i < 60; i++)
            {
                // One scan detects many findings at once: every third shares one timestamp.
                var finding = new CertComplianceFindingEntity
                {
                    CertificateId = Guid.NewGuid(), Severity = severities[i % 3], Type = "WeakKey", Description = "d",
                    DetectedAt = i % 3 == 0 ? detected : detected.AddMinutes(-i),
                };
                open.Add(finding);
                db.CertComplianceFindings.Add(finding);
            }
            db.CertComplianceFindings.AddRange(
                new CertComplianceFindingEntity { CertificateId = Guid.NewGuid(), Severity = AlertSeverity.Critical, Type = "WeakKey", Description = "d", DetectedAt = detected, AcceptedAt = now.AddDays(-1), AcceptReason = "x" },
                new CertComplianceFindingEntity { CertificateId = Guid.NewGuid(), Severity = AlertSeverity.Warning, Type = "WeakKey", Description = "d", DetectedAt = detected, AcceptedAt = now.AddDays(-1), AcceptReason = "x", AcceptedUntil = now.AddDays(1) },
                new CertComplianceFindingEntity { CertificateId = Guid.NewGuid(), Severity = AlertSeverity.Critical, Type = "WeakKey", Description = "d", DetectedAt = detected, IsResolved = true, ResolvedAt = now });
            // Accepted until a date already passed: open.
            var lapsed = new CertComplianceFindingEntity { CertificateId = Guid.NewGuid(), Severity = AlertSeverity.Info, Type = "WeakKey", Description = "d", DetectedAt = detected, AcceptedAt = now.AddDays(-3), AcceptReason = "x", AcceptedUntil = now.AddDays(-1) };
            db.CertComplianceFindings.Add(lapsed);
            open.Add(lapsed);
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();

            var controller = Controller(db, now);
            var expected = open
                .OrderBy(f => f.Severity == AlertSeverity.Critical ? 0 : f.Severity == AlertSeverity.Warning ? 1 : 2)
                .ThenByDescending(f => f.DetectedAt)
                .ToList();
            var seen = new List<(Guid Id, string Severity, DateTime DetectedAt)>();
            for (var page = 1; ; page++)
            {
                var json = await CallAsync(controller, "GetFindings", null, null, null, page, 7, null, null, null);
                Assert.Equal(open.Count, json.GetProperty("totalCount").GetInt32());
                var items = json.GetProperty("items").EnumerateArray().ToList();
                if (items.Count == 0)
                    break;
                seen.AddRange(items.Select(i => (i.GetProperty("id").GetGuid(), i.GetProperty("severity").GetString()!, i.GetProperty("detectedAt").GetDateTime().ToUniversalTime())));
            }
            Assert.Equal(open.Count, seen.Select(s => s.Id).Distinct().Count());
            Assert.Equal(open.Select(f => f.Id).Order(), seen.Select(s => s.Id).Order());
            Assert.Equal(expected.Select(f => (f.Severity, f.DetectedAt)), seen.Select(s => (s.Severity, s.DetectedAt)));

            Assert.Equal(2, (await CallAsync(controller, "GetFindings", "accepted", null, null, 1, 50, null, null, null)).GetProperty("totalCount").GetInt32());
            Assert.Equal(1, (await CallAsync(controller, "GetFindings", "closed", null, null, 1, 50, null, null, null)).GetProperty("totalCount").GetInt32());

            var summary = await CallAsync(controller, "GetSummary", null, null);
            Assert.Equal(20, summary.GetProperty("critical").GetInt32());
            Assert.Equal(20, summary.GetProperty("warning").GetInt32());
            Assert.Equal(21, summary.GetProperty("info").GetInt32());
            Assert.Equal(2, summary.GetProperty("accepted").GetInt32());
            Assert.Equal(1, summary.GetProperty("closed").GetInt32());
        });

    [RequiresEnvironmentFact(ServerVariable)]
    public Task An_accepted_finding_holds_comes_back_when_its_end_date_passes_and_closes_when_fixed() =>
        OnPostgresAsync(async db =>
        {
            var ca = TestCaMaterial.CreateCa("CN=Postgres Compliance CA");
            var certificate = ca.Issue(BigInteger.Two, "CN=host.example.test");
            var leaf = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber), Pem = "x",
                SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), RawCertificate = certificate.GetEncoded(),
                NotBefore = certificate.NotBefore.ToUniversalTime(), NotAfter = certificate.NotAfter.ToUniversalTime(),
                ExpiryWarningAt = certificate.NotAfter.ToUniversalTime(), ExpiryAlertAt = certificate.NotAfter.ToUniversalTime(),
                SubjectAlternativeNamesJson = "[\"DNS:host.example.test\"]", ExtendedKeyUsagesJson = "[]",
            };
            db.Certificates.Add(leaf);
            await db.SaveChangesAsync();
            var config = new SystemConfig();
            config.ComplianceScan.WarnOverValidityDays = 100_000;
            config.ComplianceScan.MinRsaKeySize = 4096;
            async Task<RecordingAlertService> ScanAsync()
            {
                var alerts = new RecordingAlertService();
                var sp = new ServiceCollection().BuildServiceProvider();
                await new ComplianceScanJob(sp, db, alerts, config, NullLogger<ComplianceScanJob>.Instance,
                    new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test")).RunAsync(CancellationToken.None);
                db.ChangeTracker.Clear();
                return alerts;
            }
            async Task<CertComplianceFindingEntity> WeakAsync() => await db.CertComplianceFindings.AsNoTracking().SingleAsync(f => f.Type == ComplianceScanJob.WeakKeyType);

            Assert.Single((await ScanAsync()).Raised);
            var weak = await WeakAsync();

            // Accepted with no end: a second scan keeps the row and alerts for nothing.
            await db.CertComplianceFindings.Where(f => f.Id == weak.Id).ExecuteUpdateAsync(s => s
                .SetProperty(f => f.AcceptedAt, DateTime.UtcNow).SetProperty(f => f.AcceptReason, "Planned"));
            Assert.Empty((await ScanAsync()).Raised);
            Assert.Equal("Planned", (await WeakAsync()).AcceptReason);

            // The end date passes: open again, with the alert.
            await db.CertComplianceFindings.Where(f => f.Id == weak.Id).ExecuteUpdateAsync(s => s
                .SetProperty(f => f.AcceptedUntil, DateTime.UtcNow.AddMinutes(-1)));
            Assert.Single((await ScanAsync()).Raised);
            var reopened = await WeakAsync();
            Assert.Equal(weak.Id, reopened.Id);
            Assert.Null(reopened.AcceptedAt);
            Assert.False(reopened.IsResolved);

            // Fixed: closed.
            config.ComplianceScan.MinRsaKeySize = 2048;
            Assert.Empty((await ScanAsync()).Raised);
            Assert.True((await WeakAsync()).IsResolved);
        });

    private static async Task OnPostgresAsync(Func<ModularCADbContext, Task> scenario)
    {
        var server = Environment.GetEnvironmentVariable(ServerVariable)!;
        var name = await PostgresTestDatabase.CreateMigratedAsync(server, "modularca_compliance");
        try
        {
            var connection = new NpgsqlConnectionStringBuilder(server) { Database = name, Pooling = false }.ConnectionString;
            await using var db = new ModularCADbContext(new DbContextOptionsBuilder<ModularCADbContext>().UseNpgsql(connection).Options);
            await scenario(db);
        }
        finally
        {
            NpgsqlConnection.ClearAllPools();
            await PostgresTestDatabase.DropAsync(server, name);
        }
    }
}
