using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Scheduler;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The events the notification page offers are raised and switched as it says: security alerts
/// share one preference, a notice to one account goes to that account and the event's own
/// recipients and never to the default admin recipients, a password reset notice carries no
/// password and no link, password expiry notices go out once per stage and only for accounts
/// that sign in with a local password under a policy with a maximum age, a failed scheduled CRL
/// generation is reported, and every listed event has a row on the page even on an instance set
/// up before it was listed.
/// </summary>
public sealed class NotificationEventsTests
{
    private static readonly DateTime T0 = new(2026, 6, 1, 9, 0, 0, DateTimeKind.Utc);

    private sealed class Clock(DateTime now) : TimeProvider
    {
        public DateTime Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => new(Now, TimeSpan.Zero);
    }

    private sealed class RecordingEmail : IEmailService
    {
        public List<(string[] To, string Subject, string Body)> Direct { get; } = [];
        public List<(string Subject, string Body)> ToAdmins { get; } = [];
        public Task SendAsync(string to, string subject, string body, bool isHtml = false) { Direct.Add(([to], subject, body)); return Task.CompletedTask; }
        public Task SendAsync(IEnumerable<string> recipients, string subject, string body, bool isHtml = false) { Direct.Add((recipients.ToArray(), subject, body)); return Task.CompletedTask; }
        public Task SendToAdminsAsync(string subject, string body) { ToAdmins.Add((subject, body)); return Task.CompletedTask; }
        public Task SendTestToAdminsAsync(string subject, string body) => Task.CompletedTask;
    }

    private sealed class RecordingWebhooks : IWebhookService
    {
        public List<string> Posted { get; } = [];
        public Task PostEventAsync(string eventType, object payload) { Posted.Add(eventType); return Task.CompletedTask; }
        public bool TakesEvent(string eventType) => true;
        public Task<WebhookTestResult> TestEndpointAsync(WebhookEndpoint endpoint, string eventType, object payload, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed class RecordingNotifications : NoopNotificationService
    {
        public List<(string Username, string Email, DateTime Expires)> Expiring { get; } = [];
        public List<(string Ca, string Error)> CrlFailures { get; } = [];
        public override Task NotifyPasswordExpiringAsync(string username, string email, DateTime expiresAtUtc, DateTime nowUtc)
        {
            Expiring.Add((username, email, expiresAtUtc));
            return Task.CompletedTask;
        }
        public override Task NotifyCrlGenerationFailedAsync(string caName, string error)
        {
            CrlFailures.Add((caName, error));
            return Task.CompletedTask;
        }
    }

    private static ModularCADbContext NewDb() => new(new DbContextOptionsBuilder<ModularCADbContext>()
        .UseInMemoryDatabase($"notification-events-{Guid.NewGuid():N}")
        .ConfigureWarnings(w => w.Ignore(InMemoryEventId.TransactionIgnoredWarning)).Options);

    private static (NotificationService Service, RecordingEmail Email, RecordingWebhooks Webhooks) Service(ModularCADbContext db)
    {
        var config = new SystemConfig();
        config.Email.Enabled = true;
        config.Email.SmtpHost = "smtp.example.test";
        config.Email.FromAddress = "pki@example.test";
        var email = new RecordingEmail();
        var webhooks = new RecordingWebhooks();
        return (new NotificationService(db, email, config, NullLogger<NotificationService>.Instance, webhooks), email, webhooks);
    }

    // ---- preferences and webhooks --------------------------------------------------------------

    [Theory]
    [InlineData("SecurityAlert:BackupStale", "SecurityAlert")]
    [InlineData("SecurityAlert", "SecurityAlert")]
    [InlineData("CertExpiring", "CertExpiring")]
    [InlineData(":odd", ":odd")]
    public void A_typed_event_is_sent_under_the_name_before_its_colon(string eventType, string key)
        => Assert.Equal(key, NotificationEvents.PreferenceKey(eventType));

    [Fact]
    public async Task Turning_the_SecurityAlert_switch_off_stops_alert_email_of_every_type_but_not_webhooks()
    {
        await using var db = NewDb();
        db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "SecurityAlert", Enabled = false });
        await db.SaveChangesAsync();
        var (service, email, webhooks) = Service(db);

        await service.NotifyAsync("SecurityAlert:BackupStale", "stale");

        Assert.Empty(email.ToAdmins);
        Assert.Empty(email.Direct);
        Assert.Equal(["SecurityAlert:BackupStale"], webhooks.Posted);
    }

    [Fact]
    public async Task The_SecurityAlert_recipients_receive_alerts_of_every_type()
    {
        await using var db = NewDb();
        db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "SecurityAlert", Enabled = true, Recipients = "soc@corp.example.test" });
        await db.SaveChangesAsync();
        var (service, email, _) = Service(db);

        await service.NotifyAsync("SecurityAlert:AdminPasswordReset", "reset");

        var sent = Assert.Single(email.Direct);
        Assert.Equal(["soc@corp.example.test"], sent.To);
        Assert.Empty(email.ToAdmins);
    }

    [Theory]
    [InlineData("SecurityAlert", "SecurityAlert:BackupStale", true)]
    [InlineData("securityalert", "SecurityAlert:BackupStale", true)]
    [InlineData("SecurityAlert:BackupStale", "SecurityAlert:BackupStale", true)]
    [InlineData("SecurityAlert:Other", "SecurityAlert:BackupStale", false)]
    [InlineData("CertExpiring", "SecurityAlert:BackupStale", false)]
    [InlineData("SecurityAlert", "CertExpiring", false)]
    public void A_webhook_filter_naming_SecurityAlert_takes_every_alert_type(string filter, string eventType, bool takes)
        => Assert.Equal(takes, WebhookService.EndpointMatchesEvent(new WebhookEndpoint { Url = "https://hooks.example.test/", Events = [filter] }, eventType));

    // ---- notices to one account ----------------------------------------------------------------

    [Fact]
    public async Task A_password_reset_notice_goes_to_the_account_and_the_event_s_recipients_and_carries_no_password_or_link()
    {
        await using var db = NewDb();
        db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "PasswordReset", Enabled = true, Recipients = "helpdesk@corp.example.test" });
        await db.SaveChangesAsync();
        var (service, email, webhooks) = Service(db);

        await service.NotifyPasswordResetAsync("alice", "alice@corp.example.test");

        Assert.Equal(2, email.Direct.Count);
        Assert.Equal(["alice@corp.example.test"], email.Direct[0].To);
        Assert.Equal(["helpdesk@corp.example.test"], email.Direct[1].To);
        Assert.Empty(email.ToAdmins);
        Assert.Equal(["PasswordReset"], webhooks.Posted);
        foreach (var (_, subject, body) in email.Direct)
        {
            Assert.DoesNotContain("http", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("New Password", body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("alice", subject, StringComparison.OrdinalIgnoreCase);
        }
    }

    [Fact]
    public async Task A_notice_to_an_account_with_no_address_never_falls_back_to_the_admin_recipients()
    {
        await using var db = NewDb();
        var (service, email, _) = Service(db);

        await service.NotifyPasswordResetAsync("svc-alice", "");
        await service.NotifyPasswordExpiringAsync("svc-alice", "", T0.AddDays(5), T0);

        Assert.Empty(email.Direct);
        Assert.Empty(email.ToAdmins);
    }

    // ---- password expiry -----------------------------------------------------------------------

    private sealed record PasswordWorld(CertExpiryNotificationJob Job, RecordingNotifications Sent, Clock Clock, SystemConfig Config, ModularCADbContext Db);

    private static PasswordWorld PasswordJob(int maxAgeDays, Action<ModularCADbContext> seed)
    {
        var db = NewDb();
        db.PasswordPolicies.Add(new PasswordPolicyEntity { MaxAgeDays = maxAgeDays });
        seed(db);
        db.SaveChanges();
        var config = new SystemConfig();
        config.CertExpiryNotification.Enabled = true;
        var clock = new Clock(T0);
        var sp = new ServiceCollection().BuildServiceProvider();
        var sent = new RecordingNotifications();
        var job = new CertExpiryNotificationJob(sp, db, sent, new RecordingAlertService(), config, NullLogger<CertExpiryNotificationJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test", clock), timeProvider: clock);
        return new PasswordWorld(job, sent, clock, config, db);
    }

    private static UserEntity Account(string name, DateTime? expires, PasswordSource source = PasswordSource.Local) => new()
    {
        Id = Guid.NewGuid(), Username = name, Email = $"{name}@corp.example.test", PasswordHash = "hash", PasswordSource = source,
        PasswordExpirationDate = expires, IsActive = true,
    };

    [Fact]
    public async Task Each_stage_is_sent_once_for_the_latest_reached_and_a_new_password_starts_again()
    {
        var alice = Account("alice", T0.AddDays(10));
        var w = PasswordJob(90, db => db.Users.Add(alice));

        Assert.Equal(1, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.Equal(0, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        w.Clock.Now = T0.AddDays(2);
        Assert.Equal(0, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        w.Clock.Now = T0.AddDays(4);
        Assert.Equal(1, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        w.Clock.Now = T0.AddDays(9.5);
        Assert.Equal(1, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.Equal(0, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.All(w.Sent.Expiring, s => Assert.Equal("alice@corp.example.test", s.Email));
        Assert.Equal(3, w.Sent.Expiring.Count);

        var logged = await w.Db.NotificationLogs.Select(n => n.EventType).OrderBy(e => e).ToListAsync();
        Assert.Equal(["PasswordExpiring_14d", "PasswordExpiring_1d", "PasswordExpiring_7d"], logged);

        var user = await w.Db.Users.SingleAsync();
        user.PasswordExpirationDate = w.Clock.Now.AddDays(5);
        await w.Db.SaveChangesAsync();
        Assert.Equal(1, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
    }

    [Fact]
    public async Task Nothing_is_sent_while_the_policy_sets_no_maximum_age()
    {
        var w = PasswordJob(0, db => db.Users.Add(Account("alice", T0.AddDays(3))));
        Assert.Equal(0, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.Empty(w.Sent.Expiring);
    }

    [Fact]
    public async Task Only_accounts_that_sign_in_with_a_local_password_are_told()
    {
        var service = Account("svc", T0.AddDays(3));
        service.IsServiceIdentity = true;
        var inactive = Account("gone", T0.AddDays(3));
        inactive.IsActive = false;
        var never = Account("never", T0.AddDays(3));
        never.PasswordNeverExpires = true;
        var noHash = Account("nohash", T0.AddDays(3));
        noHash.PasswordHash = "";
        var w = PasswordJob(90, db => db.Users.AddRange(
            Account("local", T0.AddDays(3)), Account("inherit", T0.AddDays(3), PasswordSource.Inherit),
            Account("directory", T0.AddDays(3), PasswordSource.Directory), Account("expired", T0.AddDays(-1)),
            Account("later", T0.AddDays(30)), service, inactive, never, noHash));

        await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None);
        Assert.Equal(["inherit", "local"], w.Sent.Expiring.Select(s => s.Username).Order().ToArray());

        var ldap = PasswordJob(90, db => db.Users.AddRange(Account("local", T0.AddDays(3)), Account("inherit", T0.AddDays(3), PasswordSource.Inherit)));
        ldap.Config.LdapAuth.Enabled = true;
        await ldap.Job.ProcessPasswordExpiryAsync(CancellationToken.None);
        Assert.Equal(["local"], ldap.Sent.Expiring.Select(s => s.Username).ToArray());
    }

    [Fact]
    public async Task A_stage_longer_than_the_password_s_lifetime_is_never_sent()
    {
        var w = PasswordJob(10, db => db.Users.Add(Account("alice", T0.AddDays(9))));
        Assert.Equal(0, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        w.Clock.Now = T0.AddDays(3);
        Assert.Equal(1, await w.Job.ProcessPasswordExpiryAsync(CancellationToken.None));
        Assert.Equal(["PasswordExpiring_7d"], await w.Db.NotificationLogs.Select(n => n.EventType).ToListAsync());
    }

    // ---- CRL generation ------------------------------------------------------------------------

    [Fact]
    public async Task A_failed_scheduled_CRL_generation_raises_CrlGenerationFailed_and_still_fails()
    {
        await using var db = NewDb();
        var sp = new ServiceCollection().BuildServiceProvider();
        var config = new SystemConfig();
        var sent = new RecordingNotifications();
        var job = new CrlExportJob(sp, NullLogger<CrlExportJob>.Instance, null!, db, null!, config,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test"), sent);
        var missing = Guid.NewGuid();

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            job.RunAsync(new CrlExportScheduleOptions { CaCertificateId = missing, TaskId = Guid.NewGuid() }, "0 */6 * * *", CancellationToken.None));

        var failure = Assert.Single(sent.CrlFailures);
        Assert.Contains(missing.ToString(), failure.Ca);
        Assert.Contains("not found", failure.Error);
    }

    // ---- the page's rows -----------------------------------------------------------------------

    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminNotificationController";

    private static object Controller(ModularCADbContext db) => Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName),
        db, new RecordingEmail(), new RecordingWebhooks(), new SystemConfig())!;

    private static async Task<JsonElement> Call(object controller, string action, params object?[] args)
    {
        var task = (Task<IActionResult>)controller.GetType().GetMethod(action)!.Invoke(controller, args)!;
        var result = await task;
        var value = result switch { ObjectResult o => o.Value, _ => null };
        return JsonSerializer.SerializeToElement(value, JsonSerializerOptions.Web);
    }

    [Fact]
    public async Task Every_listed_event_has_a_row_even_on_an_instance_set_up_before_it_was_listed()
    {
        await using var db = NewDb();
        db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "CertExpiring", Enabled = false, Description = "stored" });
        await db.SaveChangesAsync();

        var rows = await Call(Controller(db), "GetPreferences");
        var events = rows.EnumerateArray().Select(r => r.GetProperty("eventType").GetString()).ToList();

        Assert.Equal(NotificationEvents.All.Select(e => e.EventType).Order(StringComparer.Ordinal), events);
        foreach (var name in new[] { "CsrPendingApproval", "TlsRenewalFailed", "BulkReissueFinished", "SshCaKeyReviewDue", "SecurityAlert" })
            Assert.Contains(name, events);
        var stored = rows.EnumerateArray().Single(r => r.GetProperty("eventType").GetString() == "CertExpiring");
        Assert.False(stored.GetProperty("enabled").GetBoolean());
        var synthesized = rows.EnumerateArray().Single(r => r.GetProperty("eventType").GetString() == "SecurityAlert");
        Assert.True(synthesized.GetProperty("enabled").GetBoolean());
        Assert.Equal(Guid.Empty, synthesized.GetProperty("id").GetGuid());
    }

    [Fact]
    public async Task Changing_a_listed_event_with_no_row_stores_one_and_an_unknown_event_is_not_found()
    {
        await using var db = NewDb();
        var controller = Controller(db);
        var requestType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.UpdateNotificationRequest");
        var off = Activator.CreateInstance(requestType)!;
        requestType.GetProperty("Enabled")!.SetValue(off, false);

        var task = (Task<IActionResult>)controller.GetType().GetMethod("UpdatePreference")!.Invoke(controller, ["SecurityAlert", off])!;
        Assert.IsType<OkObjectResult>(await task);
        var row = await db.NotificationPreferences.SingleAsync();
        Assert.Equal("SecurityAlert", row.EventType);
        Assert.False(row.Enabled);

        var unknown = (Task<IActionResult>)controller.GetType().GetMethod("UpdatePreference")!.Invoke(controller, ["NoSuchEvent", off])!;
        Assert.IsType<NotFoundObjectResult>(await unknown);
    }

    [Fact]
    public void The_bootstrap_seeds_every_listed_event_and_keeps_rows_already_there()
    {
        using var db = NewDb();
        db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "CertIssued", Enabled = true, Recipients = "x@corp.example.test" });
        db.SaveChanges();

        ModularCA.Bootstrap.BootstrapProfileSeeder.SeedNotificationPreferences(db);
        ModularCA.Bootstrap.BootstrapProfileSeeder.SeedNotificationPreferences(db);

        Assert.Equal(NotificationEvents.All.Count, db.NotificationPreferences.Count());
        var kept = db.NotificationPreferences.Single(p => p.EventType == "CertIssued");
        Assert.True(kept.Enabled);
        Assert.Equal("x@corp.example.test", kept.Recipients);
    }
}
