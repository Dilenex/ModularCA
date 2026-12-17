using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// The expiry job and the real <see cref="NotificationService"/> together: notices go out when
/// e-mail or a subscribed webhook endpoint takes them, never by e-mail when e-mail is off, and a
/// notice that reaches nobody is not recorded as sent, so it is sent once a channel is set up.
/// Before this, an installation with webhooks only never got an expiry notice.
/// </summary>
public sealed class CertExpiryNotificationChannelTests
{
    private static readonly DateTime T0 = new(2026, 4, 1, 0, 0, 0, DateTimeKind.Utc);

    private sealed class Clock(DateTime now) : TimeProvider
    {
        public DateTime Now { get; set; } = now;
        public override DateTimeOffset GetUtcNow() => new(Now, TimeSpan.Zero);
    }

    private sealed class RecordingEmail : IEmailService
    {
        public List<string> Subjects { get; } = [];
        public Task SendAsync(string to, string subject, string body, bool isHtml = false) { Subjects.Add(subject); return Task.CompletedTask; }
        public Task SendAsync(IEnumerable<string> recipients, string subject, string body, bool isHtml = false) { Subjects.Add(subject); return Task.CompletedTask; }
        public Task SendToAdminsAsync(string subject, string body) { Subjects.Add(subject); return Task.CompletedTask; }
        public Task SendTestToAdminsAsync(string subject, string body) { Subjects.Add(subject); return Task.CompletedTask; }
    }

    /// <summary>Records posts; which endpoints take an event is decided by the real <see cref="WebhookService"/>.</summary>
    private sealed class RecordingWebhooks(SystemConfig config) : IWebhookService
    {
        private readonly WebhookService _real = new(config, null!, NullLogger<WebhookService>.Instance);
        public List<string> Posted { get; } = [];
        public Task PostEventAsync(string eventType, object payload)
        {
            if (_real.TakesEvent(eventType))
                Posted.Add(eventType);
            return Task.CompletedTask;
        }
        public bool TakesEvent(string eventType) => _real.TakesEvent(eventType);
        public Task<WebhookTestResult> TestEndpointAsync(WebhookEndpoint endpoint, string eventType, object payload, CancellationToken cancellationToken = default)
            => throw new NotSupportedException();
    }

    private sealed record World(CertExpiryNotificationJob Job, SystemConfig Config, Clock Clock, RecordingEmail Email, RecordingWebhooks Webhooks,
        NotificationService Notifications, IServiceProvider Sp)
    {
        public Task RunAtAsync(DateTime at)
        {
            Clock.Now = at;
            return Job.RunAsync(CancellationToken.None);
        }

        public async Task<List<NotificationLogEntity>> LogsAsync()
        {
            await using var scope = Sp.CreateAsyncScope();
            return await scope.ServiceProvider.GetRequiredService<ModularCADbContext>().NotificationLogs.AsNoTracking().ToListAsync();
        }
    }

    private static World Build(bool email, Action<ModularCADbContext>? seed = null)
    {
        var services = new ServiceCollection();
        var dbName = $"expiry-channels-{Guid.NewGuid():N}";
        services.AddDbContext<ModularCADbContext>(o => o.UseInMemoryDatabase(dbName).ConfigureWarnings(w => w.Ignore(InMemoryEventId.TransactionIgnoredWarning)));
        var sp = services.BuildServiceProvider();
        using (var scope = sp.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<ModularCADbContext>();
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = "0A", SubjectDN = "CN=web.example.test", Issuer = "CN=Test CA",
                NotBefore = T0, NotAfter = T0.AddDays(100),
            });
            db.SshCaKeys.Add(new SshCaKeyEntity
            {
                Id = Guid.NewGuid(), Name = "Review SSH", KeyType = "ed25519", PublicKey = "ssh-ed25519 AAAA", CertificateAuthorityId = Guid.NewGuid(),
                IsUserCa = true, IsEnabled = true, ReviewBy = T0.AddDays(30),
            });
            seed?.Invoke(db);
            db.SaveChanges();
        }

        var config = new SystemConfig();
        config.CertExpiryNotification.Enabled = true;
        config.CertExpiryNotification.WarningDaysBeforeExpiry = [];
        config.Email.Enabled = email;
        config.Email.SmtpHost = "smtp.example.test";
        config.Email.FromAddress = "pki@example.test";
        var clock = new Clock(T0);
        var mail = new RecordingEmail();
        var webhooks = new RecordingWebhooks(config);
        var notifications = new NotificationService(sp.CreateScope().ServiceProvider.GetRequiredService<ModularCADbContext>(), mail, config,
            NullLogger<NotificationService>.Instance, webhooks);
        var jobDb = sp.CreateScope().ServiceProvider.GetRequiredService<ModularCADbContext>();
        var job = new CertExpiryNotificationJob(sp, jobDb, notifications, new RecordingAlertService(), config, NullLogger<CertExpiryNotificationJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test", clock), timeProvider: clock);
        return new World(job, config, clock, mail, webhooks, notifications, sp);
    }

    private static void Subscribe(SystemConfig config, params string[] events)
    {
        config.Webhook.Enabled = true;
        config.Webhook.Endpoints.Add(new WebhookEndpoint { Url = "https://hooks.example.test/ca", Events = [.. events] });
    }

    [Fact]
    public async Task With_webhooks_only_the_notices_are_posted_and_recorded_once_and_no_email_is_tried()
    {
        var w = Build(email: false);
        Subscribe(w.Config, "CertExpiring", "SshCaKeyReviewDue");

        await w.RunAtAsync(T0.AddDays(75));
        await w.RunAtAsync(T0.AddDays(76));

        Assert.Equal(new[] { "CertExpiring", "SshCaKeyReviewDue" }, w.Webhooks.Posted.Order(StringComparer.Ordinal).ToArray());
        Assert.Empty(w.Email.Subjects);
        Assert.Equal(new[] { "CertExpiryWarning", "SshCaKeyReviewDue" },
            (await w.LogsAsync()).Select(l => l.EventType).Order(StringComparer.Ordinal).ToArray());
    }

    [Fact]
    public async Task A_notice_no_channel_takes_is_not_recorded_and_goes_out_once_a_webhook_subscribes()
    {
        var w = Build(email: false);
        Subscribe(w.Config, "CertIssued");

        await w.RunAtAsync(T0.AddDays(75));
        Assert.Empty(w.Webhooks.Posted);
        Assert.Empty(await w.LogsAsync());

        // An endpoint with no events listed takes every event.
        w.Config.Webhook.Endpoints.Add(new WebhookEndpoint { Url = "https://all.example.test/ca" });
        await w.RunAtAsync(T0.AddDays(76));
        Assert.Equal(new[] { "CertExpiring", "SshCaKeyReviewDue" }, w.Webhooks.Posted.Order(StringComparer.Ordinal).ToArray());
        Assert.Equal(2, (await w.LogsAsync()).Count);
    }

    [Fact]
    public async Task Each_scan_runs_only_for_the_event_a_channel_takes()
    {
        var w = Build(email: false);
        Subscribe(w.Config, "SshCaKeyReviewDue");

        await w.RunAtAsync(T0.AddDays(75));

        Assert.Equal("SshCaKeyReviewDue", Assert.Single(w.Webhooks.Posted));
        Assert.Equal("SshCaKeyReviewDue", Assert.Single(await w.LogsAsync()).EventType);
    }

    [Fact]
    public async Task With_email_on_and_no_webhook_the_notices_are_mailed_as_before()
    {
        var w = Build(email: true);

        await w.RunAtAsync(T0.AddDays(75));

        Assert.Equal(2, w.Email.Subjects.Count);
        Assert.Empty(w.Webhooks.Posted);
        Assert.Equal(2, (await w.LogsAsync()).Count);
    }

    [Fact]
    public async Task An_email_preference_turned_off_with_no_webhook_records_nothing()
    {
        var w = Build(email: true, db => db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "CertExpiring", Enabled = false }));

        await w.RunAtAsync(T0.AddDays(75));

        Assert.Equal("[ModularCA] SshCaKeyReviewDue", Assert.Single(w.Email.Subjects));
        Assert.Equal("SshCaKeyReviewDue", Assert.Single(await w.LogsAsync()).EventType);
    }

    [Theory]
    [InlineData(false, false, null, false)]
    [InlineData(true, false, null, true)]
    [InlineData(true, false, false, false)]
    [InlineData(true, true, false, true)]
    [InlineData(false, true, null, true)]
    public async Task TakesEventAsync_follows_email_its_preference_and_the_webhook_subscriptions(bool email, bool webhook, bool? preference, bool expected)
    {
        var w = Build(email, db =>
        {
            if (preference is bool enabled)
                db.NotificationPreferences.Add(new NotificationPreferenceEntity { EventType = "CertExpiring", Enabled = enabled });
        });
        if (webhook)
            Subscribe(w.Config, "certexpiring");

        Assert.Equal(expected, await w.Notifications.TakesEventAsync("CertExpiring"));
    }

    [Fact]
    public void Webhooks_turned_off_take_no_event_even_with_endpoints()
    {
        var config = new SystemConfig();
        config.Webhook.Endpoints.Add(new WebhookEndpoint { Url = "https://hooks.example.test/ca" });
        var service = new WebhookService(config, null!, NullLogger<WebhookService>.Instance);

        Assert.False(service.TakesEvent("CertExpiring"));
        config.Webhook.Enabled = true;
        Assert.True(service.TakesEvent("CertExpiring"));
    }
}
