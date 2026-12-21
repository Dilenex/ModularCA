using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.SchedulerJobs;

/// <summary>
/// Scheduled job that tells administrators, by e-mail or webhook and by security alert, about non-revoked,
/// non-CA certificates in their expiry warning: once when the soft warning starts, once at each
/// reminder (<c>CertExpiryNotification.WarningDaysBeforeExpiry</c>) that falls inside the
/// warning, and once when the alert starts. Retired certificates, those whose expiry warning
/// was dismissed and those already replaced (renewed or reissued) are left out, as are those
/// whose profile never warns.
/// <para>
/// Each step is sent at most once per certificate. It is logged in the <c>NotificationLog</c>
/// table, keyed by the certificate id and its <c>NotAfter</c> date, whose unique composite index
/// on <c>(EventType, TargetEntityId, NotificationDate)</c> makes two racing instances fail on
/// the insert rather than both send. Before 0.4.3 each threshold was keyed by the day it ran, so
/// a certificate inside a threshold was mailed again every day.
/// </para>
/// <para>
/// Inherits <see cref="SingletonCronJob"/> so the base class owns past-due math
/// against <c>CertExpiryNotification.Schedule</c>, missed-run policy, timeout enforcement,
/// metrics, and <c>SchedulerJobStates</c> persistence — the body below is purely
/// the per-tick expiry-scan work. The <c>RunAsync(ct)</c> entry point is retained as
/// the operator-facing manual-run path: <c>SchedulerJobRegistry.RunNowAsync</c> calls
/// it directly when an operator clicks "Run Now" in the admin Schedules page — bypassing
/// the cron past-due gate that <see cref="SingletonCronJob.TickAsync"/> evaluates so the
/// work fires immediately regardless of schedule.
/// </para>
/// <para>
/// The same run reminds administrators of SSH CA keys due for review. An SSH CA key has no
/// expiry; its review date is advisory, and the reminder is all this job does about it.
/// </para>
/// <para>
/// It also tells each account whose local password nears its expiry, at each of
/// <see cref="PasswordExpiryLeadDays"/> (<see cref="ProcessPasswordExpiryAsync"/>).
/// </para>
/// </summary>
public class CertExpiryNotificationJob : SingletonCronJob
{
    private readonly ModularCADbContext _db;
    private readonly INotificationService _notifications;
    private readonly ISecurityAlertService _alerts;
    private readonly SystemConfig _config;
    private readonly ILogger<CertExpiryNotificationJob> _logger;

    /// <summary>
    /// Initializes a new instance of the <see cref="CertExpiryNotificationJob"/> class.
    /// </summary>
    public CertExpiryNotificationJob(
        IServiceProvider serviceProvider,
        ModularCADbContext db,
        INotificationService notifications,
        ISecurityAlertService alerts,
        SystemConfig config,
        ILogger<CertExpiryNotificationJob> logger,
        SchedulerJobRunner runner,
        TimeProvider? timeProvider = null)
        : base(serviceProvider, logger, config, runner, timeProvider)
    {
        _db = db;
        _notifications = notifications;
        _alerts = alerts;
        _config = config;
        _logger = logger;
    }

    /// <inheritdoc />
    public override string Name => "CertExpiryNotification";

    /// <summary>
    /// Cron expression for the expiry-notification scan. Returns <see cref="string.Empty"/>
    /// when the feature is disabled, which the base <see cref="SingletonCronJob.TickAsync"/>
    /// treats as "skip without state write".
    /// </summary>
    protected override string CronExpression =>
        _config.CertExpiryNotification.Enabled
            ? _config.CertExpiryNotification.Schedule
            : string.Empty;

    /// <summary>
    /// Manual-run shim. <c>SchedulerJobRegistry.RunNowAsync</c> calls this when an
    /// operator clicks "Run Now" for this job — bypassing the cron past-due gate that
    /// <see cref="SingletonCronJob.TickAsync"/> evaluates so the work fires immediately
    /// regardless of schedule. The protected <see cref="ExecuteAsync"/> body is invoked
    /// directly.
    /// </summary>
    public Task RunAsync(CancellationToken cancellationToken) => ExecuteAsync(cancellationToken);

    /// <summary>
    /// Raises the CA certificate alerts (<see cref="AlertOnCaCertificatesAsync"/>), then runs the
    /// certificate expiry notification check (<see cref="ProcessCertificatesAsync"/>), the SSH
    /// CA key review reminders (<see cref="ProcessSshCaKeyReviewsAsync"/>) and the password expiry
    /// notices (<see cref="ProcessPasswordExpiryAsync"/>), each only when a channel takes its event
    /// (<see cref="INotificationService.TakesEventAsync"/>): e-mail, or a webhook endpoint
    /// subscribed to it. Each records its notices as sent, so a notice that would reach nobody is
    /// not scanned for, and is sent once a channel is set up.
    /// </summary>
    protected override async Task ExecuteAsync(CancellationToken cancellationToken)
    {
        // CronExpression already short-circuits when expiry-notifications are disabled.
        // The check here is defense-in-depth for the manual-run RunAsync path which
        // bypasses the cron evaluation in the base class.
        if (!_config.CertExpiryNotification.Enabled)
            return;

        // CA certificates go to the security alert channels, which do not need e-mail.
        await AlertOnCaCertificatesAsync(cancellationToken);

        var certificates = await _notifications.TakesEventAsync(CertExpiringEvent, cancellationToken);
        var sshKeys = await _notifications.TakesEventAsync(SshCaKeyReviewDueEvent, cancellationToken);
        var passwords = await _notifications.TakesEventAsync(NotificationEvents.PasswordExpiring, cancellationToken);
        if (!certificates && !sshKeys && !passwords)
            return;

        // Expiry scans may pull large cert sets — bump the command
        // timeout to 5 minutes for this run so the scheduler job never throws on 30s.
        if (_db.Database.IsRelational())
            _db.Database.SetCommandTimeout(TimeSpan.FromMinutes(5));

        if (certificates)
            await ProcessCertificatesAsync(cancellationToken);

        cancellationToken.ThrowIfCancellationRequested();
        if (sshKeys)
            await ProcessSshCaKeyReviewsAsync(cancellationToken);

        cancellationToken.ThrowIfCancellationRequested();
        if (passwords)
            await ProcessPasswordExpiryAsync(cancellationToken);
    }

    /// <summary>
    /// The days before a local password expires on which its account is told: one notice at each
    /// that falls inside the password's lifetime (fewer days than the policy's <c>MaxAgeDays</c>).
    /// </summary>
    public static readonly IReadOnlyList<int> PasswordExpiryLeadDays = [14, 7, 1];

    /// <summary>The notification log event of the password expiry notice <paramref name="days"/> days before expiry.</summary>
    public static string PasswordExpiryStageEvent(int days) => $"PasswordExpiring_{days}d";

    /// <summary>
    /// Tells each account whose local password expires within the longest of
    /// <see cref="PasswordExpiryLeadDays"/> that it does (<see cref="INotificationService.NotifyPasswordExpiringAsync"/>):
    /// one notice per stage reached, for the latest, every stage reached logged with it, so none is
    /// sent twice. A stage's log row is keyed by the account and its expiry date, so a new password
    /// (a new expiry date) starts the stages again. Nothing is sent while the password policy sets
    /// no maximum age, and nothing to an account that does not sign in with a local password: a
    /// service identity, an inactive account, one marked never to expire, one with no local
    /// password, a Directory account, or an account that follows the instance while LDAP sign-in
    /// is on. A password already expired gets no notice; signing in asks for a new one.
    /// </summary>
    /// <returns>How many notices were sent.</returns>
    internal async Task<int> ProcessPasswordExpiryAsync(CancellationToken cancellationToken)
    {
        var policy = await _db.PasswordPolicies.AsNoTracking().FirstOrDefaultAsync(cancellationToken);
        if (policy == null || policy.MaxAgeDays <= 0)
            return 0;
        var lead = PasswordExpiryLeadDays.Where(d => d < policy.MaxAgeDays).OrderByDescending(d => d).ToList();
        if (lead.Count == 0)
            return 0;

        var now = TimeProvider.GetUtcNow().UtcDateTime;
        var horizon = now.AddDays(lead[0]);
        var ldapSignIn = _config.LdapAuth.Enabled;
        var due = await _db.Users.AsNoTracking()
            .Where(u => u.IsActive && !u.IsServiceIdentity && !u.PasswordNeverExpires && u.PasswordHash != ""
                && u.PasswordExpirationDate != null && u.PasswordExpirationDate > now && u.PasswordExpirationDate <= horizon
                && (u.PasswordSource == PasswordSource.Local || (u.PasswordSource == PasswordSource.Inherit && !ldapSignIn)))
            .OrderBy(u => u.PasswordExpirationDate)
            .Select(u => new { u.Id, u.Username, u.Email, Expires = u.PasswordExpirationDate!.Value })
            .ToListAsync(cancellationToken);
        if (due.Count == 0)
            return 0;

        var targets = due.Select(u => u.Id.ToString()).ToList();
        var logged = (await _db.NotificationLogs.AsNoTracking()
                .Where(n => targets.Contains(n.TargetEntityId) && n.EventType.StartsWith("PasswordExpiring_"))
                .Select(n => new { n.EventType, n.TargetEntityId, n.NotificationDate })
                .ToListAsync(cancellationToken))
            .Select(n => (n.EventType, n.TargetEntityId, n.NotificationDate))
            .ToHashSet();

        var sent = 0;
        foreach (var user in due)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var target = user.Id.ToString();
            var key = DateTime.SpecifyKind(user.Expires.Date, DateTimeKind.Utc);
            var reached = lead.Where(d => user.Expires.AddDays(-d) <= now).ToList();
            if (reached.Count == 0 || logged.Contains((PasswordExpiryStageEvent(reached[^1]), target, key)))
                continue;

            var rows = reached
                .Select(PasswordExpiryStageEvent)
                .Where(e => !logged.Contains((e, target, key)))
                .Select(e => new NotificationLogEntity { EventType = e, TargetEntityId = target, NotificationDate = key, CreatedAtUtc = now })
                .ToList();
            _db.NotificationLogs.AddRange(rows);
            try
            {
                await _db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
            {
                foreach (var row in rows)
                    _db.Entry(row).State = EntityState.Detached;
                continue;
            }

            try
            {
                await _notifications.NotifyPasswordExpiringAsync(user.Username, user.Email, user.Expires, now);
                sent++;
            }
            catch (Exception ex)
            {
                // Logged as sent, so not retried: a mail server that keeps failing must not turn into a flood.
                _logger.LogWarning(ex, "Failed to send the password expiry notice for user {UserId}", user.Id);
            }
        }

        if (sent > 0)
            _logger.LogInformation("Sent {Count} password expiry notice(s)", sent);
        return sent;
    }

    /// <summary>
    /// The event type a certificate expiry notice is sent under, to e-mail preferences and webhooks
    /// (<see cref="INotificationService.NotifyCertExpiryStageAsync"/>).
    /// </summary>
    public const string CertExpiringEvent = "CertExpiring";

    /// <summary>The security alert raised for a CA certificate in its expiry warning or alert.</summary>
    public const string CaCertificateExpiringAlert = "CaCertificateExpiring";

    /// <summary>The security alert raised for a CA whose current certificate has expired.</summary>
    public const string CaCertificateExpiredAlert = "CaCertificateExpired";

    /// <summary>
    /// Raises a security alert for every X.509 CA that is not deleted whose current certificate is
    /// in its expiry warning (a warning), in its expiry alert or expired (critical). A CA that is not
    /// issuing (<see cref="CaServiceRule"/>) counts too, since it still signs CRLs and OCSP answers
    /// under that certificate; its alert says so, and that its certificate cannot be renewed while
    /// it is not issuing (<see cref="CaServiceStatus.RenewalNote"/>). The instants are
    /// the ones stored on the certificate, which the console's notices use too. One alert for
    /// each such CA on each run of the job; the alert service's cooldown (each CA's own) and severity floor
    /// apply. This is what tells a monitoring system now that the health answer no longer turns
    /// not ready for an expiring CA certificate. Returns how many alerts were raised.
    /// </summary>
    public async Task<int> AlertOnCaCertificatesAsync(CancellationToken cancellationToken)
    {
        var now = TimeProvider.GetUtcNow().UtcDateTime;
        var cas = await _db.CertificateAuthorities.AsNoTracking()
            .Where(ca => !ca.IsSshCa && !ca.IsDeleted && ca.Certificate != null && !ca.Certificate.Revoked && ca.Certificate.ExpiryWarningAt <= now)
            .Select(ca => new { ca.Id, ca.Name, ca.Label, ca.Certificate!.SerialNumber, ca.Certificate.NotAfter, ca.Certificate.ExpiryAlertAt })
            .ToListAsync(cancellationToken);
        var service = cas.Count == 0 ? null : await CaServiceMap.LoadAsync(_db, cancellationToken);
        foreach (var ca in cas)
        {
            var expired = ca.NotAfter <= now;
            var critical = expired || ca.ExpiryAlertAt <= now;
            var state = service!.StatusOf(ca.Id);
            await _alerts.RaiseAlertAsync(
                expired ? CaCertificateExpiredAlert : CaCertificateExpiringAlert,
                critical ? AlertSeverity.Critical : AlertSeverity.Warning,
                (expired, state.OutOfService) switch
                {
                    (true, false) => $"The certificate of CA '{ca.Name}' expired on {ca.NotAfter:yyyy-MM-dd}. It issues nothing until its certificate is renewed.",
                    (false, false) => $"The certificate of CA '{ca.Name}' expires on {ca.NotAfter:yyyy-MM-dd}. Renew it from the CA's page.",
                    (true, true) => $"The certificate of CA '{ca.Name}', which is not issuing, expired on {ca.NotAfter:yyyy-MM-dd}. Its CRLs and OCSP answers no longer validate. {state.RenewalNote}",
                    (false, true) => $"The certificate of CA '{ca.Name}', which is not issuing, expires on {ca.NotAfter:yyyy-MM-dd}. It still signs CRLs and OCSP answers until then. {state.RenewalNote}",
                },
                new { CaId = ca.Id, ca.Label, ca.SerialNumber, ca.NotAfter },
                ca.Id);
        }
        return cas.Count;
    }

    /// <summary>The event type of the SSH CA key review reminder, in the notification log and to webhooks.</summary>
    public const string SshCaKeyReviewDueEvent = "SshCaKeyReviewDue";

    /// <summary>
    /// Tells administrators once about each enabled SSH CA key whose advisory review date is
    /// within <see cref="SshCaKeyDefaults.ReviewWarningDays"/> days or has passed. One message
    /// per key and review date: the <c>NotificationLog</c> row is keyed by the review date, so
    /// moving the date allows the next reminder. It reads the key rows and writes only that log.
    /// No key is disabled and nothing is refused or revoked.
    /// </summary>
    /// <returns>How many reminders were sent.</returns>
    internal async Task<int> ProcessSshCaKeyReviewsAsync(CancellationToken cancellationToken)
    {
        var now = TimeProvider.GetUtcNow().UtcDateTime;
        var horizon = now.AddDays(SshCaKeyDefaults.ReviewWarningDays);
        var due = await _db.SshCaKeys.AsNoTracking()
            .Where(k => k.IsEnabled && k.ReviewBy != null && k.ReviewBy <= horizon)
            .OrderBy(k => k.Name)
            .Select(k => new { k.Id, k.Name, k.IsUserCa, k.IsHostCa, ReviewBy = k.ReviewBy!.Value })
            .ToListAsync(cancellationToken);

        var sent = 0;
        foreach (var key in due)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var target = key.Id.ToString();
            var reviewDay = DateTime.SpecifyKind(key.ReviewBy.Date, DateTimeKind.Utc);
            if (await _db.NotificationLogs.AsNoTracking().AnyAsync(
                    n => n.EventType == SshCaKeyReviewDueEvent && n.TargetEntityId == target && n.NotificationDate == reviewDay, cancellationToken))
                continue;

            var logRow = new NotificationLogEntity
            {
                EventType = SshCaKeyReviewDueEvent,
                TargetEntityId = target,
                NotificationDate = reviewDay,
                CreatedAtUtc = now
            };
            _db.NotificationLogs.Add(logRow);
            try
            {
                await _db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
            {
                _db.Entry(logRow).State = EntityState.Detached;
                continue;
            }

            var signs = key.IsUserCa && key.IsHostCa ? "user and host" : key.IsHostCa ? "host" : "user";
            var when = key.ReviewBy <= now ? "was due for review on" : "is due for review on";
            try
            {
                await _notifications.NotifyAsync(SshCaKeyReviewDueEvent,
                    $"The SSH CA key '{key.Name}' ({signs} certificates) {when} {key.ReviewBy:yyyy-MM-dd} UTC.\n\n"
                    + "This is a reminder only. The key keeps signing, its certificates stay valid and its revocation list is still served.\n\n"
                    + "Decide whether the key should still be in use, then move the review date on the key's page in the console (Authorities, the SSH tab, the key, Review by).");
                sent++;
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to send the review reminder for SSH CA key {KeyId}", key.Id);
            }
        }

        if (sent > 0)
            _logger.LogInformation("Sent {Count} SSH CA key review reminder(s)", sent);
        return sent;
    }

    /// <summary>Notification log event of the soft warning starting.</summary>
    public const string WarningEvent = "CertExpiryWarning";

    /// <summary>Notification log event of the alert starting.</summary>
    public const string AlertEvent = "CertExpiryAlert";

    /// <summary>Notification log event of the reminder <paramref name="days"/> days before expiry.</summary>
    public static string ReminderEvent(int days) => $"CertExpiryReminder_{days}d";

    /// <summary>One step of a certificate's expiry warning: its log event, its notification stage and when it falls.</summary>
    private sealed record Step(string EventType, string Stage, DateTime At, int Order);

    /// <summary>
    /// The steps of <paramref name="cert"/>'s expiry warning in the order they fall: the soft
    /// warning, each reminder of <paramref name="reminderDays"/> that falls after it, then the alert.
    /// </summary>
    private static List<Step> StepsOf(CertificateEntity cert, IReadOnlyCollection<int> reminderDays)
    {
        var steps = new List<Step> { new(WarningEvent, CertExpiryStage.Warning, cert.ExpiryWarningAt, 0) };
        foreach (var days in reminderDays)
        {
            var at = cert.NotAfter.AddDays(-days);
            if (at > cert.ExpiryWarningAt)
                steps.Add(new Step(ReminderEvent(days), CertExpiryStage.Reminder, at, 1));
        }
        steps.Add(new Step(AlertEvent, CertExpiryStage.Alert, cert.ExpiryAlertAt, 2));
        return steps.OrderBy(s => s.At).ThenBy(s => s.Order).ToList();
    }

    /// <summary>
    /// Sends one notification for each certificate in its expiry warning
    /// (<see cref="CertificateExpiry.InWarning"/>; not a CA certificate, not retired, warning not
    /// dismissed, not replaced by <see cref="CertificateExpiry.ReplacedAsync"/>, the lifecycle
    /// summary's rule) whose latest step due is not yet logged: the soft warning, a reminder or the
    /// alert. Every step due is logged with it, so a certificate first seen past several steps
    /// gets one message, for the latest, and none is sent twice. A step's log row is keyed by the
    /// certificate id and its <c>NotAfter</c> date, so a run on another day finds it. A replaced
    /// certificate gets no mail and no security alert, and nothing is logged for it.
    /// </summary>
    /// <returns>How many notifications were sent.</returns>
    internal async Task<int> ProcessCertificatesAsync(CancellationToken cancellationToken)
    {
        var queryNow = TimeProvider.GetUtcNow().UtcDateTime;
        var reminderDays = (_config.CertExpiryNotification.WarningDaysBeforeExpiry ?? [])
            .Where(d => d > 0).Distinct().ToList();

        var inWarning = _db.Certificates
            .AsNoTracking()
            .Where(CertificateExpiry.InWarning(queryNow))
            .Where(c => !c.IsCA && c.RetiredAt == null && c.ExpiryWarningDismissedAt == null);
        var due = await inWarning.OrderBy(c => c.NotAfter).ToListAsync(cancellationToken);
        if (due.Count == 0)
            return 0;

        var replaced = await CertificateExpiry.ReplacedAsync(_db, inWarning, queryNow, ct: cancellationToken);
        var replacedCount = due.RemoveAll(c => replaced.Contains(c.CertificateId));
        if (due.Count == 0)
        {
            _logger.LogInformation("Certificate expiry notifications: {Replaced} in their warning, all replaced", replacedCount);
            return 0;
        }

        var targets = due.Select(c => c.CertificateId.ToString()).ToList();
        var logged = (await _db.NotificationLogs.AsNoTracking()
                .Where(n => targets.Contains(n.TargetEntityId) && n.EventType.StartsWith("CertExpiry"))
                .Select(n => new { n.EventType, n.TargetEntityId })
                .ToListAsync(cancellationToken))
            .Select(n => (n.EventType, n.TargetEntityId))
            .ToHashSet();

        int sent = 0, skipped = 0;
        foreach (var cert in due)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var now = TimeProvider.GetUtcNow().UtcDateTime;
            var target = cert.CertificateId.ToString();
            var reached = StepsOf(cert, reminderDays).Where(s => s.At <= now).ToList();
            if (reached.Count == 0 || logged.Contains((reached[^1].EventType, target)))
            {
                skipped++;
                continue;
            }

            var key = DateTime.SpecifyKind(cert.NotAfter.Date, DateTimeKind.Utc);
            var rows = reached
                .Where(s => !logged.Contains((s.EventType, target)))
                .Select(s => new NotificationLogEntity { EventType = s.EventType, TargetEntityId = target, NotificationDate = key, CreatedAtUtc = now })
                .ToList();
            _db.NotificationLogs.AddRange(rows);
            try
            {
                await _db.SaveChangesAsync(cancellationToken);
            }
            catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
            {
                // Another instance logged a step of this certificate first and sends it. Other
                // DbUpdateException variants propagate so the runner marks the tick failed.
                foreach (var row in rows)
                    _db.Entry(row).State = EntityState.Detached;
                skipped++;
                continue;
            }

            var step = reached[^1];
            var daysRemaining = (int)Math.Ceiling((cert.NotAfter - now).TotalDays);
            try
            {
                await _notifications.NotifyCertExpiryStageAsync(cert, step.Stage, now);

                var alert = step.Stage == CertExpiryStage.Alert;
                await _alerts.RaiseAlertAsync(
                    "CertificateExpiring",
                    alert ? AlertSeverity.Critical : AlertSeverity.Warning,
                    $"Certificate expiry {(alert ? "alert" : step.Stage == CertExpiryStage.Reminder ? "reminder" : "warning")}: expires in "
                        + $"{CertExpiryStage.TimeLeft(cert.NotAfter - now)}: Subject={cert.SubjectDN}, Serial={cert.SerialNumber}, "
                        + $"Issuer={cert.Issuer}, Expires={cert.NotAfter:yyyy-MM-dd HH:mm} UTC",
                    new
                    {
                        cert.SubjectDN,
                        cert.SerialNumber,
                        IssuingCA = cert.Issuer,
                        ExpiryDate = cert.NotAfter,
                        DaysRemaining = daysRemaining,
                        step.Stage,
                    },
                    cert.IssuerCertificateId);
                sent++;
            }
            catch (Exception ex)
            {
                // The step is logged, so it is not retried: a dependency that keeps failing must
                // not turn into a flood once it recovers.
                _logger.LogWarning(ex, "Failed to send the expiry {Stage} notification for cert {Serial}", step.Stage, cert.SerialNumber);
            }
        }

        _logger.LogInformation("Certificate expiry notifications: {Due} in their warning and not replaced, sent {Sent}, nothing new for {Skipped}, {Replaced} replaced",
            due.Count, sent, skipped, replacedCount);
        return sent;
    }

}
