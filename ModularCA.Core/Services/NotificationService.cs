using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services;

/// <summary>
/// Sends notifications for certificate lifecycle events such as expiration, revocation, and issuance.
/// </summary>
public interface INotificationService
{
    Task NotifyCertExpiringAsync(CertificateEntity cert, int daysRemaining);

    /// <summary>
    /// Sends the <c>CertExpiring</c> notification for one step of a certificate's expiry warning:
    /// its soft warning starting, a reminder inside the window, or its alert starting.
    /// </summary>
    /// <param name="cert">The certificate.</param>
    /// <param name="stage"><see cref="CertExpiryStage.Warning"/>, <see cref="CertExpiryStage.Reminder"/> or <see cref="CertExpiryStage.Alert"/>.</param>
    /// <param name="now">The time the notification is sent, against which the time left is told.</param>
    Task NotifyCertExpiryStageAsync(CertificateEntity cert, string stage, DateTime now);

    Task NotifyCertRevokedAsync(string subjectDN, string serial, string reason);
    Task NotifyCertIssuedAsync(string subjectDN, string serial, string protocol);
    Task NotifyAccountLockedAsync(string username, string reason);

    /// <summary>
    /// Tells an account that an administrator reset its password (<c>PasswordReset</c>): by e-mail
    /// to the account's own address and to the event's override recipients, never to the default
    /// admin recipients, and to the webhook endpoints that take the event. The notice carries
    /// neither the password nor a link, so it signs nobody in, and it goes only where the account
    /// and its administrators already know it exists.
    /// </summary>
    /// <param name="username">The account.</param>
    /// <param name="email">The account's address; empty sends no e-mail to the account.</param>
    Task NotifyPasswordResetAsync(string username, string email);

    /// <summary>
    /// Tells an account that its local password expires soon (<c>PasswordExpiring</c>): by
    /// e-mail to the account's own address and to the event's override recipients, never to the
    /// default admin recipients, and to the webhook endpoints that take the event.
    /// </summary>
    /// <param name="username">The account.</param>
    /// <param name="email">The account's address; empty sends no e-mail to the account.</param>
    /// <param name="expiresAtUtc">When the password expires.</param>
    /// <param name="nowUtc">The time the notice is sent, against which the time left is told.</param>
    Task NotifyPasswordExpiringAsync(string username, string email, DateTime expiresAtUtc, DateTime nowUtc);

    /// <summary>
    /// Tells administrators that a scheduled CRL generation failed (<c>CrlGenerationFailed</c>),
    /// with the CA and the error, by the event's e-mail recipients and webhooks.
    /// </summary>
    /// <param name="caName">The CA whose CRL was not generated.</param>
    /// <param name="error">What failed.</param>
    Task NotifyCrlGenerationFailedAsync(string caName, string error);
    Task NotifyTlsCertRenewedAsync(string newSerial, DateTime newExpiry);

    /// <summary>
    /// Sends a generic notification to administrators for a given event type.
    /// </summary>
    /// <param name="eventType">A short identifier for the event (e.g. "TlsRenewalFailed").</param>
    /// <param name="message">A human-readable description of the event.</param>
    Task NotifyAsync(string eventType, string message);

    /// <summary>
    /// Notifies administrators that a certificate signing request requires manual approval.
    /// </summary>
    /// <param name="subject">The subject distinguished name from the CSR.</param>
    /// <param name="protocol">The enrollment protocol that received the request (e.g. EST, CMP, SCEP).</param>
    Task NotifyCsrPendingApprovalAsync(string subject, string protocol);

    /// <summary>
    /// Tells the account that holds a certificate that an administrator replaced it, by one
    /// e-mail to that account's address: the old and the new serial, the CA that issued the
    /// replacement, and that it is downloaded from the console. Nothing is sent to
    /// administrators and no webhook is posted, so reissuing many certificates sends each holder
    /// one message and nobody else any. The default sends nothing.
    /// </summary>
    /// <param name="holderEmail">The holder's address.</param>
    /// <param name="subjectDN">The certificate's subject.</param>
    /// <param name="replacedSerial">The serial of the certificate that was replaced.</param>
    /// <param name="newSerial">The serial of its replacement.</param>
    /// <param name="issuingCaName">The CA that issued the replacement.</param>
    /// <param name="replacedRevoked">Whether the replaced certificate was revoked.</param>
    Task NotifyHolderCertReissuedAsync(string holderEmail, string subjectDN, string replacedSerial, string newSerial, string issuingCaName, bool replacedRevoked)
        => Task.CompletedTask;

    /// <summary>
    /// Tells administrators that revoking a certificate flagged for review the live certificates
    /// renewed from it, and for a compromise of its key those over the key, under the
    /// <c>CertRevoked</c> event. It goes to the recipients of that event, which are told of every
    /// revocation of the instance and so already know the revoked certificate's serial from the
    /// revocation notice. The default sends nothing.
    /// </summary>
    /// <param name="revokedSerial">The serial of the certificate revoked.</param>
    /// <param name="reason">Its revocation reason.</param>
    /// <param name="flaggedSerials">The serials flagged, at most the first fifty of them.</param>
    /// <param name="flaggedCount">How many were flagged in all.</param>
    Task NotifyRenewalsFlaggedAsync(string revokedSerial, string reason, IReadOnlyList<string> flaggedSerials, int flaggedCount)
        => Task.CompletedTask;

    /// <summary>
    /// Whether a notice of <paramref name="eventType"/> sent to administrators goes anywhere:
    /// e-mail can send (<see cref="EmailService.CanSend"/>) and the event's preference is not turned off, or a
    /// webhook endpoint subscribes to the event. A job that records a notice as sent asks this
    /// first, so a notice that would reach nobody is not recorded and is sent once a channel is
    /// set up. It says nothing about whether a delivery succeeds.
    /// </summary>
    /// <param name="eventType">The event type, as passed to the notification methods (e.g. "CertExpiring").</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    Task<bool> TakesEventAsync(string eventType, CancellationToken cancellationToken = default);
}

public class NotificationService : INotificationService
{
    private readonly ModularCADbContext _db;
    private readonly IEmailService _email;
    private readonly SystemConfig _config;
    private readonly ILogger<NotificationService> _logger;
    private readonly IWebhookService? _webhookService;

    /// <summary>
    /// Initializes a new instance of the <see cref="NotificationService"/> class.
    /// </summary>
    /// <param name="db">Database context for reading notification preferences.</param>
    /// <param name="email">Email delivery service.</param>
    /// <param name="config">System configuration.</param>
    /// <param name="logger">Logger instance.</param>
    /// <param name="webhookService">Optional webhook service for dispatching event notifications.</param>
    public NotificationService(ModularCADbContext db, IEmailService email, SystemConfig config, ILogger<NotificationService> logger, IWebhookService? webhookService = null)
    {
        _db = db;
        _email = email;
        _config = config;
        _logger = logger;
        _webhookService = webhookService;
    }

    public Task NotifyCertExpiringAsync(CertificateEntity cert, int daysRemaining) =>
        SendNotification("CertExpiring", null,
            $"[ModularCA] Certificate Expiring in {daysRemaining} Days",
            $"""
            ModularCA Notification
            ======================

            Event: Certificate Expiring
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            Certificate Details:
              Serial: {cert.SerialNumber}
              Subject: {cert.SubjectDN}
              Expires: {cert.NotAfter:yyyy-MM-dd HH:mm} UTC
              Days Remaining: {daysRemaining}

            Action Required:
              Renew the certificate before expiration.
            """);

    /// <inheritdoc />
    public Task NotifyCertExpiryStageAsync(CertificateEntity cert, string stage, DateTime now)
    {
        var left = CertExpiryStage.TimeLeft(cert.NotAfter - now);
        var (subject, headline, action) = stage switch
        {
            CertExpiryStage.Alert => ($"[ModularCA] Certificate expiry alert: expires in {left}", "Certificate Expiry Alert",
                "Renew or replace the certificate now; little of its lifetime is left."),
            CertExpiryStage.Reminder => ($"[ModularCA] Reminder: certificate expires in {left}", "Certificate Expiry Reminder",
                "Renew the certificate before it expires."),
            _ => ($"[ModularCA] Certificate expiry warning: expires in {left}", "Certificate Expiry Warning",
                "Renew the certificate before it expires."),
        };
        return SendNotification("CertExpiring", null, subject,
            $"""
            ModularCA Notification
            ======================

            Event: {headline}
            Time: {now:yyyy-MM-dd HH:mm} UTC

            Certificate Details:
              Serial: {cert.SerialNumber}
              Subject: {cert.SubjectDN}
              Expires: {cert.NotAfter:yyyy-MM-dd HH:mm} UTC
              Time Left: {left}

            Action Required:
              {action}
              Dismissing the expiry warning, or retiring the certificate, in the console stops these messages.
            """);
    }

    public Task NotifyCertRevokedAsync(string subjectDN, string serial, string reason) =>
        SendNotification("CertRevoked", null,
            $"[ModularCA] Certificate Revoked: {subjectDN}",
            $"""
            ModularCA Notification
            ======================

            Event: Certificate Revoked
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            Certificate Details:
              Serial: {serial}
              Subject: {subjectDN}
              Reason: {reason}
            """);

    /// <inheritdoc />
    public Task NotifyRenewalsFlaggedAsync(string revokedSerial, string reason, IReadOnlyList<string> flaggedSerials, int flaggedCount)
    {
        var listed = string.Join(Environment.NewLine, flaggedSerials.Take(50).Select(s => $"  {s}"));
        var more = flaggedCount > flaggedSerials.Count ? $"{Environment.NewLine}  and {flaggedCount - flaggedSerials.Count} more" : "";
        return SendNotification("CertRevoked", null,
            $"[ModularCA] {flaggedCount} certificate(s) flagged for review",
            $"""
            ModularCA Notification
            ======================

            Event: Certificates Flagged for Review
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            Revoked Certificate:
              Serial: {revokedSerial}
              Reason: {reason}

            Certificates renewed from it, or over its key when the key was compromised,
            still valid and now flagged:
            {listed}{more}

            Action Required:
              Review each flagged certificate in the console: revoke it, or clear the flag with a reason.
            """);
    }

    public Task NotifyCertIssuedAsync(string subjectDN, string serial, string protocol) =>
        SendNotification("CertIssued", null,
            $"[ModularCA] Certificate Issued: {subjectDN}",
            $"""
            ModularCA Notification
            ======================

            Event: Certificate Issued
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            Certificate Details:
              Serial: {serial}
              Subject: {subjectDN}
              Protocol: {protocol}
            """);

    public Task NotifyAccountLockedAsync(string username, string reason) =>
        SendNotification("AccountLocked", null,
            $"[ModularCA] Account Locked: {username}",
            $"""
            ModularCA Security Alert
            ========================

            Event: Account Locked
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            Account: {username}
            Reason: {reason}

            Action Required:
              Review the account and unlock if appropriate.
            """);

    /// <inheritdoc />
    public Task NotifyPasswordResetAsync(string username, string email) =>
        SendNotification(NotificationEvents.PasswordReset, email,
            "[ModularCA] Your password was reset",
            $"""
            ModularCA Notification
            ======================

            Event: Password Reset
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            An administrator reset the password of the account {username}.
            Your administrator gives you the temporary password; you choose a new one at your next sign-in.

            If you did not expect this, tell your administrator.
            """, accountEvent: true);

    /// <inheritdoc />
    public Task NotifyPasswordExpiringAsync(string username, string email, DateTime expiresAtUtc, DateTime nowUtc)
    {
        var left = CertExpiryStage.TimeLeft(expiresAtUtc - nowUtc);
        return SendNotification(NotificationEvents.PasswordExpiring, email,
            $"[ModularCA] Your password expires in {left}",
            $"""
            ModularCA Notification
            ======================

            Event: Password Expiring
            Time: {nowUtc:yyyy-MM-dd HH:mm} UTC

            The password of the account {username} expires on {expiresAtUtc:yyyy-MM-dd HH:mm} UTC, in {left}.

            Action Required:
              Sign in to the console and change the password before then.
              Once it has expired, signing in asks for a new one first.
            """, accountEvent: true);
    }

    /// <inheritdoc />
    public Task NotifyCrlGenerationFailedAsync(string caName, string error) =>
        SendNotification(NotificationEvents.CrlGenerationFailed, null,
            $"[ModularCA] CRL Generation Failed: {caName}",
            $"""
            ModularCA Operational Alert
            ===========================

            Event: CRL Generation Failed
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            CA: {caName}
            Error: {error}

            Action Required:
              Investigate and resolve the CRL generation issue.
            """);

    public Task NotifyAsync(string eventType, string message) =>
        SendNotification(eventType, null,
            $"[ModularCA] {eventType}",
            $"""
            ModularCA Notification
            ======================

            Event: {eventType}
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            {message}
            """);

    public Task NotifyCsrPendingApprovalAsync(string subject, string protocol) =>
        SendNotification("CsrPendingApproval", null,
            $"[ModularCA] CSR Pending Approval: {subject}",
            $"""
            ModularCA Notification
            ======================

            Event: Certificate Request Pending Approval
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            Request Details:
              Subject: {subject}
              Protocol: {protocol}

            Action Required:
              Review and approve or deny the certificate request in the admin portal.
            """);

    public Task NotifyTlsCertRenewedAsync(string newSerial, DateTime newExpiry) =>
        SendNotification("TlsCertRenewed", null,
            "[ModularCA] API TLS Certificate Renewed",
            $"""
            ModularCA Notification
            ======================

            Event: API TLS Certificate Renewed
            Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

            New Certificate:
              Serial: {newSerial}
              Expires: {newExpiry:yyyy-MM-dd HH:mm} UTC
            """);

    /// <inheritdoc />
    public async Task NotifyHolderCertReissuedAsync(string holderEmail, string subjectDN, string replacedSerial, string newSerial, string issuingCaName, bool replacedRevoked)
    {
        if (!_config.Email.Enabled || string.IsNullOrWhiteSpace(holderEmail))
            return;
        try
        {
            await _email.SendAsync(holderEmail, $"[ModularCA] Your certificate was replaced: {subjectDN}",
                $"""
                ModularCA Notification
                ======================

                Event: Certificate Replaced
                Time: {DateTime.UtcNow:yyyy-MM-dd HH:mm} UTC

                An administrator reissued a certificate you hold. The replacement certifies the
                same key, so the private key you already have goes with it.

                Certificate Details:
                  Subject: {subjectDN}
                  Replaced Serial: {replacedSerial}
                  New Serial: {newSerial}
                  Issued By: {issuingCaName}

                Action Required:
                  Sign in to the console, download the new certificate and its chain, and install
                  them where the replaced certificate is used.
                  {(replacedRevoked ? "The replaced certificate has been revoked." : "The replaced certificate stays valid until it expires.")}
                """);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Failed to send the reissue notification for certificate {Serial}", newSerial);
        }
    }

    /// <inheritdoc />
    public async Task<bool> TakesEventAsync(string eventType, CancellationToken cancellationToken = default)
    {
        if (EmailService.CanSend(_config.Email))
        {
            var pref = await PreferenceAsync(eventType, cancellationToken);
            if (pref == null || pref.Enabled)
                return true;
        }
        return _webhookService?.TakesEvent(eventType) == true;
    }

    /// <summary>
    /// The stored e-mail preference <paramref name="eventType"/> is sent under
    /// (<see cref="NotificationEvents.PreferenceKey"/>), or null when none is stored (e-mail goes to administrators).
    /// </summary>
    private Task<NotificationPreferenceEntity?> PreferenceAsync(string eventType, CancellationToken cancellationToken = default)
    {
        var key = NotificationEvents.PreferenceKey(eventType);
        return _db.NotificationPreferences.AsNoTracking().FirstOrDefaultAsync(p => p.EventType == key, cancellationToken);
    }

    /// <summary>The addresses of a preference's override recipients; empty when it has none.</summary>
    private static string[] OverrideRecipients(NotificationPreferenceEntity? pref) =>
        string.IsNullOrWhiteSpace(pref?.Recipients)
            ? []
            : pref.Recipients.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    /// <summary>
    /// Sends one notice: by e-mail when e-mail is enabled and the event's preference is not
    /// turned off, and to every webhook endpoint that subscribes to the event. An administrators'
    /// notice goes to <paramref name="directRecipient"/>, else the preference's recipients, else
    /// the admin recipients. An <paramref name="accountEvent"/> (a notice to one account) goes to
    /// the account's address <paramref name="directRecipient"/> and to the preference's
    /// recipients as copies, and never to the default admin recipients.
    /// </summary>
    private async Task SendNotification(string eventType, string? directRecipient, string subject, string body, bool accountEvent = false)
    {
        // Dispatch email notification
        if (_config.Email.Enabled)
        {
            try
            {
                var pref = await PreferenceAsync(eventType);

                if (pref == null || pref.Enabled)
                {
                    if (accountEvent)
                    {
                        if (!string.IsNullOrWhiteSpace(directRecipient))
                            await _email.SendAsync(directRecipient, subject, body);
                        var copies = OverrideRecipients(pref)
                            .Where(r => !string.Equals(r, directRecipient?.Trim(), StringComparison.OrdinalIgnoreCase))
                            .ToArray();
                        if (copies.Length > 0)
                            await _email.SendAsync(copies, subject, body);
                    }
                    else if (!string.IsNullOrWhiteSpace(directRecipient))
                    {
                        await _email.SendAsync(directRecipient, subject, body);
                    }
                    else if (OverrideRecipients(pref) is { Length: > 0 } recipients)
                    {
                        await _email.SendAsync(recipients, subject, body);
                    }
                    else
                    {
                        await _email.SendToAdminsAsync(subject, body);
                    }
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Failed to send notification for event {EventType}", eventType);
            }
        }

        // Dispatch webhook notification (fire-and-forget, failures are logged internally)
        if (_webhookService != null)
        {
            _ = _webhookService.PostEventAsync(eventType, new { subject, body });
        }
    }
}
