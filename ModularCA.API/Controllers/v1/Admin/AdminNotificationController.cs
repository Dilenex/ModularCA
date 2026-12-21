using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using Serilog;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing notification preferences, sending test emails,
/// and testing webhook connectivity.
/// </summary>
[ApiController]
[Route("api/v1/admin/notifications")]
[Authorize(Policy = "SystemOperator")]
[NodeRole(ProcessRole.Control)]
public class AdminNotificationController(ModularCADbContext db, IEmailService emailService, IWebhookService webhookService, SystemConfig config) : ControllerBase
{
    /// <summary>
    /// Lists the e-mail notification preference of every event, by event type.
    /// </summary>
    /// <remarks>
    /// Each item has <c>id</c>, <c>eventType</c> (such as <c>CertExpiring</c>), <c>enabled</c>
    /// (whether e-mail is sent for the event), <c>recipients</c> (comma-separated addresses of its
    /// own; null or empty sends to the admin recipients) and <c>description</c>. An event nobody has
    /// set yet is listed as it is sent: enabled, with no recipients of its own, and an all-zero
    /// <c>id</c>.
    /// </remarks>
    [HttpGet]
    [ProducesResponseType(typeof(List<NotificationPreferenceView>), 200)]
    public async Task<IActionResult> GetPreferences()
    {
        var stored = await db.NotificationPreferences.AsNoTracking()
            .Select(p => new NotificationPreferenceView(p.Id, p.EventType, p.Enabled, p.Recipients, p.Description))
            .ToListAsync();
        var missing = NotificationEvents.All
            .Where(e => !stored.Any(p => string.Equals(p.EventType, e.EventType, StringComparison.Ordinal)))
            .Select(e => new NotificationPreferenceView(Guid.Empty, e.EventType, true, null, e.Description));
        return Ok(stored.Concat(missing).OrderBy(p => p.EventType, StringComparer.Ordinal).ToList());
    }

    /// <summary>
    /// The delivery settings the notification page shows to anyone who may open it: whether
    /// email is on, the SMTP server, TLS, sender and admin recipients; and whether webhooks are
    /// on, with the events each endpoint subscribes to. No credential, token, endpoint URL or
    /// signing secret is returned. The full configuration, alerting included, is
    /// <c>GET /api/v1/admin/config</c> (system admin).
    /// </summary>
    [HttpGet("delivery")]
    [ProducesResponseType(typeof(NotificationDelivery), 200)]
    public IActionResult GetDelivery() => Ok(new
    {
        Email = new
        {
            config.Email.Enabled,
            config.Email.SmtpHost,
            config.Email.SmtpPort,
            config.Email.UseTls,
            config.Email.FromAddress,
            config.Email.AdminRecipients,
        },
        Webhook = new
        {
            config.Webhook.Enabled,
            Endpoints = config.Webhook.Endpoints.Select(e => new { e.Events }).ToList(),
        },
    });

    /// <summary>
    /// Changes one event's e-mail notification preference.
    /// </summary>
    /// <remarks>
    /// <c>enabled</c> and <c>recipients</c> change only when sent. <c>recipients</c> is a
    /// comma-separated list whose entries must each be a mail address (400 otherwise); empty sends
    /// to the admin recipients, or, for a notice to one account (<c>PasswordReset</c>,
    /// <c>PasswordExpiring</c>), sends no copies. An event of the list that nobody has set yet
    /// starts from enabled; an event type that is neither stored nor known is 404. The answer is the
    /// preference as the list gives it.
    /// </remarks>
    /// <param name="eventType">The event, such as <c>CertExpiring</c>.</param>
    /// <param name="request">The fields to change.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{eventType}")]
    [ProducesResponseType(typeof(NotificationPreferenceView), 200)]
    public async Task<IActionResult> UpdatePreference(string eventType, [FromBody] UpdateNotificationRequest request)
    {
        var pref = await db.NotificationPreferences.FirstOrDefaultAsync(p => p.EventType == eventType);
        var listed = NotificationEvents.Find(eventType);
        if (pref == null && listed == null) return NotFound(new { error = $"Notification preference '{eventType}' not found" });

        if (ConfigInputRules.EmailListError(request.Recipients, "Recipients") is { } recipientsError)
            return BadRequest(new { error = recipientsError });

        if (pref == null)
        {
            pref = new ModularCA.Shared.Entities.NotificationPreferenceEntity { EventType = listed!.EventType, Enabled = true, Description = listed.Description };
            db.NotificationPreferences.Add(pref);
        }

        if (request.Enabled.HasValue) pref.Enabled = request.Enabled.Value;
        if (request.Recipients != null) pref.Recipients = request.Recipients;

        await db.SaveChangesAsync();
        return Ok(new NotificationPreferenceView(pref.Id, pref.EventType, pref.Enabled, pref.Recipients, pref.Description));
    }

    /// <summary>
    /// Sends a test email to the admin recipients through the configured SMTP settings. Answers
    /// 400 while email is off, has no SMTP server or has no admin recipient, when nothing would be
    /// sent; 500 with a generic message when sending fails, the cause going to the log only.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("test")]
    [ProducesResponseType(typeof(NotificationTestEmailResult), 200)]
    public async Task<IActionResult> SendTestEmail()
    {
        if (EmailService.TestRefusal(config.Email) is { } refusal)
            return BadRequest(new { error = refusal });
        try
        {
            await emailService.SendTestToAdminsAsync(
                "[ModularCA] Test Email",
                $"This is a test email from ModularCA.\nSent at: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC\n\nIf you received this, SMTP is configured correctly.");
            return Ok(new { message = "Test email sent to the admin recipients." });
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Failed to send test email");
            return StatusCode(500, new { error = "The test email could not be sent. The server log has the cause; check the SMTP settings and try again." });
        }
    }

    /// <summary>
    /// Sends a clearly-labeled test event (<c>TestWebhook</c>) to each configured webhook
    /// endpoint, or to the one at <paramref name="index"/> in the configured list, once and
    /// whatever events the endpoint subscribes to, and answers with each endpoint's result:
    /// its position, its host, whether it took the event, the status it answered with, and why
    /// not when it did not. A destination that a delivery would refuse (loopback, link-local or
    /// private) is reported and not sent to. 400 while webhooks are off or no endpoint is set,
    /// and for an index outside the list. No URL path, query or signing secret is returned.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("test-webhook")]
    [ProducesResponseType(typeof(NotificationWebhookTestResult), 200)]
    public async Task<IActionResult> TestWebhook([FromQuery] int? index = null)
    {
        var webhookConfig = config.Webhook;
        var endpoints = webhookConfig.Endpoints;
        if (!webhookConfig.Enabled || endpoints.Count == 0)
            return BadRequest(new { error = "Webhooks are not enabled or no endpoints are configured." });
        if (index is { } i && (i < 0 || i >= endpoints.Count))
            return BadRequest(new { error = $"There is no webhook endpoint at position {i}; the list has {endpoints.Count}." });

        var targets = index is { } only
            ? new[] { (Index: only, Endpoint: endpoints[only]) }
            : endpoints.Select((e, n) => (Index: n, Endpoint: e)).ToArray();
        var payload = new
        {
            test = true,
            message = "This is a test webhook from ModularCA. If you received this, webhook delivery is working correctly.",
            sentAt = DateTime.UtcNow.ToString("o"),
        };

        var results = new List<WebhookTestView>();
        foreach (var (n, endpoint) in targets)
        {
            var outcome = await webhookService.TestEndpointAsync(endpoint, "TestWebhook", payload, HttpContext?.RequestAborted ?? CancellationToken.None);
            results.Add(new WebhookTestView(n, Core.Services.WebhookService.SafeHost(endpoint.Url), outcome.Delivered, outcome.StatusCode, outcome.Problem));
        }
        var delivered = results.Count(r => r.Delivered);
        return Ok(new
        {
            message = delivered == results.Count
                ? $"The test event reached {delivered} of {results.Count} endpoint(s)."
                : $"The test event reached {delivered} of {results.Count} endpoint(s); each result says why.",
            endpointCount = endpoints.Count,
            results,
        });
    }
}

/// <summary>One endpoint's result in the answer of <c>POST /api/v1/admin/notifications/test-webhook</c>.</summary>
/// <param name="Index">The endpoint's position in the configured list, from 0.</param>
/// <param name="Host">The endpoint's host; the path and query are left out, as they can carry a token.</param>
/// <param name="Delivered">Whether the endpoint answered with a 2xx status.</param>
/// <param name="StatusCode">The status it answered with; null when nothing was sent or no answer came.</param>
/// <param name="Problem">Why it was not delivered; null when it was.</param>
public record WebhookTestView(int Index, string Host, bool Delivered, int? StatusCode, string? Problem);

/// <summary>Request body for updating a notification preference. Each field left null keeps its current value.</summary>
public class UpdateNotificationRequest
{
    /// <summary>Whether email is sent for this event type.</summary>
    public bool? Enabled { get; set; }
    /// <summary>Comma-separated addresses for this event; empty sends to the admin recipients instead.</summary>
    public string? Recipients { get; set; }
    // DaysBeforeExpiry was stored here and never read, and is gone since 0.4.4; a body that still
    // sends it is accepted and the field ignored.
}

/// <summary>One notification preference as the notification endpoints return it.</summary>
/// <param name="Id">Row id.</param>
/// <param name="EventType">The event, e.g. <c>CertExpiring</c>.</param>
/// <param name="Enabled">Whether email is sent for the event.</param>
/// <param name="Recipients">Comma-separated override recipients; null or empty sends to the admin recipients.</param>
/// <param name="Description">What the event is, for the console.</param>
public record NotificationPreferenceView(Guid Id, string EventType, bool Enabled, string? Recipients, string? Description);

/// <summary>
/// The notification delivery settings anyone who may open the notification page can read: the
/// email server and recipients, and the events each webhook endpoint subscribes to. No credential,
/// token, endpoint URL or signing secret is included.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Email">The email delivery settings.</param>
/// <param name="Webhook">The webhook delivery settings.</param>
public sealed record NotificationDelivery(NotificationDeliveryEmail Email, NotificationDeliveryWebhook Webhook);

/// <summary>The email delivery settings of the notification page.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Enabled">Whether email is sent.</param>
/// <param name="SmtpHost">The SMTP server.</param>
/// <param name="SmtpPort">The SMTP server's port.</param>
/// <param name="UseTls">Whether the connection to the SMTP server uses TLS.</param>
/// <param name="FromAddress">The sender address.</param>
/// <param name="AdminRecipients">The admin recipients, comma-separated.</param>
public sealed record NotificationDeliveryEmail(bool Enabled, string SmtpHost, int SmtpPort, bool UseTls, string FromAddress, string AdminRecipients);

/// <summary>The webhook delivery settings of the notification page.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Enabled">Whether webhooks are sent.</param>
/// <param name="Endpoints">Each configured endpoint, in order, with only the events it subscribes to.</param>
public sealed record NotificationDeliveryWebhook(bool Enabled, IReadOnlyList<NotificationDeliveryEndpoint> Endpoints);

/// <summary>One webhook endpoint of the notification page: the events it subscribes to, and nothing else.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Events">The event names it subscribes to; empty for every event.</param>
public sealed record NotificationDeliveryEndpoint(IReadOnlyList<string> Events);

/// <summary>The answer to sending a test email.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened.</param>
public sealed record NotificationTestEmailResult(string Message);

/// <summary>The answer to sending a test event to the webhook endpoints.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">How many endpoints the test event reached.</param>
/// <param name="EndpointCount">How many endpoints are configured.</param>
/// <param name="Results">Each tested endpoint's result.</param>
public sealed record NotificationWebhookTestResult(string Message, int EndpointCount, IReadOnlyList<WebhookTestView> Results);
