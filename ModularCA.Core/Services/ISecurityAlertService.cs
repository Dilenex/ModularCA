namespace ModularCA.Core.Services;

/// <summary>
/// Dispatches real-time security alerts for high-risk operations via email and webhooks.
/// Respects severity thresholds and cooldown periods to prevent alert fatigue.
/// </summary>
public interface ISecurityAlertService
{
    /// <summary>
    /// Raises a security alert if the event severity meets the configured threshold
    /// and the cooldown period has elapsed for this event type, counted for each CA apart when
    /// <paramref name="caId"/> is given, so an alert about one CA never holds back another CA's.
    /// </summary>
    /// <param name="eventType">The type of security event (e.g., "CaRevoked", "PrivateKeyExported").</param>
    /// <param name="severity">The severity level from <see cref="ModularCA.Shared.Enums.AlertSeverity"/>.</param>
    /// <param name="message">Human-readable alert message.</param>
    /// <param name="details">Optional structured details about the event.</param>
    /// <param name="caId">
    /// The CA the alert is about, or null when it is about none or several. A caller that has only a
    /// certificate at hand gives its issuing CA certificate's id; one event type always uses one kind of id.
    /// </param>
    Task RaiseAlertAsync(string eventType, string severity, string message, object? details = null, Guid? caId = null);
}
