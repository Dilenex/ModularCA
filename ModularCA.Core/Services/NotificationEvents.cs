namespace ModularCA.Core.Services;

/// <summary>
/// The events the notification page lists, each with a stored preference row: its e-mail
/// switch and override recipients. The bootstrap seeds a row for each; an instance set up before
/// an event was listed has no row for it, and the preference endpoints show it with its default
/// (<see cref="NotificationEvent.DefaultEnabled"/>, what <see cref="NotificationService"/> does
/// with no row) and store a row at its first change. Security alerts are sent as
/// <c>SecurityAlert:&lt;type&gt;</c> and share the one <see cref="SecurityAlert"/> preference
/// (<see cref="PreferenceKey"/>).
/// </summary>
public static class NotificationEvents
{
    /// <summary>The preference every <c>SecurityAlert:&lt;type&gt;</c> event is sent under.</summary>
    public const string SecurityAlert = "SecurityAlert";

    /// <summary>The event of a scheduled CRL generation that failed.</summary>
    public const string CrlGenerationFailed = "CrlGenerationFailed";

    /// <summary>The event of an administrator resetting an account's password.</summary>
    public const string PasswordReset = "PasswordReset";

    /// <summary>The event of an account's local password nearing its expiry.</summary>
    public const string PasswordExpiring = "PasswordExpiring";

    /// <summary>Every listed event, in the order the bootstrap seeds them.</summary>
    public static IReadOnlyList<NotificationEvent> All { get; } =
    [
        new("CertExpiring", "Certificate approaching expiry", true),
        new("CertRevoked", "Certificate revoked", true),
        new("CertIssued", "New certificate issued", false),
        new("AccountLocked", "User account locked out", true),
        new("PasswordReset", "User password reset by an administrator", true),
        new("PasswordExpiring", "User password approaching expiry", true),
        new("CrlGenerationFailed", "Scheduled CRL generation failed", true),
        new("TlsCertRenewed", "Web TLS certificate renewed", true),
        new("TlsRenewalFailed", "Web TLS certificate renewal failed", true),
        new("CsrPendingApproval", "Certificate request waiting for approval", true),
        new("BulkReissueFinished", "Bulk reissue finished", true),
        new("SshCaKeyReviewDue", "SSH CA key due for review", true),
        new("SecurityAlert", "Security alerts, of every type", true),
    ];

    /// <summary>The listed event named <paramref name="eventType"/> (exact case), or null.</summary>
    public static NotificationEvent? Find(string? eventType) =>
        All.FirstOrDefault(e => string.Equals(e.EventType, eventType, StringComparison.Ordinal));

    /// <summary>
    /// The preference row an event is sent under: the part before the first <c>:</c> of a typed
    /// event (<c>SecurityAlert:BackupStale</c> is sent under <c>SecurityAlert</c>), else the event itself.
    /// </summary>
    public static string PreferenceKey(string eventType)
    {
        ArgumentNullException.ThrowIfNull(eventType);
        var colon = eventType.IndexOf(':');
        return colon > 0 ? eventType[..colon] : eventType;
    }
}

/// <summary>One event the notification page lists.</summary>
/// <param name="EventType">The name it is sent and stored under.</param>
/// <param name="Description">What it is, for the console.</param>
/// <param name="DefaultEnabled">Whether its e-mail is on when the bootstrap seeds it; with no row at all it is sent.</param>
public sealed record NotificationEvent(string EventType, string Description, bool DefaultEnabled);
