namespace ModularCA.Shared.Models.Config;

/// <summary>
/// Request body for <c>PUT /api/v1/admin/config/syslog</c>: where syslog forwarding sends the
/// log. Every member is nullable and <c>null</c> means "not sent, leave it alone". The
/// <c>Syslog.Enabled</c> feature flag turns forwarding on and off; both are read when the node
/// starts.
/// </summary>
public class SyslogUpdateRequest
{
    /// <summary>The syslog relay's host name or IP address; an empty string clears it, and then nothing is sent.</summary>
    public string? Host { get; set; }

    /// <summary>The relay's port, 1 to 65535.</summary>
    public int? Port { get; set; }

    /// <summary>The transport, <c>UDP</c> or <c>TCP</c>.</summary>
    public string? Protocol { get; set; }

    /// <summary>The APP-NAME of each record: 1 to 48 printable ASCII characters, no spaces.</summary>
    public string? AppName { get; set; }

    /// <summary>The facility, one of <see cref="SyslogFacilities"/>.</summary>
    public string? Facility { get; set; }

    /// <summary>The facility names the syslog sink accepts, as the console offers them.</summary>
    public static IReadOnlyList<string> SyslogFacilities { get; } =
    [
        "Kernel", "User", "Mail", "Daemons", "Auth", "Syslog", "LPR", "News", "UUCP", "Cron", "Auth2", "FTP", "NTP",
        "LogAudit", "LogAlert", "Cron2", "Local0", "Local1", "Local2", "Local3", "Local4", "Local5", "Local6", "Local7",
    ];
}
