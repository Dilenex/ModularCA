using ModularCA.Shared.Utils;

namespace ModularCA.Shared.Models.Config;

/// <summary>
/// What this node's syslog and Windows Event Log sinks and its metrics endpoint do since it
/// started. They are wired once, from the startup feature flags (<see cref="StartupFeatureFlags"/>)
/// and the settings then in force, so a change to either shows here only after the next start.
/// Returned in <c>GET /api/v1/admin/config</c> as <c>logSinks</c>, so the console can say whether
/// anything is sent rather than only whether a flag is on.
/// </summary>
public sealed class LogSinkState
{
    /// <summary>False until the node has decided its sinks, which it does when its host is built.</summary>
    public bool Known { get; set; }

    /// <summary>The <c>Syslog.Enabled</c> flag as it was read at startup.</summary>
    public bool SyslogFlagEnabled { get; set; }

    /// <summary>Whether records are forwarded to a syslog relay: the flag was on and a host was set.</summary>
    public bool SyslogSending { get; set; }

    /// <summary>Where records go while <see cref="SyslogSending"/>, as <c>host:port (UDP)</c>; otherwise null.</summary>
    public string? SyslogTarget { get; set; }

    /// <summary>The <c>EventLog.Enabled</c> flag as it was read at startup.</summary>
    public bool EventLogFlagEnabled { get; set; }

    /// <summary>Whether this node runs on Windows, the only system with a Windows Event Log.</summary>
    public bool EventLogSupported { get; set; }

    /// <summary>Whether records are written to the Windows Event Log: the flag was on and the node runs on Windows.</summary>
    public bool EventLogWriting { get; set; }

    /// <summary>The <c>Metrics.Enabled</c> flag as it was read at startup; the endpoint answers 503 while it is off.</summary>
    public bool MetricsServing { get; set; }

    /// <summary>
    /// Decides the sinks as startup wires them: a flag missing from <paramref name="flags"/> counts
    /// as on, syslog needs a host, and the Event Log needs Windows.
    /// </summary>
    /// <param name="flags">The startup feature flags by name, as read from the database.</param>
    /// <param name="syslog">The syslog settings in force at startup.</param>
    /// <param name="isWindows">Whether the node runs on Windows.</param>
    public static LogSinkState Decide(IReadOnlyDictionary<string, bool> flags, SyslogConfig syslog, bool isWindows)
    {
        var syslogFlag = flags.GetValueOrDefault(StartupFeatureFlags.Syslog, true);
        var eventLogFlag = flags.GetValueOrDefault(StartupFeatureFlags.EventLog, true);
        var sending = syslogFlag && !string.IsNullOrWhiteSpace(syslog.Host);
        return new LogSinkState
        {
            Known = true,
            SyslogFlagEnabled = syslogFlag,
            SyslogSending = sending,
            SyslogTarget = sending
                ? $"{syslog.Host.Trim()}:{syslog.Port} ({(string.Equals(syslog.Protocol, "TCP", StringComparison.OrdinalIgnoreCase) ? "TCP" : "UDP")})"
                : null,
            EventLogFlagEnabled = eventLogFlag,
            EventLogSupported = isWindows,
            EventLogWriting = eventLogFlag && isWindows,
            MetricsServing = flags.GetValueOrDefault(StartupFeatureFlags.Metrics, true),
        };
    }

    /// <summary>Copies a decision into this instance, the one registered for the node.</summary>
    /// <param name="other">The decision to copy.</param>
    public void Set(LogSinkState other)
    {
        Known = other.Known;
        SyslogFlagEnabled = other.SyslogFlagEnabled;
        SyslogSending = other.SyslogSending;
        SyslogTarget = other.SyslogTarget;
        EventLogFlagEnabled = other.EventLogFlagEnabled;
        EventLogSupported = other.EventLogSupported;
        EventLogWriting = other.EventLogWriting;
        MetricsServing = other.MetricsServing;
    }
}
