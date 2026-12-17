using ModularCA.Shared.Entities;

namespace ModularCA.Shared.Utils;

/// <summary>
/// The feature flags read once, when the node starts, before dependency injection exists: the
/// syslog and Windows Event Log sinks and the Prometheus metrics endpoint. A change to one takes
/// effect at the node's next start, so each row carries
/// <see cref="FeatureFlagEntity.RequiresRestart"/>. Both bootstrap paths (the setup wizard and the
/// command line) seed them from <see cref="Seeds"/>, and the migration
/// <c>RestartFlagsAndAccessRuleWording</c> marks the rows of instances set up before.
/// </summary>
public static class StartupFeatureFlags
{
    /// <summary>Syslog (RFC 5424) forwarding.</summary>
    public const string Syslog = "Syslog.Enabled";

    /// <summary>The Windows Event Log sink; nothing is written on another operating system.</summary>
    public const string EventLog = "EventLog.Enabled";

    /// <summary>The Prometheus metrics endpoint.</summary>
    public const string Metrics = "Metrics.Enabled";

    /// <summary>Every flag read at startup, in the order the startup query names them.</summary>
    public static IReadOnlyList<string> Names { get; } = [Syslog, EventLog, Metrics];

    /// <summary>
    /// New rows for the three flags, each on and marked <see cref="FeatureFlagEntity.RequiresRestart"/>,
    /// as a fresh install seeds them.
    /// </summary>
    public static List<FeatureFlagEntity> Seeds() =>
    [
        new() { Name = Syslog, Enabled = true, Description = "Enable syslog (RFC 5424) log forwarding", RequiresRestart = true },
        new() { Name = EventLog, Enabled = true, Description = "Enable Windows Event Log sink (Windows only)", RequiresRestart = true },
        new() { Name = Metrics, Enabled = true, Description = "Enable Prometheus metrics endpoint at /metrics", RequiresRestart = true },
    ];
}
