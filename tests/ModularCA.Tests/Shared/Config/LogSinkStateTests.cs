using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using Xunit;

namespace ModularCA.Tests.Shared.Config;

/// <summary>
/// <see cref="LogSinkState.Decide"/>, which startup uses to wire the syslog and Windows Event Log
/// sinks and the console reads to say whether anything is sent: a flag missing from the database
/// counts as on, syslog needs a host, and the Event Log needs Windows.
/// </summary>
public class LogSinkStateTests
{
    private static SyslogConfig Syslog(string host = "", string protocol = "UDP", int port = 514)
        => new() { Host = host, Protocol = protocol, Port = port };

    [Fact]
    public void A_flag_on_with_no_host_sends_nothing()
    {
        var state = LogSinkState.Decide(new Dictionary<string, bool>(), Syslog(), isWindows: false);

        Assert.True(state.Known);
        Assert.True(state.SyslogFlagEnabled);
        Assert.False(state.SyslogSending);
        Assert.Null(state.SyslogTarget);
    }

    [Theory]
    [InlineData("udp", "UDP")]
    [InlineData("TCP", "TCP")]
    [InlineData("", "UDP")]
    public void A_flag_on_with_a_host_sends_there(string protocol, string shown)
    {
        var state = LogSinkState.Decide(new Dictionary<string, bool>(), Syslog(" siem.example.com ", protocol, 6514), isWindows: false);

        Assert.True(state.SyslogSending);
        Assert.Equal($"siem.example.com:6514 ({shown})", state.SyslogTarget);
    }

    [Fact]
    public void A_flag_off_sends_nothing_even_with_a_host()
    {
        var flags = new Dictionary<string, bool> { [StartupFeatureFlags.Syslog] = false };

        var state = LogSinkState.Decide(flags, Syslog("siem.example.com"), isWindows: false);

        Assert.False(state.SyslogFlagEnabled);
        Assert.False(state.SyslogSending);
    }

    [Theory]
    [InlineData(true, true, true)]
    [InlineData(true, false, false)]
    [InlineData(false, true, false)]
    public void The_event_log_is_written_only_on_windows_with_the_flag_on(bool flag, bool windows, bool writing)
    {
        var flags = new Dictionary<string, bool> { [StartupFeatureFlags.EventLog] = flag };

        var state = LogSinkState.Decide(flags, Syslog(), windows);

        Assert.Equal(flag, state.EventLogFlagEnabled);
        Assert.Equal(windows, state.EventLogSupported);
        Assert.Equal(writing, state.EventLogWriting);
    }

    [Fact]
    public void Metrics_serve_unless_the_flag_is_off()
    {
        Assert.True(LogSinkState.Decide(new Dictionary<string, bool>(), Syslog(), false).MetricsServing);
        Assert.False(LogSinkState.Decide(new Dictionary<string, bool> { [StartupFeatureFlags.Metrics] = false }, Syslog(), false).MetricsServing);
    }

    [Fact]
    public void Set_copies_every_value()
    {
        var decided = LogSinkState.Decide(new Dictionary<string, bool> { [StartupFeatureFlags.Metrics] = false }, Syslog("10.0.0.5"), true);
        var registered = new LogSinkState();

        registered.Set(decided);

        Assert.Equivalent(decided, registered, strict: true);
    }
}
