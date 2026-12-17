using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Core.Services;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>The cooldown of security alerts is counted per event type, and per CA for an alert about one.</summary>
public class SecurityAlertCooldownTests
{
    private readonly List<string> _sent = [];

    private sealed class Recorder(List<string> sent) : NoopNotificationService
    {
        public override Task NotifyAsync(string eventType, string message)
        {
            sent.Add(message);
            return Task.CompletedTask;
        }
    }

    private SecurityAlertService Service()
    {
        var config = new SystemConfig();
        config.Alert.Enabled = true;
        config.Alert.MinimumSeverity = AlertSeverity.Info;
        config.Alert.CooldownMinutes = 5;
        return new SecurityAlertService(new Recorder(_sent),
            new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions())), config, NullLogger<SecurityAlertService>.Instance);
    }

    [Fact]
    public async Task Two_cas_about_to_expire_are_both_reported_and_neither_twice()
    {
        var alerts = Service();
        Guid first = Guid.NewGuid(), second = Guid.NewGuid();

        await alerts.RaiseAlertAsync("CaCertificateExpiring", AlertSeverity.Warning, "first", caId: first);
        await alerts.RaiseAlertAsync("CaCertificateExpiring", AlertSeverity.Warning, "second", caId: second);
        await alerts.RaiseAlertAsync("CaCertificateExpiring", AlertSeverity.Warning, "first again", caId: first);

        Assert.Equal(["[Warning] first", "[Warning] second"], _sent);
    }

    [Fact]
    public async Task An_alert_about_no_ca_keeps_one_cooldown_for_its_type()
    {
        var alerts = Service();

        await alerts.RaiseAlertAsync("BackupFailed", AlertSeverity.Critical, "one");
        await alerts.RaiseAlertAsync("BackupFailed", AlertSeverity.Critical, "two");
        await alerts.RaiseAlertAsync("BackupRestored", AlertSeverity.Critical, "three");

        Assert.Equal(["[Critical] one", "[Critical] three"], _sent);
    }
}
