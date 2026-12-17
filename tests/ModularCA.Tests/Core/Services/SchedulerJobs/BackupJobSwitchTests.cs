using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>Backup creation and verification share a schedule; each is switched on and off by itself.</summary>
public class BackupJobSwitchTests
{
    [Theory]
    [InlineData(true, true, true, "BackupVerification", false, true, false)]
    [InlineData(true, true, true, "BackupCreation", false, false, true)]
    [InlineData(true, true, false, "BackupCreation", false, false, false)]
    [InlineData(false, true, true, "BackupCreation", true, true, false)]
    [InlineData(false, true, false, "BackupVerification", true, false, true)]
    [InlineData(true, true, false, "BackupVerification", true, true, true)]
    public async Task Switching_one_backup_job_leaves_the_other_as_it_ran(
        bool master, bool create, bool verify, string job, bool enabled, bool creates, bool verifies)
    {
        var config = new SystemConfig();
        config.Backup.Enabled = master;
        config.Backup.CreateOnSchedule = create;
        config.Backup.VerifyOnSchedule = verify;
        var registry = new SchedulerJobRegistry(new ServiceCollection().BuildServiceProvider(), NullLogger<SchedulerJobRegistry>.Instance, config);

        Assert.True(registry.SetEnabled(job, enabled));

        Assert.Equal(creates, await registry.GetEnabledAsync("BackupCreation"));
        Assert.Equal(verifies, await registry.GetEnabledAsync("BackupVerification"));
        Assert.Equal(creates || verifies, config.Backup.Enabled);
    }
}
