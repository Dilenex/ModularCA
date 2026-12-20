using System.Reflection;
using System.Runtime.CompilerServices;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Core.Services.SchedulerJobs;

/// <summary>
/// The expired-certificate count (<c>CertExpire</c>) has its own switch. It was switched by the
/// certificate policy's <c>Enabled</c>, so turning the job off in the scheduler turned off the
/// policy enforced at issuance (minimum RSA size, required SANs, forbidden algorithms, sunset
/// rules), and turning the policy off stopped the count.
/// </summary>
public class CertExpireJobSwitchTests
{
    private static SchedulerJobRegistry Registry(SystemConfig config)
        => new(new ServiceCollection().BuildServiceProvider(), NullLogger<SchedulerJobRegistry>.Instance, config);

    /// <summary>The job's cron as the scheduler reads it: empty means the job does not run.</summary>
    private static string CronOf(SystemConfig config)
    {
        var job = (CertExpireJob)RuntimeHelpers.GetUninitializedObject(typeof(CertExpireJob));
        typeof(CertExpireJob).GetField("_config", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(job, config);
        return (string)typeof(CertExpireJob).GetProperty("CronExpression", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(job)!;
    }

    [Fact]
    public async Task Switching_the_job_off_leaves_the_certificate_policy_enforced()
    {
        var config = new SystemConfig();
        var registry = Registry(config);

        Assert.True(registry.SetEnabled("CertExpire", false));

        Assert.True(config.CertPolicy.Enabled);
        Assert.False(config.CertPolicy.ExpireCheckEnabled);
        Assert.False(await registry.GetEnabledAsync("CertExpire"));
        Assert.Equal(string.Empty, CronOf(config));

        Assert.True(registry.SetEnabled("CertExpire", true));
        Assert.True(config.CertPolicy.ExpireCheckEnabled);
        Assert.Equal(config.CertPolicy.ExpireCheckSchedule, CronOf(config));
    }

    [Fact]
    public async Task Turning_the_certificate_policy_off_leaves_the_job_running()
    {
        var config = new SystemConfig();
        config.CertPolicy.Enabled = false;

        Assert.True(await Registry(config).GetEnabledAsync("CertExpire"));
        Assert.Equal("0 1 * * *", CronOf(config));
    }

    /// <summary>
    /// The count writes <c>ExpiredCertificatesCounted</c>: it revokes nothing, and the row said
    /// <c>ExpiredCertificatesRevoked</c> before 0.5.0.
    /// </summary>
    [Fact]
    public async Task The_count_is_audited_as_counted_and_revokes_nothing()
    {
        var db = ModularCA.Tests.TestUtils.InMemoryDbContextFactory.Create();
        db.Certificates.Add(new ModularCA.Shared.Entities.CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0A", SubjectDN = "CN=old", Issuer = "CN=ca", Pem = string.Empty,
            NotBefore = DateTime.UtcNow.AddDays(-30), NotAfter = DateTime.UtcNow.AddDays(-1),
        });
        db.SaveChanges();
        var audit = new ModularCA.Tests.TestUtils.RecordingAuditService();
        var job = (CertExpireJob)RuntimeHelpers.GetUninitializedObject(typeof(CertExpireJob));
        typeof(CertExpireJob).GetField("_dbContext", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(job, db);
        typeof(CertExpireJob).GetField("_audit", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(job, audit);
        typeof(SingletonCronJob).GetField("TimeProvider", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(job, TimeProvider.System);

        await job.RunAsync(CancellationToken.None);

        var row = Assert.Single(audit.Entries);
        Assert.Equal(ModularCA.Shared.Enums.AuditActionType.ExpiredCertificatesCounted, row.Action);
        Assert.False(db.Certificates.Single().Revoked);
    }

    [Fact]
    public void The_job_is_on_by_default()
        => Assert.True(new SystemConfig().CertPolicy.ExpireCheckEnabled);
}
