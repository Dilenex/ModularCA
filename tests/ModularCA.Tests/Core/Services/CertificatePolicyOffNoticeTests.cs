using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// A certificate policy that is switched off is said at each start and on System Health, and is
/// never turned back on for the operator. Until 0.4.7 the scheduler's expired-certificate count
/// wrote <c>CertPolicy.Enabled</c>, so an instance that turned the count off (or a backup of one)
/// comes up with the policy off.
/// </summary>
public class CertificatePolicyOffNoticeTests
{
    private static string RepoFile(params string[] parts)
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "ModularCA.sln"))) dir = Path.GetDirectoryName(dir)!;
        return File.ReadAllText(Path.Combine([dir, .. parts]));
    }

    [Fact]
    public void The_start_up_warning_names_what_is_not_enforced_and_where_to_turn_it_on_and_is_silent_while_it_is_on()
    {
        var policy = new CertPolicyConfig { Enabled = false };

        var warning = CertificatePolicySwitchCheck.Warning(policy);

        Assert.NotNull(warning);
        Assert.Contains("CertPolicy.Enabled is false", warning);
        Assert.Contains("minimum RSA key size, required SANs, forbidden algorithms or algorithm sunset rules", warning);
        Assert.Contains("Certificate Policy card", warning);
        Assert.False(policy.Enabled);
        Assert.Null(CertificatePolicySwitchCheck.Warning(new CertPolicyConfig { Enabled = true }));
    }

    [Fact]
    public void The_start_up_warning_is_written_at_each_start_outside_setup()
    {
        var start = RepoFile("ModularCA.API", "StartModularCA.cs");

        Assert.Contains("CertificatePolicySwitchCheck.Warning(config.CertPolicy)", start);
        Assert.Contains("Log.Warning(\"{CertificatePolicyWarning}\", certPolicyWarning);", start);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Health_ready_says_whether_the_policy_is_enforced_without_failing_readiness(bool enabled)
    {
        var config = new SystemConfig();
        config.CertPolicy.Enabled = enabled;
        var check = (IHealthCheck)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.CertificatePolicyHealthCheck"), config)!;

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        var entry = result.Data["certificatePolicy"];
        Assert.Equal(enabled, entry.GetType().GetProperty("enabled")!.GetValue(entry));
        Assert.Equal(enabled, config.CertPolicy.Enabled);
        Assert.Contains(".AddCheck<ModularCA.API.HealthChecks.CertificatePolicyHealthCheck>(\"certificate-policy\")",
            RepoFile("ModularCA.API", "StartModularCA.cs"));
    }
}
