using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Certificate sign-in (mTLS) that is on with no public domain set is refused, because the
/// certificate host sends the browser back to the public domain only. The startup log says so;
/// <c>/health/ready</c> carries the same two facts for System Health, without failing readiness.
/// </summary>
public class CertificateSignInHealthCheckTests
{
    private static string RepoFile(params string[] parts)
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(dir, "ModularCA.sln"))) dir = Path.GetDirectoryName(dir)!;
        return File.ReadAllText(Path.Combine([dir, .. parts]));
    }

    [Theory]
    [InlineData(false, null)]
    [InlineData(false, "ca.example.com")]
    [InlineData(true, null)]
    [InlineData(true, "  ")]
    [InlineData(true, "ca.example.com")]
    public async Task Health_ready_says_whether_certificate_sign_in_is_on_and_a_public_domain_is_set_without_failing_readiness(bool enabled, string? publicDomain)
    {
        var config = new SystemConfig();
        config.Mtls.Enabled = enabled;
        config.Https.PublicDomain = publicDomain!;
        var check = (IHealthCheck)Activator.CreateInstance(
            ApiAssembly.TypeNamed("ModularCA.API.HealthChecks.CertificateSignInHealthCheck"), config)!;

        var result = await check.CheckHealthAsync(new HealthCheckContext());

        Assert.Equal(HealthStatus.Healthy, result.Status);
        var entry = result.Data["certificateSignIn"];
        Assert.Equal(enabled, entry.GetType().GetProperty("enabled")!.GetValue(entry));
        Assert.Equal(!string.IsNullOrWhiteSpace(publicDomain), entry.GetType().GetProperty("publicDomainSet")!.GetValue(entry));
        Assert.Equal(enabled && string.IsNullOrWhiteSpace(publicDomain), result.Description!.Contains("refused"));
    }

    [Fact]
    public void The_check_is_registered_beside_the_startup_warning_it_repeats()
    {
        var start = RepoFile("ModularCA.API", "StartModularCA.cs");

        Assert.Contains(".AddCheck<ModularCA.API.HealthChecks.CertificateSignInHealthCheck>(\"certificate-sign-in\")", start);
        Assert.Contains("[mTLS WARNING] Https.PublicDomain is not set: certificate sign-in is not offered", start);
    }
}
