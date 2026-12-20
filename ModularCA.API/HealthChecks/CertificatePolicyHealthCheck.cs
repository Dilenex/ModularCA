using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Shared.Models.Config;

namespace ModularCA.API.HealthChecks;

/// <summary>
/// Puts whether the certificate policy is enforced in <c>/health/ready</c>, under
/// <c>checks.certificatePolicy</c> (<c>{ enabled }</c>), for the System Health finding. It never
/// fails: the policy off is a setting somebody can choose, not a reason for a load balancer to stop
/// sending traffic.
/// </summary>
public sealed class CertificatePolicyHealthCheck(SystemConfig config) : IHealthCheck
{
    /// <summary>The key of the entry under <c>checks</c>.</summary>
    public const string DataKey = "certificatePolicy";

    /// <inheritdoc/>
    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var enabled = config.CertPolicy.Enabled;
        var data = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [DataKey] = new { enabled },
        };
        return Task.FromResult(HealthCheckResult.Healthy(enabled ? "Certificate policy enforced" : "Certificate policy switched off", data));
    }
}
