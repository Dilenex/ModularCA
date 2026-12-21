using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Shared.Models.Config;

namespace ModularCA.API.HealthChecks;

/// <summary>
/// Puts whether certificate sign-in (mTLS) is on and whether a public domain is set in
/// <c>/health/ready</c>, under <c>checks.certificateSignIn</c> (<c>{ enabled, publicDomainSet }</c>),
/// for the System Health finding that says what the startup warning says: the certificate host
/// sends the browser back to the public domain only, so without one every certificate sign-in is
/// refused. It never fails: that is a setting to finish, not a reason for a load balancer to stop
/// sending traffic.
/// </summary>
public sealed class CertificateSignInHealthCheck(SystemConfig config) : IHealthCheck
{
    /// <summary>The key of the entry under <c>checks</c>.</summary>
    public const string DataKey = "certificateSignIn";

    /// <inheritdoc/>
    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        var enabled = config.Mtls.Enabled;
        var publicDomainSet = !string.IsNullOrWhiteSpace(config.Https.PublicDomain);
        var data = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [DataKey] = new { enabled, publicDomainSet },
        };
        var description = !enabled ? "Certificate sign-in is off"
            : publicDomainSet ? "Certificate sign-in is on"
            : "Certificate sign-in is on but no public domain is set, so it is refused";
        return Task.FromResult(HealthCheckResult.Healthy(description, data));
    }
}
