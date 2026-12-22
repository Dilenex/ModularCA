using Microsoft.Extensions.Diagnostics.HealthChecks;
using ModularCA.Core.Services;
using ModularCA.Database;

namespace ModularCA.API.HealthChecks;

/// <summary>
/// Puts the profiles whose stored values make issuance refuse (<see cref="ProfileValueFindings"/>)
/// in <c>/health/ready</c>, under <c>checks.profileValues</c>: <c>status</c> (<c>ok</c>,
/// <c>warning</c>, or <c>unknown</c> when the profiles could not be read), <c>message</c> (one
/// notice naming the profiles, null when there is none), and <c>certProfiles</c> and
/// <c>requestProfiles</c>, each with <c>id</c>, <c>name</c> and <c>fields</c>. It never fails: a
/// profile to correct is not a reason for a load balancer to stop sending traffic. Like
/// <c>checks.caLifecycle</c> it names profiles of every space, for a reader at system scope only.
/// </summary>
public sealed class ProfileValuesHealthCheck(IServiceProvider services) : IHealthCheck
{
    /// <summary>The key of the entry under <c>checks</c>.</summary>
    public const string DataKey = "profileValues";

    /// <inheritdoc/>
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        object report;
        try
        {
            // Resolved here, not in the constructor: a process without the database (setup mode)
            // must get an answer from this check, not an exception from building it.
            var found = await ProfileValueFindings.LoadAsync(services.GetRequiredService<ModularCADbContext>(), cancellationToken);
            var message = found.Message();
            report = new
            {
                status = message == null ? "ok" : "warning",
                message,
                certProfiles = found.CertProfiles.Select(Entry).ToList(),
                requestProfiles = found.RequestProfiles.Select(Entry).ToList(),
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            Serilog.Log.Debug(ex, "Health check: the profiles' stored values could not be read");
            report = new { status = "unknown", message = "The profiles' stored values could not be read." };
        }
        return HealthCheckResult.Healthy(data: new Dictionary<string, object>(StringComparer.Ordinal) { [DataKey] = report });
    }

    private static object Entry(ProfileValueFinding f) => new { id = f.Id, name = f.Name, fields = f.Fields };
}
