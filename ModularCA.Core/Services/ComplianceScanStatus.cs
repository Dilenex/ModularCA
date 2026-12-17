using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services;

/// <summary>
/// The compliance scan as the Compliance page and Post-Quantum Readiness report it: whether it is
/// switched on (<c>ComplianceScan.Enabled</c>, which the Schedules page also toggles) and its last
/// run as the scheduler records it. Both pages read it here so they cannot disagree.
/// </summary>
/// <param name="Enabled">Whether the scan is switched on.</param>
/// <param name="LastRunAt">When it last ran, or null when it has never run.</param>
/// <param name="LastResult">The result of that run: <c>success</c>, <c>failed</c>, <c>cancelled</c> or <c>skipped</c>; null when it has never run.</param>
public sealed record ComplianceScanStatus(bool Enabled, DateTime? LastRunAt, string? LastResult)
{
    /// <summary>The scheduler's name for the scan (<see cref="SchedulerJobs.ComplianceScanJob.Name"/>).</summary>
    public const string JobName = "Compliance";

    /// <summary>Reads the scan's switch from <paramref name="config"/> and its last run from the scheduler's state row.</summary>
    /// <param name="db">Application database.</param>
    /// <param name="config">The live system configuration.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<ComplianceScanStatus> ReadAsync(ModularCADbContext db, SystemConfig config, CancellationToken ct = default)
    {
        var state = await db.SchedulerJobStates.AsNoTracking()
            .Where(s => s.JobName == JobName)
            .Select(s => new { s.LastRunUtc, s.LastResult })
            .FirstOrDefaultAsync(ct);
        return new ComplianceScanStatus(config.ComplianceScan.Enabled, state?.LastRunUtc, state?.LastResult);
    }
}
