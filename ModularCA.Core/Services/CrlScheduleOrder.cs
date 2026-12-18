using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>
/// Which CRL schedule of a CA certificate counts when there is more than one of a kind. A second
/// full schedule is refused now (<see cref="ModularCA.Shared.Errors.ErrorCodes.CrlScheduleDuplicate"/>),
/// but an install may hold one made before that, and an unordered first row picked either of them
/// from one read to the next: a disabled one could stop the CA's CRLs while an enabled one sat
/// beside it.
/// </summary>
public static class CrlScheduleOrder
{
    /// <summary>
    /// <paramref name="schedules"/> best first: an enabled one before a disabled one, then the one
    /// with the highest CRL counter, then by id, so the same row is first every time.
    /// </summary>
    public static IQueryable<CrlConfigurationEntity> Preferred(IQueryable<CrlConfigurationEntity> schedules)
        => schedules
            .OrderByDescending(c => c.Enabled)
            .ThenByDescending(c => c.LastCrlNumber)
            .ThenBy(c => c.TaskId);

    /// <summary>
    /// Whether the full CRL schedule of <paramref name="caCertificateId"/> is disabled, so that
    /// nothing is signed for a revocation. False when the certificate has no schedule.
    /// </summary>
    public static async Task<bool> IsOffAsync(ModularCADbContext db, Guid caCertificateId, CancellationToken cancellationToken = default)
        => await Preferred(db.CrlConfigurations.Where(c => c.CaCertificateId == caCertificateId && !c.IsDelta))
            .Select(c => (bool?)c.Enabled)
            .FirstOrDefaultAsync(cancellationToken) == false;

    /// <summary>
    /// The highest CRL counter among every schedule of <paramref name="caCertificateId"/>, full and
    /// delta, or 0 with none: a new CRL number is drawn above it, so a change of the schedule that
    /// signs never takes the number back.
    /// </summary>
    public static async Task<long> HighestCounterAsync(ModularCADbContext db, Guid caCertificateId, CancellationToken cancellationToken = default)
        => await db.CrlConfigurations
            .Where(c => c.CaCertificateId == caCertificateId)
            .Select(c => (long?)c.LastCrlNumber)
            .MaxAsync(cancellationToken) ?? 0L;
}
