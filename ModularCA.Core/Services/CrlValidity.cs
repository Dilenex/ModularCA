using ModularCA.Shared.Errors;

namespace ModularCA.Core.Services;

/// <summary>
/// How long a CRL is valid: until the run that replaces it, plus the schedule's overlap. A CRL
/// that ended exactly at the next run was expired until that run had signed the new one, and for
/// as long as the instance was down when a run was due.
/// </summary>
public static class CrlValidity
{
    /// <summary>The overlap a schedule with a shorter one, or none, still gets: time for a run to start, sign and publish.</summary>
    public static readonly TimeSpan MinimumOverlap = TimeSpan.FromMinutes(10);

    /// <summary>The longest overlap a schedule may have.</summary>
    public static readonly TimeSpan MaximumOverlap = TimeSpan.FromDays(30);

    /// <summary>The <c>nextUpdate</c> of a CRL whose replacement is due at <paramref name="nextRun"/>.</summary>
    /// <param name="nextRun">When the schedule signs the next CRL.</param>
    /// <param name="overlap">The schedule's overlap as stored; held between the two limits.</param>
    public static DateTime NextUpdate(DateTime nextRun, TimeSpan overlap)
        => nextRun + (overlap < MinimumOverlap ? MinimumOverlap : overlap > MaximumOverlap ? MaximumOverlap : overlap);

    /// <summary>Refuses an overlap that is negative or longer than <see cref="MaximumOverlap"/>.</summary>
    /// <exception cref="InvalidRequestException">The overlap is out of range.</exception>
    public static void EnsureOverlap(TimeSpan overlap)
    {
        if (overlap < TimeSpan.Zero || overlap > MaximumOverlap)
            throw new InvalidRequestException($"The overlap of a CRL schedule is from 0 to {MaximumOverlap.TotalDays:0} days. It is how long a CRL stays valid after the next one is due.");
    }
}
