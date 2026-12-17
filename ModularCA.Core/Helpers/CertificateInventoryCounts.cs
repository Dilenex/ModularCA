using System.Collections.Concurrent;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models;

namespace ModularCA.Core.Helpers;

/// <summary>
/// The counts of Certificate Inventory (<see cref="CertificateInventorySummaryModel"/>), taken in the
/// database with grouped queries over a query the caller has already scoped, so they cover every
/// certificate in scope and match the certificate list filtered the same way.
/// </summary>
public static class CertificateInventoryCounts
{
    /// <summary>How many recently issued and recently revoked certificates the summary returns.</summary>
    public const int RecentCount = 10;

    /// <summary>How many months the expiry timeline covers, the current one first.</summary>
    public const int TimelineMonths = 12;

    /// <summary>Key facts read from certificates once; a certificate's key never changes.</summary>
    private static readonly ConcurrentDictionary<Guid, (string Algorithm, string KeySize)> KeyCache = new();

    /// <summary>Entries <see cref="KeyCache"/> holds before it starts over.</summary>
    private const int KeyCacheLimit = 250_000;

    /// <summary>Certificates read per query when their keys are not cached yet.</summary>
    private const int KeyBatchSize = 500;

    /// <summary>The local date (midnight, unspecified kind) that <paramref name="utc"/> falls on in <paramref name="zone"/>.</summary>
    /// <param name="utc">An instant in UTC.</param>
    /// <param name="zone">The reader's time zone.</param>
    /// <returns>The local date.</returns>
    public static DateTime LocalDate(DateTime utc, TimeZoneInfo zone)
        => TimeZoneInfo.ConvertTimeFromUtc(DateTime.SpecifyKind(utc, DateTimeKind.Utc), zone).Date;

    /// <summary>
    /// The first instant, in UTC, of the local day <paramref name="localDate"/> in <paramref name="zone"/>,
    /// as a browser's <c>new Date(y, m, d)</c> gives it: a midnight skipped by a daylight saving change
    /// moves to the first local time that exists, and a midnight that happens twice is the earlier one.
    /// </summary>
    /// <param name="localDate">The local day; its time of day is ignored.</param>
    /// <param name="zone">The reader's time zone.</param>
    /// <returns>The instant, of kind UTC.</returns>
    public static DateTime LocalDayStartUtc(DateTime localDate, TimeZoneInfo zone)
    {
        var local = DateTime.SpecifyKind(localDate.Date, DateTimeKind.Unspecified);
        var guard = 0;
        while (zone.IsInvalidTime(local) && guard++ < 48)
            local = local.AddMinutes(30);
        var offset = zone.IsAmbiguousTime(local) ? zone.GetAmbiguousTimeOffsets(local).Max() : zone.GetUtcOffset(local);
        return DateTime.SpecifyKind(local - offset, DateTimeKind.Utc);
    }

    /// <summary>
    /// The bounds of the expiring bands: <paramref name="now"/>, then the first instants of the local
    /// days 31, 61 and 91 days after today. Band 0–30 runs from the first bound to the second, and so on,
    /// as the certificate list counts its whole local days.
    /// </summary>
    /// <param name="now">The instant "active" is measured against, in UTC.</param>
    /// <param name="zone">The reader's time zone.</param>
    /// <returns>Four instants, ascending.</returns>
    public static DateTime[] ExpiringBandBounds(DateTime now, TimeZoneInfo zone)
    {
        var today = LocalDate(now, zone);
        return [DateTime.SpecifyKind(now, DateTimeKind.Utc), LocalDayStartUtc(today.AddDays(31), zone),
            LocalDayStartUtc(today.AddDays(61), zone), LocalDayStartUtc(today.AddDays(91), zone)];
    }

    /// <summary>
    /// The bounds of the expiry timeline: <paramref name="now"/>, then the first instant of each following
    /// local month, <paramref name="months"/> months in all. The current month starts at now, so a
    /// certificate that has already expired is not counted in it.
    /// </summary>
    /// <param name="now">The instant the timeline starts, in UTC.</param>
    /// <param name="zone">The reader's time zone.</param>
    /// <param name="months">How many months.</param>
    /// <returns>The bounds and each month's first local day.</returns>
    public static (DateTime[] Bounds, DateTime[] Months) TimelineBounds(DateTime now, TimeZoneInfo zone, int months)
    {
        var today = LocalDate(now, zone);
        var first = new DateTime(today.Year, today.Month, 1);
        var monthStarts = Enumerable.Range(0, months).Select(i => first.AddMonths(i)).ToArray();
        var bounds = new DateTime[months + 1];
        bounds[0] = DateTime.SpecifyKind(now, DateTimeKind.Utc);
        for (var i = 1; i <= months; i++)
            bounds[i] = LocalDayStartUtc(first.AddMonths(i), zone);
        return (bounds, monthStarts);
    }

    /// <summary>
    /// Counts <paramref name="certs"/> whose NotAfter falls in each band <c>[bounds[i], bounds[i+1])</c>,
    /// in one grouped query whose key is a CASE over the bounds, which every provider translates.
    /// </summary>
    /// <param name="certs">The certificates to count, already filtered.</param>
    /// <param name="bounds">Ascending instants in UTC, at least two.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>One count per band.</returns>
    public static async Task<int[]> CountByNotAfterBandAsync(IQueryable<CertificateEntity> certs, IReadOnlyList<DateTime> bounds,
        CancellationToken ct = default)
    {
        var counts = new int[bounds.Count - 1];
        if (counts.Length == 0)
            return counts;
        var first = bounds[0];
        var last = bounds[^1];

        var c = Expression.Parameter(typeof(CertificateEntity), "c");
        var notAfter = Expression.Property(c, nameof(CertificateEntity.NotAfter));
        Expression band = Expression.Constant(counts.Length - 1);
        for (var i = counts.Length - 2; i >= 0; i--)
            band = Expression.Condition(Expression.LessThan(notAfter, Expression.Constant(bounds[i + 1])), Expression.Constant(i), band);
        var key = Expression.Lambda<Func<CertificateEntity, int>>(band, c);

        var groups = await certs
            .Where(x => x.NotAfter >= first && x.NotAfter < last)
            .GroupBy(key)
            .Select(g => new { Band = g.Key, Count = g.Count() })
            .ToListAsync(ct);
        foreach (var g in groups)
            counts[g.Band] = g.Count;
        return counts;
    }

    /// <summary>
    /// Builds the summary over <paramref name="certs"/>, the certificate list's query for the caller
    /// and scope (access control, then CA or space), before any list filter.
    /// </summary>
    /// <param name="certs">The scoped end-entity certificates.</param>
    /// <param name="caMap">Issuing-CA resolution, as the lifecycle summary uses it.</param>
    /// <param name="caNames">Label and name of every CA, by id.</param>
    /// <param name="keyOf">Reads a certificate's key algorithm and size from its DER, as the certificate list does.</param>
    /// <param name="now">The instant states are taken at, in UTC.</param>
    /// <param name="zone">The reader's time zone.</param>
    /// <param name="zoneName">The name reported for <paramref name="zone"/>.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>The summary.</returns>
    public static async Task<CertificateInventorySummaryModel> SummarizeAsync(
        IQueryable<CertificateEntity> certs,
        CertificateLifecycle.IssuingCaMap caMap,
        IReadOnlyDictionary<Guid, (string? Label, string? Name)> caNames,
        Func<byte[]?, (string Algorithm, string KeySize)> keyOf,
        DateTime now, TimeZoneInfo zone, string zoneName, CancellationToken ct = default)
    {
        var byIssuer = await certs
            .GroupBy(c => new { c.IssuerCertificateId, c.SigningProfileId })
            .Select(g => new
            {
                g.Key.IssuerCertificateId,
                g.Key.SigningProfileId,
                Total = g.Count(),
                Active = g.Count(c => !c.Revoked && c.NotAfter >= now),
                InWarning = g.Count(c => !c.Revoked && c.NotAfter > now && c.ExpiryWarningAt <= now),
                Revoked = g.Count(c => c.Revoked),
            })
            .ToListAsync(ct);

        var byCa = byIssuer
            .GroupBy(g => caMap.CaOf(g.IssuerCertificateId, g.SigningProfileId))
            .Select(g =>
            {
                var names = g.Key is { } id && caNames.TryGetValue(id, out var found) ? found : (null, null);
                return new CertificateInventoryByCaModel
                {
                    CaId = g.Key,
                    CaLabel = names.Label,
                    CaName = names.Name,
                    Total = g.Sum(x => x.Total),
                    Active = g.Sum(x => x.Active),
                    InExpiryWarning = g.Sum(x => x.InWarning),
                    Revoked = g.Sum(x => x.Revoked),
                };
            })
            .OrderByDescending(r => r.Total)
            .ThenBy(r => r.CaName ?? r.CaLabel ?? "￿", StringComparer.OrdinalIgnoreCase)
            .ToList();

        var active = certs.Where(c => !c.Revoked && c.NotAfter >= now);
        var bands = await CountByNotAfterBandAsync(active, ExpiringBandBounds(now, zone), ct);
        var (timelineBounds, months) = TimelineBounds(now, zone, TimelineMonths);
        var timeline = await CountByNotAfterBandAsync(active, timelineBounds, ct);

        var recentlyIssued = await certs
            .OrderByDescending(c => c.NotBefore).ThenBy(c => c.CertificateId)
            .Take(RecentCount)
            .Select(c => new CertificateInventoryItemModel
            {
                CertificateId = c.CertificateId, SerialNumber = c.SerialNumber, SubjectDN = c.SubjectDN, Issuer = c.Issuer,
                NotBefore = c.NotBefore, NotAfter = c.NotAfter, RevocationReason = c.RevocationReason, RevocationDate = c.RevocationDate,
            })
            .ToListAsync(ct);
        var recentlyRevoked = await certs
            .Where(c => c.Revoked && c.RevocationDate != null)
            .OrderByDescending(c => c.RevocationDate).ThenBy(c => c.CertificateId)
            .Take(RecentCount)
            .Select(c => new CertificateInventoryItemModel
            {
                CertificateId = c.CertificateId, SerialNumber = c.SerialNumber, SubjectDN = c.SubjectDN, Issuer = c.Issuer,
                NotBefore = c.NotBefore, NotAfter = c.NotAfter, RevocationReason = c.RevocationReason, RevocationDate = c.RevocationDate,
            })
            .ToListAsync(ct);

        var total = byCa.Sum(r => r.Total);
        var activeCount = byCa.Sum(r => r.Active);
        var revoked = byCa.Sum(r => r.Revoked);
        return new CertificateInventorySummaryModel
        {
            GeneratedAt = now,
            TimeZone = zoneName,
            Total = total,
            Active = activeCount,
            Revoked = revoked,
            Expired = total - activeCount - revoked,
            Expiring0To30Days = bands[0],
            Expiring31To60Days = bands[1],
            Expiring61To90Days = bands[2],
            Keys = await KeyCountsAsync(active, keyOf, ct),
            ExpiryTimeline = months.Select((m, i) => new CertificateExpiryMonthModel
            {
                Period = m.ToString("yyyy-MM", System.Globalization.CultureInfo.InvariantCulture),
                Year = m.Year,
                Month = m.Month,
                Count = timeline[i],
            }).ToList(),
            ByCa = byCa,
            RecentlyIssued = recentlyIssued,
            RecentlyRevoked = recentlyRevoked,
        };
    }

    /// <summary>
    /// Counts <paramref name="certs"/> by key. The key is not a column, so each certificate is read
    /// once and its key kept in memory by id; later calls fetch only the ids, and the DER of
    /// certificates not seen before, in batches.
    /// </summary>
    /// <param name="certs">The certificates to count.</param>
    /// <param name="keyOf">Reads the key algorithm and size from a certificate's DER.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <returns>Counts by key, largest first.</returns>
    public static async Task<List<CertificateKeyCountModel>> KeyCountsAsync(IQueryable<CertificateEntity> certs,
        Func<byte[]?, (string Algorithm, string KeySize)> keyOf, CancellationToken ct = default)
    {
        var ids = await certs.Select(c => c.CertificateId).ToListAsync(ct);
        var keys = new Dictionary<Guid, (string Algorithm, string KeySize)>(ids.Count);
        var missing = new List<Guid>();
        foreach (var id in ids)
        {
            if (KeyCache.TryGetValue(id, out var known)) keys[id] = known;
            else missing.Add(id);
        }

        if (KeyCache.Count + missing.Count > KeyCacheLimit)
            KeyCache.Clear();
        foreach (var batch in missing.Chunk(KeyBatchSize))
        {
            var rows = await certs.Where(c => batch.Contains(c.CertificateId))
                .Select(c => new { c.CertificateId, c.RawCertificate })
                .ToListAsync(ct);
            foreach (var row in rows)
            {
                var key = keyOf(row.RawCertificate);
                keys[row.CertificateId] = key;
                KeyCache[row.CertificateId] = key;
            }
        }

        return keys.Values
            .GroupBy(k => k)
            .Select(g => new CertificateKeyCountModel { KeyAlgorithm = g.Key.Algorithm, KeySize = g.Key.KeySize, Count = g.Count() })
            .OrderByDescending(k => k.Count)
            .ThenBy(k => k.KeyAlgorithm, StringComparer.Ordinal)
            .ThenBy(k => k.KeySize, StringComparer.Ordinal)
            .ToList();
    }
}
