using ModularCA.Core.Helpers;
using ModularCA.Shared.Entities;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Helpers;

/// <summary>
/// The local-day arithmetic and the band count behind Certificate Inventory
/// (<see cref="CertificateInventoryCounts"/>). The whole summary is driven through the controller in
/// <c>CertificateLifecycleSummaryTests</c>.
/// </summary>
public sealed class CertificateInventoryCountsTests
{
    /// <summary>
    /// A zone at UTC-4, with daylight saving time (UTC-3) from the first Sunday of September at
    /// midnight, which skips midnight, to the first Sunday of April at 1 AM, which repeats midnight.
    /// </summary>
    private static readonly TimeZoneInfo Southern = TimeZoneInfo.CreateCustomTimeZone("Test/Southern", TimeSpan.FromHours(-4), "Southern", "Southern",
        "Southern Summer", [TimeZoneInfo.AdjustmentRule.CreateAdjustmentRule(DateTime.MinValue.Date, DateTime.MaxValue.Date, TimeSpan.FromHours(1),
            TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 0, 0, 0), 9, 1, DayOfWeek.Sunday),
            TimeZoneInfo.TransitionTime.CreateFloatingDateRule(new DateTime(1, 1, 1, 1, 0, 0), 4, 1, DayOfWeek.Sunday))]);

    private static DateTime FirstSunday(int year, int month)
    {
        var d = new DateTime(year, month, 1);
        while (d.DayOfWeek != DayOfWeek.Sunday) d = d.AddDays(1);
        return d;
    }

    [Fact]
    public void A_local_day_starts_at_its_own_midnight_in_the_zone()
    {
        var denver = TimeZoneInfo.FindSystemTimeZoneById("America/Denver");
        Assert.Equal(new DateTime(2051, 1, 13, 7, 0, 0, DateTimeKind.Utc), CertificateInventoryCounts.LocalDayStartUtc(new DateTime(2051, 1, 13), denver));
        Assert.Equal(new DateTime(2051, 7, 1, 6, 0, 0, DateTimeKind.Utc), CertificateInventoryCounts.LocalDayStartUtc(new DateTime(2051, 7, 1, 15, 30, 0), denver));
        Assert.Equal(DateTimeKind.Utc, CertificateInventoryCounts.LocalDayStartUtc(new DateTime(2051, 1, 13), TimeZoneInfo.Utc).Kind);
        Assert.Equal(new DateTime(2051, 1, 13), CertificateInventoryCounts.LocalDate(new DateTime(2051, 1, 14, 6, 26, 0, DateTimeKind.Utc), denver));
    }

    [Fact]
    public void A_skipped_midnight_starts_the_day_at_the_first_local_time_that_exists_and_a_repeated_one_at_the_earlier()
    {
        var spring = FirstSunday(2030, 9);
        // 00:00 does not exist; 01:00 at UTC-3 is 04:00 UTC.
        Assert.Equal(DateTime.SpecifyKind(spring.AddHours(4), DateTimeKind.Utc), CertificateInventoryCounts.LocalDayStartUtc(spring, Southern));
        var autumn = FirstSunday(2030, 4);
        // 00:00 happens at UTC-3 and again at UTC-4; the first is 03:00 UTC.
        Assert.Equal(DateTime.SpecifyKind(autumn.AddHours(3), DateTimeKind.Utc), CertificateInventoryCounts.LocalDayStartUtc(autumn, Southern));
    }

    [Fact]
    public void The_bands_run_from_now_to_whole_local_days_and_the_timeline_from_now_to_whole_local_months()
    {
        var denver = TimeZoneInfo.FindSystemTimeZoneById("America/Denver");
        // Jan 31, 2051 at 11 PM in Denver.
        var now = new DateTime(2051, 2, 1, 6, 0, 0, DateTimeKind.Utc);
        var bands = CertificateInventoryCounts.ExpiringBandBounds(now, denver);
        Assert.Equal(new[]
        {
            now,
            new DateTime(2051, 3, 3, 7, 0, 0, DateTimeKind.Utc),
            new DateTime(2051, 4, 2, 6, 0, 0, DateTimeKind.Utc),
            new DateTime(2051, 5, 2, 6, 0, 0, DateTimeKind.Utc),
        }, bands);

        var (bounds, months) = CertificateInventoryCounts.TimelineBounds(now, denver, 12);
        Assert.Equal(13, bounds.Length);
        Assert.Equal(now, bounds[0]);
        Assert.Equal(new DateTime(2051, 1, 1), months[0]);
        Assert.Equal(new DateTime(2051, 12, 1), months[11]);
        Assert.Equal(new DateTime(2051, 2, 1, 7, 0, 0, DateTimeKind.Utc), bounds[1]);
        Assert.Equal(new DateTime(2052, 1, 1, 7, 0, 0, DateTimeKind.Utc), bounds[12]);
    }

    [Fact]
    public async Task A_band_holds_its_lower_bound_and_leaves_its_upper_to_the_next()
    {
        using var db = InMemoryDbContextFactory.Create();
        var t = new DateTime(2051, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        DateTime[] bounds = [t, t.AddDays(10), t.AddDays(20), t.AddDays(30)];
        foreach (var notAfter in new[] { t.AddSeconds(-1), t, t.AddDays(10).AddSeconds(-1), t.AddDays(10), t.AddDays(25), t.AddDays(30), t.AddDays(40) })
            db.Certificates.Add(new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = Guid.NewGuid().ToString("N")[..16], SubjectDN = "CN=x", Issuer = "CN=ca",
                NotBefore = t.AddDays(-100), NotAfter = notAfter,
            });
        db.SaveChanges();

        Assert.Equal(new[] { 2, 1, 1 }, await CertificateInventoryCounts.CountByNotAfterBandAsync(db.Certificates, bounds));
        Assert.Empty(await CertificateInventoryCounts.CountByNotAfterBandAsync(db.Certificates, [t]));
    }
}
