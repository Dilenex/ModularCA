using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// What <c>GET /api/v1/admin/webtls</c> tells the console about the certificate in service: its
/// SHA-256 fingerprint, its whole days to expiry, and whether and when the scheduled renewal
/// (<see cref="TlsRenewalJob"/>) renews it. The controller tests call the action directly through
/// <see cref="WebTlsWorld.StatusAsync"/>, so they cover the response and its JSON, not routing or
/// authorization. The renewal answer is checked against the job itself: where the page says the
/// certificate is due, a run of the job renews it, and where it says it is not, a run leaves it.
/// </summary>
public sealed class WebTlsStatusTests
{
    [Fact]
    public async Task The_status_carries_the_sha_256_fingerprint_of_the_certificate_in_service_and_its_record()
    {
        using var w = await WebTlsWorld.CreateAsync();

        var (status, body) = await w.StatusAsync();

        Assert.Equal(200, status);
        var expected = Convert.ToHexString(SHA256.HashData(w.Provider.GetCertificate()!.RawData));
        Assert.Equal(expected, body.GetProperty("sha256Fingerprint").GetString());
        Assert.Matches("^[0-9A-F]{64}$", body.GetProperty("sha256Fingerprint").GetString()!);
        var record = w.World.Db.Certificates.Single(c => c.SerialNumber == w.ServingSerial);
        Assert.Equal(record.CertificateId, body.GetProperty("certificateId").GetGuid());
        Assert.Equal("SelfIssued", body.GetProperty("httpsMode").GetString());
    }

    /// <summary>
    /// The page names the issuer and links to it: the common name of the issuer DN, the CA of
    /// this instance that issued the certificate, and whether that CA is a root (the world's
    /// certificate is issued by its root directly).
    /// </summary>
    [Fact]
    public async Task The_status_names_the_issuing_ca_and_says_it_is_a_root()
    {
        using var w = await WebTlsWorld.CreateAsync();

        var (_, body) = await w.StatusAsync();

        Assert.Equal("Web TLS Root", body.GetProperty("issuerName").GetString());
        Assert.Equal(w.Root.Id, body.GetProperty("issuerCaId").GetGuid());
        Assert.True(body.GetProperty("issuerIsRoot").GetBoolean());
    }

    /// <summary>A certificate in service with no record names its issuer and no CA.</summary>
    [Fact]
    public async Task A_certificate_without_a_record_names_its_issuer_and_no_ca()
    {
        using var w = await WebTlsWorld.CreateAsync();
        w.World.Db.Certificates.Single(c => c.SerialNumber == w.ServingSerial).SerialNumber = "7F";
        w.World.Db.SaveChanges();

        var (_, body) = await w.StatusAsync();

        Assert.Equal(JsonValueKind.Null, body.GetProperty("certificateId").ValueKind);
        Assert.Equal("Web TLS Root", body.GetProperty("issuerName").GetString());
        Assert.Equal(JsonValueKind.Null, body.GetProperty("issuerCaId").ValueKind);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("issuerIsRoot").ValueKind);
    }

    [Fact]
    public async Task Days_until_expiry_is_a_whole_number_rounded_down()
    {
        using var w = await WebTlsWorld.CreateAsync();

        var (_, body) = await w.StatusAsync();

        // The world's certificate runs 90 days from a moment ago: 89.99... days are left.
        var days = body.GetProperty("daysUntilExpiry");
        Assert.Equal(JsonValueKind.Number, days.ValueKind);
        Assert.Equal("89", days.GetRawText());
        Assert.False(body.GetProperty("isExpired").GetBoolean());
    }

    [Fact]
    public async Task A_certificate_outside_its_window_is_scheduled_for_the_first_check_on_or_after_its_renewal_date_and_the_job_leaves_it()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var job = w.RenewalJob();
        w.Config.Https.RenewalWindow = "P30D";
        var serving = w.ServingSerial;

        var (_, body) = await w.StatusAsync();

        Assert.Equal("Scheduled", body.GetProperty("renewalState").GetString());
        Assert.Equal("P30D", body.GetProperty("renewalWindow").GetString());
        Assert.Equal("0 5 * * *", body.GetProperty("renewalCheckSchedule").GetString());
        var notAfter = body.GetProperty("notAfter").GetDateTime();
        var dueAt = body.GetProperty("renewalDueAt").GetDateTime();
        Assert.Equal(notAfter.AddDays(-30), dueAt);
        var nextCheck = body.GetProperty("renewalNextCheckAt").GetDateTime();
        Assert.True(nextCheck >= dueAt && nextCheck - dueAt < TimeSpan.FromDays(1));
        Assert.Equal((5, 0, 0), (nextCheck.Hour, nextCheck.Minute, nextCheck.Second));

        await job.RunAsync(CancellationToken.None);
        Assert.Equal(serving, w.ServingSerial);
    }

    [Fact]
    public async Task A_certificate_inside_its_window_is_due_and_the_job_renews_it()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var job = w.RenewalJob();
        var serving = w.ServingSerial;

        var (_, body) = await w.StatusAsync();

        Assert.Equal("Due", body.GetProperty("renewalState").GetString());
        Assert.True(body.GetProperty("renewalDueAt").GetDateTime() <= DateTime.UtcNow);
        Assert.True(body.GetProperty("renewalNextCheckAt").GetDateTime() > DateTime.UtcNow.AddMinutes(-1));

        await job.RunAsync(CancellationToken.None);
        Assert.NotEqual(serving, w.ServingSerial);
    }

    [Theory]
    [InlineData("Custom")]
    [InlineData("Pending")]
    public async Task A_mode_other_than_self_issued_is_not_renewed_and_the_job_leaves_it(string mode)
    {
        using var w = await WebTlsWorld.CreateAsync();
        var job = w.RenewalJob();
        w.Config.Https.Mode = mode;
        var serving = w.ServingSerial;

        var (_, body) = await w.StatusAsync();

        Assert.Equal("NotSelfIssued", body.GetProperty("renewalState").GetString());
        Assert.Equal(mode, body.GetProperty("httpsMode").GetString());
        Assert.Equal(JsonValueKind.Null, body.GetProperty("renewalDueAt").ValueKind);
        Assert.Equal(JsonValueKind.Null, body.GetProperty("renewalNextCheckAt").ValueKind);

        await job.RunAsync(CancellationToken.None);
        Assert.Equal(serving, w.ServingSerial);
    }

    [Fact]
    public async Task A_record_with_no_signing_profile_is_not_renewed_and_the_job_leaves_it()
    {
        using var w = await WebTlsWorld.CreateAsync();
        var job = w.RenewalJob();
        var record = w.World.Db.Certificates.Single(c => c.SerialNumber == w.ServingSerial);
        record.SigningProfileId = null;
        w.World.Db.SaveChanges();
        var serving = w.ServingSerial;

        var (_, body) = await w.StatusAsync();

        Assert.Equal("NoRecord", body.GetProperty("renewalState").GetString());

        await job.RunAsync(CancellationToken.None);
        Assert.Equal(serving, w.ServingSerial);
    }

    [Fact]
    public async Task A_certificate_with_no_record_has_a_fingerprint_no_id_and_is_not_renewed()
    {
        using var w = await WebTlsWorld.CreateAsync();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=temporary", key, HashAlgorithmName.SHA256);
        using var temporary = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(10));
        w.Provider.SetCertificate(temporary);

        var (status, body) = await w.StatusAsync();

        Assert.Equal(200, status);
        Assert.Equal(Convert.ToHexString(SHA256.HashData(temporary.RawData)), body.GetProperty("sha256Fingerprint").GetString());
        Assert.Equal(JsonValueKind.Null, body.GetProperty("certificateId").ValueKind);
        Assert.Equal("NoRecord", body.GetProperty("renewalState").GetString());
        Assert.Equal("9", body.GetProperty("daysUntilExpiry").GetRawText());
    }

    [Theory]
    [InlineData("", "P30D", "ScheduleOff")]
    [InlineData("   ", "P30D", "ScheduleOff")]
    [InlineData("not a cron", "P30D", "ScheduleInvalid")]
    [InlineData("0 5 * * *", "30 days", "WindowInvalid")]
    [InlineData("0 5 * * *", "", "WindowInvalid")]
    public async Task A_schedule_or_window_the_job_cannot_use_is_reported(string schedule, string window, string expected)
    {
        using var w = await WebTlsWorld.CreateAsync();
        w.Config.Https.RenewalCheckSchedule = schedule;
        w.Config.Https.RenewalWindow = window;

        var (_, body) = await w.StatusAsync();

        Assert.Equal(expected, body.GetProperty("renewalState").GetString());
        Assert.Equal(JsonValueKind.Null, body.GetProperty("renewalDueAt").ValueKind);
    }

    [Fact]
    public void The_renewal_is_due_from_the_instant_the_job_s_window_check_lets_it_through()
    {
        var https = new HttpsConfig { RenewalWindow = "P30D", RenewalCheckSchedule = "0 5 * * *" };
        var record = new CertificateEntity { SigningProfileId = Guid.NewGuid() };
        var notAfter = new DateTime(2027, 3, 31, 5, 0, 0, DateTimeKind.Utc);
        var dueAt = new DateTime(2027, 3, 1, 5, 0, 0, DateTimeKind.Utc);

        var before = TlsRenewalJob.Outlook(https, notAfter, record, dueAt.AddTicks(-1));
        var at = TlsRenewalJob.Outlook(https, notAfter, record, dueAt);

        Assert.Equal(new WebTlsRenewalOutlook(WebTlsRenewalState.Scheduled, dueAt, dueAt), before);
        Assert.Equal(WebTlsRenewalState.Due, at.State);
        Assert.Equal(dueAt, at.NextCheckUtc);
        Assert.Equal(dueAt.AddDays(1), TlsRenewalJob.Outlook(https, notAfter, record, dueAt.AddSeconds(30)).NextCheckUtc);
    }

    [Fact]
    public void The_mode_is_compared_as_the_job_compares_it()
    {
        var https = new HttpsConfig { Mode = "selfissued" };
        var record = new CertificateEntity { SigningProfileId = Guid.NewGuid() };

        Assert.Equal(WebTlsRenewalState.Scheduled, TlsRenewalJob.Outlook(https, DateTime.UtcNow.AddDays(90), record, DateTime.UtcNow).State);
        Assert.Equal(WebTlsRenewalState.NoRecord, TlsRenewalJob.Outlook(https, DateTime.UtcNow.AddDays(90), null, DateTime.UtcNow).State);
    }
}
