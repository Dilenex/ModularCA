using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// Anonymous CA information for the public portal and AIA clients: the list of enabled CAs with
/// what a relying party needs to trust and check certificates (names, validity, algorithms,
/// SHA-256 fingerprint, revocation and issuer URLs, the number, dates and entry count of the current
/// CRL and how often it is refreshed), and each CA certificate as DER or PEM by serial. It does not say which enrollment protocols a CA offers.
/// </summary>
[ApiController]
[Route("api/v1/public/ca")]
[AllowAnonymous]
[NodeRole(ProcessRole.Validation)]
public class PublicCaCertController(
    ICertificateStore certStore,
    ModularCADbContext db,
    ICaServiceUrlService caServiceUrls,
    IFeatureFlagService featureFlags) : ControllerBase
{
    /// <summary>
    /// Lists all enabled certificate authorities with basic info for the public portal.
    /// No authentication required: only public certificate metadata is returned, with the
    /// certificate's SHA-256 fingerprint (<c>Sha256Fingerprint</c>, 64 uppercase hex digits over
    /// the DER encoding, empty when the stored certificate cannot be read) so a visitor can
    /// compare a download against a value published elsewhere. No enrollment endpoint is listed.
    /// <para>
    /// Each CA also carries what its latest full CRL says of itself: <c>CrlNumber</c>,
    /// <c>CrlThisUpdate</c>, <c>CrlNextUpdate</c>, and <c>CrlStale</c> (true when that CRL is past
    /// its nextUpdate); all null and false when none is published. <c>CrlEntryCount</c> is how many
    /// revoked certificates that CRL lists, null when none is published or its bytes cannot be read.
    /// <c>CrlIntervalMinutes</c> is the fixed interval of the CA's enabled full CRL schedule, null
    /// when no full schedule is on or its cron expression does not repeat at one fixed interval;
    /// both are facts the published CRLs themselves reveal. A CA whose CRL download is switched off
    /// (its <c>CRL</c> protocol setting, as the download reads it) publishes no CRL here, so it is
    /// listed as one that has published none: every CRL field null or false. <c>DeltaCrlAvailable</c> is true
    /// only when the CA's latest delta CRL is before its nextUpdate and the CA's key is not retired,
    /// so the delta address answers with a current delta. <c>CdpUrls</c> and <c>CaIssuerUrls</c> are
    /// the addresses the CA writes into the certificates it issues; <c>OcspUrls</c> likewise, but
    /// empty when the CA does not answer OCSP (the OCSP feature off, or switched off for the CA).
    /// </para>
    /// </summary>
    [HttpGet]
    public async Task<IActionResult> ListCAs()
    {
        var cas = await db.CertificateAuthorities
            .Include(ca => ca.Certificate)
            .Where(ca => ca.IsEnabled && ca.Certificate != null
                && !(ca.Certificate.SubjectDN != null && ca.Certificate.SubjectDN.Contains("System Signing CA")))
            .AsNoTracking()
            .ToListAsync();

        var caCertIds = cas.Where(c => c.CertificateId.HasValue)
            .Select(c => c.CertificateId!.Value).ToList();
        var now = DateTime.UtcNow;
        var caIds = cas.Select(c => c.Id).ToList();
        var switches = await db.CaProtocolConfigs.AsNoTracking()
            .Where(pc => (pc.Protocol == "OCSP" || pc.Protocol == "CRL")
                && (caIds.Contains(pc.CaId) || caCertIds.Contains(pc.CaId)))
            .Select(pc => new { pc.CaId, pc.Protocol, pc.IsEnabled })
            .ToListAsync();
        var ocspOff = switches.Where(pc => pc.Protocol == "OCSP" && !pc.IsEnabled && caIds.Contains(pc.CaId))
            .Select(pc => pc.CaId)
            .ToHashSet();
        // The CRL download's own rule: a row under the certificate's id wins over one under the CA's.
        var crlOff = cas.Where(ca =>
            (switches.FirstOrDefault(pc => pc.Protocol == "CRL" && pc.CaId == ca.CertificateId!.Value)
                ?? switches.FirstOrDefault(pc => pc.Protocol == "CRL" && pc.CaId == ca.Id)) is { IsEnabled: false })
            .Select(ca => ca.CertificateId!.Value)
            .ToHashSet();
        var crlCertIds = caCertIds.Where(id => !crlOff.Contains(id)).ToList();

        var crls = await LatestCrlsAsync(crlCertIds);
        var entryCounts = await EntryCountsAsync(crls
            .Where(c => !c.Key.IsDelta && c.Value.Id.HasValue)
            .Select(c => (c.Value.Id!.Value, c.Value.CrlNumber))
            .ToList());
        var intervals = await FullScheduleIntervalsAsync(crlCertIds, now);
        var retiredHeads = CaKeyRing.IsMapped(db)
            ? (await db.CaKeyGenerations.AsNoTracking()
                .Where(g => g.State == CaKeyGenerationEntity.StateRetired && caCertIds.Contains(g.HeadCertificateId))
                .Select(g => g.HeadCertificateId)
                .ToListAsync()).ToHashSet()
            : [];
        var ocspServed = featureFlags.IsEnabled(ProtocolCompatibility.FeatureFlagName("OCSP"));

        var result = new List<object>();
        foreach (var ca in cas)
        {
            var resolved = await caServiceUrls.ResolveForCaAsync(ca.CertificateId!.Value);

            // Parse the stored CA cert to surface its key & signature algorithm — the
            // public portal displays this, and the row carries no algorithm column — and to
            // compute the SHA-256 fingerprint from the certificate itself rather than from a
            // stored copy of it. Best-effort: leave blank if the stored material can't be
            // parsed rather than failing the whole listing.
            string keyAlgorithm = "", keySize = "", signatureAlgorithm = "", sha256Fingerprint = "";
            try
            {
                var certObj = !string.IsNullOrWhiteSpace(ca.Certificate!.Pem)
                    ? CertificateUtil.ParseFromPem(ca.Certificate.Pem)
                    : ca.Certificate.RawCertificate != null
                        ? new Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(ca.Certificate.RawCertificate)
                        : null;
                if (certObj != null)
                {
                    var certInfo = CertificateUtil.ParseCertificate(certObj);
                    keyAlgorithm = certInfo.KeyAlgorithm;
                    keySize = certInfo.KeySize;
                    signatureAlgorithm = certInfo.SignatureAlgorithm;
                    sha256Fingerprint = Convert.ToHexString(
                        System.Security.Cryptography.SHA256.HashData(certObj.GetEncoded()));
                }
            }
            catch { /* unparseable stored cert — leave algorithm and fingerprint blank */ }

            crls.TryGetValue((ca.CertificateId!.Value, false), out var full);
            crls.TryGetValue((ca.CertificateId!.Value, true), out var delta);
            var deltaCrlAvailable = delta != null && Utc(delta.NextUpdate) > now
                && !retiredHeads.Contains(ca.CertificateId!.Value);

            result.Add(new
            {
                ca.Name,
                ca.Label,
                ca.Type,
                ca.IsDefault,
                IsRoot = ca.Type == "Root",
                ca.Certificate!.SerialNumber,
                ca.Certificate.SubjectDN,
                ca.Certificate.Issuer,
                ca.Certificate.NotBefore,
                ca.Certificate.NotAfter,
                LastCrlGenerated = full == null ? (DateTime?)null : Utc(full.GeneratedAt),
                CrlNumber = full?.CrlNumber,
                CrlThisUpdate = full == null ? (DateTime?)null : Utc(full.ThisUpdate),
                CrlNextUpdate = full == null ? (DateTime?)null : Utc(full.NextUpdate),
                CrlStale = full != null && Utc(full.NextUpdate) <= now,
                CrlEntryCount = full?.Id is Guid fullId && entryCounts.TryGetValue((fullId, full.CrlNumber), out var entries) ? entries : null,
                CrlIntervalMinutes = intervals.GetValueOrDefault(ca.CertificateId!.Value),
                DeltaCrlAvailable = deltaCrlAvailable,
                KeyAlgorithm = keyAlgorithm,
                KeySize = keySize,
                SignatureAlgorithm = signatureAlgorithm,
                Sha256Fingerprint = sha256Fingerprint,
                CdpUrls = resolved.CdpUrls,
                OcspUrls = ocspServed && !ocspOff.Contains(ca.Id) ? resolved.OcspUrls : [],
                CaIssuerUrls = resolved.CaIssuerUrls,
            });
        }

        return Ok(result);
    }

    /// <summary>The latest CRL row of each CA certificate, full and delta, keyed by (certificate, IsDelta); two bounded queries.</summary>
    private async Task<Dictionary<(Guid CaCertificateId, bool IsDelta), LatestCrl>> LatestCrlsAsync(List<Guid> caCertIds)
    {
        // CRL rows name their CA only through their configuration (TaskId), as in CrlService.
        var latest = await (from c in db.Crls.AsNoTracking()
                            join t in db.CrlConfigurations.AsNoTracking() on c.TaskId equals t.TaskId
                            where caCertIds.Contains(t.CaCertificateId)
                            group c.CrlNumber by new { t.CaCertificateId, c.IsDelta } into g
                            select new { g.Key.CaCertificateId, g.Key.IsDelta, CrlNumber = g.Max() })
            .ToListAsync();
        var numbers = latest.Select(l => l.CrlNumber).Distinct().ToList();
        var rows = await (from c in db.Crls.AsNoTracking()
                          join t in db.CrlConfigurations.AsNoTracking() on c.TaskId equals t.TaskId
                          where caCertIds.Contains(t.CaCertificateId) && numbers.Contains(c.CrlNumber)
                          select new { t.CaCertificateId, c.Id, c.IsDelta, c.CrlNumber, c.GeneratedAt, c.ThisUpdate, c.NextUpdate })
            .ToListAsync();
        var result = new Dictionary<(Guid, bool), LatestCrl>();
        foreach (var l in latest)
            if (rows.FirstOrDefault(r => r.CaCertificateId == l.CaCertificateId && r.IsDelta == l.IsDelta && r.CrlNumber == l.CrlNumber) is { } row)
                result[(l.CaCertificateId, l.IsDelta)] = new LatestCrl(row.Id, row.CrlNumber, row.GeneratedAt, row.ThisUpdate, row.NextUpdate);
        return result;
    }

    /// <summary>A CRL row's id, number and dates, without its bytes.</summary>
    private sealed record LatestCrl(Guid? Id, long CrlNumber, DateTime GeneratedAt, DateTime ThisUpdate, DateTime NextUpdate);

    /// <summary>
    /// How many entries each CRL row at that number lists, from <see cref="CrlEntryCountCache.Shared"/>;
    /// the rows no caller has read yet are read in one query, and concurrent requests share that read.
    /// </summary>
    private Task<Dictionary<(Guid Id, long Number), int?>> EntryCountsAsync(List<(Guid Id, long Number)> wanted)
        => CrlEntryCountCache.Shared.GetAsync(wanted, async ids =>
        {
            var missing = ids.ToList();
            return (await db.Crls.AsNoTracking()
                .Where(c => c.Id != null && missing.Contains(c.Id.Value))
                .Select(c => new { Id = c.Id!.Value, c.CrlNumber, c.RawData })
                .ToListAsync())
                .Select(r => (r.Id, r.CrlNumber, (byte[]?)r.RawData))
                .ToList();
        });

    /// <summary>
    /// The fixed interval, in minutes, of each CA certificate's preferred full CRL schedule when that
    /// schedule is enabled; one query. A certificate is absent when it has no enabled full schedule
    /// or its cron expression does not repeat at one fixed interval.
    /// </summary>
    private async Task<Dictionary<Guid, int?>> FullScheduleIntervalsAsync(List<Guid> caCertIds, DateTime now)
    {
        var schedules = await db.CrlConfigurations.AsNoTracking()
            .Where(c => !c.IsDelta && caCertIds.Contains(c.CaCertificateId))
            .ToListAsync();
        var result = new Dictionary<Guid, int?>();
        foreach (var own in schedules.GroupBy(s => s.CaCertificateId))
        {
            var schedule = CrlScheduleOrder.Preferred(own.AsQueryable()).First();
            if (schedule.Enabled && FixedIntervalMinutes(schedule.UpdateInterval, now) is int minutes)
                result[own.Key] = minutes;
        }
        return result;
    }

    /// <summary>
    /// The one interval, in minutes, between the runs of the cron expression <paramref name="cron"/>
    /// (evaluated in UTC, as the scheduler does) over the next 35 days, or null when the expression
    /// does not parse, runs fewer than three times in that window, or its runs are not evenly spaced
    /// ("0 9 * * 1-5", a monthly day).
    /// </summary>
    internal static int? FixedIntervalMinutes(string? cron, DateTime now)
    {
        if (string.IsNullOrWhiteSpace(cron) || NCrontab.CrontabSchedule.TryParse(cron) is not { } schedule)
            return null;
        var runs = schedule.GetNextOccurrences(now, now.AddDays(35)).Take(25).ToList();
        if (runs.Count < 3)
            return null;
        var gap = runs[1] - runs[0];
        for (var i = 2; i < runs.Count; i++)
            if (runs[i] - runs[i - 1] != gap)
                return null;
        return (int)gap.TotalMinutes;
    }

    /// <summary><paramref name="value"/> marked UTC, as the database stores it, so it serializes with its zone.</summary>
    private static DateTime Utc(DateTime value)
        => value.Kind == DateTimeKind.Utc ? value : DateTime.SpecifyKind(value, DateTimeKind.Utc);

    /// <summary>
    /// Public CA certificate download — returns the CA certificate in DER or PEM format
    /// via standard HTTP content negotiation. Send <c>Accept: application/x-pem-file</c> for PEM.
    /// Defaults to DER (<c>application/pkix-cert</c>) per RFC 5280 AIA conventions.
    /// </summary>
    [HttpGet("{serial}")]
    public async Task<IActionResult> GetCaCert(string serial)
    {
        var cert = await certStore.GetCertificateInfoAsync(serial);
        if (cert == null || !cert.IsCA)
            return NotFound();

        // Filename sanitization routes through the shared DownloadFilenameUtil.
        var cn = DownloadFilenameUtil.ExtractCn(cert.SubjectDN) ?? serial;
        var safeName = DownloadFilenameUtil.SafeDownloadFilename(cn, fallback: "ca-cert");

        var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
        if (accept.Contains("application/x-pem-file"))
        {
            if (string.IsNullOrEmpty(cert.Pem))
                return NotFound();
            var pemBytes = System.Text.Encoding.UTF8.GetBytes(cert.Pem);
            return File(pemBytes, "application/x-pem-file", $"{safeName}.pem");
        }

        // Default: DER (RFC 5280 standard for AIA distribution)
        var rawCert = await certStore.GetRawCertificateAsync(serial);
        if (rawCert == null || rawCert.Length == 0)
            return NotFound();
        return File(rawCert, "application/pkix-cert", $"{safeName}.cer");
    }
}
