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
/// CA information anyone may read, for the public portal and for clients that follow a
/// certificate's issuer address: the enabled CAs with what a relying party needs to trust and
/// check certificates, and each CA certificate as DER or PEM. It does not say which enrollment
/// protocols a CA offers.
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
    /// Lists the CAs with what a relying party needs to trust and check their certificates.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The answer is an array, one object per CA with a certificate (the instance's
    /// internal system signing CA is left out). "A disabled CA stops issuing, but continues
    /// responding and revoking through the protocols it has enabled": a CA that is disabled, in a
    /// disabled space or beneath a disabled CA is listed like any other, since relying parties
    /// still check what it issued, and the list does not say which CAs issue. Each object carries
    /// <c>name</c>, <c>label</c>, <c>type</c>, <c>isDefault</c>,
    /// <c>isRoot</c>, <c>serialNumber</c>, <c>subjectDN</c>, <c>issuer</c>, <c>notBefore</c>,
    /// <c>notAfter</c>, <c>keyAlgorithm</c>, <c>keySize</c>, <c>signatureAlgorithm</c>, and
    /// <c>sha256Fingerprint</c>: the SHA-256 of the DER certificate as 64 uppercase hex digits, so
    /// a visitor can compare a download with a value published elsewhere. The algorithm fields and
    /// the fingerprint are empty when the stored certificate cannot be read. To download the
    /// certificate itself, use <c>GET /api/v1/public/ca/{serial}</c>.
    /// </para>
    /// <para>
    /// The CA's latest full CRL: <c>lastCrlGenerated</c>, <c>crlNumber</c>, <c>crlThisUpdate</c>,
    /// <c>crlNextUpdate</c>, all null when it has published none, and <c>crlStale</c>, true when
    /// that CRL is past its nextUpdate. <c>crlEntryCount</c> is how many revoked certificates it
    /// lists, null when none is published or it cannot be read. <c>crlIntervalMinutes</c> is the
    /// interval of the CA's enabled full CRL schedule, null when none is on or the schedule does
    /// not repeat at one fixed interval. <c>deltaCrlAvailable</c> is true only when the CA's latest delta
    /// CRL is before its nextUpdate and the CA's key is not retired.
    /// </para>
    /// <para>
    /// <c>cdpUrls</c> and <c>caIssuerUrls</c> are the CRL and issuer addresses the CA writes into
    /// the certificates it issues, empty when the CA has no public base address; <c>ocspUrls</c>
    /// likewise, and also empty when the CA does not answer OCSP (OCSP switched off for the
    /// instance or for the CA). No enrollment address is listed: a signed-in caller reads the ACME
    /// directory addresses from <c>GET /api/v1/user/acme</c>.
    /// </para>
    /// </remarks>
    [HttpGet]
    [ProducesResponseType(typeof(List<PublicCaListItem>), 200)]
    public async Task<IActionResult> ListCAs()
    {
        var cas = await db.CertificateAuthorities
            .Include(ca => ca.Certificate)
            .Where(ca => ca.Certificate != null
                && !(ca.Certificate.SubjectDN != null && ca.Certificate.SubjectDN.Contains("System Signing CA")))
            .AsNoTracking()
            .ToListAsync();

        var caCertIds = cas.Where(c => c.CertificateId.HasValue)
            .Select(c => c.CertificateId!.Value).ToList();
        var now = DateTime.UtcNow;
        var caIds = cas.Select(c => c.Id).ToList();
        var ocspOff = (await db.CaProtocolConfigs.AsNoTracking()
                .Where(pc => pc.Protocol == "OCSP" && !pc.IsEnabled && caIds.Contains(pc.CaId))
                .Select(pc => pc.CaId)
                .ToListAsync())
            .ToHashSet();

        var crls = await LatestCrlsAsync(caCertIds);
        var entryCounts = await EntryCountsAsync(crls
            .Where(c => !c.Key.IsDelta && c.Value.Id.HasValue)
            .Select(c => (c.Value.Id!.Value, c.Value.CrlNumber))
            .ToList());
        var intervals = await FullScheduleIntervalsAsync(caCertIds, now);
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
    /// Downloads a CA certificate by its serial number, as DER or PEM.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in, over plain HTTP as well as HTTPS. The answer is DER,
    /// <c>application/pkix-cert</c>, as a <c>.cer</c> file named after the CA's common name; send
    /// <c>Accept: application/x-pem-file</c> for PEM as a <c>.pem</c> file. 404 when no certificate
    /// has the serial or it is not a CA certificate (the same answer, so a leaf serial cannot be
    /// told from an unknown one), and for a certificate withdrawn from service: a link certificate
    /// of a root re-key, or a certificate of an abandoned root re-key, as on the short address
    /// <c>/ca/{serialOrLabel}</c>. A CA that is disabled, in a disabled space or beneath a
    /// disabled CA is served like any other: providing its certificate counts as answering.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the CA certificate, in hex.</param>
    [HttpGet("{serial}")]
    [ProducesResponseType(typeof(FileResult), 200, "application/pkix-cert", "application/x-pem-file")]
    [ProducesResponseType(404)]
    public async Task<IActionResult> GetCaCert(string serial)
    {
        var cert = await PublicCaLookup.BySerialAsync(certStore, db, serial, HttpContext.RequestAborted);
        if (cert == null)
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

/// <summary>One CA in the list of <c>GET /api/v1/public/ca</c>.</summary>
/// <remarks>Documents the object <see cref="PublicCaCertController.ListCAs"/> writes; the action does not use this type.</remarks>
public sealed record PublicCaListItem(
    string Name,
    string? Label,
    string Type,
    bool IsDefault,
    bool IsRoot,
    string SerialNumber,
    string SubjectDN,
    string Issuer,
    DateTime NotBefore,
    DateTime NotAfter,
    DateTime? LastCrlGenerated,
    long? CrlNumber,
    DateTime? CrlThisUpdate,
    DateTime? CrlNextUpdate,
    bool CrlStale,
    int? CrlEntryCount,
    int? CrlIntervalMinutes,
    bool DeltaCrlAvailable,
    string KeyAlgorithm,
    string KeySize,
    string SignatureAlgorithm,
    string Sha256Fingerprint,
    IReadOnlyList<string> CdpUrls,
    IReadOnlyList<string> OcspUrls,
    IReadOnlyList<string> CaIssuerUrls);
