using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Net.Http.Headers;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// The CRL distribution points: the latest full and delta CRL of a CA, DER-encoded, by the
/// serial number of the CA's certificate, with caching headers.
/// </summary>
[ApiController]
[Route("api/v1/public/crl")]
[AllowAnonymous]
[NodeRole(ProcessRole.Validation)]
public class PublicCrlController(ICrlService crlService, ICertificateStore certStore, ModularCADbContext db) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    /// <summary>
    /// Downloads the latest full CRL of a CA, named by the serial number of the CA's certificate.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in, over plain HTTP as well as HTTPS. The answer is the DER CRL,
    /// <c>application/pkix-crl</c>, as a file named after the CA's common name.
    /// </para>
    /// <para>
    /// It carries <c>ETag</c> (from the CRL number), <c>Last-Modified</c> (the CRL's thisUpdate)
    /// and <c>Cache-Control: public, max-age</c> of half the time until the CA's next scheduled
    /// CRL, or until the CRL's nextUpdate when no run is scheduled, and never less than a minute.
    /// A request whose <c>If-None-Match</c> names the current <c>ETag</c> is answered 304.
    /// </para>
    /// <para>
    /// 404 when no certificate has the serial, when it is not a CA certificate (the same answer,
    /// so a leaf serial cannot be told from an unknown one), when the certificate is withdrawn (a
    /// link certificate of a root re-key, or a certificate of an abandoned root re-key), or when the
    /// CA has not published one. With CRLs switched off for the instance the route answers 503. A
    /// CA that is disabled, in a disabled space or beneath a disabled CA keeps publishing: its CRLs
    /// are served as before.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the CA's certificate, in hex.</param>
    [HttpGet("{serial}")]
    [ProducesResponseType(typeof(FileResult), 200, "application/pkix-crl")]
    public async Task<IActionResult> GetCrl(string serial)
    {
        var ct = HttpContext.RequestAborted;
        var cert = await PublicCaLookup.BySerialAsync(certStore, _db, serial, ct);
        if (cert == null)
            return NotFound();

        var blob = await crlService.GetLatestCrlRawAsync(cert.CertificateId);
        if (blob == null)
            return NotFound();

        var cn = DownloadFilenameUtil.ExtractCn(cert.SubjectDN) ?? serial;
        var safeName = DownloadFilenameUtil.SafeDownloadFilename(cn, fallback: "crl");

        return PublicCrlHttpHelper.ServeCrl(HttpContext, blob, contentType: "application/pkix-crl", fileName: $"{safeName}.crl");
    }

    /// <summary>
    /// Downloads the latest delta CRL of a CA, named by the serial number of the CA's certificate.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A delta CRL lists only the changes since the full CRL it is based on (RFC 5280, section
    /// 5.2.4). It is served as the full CRL is: DER, <c>application/pkix-crl</c>, with the same
    /// caching headers and the same 304, and the same 404 and 503 cases; also 404 when the CA has
    /// no delta CRL.
    /// </para>
    /// </remarks>
    /// <param name="serial">The serial number of the CA's certificate, in hex.</param>
    [HttpGet("{serial}/delta")]
    [ProducesResponseType(typeof(FileResult), 200, "application/pkix-crl")]
    public async Task<IActionResult> GetDeltaCrl(string serial)
    {
        var ct = HttpContext.RequestAborted;
        var cert = await PublicCaLookup.BySerialAsync(certStore, _db, serial, ct);
        if (cert == null)
            return NotFound();

        var blob = await crlService.GetLatestDeltaCrlRawAsync(cert.CertificateId);
        if (blob == null)
            return NotFound();

        var cn = DownloadFilenameUtil.ExtractCn(cert.SubjectDN) ?? serial;
        var safeName = DownloadFilenameUtil.SafeDownloadFilename(cn, fallback: "crl");

        return PublicCrlHttpHelper.ServeCrl(HttpContext, blob, contentType: "application/pkix-crl", fileName: $"{safeName}-delta.crl");
    }
}

/// <summary>
/// Shared HTTP helper for serving CRLs with caching headers, so
/// both <see cref="PublicCrlController"/> and <see cref="PublicShortUrlController"/> share
/// identical 304 / ETag / Cache-Control behavior.
/// </summary>
internal static class PublicCrlHttpHelper
{
    public static IActionResult ServeCrl(HttpContext context, CrlBlob blob, string contentType, string fileName)
    {
        var etag = $"\"crl-{blob.CrlNumber}\"";
        var lastModified = blob.ThisUpdate.ToUniversalTime();

        // Honor If-None-Match → 304
        var ifNoneMatch = context.Request.Headers[HeaderNames.IfNoneMatch].ToString();
        if (!string.IsNullOrEmpty(ifNoneMatch) && ifNoneMatch.Contains(etag, StringComparison.Ordinal))
        {
            SetCrlCacheHeaders(context, etag, lastModified, blob);
            context.Response.StatusCode = StatusCodes.Status304NotModified;
            return new EmptyResult();
        }

        SetCrlCacheHeaders(context, etag, lastModified, blob);
        return new FileContentResult(blob.Der, contentType) { FileDownloadName = fileName };
    }

    /// <summary>
    /// Caches a CRL for half the time until its replacement is due, at least a minute: to the
    /// schedule's next run, not <c>nextUpdate</c>, which is later by the overlap, so a cache does not
    /// hold an old CRL through it. With no run to come (schedule off, key retired) to nextUpdate.
    /// </summary>
    private static void SetCrlCacheHeaders(HttpContext context, string etag, DateTime lastModified, CrlBlob blob)
    {
        var maxAgeSeconds = MaxAgeSeconds(blob, DateTime.UtcNow);
        context.Response.Headers[HeaderNames.CacheControl] = $"public, max-age={maxAgeSeconds}";
        context.Response.Headers[HeaderNames.ETag] = etag;
        context.Response.Headers[HeaderNames.LastModified] = lastModified.ToString("R");
    }

    /// <summary>The <c>max-age</c> of <paramref name="blob"/> at <paramref name="nowUtc"/>.</summary>
    internal static long MaxAgeSeconds(CrlBlob blob, DateTime nowUtc)
    {
        var until = blob.NextRun is DateTime run && run < blob.NextUpdate ? run : blob.NextUpdate;
        return (long)Math.Max(60, (DateTime.SpecifyKind(until, DateTimeKind.Utc) - nowUtc).TotalSeconds / 2);
    }
}
