using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// The short addresses of the distribution endpoints, <c>/ca</c>, <c>/crl</c> and <c>/ocsp</c>,
/// which a CA writes into the certificates it issues, so they are permanent and readable. The
/// <c>/tsa</c> short address is on <see cref="TsaController"/>.
/// </summary>
[ApiController]
[AllowAnonymous]
[NodeRole(ProcessRole.Validation)]
public class PublicShortUrlController(
    ICertificateStore certStore,
    ICrlService crlService,
    ModularCADbContext db) : ControllerBase
{
    /// <summary>
    /// The CA certificate <paramref name="serialOrLabel"/> names, found as on the long addresses
    /// (<see cref="PublicCaLookup.BySerialOrLabelAsync"/>): null (404) for a serial that is not a
    /// CA's, as for an unknown one, and for a withdrawn certificate.
    /// </summary>
    private Task<CertificateInfoModel?> ResolveCaCertAsync(string serialOrLabel)
        => PublicCaLookup.BySerialOrLabelAsync(certStore, db, serialOrLabel, HttpContext?.RequestAborted ?? default);

    /// <summary>
    /// Downloads a CA certificate, named by its serial number or by the CA's label.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in, over plain HTTP as well as HTTPS. A label names the certificate of the key the
    /// CA was created with, and <c>{label}.g{n}</c> the certificate of its key generation n. The
    /// answer is DER, <c>application/pkix-cert</c>, as a <c>.cer</c> file named after the CA's
    /// common name; with an <c>Accept</c> header that asks for PEM
    /// (<c>application/x-pem-file</c>), PEM as a <c>.pem</c> file.
    /// </para>
    /// <para>
    /// 404 when nothing matches, when the serial is that of a certificate that is not a CA's (the
    /// same answer as an unknown serial), and for a certificate withdrawn from service: a link
    /// certificate of a root re-key, or a certificate of an abandoned root re-key.
    /// A CA that is disabled, in a disabled space or beneath a disabled CA is served like any
    /// other: providing its certificate counts as answering.
    /// </para>
    /// </remarks>
    /// <param name="serialOrLabel">The certificate's serial number in hex, or the CA's label.</param>
    [HttpGet("/ca/{serialOrLabel}")]
    [ProducesResponseType(typeof(FileResult), 200, "application/pkix-cert", "application/x-pem-file")]
    public async Task<IActionResult> GetCaCert(string serialOrLabel)
    {
        var cert = await ResolveCaCertAsync(serialOrLabel);
        if (cert == null || !cert.IsCA) return NotFound();
        var serial = cert.SerialNumber;

        var cn = DownloadFilenameUtil.ExtractCn(cert.SubjectDN) ?? serial;
        var safeName = DownloadFilenameUtil.SafeDownloadFilename(cn, fallback: "ca-cert");
        var accept = Request.Headers.Accept.ToString().ToLowerInvariant();

        if (accept.Contains("application/x-pem-file") || accept.Contains("pem"))
        {
            var pemBytes = System.Text.Encoding.UTF8.GetBytes(cert.Pem);
            return File(pemBytes, "application/x-pem-file", $"{safeName}.pem");
        }

        var raw = await certStore.GetRawCertificateAsync(serial);
        if (raw == null || raw.Length == 0) return NotFound();
        // DER certs use .cer (Windows-recognized) to match the other download
        // endpoints; .crt is avoided for DER since it conventionally implies PEM.
        return File(raw, "application/pkix-cert", $"{safeName}.cer");
    }

    /// <summary>
    /// Downloads the latest full CRL of a CA, named by the serial number of its certificate or by
    /// its label.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in, over plain HTTP as well as HTTPS. The CA is found as on <c>/ca/{serialOrLabel}</c>.
    /// The answer is the DER CRL, <c>application/pkix-crl</c>, with <c>ETag</c>,
    /// <c>Last-Modified</c> and <c>Cache-Control: public, max-age</c> (half the time until the
    /// CA's next scheduled CRL, at least a minute), and 304 when <c>If-None-Match</c> names the
    /// current <c>ETag</c>. With an <c>Accept</c> header that asks for PEM, the CRL in PEM as a
    /// <c>.crl.pem</c> file, without the caching headers.
    /// </para>
    /// <para>
    /// 404 when no CA matches, for a withdrawn certificate, and when the CA has published no CRL.
    /// With CRLs switched off for the instance the route answers 503. A CA that is disabled, in a
    /// disabled space or beneath a disabled CA keeps publishing: its CRLs are served as before.
    /// </para>
    /// </remarks>
    /// <param name="serialOrLabel">The serial number of the CA's certificate in hex, or the CA's label.</param>
    [HttpGet("/crl/{serialOrLabel}")]
    [ProducesResponseType(typeof(FileResult), 200, "application/pkix-crl", "application/x-pem-file")]
    public async Task<IActionResult> GetCrl(string serialOrLabel)
    {
        var cert = await ResolveCaCertAsync(serialOrLabel);
        if (cert == null) return NotFound();

        var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
        var cn = DownloadFilenameUtil.ExtractCn(cert.SubjectDN) ?? cert.SerialNumber;
        var safeName = DownloadFilenameUtil.SafeDownloadFilename(cn, fallback: "crl");

        if (accept.Contains("application/x-pem-file") || accept.Contains("pem"))
        {
            var pem = await crlService.GetLatestCrlAsync(cert.CertificateId);
            if (pem == null) return NotFound();
            return File(System.Text.Encoding.UTF8.GetBytes(pem), "application/x-pem-file", $"{safeName}.crl.pem");
        }

        var blob = await crlService.GetLatestCrlRawAsync(cert.CertificateId);
        if (blob == null) return NotFound();
        return PublicCrlHttpHelper.ServeCrl(HttpContext, blob, "application/pkix-crl", $"{safeName}.crl");
    }

    /// <summary>
    /// Downloads the latest delta CRL of a CA, named by the serial number of its certificate or
    /// by its label.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Served as the full CRL on <c>/crl/{serialOrLabel}</c> is, DER by default and PEM when the
    /// <c>Accept</c> header asks for it, with the same 404 and 503 cases; 404 also when the CA has no
    /// delta CRL.
    /// </para>
    /// </remarks>
    /// <param name="serialOrLabel">The serial number of the CA's certificate in hex, or the CA's label.</param>
    [HttpGet("/crl/{serialOrLabel}/delta")]
    [ProducesResponseType(typeof(FileResult), 200, "application/pkix-crl", "application/x-pem-file")]
    public async Task<IActionResult> GetDeltaCrl(string serialOrLabel)
    {
        var cert = await ResolveCaCertAsync(serialOrLabel);
        if (cert == null) return NotFound();

        var accept = Request.Headers.Accept.ToString().ToLowerInvariant();
        var cn = DownloadFilenameUtil.ExtractCn(cert.SubjectDN) ?? cert.SerialNumber;
        var safeName = DownloadFilenameUtil.SafeDownloadFilename(cn, fallback: "crl");

        if (accept.Contains("application/x-pem-file") || accept.Contains("pem"))
        {
            var pem = await crlService.GetLatestDeltaCrlAsync(cert.CertificateId);
            if (pem == null) return NotFound();
            return File(System.Text.Encoding.UTF8.GetBytes(pem), "application/x-pem-file", $"{safeName}-delta.crl.pem");
        }

        var blob = await crlService.GetLatestDeltaCrlRawAsync(cert.CertificateId);
        if (blob == null) return NotFound();
        return PublicCrlHttpHelper.ServeCrl(HttpContext, blob, "application/pkix-crl", $"{safeName}-delta.crl");
    }

    /// <summary>
    /// Answers an OCSP request sent as the body of a POST, at the short address.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The short form of <c>POST /api/v1/public/ocsp</c> and
    /// <c>POST /api/v1/public/ocsp/ca/{caLabel}</c>, answered the same way: no sign-in, a DER OCSP
    /// request of at most 128 KB, a DER OCSP response (<c>application/ocsp-response</c>) with
    /// HTTP 200 whatever the OCSP status, and <c>Cache-Control: public, max-age=…</c> on a good
    /// answer. The CA is found from the issuer the request names; with a CA label in the path
    /// only that CA answers. Unlike the long form, any content type is read, and an empty body is
    /// answered with the OCSP status <c>malformedRequest</c> rather than 400.
    /// </para>
    /// <para>
    /// A delegated responder certificate configured for the CA must pass its checks, or the
    /// answer is <c>unauthorized</c>; without one the CA signs the response itself only when the
    /// security policy allows it. With OCSP switched off the route answers 503.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA to ask, on the route that names one.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact, AnsweredByAction = true)]
    [HttpPost("/ocsp")]
    [HttpPost("/ocsp/ca/{caLabel}")]
    [RequestSizeLimit(ModularCA.Core.Services.Ocsp.OcspRequestLimits.MaxPostBytes)]
    [ProducesResponseType(typeof(FileResult), 200, "application/ocsp-response")]
    public async Task<IActionResult> OcspPost(string? caLabel = null)
    {
        var ocspService = HttpContext.RequestServices.GetRequiredService<IOcspService>();
        var ct = HttpContext.RequestAborted;
        using var ms = new MemoryStream();
        await Request.Body.CopyToAsync(ms, ct);
        return await OcspHttp.AnswerAsync(HttpContext, ocspService, ms.ToArray(), caLabel, ct);
    }

    /// <summary>
    /// Answers an OCSP request carried, encoded, in the last path segment, at the short address.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The short form of <c>GET /api/v1/public/ocsp/{encodedRequest}</c> and
    /// <c>GET /api/v1/public/ocsp/ca/{caLabel}/{encodedRequest}</c>, answered the same way. The
    /// segment is the DER OCSP request in base64 or base64url; one that cannot be decoded is
    /// answered 400.
    /// </para>
    /// </remarks>
    /// <param name="encodedRequest">The DER OCSP request, base64 or base64url encoded.</param>
    /// <param name="caLabel">The label of the CA to ask, on the route that names one.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact, AnsweredByAction = true)]
    [HttpGet("/ocsp/{encodedRequest}")]
    [HttpGet("/ocsp/ca/{caLabel}/{encodedRequest}")]
    [RequestSizeLimit(8 * 1024)]
    [ProducesResponseType(typeof(FileResult), 200, "application/ocsp-response")]
    public async Task<IActionResult> OcspGet(string encodedRequest, string? caLabel = null)
    {
        var ocspService = HttpContext.RequestServices.GetRequiredService<IOcspService>();
        var ct = HttpContext.RequestAborted;
        if (!OcspGetDecoder.TryDecode(encodedRequest, out var requestBytes) || requestBytes == null)
            return OcspHttp.Malformed();
        return await OcspHttp.AnswerAsync(HttpContext, ocspService, requestBytes, caLabel, ct);
    }
}
