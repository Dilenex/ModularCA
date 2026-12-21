using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Core.Services;
using ModularCA.Shared.Interfaces;
using Serilog;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Enrollment;

using ModularCA.API.Filters;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Scep;

/// <summary>
/// SCEP (Simple Certificate Enrollment Protocol) endpoints per RFC 8894.
/// Uses a single URL with operation=value query parameter dispatching.
/// Enforces request size limits and returns protocol-appropriate CMS error responses.
/// </summary>
[ApiController]
[Route("api/v1/scep")]
[Route("api/v1/scep/{caLabel}")]
[Route("scep/{caLabel}")]
[AllowAnonymous]
[RequireUnlockedSigner]
[NodeRole(ProcessRole.Enrollment)]
public class ScepController(IScepService scepService) : ControllerBase
{
    /// <summary>
    /// Maximum allowed size for SCEP PKIOperation request bodies (512 KB).
    /// SCEP messages are CMS-enveloped and larger than raw CSRs.
    /// </summary>
    private const int MaxScepBodySize = 512 * 1024;

    /// <summary>
    /// Maximum allowed size for base64-encoded SCEP GET message parameter (512 KB).
    /// </summary>
    private const int MaxScepGetMessageSize = 512 * 1024;

    /// <summary>
    /// Answers a SCEP request sent by GET: <c>GetCACert</c>, <c>GetCACaps</c> or
    /// <c>PKIOperation</c> (RFC 8894).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The <c>operation</c> query parameter names the message, without regard to
    /// case. <c>GetCACert</c> answers with the CA's certificate: on its own, DER, as
    /// <c>application/x-x509-ca-cert</c>, or with the certificates of the CAs above it as a
    /// certs-only PKCS#7, as <c>application/x-x509-ca-ra-cert</c>; a CA with no stored
    /// certificate is refused. <c>GetCACaps</c> answers in <c>text/plain</c>, one per line:
    /// <c>POSTPKIOperation</c>, <c>SHA-256</c>, <c>SHA-512</c>, <c>AES</c>, <c>SCEPStandard</c>
    /// and <c>Renewal</c>. <c>PKIOperation</c> takes the CMS message,
    /// base64-encoded, in the <c>message</c> query parameter (at most 512 KB, 413 past it), and is
    /// answered as the POST form is, under the same instance modes: a <c>CertPoll</c>
    /// (<c>GetCertInitial</c>) is answered in maintenance mode and refused with 503 in DR mode, and
    /// every other message is refused with 503 in both. The other two are answered in every mode.
    /// </para>
    /// <para>
    /// A CA that is disabled, or in a disabled space, answers all three while SCEP is on for it: it
    /// stops issuing but keeps responding, so <c>GetCACert</c> and <c>GetCACaps</c> are answered as
    /// usual (the same capability list), a poll is answered, and a <c>PKCSReq</c> or
    /// <c>RenewalReq</c> gets a failure <c>CertRep</c> (<c>badRequest</c>).
    /// </para>
    /// <para>
    /// 400 for a missing or unknown <c>operation</c>, a missing or undecodable <c>message</c>, and,
    /// with a generic error, for a CA that does not exist, an SSH CA, a CA with SCEP switched off or
    /// without a signing and a certificate profile, and one whose signing profile issues from
    /// another CA. A <c>PKIOperation</c> message the CA can open but refuses
    /// is answered with a failure <c>CertRep</c>, as by the POST form. 409 with <c>error</c> and
    /// <c>reason</c> when SCEP cannot run on the CA because its key is not RSA: a SCEP client
    /// encrypts its request to the CA with RSA key transport. For a CA that is disabled, or in a
    /// disabled space, <c>GetCACert</c> and <c>GetCACaps</c> give the generic 400 instead, as for a
    /// CA that does not exist. 503 while SCEP is switched off for
    /// the instance (its feature flag), and while the signer is locked or unreachable.
    /// </para>
    /// </remarks>
    /// <param name="operation">The SCEP message: <c>GetCACert</c>, <c>GetCACaps</c> or <c>PKIOperation</c>.</param>
    /// <param name="message">For <c>PKIOperation</c>, the base64-encoded CMS message; not read for the others.</param>
    /// <param name="caLabel">The label of the CA addressed; absent on <c>/api/v1/scep</c>, which serves the default CA.</param>
    /// <returns>The CA certificate or chain, the capability list, or a <c>CertRep</c>.</returns>
    // GetCACert and GetCACaps only read, and are answered in every mode. PKIOperation by GET
    // asks the gate itself, by message type (ModeOperationOf).
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue, AnsweredByAction = true)]
    [HttpGet]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-x509-ca-cert", "application/x-x509-ca-ra-cert", "text/plain", "application/x-pki-message")]
    public async Task<IActionResult> Get([FromQuery] string operation, [FromQuery] string? message, string? caLabel = null)
    {
        if (string.IsNullOrWhiteSpace(operation))
        {
            MetricsService.ScepRequestsTotal.WithLabels("unknown", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            return BadRequest("Missing required 'operation' query parameter.");
        }

        IActionResult result;
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            result = operation.ToLowerInvariant() switch
            {
                "getcacert" => await HandleGetCaCert(caLabel),
                "getcacaps" => await HandleGetCaCaps(caLabel),
                "pkioperation" => await HandlePkiOperationGet(message, caLabel),
                _ => BadRequest($"Unknown SCEP operation: {operation}")
            };
        }
        catch (ProtocolIncompatibleException ex)
        {
            MetricsService.ScepRequestsTotal.WithLabels(MetricsService.ScepOperationLabel(operation), "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            MetricsService.ProtocolErrorsTotal.WithLabels("SCEP", "incompatible_ca").Inc();
            return Incompatible(ex);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            Log.Error(ex, "SCEP GET operation failed");
            MetricsService.ScepRequestsTotal.WithLabels(MetricsService.ScepOperationLabel(operation), "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            MetricsService.ProtocolErrorsTotal.WithLabels("SCEP", "invalid_operation").Inc();
            return BadRequest(new { error = "SCEP operation failed. Contact administrator if the problem persists." });
        }
        catch (Exception ex) when (ex.GetType().Name.Contains("Asn1")
            || ex.GetType().Name.Contains("Cms")
            || ex.GetType().Name.Contains("IOException"))
        {
            Log.Error(ex, "SCEP GET received invalid message");
            MetricsService.ScepRequestsTotal.WithLabels(MetricsService.ScepOperationLabel(operation), "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            MetricsService.ProtocolErrorsTotal.WithLabels("SCEP", "invalid_message").Inc();
            return BadRequest(new { error = "SCEP operation failed. Contact administrator if the problem persists." });
        }

        stopwatch.Stop();
        // Infer ok/error outcome from the action result's HTTP status. ObjectResult and
        // StatusCodeResult both expose StatusCode.
        int? statusCode = result switch
        {
            ObjectResult obj => obj.StatusCode,
            StatusCodeResult sc => sc.StatusCode,
            _ => null
        };
        var outcomeStatus = statusCode is >= 400 ? "error" : "ok";
        MetricsService.ScepRequestsTotal.WithLabels(MetricsService.ScepOperationLabel(operation), outcomeStatus).Inc();
        MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", outcomeStatus).Inc();
        MetricsService.ProtocolRequestDuration.WithLabels("SCEP").Observe(stopwatch.Elapsed.TotalSeconds);
        return result;
    }

    /// <summary>
    /// Answers a SCEP <c>PKIOperation</c> sent by POST, the form <c>GetCACaps</c> offers as
    /// <c>POSTPKIOperation</c> (RFC 8894).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The body is the CMS message, binary, as <c>application/x-pki-message</c> or
    /// <c>application/octet-stream</c> (or with no content type), at most 512 KB. The answer is a
    /// <c>CertRep</c> signed with the CA's key, <c>application/x-pki-message</c>. A SUCCESS answer
    /// carries the certificate and its issuers as a certs-only PKCS#7 inside an EnvelopedData
    /// encrypted to the certificate the request was signed with (RFC 8894): by RSA key transport
    /// (PKCS#1 v1.5) for an RSA key of at least 2048 bits, by ECDH key agreement (RFC 5753) for a
    /// P-256, P-384 or P-521 key, with AES-CBC of the key size the request's own envelope used, or
    /// AES-128 when it used anything else. A <c>PKCSReq</c>, <c>RenewalReq</c> or
    /// <c>GetCertInitial</c> signed with any other key (a shorter RSA key, another curve, Ed25519,
    /// Ed448, ML-DSA, SLH-DSA, composite), which cannot receive the encrypted answer, is refused with
    /// <c>badAlg</c> before anything is stored or issued. So is a first enrollment that would await
    /// approval for a key of that kind, signed with an RSA key, since only a poll signed with the
    /// requested key could collect it. A certificate the CA issued but could not encrypt the answer
    /// for is answered <c>badAlg</c> as well, and audited as issued and not delivered. A <c>PKCSReq</c>
    /// enrolls: as a first enrollment it must carry a challenge password (an enrollment token made
    /// for SCEP) unless the CA's SCEP configuration lets it go without; as a re-enrollment it is
    /// signed with the certificate it replaces, which this CA issued and has not revoked. A
    /// <c>RenewalReq</c> renews only: it must be signed with an end-entity certificate issued
    /// directly by this CA's key, unrevoked, within its validity and on record, issued under the
    /// certificate profile the CA's SCEP configuration names now (a certificate from before that
    /// profile was changed is not renewed), not one of the CA's service certificates or the Web TLS
    /// certificate, and not renewed before, asking for the same subject and only names that
    /// certificate holds. It is refused otherwise (<c>badCertId</c> for a signer this CA did not
    /// issue, <c>badRequest</c> for the rest); a <c>PKCSReq</c> signed with a certificate this CA
    /// issued gets the same checks. A request that waits for approval is answered PENDING,
    /// and <c>GetCertInitial</c> asks after it and collects the certificate, signed with the key
    /// of the request or, after a renewal, of the certificate renewed. A CA that is disabled, or in
    /// a disabled space, refuses a <c>PKCSReq</c> and a <c>RenewalReq</c> with <c>badRequest</c> and
    /// still answers <c>GetCertInitial</c>. A message this server
    /// cannot accept, of another type or failing a check, is answered with a failure
    /// <c>CertRep</c> (<c>badMessageCheck</c>, <c>badRequest</c>, <c>badCertId</c> or
    /// <c>badAlg</c>) rather than an HTTP error.
    /// </para>
    /// <para>
    /// 400 for another content type, an empty body and a message that cannot be read at all, and,
    /// with a generic error, for a CA that does not exist or does not serve SCEP (as for the GET
    /// form); 413 past 512 KB. 409 with <c>error</c> and <c>reason</c> when SCEP cannot run on the
    /// CA because its key is not RSA. 503 in DR mode; in maintenance mode 503 for every message but
    /// a <c>CertPoll</c> (<c>GetCertInitial</c>), which only asks after a request already made and
    /// hands out a certificate already issued, and so is answered as long as the CA can sign the
    /// answer; 503 too while SCEP is switched off for the instance, and while the signer is locked
    /// or unreachable.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA addressed; absent on <c>/api/v1/scep</c>, which serves the default CA.</param>
    /// <returns>A <c>CertRep</c>.</returns>
    // One route carries enrollment and polling, so the action asks the gate itself once it has
    // read which this is (ModeOperationOf).
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue, AnsweredByAction = true)]
    [HttpPost]
    [RequestSizeLimit(MaxScepBodySize)]
    [ProducesResponseType(typeof(FileResult), 200, "application/x-pki-message")]
    public async Task<IActionResult> Post(string? caLabel = null)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();

        // Validate content type — SCEP POST should be application/x-pki-message or binary
        var contentType = Request.ContentType;
        if (!string.IsNullOrEmpty(contentType)
            && !contentType.Contains("application/x-pki-message", StringComparison.OrdinalIgnoreCase)
            && !contentType.Contains("application/octet-stream", StringComparison.OrdinalIgnoreCase))
        {
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            return BadRequest("Invalid content type. Expected application/x-pki-message.");
        }

        using var ms = new MemoryStream();
        await Request.Body.CopyToAsync(ms);
        var cmsRequest = ms.ToArray();

        if (cmsRequest.Length == 0)
        {
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            return BadRequest("Empty SCEP PKIOperation request body.");
        }

        if (cmsRequest.Length > MaxScepBodySize)
        {
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            return StatusCode(413, "SCEP request body exceeds maximum allowed size.");
        }

        if (await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                HttpContext, ModeOperationOf(cmsRequest), "This SCEP request") is { } modeRefusal)
            return modeRefusal;

        try
        {
            var cmsResponse = await scepService.PkiOperationAsync(cmsRequest, caLabel, HttpContext.Connection.RemoteIpAddress?.ToString());
            stopwatch.Stop();
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "ok").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "ok").Inc();
            MetricsService.ProtocolRequestDuration.WithLabels("SCEP").Observe(stopwatch.Elapsed.TotalSeconds);
            return File(cmsResponse, "application/x-pki-message");
        }
        catch (ProtocolIncompatibleException ex)
        {
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            MetricsService.ProtocolErrorsTotal.WithLabels("SCEP", "incompatible_ca").Inc();
            return Incompatible(ex);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            // SCEP errors should ideally be CMS failure responses, but if we cannot
            // even parse the request we must fall back to HTTP-level errors.
            Log.Error(ex, "SCEP POST operation failed");
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            MetricsService.ProtocolErrorsTotal.WithLabels("SCEP", "invalid_operation").Inc();
            return BadRequest(new { error = "SCEP operation failed. Contact administrator if the problem persists." });
        }
        catch (Exception ex) when (ex.GetType().Name.Contains("Asn1")
            || ex.GetType().Name.Contains("Cms")
            || ex.GetType().Name.Contains("IOException"))
        {
            Log.Error(ex, "SCEP POST received invalid CMS message");
            MetricsService.ScepRequestsTotal.WithLabels("PKIOperation", "error").Inc();
            MetricsService.ProtocolRequestsTotal.WithLabels("SCEP", "error").Inc();
            MetricsService.ProtocolErrorsTotal.WithLabels("SCEP", "invalid_message").Inc();
            return BadRequest(new { error = "SCEP operation failed. Contact administrator if the problem persists." });
        }
    }

    /// <summary>
    /// The answer when SCEP cannot run on the addressed CA: 409 with the reason in words, since
    /// no CertRep can carry it and the client could not have built a request this CA could open.
    /// The service has already logged it and written the audit row.
    /// </summary>
    private ObjectResult Incompatible(ProtocolIncompatibleException ex)
        => Conflict(new { error = ex.Message, reason = ex.Advisory.Reason });

    /// <summary>
    /// Handles GetCACert — returns the CA certificate or certificate chain.
    /// </summary>
    private async Task<IActionResult> HandleGetCaCert(string? caLabel)
    {
        var (data, isPkcs7) = await scepService.GetCaCertAsync(caLabel, HttpContext.Connection.RemoteIpAddress?.ToString());
        var contentType = isPkcs7 ? "application/x-x509-ca-ra-cert" : "application/x-x509-ca-cert";
        return File(data, contentType);
    }

    /// <summary>
    /// Handles GetCACaps — returns the capabilities of the addressed CA.
    /// </summary>
    private async Task<IActionResult> HandleGetCaCaps(string? caLabel)
    {
        var caps = await scepService.GetCaCapsAsync(caLabel, HttpContext.Connection.RemoteIpAddress?.ToString());
        return Content(caps, "text/plain");
    }

    /// <summary>
    /// Handles PKIOperation via GET by decoding the base64 message parameter.
    /// Validates message size and encoding before delegating to the service.
    /// </summary>
    private async Task<IActionResult> HandlePkiOperationGet(string? message, string? caLabel)
    {
        if (string.IsNullOrWhiteSpace(message))
            return BadRequest("Missing 'message' parameter for PKIOperation.");

        if (message.Length > MaxScepGetMessageSize)
            return StatusCode(413, "SCEP GET message parameter exceeds maximum allowed size.");

        byte[] cmsRequest;
        try
        {
            cmsRequest = Convert.FromBase64String(message);
        }
        catch (FormatException)
        {
            return BadRequest("Invalid base64 encoding in PKIOperation message parameter.");
        }

        if (await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                HttpContext, ModeOperationOf(cmsRequest), "This SCEP request") is { } modeRefusal)
            return modeRefusal;

        var cmsResponse = await scepService.PkiOperationAsync(cmsRequest, caLabel, HttpContext.Connection.RemoteIpAddress?.ToString());
        return File(cmsResponse, "application/x-pki-message");
    }

    /// <summary>
    /// The mode class of a SCEP PKIOperation, read by
    /// <see cref="ModularCA.Core.Services.Scep.ScepService.IsCertPoll"/> from the messageType the
    /// service dispatches on: a <c>CertPoll</c>
    /// (<c>GetCertInitial</c>, 20) is a fact, since it never issues and its answer is a CertRep the
    /// CA signs, as an OCSP answer is; it goes on in maintenance mode and stops in DR mode.
    /// Everything else, and a message that cannot be read, is an enrollment, the stricter answer.
    /// </summary>
    /// <param name="cmsRequest">The PKIOperation message, a CMS SignedData.</param>
    internal static ModularCA.Shared.Modes.ModeOperation ModeOperationOf(byte[] cmsRequest)
    {
        return ModularCA.Core.Services.Scep.ScepService.IsCertPoll(cmsRequest)
            ? ModularCA.Shared.Modes.ModeOperation.Fact
            : ModularCA.Shared.Modes.ModeOperation.Issue;
    }
}
