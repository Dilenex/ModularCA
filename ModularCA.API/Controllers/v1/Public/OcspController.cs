using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Core.Services;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// The OCSP responder (RFC 6960): answers whether a certificate the instance issued is good,
/// revoked or unknown.
/// </summary>
[ApiController]
[Route("api/v1/public/ocsp")]
[Route("api/v1/public/ocsp/ca/{caLabel}")]
[AllowAnonymous]
[NodeRole(ProcessRole.Validation)]
public class OcspController(IOcspService ocspService) : ControllerBase
{
    private const string OcspRequestContentType = "application/ocsp-request";

    /// <summary>
    /// Answers an OCSP request sent as the body of a POST.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The body is a DER-encoded OCSP request with the content type
    /// <c>application/ocsp-request</c>, at most 128 KB: an unsigned request is under 1 KB, and one
    /// signed with a post-quantum certificate runs to tens of kilobytes. An empty body is answered
    /// 400. The answer is a DER OCSP response, <c>application/ocsp-response</c>.
    /// </para>
    /// <para>
    /// The CA is found from the issuer named in the request. On the route that ends in a CA label
    /// (<c>/ocsp/ca/{caLabel}</c>) only that CA answers; a request about another CA's certificate
    /// gets the OCSP status <c>unauthorized</c>. A request whose single requests name more than one
    /// issuer, or a CA the instance does not hold, is also <c>unauthorized</c>. The address a CA
    /// writes into the certificates it issues is the short <c>/ocsp</c>.
    /// </para>
    /// <para>
    /// Refusals are OCSP responses with HTTP 200, not HTTP errors: <c>malformedRequest</c> for a
    /// request that cannot be read, <c>sigRequired</c> when the security policy requires signed
    /// requests and this one is not, <c>tryLater</c> when the CA is revoked or expired or its OCSP
    /// is switched off, and while the instance is in DR mode. A CA that is disabled, in a disabled
    /// space or beneath a disabled CA answers as an enabled one does: normally while its OCSP is
    /// on, <c>tryLater</c> when it is off. Its responder certificate is still reissued and renewed
    /// while its OCSP is on, the one certificate such a CA signs, so it keeps answering. A good answer carries
    /// <c>Cache-Control: public, max-age=…</c>, the seconds until the response's next update.
    /// With OCSP switched off the route answers 503. It is served over plain HTTP as well as HTTPS.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA to ask, on the route that names one.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact, AnsweredByAction = true)]
    [HttpPost]
    [Consumes(OcspRequestContentType)]
    [RequestSizeLimit(ModularCA.Core.Services.Ocsp.OcspRequestLimits.MaxPostBytes)]
    [ProducesResponseType(typeof(FileResult), 200, "application/ocsp-response")]
    public async Task<IActionResult> Post(string? caLabel = null)
    {
        var ct = HttpContext.RequestAborted;
        using var ms = new MemoryStream();
        await Request.Body.CopyToAsync(ms, ct);
        var derRequest = ms.ToArray();

        if (derRequest.Length == 0)
            return OcspHttp.Malformed();

        return await OcspHttp.AnswerAsync(HttpContext, ocspService, derRequest, caLabel, ct);
    }

    /// <summary>
    /// Answers an OCSP request carried, encoded, in the last path segment.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The segment is the DER OCSP request in base64 or base64url (RFC 6960, appendix
    /// A.1); one that cannot be decoded is answered 400. Otherwise it is answered exactly as the
    /// POST form is: a DER OCSP response, <c>application/ocsp-response</c>, with HTTP 200 whatever
    /// the OCSP status, and <c>Cache-Control: public, max-age=…</c> on a good answer. On the route
    /// that ends in a CA label only that CA answers.
    /// </para>
    /// </remarks>
    /// <param name="encodedRequest">The DER OCSP request, base64 or base64url encoded.</param>
    /// <param name="caLabel">The label of the CA to ask, on the route that names one.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact, AnsweredByAction = true)]
    [HttpGet("{encodedRequest}")]
    [RequestSizeLimit(8 * 1024)]
    [ProducesResponseType(typeof(FileResult), 200, "application/ocsp-response")]
    public async Task<IActionResult> Get(string encodedRequest, string? caLabel = null)
    {
        var ct = HttpContext.RequestAborted;
        if (!OcspGetDecoder.TryDecode(encodedRequest, out var derRequest) || derRequest == null)
            return OcspHttp.Malformed();

        return await OcspHttp.AnswerAsync(HttpContext, ocspService, derRequest, caLabel, ct);
    }
}

/// <summary>
/// The answer both OCSP address families give, the long <c>/api/v1/public/ocsp</c> and the short
/// <c>/ocsp</c> a CA writes into its certificates: the same service call, the same metrics and the
/// same <c>Cache-Control</c>, so the address a relying party follows never changes the answer.
/// </summary>
internal static class OcspHttp
{
    private const string OcspResponseContentType = "application/ocsp-response";

    /// <summary>
    /// Runs <paramref name="derRequest"/> through <paramref name="ocspService"/> and answers with the
    /// DER response; records the request, its outcome and its duration, and sets
    /// <c>Cache-Control: public, max-age</c> on a good answer that has a next update.
    /// </summary>
    public static async Task<IActionResult> AnswerAsync(HttpContext http, IOcspService ocspService, byte[] derRequest, string? caLabel, CancellationToken ct)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var result = new OcspProcessingResult { CaLabel = caLabel ?? string.Empty };
        try
        {
            var derResponse = await ocspService.ProcessOcspRequestAsync(derRequest, caLabel, result, ct);
            stopwatch.Stop();
            RecordMetrics(result, stopwatch);
            if (result.Status == "ok" && result.CacheMaxAgeSeconds > 0)
                http.Response.Headers.CacheControl = $"public, max-age={result.CacheMaxAgeSeconds}";
            return new FileContentResult(derResponse, OcspResponseContentType);
        }
        catch
        {
            stopwatch.Stop();
            if (result.Status == "unknown") result.Status = "internalError";
            RecordMetrics(result, stopwatch);
            throw;
        }
    }

    /// <summary>Records a request that could not be read as OCSP and answers 400.</summary>
    public static IActionResult Malformed()
    {
        MetricsService.OcspRequests.WithLabels("malformedRequest", string.Empty).Inc();
        MetricsService.ProtocolRequestsTotal.WithLabels("OCSP", "error").Inc();
        return new BadRequestResult();
    }

    private static void RecordMetrics(OcspProcessingResult result, System.Diagnostics.Stopwatch stopwatch)
    {
        MetricsService.OcspRequests.WithLabels(result.Status, result.CaLabel).Inc();
        MetricsService.ProtocolRequestsTotal
            .WithLabels("OCSP", result.Status == "ok" ? "ok" : "error").Inc();
        MetricsService.ProtocolRequestDuration.WithLabels("OCSP").Observe(stopwatch.Elapsed.TotalSeconds);
    }
}
