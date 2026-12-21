using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Core.Services;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// The timestamp service (RFC 3161): signs a timestamp token over a hash the caller sends.
/// </summary>
[ApiController]
[Route("api/v1/public/tsa")]
[Route("api/v1/public/tsa/{caLabel}")]
[AllowAnonymous]
[NodeRole(ProcessRole.Enrollment)]
public class TsaController(ITimestampService timestampService) : ControllerBase
{
    /// <summary>
    /// Answers an RFC 3161 timestamp request with a timestamp token signed by a CA's timestamp
    /// certificate.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in, over plain HTTP as well as HTTPS. The body is a DER timestamp request
    /// (<c>application/timestamp-query</c>, at most 16 KB); an empty body is answered 400, and
    /// another content type 415. The
    /// answer is a DER timestamp response, <c>application/timestamp-reply</c>. With a CA label in
    /// the path that CA's timestamp service answers, if the CA is enabled; without one the
    /// default CA's, and with no CA marked default the request is rejected.
    /// </para>
    /// <para>
    /// The token names the instance's TSA policy (Policy OID under Time-Stamp Authority on the
    /// Settings page, by default <c>1.3.6.1.4.1.66874.1.5.1</c>). A request the service cannot serve gets a response with
    /// status rejection, not an HTTP error: failInfo <c>badAlg</c> when the message imprint is not
    /// SHA-256, SHA-384 or SHA-512; <c>unacceptedPolicy</c> when the request names another policy;
    /// <c>systemFailure</c> for a request that cannot be decoded, a CA with no usable timestamp
    /// certificate, and a CA whose timestamp key is Ed448, which cannot sign a timestamp token on
    /// this server (use a CA with an RSA, ECDSA or Ed25519 key). In DR mode the route answers 503.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA whose timestamp service answers; omitted for the default CA.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost]
    [Consumes("application/timestamp-query")]
    [RequestSizeLimit(16 * 1024)]
    [ProducesResponseType(typeof(FileResult), 200, "application/timestamp-reply")]
    public async Task<IActionResult> Timestamp(string? caLabel = null)
    {
        using var ms = new MemoryStream();
        await Request.Body.CopyToAsync(ms);
        var tsqBytes = ms.ToArray();

        if (tsqBytes.Length == 0)
            return BadRequest("Empty timestamp request body.");

        MetricsService.TsaRequests.WithLabels("ok").Inc();
        MetricsService.ProtocolRequestsTotal.WithLabels("TSA", "ok").Inc();
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var tsrBytes = await timestampService.ProcessTimestampRequestAsync(tsqBytes, caLabel);
        stopwatch.Stop();
        MetricsService.ProtocolRequestDuration.WithLabels("TSA").Observe(stopwatch.Elapsed.TotalSeconds);
        return File(tsrBytes, "application/timestamp-reply");
    }

    /// <summary>
    /// Answers a timestamp request at the short address.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The short form of <c>POST /api/v1/public/tsa</c> and <c>POST /api/v1/public/tsa/{caLabel}</c>,
    /// answered the same way, with a body of at most 16 KB. Unlike the long form it reads any
    /// content type, and an empty body is answered with a rejection response rather than 400.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA whose timestamp service answers; omitted for the default CA.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Fact)]
    [HttpPost("/tsa")]
    [HttpPost("/tsa/{caLabel}")]
    [RequestSizeLimit(16 * 1024)]
    [ProducesResponseType(typeof(FileResult), 200, "application/timestamp-reply")]
    public async Task<IActionResult> TimestampShortUrl(string? caLabel = null)
    {
        using var ms = new MemoryStream();
        await Request.Body.CopyToAsync(ms);
        var response = await timestampService.ProcessTimestampRequestAsync(ms.ToArray(), caLabel);
        return File(response, "application/timestamp-reply");
    }
}
