using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Serilog;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// Receives the Content Security Policy violation reports browsers send: the policy the
/// instance sends names this address as its <c>report-uri</c>.
/// <para>
/// Nothing is stored, since a report is untrusted input: the first 8 KB are written to the
/// server log as a warning and the rest is dropped, so a log monitor can notice a policy being
/// broken. One address may send 60 reports in five minutes, and gets 429 after that, so the
/// sink cannot be used to fill the log.
/// </para>
/// </summary>
[ApiController]
[AllowAnonymous]
[Route("api/v1/public/csp-report")]
[NodeRole(ProcessRole.Control)]
public class CspReportController : ControllerBase
{
    private const int MaxBodyBytes = 8 * 1024; // 8 KB — plenty for a report-uri payload

    /// <summary>
    /// Receives a Content Security Policy violation report from a browser.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in; allowed in every instance mode. The body is the report, as
    /// <c>application/csp-report</c>, <c>application/json</c> or <c>application/reports+json</c>.
    /// Nothing is stored: the first 8 KB of the report are written to the server log as a
    /// warning, with the sender's address and user agent, and the rest is dropped.
    /// </para>
    /// <para>
    /// The answer is 204 with no body whatever the report holds, so a misbehaving browser has
    /// nothing to retry on. 429 once one address has sent 60 reports in five minutes.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost]
    [Consumes("application/csp-report", "application/json", "application/reports+json")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> ReportAsync()
    {
        try
        {
            Request.EnableBuffering();
            using var reader = new StreamReader(Request.Body, System.Text.Encoding.UTF8, leaveOpen: true);
            var buffer = new char[MaxBodyBytes];
            var read = await reader.ReadBlockAsync(buffer, 0, buffer.Length);
            var body = new string(buffer, 0, read);

            var remote = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "-";
            var ua = Request.Headers.UserAgent.ToString();
            Log.Warning(
                "CSP violation report received from {RemoteIp} ua={UserAgent} bodyBytes={BodyBytes} body={Body}",
                remote,
                ua.Length > 256 ? ua[..256] : ua,
                read,
                body);
        }
        catch
        {
            // Never propagate parse errors — CSP reports are best-effort diagnostics.
        }

        return NoContent();
    }
}
