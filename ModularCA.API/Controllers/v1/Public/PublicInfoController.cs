using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Shared.Models.Config;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// Public (unauthenticated) endpoint that exposes non-sensitive deployment
/// identity: the operator-configured public domain, the canonical HTTPS base
/// URL, and the AGPL source offer every UI renders. It does not say which
/// protocols the deployment serves; a signed-in caller reads that from the
/// console's own endpoints.
/// </summary>
[ApiController]
[Route("api/v1/public/info")]
[AllowAnonymous]
[NodeRole(ProcessRole.Control)]
public class PublicInfoController(SystemConfig config) : ControllerBase
{
    private readonly SystemConfig _config = config;

    /// <summary>
    /// Returns <c>{ publicDomain, publicHttpsBaseUrl, sourceCodeUrl, license }</c>.
    /// <c>publicHttpsBaseUrl</c> is always an HTTPS URL. When <c>Https.PublicDomain</c> is unset
    /// (setup mode) it is the request's host: as requested over HTTPS, and over plain HTTP the
    /// origin a plain-HTTP request is redirected to (<see cref="HttpsRedirectTarget"/>, the rule
    /// <c>HttpSchemeEnforcementMiddleware</c> applies), so a page never shows an
    /// <c>http://</c> URL for a service that is served over HTTPS only.
    /// The response names no protocol: which ones are switched on is not told to an
    /// anonymous caller.
    /// </summary>
    [HttpGet]
    public IActionResult GetInfo()
    {
        var publicDomain = _config.Https.PublicDomain?.Trim() ?? string.Empty;
        var baseUrl = !string.IsNullOrWhiteSpace(publicDomain)
            ? _config.Https.GetPublicHttpsBaseUrl()
            : Request.IsHttps
                ? $"https://{Request.Host}"
                : HttpsRedirectTarget.Build(Request.Host.Host, string.Empty, _config);

        return Ok(new
        {
            publicDomain,
            publicHttpsBaseUrl = baseUrl,
            // AGPL section 13: every SPA renders this as a source-code offer. Served from the
            // anonymous endpoint on purpose — the obligation is to "all users interacting with
            // it remotely", and a link reachable only behind a login fails for exactly the
            // people most likely to need it.
            //
            // The version and commit are NOT returned here, and no file served to a visitor who
            // has not signed in carries them. The management console and the documentation read
            // them from /api/v1/version, which requires sign-in, and only then name the running
            // build; the setup wizard's files are served only while the instance is not set up.
            sourceCodeUrl = _config.SourceCode.EffectiveUrl,
            license = _config.SourceCode.License,
        });
    }
}
