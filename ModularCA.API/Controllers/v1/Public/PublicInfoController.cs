using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Core.Services.Hostnames;
using ModularCA.Shared.Models.Config;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Public;

/// <summary>
/// What anyone may know about the deployment: its public domain, its HTTPS base address and
/// the source code offer every page shows. It does not say which protocols the deployment
/// serves.
/// </summary>
[ApiController]
[Route("api/v1/public/info")]
[AllowAnonymous]
[NodeRole(ProcessRole.Control)]
public class PublicInfoController(SystemConfig config) : ControllerBase
{
    private readonly SystemConfig _config = config;

    /// <summary>
    /// Returns the deployment's public domain, its HTTPS base address and its source code offer.
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in, over plain HTTP as well as HTTPS. The answer is
    /// <c>{ publicDomain, publicHttpsBaseUrl, sourceCodeUrl, license }</c>.
    /// <c>publicHttpsBaseUrl</c> is always an <c>https://</c> address. When no public domain is set
    /// (as during setup) it is the request's own host: as requested over HTTPS, and over plain
    /// HTTP the HTTPS address a plain-HTTP request would be redirected to, so a page never shows an
    /// <c>http://</c> address for a service served over HTTPS only.
    /// </para>
    /// <para>
    /// The answer names no protocol and no version: which protocols are switched on is not told
    /// to a caller who has not signed in.
    /// </para>
    /// </remarks>
    [HttpGet]
    [ProducesResponseType(typeof(PublicInfoResponse), 200)]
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

/// <summary>What anyone may know about the deployment.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="PublicDomain">The deployment's public domain; empty when none is set.</param>
/// <param name="PublicHttpsBaseUrl">The deployment's HTTPS base address, always <c>https://</c>.</param>
/// <param name="SourceCodeUrl">Where the source code of the running build is offered.</param>
/// <param name="License">The license the source code is offered under, such as <c>AGPL-3.0-only</c>.</param>
public sealed record PublicInfoResponse(
    string PublicDomain,
    string PublicHttpsBaseUrl,
    string SourceCodeUrl,
    string License);
