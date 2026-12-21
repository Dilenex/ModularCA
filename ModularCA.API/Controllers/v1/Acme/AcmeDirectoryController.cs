using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;

using ModularCA.API.Filters;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Acme;

/// <summary>
/// ACME directory and nonce endpoints (RFC 8555 §7.1.1, §7.2), served for the default CA on
/// <c>/api/v1/acme</c> and per CA label. Open to anonymous callers; a CA that does not serve ACME
/// is answered as not found, and every request is refused with 503 while the signer is locked.
/// </summary>
[ApiController]
[Route("api/v1/acme")]
[Route("api/v1/acme/{caLabel}")]
[Route("acme/{caLabel}")]
[AllowAnonymous]
[RequireUnlockedSigner]
[NodeRole(ProcessRole.Enrollment)]
public class AcmeDirectoryController(IAcmeNonceService nonceService, SystemConfig config, ModularCADbContext db) : ControllerBase
{
    private readonly IAcmeNonceService _nonceService = nonceService;
    private readonly SystemConfig _config = config;
    private readonly ModularCADbContext _db = db;

    /// <summary>
    /// Resolves a CA label, or the default CA when there is none, into a live, ACME-enabled CA
    /// entity (<see cref="CaResolverService.FindAddressedCaInAnyStateAsync"/>): a CA out of service,
    /// disabled, in a disabled space or beneath a disabled CA, keeps its directory and nonces, so its subscribers can still
    /// revoke (<see cref="CaServiceRule"/>).
    /// Returns <c>null</c> when the CA doesn't exist or does not serve ACME
    /// (<see cref="AcmeCaPolicy.ServiceRefusalAsync"/>: deleted, SSH, a reserved <c>system-</c> label,
    /// or no enabled ACME protocol config), the same check new-account and new-order make.
    /// </summary>
    private async Task<CertificateAuthorityEntity?> ResolveAcmeCaAsync(string? label)
    {
        var ca = await CaResolverService.FindAddressedCaInAnyStateAsync(_db, label);
        if (ca == null || await AcmeCaPolicy.ServiceRefusalAsync(_db, ca) != null)
            return null;

        return ca;
    }

    /// <summary>
    /// The refusal for a CA that does not exist or does not serve ACME: 404 with an ACME problem
    /// document, sent as <c>application/problem+json</c> (RFC 8555 section 6.7).
    /// </summary>
    private static ObjectResult CaNotFound(string? label) => new(new
    {
        type = "urn:ietf:params:acme:error:notFound",
        detail = string.IsNullOrWhiteSpace(label) ? "No default CA serves ACME." : $"CA '{label}' not found or disabled.",
    })
    { StatusCode = StatusCodes.Status404NotFound, ContentTypes = { "application/problem+json" } };

    /// <summary>
    /// Returns a CA's ACME directory, the URLs of its ACME endpoints (RFC 8555 section 7.1.1).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The answer has <c>newNonce</c>, <c>newAccount</c>, <c>newOrder</c>,
    /// <c>revokeCert</c> and <c>keyChange</c>, each an absolute URL on the instance's public HTTPS
    /// name, and a <c>meta</c> object when there is something to announce:
    /// <c>termsOfService</c> when the instance publishes a Terms of Service URL (ACME Policies),
    /// and <c>externalAccountRequired</c> (true) when a new account at this CA must be registered
    /// with an external account binding, because ACME Policies requires one at every CA or the
    /// CA's own ACME configuration does. With neither, <c>meta</c> is left out.
    /// </para>
    /// <para>
    /// With a CA label in the path the directory is that CA's. Without one it is the default
    /// CA's, and its URLs name that CA by its label (<c>/acme/{caLabel}/...</c>; a CA without a
    /// label stays on <c>/api/v1/acme/...</c>), so a client keeps to that CA if the default
    /// changes.
    /// </para>
    /// <para>
    /// 404 (<c>urn:ietf:params:acme:error:notFound</c>) when the CA does not exist or does not
    /// serve ACME: it is an SSH CA, one of the system's own CAs (a label starting
    /// <c>system-</c>), or ACME is not switched on in its protocol configuration. 503 while ACME is
    /// switched off for the instance (its feature flag), and while the signer is locked or
    /// unreachable. A CA that is disabled, in a disabled space or beneath a disabled CA keeps its directory: "A disabled CA
    /// stops issuing, but continues responding and revoking through the protocols it has enabled."
    /// Its accounts can still revoke and read what they hold; new accounts, orders, finalization
    /// and challenges are refused there with 403.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA whose directory is read; absent on <c>/api/v1/acme/directory</c>, which serves the default CA.</param>
    /// <returns>The directory.</returns>
    [HttpGet("directory")]
    [ProducesResponseType(typeof(AcmeDirectoryResponse), 200)]
    public async Task<IActionResult> GetDirectory(string? caLabel = null)
    {
        var ca = await ResolveAcmeCaAsync(caLabel);
        if (ca == null)
            return CaNotFound(caLabel);

        MetricsService.AcmeRequestsTotal.WithLabels("directory", "ok").Inc();
        MetricsService.ProtocolRequestsTotal.WithLabels("ACME", "ok").Inc();
        // Advertise endpoints from the canonical PublicDomain-derived base URL, the
        // same source the JWS filter uses to rebuild the expected `url` for signature
        // verification (AcmeJwsAttribute). Deriving from the proxy-rewritable Host
        // header here let the advertised URL drift from the verified one, producing a
        // spurious "JWS url does not match request URL" 400 on new-order/finalize.
        var baseUrl = _config.Https.GetPublicHttpsBaseUrl();
        var acmeBase = string.IsNullOrWhiteSpace(ca.Label) ? $"{baseUrl}/api/v1/acme" : $"{baseUrl}/acme/{ca.Label}";

        var directory = new AcmeDirectoryResponse
        {
            NewNonce = $"{acmeBase}/new-nonce",
            NewAccount = $"{acmeBase}/new-account",
            NewOrder = $"{acmeBase}/new-order",
            RevokeCert = $"{acmeBase}/revoke-cert",
            KeyChange = $"{acmeBase}/key-change",
            Meta = AcmeDirectoryMeta.For(_config.Acme,
                await AcmeCaPolicy.EabRequiredAsync(_db, _config.Acme.ExternalAccountRequired, ca.Id, HttpContext?.RequestAborted ?? default))
        };
        return Ok(directory);
    }

    /// <summary>
    /// Returns a fresh anti-replay nonce for the next signed ACME request (ACME newNonce, RFC 8555
    /// section 7.2).
    /// </summary>
    /// <remarks>
    /// <para>
    /// No sign-in. The nonce is in the <c>Replay-Nonce</c> header, with
    /// <c>Cache-Control: no-store</c>; there is no body. <c>HEAD</c> answers 200 and <c>GET</c>
    /// answers 204. Each nonce is accepted once, and only until it expires. Every signed ACME response carries a fresh one as
    /// well, so a client needs this call only for its first request or after losing track.
    /// </para>
    /// <para>
    /// The CA is checked as the directory checks it: 404
    /// (<c>urn:ietf:params:acme:error:notFound</c>) for a CA that does not exist or does not serve
    /// ACME. 503 while ACME is switched off for the instance, and while the signer is locked or
    /// unreachable.
    /// </para>
    /// </remarks>
    /// <param name="caLabel">The label of the CA addressed; absent on <c>/api/v1/acme/new-nonce</c>, which serves the default CA.</param>
    [HttpHead("new-nonce")]
    [HttpGet("new-nonce")]
    public async Task<IActionResult> NewNonce(string? caLabel = null)
    {
        if (await ResolveAcmeCaAsync(caLabel) == null)
            return CaNotFound(caLabel);

        MetricsService.AcmeRequestsTotal.WithLabels("new-nonce", "ok").Inc();
        MetricsService.ProtocolRequestsTotal.WithLabels("ACME", "ok").Inc();
        var nonce = await _nonceService.GenerateAsync();
        Response.Headers["Replay-Nonce"] = nonce;
        Response.Headers["Cache-Control"] = "no-store";

        if (Request.Method == "HEAD")
            return Ok();

        return NoContent();
    }
}
