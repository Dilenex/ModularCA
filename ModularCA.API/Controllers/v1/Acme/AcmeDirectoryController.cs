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
    /// entity, as new-account resolves it (<see cref="CaResolverService.FindAddressedCaAsync"/>).
    /// Returns <c>null</c> when the CA doesn't exist or does not serve ACME
    /// (<see cref="AcmeCaPolicy.RefusalAsync"/>: disabled, SSH, a reserved <c>system-</c> label,
    /// or no enabled ACME protocol config), the same check new-account and new-order make.
    /// </summary>
    private async Task<CertificateAuthorityEntity?> ResolveAcmeCaAsync(string? label)
    {
        var ca = await CaResolverService.FindAddressedCaAsync(_db, label);
        if (ca == null || await AcmeCaPolicy.RefusalAsync(_db, ca) != null)
            return null;

        return ca;
    }

    /// <summary>The refusal for a CA that does not exist or does not serve ACME.</summary>
    private NotFoundObjectResult CaNotFound(string? label) => NotFound(new
    {
        type = "urn:ietf:params:acme:error:notFound",
        detail = string.IsNullOrWhiteSpace(label) ? "No default CA serves ACME." : $"CA '{label}' not found or disabled.",
    });

    /// <summary>
    /// ACME directory — returns all endpoint URLs per RFC 8555 §7.1.1.
    /// Checks per-CA protocol config before serving the directory. Without a label it is the
    /// default CA's, and the URLs name that CA, so a client keeps to it if the default changes.
    /// <c>meta.externalAccountRequired</c> is true whenever new-account at this CA would refuse an
    /// account without a binding (<see cref="AcmeCaPolicy.EabRequiredAsync"/>: the instance-wide
    /// setting or the CA's own).
    /// </summary>
    [HttpGet("directory")]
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
    /// Returns a fresh replay nonce in the Replay-Nonce header.
    /// Same CA-scope validation as <see cref="GetDirectory"/> so a client
    /// cannot probe the nonce endpoint against a reserved or non-ACME CA.
    /// </summary>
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
