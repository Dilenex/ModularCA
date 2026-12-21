using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using ModularCA.API.Filters;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Core.Services;
using ModularCA.Shared.Errors;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Acme;

/// <summary>
/// ACME challenge and authorization endpoints for domain validation (RFC 8555).
/// </summary>
[ApiController]
[Route("api/v1/acme")]
[Route("api/v1/acme/{caLabel}")]
[Route("acme/{caLabel}")]
[AllowAnonymous]
[AcmeJws]
[RequireUnlockedSigner]
[NodeRole(ProcessRole.Enrollment)]
public class AcmeChallengeController(
    IAcmeAuthorizationService authzService,
    IAcmeChallengeService challengeService,
    ILogger<AcmeChallengeController> logger,
    SystemConfig config,
    IProtocolAuditService protocolAudit) : ControllerBase
{
    private readonly IProtocolAuditService _protocolAudit = protocolAudit;
    private readonly IAcmeAuthorizationService _authzService = authzService;
    private readonly IAcmeChallengeService _challengeService = challengeService;
    private readonly ILogger<AcmeChallengeController> _logger = logger;
    private readonly SystemConfig _config = config;

    /// <summary>Canonical base URL from SystemConfig, not the request host header.</summary>
    private string GetBaseUrl() => _config.Https.GetPublicHttpsBaseUrl();

    /// <summary>
    /// The path of the CA the request addresses, the account's bound CA, under which the Link
    /// header names the authorization, as the order's own URLs do.
    /// </summary>
    private string CaPrefix() => ModularCA.Core.Services.Acme.AcmeCaPolicy.PathPrefix(
        (HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] as ModularCA.Shared.Entities.CertificateAuthorityEntity)?.Label);

    /// <summary>
    /// Get authorization details (RFC 8555 §7.5 POST-as-GET). Verifies account ownership.
    /// </summary>
    // Reads only (POST-as-GET): answered in every mode.
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("authz/{id:guid}")]
    [AcmeServedOutOfService]
    [ProducesResponseType(typeof(AcmeAuthorizationDto), 200)]
    public async Task<IActionResult> GetAuthorization(Guid id)
    {
        var jws = HttpContext.Items["AcmeJws"] as AcmeJwsPayload
            ?? throw new InvalidOperationException("JWS not parsed.");
        var authzAccountId = await _authzService.GetAccountIdForAuthorizationAsync(id);
        if (authzAccountId == null)
            return NotFound();
        if (authzAccountId != jws.AccountId)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Account does not own this resource.");

        var baseUrl = GetBaseUrl();
        var authz = await _authzService.GetByIdAsync(id, baseUrl);
        if (authz == null)
            return NotFound();
        return Ok(authz);
    }

    /// <summary>
    /// Respond to a challenge (RFC 8555 §7.5.1). Verifies account ownership.
    /// Client POSTs an empty JSON object {} to indicate readiness.
    /// A refusal is answered with a fixed RFC 7807 detail, not the server's own reason, which is
    /// logged and written as an unsuccessful <c>ChallengeRefused</c> row on the ACME audit tab.
    /// An account that has spent its failed-validation budget is answered 429 <c>rateLimited</c>
    /// with <c>Retry-After</c> (RFC 8555 §6.6), and the challenge stays pending. At a CA that is
    /// disabled, in a disabled space or beneath a disabled CA, it is refused with 403 <c>unauthorized</c> saying the CA is not issuing.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Issue)]
    [HttpPost("challenge/{id:guid}")]
    [ProducesResponseType(typeof(AcmeChallengeDto), 200)]
    public async Task<IActionResult> RespondToChallenge(Guid id)
    {
        var jws = HttpContext.Items["AcmeJws"] as AcmeJwsPayload
            ?? throw new InvalidOperationException("JWS not parsed.");

        var challengeAccountId = await _challengeService.GetAccountIdForChallengeAsync(id);
        if (challengeAccountId == null)
            return NotFound();
        if (challengeAccountId != jws.AccountId)
            return AcmeError(403, "urn:ietf:params:acme:error:unauthorized", "Account does not own this resource.");

        var thumbprint = jws.JwkThumbprint
            ?? throw new InvalidOperationException("Account thumbprint not available.");

        try
        {
            var baseUrl = GetBaseUrl();
            var challenge = await _challengeService.RespondAsync(id, thumbprint, baseUrl);

            var authzId = await _challengeService.GetAuthorizationIdForChallengeAsync(id);
            if (authzId.HasValue)
                Response.Headers["Link"] = $"<{baseUrl}{CaPrefix()}/authz/{authzId.Value}>;rel=\"up\"";

            return Ok(challenge);
        }
        catch (ModularCA.Core.Services.Acme.AcmeRateLimitedException ex)
        {
            Response.Headers.RetryAfter = Math.Max(1, (int)Math.Ceiling(ex.RetryAfter.TotalSeconds)).ToString(System.Globalization.CultureInfo.InvariantCulture);
            return AcmeError(429, "urn:ietf:params:acme:error:rateLimited", ex.Message);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            // Audit findings #23: do not echo internal exception text to anonymous ACME
            // clients. Keep the original message in operator logs only.
            _logger.LogWarning(ex, "ACME challenge {ChallengeId} rejected: {Reason}", id, ex.Message);
            var ca = HttpContext.Items[AcmeJwsActionFilter.AddressedCaItem] as ModularCA.Shared.Entities.CertificateAuthorityEntity;
            await _protocolAudit.LogAcmeAsync("ChallengeRefused", jws.AccountId, null,
                subjectDN: null, certSerial: null, identifiers: null, revocationReason: null,
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false, errorMessage: $"Challenge {id}: {ex.Message}",
                caLabel: ca?.Label, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);
            var error = new AcmeErrorResponse
            {
                Type = "urn:ietf:params:acme:error:malformed",
                Detail = "Challenge cannot be processed in its current state.",
                Status = 400
            };
            return new ObjectResult(error) { StatusCode = 400, ContentTypes = { "application/problem+json" } };
        }
    }

    private ObjectResult AcmeError(int status, string type, string detail)
    {
        var error = new AcmeErrorResponse { Type = type, Detail = detail, Status = status };
        return new ObjectResult(error) { StatusCode = status, ContentTypes = { "application/problem+json" } };
    }
}
