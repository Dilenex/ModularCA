using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The post-quantum readiness report (roadmap Q0.3): one read that says what on this instance
/// rests on classical public-key cryptography. It changes nothing.
/// </summary>
/// <remarks>
/// The route names no CA, so the CA-scoped policy admits whoever holds <c>cert.view</c> on any
/// CA, as it does for the certificate list, and the action fences what is returned. A caller who
/// holds <c>cert.view</c> at system scope (or <c>system.manage</c>) gets the whole instance:
/// every CA, the stored keys, the instance's own keys and the instance-wide protocol states. Any
/// other caller gets the CAs they hold <c>cert.view</c> on, the certificates those CAs issued and
/// the SSH CA keys they may see; the instance's own rows are left out.
/// </remarks>
[ApiController]
[Route("api/v1/admin/post-quantum")]
[Authorize(Policy = "CaAuditor")]
[NodeRole(ProcessRole.Control)]
public class AdminPostQuantumReadinessController(
    PostQuantumReadinessService readiness,
    ICurrentUserService currentUser,
    ICaGroupAuthorizationService groupAuth) : ControllerBase
{
    /// <summary>
    /// The readiness report for the caller's scope, optionally narrowed to one CA or one space
    /// as the certificate list is.
    /// </summary>
    /// <param name="caId">Only this CA, its certificates and its SSH CA keys.</param>
    /// <param name="spaceId">Only the CAs of this space. The pre-0.4.0 <c>tenantId</c> is refused (400).</param>
    /// <param name="outlives">
    /// A date, <c>YYYY-MM-DD</c>: the report counts the certificates still valid after it. Without
    /// one, the earliest sunset date of a classical algorithm is used when a sunset rule sets one.
    /// </param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <returns>A <see cref="PostQuantumReadinessReport"/>.</returns>
    [HttpGet("readiness")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(PostQuantumReadinessReport), 200)]
    [ProducesResponseType(401)]
    public async Task<IActionResult> GetReadiness(
        [FromQuery] Guid? caId = null,
        [FromQuery] Guid? spaceId = null,
        [FromQuery] DateTime? outlives = null,
        CancellationToken cancellationToken = default)
    {
        await currentUser.EnsureLoadedAsync();
        if (!currentUser.IsAuthenticated || currentUser.UserId is not Guid userId)
            return Unauthorized();

        var instanceWide = await groupAuth.HasSystemCapabilityAsync(userId, Capabilities.CertView)
            || await groupAuth.IsSystemAdminAsync(userId);
        var scope = new PostQuantumReadinessScope(instanceWide,
            instanceWide ? [] : (await groupAuth.GetAccessibleCaIdsAsync(userId, Capabilities.CertView)).ToHashSet(),
            caId, spaceId);

        return Ok(await readiness.ReadAsync(scope, outlives, cancellationToken));
    }
}
