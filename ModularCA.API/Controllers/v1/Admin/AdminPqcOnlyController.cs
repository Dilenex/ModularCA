using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.PqcOnly;
using ModularCA.Shared.Utils;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// The PQC Only switch (<c>docs/plans/pqc-only-design.md</c>, sections 2 and 4): the state of the
/// mode, the impact preview, and turning the mode on or off for the instance or one space.
/// </summary>
/// <remarks>
/// <para>
/// Reading the state is open to anyone who may see a CA (<c>cert.view</c>): a space administrator
/// sees the instance's state and that of the spaces inside their fence, and cannot change it. The
/// preview and the switch are for system administrators.
/// </para>
/// <para>
/// Turning on is a tightening: step-up bound to the scope (<c>change-pqc-only</c>,
/// the space's id or no target for the instance), and the preview acknowledged (409,
/// <see cref="ErrorCodes.PqcOnlyImpactNotAcknowledged"/>, until <c>acknowledge</c> names each reason
/// code the preview lists). Turning off ends the guarantee: a system-super does it directly with
/// step-up; any other system administrator opens a <c>SpacePolicyChange</c> or
/// <c>InstancePolicyChange</c> ceremony (202, step-up too). While the instance is in the mode, a
/// space's own flag can be set but not cleared (409, <see cref="ErrorCodes.PqcOnlyInheritedFromInstance"/>).
/// </para>
/// </remarks>
[ApiController]
[Route("api/v1/admin/pqc-only")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminPqcOnlyController(
    ModularCADbContext db,
    ICurrentUserService currentUser,
    IAuditService audit,
    IDistributedCache cache,
    ICaGroupAuthorizationService groupAuth,
    IControlledUserCeremonyService controlledUsers,
    ISpacePolicyChangeService policyChanges,
    PqcOnlyImpactService impacts) : ControllerBase
{
    /// <summary>
    /// The PQC Only state the caller may see: the instance's start, each visible space's own and
    /// effective start and source, any pending ceremony that would turn the mode off, and whether
    /// the caller may change the mode. A system administrator sees every space; anyone else the
    /// spaces their <c>cert.view</c> fence admits.
    /// </summary>
    /// <returns>A <see cref="PqcOnlyState"/>.</returns>
    [HttpGet]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(PqcOnlyState), 200)]
    public async Task<IActionResult> Get()
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.UserId is not Guid userId)
            return Unauthorized();
        return Ok(await StateAsync(userId));
    }

    /// <summary>
    /// Previews what turning PQC Only on for the whole instance would stop, without changing
    /// anything.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Covers every CA of the instance and of the spaces not already in the mode on their own.
    /// The answer gives <c>scope</c>, <c>alreadyInMode</c>, and <c>reasons</c>, the reason codes a
    /// request to turn the mode on must acknowledge (<c>ClassicalCas</c>,
    /// <c>ClassicalChainCas</c>, <c>ProfilesWithoutKey</c>, <c>ProtocolsRefuseClassical</c>,
    /// <c>PendingRequests</c>, <c>CaCeremonies</c>, <c>AutoRenewals</c>, <c>SshCas</c>; none when
    /// the scope is already in the mode). Then what each code stands for, each list capped at 100
    /// items with its full count beside it: CAs with a classical key, which stop issuing and are
    /// not renewed (<c>classicalCas</c>); post-quantum CAs below a classical one, which stop
    /// issuing (<c>classicalChainCas</c>); profiles whose key list has no post-quantum algorithm
    /// (<c>profiles</c>); enabled protocols and what the mode does to each (<c>protocols</c>);
    /// pending requests with a classical key, refused at issuance (<c>pendingRequests</c>); open
    /// CA-creation ceremonies that will fail when executed (<c>ceremonies</c>); automatic renewals
    /// due within 90 days that will fail (<c>autoRenewals</c>, with
    /// <c>autoRenewalEnabled</c>); SSH CA keys, which stop signing (<c>sshCas</c>); and the
    /// console's TLS certificate when a CA in scope issued it (<c>consoleCertificate</c>), the
    /// one certificate the mode leaves alone, for information only.
    /// </para>
    /// <para>
    /// Needs a system administrator (<c>system.manage</c> at system scope). Accepted in every
    /// mode of the instance.
    /// </para>
    /// </remarks>
    /// <returns>The impact of turning the mode on.</returns>
    [HttpPost("preview")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [Authorize(Policy = "SystemAdmin")]
    [ProducesResponseType(typeof(PqcOnlyImpact), 200)]
    public async Task<IActionResult> PreviewInstance()
        => Ok(await impacts.PreviewAsync(null, HttpContext.RequestAborted));

    /// <summary>
    /// Previews what turning PQC Only on for one space would stop, without changing anything.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer has the shape of the instance preview, for the CAs, profiles, protocols,
    /// requests, ceremonies and renewals of this space; <c>spaceId</c> names it, and
    /// <c>sshCas</c> is always empty, since SSH CAs stop signing only under the instance's own
    /// mode. No reason is listed when the space is already in the mode, its own or through the
    /// instance.
    /// </para>
    /// <para>
    /// Needs a system administrator (<c>system.manage</c> at system scope); 404 for an unknown
    /// or deleted space. Accepted in every mode of the instance.
    /// </para>
    /// </remarks>
    /// <param name="spaceId">The space.</param>
    /// <returns>The impact of turning the mode on for the space.</returns>
    [HttpPost("spaces/{spaceId:guid}/preview")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [Authorize(Policy = "SystemAdmin")]
    [ProducesResponseType(typeof(PqcOnlyImpact), 200)]
    [ProducesResponseType(404)]
    public async Task<IActionResult> PreviewSpace(Guid spaceId)
    {
        if (!await db.Spaces.AnyAsync(s => s.Id == spaceId && !s.IsDeleted))
            return NotFound(new { error = $"Space {spaceId} was not found." });
        return Ok(await impacts.PreviewAsync(spaceId, HttpContext.RequestAborted));
    }

    /// <summary>
    /// Turns PQC Only on or off for the whole instance. On: 409 with the impact until
    /// <c>acknowledge</c> names each reason code it lists, then step-up; 200 with the state. Off:
    /// step-up, then 200 for a system-super, or 202 with the ceremony that will turn it off.
    /// </summary>
    /// <param name="request">On or off, and the acknowledged reason codes.</param>
    /// <param name="mfaToken">The step-up token for <c>change-pqc-only</c> with no target.</param>
    [HttpPut]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [Authorize(Policy = "SystemAdmin")]
    [ProducesResponseType(typeof(PqcOnlyState), 200)]
    [ProducesResponseType(202)]
    [ProducesResponseType(403)]
    [ProducesResponseType(409)]
    public Task<IActionResult> ChangeInstance([FromBody] PqcOnlyChangeRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        => ChangeAsync(null, request,
            () => MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.ChangePqcOnly));

    /// <summary>
    /// Turns PQC Only on or off for one space.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Turning on (<c>on: true</c>): the request must acknowledge, in <c>acknowledge</c>, every
    /// reason code the space's preview lists, or it is refused with 409 <c>MCA-CFG-029</c>, the
    /// codes still <c>missing</c> and the <c>impact</c>, and nothing changes. Then it needs the
    /// step-up token, and answers 200 with the state; a space already in the mode on its own
    /// answers 200 at once. Writes a <c>PqcOnlyTurnedOn</c> audit entry.
    /// </para>
    /// <para>
    /// Turning off (<c>on: false</c>): while the instance is in the mode, the space cannot leave
    /// it (409 <c>MCA-CFG-028</c>). A space not in the mode on its own answers 200 at once.
    /// Otherwise, after the step-up token, a system-super turns it off directly (200 with the
    /// state, a <c>PqcOnlyTurnedOff</c> audit entry); any other system administrator opens a
    /// policy-change key ceremony (202 with <c>ceremonyId</c>, a
    /// <c>PqcOnlyTurnOffRequested</c> audit entry), and the mode stays on until the ceremony is
    /// approved and executed. 409 when a policy-change ceremony is already pending for the space,
    /// or when too few accounts could approve one (<c>MCA-CFG-021</c>).
    /// </para>
    /// <para>
    /// The state in a 200 answer has <c>instanceSince</c>, each visible space's own and effective
    /// start and source, any pending ceremony that would turn the mode off, <c>canChange</c> and
    /// <c>canTurnOffDirectly</c>. Needs a system administrator (<c>system.manage</c> at system
    /// scope) and a step-up token for <c>change-pqc-only</c>, issued for the space's id, in the
    /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp: true</c> without one). 404 for an
    /// unknown or deleted space. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="spaceId">The space.</param>
    /// <param name="request">On or off, and the acknowledged reason codes.</param>
    /// <param name="mfaToken">The step-up token for <c>change-pqc-only</c> bound to the space's id.</param>
    [HttpPut("spaces/{spaceId:guid}")]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [Authorize(Policy = "SystemAdmin")]
    [ProducesResponseType(typeof(PqcOnlyState), 200)]
    [ProducesResponseType(202)]
    [ProducesResponseType(403)]
    [ProducesResponseType(404)]
    [ProducesResponseType(409)]
    public Task<IActionResult> ChangeSpace(Guid spaceId, [FromBody] PqcOnlyChangeRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        => ChangeAsync(spaceId, request,
            () => MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.ChangePqcOnly, spaceId.ToString()));

    /// <summary>
    /// The switch behind both PUT routes; <paramref name="spaceId"/> null is the instance.
    /// <paramref name="stepUp"/> spends the route's step-up token; it is asked only once the change
    /// is known to be made, so a 409 for an unacknowledged preview leaves the token unspent.
    /// </summary>
    private async Task<IActionResult> ChangeAsync(Guid? spaceId, PqcOnlyChangeRequest request, Func<Task<bool>> stepUp)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User is not { } user)
            return Unauthorized();
        request ??= new PqcOnlyChangeRequest();

        var policy = await db.SecurityPolicies.FirstOrDefaultAsync();
        if (policy == null)
            return NotFound(new { error = "No security policy is configured for the instance." });
        var space = spaceId is Guid id ? await db.Spaces.FirstOrDefaultAsync(s => s.Id == id && !s.IsDeleted) : null;
        if (spaceId != null && space == null)
            return NotFound(new { error = $"Space {spaceId} was not found." });
        var scope = space == null ? "the instance" : $"space '{space.Name}'";
        var own = space != null ? space.PqcOnlySince : policy.PqcOnlySince;

        if (request.On)
        {
            if (own != null)
                return Ok(await StateAsync(user.Id));
            var impact = await impacts.PreviewAsync(spaceId, HttpContext.RequestAborted);
            var missing = PqcOnlyImpactService.Unacknowledged(impact, request.Acknowledge);
            if (missing.Count > 0)
                return Conflict(new
                {
                    error = $"PQC Only was not turned on for {scope}: the change stops what the preview lists, and the request did not acknowledge "
                        + $"{string.Join(", ", missing)}. Read the preview, then send every reason code it lists in acknowledge.",
                    code = ErrorCodes.PqcOnlyImpactNotAcknowledged,
                    missing,
                    impact,
                });
            if (!await stepUp())
                return StepUpRequired();

            var since = DateTime.UtcNow;
            if (space != null)
                space.PqcOnlySince = since;
            else
            {
                policy.PqcOnlySince = since;
                policy.UpdatedAt = since;
            }
            await db.SaveChangesAsync();
            InvalidateInstancePolicy(spaceId);
            await audit.LogAsync(AuditActionType.PqcOnlyTurnedOn, user.Id, user.Username,
                space == null ? "SecurityPolicy" : "Space", spaceId?.ToString() ?? "instance",
                new { Scope = scope, SpaceId = spaceId, Since = since, Acknowledged = impact.Reasons, impact.AlreadyInMode },
                HttpContext.Connection.RemoteIpAddress?.ToString(), spaceId: spaceId);
            return Ok(await StateAsync(user.Id));
        }

        if (space != null && policy.PqcOnlySince != null)
            return Conflict(new
            {
                error = $"PQC Only was not turned off for space '{space.Name}': it is on for the whole instance, so every space is in it and none can leave it. "
                    + "A system administrator can turn the instance setting off first.",
                code = ErrorCodes.PqcOnlyInheritedFromInstance,
            });
        if (own is not DateTime ending)
            return Ok(await StateAsync(user.Id));
        if (!await stepUp())
            return StepUpRequired();

        if (await controlledUsers.IsSuperAsync(user.Id))
        {
            if (space != null)
                space.PqcOnlySince = null;
            else
            {
                policy.PqcOnlySince = null;
                policy.UpdatedAt = DateTime.UtcNow;
            }
            await db.SaveChangesAsync();
            InvalidateInstancePolicy(spaceId);
            await audit.LogAsync(AuditActionType.PqcOnlyTurnedOff, user.Id, user.Username,
                space == null ? "SecurityPolicy" : "Space", spaceId?.ToString() ?? "instance",
                new { Scope = scope, SpaceId = spaceId, EndedSince = ending, Direct = true },
                HttpContext.Connection.RemoteIpAddress?.ToString(), spaceId: spaceId);
            return Ok(await StateAsync(user.Id));
        }

        Guid ceremonyId;
        try
        {
            await policyChanges.EnsureChangeApprovableAsync(spaceId, user.Id);
            ceremonyId = await policyChanges.InitiateChangeAsync(spaceId, null, null, user.Id, user.Username, pqcOnlyOff: true);
        }
        catch (CeremonyQuorumUnreachableException ex)
        {
            return Conflict(await ModularCA.API.Services.CeremonyRefusalResponse.BuildAsync(HttpContext, ex));
        }
        catch (InvalidOperationException ex) when (ex.Message.Contains("already pending", StringComparison.OrdinalIgnoreCase))
        {
            return Conflict(new
            {
                error = $"A policy-change ceremony is already pending for {scope}. Approve, reject or cancel it before asking to turn PQC Only off.",
            });
        }
        await audit.LogAsync(AuditActionType.PqcOnlyTurnOffRequested, user.Id, user.Username,
            space == null ? "SecurityPolicy" : "Space", spaceId?.ToString() ?? "instance",
            new { Scope = scope, SpaceId = spaceId, EndingSince = ending, CeremonyId = ceremonyId },
            HttpContext.Connection.RemoteIpAddress?.ToString(), spaceId: spaceId);
        return Accepted(new
        {
            ceremonyId,
            message = $"Turning PQC Only off for {scope} needs a ceremony. It stays on until the ceremony is approved and executed.",
        });
    }

    private ObjectResult StepUpRequired() => StatusCode(403, new
    {
        error = "MFA re-verification required to change PQC Only. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
        requiresStepUp = true,
        operation = StepUpOps.ChangePqcOnly,
    });

    /// <summary>Drops the cached security policy after the instance's row changed.</summary>
    private void InvalidateInstancePolicy(Guid? spaceId)
    {
        if (spaceId == null)
            HttpContext.RequestServices?.GetService<ISecurityPolicyService>()?.InvalidateCache();
    }

    /// <summary>The state <paramref name="userId"/> may see (<see cref="Get"/>).</summary>
    private async Task<PqcOnlyState> StateAsync(Guid userId)
    {
        var isAdmin = await groupAuth.IsSystemAdminAsync(userId);
        var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
        var instanceSince = await db.SecurityPolicies.AsNoTracking().Select(p => p.PqcOnlySince).FirstOrDefaultAsync();
        var spaces = (await db.Spaces.AsNoTracking().Where(s => !s.IsDeleted).OrderBy(s => s.Name).ToListAsync())
            .Where(s => isAdmin || fence.Allows(s.Id))
            .ToList();

        var turnOffs = new Dictionary<Guid, Guid>();
        Guid? instanceTurnOff = null;
        var open = await db.KeyCeremonies.AsNoTracking()
            .Where(k => (k.Status == "Pending" || k.Status == "Approved")
                && (k.CeremonyType == CeremonyType.SpacePolicyChange || k.CeremonyType == CeremonyType.InstancePolicyChange))
            .Select(k => new { k.Id, k.ParametersJson })
            .ToListAsync();
        foreach (var ceremony in open)
        {
            SpacePolicyChangeCeremonyParameters? parameters = null;
            try { parameters = CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(ceremony.ParametersJson); }
            catch (System.Text.Json.JsonException) { }
            if (parameters?.PqcOnlyOff == null)
                continue;
            if (parameters.SpaceId is Guid target)
                turnOffs[target] = ceremony.Id;
            else
                instanceTurnOff = ceremony.Id;
        }

        return new PqcOnlyState
        {
            InstanceSince = instanceSince,
            InstanceTurnOffCeremonyId = isAdmin ? instanceTurnOff : null,
            Spaces = spaces.Select(s =>
            {
                var effective = EffectivePolicy.ForSpace(s, instanceSince);
                return new PqcOnlySpaceState
                {
                    SpaceId = s.Id,
                    Name = s.Name,
                    OwnSince = s.PqcOnlySince,
                    Since = effective.PqcOnlySince,
                    Source = effective.PqcOnlySource,
                    TurnOffCeremonyId = turnOffs.TryGetValue(s.Id, out var c) ? c : null,
                };
            }).ToList(),
            CanChange = isAdmin,
            CanTurnOffDirectly = isAdmin && await controlledUsers.IsSuperAsync(userId),
        };
    }
}
