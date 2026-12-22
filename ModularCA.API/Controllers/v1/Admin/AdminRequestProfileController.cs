using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing request profiles that define what requesters
/// can submit in certificate enrollment requests (subject DN rules, SAN rules,
/// approval requirements, and validity constraints).
/// </summary>
[ApiController]
[Route("api/v1/admin/request-profiles")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminRequestProfileController(
    RequestProfileService requestProfileService,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    IProfileResolutionService profileResolutionService,
    ICaGroupAuthorizationService authService,
    ModularCA.Database.ModularCADbContext db) : ControllerBase
{
    private readonly IDistributedCache _cache = cache;
    private readonly ICaGroupAuthorizationService _authService = authService;

    /// <summary>
    /// Whether a request profile bound to <paramref name="caId"/> is inside the caller's
    /// space fence for <paramref name="capability"/>: an unbound (system-wide) one
    /// is, as an unbound certificate profile is; a CA-bound one follows its CA's scope, and a
    /// deleted CA's is not.
    /// </summary>
    private async Task<bool> InFenceAsync(Guid? caId, string capability)
    {
        var fence = SpaceFence.From(HttpContext, capability);
        if (caId is not Guid id || fence.InstanceWide)
            return true;
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == id).Select(c => new { c.SpaceId }).FirstOrDefaultAsync();
        return ca != null && fence.Allows(ca.SpaceId);
    }

    /// <summary>
    /// 403 when the profile is unbound (no CA, so instance-wide) and the caller lacks ca.manage at
    /// system scope, the capability creating one needs; null otherwise.
    /// </summary>
    private async Task<IActionResult?> UnboundRefusalAsync(Guid? caId)
    {
        if (caId != null)
            return null;
        await currentUser.EnsureLoadedAsync();
        return currentUser.User != null && await _authService.HasScopeCapabilityAsync(currentUser.User.Id, null, Capabilities.CaManage)
            ? null
            : StatusCode(403, new { error = "An unbound request profile applies instance-wide; changing it needs ca.manage at system scope." });
    }

    /// <summary>
    /// Lists the request profiles the caller may see, by name.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A profile bound to no CA applies instance-wide and is listed for everyone who may read
    /// request profiles. A profile bound to a CA is listed when the CA is in a space where the
    /// caller holds <c>cert.revoke</c>, or the caller holds it instance-wide; a profile of a deleted
    /// CA is listed only for an instance-wide caller. A caller who is not a system administrator
    /// sees, besides, only the profiles a <c>profile.*</c> grant names, unless a grant covers every
    /// request profile.
    /// </para>
    /// <para>
    /// The console's CA or space view narrows this and never widens it: a <c>caId</c> view keeps the
    /// profiles bound to that CA, a <c>spaceId</c> view those bound to a CA now in that space, and
    /// either view keeps the unbound ones. A profile bound to an instance CA, to a CA of another
    /// space or to a deleted CA is outside every space view. With both, a profile must be in both.
    /// </para>
    /// <para>
    /// Each item carries <c>id</c>, <c>name</c>, <c>description</c>, <c>subjectDnRules</c>,
    /// <c>sanRules</c>, <c>allowedCertProfileIds</c>, <c>defaultCertProfileId</c>,
    /// <c>requireApproval</c>, <c>certificateAuthorityId</c>, <c>inheritsFromId</c>,
    /// <c>inheritanceEnabled</c>, <c>createdAt</c>, <c>updatedAt</c>, <c>inUse</c> (true when
    /// anything still uses the profile), <c>requiresApprovalByHand</c> (true when a request made
    /// by hand under it needs an approver other than the requester: it requires approval with
    /// inheritance applied, or EST, SCEP or CMP uses it), and, with inheritance applied,
    /// <c>effectiveDefaultCertProfileId</c> and <c>designatedCertProfileIds</c> (the default first;
    /// empty when the profile allows any certificate profile), which the Protocol Configuration
    /// page offers and checks a pair against.
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional CA view: the profiles bound to this CA, and the unbound ones.</param>
    /// <param name="spaceId">Optional space view: the profiles bound to a CA of this space, and the unbound ones. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet]
    [Authorize(Policy = "CaOperator")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<RequestProfileDto>), 200)]
    public async Task<IActionResult> GetAll([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await currentUser.EnsureLoadedAsync();
        var profiles = await requestProfileService.GetAllAsync();

        // Capability-based filtering: non-system-admin callers see only profiles
        // they have a profile.* capability grant for.
        if (HttpContext.Items["IsSystemAdmin"] is not true && currentUser.User != null)
        {
            var (grantedIds, hasWildcard) = await _authService.GetGrantedResourceIdsAsync(
                currentUser.User.Id, "profile.", "RequestProfile");
            if (!hasWildcard)
                profiles = profiles.Where(p => grantedIds.Contains(p.Id)).ToList();
        }

        var visible = new List<RequestProfileDto>();
        foreach (var p in profiles)
            if (await InFenceAsync(p.CertificateAuthorityId, Capabilities.CertRevoke))
                visible.Add(p);
        profiles = visible;

        if (caId.HasValue)
            profiles = profiles.Where(p => p.CertificateAuthorityId == caId.Value || p.CertificateAuthorityId == null).ToList();
        if (spaceId.HasValue)
        {
            // By the CA's current space; a deleted CA is not found, so its profiles are in no space.
            var spaceCas = (await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.SpaceId == spaceId.Value).Select(c => c.Id).ToListAsync()).ToHashSet();
            profiles = profiles.Where(p => p.CertificateAuthorityId is not Guid boundCa || spaceCas.Contains(boundCa)).ToList();
        }
        // Without a view, every profile the fence admits (system-wide + all CA-scoped).
        var inUse = await ProfileUsage.InUseAsync(db, ProfileKind.Request, profiles.Select(p => p.Id).ToList());
        var enforcement = new RequestProfileEnforcement(db, profileResolutionService);
        var protocolProfiles = await enforcement.ProtocolProfileIdsAsync(HttpContext.RequestAborted);
        foreach (var p in profiles)
        {
            p.InUse = inUse.Contains(p.Id);
            p.RequiresApprovalByHand = protocolProfiles.Contains(p.Id) || await enforcement.InitialStatusAsync(p.Id) != "Pending";
            if (await ModularCA.Core.Helpers.RequestProfileCertProfiles.DesignationAsync(db, p.Id) is { } designation)
                (p.EffectiveDefaultCertProfileId, p.DesignatedCertProfileIds) = designation;
        }
        return Ok(profiles);
    }

    /// <summary>
    /// Retrieves a single request profile by its GUID, including inheritance fields. A profile
    /// outside the caller's space fence is not found.
    /// </summary>
    [HttpGet("{id}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(RequestProfileDto), 200)]
    public async Task<IActionResult> GetById(Guid id)
    {
        var profile = await requestProfileService.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.CertificateAuthorityId, Capabilities.CertRevoke))
            return NotFound(new { message = "Request profile not found" });
        return Ok(profile);
    }

    /// <summary>
    /// Creates a request profile: what a requester may put in the subject and the SANs, which
    /// certificate profiles a request may name, and whether requests need approval.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>ca.manage</c> on the CA named by <c>certificateAuthorityId</c>, or at system scope
    /// for a profile bound to no CA, which applies instance-wide; and a step-up token for
    /// <c>create-request-profile</c> in the <c>X-MFA-Token</c> header. 403 for a CA that does not
    /// exist or that the caller holds no <c>ca.manage</c> on.
    /// </para>
    /// <para>
    /// The body takes <c>name</c>, <c>description</c>, <c>subjectDnRules</c> (a list of rules,
    /// each with <c>field</c>, <c>requirement</c>, <c>fixedValue</c>, <c>regex</c>,
    /// <c>maxLength</c> and <c>defaultValue</c>), <c>sanRules</c> (<c>allowedTypes</c>,
    /// <c>required</c>, and <c>rules</c> keyed by SAN type, each with <c>regex</c> and
    /// <c>maxCount</c>), <c>allowedCertProfileIds</c>, <c>defaultCertProfileId</c>,
    /// <c>requireApproval</c>, <c>certificateAuthorityId</c>, <c>inheritsFromId</c> and
    /// <c>inheritanceEnabled</c>. A requirement is <c>Required</c>, <c>Optional</c> or
    /// <c>Forbidden</c>; a field is CN, O, OU, L, ST, C, DC, E (emailAddress), SERIALNUMBER, UID, T
    /// or STREET; a SAN type is DNS, IP, Email, URI or UPN. Each is accepted in any case and stored
    /// in that spelling; anything else is 400, naming the value and the allowed ones.
    /// </para>
    /// <para>
    /// Answers 201 with the profile. The creation is written to the audit log. Refused with 503
    /// unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "request.CertificateAuthorityId")]
    [RequireStepUp(StepUpOps.CreateRequestProfile)]
    [ProducesResponseType(typeof(RequestProfileDto), 201)]
    public async Task<IActionResult> Create([FromBody] CreateRequestProfileRequest request)
    {
        if (RequestProfileRules.Normalize(request.SubjectDnRules, request.SanRules) is string rulesError)
            return BadRequest(new { error = rulesError });
        if (RequestProfileEnforcement.SuppliedValueError(request.SubjectDnRules) is string valueError)
            return BadRequest(new { error = valueError });
        var result = await requestProfileService.CreateAsync(request);
        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync("RequestProfileCreated", currentUser.User?.Id, currentUser.User?.Username,
            "RequestProfile", result.Id.ToString(), new { request.Name },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return CreatedAtAction(nameof(GetById), new { id = result.Id }, result);
    }

    /// <summary>
    /// Updates a request profile.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is the one the create call takes, and every field is replaced. Needs
    /// <c>ca.manage</c> on the profile's CA, and a step-up token for <c>update-request-profile</c>,
    /// issued for this profile, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp</c>
    /// without one). A profile bound to no CA applies instance-wide and is changed only by a holder
    /// of <c>ca.manage</c> at system scope, as creating one needs (403 otherwise). 404 for a profile that does not exist or whose CA is outside
    /// the spaces where the caller holds <c>ca.manage</c>.
    /// </para>
    /// <para>
    /// A new <c>certificateAuthorityId</c> must be a CA of the same space as the current one on
    /// which the caller holds <c>ca.manage</c>: 404 for a CA that does not exist or that the caller
    /// cannot manage, 403 without <c>ca.manage</c> on it, 400 for a CA of another space. A request
    /// profile has no scope of its own beyond its CA, so removing the CA makes it instance-wide and
    /// needs <c>ca.manage</c> at system scope (403). The rules are checked and stored as on create
    /// (400 for a value outside the vocabulary).
    /// </para>
    /// <para>
    /// Answers 200 with the profile. The change is written to the audit log. Refused with 503
    /// unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id}")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(typeof(RequestProfileDto), 200)]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateRequestProfileRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateRequestProfile, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var current = await requestProfileService.GetByIdAsync(id);
        if (current == null || !await InFenceAsync(current.CertificateAuthorityId, Capabilities.CaManage))
            return NotFound(new { message = "Request profile not found" });
        if (await UnboundRefusalAsync(current.CertificateAuthorityId) is { } unbound)
            return unbound;
        if (current.CertificateAuthorityId != request.CertificateAuthorityId)
        {
            // Unbound, the profile applies instance-wide, so the scope it lands in is the instance.
            var ownerSpace = current.CertificateAuthorityId is Guid oldCa && request.CertificateAuthorityId != null
                ? await db.CertificateAuthorities.AsNoTracking().Where(c => c.Id == oldCa).Select(c => c.SpaceId).FirstOrDefaultAsync()
                : null;
            if (CaBindingAccess.ToResult(await CaBindingAccess.CheckAsync(_authService, db, SpaceFence.From(HttpContext, Capabilities.CaManage),
                    currentUser.User.Id, request.CertificateAuthorityId, ownerSpace, Capabilities.CaManage)) is { } refused)
                return refused;
        }

        if (RequestProfileRules.Normalize(request.SubjectDnRules, request.SanRules) is string rulesError)
            return BadRequest(new { error = rulesError });
        if (RequestProfileEnforcement.SuppliedValueError(request.SubjectDnRules) is string valueError)
            return BadRequest(new { error = valueError });

        var result = await requestProfileService.UpdateAsync(id, request);
        await audit.LogAsync("RequestProfileUpdated", currentUser.User?.Id, currentUser.User?.Username,
            "RequestProfile", id.ToString(), request,
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return Ok(result);
    }

    /// <summary>
    /// Deletes a request profile that nothing uses and that no past request names.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>ca.manage</c> on the profile's CA, and a step-up token for
    /// <c>delete-request-profile</c>, issued for this profile, in the <c>X-MFA-Token</c> header
    /// (403 with <c>requiresStepUp</c> without one). A profile bound to no CA applies instance-wide
    /// and is deleted only by a holder of <c>ca.manage</c> at system scope (403 otherwise). 404 for a profile that does
    /// not exist or whose CA is outside the spaces where the caller holds <c>ca.manage</c>.
    /// </para>
    /// <para>
    /// 409 with <c>MCA-RES-020</c> while anything uses the profile (the users the usage read lists:
    /// a CA's protocols, protocol defaults for new CAs, certificate templates, profiles inheriting
    /// from it, usable enrollment credentials, requests waiting for approval or issuance, which
    /// deleting it would release from its rules) or when past requests name it. The message names
    /// up to five users the caller may see and counts the rest. Answers 204. The deletion is
    /// written to the audit log. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id}")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Delete(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.DeleteRequestProfile, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var current = await requestProfileService.GetByIdAsync(id);
        if (current == null || !await InFenceAsync(current.CertificateAuthorityId, Capabilities.CaManage))
            return NotFound(new { message = "Request profile not found" });
        if (await UnboundRefusalAsync(current.CertificateAuthorityId) is { } unbound)
            return unbound;

        var deleted = await requestProfileService.DeleteAsync(id, CallerSees());
        if (!deleted)
            return NotFound(new { message = "Request profile not found" });
        await audit.LogAsync("RequestProfileDeleted", currentUser.User?.Id, currentUser.User?.Username,
            "RequestProfile", id.ToString(), sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        return NoContent();
    }

    /// <summary>
    /// Returns what uses a request profile, and why it cannot be deleted when it cannot.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The console's "Used by" list. The answer has <c>users</c>, each with <c>kind</c>
    /// (<c>Protocol</c> for a CA's protocol that issues under it, <c>ProtocolDefault</c> for a
    /// protocol default for new CAs, <c>Template</c>, <c>ChildRequestProfile</c> for a profile
    /// inheriting from it), <c>id</c>, <c>name</c>, <c>detail</c> and <c>off</c> (a protocol
    /// switched off, which still keeps the profile from deletion); <c>hiddenUsers</c>, the users in
    /// spaces where the caller does not hold <c>cert.view</c>, counted and not named; the counts
    /// <c>openRequests</c>, <c>enrollmentTokens</c> (usable enrollment credentials) and
    /// <c>pastRequests</c>; and <c>deleteBlockedReason</c>, the sentence a delete would be refused
    /// with, or null when it can be deleted. OCSP configurations issue nothing under a profile and
    /// are never users.
    /// </para>
    /// <para>
    /// 404 for a profile that does not exist or whose CA is outside the spaces where the caller
    /// holds <c>cert.revoke</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The request profile.</param>
    [HttpGet("{id}/usage")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(ModularCA.Shared.Models.ProfileUsage.ProfileUsageModel), 200)]
    public async Task<IActionResult> GetUsage(Guid id)
    {
        var profile = await requestProfileService.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.CertificateAuthorityId, Capabilities.CertRevoke))
            return NotFound(new { message = "Request profile not found" });
        var usage = await ProfileUsage.ForAsync(db, ProfileKind.Request, id, CallerSees(),
            protocolOn: ProfileUsage.ProtocolOn(HttpContext.RequestServices.GetService(typeof(IFeatureFlagService)) as IFeatureFlagService));
        return usage == null ? NotFound(new { message = "Request profile not found" }) : Ok(usage);
    }

    /// <summary>
    /// Whether the caller may see a thing of the given space (null for the instance), by their
    /// cert.view fence; null for a system admin, who sees everything.
    /// </summary>
    private Func<Guid?, bool>? CallerSees()
    {
        var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
        return fence.IsSystemAdmin ? null : fence.Allows;
    }

    /// <summary>
    /// Returns the effective (merged) request profile after resolving inheritance
    /// from parent profiles. Useful for previewing the actual constraints that will apply. A
    /// profile outside the caller's space fence is not found.
    /// </summary>
    /// <param name="id">The GUID of the request profile to resolve.</param>
    [HttpGet("{id}/resolved")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(ModularCA.Core.Models.EffectiveRequestProfile), 200)]
    public async Task<IActionResult> GetResolved(Guid id)
    {
        var profile = await requestProfileService.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.CertificateAuthorityId, Capabilities.CertView))
            return NotFound(new { message = "Request profile not found" });
        var resolved = await profileResolutionService.ResolveRequestProfileAsync(id);
        return Ok(resolved);
    }

    /// <summary>
    /// Validates that the request profile's inheritance overrides do not violate
    /// the parent profile's constraints. Returns a list of validation errors (empty if valid).
    /// </summary>
    /// <param name="id">The GUID of the child request profile to validate.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("{id}/validate-inheritance")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(ProfileInheritanceValidation), 200)]
    public async Task<IActionResult> ValidateInheritance(Guid id)
    {
        var profile = await requestProfileService.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.CertificateAuthorityId, Capabilities.CertView))
            return NotFound(new { message = "Request profile not found" });
        var errors = await profileResolutionService.ValidateRequestProfileInheritanceAsync(id);
        return Ok(new { isValid = errors.Count == 0, errors });
    }
}

/// <summary>
/// The result of checking a profile's inheritance: whether its overrides keep within its parent's
/// constraints, and every violation found.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="IsValid">True when no violation was found.</param>
/// <param name="Errors">One sentence per violation; empty when valid.</param>
public sealed record ProfileInheritanceValidation(bool IsValid, IReadOnlyList<string> Errors);
