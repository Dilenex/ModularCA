using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.CertProfiles;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing certificate profiles (extension templates, validity constraints,
/// algorithm restrictions, and CT log configuration).
/// Every list, read and write enforces the caller's space fence
///: there is no query filter behind it.
/// </summary>
[ApiController]
[Route("api/v1/admin/cert-profiles")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminCertProfileController(
    ICertProfileService certProfileService,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    ISecurityAlertService alertService,
    IProfileResolutionService profileResolutionService,
    ModularCADbContext db,
    ICaGroupAuthorizationService authService) : ControllerBase
{
    private readonly IDistributedCache _cache = cache;
    private readonly ISecurityAlertService _alertService = alertService;
    private readonly ICaGroupAuthorizationService _authService = authService;

    /// <summary>
    /// Returns all certificate profiles with resolved EKU friendly names.
    /// The caller sees the profiles inside their space fence: their spaces'
    /// profiles, the unbound instance-wide ones, and those bound to an instance CA only with
    /// instance scope; a caller who is not a system admin also only those they hold a
    /// <c>profile.*</c> grant for. A <paramref name="spaceId"/> view shows that space's profiles
    /// and the unbound instance-wide ones.
    /// </summary>
    /// <param name="caId">Optional certificate authority ID to filter profiles by CA scope.</param>
    /// <param name="isCaProfile">Optional filter: true returns only CA profiles, false returns only leaf profiles, null returns all.</param>
    /// <param name="spaceId">Optional space view. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet]
    [Authorize(Policy = "CaAuditor")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<CertProfileDto>), 200)]
    public async Task<IActionResult> GetAll([FromQuery] Guid? caId = null, [FromQuery] bool? isCaProfile = null, [FromQuery] Guid? spaceId = null)
    {
        await currentUser.EnsureLoadedAsync();
        var profiles = await certProfileService.GetAllAsync(ReadFence.IsSystemAdmin ? null : ReadFence.Allows);

        // The console's space scope: the space's own profiles plus the instance-wide ones not
        // bound to an instance CA.
        if (spaceId.HasValue)
        {
            var inSpace = await db.CertProfiles
                .AsNoTracking()
                .Where(p => (p.SpaceId == null && p.CertificateAuthorityId == null) || p.SpaceId == spaceId.Value)
                .Select(p => p.Id)
                .ToListAsync();
            var inSpaceSet = new HashSet<Guid>(inSpace);
            profiles = profiles.Where(p => inSpaceSet.Contains(p.Id)).ToList();
        }

        // Filter by CA vs leaf profile type when requested
        if (isCaProfile.HasValue)
            profiles = profiles.Where(p => p.IsCaProfile == isCaProfile.Value).ToList();

        if (!ReadFence.IsSystemAdmin)
        {
            var accessibleProfileIds = await db.CertProfiles
                .AsNoTracking()
                .Where(ReadFence.ProfilePredicate<Shared.Entities.CertProfileEntity>(p => p.SpaceId, p => p.CertificateAuthorityId))
                .Select(p => p.Id)
                .ToListAsync();
            var allowedSet = new HashSet<Guid>(accessibleProfileIds);
            profiles = profiles.Where(p => allowedSet.Contains(p.Id)).ToList();

            // Capability-based filtering: restrict to profiles the user has any profile.* grant for
            if (currentUser.User != null)
            {
                var (grantedIds, hasWildcard) = await _authService.GetGrantedResourceIdsAsync(
                    currentUser.User.Id, "profile.", "CertProfile");
                if (!hasWildcard)
                    profiles = profiles.Where(p => grantedIds.Contains(p.Id)).ToList();
            }
        }

        if (caId.HasValue)
            profiles = profiles.Where(p => p.CertificateAuthorityId == caId.Value || p.CertificateAuthorityId == null).ToList();
        var inUse = await ProfileUsage.InUseAsync(db, ProfileKind.Certificate, profiles.Select(p => p.Id).ToList());
        foreach (var p in profiles)
            p.InUse = inUse.Contains(p.Id);
        return Ok(profiles);
    }

    /// <summary>
    /// Creates a certificate profile: key usages, validity limits, allowed keys and signatures,
    /// Certificate Transparency, expiry warnings and inheritance.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>ca.manage</c> on the CA named by <c>certificateAuthorityId</c>, or at system scope
    /// for a profile that names none, which is instance-wide; and a step-up token for
    /// <c>create-cert-profile</c> in the <c>X-MFA-Token</c> header. A profile bound to a CA belongs
    /// to that CA's space (to the instance for an instance CA). 403 for a CA that does not exist or
    /// that the caller holds no <c>ca.manage</c> on.
    /// </para>
    /// <para>
    /// The body takes <c>name</c>, <c>description</c>, <c>isCaProfile</c>, <c>keyUsages</c> and
    /// <c>extendedKeyUsages</c> (a JSON array or a comma-separated list of names or OIDs from the
    /// OID catalog; <c>anyExtendedKeyUsage</c> is refused), <c>validityPeriodMin</c>,
    /// <c>validityPeriodMax</c> and <c>validityPeriodDefault</c> (ISO 8601 durations such as
    /// <c>P90D</c>; with no default a certificate gets the maximum), <c>allowedKeyAlgorithms</c>,
    /// <c>allowedKeySizes</c> and <c>allowedSignatureAlgorithms</c> (JSON arrays as text),
    /// <c>allowWildcard</c>, <c>ctEnabled</c> and <c>ctLogIds</c> (a JSON array of CT log ids),
    /// the expiry warning settings (<c>expiryWarningPercent</c>, <c>expiryWarningMaxWindow</c>,
    /// <c>expiryAlertPercent</c>, <c>expiryAlertMaxWindow</c>, <c>expiryNeverWarn</c>,
    /// <c>expiryWarningOverridesParent</c>), <c>certificateAuthorityId</c>, <c>inheritsFromId</c>
    /// and <c>inheritanceEnabled</c>. A CA profile always carries the key usages a CA needs.
    /// </para>
    /// <para>
    /// 400 for <c>ctLogIds</c> that is not a JSON array of existing CT log ids. 400 with
    /// <c>MCA-PRF-001</c> for invalid expiry warning settings; with <c>MCA-PRF-002</c> for a key
    /// usage or extended key usage the OID catalog does not hold, named in the message; with
    /// <c>MCA-CFG-024</c> for an end-entity profile whose key usages leave every key it allows
    /// nothing it can perform; with <c>MCA-PRF-004</c> for an end-entity profile that lists or
    /// inherits keyCertSign or cRLSign, which only a CA certificate has; with <c>MCA-PRF-003</c> for a default validity that is not a positive
    /// duration, lies outside the limits, or is set on a CA profile or on a profile the application
    /// finds by name; with <c>MCA-POL-006</c> when the profile's scope is in PQC Only mode and it
    /// allows a classical key or signature algorithm, or lists no key algorithm and inherits
    /// nothing. An inheritance parent that does not exist or that the caller cannot manage is 404;
    /// one of another space, or bound to another CA, is 400.
    /// </para>
    /// <para>
    /// Answers 201 with the profile, its <c>Location</c> the profile's own <c>GET</c>. The creation is written to the audit log. Refused with 503
    /// unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "request.CertificateAuthorityId")]
    [RequireStepUp(StepUpOps.CreateCertProfile)]
    [ProducesResponseType(typeof(CertProfileDto), 201)]
    public async Task<IActionResult> Create([FromBody] CreateCertProfileRequest request)
    {
        Guid? resolvedSpaceId = null;
        if (request.CertificateAuthorityId.HasValue)
        {
            var ca = await db.CertificateAuthorities
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.Id == request.CertificateAuthorityId.Value);
            if (ca == null || !WriteFence.Allows(ca.SpaceId))
                return NotFound(new { error = "CA not found" });
            resolvedSpaceId = ca.SpaceId;
        }

        if (await CtLogIdsErrorAsync(request.CtLogIds) is string ctError)
            return BadRequest(new { error = ctError });

        var result = await certProfileService.CreateAsync(request, resolvedSpaceId, WriteFence.AllowsProfile);
        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(AuditActionType.CertProfileCreated, currentUser.User?.Id, currentUser.User?.Username,
            "CertProfile", null, new { request.Name, SpaceId = resolvedSpaceId, request.CertificateAuthorityId },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: request.CertificateAuthorityId, spaceId: resolvedSpaceId);
        return CreatedAtAction(nameof(GetById), new { id = result.Id }, result);
    }

    /// <summary>
    /// Updates a certificate profile.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is the one the create call takes, and every field is replaced; a body without
    /// <c>validityPeriodDefault</c> keeps the stored default, and an explicit null clears it. Needs
    /// <c>ca.manage</c> on the profile's CA, and a step-up token for <c>update-cert-profile</c>,
    /// issued for this profile, in the <c>X-MFA-Token</c> header (403 with <c>requiresStepUp</c>
    /// without one). A profile bound to no CA is instance-wide and is changed only by a holder of
    /// <c>ca.manage</c> at system scope, as creating one needs (403 otherwise). 404 for a profile that does not exist or is outside the spaces where the caller
    /// holds <c>ca.manage</c>.
    /// </para>
    /// <para>
    /// A new <c>certificateAuthorityId</c> must be a CA of the profile's own space on which the
    /// caller holds <c>ca.manage</c>: 404 for a CA that does not exist or that the caller cannot
    /// manage, 403 without <c>ca.manage</c> on it, 400 for a CA of another space. Removing the CA
    /// needs <c>ca.manage</c> across the profile's space, or at system scope for a profile with
    /// none (403).
    /// </para>
    /// <para>
    /// The checks of the create call apply, with the same status codes and error codes, to what
    /// the update leaves: <c>ctLogIds</c>, expiry warning settings (<c>MCA-PRF-001</c>), key
    /// usages the update adds that the OID catalog does not hold (<c>MCA-PRF-002</c>), key usages
    /// no allowed key can perform (<c>MCA-CFG-024</c>), a CA's key usages on an end-entity profile
    /// (<c>MCA-PRF-004</c>, a profile stored with them included), the default validity (<c>MCA-PRF-003</c>),
    /// PQC Only mode (<c>MCA-POL-006</c>, for a classical algorithm the update adds or a profile
    /// with classical entries moved to such a scope) and a changed inheritance parent. 409 with
    /// <c>MCA-RES-007</c> for a change that would leave something unable to be issued: renaming a
    /// profile the application finds by name, changing its kind or binding it to one CA; or making a
    /// profile a CA issues its timestamp, OCSP responder or CMP signer certificate from lose the
    /// usage that certificate needs, or binding it to another CA.
    /// </para>
    /// <para>
    /// Answers 204. When the expiry warning settings or the inheritance change, the expiry warning
    /// times of the live certificates of the profile and of the profiles inheriting from it are
    /// computed again in the same save; the audit log entry records how many. The change raises a
    /// security alert. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id}")]
    [Authorize(Policy = "CaAdmin")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateCertProfileRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateCertProfile, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var current = await db.CertProfiles.AsNoTracking()
            .Where(p => p.Id == id)
            .Select(p => new { p.SpaceId, p.CertificateAuthorityId })
            .FirstOrDefaultAsync();
        if (current == null || !WriteFence.AllowsProfile(current.SpaceId, current.CertificateAuthorityId))
            return NotFound(new { message = "Profile not found" });
        if (await InstanceWideRefusalAsync(current.SpaceId, current.CertificateAuthorityId) is { } instanceWide)
            return instanceWide;
        if (current.CertificateAuthorityId != request.CertificateAuthorityId
            && CaBindingAccess.ToResult(await CaBindingAccess.CheckAsync(_authService, db, WriteFence, currentUser.User!.Id,
                request.CertificateAuthorityId, current.SpaceId, Capabilities.CaManage)) is { } refused)
            return refused;

        if (await CtLogIdsErrorAsync(request.CtLogIds) is string ctError)
            return BadRequest(new { error = ctError });

        var recomputed = await certProfileService.UpdateAsync(id, request, WriteFence.AllowsProfile);
        await audit.LogAsync(AuditActionType.CertProfileUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "CertProfile", id.ToString(), new { Profile = request, ExpiryWarningsRecomputed = recomputed },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        _ = _alertService.RaiseAlertAsync("CertProfileChanged", AlertSeverity.Warning, $"Certificate profile {id} updated by {currentUser.User?.Username}", new { ProfileId = id });
        return NoContent();
    }

    /// <summary>
    /// Deletes a certificate profile that nothing uses and that has no history.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>ca.manage</c> on the profile's CA, and a step-up token for
    /// <c>delete-cert-profile</c>, issued for this profile, in the <c>X-MFA-Token</c> header (403
    /// with <c>requiresStepUp</c> without one). A profile bound to no CA is instance-wide and is
    /// deleted only by a holder of <c>ca.manage</c> at system scope (403 otherwise). 404 for a profile that does not exist or is outside the
    /// spaces where the caller holds <c>ca.manage</c>.
    /// </para>
    /// <para>
    /// 409 with <c>MCA-RES-007</c> for a profile the application finds by name, while anything uses
    /// the profile (the users the usage read lists: a CA's own timestamp, OCSP responder or CMP
    /// signer certificate, a CA's protocols, protocol defaults for new CAs, certificate templates,
    /// request profiles, signing profiles that allow it, profiles inheriting from it, usable
    /// enrollment credentials, open requests), or when past requests or issued certificates name
    /// it, which keeps those records true. The message names up to five users the caller may see
    /// and counts the rest. Answers 204. The deletion is written to the audit log and raises a
    /// security alert. Refused with 503 unless the instance is in full mode.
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
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.DeleteCertProfile, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var current = await db.CertProfiles.AsNoTracking()
            .Where(p => p.Id == id)
            .Select(p => new { p.SpaceId, p.CertificateAuthorityId })
            .FirstOrDefaultAsync();
        if (current == null || !WriteFence.AllowsProfile(current.SpaceId, current.CertificateAuthorityId))
            return NotFound(new { message = "Profile not found" });
        if (await InstanceWideRefusalAsync(current.SpaceId, current.CertificateAuthorityId) is { } instanceWide)
            return instanceWide;

        await certProfileService.DeleteAsync(id, ReadFence.IsSystemAdmin ? null : ReadFence.Allows);
        await audit.LogAsync(AuditActionType.CertProfileDeleted, currentUser.User?.Id, currentUser.User?.Username,
            "CertProfile", id.ToString(), sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        _ = _alertService.RaiseAlertAsync("CertProfileChanged", AlertSeverity.Warning, $"Certificate profile {id} deleted by {currentUser.User?.Username}", new { ProfileId = id, Action = "Deleted" });
        return NoContent();
    }

    /// <summary>
    /// Retrieves a single certificate profile by GUID, including resolved EKU names
    /// and inheritance fields. A profile outside the caller's space fence is not found:
    /// the policy admits an unbound profile for anyone holding the capability on any CA.
    /// </summary>
    [HttpGet("{id}")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(CertProfileDto), 200)]
    public async Task<IActionResult> GetById(Guid id)
    {
        var profile = await certProfileService.GetByIdAsync(id, ReadFence.IsSystemAdmin ? null : ReadFence.Allows);
        if (profile == null || !await InFenceAsync(id))
            return NotFound(new { message = "Profile not found" });
        return Ok(profile);
    }

    /// <summary>
    /// Returns what uses a certificate profile, and why it cannot be deleted when it cannot.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The console's "Used by" list. The answer has <c>users</c>, each with <c>kind</c>
    /// (<c>CaCertificate</c> for a CA's own timestamp, OCSP responder or CMP signer certificate,
    /// <c>Protocol</c>, <c>ProtocolDefault</c> for a protocol default for new CAs,
    /// <c>Template</c>, <c>RequestProfile</c>, <c>SigningProfile</c>, <c>ChildCertProfile</c> for
    /// a profile inheriting from it), <c>id</c>, <c>name</c>, <c>detail</c> and <c>off</c> (a
    /// protocol switched off, which still keeps the profile from deletion); <c>hiddenUsers</c>, the
    /// users in spaces where the caller does not hold <c>cert.view</c>, counted and not named; the
    /// counts <c>openRequests</c>, <c>enrollmentTokens</c> (usable enrollment credentials),
    /// <c>pastRequests</c> and <c>issuedCertificates</c>; <c>systemPurpose</c>, what the
    /// application finds the profile by name for, or null; and <c>deleteBlockedReason</c>, the
    /// sentence a delete would be refused with, or null when it can be deleted. OCSP configurations
    /// issue nothing under a profile and are never users.
    /// </para>
    /// <para>
    /// 404 for a profile that does not exist or is outside the spaces where the caller holds
    /// <c>cert.view</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The certificate profile.</param>
    [HttpGet("{id}/usage")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(ModularCA.Shared.Models.ProfileUsage.ProfileUsageModel), 200)]
    public async Task<IActionResult> GetUsage(Guid id)
    {
        if (!await InFenceAsync(id))
            return NotFound(new { message = "Profile not found" });
        var usage = await ProfileUsage.ForAsync(db, ProfileKind.Certificate, id, ReadFence.IsSystemAdmin ? null : ReadFence.Allows,
            protocolOn: ProfileUsage.ProtocolOn(HttpContext.RequestServices.GetService(typeof(IFeatureFlagService)) as IFeatureFlagService));
        return usage == null ? NotFound(new { message = "Profile not found" }) : Ok(usage);
    }

    /// <summary>
    /// Returns the effective (merged) certificate profile after resolving inheritance
    /// from parent profiles. Useful for previewing the actual constraints that will apply. A
    /// profile outside the caller's space fence is not found.
    /// </summary>
    /// <param name="id">The GUID of the certificate profile to resolve.</param>
    [HttpGet("{id}/resolved")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(ModularCA.Core.Models.EffectiveCertProfile), 200)]
    public async Task<IActionResult> GetResolved(Guid id)
    {
        if (!await InFenceAsync(id))
            return NotFound(new { message = "Profile not found" });
        var resolved = await profileResolutionService.ResolveCertProfileAsync(id);
        return Ok(resolved);
    }

    /// <summary>
    /// Validates that the certificate profile's inheritance overrides do not violate
    /// the parent profile's constraints. Returns a list of validation errors (empty if valid).
    /// </summary>
    /// <param name="id">The GUID of the child certificate profile to validate.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("{id}/validate-inheritance")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(ProfileInheritanceValidation), 200)]
    public async Task<IActionResult> ValidateInheritance(Guid id)
    {
        if (!await InFenceAsync(id))
            return NotFound(new { message = "Profile not found" });
        var errors = await profileResolutionService.ValidateCertProfileInheritanceAsync(id);
        return Ok(new { isValid = errors.Count == 0, errors });
    }

    /// <summary>
    /// Why <paramref name="ctLogIds"/> cannot be saved, or null: it must be blank or a JSON array of
    /// GUIDs (<see cref="CtLogIdRules"/>), each naming an existing CT log. Issuance reads the field
    /// as such a list, and a value it could not read used to turn off CT submission entirely.
    /// </summary>
    private async Task<string?> CtLogIdsErrorAsync(string? ctLogIds)
    {
        if (!CtLogIdRules.TryParse(ctLogIds, out var ids, out var error))
            return error;
        if (ids.Count == 0) return null;
        var distinct = ids.Distinct().ToList();
        var known = await db.CtLogs.AsNoTracking().Where(l => distinct.Contains(l.Id)).Select(l => l.Id).ToListAsync();
        var unknown = distinct.Except(known).ToList();
        return unknown.Count == 0
            ? null
            : $"CtLogIds names CT logs that do not exist: {string.Join(", ", unknown)}. Remove them, or pick logs from GET /api/v1/admin/ct-logs/options.";
    }

    /// <summary>
    /// 403 when the profile is instance-wide (no space, no CA) and the caller lacks ca.manage at
    /// system scope, the capability creating one needs; null otherwise. An instance-wide profile
    /// applies to every space's CAs, so a space-scoped caller may read and link it but not change it.
    /// </summary>
    private async Task<IActionResult?> InstanceWideRefusalAsync(Guid? spaceId, Guid? caId)
    {
        if (spaceId != null || caId != null)
            return null;
        await currentUser.EnsureLoadedAsync();
        return currentUser.User != null && await _authService.HasScopeCapabilityAsync(currentUser.User.Id, null, Capabilities.CaManage)
            ? null
            : StatusCode(403, new { error = "An instance-wide certificate profile applies to every space; changing it needs ca.manage at system scope." });
    }

    private SpaceFence ReadFence => SpaceFence.From(HttpContext, Capabilities.CertView);

    private SpaceFence WriteFence => SpaceFence.From(HttpContext, Capabilities.CaManage);

    /// <summary>Whether profile <paramref name="id"/> exists and is inside the caller's cert.view fence.</summary>
    private async Task<bool> InFenceAsync(Guid id)
    {
        var scope = await db.CertProfiles.AsNoTracking()
            .Where(p => p.Id == id)
            .Select(p => new { p.SpaceId, p.CertificateAuthorityId })
            .FirstOrDefaultAsync();
        return scope != null && ReadFence.AllowsProfile(scope.SpaceId, scope.CertificateAuthorityId);
    }
}
