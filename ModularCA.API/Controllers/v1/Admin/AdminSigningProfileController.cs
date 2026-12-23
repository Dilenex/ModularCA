using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.SigningProfiles;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing signing profiles (algorithm constraints, name constraints,
/// policy OIDs, and allowed cert profile associations), including inheritance configuration.
/// </summary>
[ApiController]
[Route("api/v1/admin/signing-profiles")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminSigningProfileController(
    ISigningProfileService service,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    ISecurityAlertService alertService,
    ICaGroupAuthorizationService authService,
    ModularCA.Database.ModularCADbContext db) : ControllerBase
{
    private readonly IDistributedCache _cache = cache;
    private readonly ISecurityAlertService _alertService = alertService;
    private readonly ICaGroupAuthorizationService _authService = authService;

    /// <summary>
    /// Whether a signing profile issuing from CA certificate <paramref name="issuerId"/> is inside
    /// the caller's space fence for <paramref name="capability"/>: one with no issuer
    /// is unbound and is; otherwise the issuing CA's scope decides, and a profile whose CA is gone
    /// or deleted is not.
    /// </summary>
    private async Task<bool> InFenceAsync(Guid? issuerId, string capability)
    {
        var fence = SpaceFence.From(HttpContext, capability);
        if (issuerId is not Guid id || fence.InstanceWide)
            return true;
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == id).Select(c => new { c.SpaceId }).FirstOrDefaultAsync();
        return ca != null && fence.Allows(ca.SpaceId);
    }

    /// <summary>
    /// 403 when the profile is unbound (no issuer) and the caller lacks ca.manage at system scope,
    /// the capability creating one needs; null otherwise. An unbound profile applies
    /// instance-wide, so a space-scoped caller may read it but not change or delete it.
    /// </summary>
    private async Task<IActionResult?> UnboundRefusalAsync(Guid userId, Guid? issuerId)
        => issuerId != null || await _authService.HasScopeCapabilityAsync(userId, null, Capabilities.CaManage)
            ? null
            : StatusCode(403, new { error = "An unbound signing profile applies instance-wide; changing it needs ca.manage at system scope." });

    /// <summary>
    /// Null when the caller may make CA certificate <paramref name="issuerId"/> a profile's issuer:
    /// its CA is inside the caller's ca.manage fence (else 404) and the caller holds ca.manage on
    /// it (else 403). No issuer makes the profile unbound, which applies instance-wide, so it needs
    /// ca.manage at system scope (else 403), as creating an unbound profile does.
    /// </summary>
    private async Task<IActionResult?> AuthorizeIssuerAsync(Guid userId, Guid? issuerId)
    {
        if (issuerId is not Guid id)
            return await _authService.HasScopeCapabilityAsync(userId, null, Capabilities.CaManage)
                ? null
                : StatusCode(403, new { error = "An unbound signing profile applies instance-wide and needs ca.manage at system scope." });
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == id).Select(c => new { c.Id, c.SpaceId }).FirstOrDefaultAsync();
        if (ca == null || !SpaceFence.From(HttpContext, Capabilities.CaManage).Allows(ca.SpaceId))
            return NotFound(new { error = "Issuing CA not found" });
        return await _authService.HasCaCapabilityAsync(userId, ca.Id, Capabilities.CaManage)
            ? null
            : StatusCode(403, new { error = "You lack ca.manage on the issuing CA." });
    }

    /// <summary>
    /// Null when every certificate profile in <paramref name="certProfileIds"/> may be linked to a
    /// signing profile issuing from CA certificate <paramref name="issuerId"/>; otherwise 400 (404
    /// when the issuer is no registered CA). Each profile must exist and be inside the caller's
    /// cert.view space fence, except one
    /// already in <paramref name="alreadyLinked"/>, and <see cref="ModularCA.Core.Authorization.CertProfileScope"/> must admit it
    /// for the issuing CA, as issuance will: an instance-wide profile (no space, no CA) fits every
    /// CA, a space profile only that space's CAs, a CA-bound one only its CA. An unbound signing
    /// profile has no CA, so only instance-wide profiles fit it.
    /// </summary>
    private async Task<IActionResult?> CertProfileLinksErrorAsync(Guid? issuerId, IEnumerable<Guid>? certProfileIds,
        IReadOnlyCollection<Guid>? alreadyLinked = null)
    {
        var ids = (certProfileIds ?? []).Distinct().ToList();
        if (ids.Count == 0)
            return null;

        var caId = Guid.Empty;
        Guid? caSpaceId = null;
        if (issuerId is Guid issuer)
        {
            var ca = await db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.CertificateId == issuer).Select(c => new { c.Id, c.SpaceId }).FirstOrDefaultAsync();
            if (ca == null)
                return NotFound(new { error = "Issuing CA not found" });
            (caId, caSpaceId) = (ca.Id, ca.SpaceId);
        }

        var profiles = await db.CertProfiles.AsNoTracking()
            .Where(p => ids.Contains(p.Id))
            .Select(p => new { p.Id, p.SpaceId, p.CertificateAuthorityId })
            .ToDictionaryAsync(p => p.Id);
        var fence = SpaceFence.From(HttpContext, Capabilities.CertView);
        foreach (var id in ids)
        {
            if (!profiles.TryGetValue(id, out var p)
                || (alreadyLinked?.Contains(id) != true && !fence.AllowsProfile(p.SpaceId, p.CertificateAuthorityId)))
                return BadRequest(new { error = $"Certificate profile {id} not found." });
            if (!ModularCA.Core.Authorization.CertProfileScope.Admits(p.SpaceId, p.CertificateAuthorityId, caId, caSpaceId))
                return BadRequest(new
                {
                    error = $"Certificate profile {id} belongs to another scope than the signing profile's issuing CA. Link a profile of "
                        + "the CA's own space, one bound to this CA, or an instance-wide profile.",
                    code = ModularCA.Shared.Errors.ErrorCodes.CertProfileOutOfScope,
                });
        }
        return null;
    }

    /// <summary>
    /// Why the request's name-constraint fields would not build, or null: each must be blank or a
    /// JSON array of entries <see cref="NameConstraintRules"/> accepts, so a profile is never saved
    /// with constraints the certificate builder would refuse when it issues a CA certificate.
    /// </summary>
    private static string? NameConstraintsError(CreateSigningProfileRequest r) =>
        NameConstraintRules.JsonError(r.NameConstraintsPermitted, nameof(r.NameConstraintsPermitted))
        ?? NameConstraintRules.JsonError(r.NameConstraintsExcluded, nameof(r.NameConstraintsExcluded));

    /// <summary>
    /// Why the request's certificate-policy fields would not build, or null: PolicyOids must be
    /// blank or a JSON array of distinct OIDs BouncyCastle accepts, and PolicyQualifiersJson blank
    /// or an object of the shape the certificate builder reads (<see cref="CertificatePolicyRules"/>).
    /// One bad OID used to make every issuance under the profile throw.
    /// </summary>
    private static string? CertificatePoliciesError(CreateSigningProfileRequest r) =>
        CertificatePolicyRules.Error(r.PolicyOids, r.PolicyQualifiersJson);

    /// <summary>
    /// Lists the signing profiles the caller may see.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A profile with no issuing CA (unbound) applies instance-wide and is listed for everyone who
    /// may read profiles. A profile bound to a CA is listed when the CA is in a space where the
    /// caller holds <c>cert.view</c>, or the caller holds it instance-wide; a profile whose CA is
    /// gone or deleted is listed only for an instance-wide caller. A caller who is not a system
    /// administrator sees, besides, only the profiles a <c>profile.*</c> grant names, unless a
    /// grant covers every signing profile.
    /// </para>
    /// <para>
    /// The console's CA or space view narrows this and never widens it: a <c>caId</c> view keeps the
    /// profiles issued by that CA, a <c>spaceId</c> view those issued by a CA now in that space, and
    /// either view keeps the unbound ones. A profile issued by an instance CA, by a CA of another space, or
    /// by a CA that is gone is outside every space view. With both, a profile must be in both.
    /// </para>
    /// <para>
    /// Each item carries <c>id</c>, <c>name</c>, <c>description</c>, <c>allowedAlgorithms</c> and
    /// <c>allowedEKUs</c> (JSON arrays as text), <c>extendedKeyUsageCritical</c>,
    /// <c>policyOids</c>, <c>policyQualifiersJson</c>, <c>inhibitAnyPolicy</c>,
    /// <c>maxPathLength</c>, the name constraints, <c>isDefault</c>, <c>issuerId</c> (the issuing
    /// CA's certificate) with <c>caId</c>, <c>caName</c>, <c>caSpaceId</c>,
    /// <c>caIsDefault</c>, <c>caIsEnabled</c> and <c>caIssuing</c> (false when the CA is disabled,
    /// in a disabled space or beneath a disabled CA; a request against the profile is then
    /// refused), <c>allowedCertProfileIds</c>, <c>inheritsFromId</c>,
    /// <c>inheritanceEnabled</c>, and <c>inUse</c>, true when anything still uses the profile (the
    /// usage read says what).
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional CA view: the profiles issued by this CA, and the ones with no issuer.</param>
    /// <param name="spaceId">Optional space view: the profiles issued by a CA of this space, and the ones with no issuer. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet]
    [Authorize(Policy = "CaAuditor")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<SigningProfileDto>), 200)]
    public async Task<IActionResult> GetAll([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await currentUser.EnsureLoadedAsync();
        var profiles = await service.GetAllAsync();

        if (HttpContext.Items["IsSystemAdmin"] is not true && currentUser.User != null)
        {
            var (grantedIds, hasWildcard) = await _authService.GetGrantedResourceIdsAsync(
                currentUser.User.Id, "profile.", "SigningProfile");
            if (!hasWildcard)
                profiles = profiles.Where(p => grantedIds.Contains(p.Id)).ToList();
        }

        var visible = new List<SigningProfileDto>();
        foreach (var p in profiles)
            if (await InFenceAsync(p.IssuerId, Capabilities.CertView))
                visible.Add(p);
        var listed = await InScopeViewAsync(visible, caId, spaceId);
        var inUse = await ProfileUsage.InUseAsync(db, ProfileKind.Signing, listed.Select(p => p.Id).ToList());
        foreach (var p in listed)
            p.InUse = inUse.Contains(p.Id);
        return Ok(listed);
    }

    /// <summary>
    /// Narrows <paramref name="profiles"/>, already inside the caller's fence, to the console's
    /// scope, by the rule the console's Signing Profiles list applies (<c>rowsInScope</c> with
    /// <c>keepUnbound</c>). It only ever removes rows.
    /// <list type="bullet">
    /// <item>A profile with no issuer is in every view.</item>
    /// <item>A profile's issuer names its CA by the CA's certificate id, which is what a profile
    /// stores, or by the CA's own id, which the console also resolves. An issuer that names no CA
    /// (one that is gone or deleted) is in no view.</item>
    /// <item>A <paramref name="caId"/> view keeps the profiles whose CA is that CA; a
    /// <paramref name="spaceId"/> view those whose CA is, now, in that space. With both, a profile
    /// must be in both; with neither, every profile is kept.</item>
    /// </list>
    /// </summary>
    /// <param name="profiles">The profiles the fence admits.</param>
    /// <param name="caId">The CA view, or null.</param>
    /// <param name="spaceId">The space view, or null.</param>
    private async Task<List<SigningProfileDto>> InScopeViewAsync(List<SigningProfileDto> profiles, Guid? caId, Guid? spaceId)
    {
        if (caId == null && spaceId == null)
            return profiles;

        var issuerIds = profiles.Select(p => p.IssuerId).OfType<Guid>().Distinct().ToList();
        var cas = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => (c.CertificateId != null && issuerIds.Contains(c.CertificateId.Value)) || issuerIds.Contains(c.Id))
            .Select(c => new { c.Id, c.CertificateId, c.SpaceId })
            .ToListAsync();

        return profiles.Where(p =>
        {
            if (p.IssuerId is not Guid issuer)
                return true;
            var ca = cas.FirstOrDefault(c => c.Id == issuer || c.CertificateId == issuer);
            return ca != null
                && (caId is not Guid viewCa || ca.Id == viewCa)
                && (spaceId is not Guid viewSpace || ca.SpaceId == viewSpace);
        }).ToList();
    }

    /// <summary>
    /// Creates a signing profile, with its allowed certificate profiles and inheritance.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>ca.manage</c> on the issuing CA, named by <c>issuerId</c> (the CA's certificate),
    /// and a step-up token for <c>create-signing-profile</c> in the <c>X-MFA-Token</c> header. A
    /// profile with no <c>issuerId</c> is unbound and applies instance-wide, so it needs
    /// <c>ca.manage</c> at system scope (403 otherwise). 403 too when <c>issuerId</c> names no CA
    /// or a CA the caller holds no <c>ca.manage</c> on.
    /// </para>
    /// <para>
    /// The body takes <c>name</c>, <c>description</c>, <c>issuerId</c>, <c>isDefault</c>,
    /// <c>allowedAlgorithms</c> and <c>allowedEKUs</c> (JSON arrays as text, for example
    /// <c>["RSA","ECDSA"]</c> and a list of EKU OIDs), <c>extendedKeyUsageCritical</c>,
    /// <c>maxPathLength</c>, <c>nameConstraintsPermitted</c> and <c>nameConstraintsExcluded</c>
    /// (JSON arrays of <c>TYPE:value</c> entries, TYPE one of DNS, IP, EMAIL, URI or DN),
    /// <c>policyOids</c> (a JSON array of distinct dotted OIDs), <c>policyQualifiersJson</c> (a JSON
    /// object keyed by those OIDs, with <c>cpsUri</c>, <c>userNotice</c> and <c>critical</c>),
    /// <c>inhibitAnyPolicy</c>, <c>allowedCertProfileIds</c>, <c>inheritsFromId</c> and
    /// <c>inheritanceEnabled</c>.
    /// </para>
    /// <para>
    /// 400 for a name constraint or certificate policy the certificate builder could not encode,
    /// and for an allowed certificate profile that does not exist or lies outside the spaces where
    /// the caller holds <c>cert.view</c>. 400 with <c>MCA-CFG-019</c> for a certificate profile the
    /// issuing CA may not issue under: a profile of the CA's own space, one bound to the CA, or an
    /// instance-wide one fits, and an unbound signing profile takes only instance-wide ones. 400
    /// with <c>MCA-POL-006</c> when the CA's scope is in PQC Only mode and the algorithms are
    /// classical or none are listed. Answers 201 with the profile, as the list shows it, its <c>Location</c> the profile's own <c>GET</c>. The creation is
    /// written to the audit log. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.CaCertificate, "r.IssuerId")]
    [RequireStepUp(StepUpOps.CreateSigningProfile)]
    [ProducesResponseType(typeof(SigningProfileDto), 201)]
    public async Task<IActionResult> Create([FromBody] CreateSigningProfileRequest r)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();
        if (await AuthorizeIssuerAsync(currentUser.User.Id, r.IssuerId) is { } refused)
            return refused;
        if (await CertProfileLinksErrorAsync(r.IssuerId, r.AllowedCertProfileIds) is { } badLinks)
            return badLinks;
        if (NameConstraintsError(r) is string ncError)
            return BadRequest(new { error = ncError });
        if (CertificatePoliciesError(r) is string cpError)
            return BadRequest(new { error = cpError });
        var result = await service.CreateAsync(r);
        await audit.LogAsync(AuditActionType.SigningProfileCreated, currentUser.User?.Id, currentUser.User?.Username,
            "SigningProfile", null, new { r.Name },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return CreatedAtAction(nameof(GetById), new { id = result.Id }, result);
    }

    /// <summary>
    /// Updates a signing profile and replaces its allowed certificate profiles.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is the one the create call takes, and every field is replaced, the list of allowed
    /// certificate profiles included. Needs <c>ca.manage</c> on the profile's issuing CA and a
    /// step-up token for <c>update-signing-profile</c>, issued for this profile, in the
    /// <c>X-MFA-Token</c> header. An unbound profile applies instance-wide and is changed only by
    /// a holder of <c>ca.manage</c> at system scope, as creating one needs (403 otherwise). A new <c>issuerId</c> is checked too: 404 for an
    /// issuer that names no CA or a CA outside the caller's <c>ca.manage</c> spaces, 403 without
    /// <c>ca.manage</c> on it, and 403 below system scope for removing the issuer, which makes the
    /// profile unbound.
    /// </para>
    /// <para>
    /// 404 for a profile that does not exist or whose CA is outside the spaces where the caller
    /// holds <c>ca.manage</c>. 400 for name constraints or certificate policies the certificate
    /// builder could not encode, and for a newly listed certificate profile that does not exist or
    /// that the caller cannot see; 400 with <c>MCA-CFG-019</c> for a listed certificate profile the
    /// resulting issuing CA may not issue under, one already linked included. 400 with
    /// <c>MCA-POL-006</c> when the CA's scope is in PQC Only mode and the update adds a classical
    /// algorithm, or moves a profile that lists one to such a CA. Answers 204. The change is written to the audit log and raises a security alert.
    /// Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.UpdateSigningProfile, "id")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateSigningProfileRequest r)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();

        var current = await service.GetByIdAsync(id);
        if (current == null || !await InFenceAsync(current.IssuerId, Capabilities.CaManage))
            return NotFound(new { message = "Profile not found" });
        if (await UnboundRefusalAsync(currentUser.User.Id, current.IssuerId) is { } unbound)
            return unbound;
        if (current.IssuerId != r.IssuerId && await AuthorizeIssuerAsync(currentUser.User.Id, r.IssuerId) is { } refused)
            return refused;
        if (await CertProfileLinksErrorAsync(r.IssuerId, r.AllowedCertProfileIds, current.AllowedCertProfileIds) is { } badLinks)
            return badLinks;
        if (NameConstraintsError(r) is string ncError)
            return BadRequest(new { error = ncError });
        if (CertificatePoliciesError(r) is string cpError)
            return BadRequest(new { error = cpError });

        // UpdateAsync also replaces the allowed-cert-profile links from r.AllowedCertProfileIds, so the
        // detail page's unified Save persists the profile and its links in this one step-up-gated call.
        await service.UpdateAsync(id, r);
        await audit.LogAsync(AuditActionType.SigningProfileUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "SigningProfile", id.ToString(), r,
            HttpContext.Connection.RemoteIpAddress?.ToString());
        _ = _alertService.RaiseAlertAsync("SigningProfileChanged", AlertSeverity.Warning, $"Signing profile {id} updated by {currentUser.User?.Username}", new { ProfileId = id });
        return NoContent();
    }

    /// <summary>
    /// Deletes a signing profile that nothing uses and that has no history.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Needs <c>ca.manage</c> on the profile's issuing CA and a step-up token for
    /// <c>delete-signing-profile</c>, issued for this profile, in the <c>X-MFA-Token</c> header.
    /// An unbound profile applies instance-wide and is deleted only by a holder of <c>ca.manage</c>
    /// at system scope (403 otherwise). 404 for a profile that does not exist or whose CA is outside the spaces where the caller
    /// holds <c>ca.manage</c>.
    /// </para>
    /// <para>
    /// 409 with <c>MCA-RES-020</c> while anything uses the profile (the users the usage read lists:
    /// a CA's protocols, certificate templates, profiles inheriting from it, a CA whose only
    /// signing profile it is, usable enrollment credentials, open requests, bulk reissue runs) or
    /// when past requests or issued certificates name it, which keeps those records true. The
    /// message names up to five users the caller may see and counts the rest. Answers 204; the
    /// profile's allowed certificate profile links go with it. The deletion is written to the
    /// audit log and raises a security alert. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.DeleteSigningProfile, "id")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Delete(Guid id)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();

        var current = await service.GetByIdAsync(id);
        if (current == null || !await InFenceAsync(current.IssuerId, Capabilities.CaManage))
            return NotFound(new { message = "Profile not found" });
        if (await UnboundRefusalAsync(currentUser.User.Id, current.IssuerId) is { } unbound)
            return unbound;

        await service.DeleteAsync(id, CallerSees());
        await audit.LogAsync(AuditActionType.SigningProfileDeleted, currentUser.User?.Id, currentUser.User?.Username,
            "SigningProfile", id.ToString(), sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        _ = _alertService.RaiseAlertAsync("SigningProfileChanged", AlertSeverity.Warning, $"Signing profile {id} deleted by {currentUser.User?.Username}", new { ProfileId = id, Action = "Deleted" });
        return NoContent();
    }

    /// <summary>
    /// Returns what uses a signing profile, and why it cannot be deleted when it cannot.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The console's "Used by" list. The answer has <c>users</c>, each with <c>kind</c>
    /// (<c>IssuingCa</c> for a CA whose only signing profile this is, <c>Protocol</c> for a CA's
    /// protocol that issues under it, <c>Template</c>, <c>ChildSigningProfile</c> for a profile
    /// inheriting from it), <c>id</c>, <c>name</c>, <c>detail</c> and <c>off</c> (a protocol
    /// switched off for its CA or instance-wide, which still keeps the profile from deletion);
    /// <c>hiddenUsers</c>, the users in spaces where the caller does not hold <c>cert.view</c>,
    /// counted and not named; the counts <c>openRequests</c>, <c>enrollmentTokens</c> (usable
    /// enrollment credentials), <c>bulkReissueRuns</c>, <c>pastRequests</c> and
    /// <c>issuedCertificates</c>; and <c>deleteBlockedReason</c>, the sentence a delete would be
    /// refused with, or null when it can be deleted. OCSP issues nothing under a profile and is
    /// never a user.
    /// </para>
    /// <para>
    /// 404 for a profile that does not exist or whose CA is outside the spaces where the caller
    /// holds <c>cert.view</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The signing profile.</param>
    [HttpGet("{id}/usage")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(ModularCA.Shared.Models.ProfileUsage.ProfileUsageModel), 200)]
    public async Task<IActionResult> GetUsage(Guid id)
    {
        var profile = await service.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.IssuerId, Capabilities.CertView))
            return NotFound(new { message = "Profile not found" });
        var usage = await ProfileUsage.ForAsync(db, ProfileKind.Signing, id, CallerSees(),
            protocolOn: ProfileUsage.ProtocolOn(HttpContext.RequestServices.GetService(typeof(IFeatureFlagService)) as IFeatureFlagService));
        return usage == null ? NotFound(new { message = "Profile not found" }) : Ok(usage);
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
    /// Retrieves a single signing profile by its GUID, including allowed cert profile IDs
    /// and inheritance configuration. A profile outside the caller's space fence is
    /// not found.
    /// </summary>
    [HttpGet("{id}")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(SigningProfileDto), 200)]
    public async Task<IActionResult> GetById(Guid id)
    {
        var profile = await service.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.IssuerId, Capabilities.CertView))
            return NotFound(new { message = "Profile not found" });
        return Ok(profile);
    }

    /// <summary>
    /// Replaces the certificate profiles a signing profile may issue under.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body is a JSON array of certificate profile ids; an empty array removes every link, and
    /// repeated ids count once. Needs <c>ca.manage</c> on the profile's issuing CA and a step-up
    /// token for <c>update-signing-profile</c>, issued for this profile, in the
    /// <c>X-MFA-Token</c> header. An unbound profile applies instance-wide and is changed only by
    /// a holder of <c>ca.manage</c> at system scope (403 otherwise).
    /// </para>
    /// <para>
    /// 404 for a profile that does not exist or whose CA is outside the spaces where the caller
    /// holds <c>ca.manage</c>. The links are checked as on create: 400 for a newly listed
    /// certificate profile that does not exist or that the caller cannot see, and 400 with
    /// <c>MCA-CFG-019</c> for one the issuing CA may not issue under. Answers 204. The change is
    /// written to the audit log. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id}/allowed-cert-profiles")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.UpdateSigningProfile, "id")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> SetAllowedCertProfiles(Guid id, [FromBody] List<Guid> certProfileIds)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null)
            return Unauthorized();

        var current = await service.GetByIdAsync(id);
        if (current == null || !await InFenceAsync(current.IssuerId, Capabilities.CaManage))
            return NotFound(new { message = "Profile not found" });
        if (await UnboundRefusalAsync(currentUser.User.Id, current.IssuerId) is { } unbound)
            return unbound;
        certProfileIds ??= [];
        if (await CertProfileLinksErrorAsync(current.IssuerId, certProfileIds, current.AllowedCertProfileIds) is { } badLinks)
            return badLinks;

        await service.SetAllowedCertProfilesAsync(id, certProfileIds.Distinct().ToList());
        await audit.LogAsync(AuditActionType.SigningProfileUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "SigningProfile", id.ToString(), new { AllowedCertProfileIds = certProfileIds },
            HttpContext.Connection.RemoteIpAddress?.ToString());
        return NoContent();
    }

    /// <summary>
    /// Returns the list of allowed cert profile IDs for the specified signing profile. A profile
    /// outside the caller's space fence is not found.
    /// </summary>
    [HttpGet("{id}/allowed-cert-profiles")]
    [Authorize(Policy = "CaAuditor")]
    [ProducesResponseType(typeof(List<Guid>), 200)]
    public async Task<IActionResult> GetAllowedCertProfiles(Guid id)
    {
        var profile = await service.GetByIdAsync(id);
        if (profile == null || !await InFenceAsync(profile.IssuerId, Capabilities.CertView))
            return NotFound(new { message = "Profile not found" });
        var ids = await service.GetAllowedCertProfileIdsAsync(id);
        return Ok(ids);
    }
}
