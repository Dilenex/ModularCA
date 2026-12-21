using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Filters;
using ModularCA.API.Startup;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// What each protocol starts with on a CA created from now on: whether it is switched on, the
/// certificate profile it issues under, and the request profile that holds its requests to name
/// rules and approval. One set for the instance, and a space may keep its
/// own, which replaces the instance's for a CA created in that space. A CA that exists is not
/// changed here; its own configuration is under <c>/api/v1/admin/protocol-configs</c>.
/// <para>
/// The instance's defaults are a system administrator's. A space's are a system administrator's
/// or those of a holder of <c>ca.manage</c> in that space: the people who may create a CA there.
/// </para>
/// </summary>
[ApiController]
[Route("api/v1/admin/protocol-defaults")]
[Authorize]
[NodeRole(ProcessRole.Control)]
[AccessRule("Depends on the scope", "The instance's defaults need a system administrator; a space's, a system administrator or a holder of ca.manage space-wide in that space. 403 otherwise.")]
public class AdminProtocolDefaultsController(
    ModularCADbContext db,
    IAuditService audit,
    ICurrentUserService currentUser,
    IDistributedCache cache,
    ICaGroupAuthorizationService groupAuth) : ControllerBase
{
    /// <summary>The step-up target for the instance's defaults; a space's is the space id.</summary>
    public const string InstanceTarget = "instance";

    /// <summary>
    /// The defaults for a scope: the instance when <paramref name="spaceId"/> is absent, else
    /// that space. One entry per protocol with what a new CA would start with
    /// (<c>enabled</c>, <c>certProfileId</c>, <c>certProfileName</c>), where it comes from
    /// (<c>source</c>: <c>space</c>, <c>instance</c> or <c>builtIn</c>), the profile the deciding
    /// row itself names (<c>storedCertProfileId</c>, null when it leaves the choice to the
    /// built-in rule), whether the profile a new CA would get is the one the request profile
    /// designates rather than the built-in rule's (<c>certProfileFromRequestProfile</c>), the
    /// profile the row names when it can no longer be a default and the
    /// built-in one is used instead (<c>setAsideCertProfileName</c>; the row is not changed),
    /// whether the protocol issues under a profile at all
    /// (<c>takesProfile</c>), and the request profile a new CA's protocol holds its requests to
    /// (<c>requestProfileId</c>, <c>requestProfileName</c>; null for none, which takes any names
    /// without approval), with <c>setAsideRequestProfileName</c> when the row names one that is
    /// bound to a CA now and so cannot be a default. 403 for a caller who may not manage CAs in
    /// the scope; 404 for a space that does not exist.
    /// </summary>
    [HttpGet]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(ProtocolDefaultsScope), 200)]
    public async Task<IActionResult> Get([FromQuery] Guid? spaceId = null)
    {
        if (await RefuseAsync(spaceId) is { } refused) return refused;
        return Ok(await DescribeAsync(spaceId));
    }

    /// <summary>
    /// Sets what one protocol starts with on CAs created from now on, for the instance or for one
    /// space.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The body's <c>spaceId</c> names the space; left out, null or the all-zero id, the default is
    /// the instance's. The protocol is one of ACME, EST, SCEP, CMP, MSAE and OCSP, in any case
    /// (400 for another). CAs that exist are not changed. The answer is the scope's defaults, as
    /// <c>GET /api/v1/admin/protocol-defaults</c> gives them. The change is written to the audit
    /// log (<c>ProtocolConfigUpdated</c>).
    /// </para>
    /// <para>
    /// <c>enabled</c> left out keeps the switch as it stands: the scope's own value, or, for a
    /// scope with none yet, the one it inherits; an explicit <c>false</c> turns it off.
    /// <c>certProfileId</c> must be a leaf profile bound to no CA, not one the system keeps for
    /// its own certificates, and instance-wide or of the space itself (400 otherwise, with
    /// <c>MCA-CFG-025</c> for a profile the system keeps for its own certificates; a profile of
    /// another space is answered as not found). Null leaves the choice to the request profile's
    /// designated profile, else the built-in rule. <c>requestProfileId</c> must name a request
    /// profile bound to no CA (400, <c>MCA-CFG-039</c>, worded alike for one that does not exist
    /// and one bound to a CA); left out or null it is kept as <c>enabled</c> is, and the all-zero
    /// id sets none. Both profiles are ignored for OCSP.
    /// </para>
    /// <para>
    /// For ACME, EST, SCEP and CMP, a new default, or one whose certificate or request profile
    /// changes, that names both must pair them as the request profile allows (400,
    /// <c>MCA-CFG-022</c>, naming the allowed profiles a new CA of the scope could use); a default
    /// saved with its stored pair unchanged still saves. An unknown member in the body is refused
    /// with 400.
    /// </para>
    /// <para>
    /// The instance's defaults need a system administrator; a space's, a system administrator or a
    /// holder of <c>ca.manage</c> in that space (403 otherwise). 404 for a space that does not
    /// exist, told only to a caller who would be allowed there. Needs a step-up token for
    /// <c>update-protocol-config</c> issued for the space's id, or for <c>instance</c> (403 with
    /// <c>requiresStepUp</c> without one). Refused unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="protocol">The protocol: ACME, EST, SCEP, CMP, MSAE or OCSP.</param>
    /// <param name="request">The scope and the values to set.</param>
    /// <param name="mfaToken">The step-up token, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns>The scope's defaults after the change.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{protocol}")]
    [ProducesResponseType(typeof(ProtocolDefaultsScope), 200)]
    public async Task<IActionResult> Put(string protocol, [FromBody] ProtocolDefaultUpdateRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var spaceId = request.SpaceId == Guid.Empty ? null : request.SpaceId;
        if (await RefuseAsync(spaceId) is { } refused) return refused;
        if (ProtocolDefaults.Canonical(protocol) is not { } name)
            return BadRequest(new { error = $"'{protocol}' is not a protocol with a per-CA configuration. Use one of: {string.Join(", ", ProtocolDefaults.Protocols)}." });
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.UpdateProtocolConfig, TargetOf(spaceId)))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        CertProfileEntity? profile = null;
        if (request.CertProfileId is Guid certProfileId && ProtocolDefaults.TakesProfile(name))
        {
            profile = await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == certProfileId);
            // A profile of another space reads as missing, so its existence is not told.
            if (profile == null || (profile.SpaceId != null && profile.SpaceId != spaceId))
                return BadRequest(new { error = "Certificate profile not found." });
            if (await ProtocolDefaults.WhyNotDefaultAsync(db, profile, spaceId, HttpContext.RequestAborted) is string refusal)
                return ProtocolDefaults.MayBeDefault(profile, spaceId)
                    ? BadRequest(new { error = refusal, code = ModularCA.Shared.Errors.ErrorCodes.InfrastructureProfileAsDefault })
                    : BadRequest(new { error = refusal });
        }

        RequestProfileEntity? requestProfile = null;
        if (request.RequestProfileId is Guid requestProfileId && requestProfileId != Guid.Empty && ProtocolDefaults.TakesProfile(name))
        {
            requestProfile = await db.RequestProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == requestProfileId);
            // A bound profile reads as missing, so a profile of a CA the caller cannot see is not told.
            if (requestProfile == null || !ProtocolDefaults.MayBeRequestProfileDefault(requestProfile.CertificateAuthorityId))
                return BadRequest(new
                {
                    error = "Request profile not found among those a default can name. Choose an unbound request profile, or none.",
                    code = ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable,
                });
        }

        var row = await db.ProtocolDefaults.FirstOrDefaultAsync(d => d.SpaceId == spaceId && d.Protocol == name);
        // A new row starts from what the scope inherits for what the request leaves out.
        var inherited = row != null ? null
            : (await ProtocolDefaults.ResolveAsync(db, spaceId, cancellationToken: HttpContext.RequestAborted)).Single(d => d.Protocol == name);
        Guid? pairRequest = !ProtocolDefaults.TakesProfile(name) ? null
            : request.RequestProfileId is Guid chosen ? (chosen == Guid.Empty ? null : requestProfile!.Id)
            : row != null ? row.RequestProfileId : inherited!.RequestProfileId;

        // The request profile leads: a pair it does not allow is refused when the row is new or
        // either profile changes. A row stored before the rule saves unchanged.
        if (ProtocolDefaults.RequestProfileLeads(name)
            && (row == null || row.CertProfileId != profile?.Id || row.RequestProfileId != pairRequest)
            && profile?.Id is Guid pairCert && pairRequest is Guid leadingRequest)
        {
            // A new CA of this scope: the names shown are those it could use.
            var usable = await ModularCA.Core.Helpers.RequestProfileCertProfiles.UsableIdsAsync(db, Guid.Empty, spaceId, HttpContext.RequestAborted);
            var check = await ModularCA.Core.Helpers.RequestProfileCertProfiles.CheckAsync(db, leadingRequest, pairCert, usable, HttpContext.RequestAborted);
            if (!check.RequestProfileFound)
                return BadRequest(new
                {
                    error = "Request profile not found among those a default can name. Choose an unbound request profile, or none.",
                    code = ModularCA.Shared.Errors.ErrorCodes.ProtocolRequestProfileNotUsable,
                });
            if (check.Refusal is string notAllowed)
                return BadRequest(new
                {
                    error = $"{notAllowed} The {name} default was not saved: choose a certificate profile it allows, or the built-in choice, which follows the request profile, then save.",
                    code = ModularCA.Shared.Errors.ErrorCodes.RequestProfileRefused,
                });
        }

        if (row == null)
        {
            row = new ProtocolDefaultEntity { SpaceId = spaceId, Protocol = name, IsEnabled = request.Enabled ?? inherited!.Enabled };
            db.ProtocolDefaults.Add(row);
        }
        else if (request.Enabled is { } enabled)
            row.IsEnabled = enabled;
        row.CertProfileId = profile?.Id;
        row.RequestProfileId = pairRequest;
        row.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync();

        var requestProfileName = row.RequestProfileId == null ? null
            : requestProfile?.Name ?? await db.RequestProfiles.AsNoTracking().Where(p => p.Id == row.RequestProfileId).Select(p => p.Name).FirstOrDefaultAsync();
        await audit.LogAsync(AuditActionType.ProtocolConfigUpdated, currentUser.User?.Id, currentUser.User?.Username,
            "ProtocolDefault", $"{TargetOf(spaceId)}/{name}",
            new { Protocol = name, Scope = TargetOf(spaceId), DefaultForNewCas = true, row.IsEnabled, CertProfile = profile?.Name, RequestProfile = requestProfileName },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(await DescribeAsync(spaceId));
    }

    /// <summary>
    /// Removes a space's or the instance's own default for one protocol, so the one above it
    /// applies again.
    /// </summary>
    /// <remarks>
    /// <para>
    /// With <c>spaceId</c>, the space's own default is removed and the instance's applies to its
    /// new CAs; without it, the instance's is removed and the built-in rule applies (the protocol
    /// switched on, under the built-in choice of certificate profile). Removing a default that is not
    /// there changes nothing and is not audited; a removal is written to the audit log
    /// (<c>ProtocolConfigUpdated</c>). CAs that exist are not changed. The answer is the scope's
    /// defaults, as <c>GET /api/v1/admin/protocol-defaults</c> gives them.
    /// </para>
    /// <para>
    /// 400 for a protocol other than ACME, EST, SCEP, CMP, MSAE and OCSP, and for a
    /// <c>tenantId</c> query key. Who may call it, the 403 and 404 answers and the step-up token
    /// are as for setting a default. Refused unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="protocol">The protocol: ACME, EST, SCEP, CMP, MSAE or OCSP.</param>
    /// <param name="spaceId">The space whose own default is removed; absent for the instance's.</param>
    /// <param name="mfaToken">The step-up token for <c>update-protocol-config</c>, issued for the space's id or for <c>instance</c>, sent as the <c>X-MFA-Token</c> header.</param>
    /// <returns>The scope's defaults after the change.</returns>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{protocol}")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(ProtocolDefaultsScope), 200)]
    public async Task<IActionResult> Delete(string protocol, [FromQuery] Guid? spaceId = null,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        if (spaceId == Guid.Empty) spaceId = null;
        if (await RefuseAsync(spaceId) is { } refused) return refused;
        if (ProtocolDefaults.Canonical(protocol) is not { } name)
            return BadRequest(new { error = $"'{protocol}' is not a protocol with a per-CA configuration. Use one of: {string.Join(", ", ProtocolDefaults.Protocols)}." });
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.UpdateProtocolConfig, TargetOf(spaceId)))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var row = await db.ProtocolDefaults.FirstOrDefaultAsync(d => d.SpaceId == spaceId && d.Protocol == name);
        if (row != null)
        {
            db.ProtocolDefaults.Remove(row);
            await db.SaveChangesAsync();
            await audit.LogAsync(AuditActionType.ProtocolConfigUpdated, currentUser.User?.Id, currentUser.User?.Username,
                "ProtocolDefault", $"{TargetOf(spaceId)}/{name}",
                new { Protocol = name, Scope = TargetOf(spaceId), DefaultForNewCas = true, Removed = true },
                HttpContext.Connection.RemoteIpAddress?.ToString());
        }
        return Ok(await DescribeAsync(spaceId));
    }

    private static string TargetOf(Guid? spaceId) => spaceId?.ToString() ?? InstanceTarget;

    /// <summary>
    /// Null when the caller may read and set the defaults of the scope; otherwise the answer:
    /// 401 with no user, 403 without the right, and 404 for a space that does not exist, told
    /// only to a caller who would be allowed there.
    /// </summary>
    private async Task<IActionResult?> RefuseAsync(Guid? spaceId)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var userId = currentUser.User.Id;
        var allowed = await groupAuth.IsSystemAdminAsync(userId)
            || (spaceId != null && await groupAuth.HasScopeCapabilityAsync(userId, spaceId, Capabilities.CaManage));
        if (!allowed)
            return StatusCode(403, new { error = spaceId == null
                ? "Only a system administrator sets the instance's protocol defaults."
                : "Setting a space's protocol defaults needs the right to manage CAs in that space." });
        if (spaceId != null && !await db.Spaces.AsNoTracking().AnyAsync(s => s.Id == spaceId))
            return NotFound(new { error = "Space not found." });
        return null;
    }

    private async Task<object> DescribeAsync(Guid? spaceId)
    {
        var resolved = await ProtocolDefaults.ResolveAsync(db, spaceId, cancellationToken: HttpContext.RequestAborted);
        return new
        {
            spaceId,
            protocols = resolved.Select(d => new
            {
                protocol = d.Protocol,
                enabled = d.Enabled,
                certProfileId = ProtocolDefaults.TakesProfile(d.Protocol) ? d.CertProfileId : null,
                certProfileName = ProtocolDefaults.TakesProfile(d.Protocol) ? d.CertProfileName : null,
                storedCertProfileId = d.StoredCertProfileId,
                setAsideCertProfileName = d.SetAsideCertProfileName,
                source = d.Source,
                takesProfile = ProtocolDefaults.TakesProfile(d.Protocol),
                requestProfileId = d.RequestProfileId,
                requestProfileName = d.RequestProfileName,
                setAsideRequestProfileName = d.SetAsideRequestProfileName,
                certProfileFromRequestProfile = d.CertProfileFromRequestProfile,
            }),
        };
    }
}

/// <summary>
/// Request body for setting one protocol's default for new CAs. An unknown member, such as
/// <c>tenantId</c>, is refused with 400 rather than read as no space, which would write the
/// instance's default.
/// </summary>
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public class ProtocolDefaultUpdateRequest
{
    /// <summary>The space whose default this is; null or absent for the instance's.</summary>
    public Guid? SpaceId { get; set; }

    /// <summary>
    /// Whether the protocol is switched on for a new CA. A protocol that cannot run on the CA's
    /// key still starts off. Null or left out keeps the value in force for the scope; an explicit
    /// <c>false</c> turns it off.
    /// </summary>
    public bool? Enabled { get; set; }

    /// <summary>
    /// The certificate profile a new CA's protocol issues under; null leaves it to the request
    /// profile's default, else the built-in rule. For ACME, EST, SCEP and CMP it must be one the
    /// request profile allows. Ignored for OCSP.
    /// </summary>
    public Guid? CertProfileId { get; set; }

    /// <summary>
    /// The request profile a new CA's protocol holds its requests to: an unbound one. Null or left
    /// out keeps the value in force for the scope; the all-zero id sets none, so the protocol
    /// takes any names its clients ask for without approval. Ignored for OCSP.
    /// </summary>
    public Guid? RequestProfileId { get; set; }
}

/// <summary>The protocol defaults of one scope, the instance or a space: what each protocol starts with on a new CA.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SpaceId">The space; null for the instance's defaults.</param>
/// <param name="Protocols">One entry per protocol.</param>
public sealed record ProtocolDefaultsScope(Guid? SpaceId, IReadOnlyList<ProtocolDefaultsItem> Protocols);

/// <summary>What one protocol starts with on a new CA of the scope, and where that comes from.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Protocol">The protocol, upper case.</param>
/// <param name="Enabled">Whether the protocol is switched on for a new CA.</param>
/// <param name="CertProfileId">The certificate profile a new CA would issue under; null for a protocol that takes no profile, or when no leaf profile exists.</param>
/// <param name="CertProfileName">That profile's name; null with it.</param>
/// <param name="StoredCertProfileId">The profile the deciding row itself names; null when it leaves the choice to the built-in rule.</param>
/// <param name="SetAsideCertProfileName">The profile the row names when it can no longer be a default and the built-in one is used instead.</param>
/// <param name="Source"><c>space</c>, <c>instance</c> or <c>builtIn</c>: the row that decided.</param>
/// <param name="TakesProfile">Whether the protocol issues under a profile at all.</param>
/// <param name="RequestProfileId">The request profile a new CA's protocol holds its requests to; null for none.</param>
/// <param name="RequestProfileName">That request profile's name; null for none.</param>
/// <param name="SetAsideRequestProfileName">The request profile the row names when it is bound to a CA now and so cannot be a default.</param>
/// <param name="CertProfileFromRequestProfile">True when the profile a new CA would get is the one the request profile designates rather than the built-in rule's.</param>
public sealed record ProtocolDefaultsItem(
    string Protocol,
    bool Enabled,
    Guid? CertProfileId,
    string? CertProfileName,
    Guid? StoredCertProfileId,
    string? SetAsideCertProfileName,
    string Source,
    bool TakesProfile,
    Guid? RequestProfileId,
    string? RequestProfileName,
    string? SetAsideRequestProfileName,
    bool CertProfileFromRequestProfile);
