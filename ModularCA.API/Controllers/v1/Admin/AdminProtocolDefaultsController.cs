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
    public async Task<IActionResult> Get([FromQuery] Guid? spaceId = null)
    {
        if (await RefuseAsync(spaceId) is { } refused) return refused;
        return Ok(await DescribeAsync(spaceId));
    }

    /// <summary>
    /// Sets one protocol's default for a scope: the instance when the body names no space. The
    /// certificate profile must be a leaf profile bound to no CA, not one the application keeps
    /// for its own certificates, and instance-wide or of the space itself (400 otherwise; an
    /// infrastructure profile, <see cref="InfrastructureCertProfiles.WhyInfrastructureAsync"/>,
    /// with code <c>MCA-CFG-025</c>); null leaves the profile to the built-in rule. <c>enabled</c>
    /// left out keeps the switch as it stands: the scope's own row's value, or, for a scope with no
    /// row yet, the value it inherits (<see cref="Get"/>'s <c>enabled</c>); an explicit
    /// <c>false</c> turns it off. <c>requestProfileId</c> must name an unbound request profile
    /// (400, <c>MCA-CFG-039</c>, worded alike for one that does not exist and one bound to a CA);
    /// left out or null keeps it as <c>enabled</c> is kept, and the all-zero id sets none. It is
    /// ignored for OCSP. For ACME, EST, SCEP and CMP, a new row, or one whose certificate or
    /// request profile changes, that names both must pair them as the request profile allows (400,
    /// <c>MCA-CFG-022</c>, naming the allowed profiles a new CA of the scope could use), and its
    /// request profile must still exist (400, <c>MCA-CFG-039</c>); a row saved with its stored pair unchanged still saves, and a null
    /// certificate profile follows the request profile (<see cref="ProtocolDefaults.ResolveAsync"/>). Requires a step-up token for <c>update-protocol-config</c> whose
    /// target is the space id, or <c>instance</c>. Answers with the scope's defaults as
    /// <see cref="Get"/> does.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{protocol}")]
    public async Task<IActionResult> Put(string protocol, [FromBody] ProtocolDefaultUpdateRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var spaceId = request.SpaceId == Guid.Empty ? null : request.SpaceId;
        if (await RefuseAsync(spaceId) is { } refused) return refused;
        if (ProtocolDefaults.Canonical(protocol) is not { } name)
            return BadRequest(new { error = $"'{protocol}' is not a protocol with a per-CA configuration. Use one of: {string.Join(", ", ProtocolDefaults.Protocols)}." });
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.UpdateProtocolConfig, TargetOf(spaceId)))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
    /// Removes a space's own default for one protocol, so the instance's applies again; with no
    /// space, removes the instance's, so the built-in rule applies. Removing a row that is not
    /// there changes nothing. Requires the same step-up token as <see cref="Put"/>. Answers with
    /// the scope's defaults as <see cref="Get"/> does.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{protocol}")]
    [RefuseQueryKey("tenantId", "spaceId")]
    public async Task<IActionResult> Delete(string protocol, [FromQuery] Guid? spaceId = null,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        if (spaceId == Guid.Empty) spaceId = null;
        if (await RefuseAsync(spaceId) is { } refused) return refused;
        if (ProtocolDefaults.Canonical(protocol) is not { } name)
            return BadRequest(new { error = $"'{protocol}' is not a protocol with a per-CA configuration. Use one of: {string.Join(", ", ProtocolDefaults.Protocols)}." });
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.UpdateProtocolConfig, TargetOf(spaceId)))
            return StatusCode(403, new { error = "MFA re-verification required. Call /api/v1/auth/mfa/verify-stepup first.", requiresStepUp = true });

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
/// Request body for setting one protocol's default for new CAs. An unknown member, such as the
/// name the space key had before 0.4.0, is refused with 400, never read as no space, which would
/// write the instance's default.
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
