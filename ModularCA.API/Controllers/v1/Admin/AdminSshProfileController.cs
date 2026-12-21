using ModularCA.Shared.Authorization;
using ModularCA.Auth.Authorization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.Shared.Errors;
using ModularCA.Core.Services;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing SSH signing profiles, SSH certificate profiles, and SSH
/// request profiles. Cross-space fence: every handler that resolves a
/// profile by GUID first verifies the profile's owning CA is inside the caller's
/// space fence; otherwise the call collapses to 404 (no leak that
/// the row exists) and a failure audit row is emitted so SIEM can alert on probing. Reads need
/// <c>cert.revoke</c>, which signing an SSH key needs too; every change needs <c>ca.manage</c>.
/// </summary>
[ApiController]
[Route("api/v1/admin/ssh/profiles")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AdminSshProfileController(ModularCADbContext db, IAuditService audit, ICurrentUserService currentUser,
    ICaGroupAuthorizationService authService) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly IAuditService _audit = audit;
    private readonly ICurrentUserService _currentUser = currentUser;

    /// <summary>
    /// Null when the caller may move a row of scope <paramref name="from"/> (null for a
    /// system-wide row) to the CA of <paramref name="to"/>: 403 without ca.manage on that CA,
    /// 400 when it belongs to another scope (null equals null).
    /// </summary>
    private async Task<IActionResult?> RefuseRebindAsync((Guid CaId, Guid? SpaceId)? from, (Guid CaId, Guid? SpaceId) to)
    {
        if (_currentUser.User == null || !await authService.HasCaCapabilityAsync(_currentUser.User.Id, to.CaId, Capabilities.CaManage))
            return StatusCode(403, new { error = "You lack ca.manage on the target CA." });
        return from?.SpaceId == to.SpaceId
            ? null
            : BadRequest(new { error = "The target CA belongs to another scope than the profile." });
    }

    // ── Space-fence helpers ───────────────────────────────────────────

    /// <summary>
    /// Resolves the owning CA + space for an <paramref name="sshCaKeyId"/> and verifies
    /// the caller's space fence admits that space. Returns the
    /// (CaId, SpaceId) tuple on success, or null when the SSH CA key is missing, the
    /// linked CA is missing/deleted, or the request is outside the fence. The 404-collapse
    /// policy is enforced at the call site to avoid disclosing
    /// existence of cross-space resources.
    /// </summary>
    private async Task<(Guid CaId, Guid? SpaceId)?> ResolveAndFenceBySshCaKeyAsync(Guid sshCaKeyId)
    {
        var key = await _db.SshCaKeys.AsNoTracking()
            .FirstOrDefaultAsync(k => k.Id == sshCaKeyId);
        if (key == null)
            return null;

        return await ResolveAndFenceByCaIdAsync(key.CertificateAuthorityId);
    }

    /// <summary>
    /// Resolves the owning CA + space for a <paramref name="caId"/> and verifies the
    /// caller's space fence admits that space. Used by SSH request
    /// profile handlers, which carry a direct (optional) CA reference rather than going
    /// through an SSH CA key.
    /// </summary>
    private async Task<(Guid CaId, Guid? SpaceId)?> ResolveAndFenceByCaIdAsync(Guid caId)
    {
        var ca = await _db.CertificateAuthorities
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.Id == caId);
        if (ca == null || !Fence.Allows(ca.SpaceId))
            return null;
        return (ca.Id, ca.SpaceId);
    }

    /// <summary>True when the caller is a system admin (cross-space access permitted).</summary>
    private bool IsSystemAdmin => HttpContext.Items["IsSystemAdmin"] is true;

    /// <summary>
    /// The fence the current request may act within: cert.revoke for a read, ca.manage for a
    /// change, the capability each endpoint here demands; an empty one (nothing) when none was resolved.
    /// </summary>
    private SpaceFence Fence => SpaceFence.From(HttpContext,
        HttpMethods.IsGet(Request.Method) || HttpMethods.IsHead(Request.Method) ? Capabilities.CertRevoke : Capabilities.CaManage);

    /// <summary>
    /// Narrows <paramref name="rows"/>, already inside the caller's fence, to the console's scope,
    /// by the rule the console's SSH profile lists apply. It only ever removes rows.
    /// <list type="bullet">
    /// <item>A <paramref name="caId"/> view keeps the rows that name that CA and the rows that
    /// name no CA (unbound, or a catalog entry).</item>
    /// <item>A <paramref name="spaceId"/> view keeps the rows that name a CA of that space, and
    /// none that name no CA: SSH CAs and their profiles belong to the instance, not to a space,
    /// so a space holds none (the console shows a sentence saying so in place of the list).</item>
    /// <item>With both, a row must be in both views; with neither, every row is kept.</item>
    /// </list>
    /// </summary>
    /// <typeparam name="T">The row type.</typeparam>
    /// <param name="rows">The rows the fence admits.</param>
    /// <param name="caOf">The CA a row names: null for none, <see cref="Guid.Empty"/> for one that cannot be resolved (outside every view).</param>
    /// <param name="caId">The CA view, or null.</param>
    /// <param name="spaceId">The space view, or null.</param>
    private async Task<List<T>> InScopeViewAsync<T>(List<T> rows, Func<T, Guid?> caOf, Guid? caId, Guid? spaceId)
    {
        if (caId is Guid viewCa)
            rows = rows.Where(r => caOf(r) is not Guid rowCa || rowCa == viewCa).ToList();
        if (spaceId is Guid viewSpace)
        {
            // By the CA's current space; a deleted CA is not found, so its rows are in no space.
            var spaceCas = (await _db.CertificateAuthorities.AsNoTracking()
                .Where(c => c.SpaceId == viewSpace).Select(c => c.Id).ToListAsync()).ToHashSet();
            rows = rows.Where(r => caOf(r) is Guid rowCa && spaceCas.Contains(rowCa)).ToList();
        }
        return rows;
    }

    // ── SSH Signing Profiles ───────────────────────────────────────────

    /// <summary>
    /// Lists the SSH signing profiles the caller may see.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A caller who holds <c>cert.revoke</c> at system scope sees every profile, those bound to
    /// no SSH CA key included. Anyone else sees the profiles bound to a key of an SSH CA they hold
    /// <c>cert.revoke</c> on through the instance (SSH CAs belong to the instance, not to a
    /// space), and none bound to no key, so that no space can claim one later. The console's view
    /// narrows this and never widens it: a <c>caId</c> view keeps the profiles whose key belongs
    /// to that CA and those with no key; a <c>spaceId</c> view keeps none.
    /// </para>
    /// <para>
    /// Each profile has <c>id</c>, <c>name</c>, <c>description</c>, <c>sshCaKeyId</c>,
    /// <c>maxValidityHours</c>, <c>allowUserCerts</c>, <c>allowHostCerts</c>,
    /// <c>forceCommand</c>, <c>sourceAddressRestrictions</c> and <c>defaultExtensions</c> (each a
    /// JSON array written as a string) and <c>createdAt</c>.
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional CA view: the profiles of this CA's SSH keys, and the unbound ones.</param>
    /// <param name="spaceId">Optional space view: the profiles of the SSH CAs of this space. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet("signing")]
    [Authorize(Policy = "CaOperator")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<SshProfileSigningItem>), 200)]
    public async Task<IActionResult> GetSigningProfiles([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();

        if (Fence.InstanceWide)
        {
            var all = await _db.SshSigningProfiles.AsNoTracking()
                .OrderBy(p => p.Name)
                .Select(p => new
                {
                    p.Id, p.Name, p.Description, p.SshCaKeyId,
                    p.MaxValidityHours, p.AllowUserCerts, p.AllowHostCerts,
                    p.ForceCommand, p.SourceAddressRestrictions, p.DefaultExtensions,
                    p.CreatedAt
                })
                .ToListAsync();
            return Ok(await InSigningScopeViewAsync(all, p => p.SshCaKeyId, caId, spaceId));
        }

        if (Fence.IsEmpty)
            return Ok(Array.Empty<object>());
        var visibleCas = _db.CertificateAuthorities.AsNoTracking()
            .Where(Fence.Predicate<CertificateAuthorityEntity>(ca => ca.SpaceId));

        // SSH CAs are instance CAs, so instance scope is what admits them.
        var profiles = await (
            from p in _db.SshSigningProfiles.AsNoTracking()
            join k in _db.SshCaKeys.AsNoTracking() on p.SshCaKeyId equals k.Id
            join ca in visibleCas on k.CertificateAuthorityId equals ca.Id
            orderby p.Name
            select new
            {
                p.Id, p.Name, p.Description, p.SshCaKeyId,
                p.MaxValidityHours, p.AllowUserCerts, p.AllowHostCerts,
                p.ForceCommand, p.SourceAddressRestrictions, p.DefaultExtensions,
                p.CreatedAt
            }).ToListAsync();
        return Ok(await InSigningScopeViewAsync(profiles, p => p.SshCaKeyId, caId, spaceId));
    }

    /// <summary>
    /// <see cref="InScopeViewAsync"/> for SSH signing profiles, which name their CA through their
    /// SSH CA key: a profile with no key names no CA, and one whose key is not found names one
    /// that cannot be resolved, so it is outside every view rather than taken for unbound.
    /// </summary>
    /// <typeparam name="T">The row type.</typeparam>
    /// <param name="rows">The profiles the fence admits.</param>
    /// <param name="keyOf">A profile's SSH CA key id, or null.</param>
    /// <param name="caId">The CA view, or null.</param>
    /// <param name="spaceId">The space view, or null.</param>
    private async Task<List<T>> InSigningScopeViewAsync<T>(List<T> rows, Func<T, Guid?> keyOf, Guid? caId, Guid? spaceId)
    {
        if (caId == null && spaceId == null)
            return rows;
        var keyIds = rows.Select(keyOf).OfType<Guid>().Distinct().ToList();
        var keyCas = await _db.SshCaKeys.AsNoTracking()
            .Where(k => keyIds.Contains(k.Id))
            .Select(k => new { k.Id, k.CertificateAuthorityId })
            .ToDictionaryAsync(k => k.Id, k => k.CertificateAuthorityId);
        return await InScopeViewAsync(
            rows, r => keyOf(r) is Guid keyId ? (keyCas.TryGetValue(keyId, out var keyCa) ? keyCa : Guid.Empty) : null, caId, spaceId);
    }

    /// <summary>
    /// Retrieves a single SSH signing profile by its identifier. Enforces the
    /// space fence via the profile's bound SSH CA key; cross-space or missing-key
    /// requests collapse to 404 and emit a failure audit row.
    /// </summary>
    [HttpGet("signing/{id:guid}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(SshProfileSigningItem), 200)]
    public async Task<IActionResult> GetSigningProfile(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        var profile = await _db.SshSigningProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == id);
        if (profile == null) return NotFound();

        if (profile.SshCaKeyId is not Guid keyId || await ResolveAndFenceBySshCaKeyAsync(keyId) == null)
        {
            await EmitFenceDeniedAsync("SshSigningProfile", id, "GetSigningProfile");
            return NotFound();
        }

        return Ok(new
        {
            profile.Id, profile.Name, profile.Description, profile.SshCaKeyId,
            profile.MaxValidityHours, profile.AllowUserCerts, profile.AllowHostCerts,
            profile.ForceCommand, profile.SourceAddressRestrictions, profile.DefaultExtensions,
            profile.CreatedAt
        });
    }

    /// <summary>
    /// Creates an SSH signing profile bound to an SSH CA key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>name</c>, <c>sshCaKeyId</c> and optionally <c>description</c>,
    /// <c>maxValidityHours</c> (720 when left out), <c>allowUserCerts</c> (true),
    /// <c>allowHostCerts</c> (false), <c>forceCommand</c>, <c>sourceAddressRestrictions</c> and
    /// <c>defaultExtensions</c>. The last two are JSON arrays written as strings:
    /// <c>sourceAddressRestrictions</c> holds IPv4 or IPv6 addresses or CIDR networks, with no
    /// bits set after the prefix since OpenSSH refuses them (empty when left out), and
    /// <c>defaultExtensions</c> the extensions a certificate gets when its request asks for none
    /// (<c>["permit-pty"]</c> when left out). A profile's force command and source addresses are
    /// written into every user certificate signed under it.
    /// </para>
    /// <para>
    /// The answer is the new profile's <c>id</c>, <c>name</c> and <c>createdAt</c>; the creation
    /// is audited. Needs <c>ca.manage</c> on the key's CA (403 without it, and for a key that does
    /// not exist) and step-up for <c>create-ssh-profile</c>. 404 when the key's CA is outside the
    /// caller's reach (audited as a refused access); 400 for source addresses that are not a JSON
    /// array of valid entries. Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The new profile.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("signing")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.SshCaKey, "request.SshCaKeyId")]
    [RequireStepUp(StepUpOps.CreateSshProfile)]
    [ProducesResponseType(typeof(SshProfileCreatedResult), 200)]
    public async Task<IActionResult> CreateSigningProfile([FromBody] CreateSshSigningProfileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        var fence = await ResolveAndFenceBySshCaKeyAsync(request.SshCaKeyId);
        if (fence == null)
        {
            await EmitFenceDeniedAsync("SshSigningProfile", null, "CreateSigningProfile",
                new { request.Name, request.SshCaKeyId });
            return NotFound();
        }

        if (SshProfileFieldRules.ValidateSourceAddressRestrictions(request.SourceAddressRestrictions) is { } sourceError)
            return BadRequest(new { error = sourceError });

        var entity = new SshSigningProfileEntity
        {
            Name = request.Name,
            Description = request.Description,
            SshCaKeyId = request.SshCaKeyId,
            MaxValidityHours = request.MaxValidityHours ?? 720,
            AllowUserCerts = request.AllowUserCerts ?? true,
            AllowHostCerts = request.AllowHostCerts ?? false,
            ForceCommand = request.ForceCommand,
            SourceAddressRestrictions = request.SourceAddressRestrictions ?? "[]",
            DefaultExtensions = request.DefaultExtensions ?? "[\"permit-pty\"]",
        };

        _db.SshSigningProfiles.Add(entity);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SshSigningProfileCreated, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshSigningProfile", entity.Id.ToString(),
            new { entity.Name, entity.SshCaKeyId, entity.MaxValidityHours, entity.AllowUserCerts, entity.AllowHostCerts },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: fence.Value.CaId,
            spaceId: fence.Value.SpaceId);

        return Ok(new { entity.Id, entity.Name, entity.CreatedAt });
    }

    /// <summary>
    /// Updates an SSH signing profile, or moves it to another SSH CA key.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send only the fields to change, as for creating one; a field left out keeps its value.
    /// <c>sourceAddressRestrictions</c>, when sent, must be a JSON array, written as a string, of
    /// IPv4 or IPv6 addresses or CIDR networks with no bits set after the prefix (400 otherwise).
    /// A changed <c>sshCaKeyId</c> moves the profile: the caller needs <c>ca.manage</c> on the new
    /// key's CA (403), and that CA must be in the same scope as the profile's current one (400).
    /// </para>
    /// <para>
    /// The answer is the profile's <c>id</c> and <c>name</c>; the change is audited. Needs step-up
    /// for <c>update-ssh-profile</c> on this profile. 404 when the profile does not exist, is
    /// bound to no key, or its key or the new key is outside the caller's reach (the refusal is
    /// audited). Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The profile.</param>
    /// <param name="request">The fields to change.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("signing/{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.UpdateSshProfile, "id")]
    [ProducesResponseType(typeof(SshProfileUpdatedResult), 200)]
    public async Task<IActionResult> UpdateSigningProfile(Guid id, [FromBody] UpdateSshSigningProfileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        var entity = await _db.SshSigningProfiles.FindAsync(id);
        if (entity == null) return NotFound();

        // Fence on the profile's existing CA key binding.
        (Guid CaId, Guid? SpaceId)? fence = entity.SshCaKeyId is Guid existingKeyId
            ? await ResolveAndFenceBySshCaKeyAsync(existingKeyId)
            : null;
        if (fence == null)
        {
            await EmitFenceDeniedAsync("SshSigningProfile", id, "UpdateSigningProfile");
            return NotFound();
        }

        // If the caller is rebinding to a new CA key, fence the new target too.
        if (request.SshCaKeyId.HasValue && request.SshCaKeyId.Value != entity.SshCaKeyId)
        {
            var newFence = await ResolveAndFenceBySshCaKeyAsync(request.SshCaKeyId.Value);
            if (newFence == null)
            {
                await EmitFenceDeniedAsync("SshSigningProfile", id, "UpdateSigningProfile.Rebind",
                    new { TargetSshCaKeyId = request.SshCaKeyId.Value });
                return NotFound();
            }
            if (await RefuseRebindAsync(fence, newFence.Value) is { } refused)
                return refused;
            fence = newFence;
        }

        if (SshProfileFieldRules.ValidateSourceAddressRestrictions(request.SourceAddressRestrictions) is { } sourceError)
            return BadRequest(new { error = sourceError });

        if (request.Name != null) entity.Name = request.Name;
        if (request.Description != null) entity.Description = request.Description;
        if (request.SshCaKeyId.HasValue) entity.SshCaKeyId = request.SshCaKeyId.Value;
        if (request.MaxValidityHours.HasValue) entity.MaxValidityHours = request.MaxValidityHours.Value;
        if (request.AllowUserCerts.HasValue) entity.AllowUserCerts = request.AllowUserCerts.Value;
        if (request.AllowHostCerts.HasValue) entity.AllowHostCerts = request.AllowHostCerts.Value;
        if (request.ForceCommand != null) entity.ForceCommand = request.ForceCommand;
        if (request.SourceAddressRestrictions != null) entity.SourceAddressRestrictions = request.SourceAddressRestrictions;
        if (request.DefaultExtensions != null) entity.DefaultExtensions = request.DefaultExtensions;

        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SshSigningProfileUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshSigningProfile", id.ToString(),
            new { entity.Name, entity.SshCaKeyId, entity.MaxValidityHours },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: fence.Value.CaId,
            spaceId: fence.Value.SpaceId);

        return Ok(new { entity.Id, entity.Name });
    }

    /// <summary>
    /// Deletes an SSH signing profile that no SSH request profile names.
    /// </summary>
    /// <remarks>
    /// Needs step-up for <c>delete-ssh-profile</c> on this profile. The deletion is audited. 409
    /// <c>MCA-RES-020</c> while an SSH request profile lists it among its allowed signing
    /// profiles, naming them (those the caller may not see are counted, not named; see
    /// <c>usage</c>); 404 when the profile does not exist, is bound to no key, or its key is
    /// outside the caller's reach (the refusal is audited). Refused with 503 unless the instance
    /// is in full mode.
    /// </remarks>
    /// <param name="id">The profile.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("signing/{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.DeleteSshProfile, "id")]
    [ProducesResponseType(typeof(SshMessageResult), 200)]
    public async Task<IActionResult> DeleteSigningProfile(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        var entity = await _db.SshSigningProfiles.FindAsync(id);
        if (entity == null) return NotFound();

        (Guid CaId, Guid? SpaceId)? fence = entity.SshCaKeyId is Guid keyId
            ? await ResolveAndFenceBySshCaKeyAsync(keyId)
            : null;
        if (fence == null)
        {
            await EmitFenceDeniedAsync("SshSigningProfile", id, "DeleteSigningProfile");
            return NotFound();
        }

        var deletedName = entity.Name;
        await ProfileUsage.DeleteAsync(_db, ProfileKind.SshSigning, id, async () =>
        {
            _db.SshSigningProfiles.Remove(entity);
            await _db.SaveChangesAsync();
        }, CallerSees, ErrorCodes.ProfileInUse);

        await _audit.LogAsync(AuditActionType.SshSigningProfileDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshSigningProfile", id.ToString(),
            new { Name = deletedName },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: fence.Value.CaId,
            spaceId: fence.Value.SpaceId);

        return Ok(new { message = "SSH signing profile deleted" });
    }

    // ── SSH Cert Profiles ──────────────────────────────────────────────

    /// <summary>
    /// Lists the SSH certificate profiles.
    /// </summary>
    /// <remarks>
    /// <para>
    /// SSH certificate profiles are one catalog for the whole instance and name no CA, so every
    /// caller sees the same list; only a system administrator changes it. A <c>caId</c> view keeps
    /// every profile; a <c>spaceId</c> view keeps none, since a space holds no SSH CA.
    /// </para>
    /// <para>
    /// Each profile has <c>id</c>, <c>name</c>, <c>description</c>,
    /// <c>allowedPrincipalPatterns</c>, <c>allowedExtensions</c> and <c>requiredExtensions</c>
    /// (each a JSON array written as a string), <c>maxPrincipals</c>, <c>maxValidityHours</c>,
    /// <c>certificateType</c> (<c>user</c>, <c>host</c>, or null when it serves either) and
    /// <c>createdAt</c>.
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional CA view: every profile, as none names a CA.</param>
    /// <param name="spaceId">Optional space view: none. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet("cert")]
    [Authorize(Policy = "CaOperator")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<SshProfileCertItem>), 200)]
    public async Task<IActionResult> GetCertProfiles([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();
        var profiles = await _db.SshCertProfiles.AsNoTracking()
            .OrderBy(p => p.Name)
            .Select(p => new
            {
                p.Id, p.Name, p.Description,
                p.AllowedPrincipalPatterns, p.MaxPrincipals,
                p.AllowedExtensions, p.RequiredExtensions,
                p.MaxValidityHours, p.CertificateType, p.CreatedAt
            })
            .ToListAsync();
        return Ok(await InScopeViewAsync(profiles, _ => null, caId, spaceId));
    }

    /// <summary>
    /// Retrieves a single SSH certificate profile by its identifier. Cert
    /// profiles are a system-wide catalog (no per-space binding in the schema), so reads
    /// are permitted to any authenticated <c>CaOperator</c>; mutations are gated to
    /// system admins on the corresponding write endpoints. The profile carries its
    /// <c>certificateType</c>: <c>user</c>, <c>host</c>, or null for either.
    /// </summary>
    [HttpGet("cert/{id:guid}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(SshProfileCertItem), 200)]
    public async Task<IActionResult> GetCertProfile(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        var profile = await _db.SshCertProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == id);
        if (profile == null) return NotFound();
        return Ok(new
        {
            profile.Id, profile.Name, profile.Description,
            profile.AllowedPrincipalPatterns, profile.MaxPrincipals,
            profile.AllowedExtensions, profile.RequiredExtensions,
            profile.MaxValidityHours, profile.CertificateType, profile.CreatedAt
        });
    }

    /// <summary>
    /// Creates an SSH certificate profile in the instance-wide catalog.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>name</c> and optionally <c>description</c>, <c>allowedPrincipalPatterns</c>
    /// (regular expressions, .NET syntax, a principal must match one of; empty when left out, which
    /// allows any), <c>maxPrincipals</c> (10), <c>allowedExtensions</c> (<c>permit-pty</c>,
    /// <c>permit-port-forwarding</c>, <c>permit-agent-forwarding</c>,
    /// <c>permit-X11-forwarding</c> and <c>permit-user-rc</c> when left out; an empty list allows
    /// any), <c>requiredExtensions</c> (added to every user certificate; empty),
    /// <c>maxValidityHours</c> (720) and <c>certificateType</c>: <c>user</c>, <c>host</c> or
    /// <c>either</c> (the default). The patterns and extension lists are JSON arrays written as
    /// strings.
    /// </para>
    /// <para>
    /// The answer is the new profile's <c>id</c>, <c>name</c> and <c>createdAt</c>; the creation
    /// is audited. Only a system administrator may create one: anyone else gets 404, and the
    /// attempt is audited. Needs <c>ca.manage</c> on some CA and step-up for
    /// <c>create-ssh-profile</c>. 400 for a pattern list that is not a JSON array of expressions
    /// that compile, or another <c>certificateType</c>. Refused with 503 unless the instance is in
    /// full mode.
    /// </para>
    /// </remarks>
    /// <param name="request">The new profile.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("cert")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    [RequireStepUp(StepUpOps.CreateSshProfile)]
    [ProducesResponseType(typeof(SshProfileCreatedResult), 200)]
    public async Task<IActionResult> CreateCertProfile([FromBody] CreateSshCertProfileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        if (!IsSystemAdmin)
        {
            await EmitFenceDeniedAsync("SshCertProfile", null, "CreateCertProfile",
                new { request.Name });
            return NotFound();
        }

        if (SshProfileFieldRules.ValidateAllowedPrincipalPatterns(request.AllowedPrincipalPatterns) is { } patternError)
            return BadRequest(new { error = patternError });
        if (SshProfileCertificateType.Error(request.CertificateType) is { } typeError)
            return BadRequest(new { error = typeError });

        var entity = new SshCertProfileEntity
        {
            Name = request.Name,
            Description = request.Description,
            AllowedPrincipalPatterns = request.AllowedPrincipalPatterns ?? "[]",
            MaxPrincipals = request.MaxPrincipals ?? 10,
            AllowedExtensions = request.AllowedExtensions ?? "[\"permit-pty\",\"permit-port-forwarding\",\"permit-agent-forwarding\",\"permit-X11-forwarding\",\"permit-user-rc\"]",
            RequiredExtensions = request.RequiredExtensions ?? "[]",
            MaxValidityHours = request.MaxValidityHours ?? 720,
            CertificateType = SshProfileCertificateType.Stored(request.CertificateType),
        };

        _db.SshCertProfiles.Add(entity);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SshCertProfileCreated, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshCertProfile", entity.Id.ToString(),
            new { entity.Name, entity.MaxPrincipals, entity.MaxValidityHours, entity.CertificateType },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { entity.Id, entity.Name, entity.CreatedAt });
    }

    /// <summary>
    /// Updates an SSH certificate profile.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send only the fields to change, as for creating one; a field left out keeps its value.
    /// <c>allowedPrincipalPatterns</c>, when sent, must be a JSON array, written as a string, of
    /// .NET regular expressions that compile (400 otherwise). <c>certificateType</c>, when sent,
    /// is <c>user</c>, <c>host</c>, or <c>either</c> to serve both; anything else is 400.
    /// </para>
    /// <para>
    /// The answer is the profile's <c>id</c> and <c>name</c>; the change is audited and applies to
    /// every certificate signed under the profile from then on. Only a system administrator may
    /// change one: anyone else gets 404, and the attempt is audited. Needs step-up for
    /// <c>update-ssh-profile</c> on this profile. 404 also when the profile does not exist.
    /// Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The profile.</param>
    /// <param name="request">The fields to change.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("cert/{id:guid}")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    [RequireStepUp(StepUpOps.UpdateSshProfile, "id")]
    [ProducesResponseType(typeof(SshProfileUpdatedResult), 200)]
    public async Task<IActionResult> UpdateCertProfile(Guid id, [FromBody] UpdateSshCertProfileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        if (!IsSystemAdmin)
        {
            await EmitFenceDeniedAsync("SshCertProfile", id, "UpdateCertProfile");
            return NotFound();
        }

        var entity = await _db.SshCertProfiles.FindAsync(id);
        if (entity == null) return NotFound();

        if (SshProfileFieldRules.ValidateAllowedPrincipalPatterns(request.AllowedPrincipalPatterns) is { } patternError)
            return BadRequest(new { error = patternError });
        if (SshProfileCertificateType.Error(request.CertificateType) is { } typeError)
            return BadRequest(new { error = typeError });

        if (request.Name != null) entity.Name = request.Name;
        if (request.Description != null) entity.Description = request.Description;
        if (request.AllowedPrincipalPatterns != null) entity.AllowedPrincipalPatterns = request.AllowedPrincipalPatterns;
        if (request.MaxPrincipals.HasValue) entity.MaxPrincipals = request.MaxPrincipals.Value;
        if (request.AllowedExtensions != null) entity.AllowedExtensions = request.AllowedExtensions;
        if (request.RequiredExtensions != null) entity.RequiredExtensions = request.RequiredExtensions;
        if (request.MaxValidityHours.HasValue) entity.MaxValidityHours = request.MaxValidityHours.Value;
        if (request.CertificateType != null) entity.CertificateType = SshProfileCertificateType.Stored(request.CertificateType);

        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SshCertProfileUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshCertProfile", id.ToString(),
            new { entity.Name, entity.MaxPrincipals, entity.MaxValidityHours, entity.CertificateType },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { entity.Id, entity.Name });
    }

    /// <summary>
    /// Deletes an SSH certificate profile that no SSH request profile names.
    /// </summary>
    /// <remarks>
    /// Only a system administrator may delete one: anyone else gets 404, and the attempt is
    /// audited. Needs step-up for <c>delete-ssh-profile</c> on this profile. The deletion is
    /// audited. 409 <c>MCA-RES-020</c> while an SSH request profile lists it among its allowed
    /// certificate profiles, naming them (those the caller may not see are counted, not named;
    /// see <c>usage</c>); 404 when the profile does not exist. Refused with 503 unless the
    /// instance is in full mode.
    /// </remarks>
    /// <param name="id">The profile.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("cert/{id:guid}")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.AnyCa)]
    [RequireStepUp(StepUpOps.DeleteSshProfile, "id")]
    [ProducesResponseType(typeof(SshMessageResult), 200)]
    public async Task<IActionResult> DeleteCertProfile(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();

        if (!IsSystemAdmin)
        {
            await EmitFenceDeniedAsync("SshCertProfile", id, "DeleteCertProfile");
            return NotFound();
        }

        var entity = await _db.SshCertProfiles.FindAsync(id);
        if (entity == null) return NotFound();
        var deletedName = entity.Name;
        await ProfileUsage.DeleteAsync(_db, ProfileKind.SshCertificate, id, async () =>
        {
            _db.SshCertProfiles.Remove(entity);
            await _db.SaveChangesAsync();
        }, CallerSees, ErrorCodes.ProfileInUse);

        await _audit.LogAsync(AuditActionType.SshCertProfileDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshCertProfile", id.ToString(),
            new { Name = deletedName },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "SSH cert profile deleted" });
    }

    // ── SSH Request Profiles ───────────────────────────────────────────

    /// <summary>
    /// Lists the SSH request profiles the caller may see.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A caller who holds <c>cert.revoke</c> at system scope sees every profile, those bound to
    /// no CA included. Anyone else sees the profiles bound to a CA they hold <c>cert.revoke</c>
    /// on, and none bound to no CA. The console's view narrows this and never widens it: a
    /// <c>caId</c> view keeps the profiles bound to that CA and those bound to none; a
    /// <c>spaceId</c> view keeps none, since a space holds no SSH CA.
    /// </para>
    /// <para>
    /// Each profile has <c>id</c>, <c>name</c>, <c>description</c>,
    /// <c>allowedSshSigningProfileIds</c> and <c>allowedSshCertProfileIds</c> (each a JSON array
    /// of ids written as a string; empty allows any), <c>requireApproval</c>,
    /// <c>maxValidityHours</c>, <c>certificateAuthorityId</c>, <c>certificateType</c>
    /// (<c>user</c>, <c>host</c>, or null when it serves either) and <c>createdAt</c>.
    /// </para>
    /// </remarks>
    /// <param name="caId">Optional CA view: the profiles bound to this CA, and the unbound ones.</param>
    /// <param name="spaceId">Optional space view: the profiles bound to an SSH CA of this space. A <c>tenantId</c> parameter is refused (400).</param>
    [HttpGet("request")]
    [Authorize(Policy = "CaOperator")]
    [RefuseQueryKey("tenantId", "spaceId")]
    [ProducesResponseType(typeof(List<SshProfileRequestItem>), 200)]
    public async Task<IActionResult> GetRequestProfiles([FromQuery] Guid? caId = null, [FromQuery] Guid? spaceId = null)
    {
        await _currentUser.EnsureLoadedAsync();

        if (Fence.InstanceWide)
        {
            var all = await _db.SshRequestProfiles.AsNoTracking()
                .OrderBy(p => p.Name)
                .Select(p => new
                {
                    p.Id, p.Name, p.Description,
                    p.AllowedSshSigningProfileIds, p.AllowedSshCertProfileIds,
                    p.RequireApproval, p.MaxValidityHours,
                    p.CertificateAuthorityId, p.CertificateType, p.CreatedAt
                })
                .ToListAsync();
            return Ok(await InScopeViewAsync(all, p => p.CertificateAuthorityId, caId, spaceId));
        }

        if (Fence.IsEmpty)
            return Ok(Array.Empty<object>());
        var visibleCas = _db.CertificateAuthorities.AsNoTracking()
            .Where(Fence.Predicate<CertificateAuthorityEntity>(ca => ca.SpaceId));

        var profiles = await (
            from p in _db.SshRequestProfiles.AsNoTracking()
            join ca in visibleCas on p.CertificateAuthorityId equals ca.Id
            where p.CertificateAuthorityId != null
            orderby p.Name
            select new
            {
                p.Id, p.Name, p.Description,
                p.AllowedSshSigningProfileIds, p.AllowedSshCertProfileIds,
                p.RequireApproval, p.MaxValidityHours,
                p.CertificateAuthorityId, p.CertificateType, p.CreatedAt
            }).ToListAsync();
        return Ok(await InScopeViewAsync(profiles, p => p.CertificateAuthorityId, caId, spaceId));
    }

    /// <summary>
    /// Retrieves a single SSH request profile by its identifier. Enforces the
    /// space fence on the profile's <c>CertificateAuthorityId</c>; profiles with null CA
    /// scope are visible only to system admins. Cross-space or null-scope-non-admin
    /// requests collapse to 404 and emit a failure audit row. The profile carries its
    /// <c>certificateType</c>: <c>user</c>, <c>host</c>, or null for either.
    /// </summary>
    [HttpGet("request/{id:guid}")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(SshProfileRequestItem), 200)]
    public async Task<IActionResult> GetRequestProfile(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        var profile = await _db.SshRequestProfiles.AsNoTracking()
            .FirstOrDefaultAsync(p => p.Id == id);
        if (profile == null) return NotFound();

        if (!await IsRequestProfileAccessibleAsync(profile.CertificateAuthorityId))
        {
            await EmitFenceDeniedAsync("SshRequestProfile", id, "GetRequestProfile");
            return NotFound();
        }

        return Ok(new
        {
            profile.Id, profile.Name, profile.Description,
            profile.AllowedSshSigningProfileIds, profile.AllowedSshCertProfileIds,
            profile.RequireApproval, profile.MaxValidityHours,
            profile.CertificateAuthorityId, profile.CertificateType, profile.CreatedAt
        });
    }

    /// <summary>
    /// Creates a new SSH request profile.
    /// </summary>
    /// <remarks>
    /// Needs <c>ca.manage</c> on the CA named by <c>certificateAuthorityId</c>, or at system scope
    /// for a profile bound to no CA, which applies to every SSH CA, and step-up for
    /// <c>create-ssh-profile</c>: 403 without the capability, and for a CA that does not exist.
    /// 404 when the CA is outside the caller's reach, which is audited as a refused access. <c>certificateType</c> is <c>user</c>, <c>host</c> or
    /// <c>either</c>; omitted, either. Anything else is 400. The answer is the new profile's
    /// <c>id</c>, <c>name</c> and <c>createdAt</c>; the creation is audited. Refused with 503
    /// unless the instance is in full mode.
    /// </remarks>
    /// <param name="request">The new profile.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("request")]
    [Authorize]
    [RequireCaCapability(Capabilities.CaManage, CaTarget.Ca, "request.CertificateAuthorityId")]
    [RequireStepUp(StepUpOps.CreateSshProfile)]
    [ProducesResponseType(typeof(SshProfileCreatedResult), 200)]
    public async Task<IActionResult> CreateRequestProfile([FromBody] CreateSshRequestProfileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        if (SshProfileCertificateType.Error(request.CertificateType) is { } typeError)
            return BadRequest(new { error = typeError });

        (Guid CaId, Guid? SpaceId)? fence = null;
        if (request.CertificateAuthorityId.HasValue)
        {
            fence = await ResolveAndFenceByCaIdAsync(request.CertificateAuthorityId.Value);
            if (fence == null)
            {
                await EmitFenceDeniedAsync("SshRequestProfile", null, "CreateRequestProfile",
                    new { request.Name, request.CertificateAuthorityId });
                return NotFound();
            }
        }
        else if (!Fence.InstanceWide)
        {
            await EmitFenceDeniedAsync("SshRequestProfile", null, "CreateRequestProfile.NullCa",
                new { request.Name });
            return NotFound();
        }

        var entity = new SshRequestProfileEntity
        {
            Name = request.Name,
            Description = request.Description,
            AllowedSshSigningProfileIds = request.AllowedSshSigningProfileIds ?? "[]",
            AllowedSshCertProfileIds = request.AllowedSshCertProfileIds ?? "[]",
            RequireApproval = request.RequireApproval ?? false,
            MaxValidityHours = request.MaxValidityHours ?? 720,
            CertificateAuthorityId = request.CertificateAuthorityId,
            CertificateType = SshProfileCertificateType.Stored(request.CertificateType),
        };

        _db.SshRequestProfiles.Add(entity);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SshRequestProfileCreated, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshRequestProfile", entity.Id.ToString(),
            new { entity.Name, entity.RequireApproval, entity.MaxValidityHours, entity.CertificateAuthorityId, entity.CertificateType },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: fence?.CaId,
            spaceId: fence?.SpaceId);

        return Ok(new { entity.Id, entity.Name, entity.CreatedAt });
    }

    /// <summary>
    /// Updates an SSH request profile, or binds it to another CA.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send only the fields to change: <c>name</c>, <c>description</c>,
    /// <c>allowedSshSigningProfileIds</c> and <c>allowedSshCertProfileIds</c> (JSON arrays of
    /// ids written as strings), <c>requireApproval</c>, <c>maxValidityHours</c>,
    /// <c>certificateAuthorityId</c> and <c>certificateType</c> (<c>user</c>, <c>host</c>, or
    /// <c>either</c> to serve both; anything else is 400). A field left out keeps its value; a
    /// profile cannot be unbound from its CA here. A changed <c>certificateAuthorityId</c> moves
    /// the profile: the caller needs <c>ca.manage</c> on the new CA (403), and it must be in the
    /// same scope as the profile's current CA (400; a profile bound to no CA can be bound only to
    /// a CA of no space).
    /// </para>
    /// <para>
    /// The answer is the profile's <c>id</c> and <c>name</c>; the change is audited. Needs
    /// step-up for <c>update-ssh-profile</c> on this profile. 404 when the profile does not exist,
    /// is bound to a CA outside the caller's reach, is bound to no CA and the caller lacks
    /// <c>ca.manage</c> at system scope, or the new CA is outside the caller's reach (the
    /// refusal is audited). Refused with 503 unless the instance is in full mode.
    /// </para>
    /// </remarks>
    /// <param name="id">The profile.</param>
    /// <param name="request">The fields to change.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("request/{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.UpdateSshProfile, "id")]
    [ProducesResponseType(typeof(SshProfileUpdatedResult), 200)]
    public async Task<IActionResult> UpdateRequestProfile(Guid id, [FromBody] UpdateSshRequestProfileRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        var entity = await _db.SshRequestProfiles.FindAsync(id);
        if (entity == null) return NotFound();

        if (!await IsRequestProfileAccessibleAsync(entity.CertificateAuthorityId))
        {
            await EmitFenceDeniedAsync("SshRequestProfile", id, "UpdateRequestProfile");
            return NotFound();
        }

        if (SshProfileCertificateType.Error(request.CertificateType) is { } typeError)
            return BadRequest(new { error = typeError });

        // Capture an audit anchor for the existing CA (may be null for system-wide rows).
        (Guid CaId, Guid? SpaceId)? fence = entity.CertificateAuthorityId.HasValue
            ? await ResolveAndFenceByCaIdAsync(entity.CertificateAuthorityId.Value)
            : null;

        // If the caller is rebinding the profile, fence the new target as well.
        if (request.CertificateAuthorityId.HasValue && request.CertificateAuthorityId != entity.CertificateAuthorityId)
        {
            var newFence = await ResolveAndFenceByCaIdAsync(request.CertificateAuthorityId.Value);
            if (newFence == null)
            {
                await EmitFenceDeniedAsync("SshRequestProfile", id, "UpdateRequestProfile.Rebind",
                    new { TargetCertificateAuthorityId = request.CertificateAuthorityId.Value });
                return NotFound();
            }
            if (await RefuseRebindAsync(fence, newFence.Value) is { } refused)
                return refused;
            fence = newFence;
        }

        if (request.Name != null) entity.Name = request.Name;
        if (request.Description != null) entity.Description = request.Description;
        if (request.AllowedSshSigningProfileIds != null) entity.AllowedSshSigningProfileIds = request.AllowedSshSigningProfileIds;
        if (request.AllowedSshCertProfileIds != null) entity.AllowedSshCertProfileIds = request.AllowedSshCertProfileIds;
        if (request.RequireApproval.HasValue) entity.RequireApproval = request.RequireApproval.Value;
        if (request.MaxValidityHours.HasValue) entity.MaxValidityHours = request.MaxValidityHours.Value;
        if (request.CertificateAuthorityId.HasValue) entity.CertificateAuthorityId = request.CertificateAuthorityId.Value;
        if (request.CertificateType != null) entity.CertificateType = SshProfileCertificateType.Stored(request.CertificateType);

        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.SshRequestProfileUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshRequestProfile", id.ToString(),
            new { entity.Name, entity.RequireApproval, entity.MaxValidityHours, entity.CertificateAuthorityId, entity.CertificateType },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: fence?.CaId,
            spaceId: fence?.SpaceId);

        return Ok(new { entity.Id, entity.Name });
    }

    /// <summary>
    /// Deletes an SSH request profile.
    /// </summary>
    /// <remarks>
    /// Nothing else names an SSH request profile, so nothing keeps one from deletion. Needs
    /// step-up for <c>delete-ssh-profile</c> on this profile. The deletion is audited. 404 when
    /// the profile does not exist, is bound to a CA outside the caller's reach, or is bound to no
    /// CA and the caller lacks <c>ca.manage</c> at system scope (the refusal is audited).
    /// Refused with 503 unless the instance is in full mode.
    /// </remarks>
    /// <param name="id">The profile.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("request/{id:guid}")]
    [Authorize(Policy = "CaAdmin")]
    [RequireStepUp(StepUpOps.DeleteSshProfile, "id")]
    [ProducesResponseType(typeof(SshMessageResult), 200)]
    public async Task<IActionResult> DeleteRequestProfile(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        var entity = await _db.SshRequestProfiles.FindAsync(id);
        if (entity == null) return NotFound();

        if (!await IsRequestProfileAccessibleAsync(entity.CertificateAuthorityId))
        {
            await EmitFenceDeniedAsync("SshRequestProfile", id, "DeleteRequestProfile");
            return NotFound();
        }

        (Guid CaId, Guid? SpaceId)? fence = entity.CertificateAuthorityId.HasValue
            ? await ResolveAndFenceByCaIdAsync(entity.CertificateAuthorityId.Value)
            : null;

        var deletedName = entity.Name;
        await ProfileUsage.DeleteAsync(_db, ProfileKind.SshRequest, id, async () =>
        {
            _db.SshRequestProfiles.Remove(entity);
            await _db.SaveChangesAsync();
        }, CallerSees, ErrorCodes.ProfileInUse);

        await _audit.LogAsync(AuditActionType.SshRequestProfileDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
            "SshRequestProfile", id.ToString(),
            new { Name = deletedName },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            certificateAuthorityId: fence?.CaId,
            spaceId: fence?.SpaceId);

        return Ok(new { message = "SSH request profile deleted" });
    }

    // ── What uses a profile ────────────────────────────────────────────

    /// <summary>
    /// Returns what uses an SSH signing, certificate or request profile and whether it can be deleted.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer is the console's "Used by" list: <c>users</c>, the SSH request profiles that
    /// list it among their allowed profiles (each with <c>kind</c> set to <c>SshRequestProfile</c>,
    /// <c>id</c>, <c>name</c> and <c>detail</c> set to <c>allowed</c>), <c>hiddenUsers</c>, the number of
    /// such profiles the caller may not see, and <c>deleteBlockedReason</c>, the sentence that
    /// says why the profile cannot be deleted, null when it can. An SSH request profile has no
    /// users. The other counts the answer carries (requests, tokens, reissue runs, issued
    /// certificates) are 0 for an SSH profile: SSH certificates do not record their profiles.
    /// </para>
    /// <para>
    /// 404 for another <c>kind</c>, and for a profile that does not exist or that the caller could
    /// not read on its own read route.
    /// </para>
    /// </remarks>
    /// <param name="kind"><c>signing</c>, <c>cert</c> or <c>request</c>.</param>
    /// <param name="id">The profile.</param>
    [HttpGet("{kind}/{id:guid}/usage")]
    [Authorize(Policy = "CaOperator")]
    [ProducesResponseType(typeof(ModularCA.Shared.Models.ProfileUsage.ProfileUsageModel), 200)]
    public async Task<IActionResult> GetUsage(string kind, Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        ProfileKind profileKind;
        switch (kind)
        {
            case "signing":
                var signing = await _db.SshSigningProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => new { p.SshCaKeyId }).FirstOrDefaultAsync();
                if (signing == null || signing.SshCaKeyId is not Guid keyId || await ResolveAndFenceBySshCaKeyAsync(keyId) == null)
                    return NotFound();
                profileKind = ProfileKind.SshSigning;
                break;
            case "cert":
                if (!await _db.SshCertProfiles.AnyAsync(p => p.Id == id))
                    return NotFound();
                profileKind = ProfileKind.SshCertificate;
                break;
            case "request":
                var request = await _db.SshRequestProfiles.AsNoTracking().Where(p => p.Id == id).Select(p => new { p.CertificateAuthorityId }).FirstOrDefaultAsync();
                if (request == null || !await IsRequestProfileAccessibleAsync(request.CertificateAuthorityId))
                    return NotFound();
                profileKind = ProfileKind.SshRequest;
                break;
            default:
                return NotFound();
        }
        var usage = await ProfileUsage.ForAsync(_db, profileKind, id, CallerSees);
        return usage == null ? NotFound() : Ok(usage);
    }

    /// <summary>
    /// Whether the caller may see a thing of the given space (null for the instance), by the
    /// fence of this controller; null for an instance-wide caller, who sees everything.
    /// </summary>
    private Func<Guid?, bool>? CallerSees => Fence.InstanceWide ? null : Fence.Allows;

    // ── Internal helpers ───────────────────────────────────────────────

    /// <summary>
    /// Returns true when an SSH request profile with the supplied (optional) CA scope is
    /// accessible to the current caller: an instance-wide fence always passes; null-CA
    /// profiles are system-wide and need it; otherwise the CA's space must be inside the
    /// caller's space fence.
    /// </summary>
    private async Task<bool> IsRequestProfileAccessibleAsync(Guid? certificateAuthorityId)
    {
        if (Fence.InstanceWide) return true;
        if (!certificateAuthorityId.HasValue) return false;
        return await ResolveAndFenceByCaIdAsync(certificateAuthorityId.Value) != null;
    }

    /// <summary>
    /// Emits a failure audit row when a space-fence rejection occurs so SIEM can alert
    /// on probing attempts. Uses <c>SystemAdminElevatedAccess</c>
    /// as the action type (the closest existing constant for cross-space probing).
    /// </summary>
    private Task EmitFenceDeniedAsync(string targetEntityType, Guid? targetEntityId, string operation, object? extra = null)
    {
        return _audit.LogAsync(
            AuditActionType.SystemAdminElevatedAccess,
            _currentUser.User?.Id,
            _currentUser.User?.Username,
            targetEntityType,
            targetEntityId?.ToString(),
            new { Operation = operation, Reason = "cross-space-or-not-found", Extra = extra },
            HttpContext.Connection.RemoteIpAddress?.ToString(),
            success: false,
            errorMessage: "Cross-space access denied");
    }
}

// ── Request DTOs ────────────────────────────────────────────────────────

/// <summary>Request model for creating an SSH signing profile.</summary>
public class CreateSshSigningProfileRequest
{
    /// <summary>Profile name (required, unique).</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Optional description.</summary>
    public string? Description { get; set; }
    /// <summary>SSH CA key to bind this profile to.</summary>
    public Guid SshCaKeyId { get; set; }
    /// <summary>Maximum validity hours (default 720).</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>Allow user certificates (default true).</summary>
    public bool? AllowUserCerts { get; set; }
    /// <summary>Allow host certificates (default false).</summary>
    public bool? AllowHostCerts { get; set; }
    /// <summary>Optional forced command.</summary>
    public string? ForceCommand { get; set; }
    /// <summary>JSON array of source address restrictions.</summary>
    public string? SourceAddressRestrictions { get; set; }
    /// <summary>JSON array of default extensions.</summary>
    public string? DefaultExtensions { get; set; }
}

/// <summary>Request model for updating an SSH signing profile (all fields optional).</summary>
public class UpdateSshSigningProfileRequest
{
    /// <summary>New profile name.</summary>
    public string? Name { get; set; }
    /// <summary>New description.</summary>
    public string? Description { get; set; }
    /// <summary>New SSH CA key binding.</summary>
    public Guid? SshCaKeyId { get; set; }
    /// <summary>New maximum validity hours.</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>Whether user certificates are allowed.</summary>
    public bool? AllowUserCerts { get; set; }
    /// <summary>Whether host certificates are allowed.</summary>
    public bool? AllowHostCerts { get; set; }
    /// <summary>New forced command.</summary>
    public string? ForceCommand { get; set; }
    /// <summary>New source address restrictions JSON array.</summary>
    public string? SourceAddressRestrictions { get; set; }
    /// <summary>New default extensions JSON array.</summary>
    public string? DefaultExtensions { get; set; }
}

/// <summary>Request model for creating an SSH certificate profile.</summary>
public class CreateSshCertProfileRequest
{
    /// <summary>Profile name (required, unique).</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Optional description.</summary>
    public string? Description { get; set; }
    /// <summary>JSON array of regex patterns for allowed principals.</summary>
    public string? AllowedPrincipalPatterns { get; set; }
    /// <summary>Maximum number of principals per certificate.</summary>
    public int? MaxPrincipals { get; set; }
    /// <summary>JSON array of allowed extensions.</summary>
    public string? AllowedExtensions { get; set; }
    /// <summary>JSON array of required extensions.</summary>
    public string? RequiredExtensions { get; set; }
    /// <summary>Maximum validity hours.</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>The certificate type the profile is for: <c>user</c>, <c>host</c> or <c>either</c>; omitted, either.</summary>
    public string? CertificateType { get; set; }
}

/// <summary>Request model for updating an SSH certificate profile (all fields optional).</summary>
public class UpdateSshCertProfileRequest
{
    /// <summary>New profile name.</summary>
    public string? Name { get; set; }
    /// <summary>New description.</summary>
    public string? Description { get; set; }
    /// <summary>New allowed principal patterns JSON array.</summary>
    public string? AllowedPrincipalPatterns { get; set; }
    /// <summary>New maximum principals count.</summary>
    public int? MaxPrincipals { get; set; }
    /// <summary>New allowed extensions JSON array.</summary>
    public string? AllowedExtensions { get; set; }
    /// <summary>New required extensions JSON array.</summary>
    public string? RequiredExtensions { get; set; }
    /// <summary>New maximum validity hours.</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>New certificate type: <c>user</c>, <c>host</c>, or <c>either</c> to clear it; omitted, unchanged.</summary>
    public string? CertificateType { get; set; }
}

/// <summary>Request model for creating an SSH request profile.</summary>
public class CreateSshRequestProfileRequest
{
    /// <summary>Profile name (required, unique).</summary>
    public string Name { get; set; } = string.Empty;
    /// <summary>Optional description.</summary>
    public string? Description { get; set; }
    /// <summary>JSON array of allowed SSH signing profile IDs.</summary>
    public string? AllowedSshSigningProfileIds { get; set; }
    /// <summary>JSON array of allowed SSH cert profile IDs.</summary>
    public string? AllowedSshCertProfileIds { get; set; }
    /// <summary>Whether approval is required.</summary>
    public bool? RequireApproval { get; set; }
    /// <summary>Maximum validity hours.</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>Optional CA ID for access scoping.</summary>
    public Guid? CertificateAuthorityId { get; set; }
    /// <summary>The certificate type the profile is for: <c>user</c>, <c>host</c> or <c>either</c>; omitted, either.</summary>
    public string? CertificateType { get; set; }
}

/// <summary>Request model for updating an SSH request profile (all fields optional).</summary>
public class UpdateSshRequestProfileRequest
{
    /// <summary>New profile name.</summary>
    public string? Name { get; set; }
    /// <summary>New description.</summary>
    public string? Description { get; set; }
    /// <summary>New allowed SSH signing profile IDs JSON array.</summary>
    public string? AllowedSshSigningProfileIds { get; set; }
    /// <summary>New allowed SSH cert profile IDs JSON array.</summary>
    public string? AllowedSshCertProfileIds { get; set; }
    /// <summary>Whether approval is required.</summary>
    public bool? RequireApproval { get; set; }
    /// <summary>New maximum validity hours.</summary>
    public int? MaxValidityHours { get; set; }
    /// <summary>New CA ID for access scoping.</summary>
    public Guid? CertificateAuthorityId { get; set; }
    /// <summary>New certificate type: <c>user</c>, <c>host</c>, or <c>either</c> to clear it; omitted, unchanged.</summary>
    public string? CertificateType { get; set; }
}

/// <summary>An SSH signing profile: how an SSH CA key signs certificates under it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The profile.</param>
/// <param name="Name">Its name.</param>
/// <param name="Description">Its description, or null.</param>
/// <param name="SshCaKeyId">The SSH CA key it is bound to; null when bound to none.</param>
/// <param name="MaxValidityHours">The longest certificate it allows, in hours.</param>
/// <param name="AllowUserCerts">Whether it signs user certificates.</param>
/// <param name="AllowHostCerts">Whether it signs host certificates.</param>
/// <param name="ForceCommand">The force command written into every user certificate signed under it, or null.</param>
/// <param name="SourceAddressRestrictions">The source addresses written into every user certificate signed under it: a JSON array written as a string.</param>
/// <param name="DefaultExtensions">The extensions a certificate gets when its request asks for none: a JSON array written as a string.</param>
/// <param name="CreatedAt">When it was created, UTC.</param>
public sealed record SshProfileSigningItem(
    Guid Id,
    string Name,
    string? Description,
    Guid? SshCaKeyId,
    int MaxValidityHours,
    bool AllowUserCerts,
    bool AllowHostCerts,
    string? ForceCommand,
    string SourceAddressRestrictions,
    string DefaultExtensions,
    DateTime CreatedAt);

/// <summary>An SSH certificate profile from the instance-wide catalog: what principals, extensions and validity a certificate may have.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The profile.</param>
/// <param name="Name">Its name.</param>
/// <param name="Description">Its description, or null.</param>
/// <param name="AllowedPrincipalPatterns">Regular expressions a principal must match one of: a JSON array written as a string; empty allows any.</param>
/// <param name="MaxPrincipals">How many principals one certificate may carry.</param>
/// <param name="AllowedExtensions">The extensions a request may ask for: a JSON array written as a string; empty allows any.</param>
/// <param name="RequiredExtensions">The extensions added to every user certificate: a JSON array written as a string.</param>
/// <param name="MaxValidityHours">The longest certificate it allows, in hours.</param>
/// <param name="CertificateType"><c>user</c>, <c>host</c>, or null when it serves either.</param>
/// <param name="CreatedAt">When it was created, UTC.</param>
public sealed record SshProfileCertItem(
    Guid Id,
    string Name,
    string? Description,
    string AllowedPrincipalPatterns,
    int MaxPrincipals,
    string AllowedExtensions,
    string RequiredExtensions,
    int MaxValidityHours,
    string? CertificateType,
    DateTime CreatedAt);

/// <summary>An SSH request profile: which signing and certificate profiles a request may use, and whether it needs approval.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The profile.</param>
/// <param name="Name">Its name.</param>
/// <param name="Description">Its description, or null.</param>
/// <param name="AllowedSshSigningProfileIds">The signing profiles it allows: a JSON array of ids written as a string; empty allows any.</param>
/// <param name="AllowedSshCertProfileIds">The certificate profiles it allows: a JSON array of ids written as a string; empty allows any.</param>
/// <param name="RequireApproval">Whether a request under it needs approval.</param>
/// <param name="MaxValidityHours">The longest certificate it allows, in hours.</param>
/// <param name="CertificateAuthorityId">The CA it is bound to; null when bound to none.</param>
/// <param name="CertificateType"><c>user</c>, <c>host</c>, or null when it serves either.</param>
/// <param name="CreatedAt">When it was created, UTC.</param>
public sealed record SshProfileRequestItem(
    Guid Id,
    string Name,
    string? Description,
    string AllowedSshSigningProfileIds,
    string AllowedSshCertProfileIds,
    bool RequireApproval,
    int MaxValidityHours,
    Guid? CertificateAuthorityId,
    string? CertificateType,
    DateTime CreatedAt);

/// <summary>A newly created SSH profile.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The profile.</param>
/// <param name="Name">Its name.</param>
/// <param name="CreatedAt">When it was created, UTC.</param>
public sealed record SshProfileCreatedResult(Guid Id, string Name, DateTime CreatedAt);

/// <summary>An SSH profile after a change.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The profile.</param>
/// <param name="Name">Its name.</param>
public sealed record SshProfileUpdatedResult(Guid Id, string Name);
