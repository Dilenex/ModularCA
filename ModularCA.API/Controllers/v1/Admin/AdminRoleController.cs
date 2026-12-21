using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Authorization;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing roles (named bundles of capabilities) and their capability bindings.
/// Taking a capability from a role, or deleting one, revokes through
/// <see cref="ISshLoginNameService"/> the SSH certificates of every user who could request from
/// an SSH CA only through that role.
/// </summary>
[ApiController]
[Route("api/v1/admin/roles")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminRoleController(
    ModularCADbContext db,
    ICurrentUserService currentUser,
    IAuditService audit,
    IControlledUserCeremonyService controlledUserSvc,
    ISshLoginNameService? sshLoginNames = null) : ControllerBase
{
    private readonly ModularCADbContext _db = db;
    private readonly ICurrentUserService _currentUser = currentUser;
    private readonly IAuditService _audit = audit;
    private readonly IControlledUserCeremonyService _controlledUserSvc = controlledUserSvc;

    /// <summary>
    /// Reconciles every SSH user certificate after a role lost a capability or was deleted:
    /// anyone who held the role, directly or through a group, may have lost the right to request.
    /// </summary>
    private async Task ReconcileSshAsync(string reason)
    {
        if (sshLoginNames != null)
            await sshLoginNames.ReconcileAllAsync(reason,
                new SshCaActor(_currentUser.User?.Id, _currentUser.User?.Username, HttpContext.Connection.RemoteIpAddress?.ToString()));
    }

    /// <summary>
    /// Lists all roles with their capability counts, the capabilities they carry (each once,
    /// whether held everywhere or for one profile), and how many groups and users hold each
    /// through an assignment, so a deletion can say what it takes away.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<RoleListItem>), 200)]
    [ProducesResponseType(401)]
    public async Task<IActionResult> GetAll()
    {
        var roles = await _db.Roles
            .Include(r => r.Capabilities)
            .AsNoTracking()
            .OrderBy(r => r.Name)
            .ToListAsync();
        var holders = await _db.RoleAssignments.AsNoTracking()
            .GroupBy(ra => ra.RoleId)
            .Select(g => new { RoleId = g.Key, Groups = g.Count(ra => ra.GroupId != null), Users = g.Count(ra => ra.UserId != null) })
            .ToDictionaryAsync(h => h.RoleId);

        return Ok(roles.Select(r => new
        {
            r.Id,
            r.Name,
            r.Description,
            r.IsBuiltIn,
            r.SpaceId,
            CapabilityCount = r.Capabilities.Count,
            CapabilityNames = r.Capabilities.Select(c => c.Capability).Distinct(StringComparer.Ordinal).ToList(),
            GroupCount = holders.TryGetValue(r.Id, out var h) ? h.Groups : 0,
            UserCount = h?.Users ?? 0,
            r.CreatedAt
        }));
    }

    /// <summary>
    /// Lists the capabilities a role may carry, in plain words and by area.
    /// </summary>
    /// <remarks>
    /// The answer has <c>areas</c>, the areas in the order the console shows them;
    /// <c>capabilities</c>, each with <c>capability</c> (the value a role or grant names),
    /// <c>area</c>, <c>label</c> (what it lets a holder do at system scope), <c>belowInstance</c>
    /// (what it lets a holder do on one CA or across one space, or null when that is the same thing
    /// narrowed), <c>unchecked</c> (true when no endpoint asks for it yet) and <c>limitable</c>
    /// (true when a role may hold it for one profile only); and <c>limitResourceTypes</c>, the
    /// profile kinds such a limit may name: <c>CertProfile</c>, <c>SigningProfile</c> and
    /// <c>RequestProfile</c>.
    /// </remarks>
    [HttpGet("capability-catalog")]
    [ProducesResponseType(typeof(RoleCapabilityCatalogResult), 200)]
    public IActionResult GetCapabilityCatalog() => Ok(new
    {
        Areas = CapabilityCatalog.Areas,
        Capabilities = CapabilityCatalog.Entries,
        LimitResourceTypes = CapabilityCatalog.LimitResourceTypes,
    });

    /// <summary>
    /// Why a capability binding limited to one resource would grant nothing, or null when it is
    /// usable or not limited: the authorization reads a limited binding only for a profile
    /// capability (<see cref="CapabilityDescription.Limitable"/>) on a certificate, signing or
    /// request profile that exists, and a type without an id is never read as a limit.
    /// </summary>
    private async Task<string?> LimitProblemAsync(string capability, string? resourceType, Guid? resourceId)
    {
        if (resourceType == null && resourceId == null)
            return null;
        if (CapabilityCatalog.Describe(capability) is not { Limitable: true })
            return $"'{capability}' cannot be limited to one resource; only the profile capabilities can.";
        if (resourceType == null || resourceId == null || !CapabilityCatalog.LimitResourceTypes.Contains(resourceType, StringComparer.Ordinal))
            return $"A limited capability names a profile: a resource type of {string.Join(", ", CapabilityCatalog.LimitResourceTypes)} and its id.";
        var exists = resourceType switch
        {
            "CertProfile" => await _db.CertProfiles.AnyAsync(p => p.Id == resourceId),
            "SigningProfile" => await _db.SigningProfiles.AnyAsync(p => p.Id == resourceId),
            _ => await _db.RequestProfiles.AnyAsync(p => p.Id == resourceId),
        };
        return exists ? null : $"No {resourceType} with ID {resourceId} exists.";
    }

    /// <summary>
    /// Returns a role by ID with its full list of capability bindings.
    /// </summary>
    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(RoleDetail), 200)]
    public async Task<IActionResult> GetById(Guid id)
    {
        var role = await _db.Roles
            .Include(r => r.Capabilities)
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.Id == id);

        if (role == null)
            return NotFound(new { error = $"Role with ID {id} not found" });

        return Ok(new
        {
            role.Id,
            role.Name,
            role.Description,
            role.IsBuiltIn,
            role.SpaceId,
            role.CreatedAt,
            Capabilities = role.Capabilities.Select(c => new
            {
                c.Id,
                c.Capability,
                c.ResourceType,
                c.ResourceId
            })
        });
    }

    /// <summary>
    /// Creates a custom (non-built-in) role. Requires step-up MFA because a freshly minted role
    /// becomes available for assignment immediately and can carry arbitrary capability bundles.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.CreateRole)]
    [ProducesResponseType(typeof(RoleCreated), 201)]
    public async Task<IActionResult> Create([FromBody] CreateRoleRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        if (string.IsNullOrWhiteSpace(request.Name))
            return BadRequest(new { error = "Role name is required" });

        var exists = await _db.Roles.AnyAsync(r => r.Name == request.Name.Trim());
        if (exists)
            return Conflict(new { error = $"A role with name '{request.Name.Trim()}' already exists" });

        var role = new RoleEntity
        {
            Name = request.Name.Trim(),
            Description = request.Description,
            IsBuiltIn = false,
            SpaceId = request.SpaceId,
            CreatedByUserId = _currentUser.User?.Id
        };

        _db.Roles.Add(role);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "Role", role.Id.ToString(),
            new { Action = "Created", role.Name, role.Description, role.SpaceId },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return CreatedAtAction(nameof(GetById), new { id = role.Id }, new
        {
            role.Id,
            role.Name,
            role.Description,
            role.IsBuiltIn,
            role.SpaceId,
            role.CreatedAt
        });
    }

    /// <summary>
    /// Changes a custom role's name and description, and optionally sets its capabilities.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>name</c> and <c>description</c> change only when given; a name another role has is
    /// 409, a name empty or only spaces 400, and the name is stored trimmed. When <c>capabilities</c> is given, the role's capabilities become exactly that list
    /// in the same request: missing ones are added and extra ones removed, so the console saves a
    /// role with one step-up. Each entry names a <c>capability</c>, and for a capability limited
    /// to one profile a <c>resourceType</c> (<c>CertProfile</c>, <c>SigningProfile</c> or
    /// <c>RequestProfile</c>) and that profile's <c>resourceId</c>. An unknown capability is 400.
    /// An added limit the authorization would never read (a capability that cannot be limited, a
    /// type without an id, or a profile that does not exist) is 400 (<c>MCA-CFG-041</c>); limits
    /// the role already holds are kept as they are.
    /// </para>
    /// <para>
    /// When the role is assigned, adding or removing a privileged capability (one held across the
    /// role rather than for one profile) would promote or demote every holder at once: only a
    /// system super-administrator may do it (403 otherwise), and even they are refused (400) when
    /// it would remove the last controlled user of a scope. A built-in role is 400; a role that
    /// does not exist is 404.
    /// </para>
    /// <para>
    /// When a capability is removed, the SSH certificates of users who may no longer request from
    /// their SSH CA are revoked. Audited as <c>ConfigUpdated</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The role's id.</param>
    /// <param name="request">The new values.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [RequireStepUp(StepUpOps.UpdateRole, "id")]
    [ProducesResponseType(typeof(RoleMessage), 200)]
    public async Task<IActionResult> Update(Guid id, [FromBody] UpdateRoleRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        var role = await _db.Roles.FindAsync(id);
        if (role == null)
            return NotFound(new { error = $"Role with ID {id} not found" });

        if (role.IsBuiltIn)
            return BadRequest(new { error = "Built-in roles cannot be renamed or modified" });

        static string Key(string cap, string? rt, Guid? rid) => $"{cap}|{rt}|{rid}";
        var toRemove = new List<RoleCapabilityEntity>();
        var toAdd = new List<RoleCapabilityInput>();
        var controlledChanged = false;
        await using var tx = await _db.Database.BeginTransactionAsync();
        if (request.Capabilities != null)
        {
            foreach (var c in request.Capabilities)
            {
                if (string.IsNullOrWhiteSpace(c.Capability) || !Capabilities.All.Contains(c.Capability))
                    return BadRequest(new { error = $"Unknown capability '{c.Capability}'. Must be one of: {string.Join(", ", Capabilities.All)}" });
            }

            // Same role lock as role assignment, so a concurrent assignment cannot miss an added capability.
            await ControlledTierResolver.LockRoleAsync(_db, id);
            var existing = await _db.RoleCapabilities.Where(rc => rc.RoleId == id).ToListAsync();
            var desiredKeys = request.Capabilities.Select(c => Key(c.Capability, c.ResourceType, c.ResourceId)).ToHashSet();
            var existingKeys = existing.Select(e => Key(e.Capability, e.ResourceType, e.ResourceId)).ToHashSet();
            toRemove = existing.Where(e => !desiredKeys.Contains(Key(e.Capability, e.ResourceType, e.ResourceId))).ToList();
            toAdd = request.Capabilities
                .Where(c => !existingKeys.Contains(Key(c.Capability, c.ResourceType, c.ResourceId)))
                .DistinctBy(c => Key(c.Capability, c.ResourceType, c.ResourceId))
                .ToList();

            // Tiers come only from effective (ResourceType == null) bindings, so diff those: swapping a
            // role-wide system.manage for a resource-scoped one is a removal.
            var effectiveBefore = EffectiveControlled(existing.Select(e => (e.Capability, e.ResourceType)));
            var effectiveAfter = EffectiveControlled(request.Capabilities.Select(c => (c.Capability, c.ResourceType)));
            var addedControlled = effectiveAfter.Except(effectiveBefore, StringComparer.OrdinalIgnoreCase).ToList();
            var removedControlled = effectiveBefore.Except(effectiveAfter, StringComparer.OrdinalIgnoreCase).ToList();
            controlledChanged = addedControlled.Count > 0 || removedControlled.Count > 0;
            if (addedControlled.Count > 0
                && await GuardControlledRoleChangeAsync(id, addedControlled, removing: false) is { } addDenied)
                return addDenied;
            if (removedControlled.Count > 0
                && await GuardControlledRoleChangeAsync(id, removedControlled, removing: true) is { } removeDenied)
                return removeDenied;
            foreach (var c in toAdd)
            {
                if (await LimitProblemAsync(c.Capability, c.ResourceType, c.ResourceId) is { } problem)
                    return BadRequest(new { error = problem, code = ModularCA.Shared.Errors.ErrorCodes.RoleCapabilityLimitUnusable });
            }
        }

        if (RequestText.BlankError(request.Name, "name") is string blank)
            return BadRequest(new { error = blank });
        if (request.Name != null)
        {
            var trimmed = request.Name.Trim();
            var duplicate = await _db.Roles.AnyAsync(r => r.Name == trimmed && r.Id != id);
            if (duplicate)
                return Conflict(new { error = $"A role with name '{trimmed}' already exists" });
            role.Name = trimmed;
        }

        if (request.Description != null)
            role.Description = request.Description;

        // When the request carries a full desired capability set, reconcile it in the SAME step-up-gated
        // update — so the detail page saves the role's fields and capabilities with one MFA prompt
        // instead of a separate add/remove call (and step-up) per capability.
        _db.RoleCapabilities.RemoveRange(toRemove);
        foreach (var c in toAdd)
        {
            _db.RoleCapabilities.Add(new RoleCapabilityEntity
            {
                RoleId = id,
                Capability = c.Capability,
                ResourceType = c.ResourceType,
                ResourceId = c.ResourceId,
            });
        }
        int capsAdded = toAdd.Count, capsRemoved = toRemove.Count;

        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        if (capsRemoved > 0)
            await ReconcileSshAsync($"role '{role.Name}' lost a capability");

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "Role", role.Id.ToString(),
            new { Action = "Updated", request.Name, request.Description, CapabilitiesAdded = capsAdded, CapabilitiesRemoved = capsRemoved, ControlledCapabilityChanged = controlledChanged },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = $"Role {role.Name} updated" });
    }

    /// <summary>
    /// Adds one capability to a custom role.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Every assignment of the role gains the capability at once. <c>capability</c> must be one of
    /// the values the capability catalog lists (400 otherwise). To limit it to one profile, send
    /// <c>resourceType</c> (<c>CertProfile</c>, <c>SigningProfile</c> or <c>RequestProfile</c>) and
    /// that profile's <c>resourceId</c>; a limit the authorization would never read (a capability
    /// that cannot be limited, a type without an id, or a profile that does not exist) is 400
    /// (<c>MCA-CFG-041</c>). The same capability with the same limit already on the role is 409.
    /// </para>
    /// <para>
    /// When the role is assigned, adding a privileged capability across the role would promote
    /// every holder at once: only a system super-administrator may do it (403 otherwise). A
    /// built-in role is 400; a role that does not exist is 404. The answer is the new binding's
    /// <c>id</c>, <c>capability</c>, <c>resourceType</c> and <c>resourceId</c>. Audited as
    /// <c>ConfigUpdated</c>.
    /// </para>
    /// </remarks>
    /// <param name="id">The role's id.</param>
    /// <param name="request">The capability, and its profile limit if any.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost("{id:guid}/capabilities")]
    [RequireStepUp(StepUpOps.UpdateRole, "id")]
    [ProducesResponseType(typeof(RoleCapabilityBinding), 200)]
    public async Task<IActionResult> AddCapability(Guid id, [FromBody] AddRoleCapabilityRequest request)
    {
        await _currentUser.EnsureLoadedAsync();

        var role = await _db.Roles.FindAsync(id);
        if (role == null)
            return NotFound(new { error = $"Role with ID {id} not found" });

        if (role.IsBuiltIn)
            return BadRequest(new { error = "Cannot add capabilities to built-in roles" });

        if (string.IsNullOrWhiteSpace(request.Capability))
            return BadRequest(new { error = "Capability is required" });

        if (!Capabilities.All.Contains(request.Capability))
            return BadRequest(new { error = $"Unknown capability '{request.Capability}'. Must be one of: {string.Join(", ", Capabilities.All)}" });
        if (await LimitProblemAsync(request.Capability, request.ResourceType, request.ResourceId) is { } limitProblem)
            return BadRequest(new { error = limitProblem, code = ModularCA.Shared.Errors.ErrorCodes.RoleCapabilityLimitUnusable });

        var duplicate = await _db.RoleCapabilities.AnyAsync(c =>
            c.RoleId == id &&
            c.Capability == request.Capability &&
            c.ResourceType == request.ResourceType &&
            c.ResourceId == request.ResourceId);
        if (duplicate)
            return Conflict(new { error = "This capability binding already exists on the role" });

        // Same role lock as role assignment: an assignment racing this add either sees the new
        // capability when it classifies, or is visible to the assigned-role check below.
        await using var tx = await _db.Database.BeginTransactionAsync();
        await ControlledTierResolver.LockRoleAsync(_db, id);
        if (request.ResourceType == null && IsControlled(request.Capability)
            && await GuardControlledRoleChangeAsync(id, new[] { request.Capability }, removing: false) is { } denied)
            return denied;

        var capability = new RoleCapabilityEntity
        {
            RoleId = id,
            Capability = request.Capability,
            ResourceType = request.ResourceType,
            ResourceId = request.ResourceId
        };

        _db.RoleCapabilities.Add(capability);
        await _db.SaveChangesAsync();
        await tx.CommitAsync();

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "RoleCapability", capability.Id.ToString(),
            new { Action = "CapabilityAdded", RoleName = role.Name, request.Capability, request.ResourceType, request.ResourceId },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new
        {
            capability.Id,
            capability.Capability,
            capability.ResourceType,
            capability.ResourceId
        });
    }

    /// <summary>
    /// Removes a capability binding from a role. Built-in roles cannot have capabilities removed.
    /// Requires step-up MFA because revoking a capability from a role can lock assigned principals
    /// out of resources mid-session.
    /// Removing a controlled capability from an assigned role is system-super only, and never orphans a scope.
    /// The SSH certificates of users who may no longer request from their SSH CA are revoked.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}/capabilities/{capabilityId:guid}")]
    [RequireStepUp(StepUpOps.UpdateRole, "id")]
    [ProducesResponseType(typeof(RoleMessage), 200)]
    public async Task<IActionResult> RemoveCapability(Guid id, Guid capabilityId)
    {
        await _currentUser.EnsureLoadedAsync();

        var role = await _db.Roles.FindAsync(id);
        if (role == null)
            return NotFound(new { error = $"Role with ID {id} not found" });

        if (role.IsBuiltIn)
            return BadRequest(new { error = "Cannot remove capabilities from built-in roles" });

        await using var tx = await _db.Database.BeginTransactionAsync();
        await ControlledTierResolver.LockRoleAsync(_db, id);
        var capability = await _db.RoleCapabilities
            .FirstOrDefaultAsync(c => c.Id == capabilityId && c.RoleId == id);
        if (capability == null)
            return NotFound(new { error = "Capability binding not found on this role" });

        // Only a role-wide binding confers a tier, and removing one of two role-wide bindings of the
        // same capability leaves it in effect.
        var removesEffective = capability.ResourceType == null && IsControlled(capability.Capability)
            && !await _db.RoleCapabilities.AnyAsync(c => c.RoleId == id && c.Id != capabilityId
                && c.ResourceType == null && c.Capability == capability.Capability);
        if (removesEffective
            && await GuardControlledRoleChangeAsync(id, new[] { capability.Capability }, removing: true) is { } denied)
            return denied;

        _db.RoleCapabilities.Remove(capability);
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        await ReconcileSshAsync($"role '{role.Name}' lost a capability");

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "RoleCapability", capabilityId.ToString(),
            new { Action = "CapabilityRemoved", RoleName = role.Name, capability.Capability },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = "Capability removed from role" });
    }

    /// <summary>
    /// Deletes a custom role and cascade-deletes its assignments. Built-in roles cannot be deleted.
    /// Requires step-up MFA because deletion cascades through every assignment, potentially
    /// dropping authorization for many users and groups at once.
    /// Deleting an assigned role that carries a controlled capability is system-super only, and never orphans a scope.
    /// The SSH certificates of users who may no longer request from their SSH CA are revoked.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [RequireStepUp(StepUpOps.DeleteRole, "id")]
    [ProducesResponseType(typeof(RoleMessage), 200)]
    public async Task<IActionResult> Delete(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();

        await using var tx = await _db.Database.BeginTransactionAsync();
        await ControlledTierResolver.LockRoleAsync(_db, id);
        var role = await _db.Roles
            .Include(r => r.Capabilities)
            .Include(r => r.Assignments)
            .FirstOrDefaultAsync(r => r.Id == id);

        if (role == null)
            return NotFound(new { error = $"Role with ID {id} not found" });

        if (role.IsBuiltIn)
            return BadRequest(new { error = "Built-in roles cannot be deleted" });

        var controlledCaps = EffectiveControlled(role.Capabilities.Select(c => (c.Capability, c.ResourceType))).ToList();
        if (controlledCaps.Count > 0
            && await GuardControlledRoleChangeAsync(id, controlledCaps, removing: true, wholeRole: true) is { } denied)
            return denied;

        _db.RoleCapabilities.RemoveRange(role.Capabilities);
        _db.RoleAssignments.RemoveRange(role.Assignments);
        _db.Roles.Remove(role);
        await _db.SaveChangesAsync();
        await tx.CommitAsync();
        await ReconcileSshAsync($"role '{role.Name}' was deleted");

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "Role", id.ToString(),
            new { Action = "Deleted", role.Name },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = $"Role {role.Name} deleted" });
    }

    /// <summary>True when <paramref name="capability"/> can confer a controlled tier at some scope.</summary>
    private static bool IsControlled(string capability) => ControlledTierResolver.IsControlledCapability(capability);

    /// <summary>
    /// The controlled capabilities among <paramref name="bindings"/> that are effective for tiering,
    /// i.e. bound role-wide (<c>ResourceType == null</c>), as the tier resolver reads them.
    /// </summary>
    private static HashSet<string> EffectiveControlled(IEnumerable<(string Capability, string? ResourceType)> bindings)
        => bindings.Where(b => b.ResourceType == null && IsControlled(b.Capability))
            .Select(b => b.Capability)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Gate for adding or removing controlled capabilities on a role. It applies only when the
    /// capabilities confer a controlled tier through one of the role's current assignments or a
    /// pending/approved <c>AssignRole</c> ceremony (each read at its own scope, a group assignment at
    /// the group's); an unassigned role passes because assigning it later is ceremony-gated and
    /// re-validated at execute. Otherwise the change would promote or demote every
    /// holder at once, so only system-super may make it; and even super is refused on
    /// <paramref name="removing"/> when some affected tier would be left with no dominating user
    /// other than the actor. <paramref name="wholeRole"/> evaluates removal of every controlled
    /// capability of the role (deletion).
    /// </summary>
    private async Task<IActionResult?> GuardControlledRoleChangeAsync(Guid roleId, IReadOnlyCollection<string> capabilities, bool removing, bool wholeRole = false)
    {
        var tiers = await _controlledUserSvc.TiersConferredByRoleAsync(roleId, capabilities);
        if (tiers.Count == 0) return null;

        if (_currentUser.User == null || !await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id))
            return StatusCode(403, new
            {
                error = "This role is assigned and the change adds or removes a privileged capability, which would promote or demote "
                        + "every holder at once. Change who holds it through role assignments (ceremony-gated) instead, or ask a system-super."
            });

        if (!removing) return null;
        foreach (var tier in tiers)
        {
            if (await _controlledUserSvc.IsLastControlledSourceForRoleAsync(roleId, tier, _currentUser.User.Id, wholeRole ? null : capabilities))
                return BadRequest(new { error = "Refusing this change: it would remove the last controlled user of this scope." });
        }
        return null;
    }
}

/// <summary>
/// Request body for creating a role. An unknown field (such as <c>tenantId</c>) is refused with
/// 400.
/// </summary>
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public class CreateRoleRequest
{
    /// <summary>Unique name for the role.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Optional description of what the role grants.</summary>
    public string? Description { get; set; }

    /// <summary>Optional space scope. Null for system-wide roles.</summary>
    public Guid? SpaceId { get; set; }
}

/// <summary>
/// Request body for updating an existing role.
/// </summary>
public class UpdateRoleRequest
{
    /// <summary>New name for the role.</summary>
    public string? Name { get; set; }

    /// <summary>New description for the role.</summary>
    public string? Description { get; set; }

    /// <summary>
    /// When given, the role's capabilities become exactly this list in the same request (missing
    /// ones added, extra ones removed). Left out, they are not changed.
    /// </summary>
    public List<RoleCapabilityInput>? Capabilities { get; set; }
}

/// <summary>One capability the role is to hold, with its profile limit if any.</summary>
public class RoleCapabilityInput
{
    /// <summary>The capability value, one the capability catalog lists.</summary>
    public string Capability { get; set; } = string.Empty;

    /// <summary>For a capability limited to one profile: <c>CertProfile</c>, <c>SigningProfile</c> or <c>RequestProfile</c>.</summary>
    public string? ResourceType { get; set; }

    /// <summary>For a capability limited to one profile: the profile's id.</summary>
    public Guid? ResourceId { get; set; }
}

/// <summary>
/// Request body for adding a capability binding to a role.
/// </summary>
public class AddRoleCapabilityRequest
{
    /// <summary>The capability string (e.g. "cert.request", "profile.manage").</summary>
    public string Capability { get; set; } = string.Empty;

    /// <summary>For a capability limited to one profile: <c>CertProfile</c>, <c>SigningProfile</c> or <c>RequestProfile</c>.</summary>
    public string? ResourceType { get; set; }

    /// <summary>For a capability limited to one profile: the profile's id.</summary>
    public Guid? ResourceId { get; set; }
}

/// <summary>A role in the list, with what it carries and how many hold it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Description"/>
/// <param name="IsBuiltIn"/>
/// <param name="SpaceId">The space the role belongs to; null for a system-wide role.</param>
/// <param name="CapabilityCount">How many capability bindings the role has, counting each profile limit.</param>
/// <param name="CapabilityNames">The capabilities the role carries, each once, whether held everywhere or for one profile.</param>
/// <param name="GroupCount">How many group assignments the role has.</param>
/// <param name="UserCount">How many direct user assignments the role has.</param>
/// <param name="CreatedAt"/>
public sealed record RoleListItem(
    Guid Id,
    string Name,
    string? Description,
    bool IsBuiltIn,
    Guid? SpaceId,
    int CapabilityCount,
    IReadOnlyList<string> CapabilityNames,
    int GroupCount,
    int UserCount,
    DateTime CreatedAt);

/// <summary>The capabilities a role may carry, in plain words and by area.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Areas">The areas, in the order the console shows them.</param>
/// <param name="Capabilities">Each capability with its area and what it lets a holder do.</param>
/// <param name="LimitResourceTypes">The profile kinds a limit may name: <c>CertProfile</c>, <c>SigningProfile</c> and <c>RequestProfile</c>.</param>
public sealed record RoleCapabilityCatalogResult(
    IReadOnlyList<string> Areas,
    IReadOnlyList<CapabilityDescription> Capabilities,
    IReadOnlyList<string> LimitResourceTypes);

/// <summary>A role with its full list of capability bindings.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Description"/>
/// <param name="IsBuiltIn"/>
/// <param name="SpaceId">The space the role belongs to; null for a system-wide role.</param>
/// <param name="CreatedAt"/>
/// <param name="Capabilities"/>
public sealed record RoleDetail(
    Guid Id,
    string Name,
    string? Description,
    bool IsBuiltIn,
    Guid? SpaceId,
    DateTime CreatedAt,
    IReadOnlyList<RoleCapabilityBinding> Capabilities);

/// <summary>One capability a role carries, with its profile limit if any.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The binding's id.</param>
/// <param name="Capability"/>
/// <param name="ResourceType">For a capability limited to one profile: <c>CertProfile</c>, <c>SigningProfile</c> or <c>RequestProfile</c>.</param>
/// <param name="ResourceId">For a capability limited to one profile: the profile's id.</param>
public sealed record RoleCapabilityBinding(
    Guid Id,
    string Capability,
    string? ResourceType,
    Guid? ResourceId);

/// <summary>A role just created.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Name"/>
/// <param name="Description"/>
/// <param name="IsBuiltIn"/>
/// <param name="SpaceId">The space the role belongs to; null for a system-wide role.</param>
/// <param name="CreatedAt"/>
public sealed record RoleCreated(
    Guid Id,
    string Name,
    string? Description,
    bool IsBuiltIn,
    Guid? SpaceId,
    DateTime CreatedAt);

/// <summary>A confirmation message.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record RoleMessage(string Message);
