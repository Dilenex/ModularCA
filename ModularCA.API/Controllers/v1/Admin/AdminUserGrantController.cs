using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing direct user capability grants and querying effective permissions.
/// Revoking one revokes through <see cref="ISshLoginNameService"/> the SSH certificates of a
/// user who could request from an SSH CA only through it.
/// </summary>
[ApiController]
[Route("api/v1/admin/user-grants")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminUserGrantController(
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
    /// Lists user capability grants, optionally filtered by user ID.
    /// </summary>
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<UserGrantItem>), 200)]
    [ProducesResponseType(401)]
    public async Task<IActionResult> GetAll([FromQuery] Guid? userId)
    {
        var query = _db.UserCapabilityGrants.AsNoTracking().AsQueryable();

        if (userId.HasValue)
            query = query.Where(g => g.UserId == userId.Value);

        var grants = await query.OrderByDescending(g => g.GrantedAt).ToListAsync();

        return Ok(grants.Select(g => new
        {
            g.Id,
            g.UserId,
            g.Capability,
            g.SpaceId,
            g.CertificateAuthorityId,
            g.ResourceType,
            g.ResourceId,
            g.GrantedAt
        }));
    }

    /// <summary>
    /// Grants one capability to a user directly, outside any group or role.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <c>capability</c> must be one of the values the capability catalog lists (400 otherwise).
    /// <c>spaceId</c> and <c>certificateAuthorityId</c> narrow where it applies, and with neither
    /// it applies at system scope; <c>resourceType</c> and <c>resourceId</c> limit it to one
    /// profile. A user that does not exist is 404; a space or CA that does not exist, or a CA
    /// outside the named space, is 400. A user may hold at most 1000 direct grants (400).
    /// </para>
    /// <para>
    /// A grant that makes the user privileged, made by anyone but a system super-administrator,
    /// opens a controlled-user ceremony instead and answers 202 with <c>ceremonyId</c>,
    /// <c>requiresCeremony</c> and <c>message</c>. A caller may not grant above their own
    /// privilege (403). The ceremony is refused with 409 when the caller reset the user's password
    /// or MFA in the last 30 days, and when it could never reach its quorum (<c>MCA-CFG-020</c> or
    /// <c>MCA-CFG-021</c>).
    /// </para>
    /// <para>
    /// Otherwise the grant is made at once: 201 with <c>id</c>, <c>userId</c>, <c>capability</c>,
    /// <c>spaceId</c>, <c>certificateAuthorityId</c>, <c>resourceType</c>, <c>resourceId</c> and
    /// <c>grantedAt</c>, audited as <c>ConfigUpdated</c>. 401, with nothing changed, when the
    /// caller's account cannot be loaded.
    /// </para>
    /// </remarks>
    /// <param name="request">The user, the capability, and where it applies.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.GrantUserCapability)]
    [ProducesResponseType(typeof(UserGrantItem), 201)]
    [ProducesResponseType(typeof(UserGrantCeremonyOpened), 202)]
    [ProducesResponseType(400)]
    public async Task<IActionResult> Create([FromBody] CreateUserGrantRequest request)
    {
        await _currentUser.EnsureLoadedAsync();
        // The controlled-user gate below is decided by the caller; without one it cannot be.
        if (_currentUser.User == null) return Unauthorized();

        if (!Capabilities.All.Contains(request.Capability))
            return BadRequest(new { error = $"Unknown capability '{request.Capability}'. Must be one of: {string.Join(", ", Capabilities.All)}" });

        var userExists = await _db.Users.AnyAsync(u => u.Id == request.UserId);
        if (!userExists)
            return NotFound(new { error = $"User with ID {request.UserId} not found" });

        // Validate space exists if provided
        if (request.SpaceId.HasValue)
        {
            var spaceExists = await _db.Spaces.AnyAsync(t => t.Id == request.SpaceId.Value);
            if (!spaceExists)
                return BadRequest(new { error = $"Space with ID {request.SpaceId.Value} not found." });
        }

        // Validate CA exists if provided, and belongs to the specified space
        if (request.CertificateAuthorityId.HasValue)
        {
            var ca = await _db.CertificateAuthorities.AsNoTracking()
                .FirstOrDefaultAsync(c => c.Id == request.CertificateAuthorityId.Value);
            if (ca == null)
                return BadRequest(new { error = $"Certificate Authority with ID {request.CertificateAuthorityId.Value} not found." });
            if (request.SpaceId.HasValue && ca.SpaceId != request.SpaceId.Value)
                return BadRequest(new { error = $"CA {request.CertificateAuthorityId.Value} does not belong to space {request.SpaceId.Value}." });
        }

        // Rate limit: prevent more than 1000 direct capability grants per user
        var existingCount = await _db.UserCapabilityGrants.CountAsync(ug => ug.UserId == request.UserId);
        if (existingCount >= 1000)
            return BadRequest(new { error = "Maximum of 1000 direct capability grants per user reached." });

        // Controlled-user gate: granting a privilege-controlled capability (e.g. system.manage)
        // promotes a controlled user. A system-super applies it directly (falls through); any
        // other actor must route it through a ControlledUserChange ceremony approved by a quorum
        // that dominates the affected tier.
        var minted = _controlledUserSvc.ClassifyCapabilityGrant(request.Capability, request.CertificateAuthorityId, request.SpaceId);
        if (minted != null && !await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id))
        {
            if (!await _controlledUserSvc.CanInitiateAsync(_currentUser.User.Id, minted.Value))
                return StatusCode(403, new { error = "You cannot grant a privilege above your own tier. A higher-tier admin must initiate this." });

            var targetUsername = await _db.Users
                .Where(u => u.Id == request.UserId)
                .Select(u => u.Username)
                .FirstOrDefaultAsync();

            Guid ceremonyId;
            try
            {
                ceremonyId = await _controlledUserSvc.InitiateCapabilityGrantAsync(
                    request.UserId, targetUsername, request.Capability,
                    request.SpaceId, request.CertificateAuthorityId, request.ResourceType, request.ResourceId,
                    minted.Value, _currentUser.User.Id, _currentUser.User.Username ?? string.Empty);
            }
            catch (ControlledUserInitiationRefusedException ex)
            {
                return Conflict(new { error = ex.Message });
            }

            return Accepted(new
            {
                ceremonyId,
                requiresCeremony = true,
                message = "This grant promotes a controlled user and requires a controlled-user ceremony. "
                          + "Approve via /api/v1/admin/ceremonies/" + ceremonyId + "/approve."
            });
        }

        var grant = new UserCapabilityGrantEntity
        {
            UserId = request.UserId,
            Capability = request.Capability,
            SpaceId = request.SpaceId,
            CertificateAuthorityId = request.CertificateAuthorityId,
            ResourceType = request.ResourceType,
            ResourceId = request.ResourceId,
            GrantedByUserId = _currentUser.User?.Id
        };

        _db.UserCapabilityGrants.Add(grant);
        await _db.SaveChangesAsync();

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "UserCapabilityGrant", grant.Id.ToString(),
            new { grant.UserId, grant.Capability, grant.SpaceId, grant.CertificateAuthorityId, grant.ResourceType, grant.ResourceId },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return CreatedAtAction(nameof(GetAll), new { userId = grant.UserId }, new
        {
            grant.Id,
            grant.UserId,
            grant.Capability,
            grant.SpaceId,
            grant.CertificateAuthorityId,
            grant.ResourceType,
            grant.ResourceId,
            grant.GrantedAt
        });
    }

    /// <summary>
    /// Revokes (deletes) a direct user capability grant by its ID. Requires step-up MFA because
    /// the revocation can lock another admin out of resources mid-session. Revoking a controlled
    /// grant is refused for every caller when no one other than the caller and the grantee would
    /// still dominate its tier; otherwise non-super opens a ceremony. A revocation made here
    /// revokes the user's SSH certificates on an SSH CA they could request from only through
    /// the grant. 401, with nothing changed, when the caller's account cannot be loaded.
    /// </summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [RequireStepUp(StepUpOps.RevokeUserCapability, "id")]
    [ProducesResponseType(typeof(UserGrantMessage), 200)]
    [ProducesResponseType(typeof(UserGrantCeremonyOpened), 202)]
    [ProducesResponseType(404)]
    public async Task<IActionResult> Delete(Guid id)
    {
        await _currentUser.EnsureLoadedAsync();
        if (_currentUser.User == null) return Unauthorized();

        var grant = await _db.UserCapabilityGrants.FindAsync(id);
        if (grant == null)
            return NotFound(new { error = $"User grant with ID {id} not found" });

        // Controlled-user gate (demote): revoking a controlled capability demotes a controlled
        // user — non-super must route it through a ceremony, and we hard-refuse removing the last
        // dominating controlled user of the scope.
        var demoteTier = _controlledUserSvc.ClassifyCapabilityGrant(grant.Capability, grant.CertificateAuthorityId, grant.SpaceId);
        if (demoteTier != null
            && await _controlledUserSvc.CountDominatingControlledUsersAsync(demoteTier.Value, grant.UserId, actorUserId: _currentUser.User.Id) == 0)
            return BadRequest(new { error = "Refusing to remove the last controlled user of this scope." });
        if (demoteTier != null && !await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id))
        {
            if (!await _controlledUserSvc.CanInitiateAsync(_currentUser.User.Id, demoteTier.Value))
                return StatusCode(403, new { error = "You cannot demote a privilege above your own tier." });

            var ceremonyId = await _controlledUserSvc.InitiateChangeAsync(
                new Shared.Models.ControlledUserChangeParameters
                {
                    ChangeType = "RevokeCapability",
                    TargetUserId = grant.UserId,
                    RecordId = grant.Id,
                    Capability = grant.Capability,
                    SpaceId = grant.SpaceId,
                    CertificateAuthorityId = grant.CertificateAuthorityId,
                },
                demoteTier.Value,
                _currentUser.User.Id,
                _currentUser.User.Username ?? string.Empty);

            return Accepted(new
            {
                ceremonyId,
                requiresCeremony = true,
                message = "Revoking this grant demotes a controlled user and requires a controlled-user ceremony. "
                          + "Approve via /api/v1/admin/ceremonies/" + ceremonyId + "/approve."
            });
        }

        _db.UserCapabilityGrants.Remove(grant);
        await _db.SaveChangesAsync();
        if (sshLoginNames != null)
            await sshLoginNames.ReconcileUsersAsync([grant.UserId], "a capability was taken from the user",
                new SshCaActor(_currentUser.User?.Id, _currentUser.User?.Username, HttpContext.Connection.RemoteIpAddress?.ToString()));

        await _audit.LogAsync(AuditActionType.ConfigUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
            "UserCapabilityGrant", id.ToString(),
            new { Action = "Revoked", grant.UserId, grant.Capability },
            HttpContext.Connection.RemoteIpAddress?.ToString());

        return Ok(new { message = $"User grant {id} revoked" });
    }

    /// <summary>
    /// Returns a user's effective permissions aggregated from all sources: direct user grants,
    /// direct role assignments, group memberships with their grants, and group role assignments.
    /// </summary>
    [HttpGet("effective/{userId:guid}")]
    [ProducesResponseType(typeof(UserGrantEffective), 200)]
    [ProducesResponseType(404)]
    public async Task<IActionResult> GetEffective(Guid userId)
    {
        var userExists = await _db.Users.AnyAsync(u => u.Id == userId);
        if (!userExists)
            return NotFound(new { error = $"User with ID {userId} not found" });

        // 1. Direct user grants
        var directGrants = await _db.UserCapabilityGrants
            .AsNoTracking()
            .Where(g => g.UserId == userId)
            .Select(g => new
            {
                g.Id,
                g.Capability,
                g.SpaceId,
                g.CertificateAuthorityId,
                g.ResourceType,
                g.ResourceId,
                g.GrantedAt
            })
            .ToListAsync();

        // 2. Direct role assignments on the user (GroupId is null)
        var userRoleAssignments = await _db.RoleAssignments
            .AsNoTracking()
            .Include(ra => ra.Role)
                .ThenInclude(r => r.Capabilities)
            .Where(ra => ra.UserId == userId && ra.GroupId == null)
            .ToListAsync();

        var roleAssignments = userRoleAssignments.Select(ra => new
        {
            RoleName = ra.Role.Name,
            Capabilities = ra.Role.Capabilities.Select(c => new
            {
                c.Capability,
                c.ResourceType,
                c.ResourceId
            }),
            Scope = new
            {
                ra.SpaceId,
                ra.CertificateAuthorityId
            }
        }).ToList();

        // 3. Group memberships -> group direct grants + group role assignments
        var groupMembershipIds = await _db.CaGroupMembers
            .AsNoTracking()
            .Where(m => m.UserId == userId)
            .Select(m => m.GroupId)
            .ToListAsync();

        var groups = await _db.CaGroups
            .AsNoTracking()
            .Where(g => groupMembershipIds.Contains(g.Id))
            .ToListAsync();

        var groupDirectGrants = await _db.CapabilityGrants
            .AsNoTracking()
            .Where(cg => groupMembershipIds.Contains(cg.GroupId))
            .ToListAsync();

        var groupRoleAssignments = await _db.RoleAssignments
            .AsNoTracking()
            .Include(ra => ra.Role)
                .ThenInclude(r => r.Capabilities)
            .Where(ra => ra.GroupId != null && groupMembershipIds.Contains(ra.GroupId.Value))
            .ToListAsync();

        var groupMemberships = groups.Select(g => new
        {
            GroupName = g.DisplayName ?? g.Name,
            DirectCapabilities = groupDirectGrants
                .Where(cg => cg.GroupId == g.Id)
                .Select(cg => new
                {
                    cg.Capability,
                    cg.ResourceType,
                    cg.ResourceId
                }),
            RoleAssignments = groupRoleAssignments
                .Where(ra => ra.GroupId == g.Id)
                .Select(ra => new
                {
                    RoleName = ra.Role.Name,
                    Capabilities = ra.Role.Capabilities.Select(c => new
                    {
                        c.Capability,
                        c.ResourceType,
                        c.ResourceId
                    }),
                    Scope = new
                    {
                        ra.SpaceId,
                        ra.CertificateAuthorityId
                    }
                })
        }).ToList();

        return Ok(new
        {
            UserId = userId,
            DirectGrants = directGrants,
            RoleAssignments = roleAssignments,
            GroupMemberships = groupMemberships
        });
    }
}

/// <summary>
/// Request body for creating a direct user capability grant. An unknown field (such as
/// <c>tenantId</c>) is refused with 400.
/// </summary>
[System.Text.Json.Serialization.JsonUnmappedMemberHandling(System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow)]
public class CreateUserGrantRequest
{
    /// <summary>The user to grant the capability to.</summary>
    public Guid UserId { get; set; }

    /// <summary>The capability to grant, one the capability catalog lists.</summary>
    public string Capability { get; set; } = string.Empty;

    /// <summary>Optional: the space where the grant applies. With neither this nor a CA, it applies at system scope.</summary>
    public Guid? SpaceId { get; set; }

    /// <summary>Optional: the CA where the grant applies.</summary>
    public Guid? CertificateAuthorityId { get; set; }

    /// <summary>For a grant limited to one profile: <c>CertProfile</c>, <c>SigningProfile</c> or <c>RequestProfile</c>.</summary>
    public string? ResourceType { get; set; }

    /// <summary>For a grant limited to one profile: the profile's id.</summary>
    public Guid? ResourceId { get; set; }
}

/// <summary>A capability granted to a user directly, outside any group or role.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="UserId"/>
/// <param name="Capability"/>
/// <param name="SpaceId">The space where the grant applies; null with no CA for system scope.</param>
/// <param name="CertificateAuthorityId">The CA where the grant applies; null when it is not limited to one CA.</param>
/// <param name="ResourceType">For a grant limited to one profile: <c>CertProfile</c>, <c>SigningProfile</c> or <c>RequestProfile</c>.</param>
/// <param name="ResourceId">For a grant limited to one profile: the profile's id.</param>
/// <param name="GrantedAt"/>
public sealed record UserGrantItem(
    Guid Id,
    Guid UserId,
    string Capability,
    Guid? SpaceId,
    Guid? CertificateAuthorityId,
    string? ResourceType,
    Guid? ResourceId,
    DateTime GrantedAt);

/// <summary>The change was not applied: a controlled-user ceremony was opened for it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CeremonyId">The ceremony to approve.</param>
/// <param name="RequiresCeremony">Always true.</param>
/// <param name="Message"/>
public sealed record UserGrantCeremonyOpened(Guid CeremonyId, bool RequiresCeremony, string Message);

/// <summary>A confirmation message.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record UserGrantMessage(string Message);

/// <summary>A user's effective permissions from every source: direct grants, direct role assignments and group memberships.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record UserGrantEffective(
    Guid UserId,
    IReadOnlyList<UserGrantDirectGrant> DirectGrants,
    IReadOnlyList<UserGrantRoleAssignment> RoleAssignments,
    IReadOnlyList<UserGrantGroupMembership> GroupMemberships);

/// <summary>A capability granted to the user directly.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record UserGrantDirectGrant(
    Guid Id,
    string Capability,
    Guid? SpaceId,
    Guid? CertificateAuthorityId,
    string? ResourceType,
    Guid? ResourceId,
    DateTime GrantedAt);

/// <summary>A role assigned to the user or to one of the user's groups, with the capabilities it carries.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record UserGrantRoleAssignment(
    string RoleName,
    IReadOnlyList<UserGrantCapability> Capabilities,
    UserGrantScope Scope);

/// <summary>A capability, optionally limited to one profile.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record UserGrantCapability(
    string Capability,
    string? ResourceType,
    Guid? ResourceId);

/// <summary>Where a role assignment applies; both null for system scope.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
public sealed record UserGrantScope(
    Guid? SpaceId,
    Guid? CertificateAuthorityId);

/// <summary>A group the user belongs to, with the capabilities and roles it gives.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="GroupName">The group's display name.</param>
/// <param name="DirectCapabilities">Capabilities granted to the group directly.</param>
/// <param name="RoleAssignments">Roles assigned to the group.</param>
public sealed record UserGrantGroupMembership(
    string GroupName,
    IReadOnlyList<UserGrantCapability> DirectCapabilities,
    IReadOnlyList<UserGrantRoleAssignment> RoleAssignments);
