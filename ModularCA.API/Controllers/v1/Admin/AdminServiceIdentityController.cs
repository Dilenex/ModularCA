using System.Text.Json.Serialization;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.API.Filters;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Service identities: accounts that hold permissions for a non-person caller, such as the
/// enrollment identity a Kerberos realm acts as, and that can never sign in. Each lives at
/// system, space or CA scope; managing one needs <c>ca.manage</c> at that scope, and its
/// groups must lie within it.
/// </summary>
[ApiController]
[Route("api/v1/admin/service-identities")]
[Authorize]
[NodeRole(ProcessRole.Control)]
[AccessRule("ca.manage at its scope", "A system administrator, or a holder of ca.manage at the identity's scope: at system scope for a system identity, space-wide for a space's, on the CA for a CA's. The list holds only the identities the caller may manage; another is 404 to read and 403 to change.")]
public class AdminServiceIdentityController(
    ServiceIdentityService identities,
    ICurrentUserService currentUser,
    IAuditService audit,
    ModularCADbContext db) : ControllerBase
{
    /// <summary>The identities the caller may manage, with scope names and groups.</summary>
    [HttpGet]
    [ProducesResponseType(typeof(IReadOnlyList<ServiceIdentityItem>), 200)]
    public async Task<IActionResult> List()
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var list = await identities.ListAsync(currentUser.User.Id);
        return Ok(await ProjectAsync(list));
    }

    /// <summary>One identity.</summary>
    [HttpGet("{id:guid}")]
    [ProducesResponseType(typeof(ServiceIdentityItem), 200)]
    public async Task<IActionResult> Get(Guid id)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        var user = await identities.GetAsync(id);
        if (user == null || !await identities.MayManageAsync(currentUser.User.Id, ServiceIdentityService.ScopeOf(user))) return NotFound();
        return Ok((await ProjectAsync([user]))[0]);
    }

    /// <summary>Creates an identity. No password exists for it, ever.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.CreateUser)]
    [ProducesResponseType(typeof(ServiceIdentityItem), 200)]
    public async Task<IActionResult> Create([FromBody] ServiceIdentityRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        try
        {
            var user = await identities.CreateAsync(currentUser.User.Id,
                new ServiceIdentitySpec(request.Username, request.DisplayName, request.Description,
                    new ServiceIdentityScope(request.SpaceId, request.CaId), request.GroupIds ?? []));
            await LogAsync(AuditActionType.ServiceIdentityCreated, user, new { user.Username, user.ServiceScopeSpaceId, user.ServiceScopeCaId, request.GroupIds });
            return Ok((await ProjectAsync([(await identities.GetAsync(user.Id))!]))[0]);
        }
        catch (UnauthorizedAccessException ex) { return StatusCode(403, new { error = ex.Message }); }
        catch (InvalidOperationException ex) { return BadRequest(new { error = ex.Message }); }
    }

    /// <summary>Changes display name, description and the active flag. A body without <c>isActive</c> leaves the flag as it is.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [RequireStepUp(StepUpOps.UpdateUser, "id")]
    [ProducesResponseType(typeof(ServiceIdentityItem), 200)]
    public async Task<IActionResult> Update(Guid id, [FromBody] ServiceIdentityUpdateRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        try
        {
            var user = await identities.UpdateAsync(currentUser.User.Id, id, request.DisplayName, request.Description, request.IsActive);
            await LogAsync(AuditActionType.ServiceIdentityUpdated, user, new { user.Username, user.IsActive });
            return Ok((await ProjectAsync([(await identities.GetAsync(id))!]))[0]);
        }
        catch (KeyNotFoundException) { return NotFound(); }
        catch (UnauthorizedAccessException ex) { return StatusCode(403, new { error = ex.Message }); }
    }

    /// <summary>Replaces the identity's group memberships.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}/groups")]
    [RequireStepUp(StepUpOps.UpdateUserGroups, "id")]
    [ProducesResponseType(typeof(ServiceIdentityItem), 200)]
    public async Task<IActionResult> SetGroups(Guid id, [FromBody] ServiceIdentityGroupsRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        try
        {
            var user = await identities.SetGroupsAsync(currentUser.User.Id, id, request.GroupIds ?? []);
            await LogAsync(AuditActionType.ServiceIdentityGroupsChanged, user, new { user.Username, request.GroupIds });
            return Ok((await ProjectAsync([user]))[0]);
        }
        catch (KeyNotFoundException) { return NotFound(); }
        catch (UnauthorizedAccessException ex) { return StatusCode(403, new { error = ex.Message }); }
        catch (InvalidOperationException ex) { return BadRequest(new { error = ex.Message }); }
    }

    /// <summary>Deletes the identity. Refused while a Kerberos realm acts as it.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [RequireStepUp(StepUpOps.DeleteUser, "id")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Delete(Guid id)
    {
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User == null) return Unauthorized();
        try
        {
            var user = await identities.GetAsync(id);
            if (user == null) return NotFound();
            await identities.DeleteAsync(currentUser.User.Id, id);
            await LogAsync(AuditActionType.ServiceIdentityDeleted, user, new { user.Username });
            return NoContent();
        }
        catch (KeyNotFoundException) { return NotFound(); }
        catch (UnauthorizedAccessException ex) { return StatusCode(403, new { error = ex.Message }); }
        catch (InvalidOperationException ex) { return BadRequest(new { error = ex.Message }); }
    }

    private Task LogAsync(string action, UserEntity user, object details)
        => audit.LogAsync(action, currentUser.User?.Id, currentUser.User?.Username, "User", user.Id.ToString(), details,
            HttpContext.Connection.RemoteIpAddress?.ToString(), certificateAuthorityId: user.ServiceScopeCaId, spaceId: user.ServiceScopeSpaceId);

    private async Task<List<object>> ProjectAsync(IReadOnlyList<UserEntity> users)
    {
        var spaceIds = users.Select(u => u.ServiceScopeSpaceId).Where(t => t != null).Select(t => t!.Value).Distinct().ToList();
        var caIds = users.Select(u => u.ServiceScopeCaId).Where(c => c != null).Select(c => c!.Value).Distinct().ToList();
        var spaces = await db.Spaces.AsNoTracking().IgnoreQueryFilters().Where(t => spaceIds.Contains(t.Id)).ToDictionaryAsync(t => t.Id, t => t.Name);
        var cas = await db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters().Where(c => caIds.Contains(c.Id)).ToDictionaryAsync(c => c.Id, c => c.Label);
        return users.Select(u => (object)new
        {
            u.Id,
            u.Username,
            u.DisplayName,
            u.Description,
            u.IsActive,
            u.CreatedAt,
            Scope = u.ServiceScopeCaId != null ? "ca" : u.ServiceScopeSpaceId != null ? "space" : "system",
            SpaceId = u.ServiceScopeSpaceId,
            SpaceName = u.ServiceScopeSpaceId is Guid t && spaces.TryGetValue(t, out var tn) ? tn : null,
            CaId = u.ServiceScopeCaId,
            CaLabel = u.ServiceScopeCaId is Guid c && cas.TryGetValue(c, out var cl) ? cl : null,
            Groups = (u.GroupMemberships ?? []).Where(m => m.Group != null).Select(m => new
            {
                GroupId = m.GroupId,
                m.Group!.Name,
                m.Group.DisplayName,
                m.Group.CertificateAuthorityId,
                m.Group.SpaceId,
                m.Group.TemplateName,
            }),
        }).ToList();
    }
}

/// <summary>
/// Body for creating a service identity. Exactly one of the scope fields, or neither for a system
/// identity. An unknown member (such as <c>tenantId</c>) is refused with 400, never read as no space.
/// </summary>
[JsonUnmappedMemberHandling(JsonUnmappedMemberHandling.Disallow)]
public class ServiceIdentityRequest
{
    /// <summary>Account name, 3 to 64 characters with no spaces or <c>@</c>; must not be taken by any user.</summary>
    public string Username { get; set; } = string.Empty;
    /// <summary>Name shown in the console; empty uses <see cref="Username"/>.</summary>
    public string? DisplayName { get; set; }
    /// <summary>What the identity is for; optional.</summary>
    public string? Description { get; set; }
    /// <summary>Space scope. Ignored when <see cref="CaId"/> is set, since a CA carries its space.</summary>
    public Guid? SpaceId { get; set; }
    /// <summary>CA scope.</summary>
    public Guid? CaId { get; set; }
    /// <summary>Groups to put the identity in; each must lie within its scope. Null means none.</summary>
    public List<Guid>? GroupIds { get; set; }
}

/// <summary>Body for updating a service identity's non-structural fields.</summary>
public class ServiceIdentityUpdateRequest
{
    /// <summary>Name shown in the console; empty resets it to the username.</summary>
    public string? DisplayName { get; set; }
    /// <summary>What the identity is for; null clears it.</summary>
    public string? Description { get; set; }
    /// <summary>
    /// Whether the identity may act; deactivating it also revokes its live SSH certificates. Null,
    /// or left out, keeps the flag as it is: up to 0.4.5 an update without it switched a disabled
    /// identity back on.
    /// </summary>
    public bool? IsActive { get; set; }
}

/// <summary>Body for replacing a service identity's group memberships.</summary>
public class ServiceIdentityGroupsRequest
{
    /// <summary>The complete set of groups the identity should belong to, each within its scope; null or empty removes every membership. Leaving a group revokes SSH certificates that relied on a login name it gave.</summary>
    public List<Guid>? GroupIds { get; set; }
}

/// <summary>A service identity with its scope and groups.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id"/>
/// <param name="Username"/>
/// <param name="DisplayName"/>
/// <param name="Description"/>
/// <param name="IsActive"/>
/// <param name="CreatedAt"/>
/// <param name="Scope"><c>system</c>, <c>space</c> or <c>ca</c>.</param>
/// <param name="SpaceId">The space the identity is scoped to; null for a system identity.</param>
/// <param name="SpaceName">That space's name; null when there is none.</param>
/// <param name="CaId">The CA the identity is scoped to; null for a system or space identity.</param>
/// <param name="CaLabel">That CA's label; null when there is none.</param>
/// <param name="Groups">The groups the identity belongs to.</param>
public sealed record ServiceIdentityItem(
    Guid Id,
    string Username,
    string? DisplayName,
    string? Description,
    bool IsActive,
    DateTime CreatedAt,
    string Scope,
    Guid? SpaceId,
    string? SpaceName,
    Guid? CaId,
    string? CaLabel,
    IReadOnlyList<ServiceIdentityGroupItem> Groups);

/// <summary>A group a service identity belongs to.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="GroupId"/>
/// <param name="Name"/>
/// <param name="DisplayName"/>
/// <param name="CertificateAuthorityId">The CA the group is scoped to; null for a group that is not CA-scoped.</param>
/// <param name="SpaceId">The space the group belongs to; null for a system group.</param>
/// <param name="TemplateName"/>
public sealed record ServiceIdentityGroupItem(
    Guid GroupId,
    string Name,
    string DisplayName,
    Guid? CertificateAuthorityId,
    Guid? SpaceId,
    string? TemplateName);
