using ModularCA.API.Filters;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.AccessBadges;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// An administrator managing another user's access badges: issuing a badge is how an
/// administrator hands someone a narrowed way of working without touching their grants.
/// The same rule applies as for self-management: a badge keeps only sources that user holds.
/// Creating, replacing or deleting a badge of a system-super needs a caller who is system-super.
/// </summary>
[ApiController]
[Route("api/v1/admin/users/{userId:guid}/badges")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminUserBadgesController(
    ModularCADbContext db,
    ICurrentUserService currentUser,
    AccessBadgeService badges,
    IAuditService audit,
    IControlledUserCeremonyService controlledUserSvc) : ControllerBase
{
    private Task<bool> UserExistsAsync(Guid userId) => db.Users.AnyAsync(u => u.Id == userId);

    /// <summary>
    /// 403 when <paramref name="userId"/> is system-super (by account, whatever badge they wear)
    /// and the caller is not system-super under the badge they wear; null otherwise. A system
    /// admin could otherwise set a super's default badge, which decides what the super's next
    /// session can do.
    /// </summary>
    private async Task<IActionResult?> RefuseSuperTargetAsync(Guid userId)
    {
        if (!await db.CaGroupMembers.AnyAsync(m => m.UserId == userId && m.Group.IsSystemTierSuper))
            return null;
        await currentUser.EnsureLoadedAsync();
        if (currentUser.User != null && await controlledUserSvc.IsSuperAsync(currentUser.User.Id))
            return null;
        return StatusCode(403, new { error = "Only a system super-administrator can change the badges of a system super-administrator." });
    }

    private async Task AuditAsync(string action, Guid userId, Guid badgeId, object? details = null)
    {
        await currentUser.EnsureLoadedAsync();
        await audit.LogAsync(action, currentUser.User?.Id, currentUser.User?.Username, "AccessBadge", badgeId.ToString(),
            details: details == null ? new { ForUserId = userId } : new { ForUserId = userId, Badge = details },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
    }

    /// <summary>The user's badges.</summary>
    [HttpGet]
    [ProducesResponseType(typeof(List<AccessBadgeDto>), 200)]
    public async Task<IActionResult> List(Guid userId)
    {
        if (!await UserExistsAsync(userId)) return NotFound();
        return Ok(await badges.ListAsync(userId));
    }

    /// <summary>The grant sources the user holds and may have on a badge.</summary>
    [HttpGet("sources")]
    [ProducesResponseType(typeof(List<AccessBadgeSourceOptionDto>), 200)]
    public async Task<IActionResult> Sources(Guid userId)
    {
        if (!await UserExistsAsync(userId)) return NotFound();
        return Ok(await badges.ListSourceOptionsAsync(userId));
    }

    /// <summary>Creates a badge for the user; 403 for a system-super's unless the caller is system-super.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPost]
    [RequireStepUp(StepUpOps.ManageUserBadge, "userId")]
    [ProducesResponseType(typeof(AccessBadgeDto), 200)]
    public async Task<IActionResult> Create(Guid userId, [FromBody] AccessBadgeWriteRequest request)
    {
        if (!await UserExistsAsync(userId)) return NotFound();
        if (await RefuseSuperTargetAsync(userId) is { } refused) return refused;
        await currentUser.EnsureLoadedAsync();
        try
        {
            var created = await badges.CreateAsync(userId, request, currentUser.User?.Id);
            await AuditAsync(AuditActionType.BadgeCreated, userId, created.Id, new { created.Name, Sources = created.Sources.Count, created.IsDefault });
            return Ok(created);
        }
        catch (AccessBadgeService.BadgeValidationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>Replaces one of the user's badges; 403 for a system-super's unless the caller is system-super.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut("{id:guid}")]
    [RequireStepUp(StepUpOps.ManageUserBadge, "userId")]
    [ProducesResponseType(typeof(AccessBadgeDto), 200)]
    public async Task<IActionResult> Update(Guid userId, Guid id, [FromBody] AccessBadgeWriteRequest request)
    {
        if (await RefuseSuperTargetAsync(userId) is { } refused) return refused;
        try
        {
            var updated = await badges.UpdateAsync(userId, id, request);
            if (updated == null) return NotFound();
            await AuditAsync(AuditActionType.BadgeUpdated, userId, id, new { updated.Name, Sources = updated.Sources.Count, updated.IsDefault });
            return Ok(updated);
        }
        catch (AccessBadgeService.BadgeValidationException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }

    /// <summary>Deletes one of the user's badges; 403 for a system-super's unless the caller is system-super.</summary>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpDelete("{id:guid}")]
    [RequireStepUp(StepUpOps.ManageUserBadge, "userId")]
    [ProducesResponseType(204)]
    public async Task<IActionResult> Delete(Guid userId, Guid id)
    {
        if (await RefuseSuperTargetAsync(userId) is { } refused) return refused;
        if (!await badges.DeleteAsync(userId, id)) return NotFound();
        await AuditAsync(AuditActionType.BadgeDeleted, userId, id);
        return NoContent();
    }
}
