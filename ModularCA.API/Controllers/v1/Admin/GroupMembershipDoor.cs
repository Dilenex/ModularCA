using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Middleware;
using ModularCA.Auth.Authorization;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>How one membership change came out.</summary>
public enum MembershipOutcome
{
    /// <summary>The membership was added or removed.</summary>
    Applied,
    /// <summary>A controlled-user ceremony was opened instead.</summary>
    Ceremony,
    /// <summary>The account is already a member.</summary>
    AlreadyMember,
    /// <summary>The account is not a member.</summary>
    NotMember,
    /// <summary>No such group, or one outside the caller's view.</summary>
    GroupNotFound,
    /// <summary>No such account, or one the caller cannot see.</summary>
    UserNotFound,
    /// <summary>The caller's own membership.</summary>
    Self,
    /// <summary>The caller may not change this group's members.</summary>
    Denied,
    /// <summary>A service identity into a system group.</summary>
    ServiceIdentityInSystemGroup,
    /// <summary>The account's last holding, removed by a caller below system scope.</summary>
    Stranded,
    /// <summary>The last controlled user of the group's scope.</summary>
    LastControlledUser,
    /// <summary>The ceremony could not be opened.</summary>
    CeremonyRefused,
}

/// <summary>One membership change's outcome, with the refusal text, the ceremony and the account's name where they apply.</summary>
public sealed record MembershipResult(MembershipOutcome Outcome, string? Message = null, Guid? CeremonyId = null, string? Username = null);

/// <summary>
/// The one rule for adding a member to a group and removing one, behind both doors: the group
/// routes (<c>/api/v1/admin/groups/{id}/members</c>) and the account routes
/// (<c>/api/v1/admin/users/{id}/groups</c>). Each change is decided in this order, with the same
/// status and wording on either door:
/// <list type="number">
/// <item>Nobody changes their own membership (400).</item>
/// <item>The account must be one the caller may see in the user directory (<see cref="UserDirectoryVisibility"/>, 404, as a missing id).</item>
/// <item>The group must exist inside the caller's <c>group.view</c> fence (404, as a missing id).</item>
/// <item>The caller needs the right on the group's own scope (<see cref="GroupAssignmentAccess"/>, 403).</item>
/// <item>Adding: a service identity never joins a system group (400), and an existing member is 409.
/// Removing: a non-member is 404, an account's last holding is not removed below system scope
/// (409, <see cref="UserAdministrationAccess.StrandRefusalAsync"/>), and the last controlled user
/// of the scope is not removed (400).</item>
/// <item>A change to a group that confers a controlled tier, by anyone but a system-super, opens a
/// controlled-user ceremony (202) instead of applying.</item>
/// </list>
/// An applied change drops the member's cached security stamp, so the next request sees the new
/// groups through the token's group hash; a removal revokes the SSH certificates the member held
/// only through the group. Both are audited against the group.
/// </summary>
public sealed class GroupMembershipDoor(
    ModularCADbContext db,
    ICaGroupAuthorizationService auth,
    IControlledUserCeremonyService controlled,
    IDistributedCache cache,
    IAuditService audit,
    ISshLoginNameService? sshLoginNames,
    HttpContext http,
    UserEntity caller)
{
    /// <summary>The most changes one batch request may carry.</summary>
    public const int BatchLimit = 200;

    private SpaceFence Fence => SpaceFence.From(http, Capabilities.GroupView);
    private string? Ip => http.Connection.RemoteIpAddress?.ToString();

    /// <summary>The group, or null when it does not exist or lies outside the caller's fence.</summary>
    public async Task<CaGroupEntity?> FindGroupAsync(Guid groupId)
    {
        var group = await db.CaGroups.FindAsync(groupId);
        return group != null && Fence.Allows(group.SpaceId) ? group : null;
    }

    /// <summary>Steps 1 to 4 of the rule: the refusal, or the account and the group when they pass.</summary>
    private async Task<(MembershipResult? Refused, UserEntity? User, CaGroupEntity? Group)> CommonAsync(Guid groupId, Guid userId)
    {
        if (userId == caller.Id)
            return (new MembershipResult(MembershipOutcome.Self, "You cannot modify your own group membership. Ask a system-super admin to do it."), null, null);
        var user = await db.Users.FindAsync(userId);
        if (user == null || !await UserDirectoryVisibility.IsVisibleAsync(db, Fence, userId))
            return (new MembershipResult(MembershipOutcome.UserNotFound, "User not found"), null, null);
        var group = await FindGroupAsync(groupId);
        if (group == null)
            return (new MembershipResult(MembershipOutcome.GroupNotFound, "Group not found"), null, null);
        if (await GroupAssignmentAccess.RefusalAsync(auth, controlled, caller.Id, group) is { } refusal)
            return (new MembershipResult(MembershipOutcome.Denied, refusal), null, null);
        return (null, user, group);
    }

    /// <summary>
    /// Adds <paramref name="userId"/> to <paramref name="groupId"/> by the rule. In a batch
    /// (<paramref name="bulk"/>) a ceremony nobody else could approve is reported as refused; a
    /// single request lets that refusal through to the response it has always had.
    /// </summary>
    public async Task<MembershipResult> AddAsync(Guid groupId, Guid userId, bool bulk)
    {
        var (refused, user, found) = await CommonAsync(groupId, userId);
        if (refused != null) return refused;
        var group = found!;
        if (user!.IsServiceIdentity && group.IsSystemGroup)
            return new MembershipResult(MembershipOutcome.ServiceIdentityInSystemGroup, "A service identity cannot be a member of a system group.", Username: user.Username);
        if (await db.CaGroupMembers.AnyAsync(m => m.GroupId == group.Id && m.UserId == userId))
            return new MembershipResult(MembershipOutcome.AlreadyMember, "User is already a member of this group", Username: user.Username);

        var tier = await controlled.ClassifyGroupAsync(group);
        if (tier != null && !await controlled.IsSuperAsync(caller.Id))
        {
            try
            {
                var ceremonyId = await controlled.InitiateChangeAsync(
                    new ModularCA.Shared.Models.ControlledUserChangeParameters
                    {
                        ChangeType = "AddGroupMember", TargetUserId = userId, TargetUsername = user.Username,
                        GroupId = group.Id, CertificateAuthorityId = group.CertificateAuthorityId,
                    },
                    tier.Value, caller.Id, caller.Username ?? string.Empty);
                return new MembershipResult(MembershipOutcome.Ceremony, CeremonyId: ceremonyId, Username: user.Username);
            }
            catch (ControlledUserInitiationRefusedException ex)
            {
                return new MembershipResult(MembershipOutcome.CeremonyRefused, ex.Message, Username: user.Username);
            }
            catch (ModularCA.Shared.Errors.CeremonyQuorumUnreachableException ex) when (bulk)
            {
                return new MembershipResult(MembershipOutcome.CeremonyRefused, ex.Message, Username: user.Username);
            }
        }

        db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = group.Id, UserId = userId, AddedByUserId = caller.Id });
        await db.SaveChangesAsync();
        await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(cache, userId);
        await audit.LogAsync(AuditActionType.GroupMemberAdded, caller.Id, caller.Username, "CaGroup", group.Id.ToString(),
            new { MemberUserId = userId, MemberUsername = user.Username, TargetGroup = group.Name, group.IsSystemGroup, Bulk = bulk }, Ip, spaceId: group.IsSystemGroup ? null : group.SpaceId);
        return new MembershipResult(MembershipOutcome.Applied, Username: user.Username);
    }

    /// <summary>Removes <paramref name="userId"/> from <paramref name="groupId"/> by the rule; <paramref name="bulk"/> as for <see cref="AddAsync"/>.</summary>
    public async Task<MembershipResult> RemoveAsync(Guid groupId, Guid userId, bool bulk)
    {
        var (refused, user, found) = await CommonAsync(groupId, userId);
        if (refused != null) return refused;
        var group = found!;
        var membership = await db.CaGroupMembers.FirstOrDefaultAsync(m => m.GroupId == group.Id && m.UserId == userId);
        if (membership == null)
            return new MembershipResult(MembershipOutcome.NotMember, "Membership not found", Username: user!.Username);
        if (await UserAdministrationAccess.StrandRefusalAsync(db, auth, controlled, caller.Id, userId, group.Id) is { } stranded)
            return new MembershipResult(MembershipOutcome.Stranded, stranded, Username: user!.Username);

        var tier = await controlled.ClassifyGroupAsync(group);
        if (tier != null && await controlled.CountDominatingControlledUsersAsync(tier.Value, userId, actorUserId: caller.Id) == 0)
            return new MembershipResult(MembershipOutcome.LastControlledUser, "Refusing to remove the last controlled user of this scope.", Username: user!.Username);
        if (tier != null && !await controlled.IsSuperAsync(caller.Id))
        {
            try
            {
                var ceremonyId = await controlled.InitiateChangeAsync(
                    new ModularCA.Shared.Models.ControlledUserChangeParameters
                    {
                        ChangeType = "RemoveGroupMember", TargetUserId = userId, TargetUsername = user!.Username,
                        GroupId = group.Id, CertificateAuthorityId = group.CertificateAuthorityId,
                    },
                    tier.Value, caller.Id, caller.Username ?? string.Empty);
                return new MembershipResult(MembershipOutcome.Ceremony, CeremonyId: ceremonyId, Username: user.Username);
            }
            catch (ControlledUserInitiationRefusedException ex)
            {
                return new MembershipResult(MembershipOutcome.CeremonyRefused, ex.Message, Username: user!.Username);
            }
            catch (ModularCA.Shared.Errors.CeremonyQuorumUnreachableException ex) when (bulk)
            {
                return new MembershipResult(MembershipOutcome.CeremonyRefused, ex.Message, Username: user!.Username);
            }
        }

        db.CaGroupMembers.Remove(membership);
        await db.SaveChangesAsync();
        await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(cache, userId);
        if (sshLoginNames != null)
            await sshLoginNames.ReconcileUsersAsync([userId], "the user left a group", new SshCaActor(caller.Id, caller.Username, Ip));
        await audit.LogAsync(AuditActionType.GroupMemberRemoved, caller.Id, caller.Username, "CaGroup", group.Id.ToString(),
            new { MemberUserId = userId, MemberUsername = user!.Username, TargetGroup = group.Name, group.IsSystemGroup, Bulk = bulk }, Ip, spaceId: group.IsSystemGroup ? null : group.SpaceId);
        return new MembershipResult(MembershipOutcome.Applied, Username: user.Username);
    }

    /// <summary>The response of a single-change route: the same status and wording on both doors.</summary>
    public static IActionResult Respond(MembershipResult r, bool adding) => r.Outcome switch
    {
        MembershipOutcome.Applied => new OkObjectResult(new { message = adding ? $"{r.Username} added to the group" : $"{r.Username} removed from the group" }),
        MembershipOutcome.Ceremony => new AcceptedResult((string?)null, new
        {
            ceremonyId = r.CeremonyId,
            requiresCeremony = true,
            message = (adding ? "Adding this member promotes" : "Removing this member demotes")
                      + " a controlled user and requires a controlled-user ceremony. Approve via /api/v1/admin/ceremonies/" + r.CeremonyId + "/approve.",
        }),
        MembershipOutcome.GroupNotFound => new NotFoundObjectResult(new { error = r.Message ?? "Group not found" }),
        MembershipOutcome.UserNotFound => new NotFoundObjectResult(new { error = r.Message }),
        MembershipOutcome.NotMember => new NotFoundObjectResult(new { error = r.Message }),
        MembershipOutcome.Denied => new ObjectResult(new { error = r.Message }) { StatusCode = 403 },
        MembershipOutcome.AlreadyMember or MembershipOutcome.Stranded or MembershipOutcome.CeremonyRefused
            => new ConflictObjectResult(new { error = r.Message }),
        _ => new BadRequestObjectResult(new { error = r.Message }),
    };

    /// <summary>A result's status in a batch answer.</summary>
    public static string BatchStatus(MembershipResult r) => r.Outcome switch
    {
        MembershipOutcome.Applied => "applied",
        MembershipOutcome.Ceremony => "ceremony",
        MembershipOutcome.AlreadyMember => "already_member",
        MembershipOutcome.NotMember or MembershipOutcome.GroupNotFound or MembershipOutcome.UserNotFound => "not_found",
        MembershipOutcome.Self or MembershipOutcome.Denied => "denied",
        MembershipOutcome.LastControlledUser => "last_user",
        _ => "refused",
    };

    /// <summary>The error a batch answer carries for a result, where the status alone does not say why.</summary>
    public static string? BatchError(MembershipResult r) => BatchStatus(r) == "refused" ? r.Message : null;
}
