using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Auth.Authorization;

/// <summary>
/// Which accounts, and which of their groups, a caller may see in the user directory. Users carry
/// no space of their own; their spaces come from their group memberships and from space- or
/// CA-scoped grants and roles on the user. An account is visible when one of those lies inside
/// the caller's <c>group.view</c> <see cref="SpaceFence"/> (an instance group, an instance CA or a
/// global grant needs instance scope). An account with none is visible only to an instance-wide
/// caller. The user list, the single-account reads and every membership write apply this one rule.
/// </summary>
public static class UserDirectoryVisibility
{
    /// <summary>
    /// The groups inside <paramref name="fence"/>; null when the fence is instance-wide, meaning
    /// every group.
    /// </summary>
    public static async Task<HashSet<Guid>?> VisibleGroupIdsAsync(ModularCADbContext db, SpaceFence fence)
    {
        if (fence.InstanceWide)
            return null;
        if (fence.IsEmpty)
            return [];
        return await db.CaGroups.AsNoTracking()
            .Where(fence.Predicate<CaGroupEntity>(g => g.SpaceId))
            .Select(g => g.Id)
            .ToHashSetAsync();
    }

    /// <summary>The space of each CA in <paramref name="caIds"/> (null for an instance CA); a CA that does not exist is absent.</summary>
    public static async Task<Dictionary<Guid, Guid?>> CaSpacesAsync(ModularCADbContext db, IReadOnlyCollection<Guid> caIds)
        => caIds.Count == 0
            ? []
            : await db.CertificateAuthorities.AsNoTracking()
                .Where(ca => caIds.Contains(ca.Id))
                .ToDictionaryAsync(ca => ca.Id, ca => ca.SpaceId);

    /// <summary>
    /// Whether a grant or role on a user at <paramref name="spaceId"/> or <paramref name="caId"/>
    /// lies inside <paramref name="fence"/>: a CA's by the CA's space (from
    /// <paramref name="caSpaces"/>; an unknown CA never does), otherwise its space, where none
    /// means the instance.
    /// </summary>
    public static bool Allows(SpaceFence fence, Guid? spaceId, Guid? caId, IReadOnlyDictionary<Guid, Guid?> caSpaces)
        => caId is Guid ca
            ? caSpaces.TryGetValue(ca, out var caSpace) && fence.Allows(caSpace)
            : fence.Allows(spaceId);

    /// <summary>
    /// The accounts among <paramref name="userIds"/> that a grant or a role on the user (not a
    /// group) places inside <paramref name="fence"/>.
    /// </summary>
    public static async Task<HashSet<Guid>> VisibleThroughGrantsAsync(ModularCADbContext db, SpaceFence fence, IReadOnlyCollection<Guid> userIds)
    {
        var grantScopes = await db.UserCapabilityGrants.AsNoTracking()
            .Where(g => userIds.Contains(g.UserId))
            .Select(g => new { g.UserId, g.SpaceId, g.CertificateAuthorityId })
            .ToListAsync();
        var roleScopes = await db.RoleAssignments.AsNoTracking()
            .Where(r => r.UserId != null && r.GroupId == null && userIds.Contains(r.UserId!.Value))
            .Select(r => new { UserId = r.UserId!.Value, r.SpaceId, r.CertificateAuthorityId })
            .ToListAsync();
        var scopes = grantScopes.Select(g => (g.UserId, g.SpaceId, g.CertificateAuthorityId))
            .Concat(roleScopes.Select(r => (r.UserId, r.SpaceId, r.CertificateAuthorityId)))
            .ToList();
        var caSpaces = await CaSpacesAsync(db, scopes.Where(s => s.CertificateAuthorityId != null).Select(s => s.CertificateAuthorityId!.Value).Distinct().ToList());
        return scopes.Where(s => Allows(fence, s.SpaceId, s.CertificateAuthorityId, caSpaces)).Select(s => s.UserId).ToHashSet();
    }

    /// <summary>
    /// Whether the account <paramref name="userId"/> is inside <paramref name="fence"/>: a member
    /// of a group inside it, or holding a grant or role on the user inside it. False for an
    /// account that does not exist.
    /// </summary>
    public static async Task<bool> IsVisibleAsync(ModularCADbContext db, SpaceFence fence, Guid userId)
    {
        if (!await db.Users.AsNoTracking().AnyAsync(u => u.Id == userId))
            return false;
        var groups = await VisibleGroupIdsAsync(db, fence);
        if (groups == null)
            return true;
        if (await db.CaGroupMembers.AsNoTracking().AnyAsync(m => m.UserId == userId && groups.Contains(m.GroupId)))
            return true;
        return (await VisibleThroughGrantsAsync(db, fence, [userId])).Contains(userId);
    }
}
