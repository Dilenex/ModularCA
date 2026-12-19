using Microsoft.EntityFrameworkCore;
using ModularCA.Database;

namespace ModularCA.Auth.Authorization;

/// <summary>Where the grants a group confers apply.</summary>
public enum GroupReach
{
    /// <summary>Nowhere: a group with no space and no CA that is not a system group.</summary>
    None,
    /// <summary>Every CA: a system group.</summary>
    Instance,
    /// <summary>Every CA of the group's space: a space-wide group.</summary>
    Space,
    /// <summary>The group's CA.</summary>
    Ca,
}

/// <summary>
/// One capability a group confers to its members: granted to the group itself (no role), or
/// carried by a role assigned to the group. <see cref="ResourceType"/> and
/// <see cref="ResourceId"/> are set when the grant is limited to one resource.
/// </summary>
public sealed record GroupGrant(
    Guid GroupId, string Capability, string? ResourceType, Guid? ResourceId,
    Guid? RoleAssignmentId, Guid? RoleId, string? RoleName, bool RoleIsBuiltIn);

/// <summary>
/// The first two grant sources of <see cref="CaGroupAuthorizationService"/> (grants on a group and
/// roles assigned to a group) and the scope they apply at, in one place, so the resolver and the
/// pages that explain a group read them alike.
/// </summary>
public static class GroupGrantSources
{
    /// <summary>
    /// The scope a group's grants apply at. Only a system group reaches every CA; a group with
    /// neither space nor CA confers nothing, and never system scope.
    /// </summary>
    public static GroupReach ReachOf(bool isSystemGroup, Guid? certificateAuthorityId, Guid? spaceId)
        => isSystemGroup ? GroupReach.Instance
            : certificateAuthorityId != null ? GroupReach.Ca
            : spaceId != null ? GroupReach.Space
            : GroupReach.None;

    /// <summary>
    /// Every grant the groups of <paramref name="groupIds"/> confer, from both sources, the ones
    /// limited to a resource included. The resolver's scope checks read only those with no
    /// resource type; the resource checks read the others on the resource they name.
    /// </summary>
    public static async Task<List<GroupGrant>> ReadAsync(ModularCADbContext db, IReadOnlyCollection<Guid> groupIds)
    {
        if (groupIds.Count == 0)
            return [];

        var direct = await db.CapabilityGrants
            .AsNoTracking()
            .Where(g => groupIds.Contains(g.GroupId))
            .Select(g => new GroupGrant(g.GroupId, g.Capability, g.ResourceType, g.ResourceId, null, null, null, false))
            .ToListAsync();

        var assignments = await db.RoleAssignments
            .AsNoTracking()
            .Include(ra => ra.Role).ThenInclude(r => r.Capabilities)
            .Where(ra => ra.GroupId != null && groupIds.Contains(ra.GroupId.Value))
            .ToListAsync();
        foreach (var ra in assignments)
            foreach (var rc in ra.Role.Capabilities)
                direct.Add(new GroupGrant(ra.GroupId!.Value, rc.Capability, rc.ResourceType, rc.ResourceId,
                    ra.Id, ra.RoleId, ra.Role.Name, ra.Role.IsBuiltIn));
        return direct;
    }
}
