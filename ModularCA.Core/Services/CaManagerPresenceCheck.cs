using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Authorization;
using ModularCA.Database;
using ModularCA.Shared.Authorization;

namespace ModularCA.Core.Services;

/// <summary>
/// Since 0.4.7 the Operator role approves ceremonies but no longer manages a CA. This startup
/// check names the scopes where that leaves CAs with nobody close to them who can change them.
/// Only active, unlocked, non-service accounts count. It warns:
/// <list type="bullet">
/// <item>when no account can manage CAs at instance scope (<c>system.manage</c> or <c>ca.manage</c>
/// there): the instance, if it has live CAs, and every space with live CAs and no holder of
/// <c>ca.manage</c> in it (space-wide or on one of its CAs);</item>
/// <item>otherwise, for a space with live CAs that has operators (<c>ca.approve</c> space-wide or on
/// one of its CAs) and no holder of <c>ca.manage</c> in it: the operators there can no longer
/// change its CAs, and only instance administrators can.</item>
/// </list>
/// A space without operators, run by the instance's administrators, is not named, so a
/// single-administrator install stays quiet. Read-only; the start goes on whatever it finds.
/// </summary>
public static class CaManagerPresenceCheck
{
    /// <summary>The startup warning, or null when every scope with live CAs has a manager.</summary>
    public static async Task<string?> WarningAsync(ModularCADbContext db, CancellationToken ct = default)
    {
        var liveScopes = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => !c.IsDeleted)
            .Select(c => c.SpaceId)
            .Distinct()
            .ToListAsync(ct);
        if (liveScopes.Count == 0)
            return null;

        var managers = await ActiveHoldingsAsync(db, [Capabilities.SystemManage, Capabilities.CaManage], ct);
        var operators = await ActiveHoldingsAsync(db, [Capabilities.CaApprove], ct);
        var instanceManaged = managers.Any(t => t.Level is ControlledTierLevel.SystemSuper or ControlledTierLevel.SystemAdmin
            or ControlledTierLevel.SystemManager);
        bool ManagedIn(Guid space) => managers.Any(t => t.SpaceId == space
            && t.Level is ControlledTierLevel.SpaceManager or ControlledTierLevel.CaManager);
        bool OperatedIn(Guid space) => operators.Any(t => t.SpaceId == space
            && t.Level is ControlledTierLevel.SpaceOperator or ControlledTierLevel.CaOperator);

        var spaceIds = liveScopes.OfType<Guid>().ToList();
        var spaces = await db.Spaces.AsNoTracking()
            .Where(s => spaceIds.Contains(s.Id) && !s.IsDeleted)
            .OrderBy(s => s.Name)
            .Select(s => new { s.Id, s.Name })
            .ToListAsync(ct);

        if (!instanceManaged)
        {
            var unmanaged = spaces.Where(s => !ManagedIn(s.Id)).Select(s => $"space '{s.Name}'").ToList();
            if (liveScopes.Contains(null))
                unmanaged.Insert(0, "the instance");
            return unmanaged.Count == 0
                ? null
                : $"No active account can manage the CAs of {string.Join(", ", unmanaged)}: nobody holds ca.manage or "
                  + "system.manage there. Add an account to an administrator group of the scope, or unlock one.";
        }

        var operatedOnly = spaces.Where(s => OperatedIn(s.Id) && !ManagedIn(s.Id)).Select(s => $"'{s.Name}'").ToList();
        return operatedOnly.Count == 0
            ? null
            : $"Only instance administrators can change the CAs of space(s) {string.Join(", ", operatedOnly)}: their "
              + "operators approve but, since 0.4.7, do not manage CAs. Add an account to the space's administrator group "
              + "if someone there should.";
    }

    /// <summary>The tiers <paramref name="capabilities"/> confer on active, unlocked, non-service accounts.</summary>
    private static async Task<List<ControlledTier>> ActiveHoldingsAsync(ModularCADbContext db, string[] capabilities, CancellationToken ct)
    {
        var holdings = await ControlledTierResolver.LoadHoldingsAsync(db, null, null, capabilities: capabilities);
        var userIds = holdings.Select(h => h.UserId).Distinct().ToList();
        var active = (await db.Users.AsNoTracking()
                .Where(u => userIds.Contains(u.Id) && u.IsActive && !u.IsLocked && !u.IsServiceIdentity)
                .Select(u => u.Id)
                .ToListAsync(ct))
            .ToHashSet();
        return holdings.Where(h => active.Contains(h.UserId)).Select(h => h.Tier).ToList();
    }
}
