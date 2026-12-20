using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Authorization;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>A space whose key-ceremony switch is off.</summary>
/// <param name="Id">The space's id.</param>
/// <param name="Name">The space's name.</param>
/// <param name="CaCount">Its CAs that are not deleted, whatever their state; may be 0.</param>
public sealed record SpaceWithCeremoniesOff(Guid Id, string Name, int CaCount);

/// <summary>The facts the single-administrator check reads.</summary>
/// <param name="SystemSuperCount">Active, non-deleted, non-service accounts in a system-super group.</param>
/// <param name="PrivilegedAdministrators">
/// Accounts holding a system-admin or system-super tier that can act, as the ceremony guard counts
/// them (<see cref="CeremonyQuorumGuard.SystemTierChangeApproversAsync"/>).
/// </param>
/// <param name="SelfApprovalAllowed">The instance's <c>AllowSystemSuperSelfApproval</c>.</param>
/// <param name="InstanceRequiresCeremony">The instance's own <c>RequireKeyCeremony</c>.</param>
/// <param name="SpacesWithCeremoniesOff">Spaces, not deleted, whose switch is off, with or without CAs.</param>
/// <param name="CaManagers">
/// Distinct live accounts (active, not deleted, not service identities; locked ones count) that are system
/// super-administrators or system administrators, or hold <c>ca.manage</c> reaching a scope whose
/// switch is off: at instance scope, space-wide on a space whose switch is off, or on a CA (not
/// deleted) that lives in a scope whose switch is off.
/// </param>
public sealed record SingleAdministratorFacts(
    int SystemSuperCount,
    int PrivilegedAdministrators,
    bool SelfApprovalAllowed,
    bool InstanceRequiresCeremony,
    IReadOnlyList<SpaceWithCeremoniesOff> SpacesWithCeremoniesOff,
    int CaManagers);

/// <summary>The judgment on <see cref="SingleAdministratorFacts"/>.</summary>
/// <param name="Outgrown"><see cref="SelfApprovalOutgrown"/> or <see cref="CeremoniesOutgrown"/>.</param>
/// <param name="SelfApprovalOutgrown">More than one system-super, and self-approval is allowed.</param>
/// <param name="CeremoniesOutgrown">More than one account can manage CAs (<see cref="SingleAdministratorFacts.CaManagers"/>), and key ceremonies are off in some scope.</param>
/// <param name="InstanceCeremoniesOff">The instance's switch is off.</param>
/// <param name="SpacesWithCeremoniesOff">The spaces whose switch is off, by name.</param>
public sealed record SingleAdministratorJudgment(
    bool Outgrown,
    bool SelfApprovalOutgrown,
    bool CeremoniesOutgrown,
    bool InstanceCeremoniesOff,
    IReadOnlyList<SpaceWithCeremoniesOff> SpacesWithCeremoniesOff);

/// <summary>
/// Whether the instance has outgrown the single-administrator setup that setup applies when told
/// one person administers the CA (self-approval allowed, key ceremonies off for the instance and
/// the first space). Scopes are independent (<see cref="EffectivePolicyResolver"/>) and creating a
/// CA reads only the target scope's switch, so every scope whose switch is off counts, whether it
/// holds a CA yet or not. Soft-deleted spaces are left out: the resolver gives them the strict
/// policy. Disabled spaces count: their CAs can still be revoked or deleted, and the space can be
/// re-enabled.
/// </summary>
public static class SingleAdministratorSetupCheck
{
    /// <summary>
    /// The judgment. The self-approval half applies while more than one system-super exists, since
    /// self-approval is theirs. The ceremony half applies while more than one account can create,
    /// revoke, renew or retire a CA alone somewhere (<see cref="SingleAdministratorFacts.CaManagers"/>):
    /// with a scope's switch off, a holder of <c>ca.manage</c> reaching it acts there without a
    /// ceremony, a space's administrator as much as a system administrator. The scopes concerned
    /// are reported whatever the counts.
    /// </summary>
    public static SingleAdministratorJudgment Judge(SingleAdministratorFacts facts)
    {
        var instanceOff = !facts.InstanceRequiresCeremony;
        var spaces = facts.SpacesWithCeremoniesOff;
        var selfApproval = facts.SystemSuperCount > 1 && facts.SelfApprovalAllowed;
        var ceremonies = facts.CaManagers > 1 && (instanceOff || spaces.Count > 0);
        return new SingleAdministratorJudgment(selfApproval || ceremonies, selfApproval, ceremonies, instanceOff, spaces);
    }

    /// <summary>
    /// Reads the facts from the database: the instance policy row (in key order, as the resolver
    /// reads it; the entity defaults when there is none), the system-super and privileged
    /// administrator counts, in one query every space with its switch off and its CA count,
    /// ordered by name, and <see cref="SingleAdministratorFacts.CaManagers"/>
    /// (<see cref="CaManagerIdsAsync"/>). The holdings both counts read are loaded once. A bounded
    /// number of queries, whatever the number of spaces, groups and accounts.
    /// </summary>
    public static async Task<SingleAdministratorFacts> ReadFactsAsync(ModularCADbContext db, CancellationToken ct = default)
    {
        var policy = await db.SecurityPolicies.AsNoTracking().OrderBy(p => p.Id).FirstOrDefaultAsync(ct)
            ?? new SecurityPolicyEntity();
        var supers = await db.CaGroupMembers.AsNoTracking()
            .Where(m => m.Group.IsSystemTierSuper && m.User.IsActive && !m.User.IsDeleted && !m.User.IsServiceIdentity)
            .Select(m => m.UserId)
            .Distinct()
            .CountAsync(ct);
        // Every controlled tier, loaded once: the approvers count all of them, the CA managers the manager tiers.
        var holdings = await ControlledTierResolver.LoadHoldingsAsync(db, null, null);
        var privileged = (await new CeremonyQuorumGuard(db).SystemTierChangeApproversAsync(Guid.Empty, holdings)).Count;

        var spaces = (await db.Spaces.AsNoTracking()
                .Where(s => !s.IsDeleted && !s.RequireKeyCeremony)
                .Select(s => new
                {
                    s.Id,
                    s.Name,
                    CaCount = db.CertificateAuthorities.Count(c => c.SpaceId == s.Id && !c.IsDeleted),
                })
                .ToListAsync(ct))
            .Select(s => new SpaceWithCeremoniesOff(s.Id, s.Name, s.CaCount))
            .OrderBy(s => s.Name, StringComparer.OrdinalIgnoreCase)
            .ThenBy(s => s.Id)
            .ToList();
        var managers = (await CaManagerIdsAsync(db, !policy.RequireKeyCeremony, spaces.Select(s => s.Id).ToHashSet(), ct, holdings)).Count;
        return new SingleAdministratorFacts(supers, privileged, policy.AllowSystemSuperSelfApproval, policy.RequireKeyCeremony, spaces, managers);
    }

    /// <summary>
    /// The distinct live accounts that could act on a CA alone in a scope whose switch is
    /// off, from the tiers <see cref="ControlledTierResolver.LoadHoldingsAsync"/> derives from every
    /// grant source the authorization resolver honours (worn badges ignored, as a tier describes what
    /// the account holds): system-super and system-admin anywhere; system-manager (<c>ca.manage</c>
    /// at instance scope) while any scope is off; space-manager of an off space; ca-manager of a CA
    /// that is not deleted and lives in an off space, or in the instance while its switch is off.
    /// A space-wide <c>system.manage</c> without <c>ca.manage</c> is not counted, as the CA routes
    /// ask for <c>ca.manage</c>. Live means active, not deleted and not a service identity. A locked
    /// account counts: a lockout is temporary or undone by an administrator, and anyone who knows a
    /// username can lock it with failed sign-ins, which must not silence the warning.
    /// <paramref name="holdings"/>, when given, are holdings already loaded for every account with
    /// no exclusions or filter, with at least the tiers of <c>system.manage</c> and <c>ca.manage</c>
    /// (the operator tiers <c>ca.approve</c> adds are not counted); when null they are loaded here.
    /// </summary>
    public static async Task<IReadOnlySet<Guid>> CaManagerIdsAsync(ModularCADbContext db, bool instanceOff, IReadOnlySet<Guid> spacesOff, CancellationToken ct = default,
        IReadOnlyList<ControlledHolding>? holdings = null)
    {
        var anyOff = instanceOff || spacesOff.Count > 0;
        holdings ??= await ControlledTierResolver.LoadHoldingsAsync(db, null, null,
            capabilities: [Capabilities.SystemManage, Capabilities.CaManage]);

        var caIds = holdings.Where(h => h.Tier.Level == ControlledTierLevel.CaManager && h.Tier.CaId != null)
            .Select(h => h.Tier.CaId!.Value).Distinct().ToList();
        var caSpaces = caIds.Count == 0 || !anyOff
            ? new Dictionary<Guid, Guid?>()
            : await db.CertificateAuthorities.AsNoTracking()
                .Where(c => caIds.Contains(c.Id) && !c.IsDeleted)
                .ToDictionaryAsync(c => c.Id, c => c.SpaceId, ct);
        bool ScopeOff(Guid? spaceId) => spaceId is Guid id ? spacesOff.Contains(id) : instanceOff;

        var candidates = holdings
            .Where(h => h.Tier.Level switch
            {
                ControlledTierLevel.SystemSuper or ControlledTierLevel.SystemAdmin => true,
                ControlledTierLevel.SystemManager => anyOff,
                ControlledTierLevel.SpaceManager => h.Tier.SpaceId is Guid space && spacesOff.Contains(space),
                ControlledTierLevel.CaManager => h.Tier.CaId is Guid ca && caSpaces.TryGetValue(ca, out var caSpace) && ScopeOff(caSpace),
                _ => false,
            })
            .Select(h => h.UserId)
            .Distinct()
            .ToList();
        if (candidates.Count == 0)
            return new HashSet<Guid>();
        return (await db.Users.AsNoTracking()
                .Where(u => candidates.Contains(u.Id) && u.IsActive && !u.IsDeleted && !u.IsServiceIdentity)
                .Select(u => u.Id)
                .ToListAsync(ct))
            .ToHashSet();
    }
}
