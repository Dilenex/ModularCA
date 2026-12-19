namespace ModularCA.Shared.Authorization;

/// <summary>
/// Privilege tiers that a <i>controlled user</i> can hold. Used to gate who may approve (or
/// initiate) a controlled-user ceremony: an approver must <b>dominate</b> the affected privilege's
/// tier. System tiers have no scope; Space tiers are scoped to a space; CA tiers are scoped to one
/// CA (and carry their space so a space admin can dominate them). New tiers are appended so the
/// numeric values of persisted <c>MintedTierLevel</c> stay stable — dominance is explicit below,
/// not derived from the numeric order. A value with no member here fails closed.
/// </summary>
public enum ControlledTierLevel
{
    // 1 is reserved: a former CA operator tier that nothing ever minted. A stored ceremony that
    // carries it keeps failing closed; the CA operator tier of 0.4.4 is a new value below.

    /// <summary>Administrator of a specific CA.</summary>
    CaAdmin = 2,

    /// <summary>Global system administrator (holds <c>system.manage</c> via a system group).</summary>
    SystemAdmin = 3,

    /// <summary>System-super (the bootstrap super tier). Dominates everything; mints directly.</summary>
    SystemSuper = 4,

    /// <summary>Operator over a whole space (space-scoped, not tied to one CA).</summary>
    SpaceOperator = 5,

    /// <summary>Administrator over a whole space (space-scoped).</summary>
    SpaceAdmin = 6,

    /// <summary>Operator over the whole instance (<c>ca.approve</c> at instance scope): a key-ceremony approver everywhere.</summary>
    SystemOperator = 7,

    /// <summary>
    /// Operator of a specific CA (<c>ca.approve</c> on that CA). It approves and issues that CA's
    /// certificate requests, so an account in it is a second person an administrator of the CA
    /// must not be able to make alone.
    /// </summary>
    CaOperator = 8,

    /// <summary>
    /// Manager over the whole instance (<c>ca.manage</c> at instance scope, since 0.4.7): changes
    /// every CA and starts its ceremonies. Above the system operator, below the system admin.
    /// </summary>
    SystemManager = 9,

    /// <summary>Manager over a whole space (<c>ca.manage</c> space-wide): above the space operator, below the space admin.</summary>
    SpaceManager = 10,

    /// <summary>Manager of a specific CA (<c>ca.manage</c> on that CA): above the CA operator, below the CA admin.</summary>
    CaManager = 11,
}

/// <summary>
/// A concrete privilege tier: a <see cref="ControlledTierLevel"/> plus its scope.
/// <list type="bullet">
/// <item>System tiers: <c>CaId</c> and <c>SpaceId</c> both null.</item>
/// <item>Space tiers: <c>SpaceId</c> set, <c>CaId</c> null.</item>
/// <item>CA tiers: <c>CaId</c> set, and <c>SpaceId</c> = the CA's owning space (so a space admin can dominate).</item>
/// </list>
/// </summary>
public readonly record struct ControlledTier(ControlledTierLevel Level, Guid? CaId)
{
    /// <summary>Owning space for space- and CA-scoped tiers; null for system tiers.</summary>
    public Guid? SpaceId { get; init; }

    /// <summary>
    /// Returns true when this tier dominates <paramref name="target"/> — i.e. a holder of this tier
    /// may approve/initiate a change affecting the target tier. An admin tier dominates every tier
    /// inside its scope; a manager tier dominates the manager and operator tiers of its scope; an
    /// operator tier dominates nothing; super dominates everything.
    /// <list type="bullet">
    /// <item>system-super dominates everything.</item>
    /// <item>system-admin dominates everything except system-super.</item>
    /// <item>system-manager dominates system-manager and system-operator.</item>
    /// <item>space-admin(T) dominates space-admin/space-manager/space-operator/ca-admin/ca-manager/ca-operator within space T.</item>
    /// <item>space-manager(T) dominates space-manager(T) and space-operator(T).</item>
    /// <item>ca-admin(X) dominates ca-admin(X), ca-manager(X) and ca-operator(X), matched on the CA.</item>
    /// <item>ca-manager(X) dominates ca-manager(X) and ca-operator(X).</item>
    /// <item>system-operator, space-operator(T) and ca-operator(X) dominate nothing, not even their own tier.</item>
    /// </list>
    /// A change to an operator tier (granting, removing or resetting the credentials of an
    /// operator) needs an administrator or a manager of its scope (the owner's decision,
    /// 2026-12-18): an account holding only <c>ca.approve</c> approves or starts no privileged-account
    /// change at all. An undefined level dominates nothing, and is dominated only by system-super and
    /// system-admin. Whether one tier is at or above another, for comparing tiers rather than people,
    /// is <see cref="Covers"/>.
    /// </summary>
    public bool Dominates(ControlledTier target)
    {
        return Level switch
        {
            ControlledTierLevel.SystemSuper => true,
            ControlledTierLevel.SystemAdmin => target.Level != ControlledTierLevel.SystemSuper,
            ControlledTierLevel.SystemManager => target.Level is ControlledTierLevel.SystemManager or ControlledTierLevel.SystemOperator,
            ControlledTierLevel.SpaceAdmin => SpaceId != null && target.SpaceId == SpaceId
                && target.Level is ControlledTierLevel.SpaceAdmin or ControlledTierLevel.SpaceManager or ControlledTierLevel.SpaceOperator
                    or ControlledTierLevel.CaAdmin or ControlledTierLevel.CaManager or ControlledTierLevel.CaOperator,
            ControlledTierLevel.SpaceManager => SpaceId != null && target.SpaceId == SpaceId
                && target.Level is ControlledTierLevel.SpaceManager or ControlledTierLevel.SpaceOperator,
            ControlledTierLevel.CaAdmin => CaId != null && target.CaId == CaId
                && target.Level is ControlledTierLevel.CaAdmin or ControlledTierLevel.CaManager or ControlledTierLevel.CaOperator,
            ControlledTierLevel.CaManager => CaId != null && target.CaId == CaId
                && target.Level is ControlledTierLevel.CaManager or ControlledTierLevel.CaOperator,
            _ => false,
        };
    }

    /// <summary>
    /// Whether this tier is at or above <paramref name="target"/>: the same tier (same level, on the
    /// same CA, space or the instance), or one that <see cref="Dominates"/> it. For comparing tiers
    /// (the tier an approved change still confers, the one tier covering several), never for
    /// deciding who may approve, which is <see cref="Dominates"/> alone.
    /// </summary>
    public bool Covers(ControlledTier target) => IsSameTier(target) || Dominates(target);

    /// <summary>The same level over the same CA (CA tiers), space (space tiers) or the instance (system tiers).</summary>
    private bool IsSameTier(ControlledTier target) => Level == target.Level && Level switch
    {
        ControlledTierLevel.CaAdmin or ControlledTierLevel.CaManager or ControlledTierLevel.CaOperator => CaId != null && CaId == target.CaId,
        ControlledTierLevel.SpaceAdmin or ControlledTierLevel.SpaceManager or ControlledTierLevel.SpaceOperator => SpaceId != null && SpaceId == target.SpaceId,
        ControlledTierLevel.SystemSuper or ControlledTierLevel.SystemAdmin or ControlledTierLevel.SystemManager or ControlledTierLevel.SystemOperator => true,
        _ => false,
    };

    /// <summary>
    /// The one tier an approver must dominate to cover all of <paramref name="tiers"/>: null when
    /// there are none, system-super when any is, otherwise the tier at or above every other one
    /// (<see cref="Covers"/>), and system-admin when none is (the tiers span scopes no single scoped
    /// tier covers).
    /// </summary>
    public static ControlledTier? Covering(IEnumerable<ControlledTier?> tiers)
    {
        var all = tiers.Where(t => t != null).Select(t => t!.Value).ToList();
        if (all.Count == 0) return null;
        if (all.Any(t => t.Level == ControlledTierLevel.SystemSuper))
            return new ControlledTier(ControlledTierLevel.SystemSuper, null);
        foreach (var candidate in all)
            if (all.All(candidate.Covers))
                return candidate;
        return new ControlledTier(ControlledTierLevel.SystemAdmin, null);
    }
}
