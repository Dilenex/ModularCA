using Microsoft.EntityFrameworkCore;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;

namespace ModularCA.Database;

/// <summary>
/// The CA policy that governs one scope. Scopes are independent: the instance's values govern
/// instance CAs (a null space) and a space's values govern that space's CAs. One thing merges:
/// PQC Only mode, which the instance turns on for every space as well
/// (<see cref="PqcOnlySince"/>).
/// </summary>
/// <param name="SpaceId">The space the policy belongs to, or null for the instance.</param>
/// <param name="Scope">"instance", or the space's name, for diagnostics.</param>
/// <param name="Found">
/// False when <paramref name="SpaceId"/> names no space. The values are then the strict
/// defaults, and a caller that must verify a waiver refuses instead.
/// </param>
/// <param name="IsEnabled">Whether the scope may issue. The instance is always enabled.</param>
/// <param name="RequireKeyCeremony">Whether creating, revoking or deleting a CA needs a ceremony.</param>
/// <param name="CeremonyRequiredApprovals">Approvals a key ceremony needs.</param>
/// <param name="MaxValidityDays">Longest leaf validity in days; 0 is unlimited.</param>
/// <param name="ValidityCeilingBehavior">What happens above <paramref name="MaxValidityDays"/>.</param>
/// <param name="UserCeremonyRequiredApprovals">The scope's CA-level user quorum; null means 1.</param>
/// <param name="PqcOnlySince">
/// When PQC Only mode started for the scope, UTC; null while it is off. For a space, the earlier of
/// the space's own start and the instance's: the instance in the mode puts every space in it.
/// </param>
/// <param name="PqcOnlySource">
/// Where the mode comes from: <see cref="PqcOnlyInstance"/>, <see cref="PqcOnlySpace"/>,
/// <see cref="PqcOnlyBoth"/>, or null while it is off.
/// </param>
public sealed record EffectivePolicy(
    Guid? SpaceId,
    string Scope,
    bool Found,
    bool IsEnabled,
    bool RequireKeyCeremony,
    int CeremonyRequiredApprovals,
    int MaxValidityDays,
    ValidityCeilingBehavior ValidityCeilingBehavior,
    int? UserCeremonyRequiredApprovals,
    DateTime? PqcOnlySince = null,
    string? PqcOnlySource = null)
{
    /// <summary>The name used in diagnostics for the instance scope.</summary>
    public const string InstanceScope = "instance";

    /// <summary><see cref="PqcOnlySource"/> when the instance alone puts the scope in PQC Only mode.</summary>
    public const string PqcOnlyInstance = "instance";

    /// <summary><see cref="PqcOnlySource"/> when the space alone is in PQC Only mode.</summary>
    public const string PqcOnlySpace = "space";

    /// <summary><see cref="PqcOnlySource"/> when the space and the instance are both in PQC Only mode.</summary>
    public const string PqcOnlyBoth = "both";

    /// <summary>Whether the scope is in PQC Only mode: <see cref="PqcOnlySince"/> is set.</summary>
    public bool IsPqcOnly => PqcOnlySince != null;

    /// <summary>Whether the instance puts the scope in PQC Only mode, on its own or with the space.</summary>
    public bool IsPqcOnlyByInstance => PqcOnlySource is PqcOnlyInstance or PqcOnlyBoth;

    /// <summary>"the instance", or "space '&lt;name&gt;'", for messages.</summary>
    public string Describe() => SpaceId == null ? "the instance" : $"space '{Scope}'";

    /// <summary>The instance's policy from its <see cref="SecurityPolicyEntity"/> row, or the entity defaults when there is none.</summary>
    public static EffectivePolicy ForInstance(SecurityPolicyEntity? policy)
    {
        policy ??= new SecurityPolicyEntity();
        return new EffectivePolicy(null, InstanceScope, true, true, policy.RequireKeyCeremony,
            policy.CeremonyRequiredApprovals, policy.MaxValidityDays, policy.ValidityCeilingBehavior,
            policy.UserCeremonyRequiredApprovals,
            policy.PqcOnlySince, policy.PqcOnlySince == null ? null : PqcOnlyInstance);
    }

    /// <summary>
    /// A space's policy from its space row. PQC Only mode is merged with the instance's start,
    /// <paramref name="instancePqcOnlySince"/>: the earlier of the two starts wins, and the source
    /// names which of them is set.
    /// </summary>
    /// <param name="space">The space row.</param>
    /// <param name="instancePqcOnlySince">The instance's <see cref="SecurityPolicyEntity.PqcOnlySince"/>, or null.</param>
    public static EffectivePolicy ForSpace(SpaceEntity space, DateTime? instancePqcOnlySince = null)
    {
        var (since, source) = (space.PqcOnlySince, instancePqcOnlySince) switch
        {
            (null, null) => ((DateTime?)null, (string?)null),
            (DateTime own, null) => (own, PqcOnlySpace),
            (null, DateTime instance) => (instance, PqcOnlyInstance),
            (DateTime own, DateTime instance) => (own < instance ? own : instance, PqcOnlyBoth),
        };
        return new(space.Id, space.Name, true, space.IsEnabled, space.RequireKeyCeremony,
            space.CeremonyRequiredApprovals, space.MaxValidityDays, space.ValidityCeilingBehavior,
            space.UserCeremonyRequiredApprovals, since, source);
    }

    /// <summary>
    /// The strict policy reported for a space id that names no space. It reports PQC Only mode as
    /// on, from <see cref="DateTime.MinValue"/>, so a check that reads it fails closed.
    /// </summary>
    public static EffectivePolicy Unknown(Guid spaceId)
    {
        var strict = new SpaceEntity();
        return new EffectivePolicy(spaceId, spaceId.ToString(), false, false, true,
            strict.CeremonyRequiredApprovals, strict.MaxValidityDays, strict.ValidityCeilingBehavior, null,
            DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc), PqcOnlySpace);
    }
}

/// <summary>
/// Resolves the CA policy of a scope. Every reader of RequireKeyCeremony, the key-ceremony
/// quorum, the validity ceiling or the CA-level user quorum goes through it, so a null space
/// always means the instance's policy and never "no policy".
/// </summary>
public interface IEffectivePolicyResolver
{
    /// <summary>
    /// The policy of <paramref name="spaceId"/>: the instance's for null, the space's otherwise,
    /// and <see cref="EffectivePolicy.Unknown"/> for an id that names no live space; a
    /// soft-deleted space has none. A space's PQC Only mode is merged with the instance's
    /// (<see cref="EffectivePolicy.ForSpace"/>).
    /// </summary>
    Task<EffectivePolicy> ResolveAsync(Guid? spaceId, CancellationToken cancellationToken = default);

    /// <summary>
    /// The policy of the CA <paramref name="caId"/>'s scope, or null when no such live CA
    /// exists; a soft-deleted CA has none.
    /// </summary>
    Task<EffectivePolicy?> ResolveForCaAsync(Guid caId, CancellationToken cancellationToken = default);
}

/// <summary>
/// EF implementation of <see cref="IEffectivePolicyResolver"/>. The instance policy is the one
/// row bootstrap seeds, read in key order so that the query is deterministic.
/// </summary>
public sealed class EffectivePolicyResolver(ModularCADbContext db) : IEffectivePolicyResolver
{
    /// <inheritdoc />
    public async Task<EffectivePolicy> ResolveAsync(Guid? spaceId, CancellationToken cancellationToken = default)
    {
        if (spaceId is not Guid id)
            return EffectivePolicy.ForInstance(await db.SecurityPolicies.AsNoTracking().OrderBy(p => p.Id).FirstOrDefaultAsync(cancellationToken));

        var space = await db.Spaces.AsNoTracking().FirstOrDefaultAsync(t => t.Id == id && !t.IsDeleted, cancellationToken);
        if (space == null)
            return EffectivePolicy.Unknown(id);
        var instanceSince = await db.SecurityPolicies.AsNoTracking()
            .OrderBy(p => p.Id)
            .Select(p => p.PqcOnlySince)
            .FirstOrDefaultAsync(cancellationToken);
        return EffectivePolicy.ForSpace(space, instanceSince);
    }

    /// <inheritdoc />
    public async Task<EffectivePolicy?> ResolveForCaAsync(Guid caId, CancellationToken cancellationToken = default)
    {
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId && !c.IsDeleted)
            .Select(c => new { c.SpaceId })
            .FirstOrDefaultAsync(cancellationToken);
        return ca == null ? null : await ResolveAsync(ca.SpaceId, cancellationToken);
    }
}
