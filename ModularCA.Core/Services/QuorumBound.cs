using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Models;

namespace ModularCA.Core.Services;

/// <summary>The scope of a configurable user (controlled-user ceremony) quorum.</summary>
public enum UserQuorumScope
{
    /// <summary>The system quorum (<c>SecurityPolicy.UserQuorum</c>), for changes to instance-wide privileged accounts.</summary>
    System,

    /// <summary>The CA-level quorum of the instance CAs (<c>SecurityPolicy.UserCeremonyRequiredApprovals</c>).</summary>
    Instance,

    /// <summary>A space's quorum, for changes to its space-wide accounts and the CA-level quorum of its CAs.</summary>
    Space,

    /// <summary>One CA's own quorum.</summary>
    Ca,
}

/// <summary>
/// The largest approval quorum a scope may be given: the number of accounts that could approve one
/// of the ceremonies the quorum governs today, counted by <see cref="ICeremonyQuorumGuard"/> as the
/// ceremonies count them, with nobody left out as the initiator or as the account changed. A quorum
/// above it could never be met. Never below 1. One rule for a group's key-ceremony quorum
/// (<see cref="ForGroupAsync"/>) and for the user quorums (<see cref="ForUserQuorumAsync"/>);
/// <see cref="Refusal"/> decides whether a value sent is refused.
/// </summary>
public static class QuorumBound
{
    /// <summary>The operation type counted for a space-wide or instance group: a CA ceremony with no subject CA.</summary>
    private const string ScopeCeremony = "CreateRootCA";

    /// <summary>The operation type of a privileged-account change.</summary>
    private const string ControlledUserChange = "ControlledUserChange";

    /// <summary>
    /// The largest quorum a group of <paramref name="caId"/> (a CA's group) or, without one, of
    /// <paramref name="spaceId"/> (null for an instance group) may have: approvers of a renewal of
    /// that CA (so holders of <c>ca.approve</c> on it count), of a CA ceremony of the space, or of a
    /// CA ceremony of the instance.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="guard">Counts who could approve.</param>
    /// <param name="caId">The group's CA, for a CA's group.</param>
    /// <param name="spaceId">The group's space; ignored for a CA's group, whose space is the CA's.</param>
    public static async Task<int> ForGroupAsync(ModularCADbContext db, ICeremonyQuorumGuard guard, Guid? caId, Guid? spaceId)
    {
        if (caId is Guid ca)
        {
            var caSpace = await CaSpaceAsync(db, ca);
            var parameters = JsonSerializer.Serialize(new RenewCaCertificateCeremonyParameters { CaId = ca });
            return await CountAsync(guard, RenewCaCertificateCeremonyParameters.OperationType, caSpace, parameters, ca.ToString());
        }
        return await CountAsync(guard, ScopeCeremony, spaceId, null, null);
    }

    /// <summary>
    /// The largest user quorum <paramref name="scope"/> may have: the accounts that could approve a
    /// change to an administrator of that scope, the strictest change the quorum governs. For the
    /// system, a system administrator (system-supers and system administrators approve); for the
    /// instance CAs, an administrator of an instance CA, counting only who approves for every one
    /// of them (the same accounts); for a space, a space administrator (and the space's
    /// administrators approve too); for a CA, an administrator of that CA (and its space's
    /// administrators and its own approve too).
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="guard">Counts who could approve.</param>
    /// <param name="scope">The quorum's scope.</param>
    /// <param name="id">The space for <see cref="UserQuorumScope.Space"/>, the CA for <see cref="UserQuorumScope.Ca"/>; ignored otherwise.</param>
    public static async Task<int> ForUserQuorumAsync(ModularCADbContext db, ICeremonyQuorumGuard guard, UserQuorumScope scope, Guid? id = null)
    {
        var minted = scope switch
        {
            UserQuorumScope.System => new ControlledTier(ControlledTierLevel.SystemAdmin, null),
            UserQuorumScope.Instance => new ControlledTier(ControlledTierLevel.CaAdmin, null),
            UserQuorumScope.Space => new ControlledTier(ControlledTierLevel.SpaceAdmin, null) { SpaceId = id },
            _ => new ControlledTier(ControlledTierLevel.CaAdmin, id) { SpaceId = id is Guid ca ? await CaSpaceAsync(db, ca) : null },
        };
        var parameters = JsonSerializer.Serialize(new ControlledUserChangeParameters
        {
            ChangeType = "UpdateIdentity",
            MintedTierLevel = (int)minted.Level,
            MintedTierCaId = minted.CaId,
            MintedTierSpaceId = minted.SpaceId,
        });
        return await CountAsync(guard, ControlledUserChange, minted.SpaceId, parameters, null);
    }

    /// <summary>
    /// Why <paramref name="proposed"/> cannot be <paramref name="scope"/>'s user quorum, or null
    /// when it can: above <see cref="ForUserQuorumAsync"/> it is refused, unless it is the
    /// <paramref name="stored"/> value, which is kept until it changes. The bound is counted only
    /// when it could refuse (a value above 1 that differs from the stored one).
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="guard">Counts who could approve.</param>
    /// <param name="scope">The quorum's scope.</param>
    /// <param name="id">The space or the CA, as <see cref="ForUserQuorumAsync"/> takes it.</param>
    /// <param name="proposed">The value sent, or null to clear it.</param>
    /// <param name="stored">The value stored now, or null.</param>
    public static async Task<string?> UserQuorumRefusalAsync(ModularCADbContext db, ICeremonyQuorumGuard guard, UserQuorumScope scope, Guid? id,
        int? proposed, int? stored)
    {
        if (proposed is not > 1 || proposed == stored)
            return null;
        var max = await ForUserQuorumAsync(db, guard, scope, id);
        var (what, approvers, raise) = scope switch
        {
            UserQuorumScope.System => ("The system user quorum", "a change to a system administrator", "add another system administrator"),
            UserQuorumScope.Instance => ("The instance CAs' user quorum", "a change to an administrator of an instance CA", "add another system administrator"),
            UserQuorumScope.Space => ("The space's user quorum", "a change to an administrator of this space", "add another administrator of this space"),
            _ => ("The CA's user quorum", "a change to an administrator of this CA", "add another administrator of this CA or of its space"),
        };
        return Refusal(proposed, stored, max, what, approvers, raise);
    }

    /// <summary>
    /// Why <paramref name="proposed"/> is refused against <paramref name="max"/>, or null when it is
    /// not: a value above the bound is refused unless it is the one already stored
    /// (<paramref name="stored"/>), which is kept until it changes. Null and 1 are never refused.
    /// </summary>
    /// <param name="proposed">The value sent, or null.</param>
    /// <param name="stored">The value stored now, or null.</param>
    /// <param name="max">The bound.</param>
    /// <param name="what">What the value is, as the message names it (<c>requiredQuorum</c>, "The space's user quorum").</param>
    /// <param name="approvers">Who approves, as the message names them ("this group's ceremonies").</param>
    /// <param name="raise">How to raise the bound, a sentence fragment ("give more accounts ca.approve on its scope").</param>
    public static string? Refusal(int? proposed, int? stored, int max, string what, string approvers, string raise)
    {
        if (proposed is not int q || q <= max || q == stored)
            return null;
        return max == 1
            ? $"{what} can be at most 1 here: no more than one account could approve {approvers}. To raise it, first {raise}."
            : $"{what} can be at most {max} here: that is how many accounts could approve {approvers}. Use {max} or lower, or first {raise}.";
    }

    /// <summary>The space of CA <paramref name="caId"/>, deleted or not; null for an instance CA or one that does not exist.</summary>
    private static Task<Guid?> CaSpaceAsync(ModularCADbContext db, Guid caId)
        => db.CertificateAuthorities.AsNoTracking().IgnoreQueryFilters()
            .Where(c => c.Id == caId)
            .Select(c => c.SpaceId)
            .FirstOrDefaultAsync();

    /// <summary>The accounts that could approve such a ceremony, with nobody left out; at least 1.</summary>
    private static async Task<int> CountAsync(ICeremonyQuorumGuard guard, string operationType, Guid? spaceId, string? parametersJson, string? targetEntityId)
        => Math.Max(1, (await guard.EligibleApproversAsync(operationType, spaceId, parametersJson, Guid.Empty, targetEntityId)).Count);
}
