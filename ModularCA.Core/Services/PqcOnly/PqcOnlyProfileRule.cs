using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services.PqcOnly;

/// <summary>
/// The save rule for profiles owned by a scope in PQC Only mode (<c>docs/plans/pqc-only-design.md</c>,
/// section 3, "Profile save"). A certificate profile is owned by the scope of the CA it is bound to,
/// or by its own space (null: the instance); a signing profile by the scope of the CA whose
/// certificate it issues from. In such a scope a save is refused
/// (<see cref="ErrorCodes.PqcOnlyProfileClassical"/>) when it adds a classical key or signature
/// algorithm, creates a profile with an empty key list, or moves a profile with classical entries
/// into the scope. Classical entries a profile already has are kept: the mode reads them as unused.
/// An instance-wide profile used from a space in the mode is not owned by that space and is not
/// refused; it is read narrowed (<see cref="PqcOnlyPolicy.Narrow"/>) where keys are judged and offered.
/// </summary>
public sealed class PqcOnlyProfileRule(ModularCADbContext db, IEffectivePolicyResolver policies)
{
    /// <summary>A rule over <paramref name="db"/> with the resolver over the same context.</summary>
    /// <param name="db">The database context.</param>
    public PqcOnlyProfileRule(ModularCADbContext db) : this(db, new EffectivePolicyResolver(db))
    {
    }

    /// <summary>One list a profile carries: its label in a refusal, what it holds before the save and after it.</summary>
    /// <param name="Label">How a refusal names the list, e.g. "key algorithms".</param>
    /// <param name="Before">The stored list; null on a create, or when the profile moves into the scope.</param>
    /// <param name="After">The list being saved.</param>
    public sealed record AlgorithmList(string Label, string? Before, string? After);

    /// <summary>
    /// The scope that owns a certificate profile: the space of the CA it is bound to, or its own
    /// space when it is bound to none; null is the instance. A CA that no longer exists leaves the
    /// profile's own space.
    /// </summary>
    /// <param name="certificateAuthorityId">The CA the profile is bound to, or null.</param>
    /// <param name="spaceId">The profile's own space, or null.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<Guid?> CertProfileOwnerAsync(Guid? certificateAuthorityId, Guid? spaceId, CancellationToken ct = default)
    {
        if (certificateAuthorityId is not Guid caId)
            return spaceId;
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.Id == caId)
            .Select(c => new { c.SpaceId })
            .FirstOrDefaultAsync(ct);
        return ca == null ? spaceId : ca.SpaceId;
    }

    /// <summary>
    /// The scope that owns a signing profile issuing from <paramref name="issuerCertificateId"/>: the
    /// space of the CA whose certificate (current or superseded) it is. Null with
    /// <paramref name="owned"/> false when no CA owns it, so no scope does.
    /// </summary>
    /// <param name="issuerCertificateId">The certificate the profile issues from.</param>
    public (bool owned, Guid? spaceId) SigningProfileOwner(Guid? issuerCertificateId)
    {
        if (issuerCertificateId is not Guid certificateId)
            return (false, null);
        var owner = ModularCA.Core.Helpers.IssuerChainResolver.OwnerOf(db, certificateId);
        return owner == null ? (false, null) : (true, owner.SpaceId);
    }

    /// <summary>
    /// Refuses the save of a profile owned by <paramref name="ownerSpaceId"/> (null: the instance)
    /// when that scope is in the mode and the save adds a classical entry to one of
    /// <paramref name="lists"/>, or, with <paramref name="isNew"/>, leaves the first list (the key
    /// algorithms) empty. A list whose <see cref="AlgorithmList.Before"/> is null counts every
    /// classical entry as added: a create, or a profile that moves into the scope. A space id that
    /// names no live space is not judged: the save changes no certificate, and issuance from such a
    /// space fails closed on its own.
    /// </summary>
    /// <param name="profileKind">"certificate profile" or "signing profile", for the refusal.</param>
    /// <param name="profileName">The profile's name, for the refusal.</param>
    /// <param name="ownerSpaceId">The owning scope after the save.</param>
    /// <param name="isNew">Whether the profile is being created.</param>
    /// <param name="lists">The key algorithm list first, then any other algorithm list.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="ConfigurationValidationException">The mode refuses the save.</exception>
    public async Task EnsureSaveAsync(string profileKind, string profileName, Guid? ownerSpaceId, bool isNew,
        IReadOnlyList<AlgorithmList> lists, CancellationToken ct = default)
    {
        var mode = await policies.ResolveAsync(ownerSpaceId, ct);
        if (!mode.Found || !mode.IsPqcOnly)
            return;
        var scope = ownerSpaceId == null ? "the whole instance is" : $"space '{mode.Scope}' is";

        var added = new List<string>();
        foreach (var list in lists)
        {
            var before = new HashSet<string>(ProfileConstraintReader.ReadList(list.Before).Select(a => a.Trim()), StringComparer.OrdinalIgnoreCase);
            var fresh = PqcOnlyPolicy.Classical(ProfileConstraintReader.ReadList(list.After))
                .Where(a => !before.Contains(a.Trim()))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (fresh.Count > 0)
                added.Add($"{string.Join(", ", fresh)} ({list.Label})");
        }
        if (added.Count > 0)
            throw new ConfigurationValidationException(
                $"The {profileKind} '{profileName}' was not saved: {scope} PQC Only, and the save adds classical algorithms: {string.Join("; ", added)}. "
                + "Classical algorithms the profile already lists are kept but not used.",
                ErrorCodes.PqcOnlyProfileClassical,
                $"Remove them, and list only {PqcOnlyPolicy.AdmittedText} algorithms.");

        if (isNew && lists.Count > 0 && ProfileConstraintReader.ReadList(lists[0].After).Count == 0)
            throw new ConfigurationValidationException(
                $"The {profileKind} '{profileName}' was not saved: {scope} PQC Only, and a new profile there must list its key algorithms.",
                ErrorCodes.PqcOnlyProfileClassical,
                $"Choose the {PqcOnlyPolicy.AdmittedText} keys it allows.");
    }
}
