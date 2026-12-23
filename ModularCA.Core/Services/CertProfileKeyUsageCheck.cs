using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// The save-time half of <see cref="ErrorCodes.KeyUsageUnusableForKey"/> (<c>MCA-CFG-024</c>):
/// an end-entity certificate profile whose key usages leave every key its policy allows nothing
/// it can perform issues no certificate at all, so it is refused when it is created or updated,
/// by the console, the API (<see cref="CertProfileService"/>) or a policy file
/// (<see cref="PolicySyncService"/>). A profile that leaves only some of its keys nothing is
/// saved; the certificate for such a key is refused when it is built
/// (<see cref="SubjectKeyUsageRules.ForSubjectKey"/>), which stays the last check.
/// The same check refuses a CA's key usages on an end-entity profile
/// (<see cref="CaCertificateRules.EndEntityProfileRefusal"/>, <c>MCA-PRF-004</c>).
/// </summary>
internal static class CertProfileKeyUsageCheck
{
    /// <summary>
    /// The refusal of <paramref name="candidate"/> as it would be saved, or null when it may be.
    /// The profile is judged after inheritance, as issuance resolves it: its key usages and
    /// allowed key algorithms merged with those of the profile it inherits from
    /// (<see cref="InfrastructureCertProfiles.Effective"/>), and the usages read through the OID
    /// catalog (<see cref="CertProfileUsageCatalog.KeyUsageBits"/>). The rule is
    /// <see cref="SubjectKeyUsageRules.ProfileRefusal"/>. A profile that lists an ML-KEM set by
    /// name is refused first when its usages do not fit a key that only enciphers: no
    /// keyEncipherment, or an extended usage that authenticates by signing
    /// (<see cref="SubjectKeyUsageRules.KeyEstablishmentProfileRefusal"/>), with what to change.
    /// Before either, a usage list issuance cannot read (<see cref="CertProfileUsageValidation.StoredListUnreadable"/>),
    /// the profile's own or an ancestor's it is held to, is refused with
    /// <see cref="ErrorCodes.ConfigurationRefused"/>. The one exception is a comma-separated list the
    /// candidate itself carries, which a policy file may write: its entries are judged here, and
    /// issuance refuses the profile. After it, keyCertSign or cRLSign among the profile's own usages
    /// or the ones it would issue with is refused with <see cref="ErrorCodes.EndEntityProfileCaKeyUsage"/>.
    /// </summary>
    /// <param name="db">The database, for the parent profile and the catalog.</param>
    /// <param name="candidate">The profile as it would be saved: at least its kind, key usages, allowed key algorithms and inheritance.</param>
    /// <param name="catalog">The catalog when the caller has read it already; read here when null and needed.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<ConfigurationValidationException?> RefusalAsync(
        ModularCADbContext db, CertProfileEntity candidate, CertProfileUsageCatalog? catalog = null, CancellationToken ct = default)
    {
        if (candidate.IsCaProfile)
            return null;
        var parent = await InfrastructureCertProfiles.ParentOfAsync(db, candidate, ct);
        var effective = InfrastructureCertProfiles.Effective(candidate, parent, db);
        if (effective.IsCaProfile)
            return null;
        if ((UnreadableList("key usages", effective.KeyUsages, candidate.KeyUsages)
            ?? UnreadableList("extended key usages", effective.ExtendedKeyUsages, candidate.ExtendedKeyUsages)) is { } unreadable)
            return unreadable;
        var algorithms = CertProfileUsageValidation.ParseField(effective.AllowedKeyAlgorithms);
        var names = CertProfileUsageValidation.ParseField(effective.KeyUsages);
        var ownNames = CertProfileUsageValidation.ParseField(candidate.KeyUsages);
        if (names.Count > 0 || ownNames.Count > 0)
        {
            catalog ??= await CertProfileUsageCatalog.LoadAsync(db);
            if (CaCertificateRules.EndEntityProfileRefusal(false, catalog.KeyUsageBits(ownNames.Concat(names))) is { } caUsage)
                return caUsage;
        }
        if (algorithms.FirstOrDefault(KeyAlgorithmPolicy.IsKeyEstablishmentOnly) is { } mlKem)
        {
            catalog ??= await CertProfileUsageCatalog.LoadAsync(db);
            var extended = catalog.ExtendedKeyUsageOids(CertProfileUsageValidation.ParseField(effective.ExtendedKeyUsages));
            if (SubjectKeyUsageRules.KeyEstablishmentProfileRefusal(mlKem.Trim(), catalog.KeyUsageBits(names), names, extended) is { } unfit)
                return unfit;
        }
        // Any key may be used (RSA among them), or there is no usage to judge.
        if (algorithms.Count == 0 || names.Count == 0)
            return null;
        return SubjectKeyUsageRules.ProfileRefusal(false, catalog!.KeyUsageBits(names), names, algorithms);
    }

    /// <summary>The refusal of an effective usage list issuance cannot read, or null when it can or it is the candidate's own comma-separated list.</summary>
    /// <param name="what">The list, in words.</param>
    /// <param name="effective">The list after inheritance.</param>
    /// <param name="own">The candidate's own list.</param>
    private static ConfigurationValidationException? UnreadableList(string what, string? effective, string? own)
        => !CertProfileUsageValidation.StoredListUnreadable(effective)
            || (effective == own && CertProfileUsageValidation.ParseField(own).Count > 0)
            ? null
            : new ConfigurationValidationException(
                $"The {what} this profile would issue with cannot be read as a list, so it could issue no certificate.",
                ErrorCodes.ConfigurationRefused,
                "Give the usages as a JSON array, or [] for none, on this profile and on the profile it inherits from.");
}
