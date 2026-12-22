using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.RequestProfiles;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>A profile whose stored values make requests under it be refused.</summary>
/// <param name="Id">The profile.</param>
/// <param name="Name">Its name.</param>
/// <param name="Fields">What to correct: <c>keyUsages</c> and <c>extendedKeyUsages</c> of a certificate profile, the subject fields of a request profile.</param>
public sealed record ProfileValueFinding(Guid Id, string Name, IReadOnlyList<string> Fields);

/// <summary>
/// The profiles whose stored values stop issuance, for System Health: certificate profiles whose
/// key usages or extended key usages are stored in a shape issuance cannot read
/// (<see cref="CertProfileUsageValidation.StoredListUnreadable"/>) and that inherit no readable
/// list in its place, and request profiles whose own rules fix or default a subject value a
/// certificate cannot carry (<see cref="RequestProfileEnforcement.NotCarriedError(string, string)"/>).
/// Saving refuses both, so these were stored before it did, or by a policy file that lists usages
/// separated by commas. A profile that only inherits such a value is not listed: the correction
/// belongs to the one that holds it.
/// </summary>
/// <param name="CertProfiles">The certificate profiles, by name.</param>
/// <param name="RequestProfiles">The request profiles, by name.</param>
public sealed record ProfileValueFindings(IReadOnlyList<ProfileValueFinding> CertProfiles, IReadOnlyList<ProfileValueFinding> RequestProfiles)
{
    /// <summary>How many profiles of each kind <see cref="Message"/> names before it counts the rest.</summary>
    private const int Named = 2;

    /// <summary>Reads every profile and judges it.</summary>
    /// <param name="db">The database.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<ProfileValueFindings> LoadAsync(ModularCADbContext db, CancellationToken ct = default)
        => Of(await db.CertProfiles.AsNoTracking().ToListAsync(ct), await db.RequestProfiles.AsNoTracking().ToListAsync(ct));

    /// <summary>The findings among profiles already loaded.</summary>
    /// <param name="certProfiles">Every certificate profile, so that inheritance resolves as issuance resolves it.</param>
    /// <param name="requestProfiles">The request profiles.</param>
    public static ProfileValueFindings Of(IReadOnlyList<CertProfileEntity> certProfiles, IReadOnlyList<RequestProfileEntity> requestProfiles)
    {
        var byId = certProfiles.ToDictionary(p => p.Id);
        return new(
            Listed(certProfiles, p => p.Id, p => p.Name, p => UnreadableLists(p, byId)),
            Listed(requestProfiles, p => p.Id, p => p.Name, NotCarriedFields));
    }

    /// <summary>One notice naming the profiles and where to correct them, or null when there is none.</summary>
    public string? Message()
    {
        var parts = new List<string>();
        if (CertProfiles.Count > 0)
            parts.Add($"{Names("certificate profile", CertProfiles)} (unreadable usage list)");
        if (RequestProfiles.Count > 0)
            parts.Add($"{Names("request profile", RequestProfiles)} (subject value a certificate cannot hold)");
        return parts.Count == 0 ? null
            : $"Requests can be refused under {string.Join(" and ", parts)}. Open each on the Profiles page, correct it and save.";
    }

    private static List<ProfileValueFinding> Listed<T>(IEnumerable<T> profiles, Func<T, Guid> id, Func<T, string> name, Func<T, List<string>> fields)
        => profiles.Select(p => new ProfileValueFinding(id(p), name(p), fields(p)))
            .Where(f => f.Fields.Count > 0)
            .OrderBy(f => f.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static List<string> UnreadableLists(CertProfileEntity profile, IReadOnlyDictionary<Guid, CertProfileEntity> byId)
    {
        var keyUsages = CertProfileUsageValidation.StoredListUnreadable(profile.KeyUsages);
        var extended = CertProfileUsageValidation.StoredListUnreadable(profile.ExtendedKeyUsages);
        if (!keyUsages && !extended)
            return [];
        var effective = InfrastructureCertProfiles.Effective(profile, InfrastructureCertProfiles.ParentOf(profile, byId));
        var fields = new List<string>();
        if (keyUsages && CertProfileUsageValidation.StoredListUnreadable(effective.KeyUsages))
            fields.Add("keyUsages");
        if (extended && CertProfileUsageValidation.StoredListUnreadable(effective.ExtendedKeyUsages))
            fields.Add("extendedKeyUsages");
        return fields;
    }

    private static List<string> NotCarriedFields(RequestProfileEntity profile)
    {
        List<SubjectDnFieldRule?> rules;
        try
        {
            rules = JsonSerializer.Deserialize<List<SubjectDnFieldRule?>>(
                string.IsNullOrWhiteSpace(profile.SubjectDnRules) ? "[]" : profile.SubjectDnRules, SafeJsonOptions.Stored) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
        return rules
            .Where(r => r != null && new[] { r.FixedValue, r.DefaultValue }.Any(v =>
                !string.IsNullOrEmpty(v) && RequestProfileEnforcement.NotCarriedError(r.Field, v) != null))
            .Select(r => r!.Field)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static string Names(string kind, IReadOnlyList<ProfileValueFinding> found)
    {
        var names = string.Join(", ", found.Take(Named).Select(f => $"'{f.Name}'"));
        return $"{kind}{(found.Count == 1 ? "" : "s")} {names}{(found.Count > Named ? $" and {found.Count - Named} more" : "")}";
    }
}
