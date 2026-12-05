using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>
/// The OID catalog's key usage and extended key usage rows, read once, and the check every
/// writer of a certificate profile runs against them (<see cref="CertProfileUsageValidation"/>):
/// <see cref="CertProfileService"/> on create and update, which refuses with
/// <c>MCA-PRF-002</c>, and <see cref="PolicySyncService"/> for the profiles a policy file
/// creates or updates, which skips the profile and reports the same message in its result.
/// It also resolves a profile's key usages to bits (<see cref="KeyUsageBits"/>) for
/// <see cref="CertProfileKeyUsageCheck"/>.
/// </summary>
internal sealed class CertProfileUsageCatalog
{
    private readonly List<(string? Oid, string? FriendlyName)> _standard;
    private readonly List<(string? Oid, string? FriendlyName)> _extended;

    private CertProfileUsageCatalog(
        List<(string? Oid, string? FriendlyName)> standard, List<(string? Oid, string? FriendlyName)> extended)
    {
        _standard = standard;
        _extended = extended;
    }

    /// <summary>Reads the catalog's Standard and Extended rows from <paramref name="db"/>.</summary>
    public static async Task<CertProfileUsageCatalog> LoadAsync(ModularCADbContext db)
    {
        var rows = await db.OIDOptions.AsNoTracking()
            .Where(o => o.KeyUsage == "Standard" || o.KeyUsage == "Extended")
            .Select(o => new { o.OID, o.FriendlyName, o.KeyUsage })
            .ToListAsync();
        List<(string? Oid, string? FriendlyName)> Of(string kind)
            => rows.Where(o => o.KeyUsage == kind).Select(o => ((string?)o.OID, (string?)o.FriendlyName)).ToList();
        return new CertProfileUsageCatalog(Of("Standard"), Of("Extended"));
    }

    /// <summary>
    /// True when the fields hold no entry that needs the catalog: every entry is one the profile
    /// already stores (<paramref name="storedKeyUsages"/>, <paramref name="storedExtendedKeyUsages"/>),
    /// or there is none. Lets a caller skip the catalog read for a save that adds no usage.
    /// </summary>
    public static bool NothingToResolve(
        string? keyUsages, string? extendedKeyUsages, string? storedKeyUsages, string? storedExtendedKeyUsages)
        => CertProfileUsageValidation.CheckKeyUsages(keyUsages, [], storedKeyUsages).IsValid
            && CertProfileUsageValidation.CheckExtendedKeyUsages(extendedKeyUsages, [], storedExtendedKeyUsages).IsValid;

    /// <summary>
    /// The <c>KeyUsage</c> bits a certificate built from <paramref name="keyUsages"/> may carry,
    /// read as issuance reads them: each entry resolved against the catalog's Standard rows by
    /// friendly name or OID in any spelling, then parsed by <see cref="KeyUsageFriendlyNames"/>.
    /// An entry the catalog does not resolve, or whose name does not parse, adds nothing, as
    /// issuance leaves it out.
    /// </summary>
    /// <param name="keyUsages">The key usage entries (<see cref="CertProfileUsageValidation.ParseField"/>).</param>
    public int KeyUsageBits(IEnumerable<string> keyUsages)
    {
        var lookup = UsageCatalogResolver.BuildLookup(_standard, e => e.FriendlyName!);
        var bits = 0;
        foreach (var entry in keyUsages)
        {
            if (UsageCatalogResolver.Resolve(lookup, entry) is not string name)
                continue;
            try
            {
                bits |= KeyUsageFriendlyNames.Parse(name);
            }
            catch (InvalidOperationException)
            {
                // Issuance fails on it too; that is not the question this answers.
            }
        }
        return bits;
    }

    /// <summary>
    /// The OIDs of <paramref name="extendedKeyUsages"/>, each resolved against the catalog's
    /// Extended rows by OID or friendly name in any spelling, as issuance resolves them; an entry
    /// the catalog does not resolve is kept as written.
    /// </summary>
    /// <param name="extendedKeyUsages">The extended key usage entries (<see cref="CertProfileUsageValidation.ParseField"/>).</param>
    public List<string> ExtendedKeyUsageOids(IEnumerable<string> extendedKeyUsages)
    {
        var lookup = UsageCatalogResolver.BuildLookup(_extended, e => e.Oid!);
        return extendedKeyUsages.Select(entry => UsageCatalogResolver.Resolve(lookup, entry) ?? entry.Trim()).ToList();
    }

    /// <summary>
    /// What is wrong with a profile's usages, or null: a key usage or an extended key usage the
    /// catalog cannot resolve, by friendly name or OID in any spelling issuance resolves, or
    /// <c>anyExtendedKeyUsage</c>. The fields are read as a JSON array or a comma-separated list.
    /// Entries the profile already stores are not checked again, so a profile written before this
    /// check can still be changed; pass null for both on a create.
    /// </summary>
    /// <param name="keyUsages">The key usages being written.</param>
    /// <param name="extendedKeyUsages">The extended key usages being written.</param>
    /// <param name="storedKeyUsages">The key usages the profile stores now, or null on a create.</param>
    /// <param name="storedExtendedKeyUsages">The extended key usages the profile stores now, or null on a create.</param>
    public string? Problem(
        string? keyUsages, string? extendedKeyUsages, string? storedKeyUsages, string? storedExtendedKeyUsages)
    {
        var problems = new List<string>();
        var standard = CertProfileUsageValidation.CheckKeyUsages(keyUsages, _standard, storedKeyUsages);
        if (!standard.IsValid)
            problems.Add(CertProfileUsageValidation.DescribeFailure("KeyUsages", standard));
        var extended = CertProfileUsageValidation.CheckExtendedKeyUsages(extendedKeyUsages, _extended, storedExtendedKeyUsages);
        if (!extended.IsValid)
            problems.Add(CertProfileUsageValidation.DescribeFailure("ExtendedKeyUsages", extended));
        return problems.Count == 0 ? null : string.Join(" ", problems);
    }
}
