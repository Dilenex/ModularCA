using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Database;

namespace ModularCA.Core.Helpers;

/// <summary>
/// What <see cref="RequestProfileCertProfiles.CheckAsync"/> found for a request profile and a
/// certificate profile.
/// </summary>
/// <param name="RequestProfileFound">Whether the request profile exists; when false nothing else was checked.</param>
/// <param name="Refusal">The MCA-CFG-022 sentence when it does not allow the certificate profile; null when it does or was not found.</param>
public sealed record RequestProfilePairCheck(bool RequestProfileFound, string? Refusal);

/// <summary>
/// A protocol on a CA whose request profile does not allow the certificate profile the protocol
/// is set to (<see cref="RequestProfileCertProfiles.AdviceAsync"/>): every enrollment there is
/// refused until an allowed certificate profile is chosen.
/// </summary>
/// <param name="Refusal">The MCA-CFG-022 sentence for the pair.</param>
/// <param name="AllowedCertProfileNames">The profiles the request profile allows that the CA can use, its default first.</param>
public sealed record ProtocolPairAdvice(string Refusal, IReadOnlyList<string> AllowedCertProfileNames);

/// <summary>
/// The certificate profiles a request profile designates, and the one rule that holds a
/// certificate profile to them: the console's request submission, enrollment tokens, the
/// protocol configurations and the protocols' enrollments
/// (<see cref="RequestProfileValidationService.ResolveCertProfileIdAsync"/>) all ask
/// <see cref="WhyNotAllowedAsync"/> (MCA-CFG-022).
/// </summary>
public static class RequestProfileCertProfiles
{
    /// <summary>What the refusal names instead of the allowed profiles when the CA can use none of them.</summary>
    public const string NoneThisCaCanUse = "(none this CA can use)";

    /// <summary>
    /// The designated certificate profile ids: the default, then the allowed list (a JSON array
    /// of ids), without repeats. An allowed list that is not blank and does not read
    /// (<see cref="AllowedListUnreadable"/>) allows nothing: it adds <see cref="Guid.Empty"/>, which
    /// no certificate profile has, so the designation is never empty ("any") because of it.
    /// </summary>
    /// <param name="defaultCertProfileId">The request profile's default certificate profile.</param>
    /// <param name="allowedCertProfileIds">The request profile's allowed list as stored.</param>
    public static List<Guid> DesignatedIds(Guid? defaultCertProfileId, string? allowedCertProfileIds)
    {
        var ids = new List<Guid>();
        if (defaultCertProfileId is Guid first)
            ids.Add(first);
        if (!string.IsNullOrWhiteSpace(allowedCertProfileIds))
        {
            try
            {
                foreach (var id in JsonSerializer.Deserialize<List<Guid>>(allowedCertProfileIds) ?? [])
                    if (!ids.Contains(id)) ids.Add(id);
            }
            catch (JsonException)
            {
                if (!ids.Contains(Guid.Empty)) ids.Add(Guid.Empty);
            }
        }
        return ids;
    }

    /// <summary>Whether a request profile's stored allowed list is not blank and does not read as a JSON array of ids.</summary>
    /// <param name="allowedCertProfileIds">The allowed list as stored.</param>
    public static bool AllowedListUnreadable(string? allowedCertProfileIds)
    {
        if (string.IsNullOrWhiteSpace(allowedCertProfileIds))
            return false;
        try
        {
            JsonSerializer.Deserialize<List<Guid>>(allowedCertProfileIds);
            return false;
        }
        catch (JsonException)
        {
            return true;
        }
    }

    /// <summary>The clause for a request profile whose allowed list does not read: it allows no certificate profile.</summary>
    public const string AllowedListUnreadableClause =
        "its list of allowed certificate profiles cannot be read, so it allows none until an administrator saves the list again";

    /// <summary>
    /// The ids of the certificate profiles CA <paramref name="caId"/> of <paramref name="spaceId"/>
    /// can be given (<see cref="ProtocolDefaults.UsableLeafProfilesAsync"/>), for the names a
    /// refusal may show. <paramref name="caId"/> empty: a CA not created yet in that scope. Read
    /// without tracking: only the ids are kept.
    /// </summary>
    public static async Task<HashSet<Guid>> UsableIdsAsync(ModularCADbContext db, Guid caId, Guid? spaceId, CancellationToken ct = default)
        => (await ProtocolDefaults.UsableLeafProfilesAsync(db, caId, spaceId, ct, noTracking: true)).Select(p => p.Id).ToHashSet();

    /// <summary>
    /// Why a request profile with this default and allowed list (after inheritance) does not
    /// allow <paramref name="certProfileId"/>, as the clause that follows "does not permit this
    /// request:" (<see cref="RefusalMessage"/>), or null when it does: one that designates
    /// certificate profiles (<see cref="DesignatedIds"/>) allows only those, one that designates
    /// none allows any. The clause names only the allowed profiles among <paramref name="usable"/>,
    /// the profiles the CA in question can use (<see cref="UsableIdsAsync"/>), and
    /// <see cref="NoneThisCaCanUse"/> when that leaves none; without <paramref name="usable"/> it
    /// names every allowed profile that still exists.
    /// </summary>
    /// <param name="db">The database, for the names of the allowed profiles.</param>
    /// <param name="defaultCertProfileId">The request profile's effective default certificate profile.</param>
    /// <param name="allowedCertProfileIds">The request profile's effective allowed list.</param>
    /// <param name="certProfileId">The certificate profile asked about.</param>
    /// <param name="usable">The profiles the CA in question can use, or null for no filter.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<string?> WhyNotAllowedAsync(ModularCADbContext db, Guid? defaultCertProfileId, string? allowedCertProfileIds,
        Guid certProfileId, IReadOnlyCollection<Guid>? usable = null, CancellationToken ct = default)
    {
        if (AllowedListUnreadable(allowedCertProfileIds))
            return AllowedListUnreadableClause;
        var designated = DesignatedIds(defaultCertProfileId, allowedCertProfileIds);
        if (designated.Count == 0 || designated.Contains(certProfileId))
            return null;
        var shown = usable == null ? designated : designated.Where(usable.Contains).ToList();
        var names = await db.CertProfiles.AsNoTracking()
            .Where(cp => shown.Contains(cp.Id)).OrderBy(cp => cp.Name).Select(cp => cp.Name).ToListAsync(ct);
        var none = usable == null ? "(none that still exist)" : NoneThisCaCanUse;
        return $"the certificate profile is not one it allows. Allowed: {(names.Count > 0 ? string.Join(", ", names) : none)}";
    }

    /// <summary>The console's MCA-CFG-022 sentence for a request profile named <paramref name="requestProfileName"/> and the reason <paramref name="why"/>.</summary>
    public static string RefusalMessage(string requestProfileName, string why)
        => $"The request profile '{requestProfileName}' does not permit this request: {why}.";

    /// <summary>
    /// <see cref="WhyNotAllowedAsync"/> for the request profile <paramref name="requestProfileId"/>
    /// with its inheritance applied, as the whole MCA-CFG-022 sentence. A request profile that does
    /// not exist is reported as not found, and its caller decides; any other failure propagates.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="requestProfileId">The request profile.</param>
    /// <param name="certProfileId">The certificate profile asked about.</param>
    /// <param name="usable">The profiles the CA in question can use (<see cref="UsableIdsAsync"/>), or null for no filter on the names shown.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<RequestProfilePairCheck> CheckAsync(ModularCADbContext db, Guid requestProfileId, Guid certProfileId,
        IReadOnlyCollection<Guid>? usable = null, CancellationToken ct = default)
    {
        if (await EffectiveAsync(db, requestProfileId, ct) is not { } profile)
            return new RequestProfilePairCheck(false, null);
        var why = await WhyNotAllowedAsync(db, profile.DefaultCertProfileId, profile.AllowedCertProfileIds, certProfileId, usable, ct);
        return new RequestProfilePairCheck(true, why == null ? null : RefusalMessage(profile.Name, why));
    }

    /// <summary>
    /// For a protocol set to <paramref name="certProfileId"/> under <paramref name="requestProfileId"/>,
    /// the MCA-CFG-022 sentence and the profiles to choose from when the request profile does not
    /// allow that certificate profile, which the enrollment path refuses
    /// (<see cref="RequestProfileValidationService.ResolveCertProfileIdAsync"/>, the same rule);
    /// null when the pair is allowed or the request profile does not exist.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="requestProfileId">The protocol's request profile.</param>
    /// <param name="certProfileId">The protocol's certificate profile.</param>
    /// <param name="usable">The profiles the CA can use (<see cref="UsableIdsAsync"/>), or null for no filter on the names shown.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<ProtocolPairAdvice?> AdviceAsync(ModularCADbContext db, Guid requestProfileId, Guid certProfileId,
        IReadOnlyCollection<Guid>? usable = null, CancellationToken ct = default)
    {
        var check = await CheckAsync(db, requestProfileId, certProfileId, usable, ct);
        if (check.Refusal is not string refusal || await DesignationAsync(db, requestProfileId, ct) is not { } designation)
            return null;
        var shown = usable == null ? designation.Designated : designation.Designated.Where(usable.Contains).ToList();
        var names = await db.CertProfiles.AsNoTracking().Where(cp => shown.Contains(cp.Id)).ToDictionaryAsync(cp => cp.Id, cp => cp.Name, ct);
        return new ProtocolPairAdvice(refusal, shown.Where(names.ContainsKey).Select(i => names[i]).ToList());
    }

    /// <summary>
    /// The certificate profiles the request profile <paramref name="requestProfileId"/> designates
    /// with its inheritance applied (<see cref="DesignatedIds"/>: its default first), and that
    /// default; null for a request profile that does not exist.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="requestProfileId">The request profile.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<(Guid? Default, List<Guid> Designated)?> DesignationAsync(ModularCADbContext db, Guid requestProfileId, CancellationToken ct = default)
    {
        if (await EffectiveAsync(db, requestProfileId, ct) is not { } profile)
            return null;
        return (profile.DefaultCertProfileId, DesignatedIds(profile.DefaultCertProfileId, profile.AllowedCertProfileIds));
    }

    /// <summary>
    /// For each CA of <paramref name="caIds"/> with enabled Windows templates: how many there are,
    /// and the names of those whose request profile does not allow their certificate profile, so
    /// every enrollment under them is refused (MCA-CFG-022, as <see cref="CheckAsync"/> finds).
    /// A CA with no enabled template is left out. Each pair is checked once.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="caIds">The CAs to look at.</param>
    /// <param name="ct">Cancels the reads.</param>
    public static async Task<Dictionary<Guid, (int Enabled, List<string> Refused)>> TemplatesNotAllowedAsync(
        ModularCADbContext db, IReadOnlyCollection<Guid> caIds, CancellationToken ct = default)
    {
        var templates = await db.CertificateTemplates.AsNoTracking()
            .Where(t => caIds.Contains(t.CaId) && t.IsEnabled)
            .Select(t => new { t.CaId, t.Name, t.RequestProfileId, t.CertProfileId })
            .OrderBy(t => t.Name).ToListAsync(ct);
        var pairs = new Dictionary<(Guid Request, Guid Cert), bool>();
        var found = new Dictionary<Guid, (int Enabled, List<string> Refused)>();
        foreach (var t in templates)
        {
            var refused = false;
            if (t.RequestProfileId is Guid request)
            {
                if (!pairs.TryGetValue((request, t.CertProfileId), out refused))
                    pairs[(request, t.CertProfileId)] = refused = (await CheckAsync(db, request, t.CertProfileId, ct: ct)).Refusal != null;
            }
            var entry = found.TryGetValue(t.CaId, out var seen) ? seen : (0, new List<string>());
            if (refused) entry.Item2.Add(t.Name);
            found[t.CaId] = (entry.Item1 + 1, entry.Item2);
        }
        return found;
    }

    /// <summary>The request profile with its inheritance applied, or null when it does not exist.</summary>
    private static async Task<ModularCA.Core.Models.EffectiveRequestProfile?> EffectiveAsync(ModularCADbContext db, Guid requestProfileId, CancellationToken ct)
    {
        if (!await db.RequestProfiles.AsNoTracking().AnyAsync(p => p.Id == requestProfileId, ct))
            return null;
        return await new ProfileResolutionService(db, NullLogger<ProfileResolutionService>.Instance).ResolveRequestProfileAsync(requestProfileId);
    }
}
