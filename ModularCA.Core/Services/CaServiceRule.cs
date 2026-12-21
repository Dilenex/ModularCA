using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>
/// The one rule for a CA taken out of service: "A disabled CA stops issuing, but continues
/// responding and revoking through the protocols it has enabled." It cascades to the CAs it
/// issued: a CA is out of service when it is disabled, when its space is disabled, or when any CA
/// above it is disabled or in a disabled space. Out of service, a CA stops everything that issues
/// or leads to issuance, with one exception: its own OCSP responder certificate, so that it keeps
/// answering (<see cref="OwnOcspResponderExceptionAsync"/>). It keeps, through the protocols switched on for it: revocation requests,
/// CRLs and OCSP, its own certificate and chain, answers about what already exists, and what a
/// client of such a protocol needs to ask them (SCEP's GetCACert and GetCACaps). A protocol
/// switched off for the CA or the instance stays off. The state is computed from the hierarchy,
/// never stored: re-enabling a CA brings back the CAs beneath it as they were, and a CA disabled on
/// its own stays disabled. Every protocol path asks this class, most through
/// <see cref="CaResolverService"/>.
/// </summary>
public static class CaServiceRule
{
    /// <summary>The rule in the owner's words, for every place that states it.</summary>
    public const string Rule = "A disabled CA stops issuing, but continues responding and revoking through the protocols it has enabled.";

    /// <summary>The detail a protocol gives when it refuses a request that would issue at a CA out of service.</summary>
    public const string NotIssuing =
        "This CA is not issuing: it, the space that holds it, or a CA above it is disabled. It still answers revocation and status requests.";

    /// <summary>
    /// Whether <paramref name="ca"/> is out of service: disabled itself, in a disabled space, or
    /// beneath a CA that is either. A root costs one query (its space); a CA with a parent costs two
    /// (<see cref="CaServiceMap.LoadAsync"/>), however deep it sits.
    /// </summary>
    public static async Task<bool> OutOfServiceAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
        => (await StatusAsync(db, ca, ct)).OutOfService;

    /// <summary>
    /// The service state of <paramref name="ca"/> and, when it is out of service, the nearest cause
    /// (<see cref="CaServiceStatus"/>). The CA's own enabled flag, deleted flag and space are read
    /// from <paramref name="ca"/>; those of the CAs above it from the database.
    /// </summary>
    public static async Task<CaServiceStatus> StatusAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        if (ca.IsDeleted || !ca.IsEnabled)
            return ca.IsDeleted ? CaServiceStatus.SelfDeleted : CaServiceStatus.Self;
        if (ca.ParentCaId == null)
        {
            if (ca.SpaceId is not Guid spaceId)
                return CaServiceStatus.InService;
            var off = await CaServiceMap.OffSpaces(db).Where(s => s.Id == spaceId).Select(s => new { s.Name, s.IsDeleted }).FirstOrDefaultAsync(ct);
            return off == null ? CaServiceStatus.InService : CaServiceStatus.OwnSpace(off.Name, off.IsDeleted);
        }
        return (await CaServiceMap.LoadAsync(db, ct)).StatusOf(ca);
    }

    /// <summary>
    /// The sentence for <paramref name="ca"/> when it is out of service (<see cref="CaServiceStatus.Sentence"/>),
    /// null when it issues, naming the CA or space that stops it only where
    /// <paramref name="maySeeSpace"/> admits that CA's space or the CA's own (<see cref="CaServiceMap.SentenceFor"/>).
    /// </summary>
    public static async Task<string?> SentenceAsync(ModularCADbContext db, CertificateAuthorityEntity ca, Func<Guid?, bool> maySeeSpace, CancellationToken ct = default)
    {
        if (ca.ParentCaId != null)
            return (await CaServiceMap.LoadAsync(db, ct)).SentenceFor(ca, maySeeSpace);
        var status = await StatusAsync(db, ca, ct);
        return status.Sentence(maySeeSpace(ca.SpaceId));
    }

    /// <summary>
    /// Why an action on <paramref name="ca"/> itself (renewing its certificate, re-keying it,
    /// cross-certifying it) is refused while it is out of service, null while it issues:
    /// "CA 'X' is disabled. Enable it before {what}.", "CA 'X' is in the disabled space 'S'.
    /// Enable the space before {what}.", or "CA 'X' is not issuing: a CA above it is disabled. It
    /// must issue again before {what}." Its space, or the CA or space above that stops it, is named
    /// only where <paramref name="maySee"/> admits the space concerned; null never names them, and
    /// a deleted one is never named.
    /// </summary>
    /// <param name="db">The application database.</param>
    /// <param name="ca">The CA acted on.</param>
    /// <param name="what">What waits for it, as the end of the sentence: "its certificate is renewed".</param>
    /// <param name="maySee">The reader's space fence, or null for a reader told no names.</param>
    /// <param name="ct">Cancels the read.</param>
    public static async Task<string?> OwnRefusalAsync(ModularCADbContext db, CertificateAuthorityEntity ca, string what, Func<Guid?, bool>? maySee, CancellationToken ct = default)
    {
        var state = await StatusAsync(db, ca, ct);
        switch (state.Cause)
        {
            case CaServiceCause.InService:
                return null;
            case CaServiceCause.Disabled:
                return state.CauseDeleted ? $"CA '{ca.Name}' was deleted." : $"CA '{ca.Name}' is disabled. Enable it before {what}.";
            case CaServiceCause.SpaceDisabled when state.CauseDeleted:
                return $"The space that holds CA '{ca.Name}' was deleted.";
            case CaServiceCause.SpaceDisabled:
                return (maySee?.Invoke(ca.SpaceId) == true
                    ? $"CA '{ca.Name}' is in the disabled space '{state.CauseSpaceName}'."
                    : $"The space that holds CA '{ca.Name}' is disabled.") + $" Enable the space before {what}.";
            default:
                var sentence = (maySee == null ? state.Sentence(causeVisible: false) : await SentenceAsync(db, ca, maySee, ct))!;
                return $"CA '{ca.Name}' is not issuing: {CaServiceStatus.ReasonOf(sentence)} It must issue again before {what}.";
        }
    }

    /// <summary>What the audit records about a certificate issued under <see cref="OwnOcspResponderExceptionAsync"/>.</summary>
    public const string OwnOcspResponderException =
        "Issued for a CA that is not issuing, under the one exception for its own OCSP responder certificate.";

    /// <summary>
    /// Whether OCSP is switched off for the CA with id <paramref name="caId"/>: its OCSP protocol
    /// row exists and is off. A CA with no OCSP row answers OCSP, as the responder reads it.
    /// </summary>
    public static Task<bool> OcspSwitchedOffAsync(ModularCADbContext db, Guid caId, CancellationToken ct = default)
        => db.CaProtocolConfigs.AsNoTracking().AnyAsync(pc => pc.CaId == caId && pc.Protocol == "OCSP" && !pc.IsEnabled, ct);

    /// <summary>
    /// The one certificate a CA out of service still signs: its own delegated OCSP responder
    /// certificate. The owner's reason (2026-12-20): a disabled CA keeps answering, and it cannot
    /// answer OCSP once that certificate expires. True only when every one of these holds:
    /// <paramref name="role"/> is the OCSP responder role (<see cref="InfrastructureCertRole.Key"/>),
    /// passed by the one path that reissues a CA's delegated signers; the CA whose certificate row is <paramref name="caCertificateId"/>
    /// exists, is not deleted, is not an SSH CA and is out of service (a CA in service needs no
    /// exception); OCSP is on for the instance (<see cref="InstanceOcspEnabledAsync"/>) and not
    /// switched off for the CA (<see cref="OcspSwitchedOffAsync"/>); <paramref name="request"/> is an
    /// infrastructure request signed under a profile of this CA, for the certificate profile the CA
    /// names for its OCSP responder (or the seeded default), whose extended key usage is OCSP
    /// signing and nothing else; its subject is exactly the responder subject derived from the CA's
    /// own certificate (<see cref="CaCreationService.ServiceSubject"/>), and it asks for no
    /// alternative names and carries no subject or alternative-name overrides. Every other
    /// issuance at a CA out of service stays refused.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="caCertificateId">The certificate row of the CA that would sign.</param>
    /// <param name="caCert">That CA's certificate, the one that would sign.</param>
    /// <param name="request">The request that would be signed.</param>
    /// <param name="role">The key of the service-certificate role the caller issues for; only the OCSP responder's qualifies.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<bool> OwnOcspResponderExceptionAsync(
        ModularCADbContext db, Guid caCertificateId, Org.BouncyCastle.X509.X509Certificate caCert, CertRequestEntity request, string? role, CancellationToken ct = default)
    {
        if (role != InfrastructureCertProfiles.OcspResponder.Key)
            return false;
        if (!request.IsInfrastructureCert || request.CertProfileId is not Guid certProfileId)
            return false;
        if (!string.IsNullOrWhiteSpace(request.SubjectAlternativeNames) && request.SubjectAlternativeNames.Trim() is not ("[]" or "null"))
            return false;
        if (!IsEmptyJson(request.SubjectOverrides) || !IsEmptyJson(request.SanOverrides))
            return false;
        if (!string.Equals(request.Subject, CaCreationService.ServiceSubject(caCert, InfrastructureCertProfiles.OcspResponder), StringComparison.Ordinal))
            return false;
        if (!await InstanceOcspEnabledAsync(db, ct))
            return false;
        var ca = await db.CertificateAuthorities.IgnoreQueryFilters().AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == caCertificateId && !c.IsDeleted, ct);
        if (ca == null || ca.IsSshCa || !await OutOfServiceAsync(db, ca, ct))
            return false;
        if (request.SigningProfileId is not Guid signingProfileId
            || !await db.SigningProfiles.AsNoTracking().AnyAsync(sp => sp.Id == signingProfileId && sp.IssuerId == caCertificateId, ct))
            return false;
        if (await OcspSwitchedOffAsync(db, ca.Id, ct))
            return false;
        var responder = InfrastructureCertProfiles.OcspResponder;
        var profile = await InfrastructureCertProfiles.ResolveAsync(db, InfrastructureCertProfiles.ChosenId(ca, responder), responder, ct);
        if (profile == null || profile.Id != certProfileId)
            return false;
        var effective = InfrastructureCertProfiles.Effective(profile, await InfrastructureCertProfiles.ParentOfAsync(db, profile, ct), db);
        return OnlyOcspSigning(effective.ExtendedKeyUsages, InfrastructureCertProfiles.EkuCatalog(db));
    }

    /// <summary>Whether <paramref name="json"/> holds nothing: null, blank, or an empty JSON array, object or null.</summary>
    private static bool IsEmptyJson(string? json)
        => string.IsNullOrWhiteSpace(json) || json.Trim() is "[]" or "{}" or "null";

    /// <summary>
    /// Whether an extended key usage list (JSON, as profiles store it) holds OCSP signing and
    /// nothing else, each entry read as issuance reads it (<paramref name="catalog"/>).
    /// </summary>
    internal static bool OnlyOcspSigning(string? extendedKeyUsagesJson, IReadOnlyDictionary<string, string>? catalog = null)
    {
        var role = InfrastructureCertProfiles.OcspResponder;
        List<string?> listed;
        try
        {
            listed = System.Text.Json.JsonSerializer.Deserialize<List<string?>>(string.IsNullOrWhiteSpace(extendedKeyUsagesJson) ? "[]" : extendedKeyUsagesJson) ?? [];
        }
        catch (System.Text.Json.JsonException)
        {
            return false;
        }
        return listed.Count > 0 && listed.All(entry => entry != null
            && InfrastructureCertProfiles.ListsExtendedKeyUsage(System.Text.Json.JsonSerializer.Serialize(new[] { entry }), role.RequiredEkuOid!, role.RequiredEkuName!, catalog));
    }

    /// <summary>
    /// Whether OCSP is on for the instance: its feature flag (<c>OCSP.Enabled</c>) is on, as the
    /// responder and its readiness read it. Read from the database each time, not from a cache.
    /// </summary>
    public static Task<bool> InstanceOcspEnabledAsync(ModularCADbContext db, CancellationToken ct = default)
    {
        var flag = ModularCA.Shared.Enrollment.ProtocolCompatibility.FeatureFlagName("OCSP");
        return db.FeatureFlags.AsNoTracking().AnyAsync(f => f.Name == flag && f.Enabled, ct);
    }
}

/// <summary>Why a CA is out of service, or that it is not.</summary>
public enum CaServiceCause
{
    /// <summary>In service: it issues.</summary>
    InService,
    /// <summary>The CA itself is disabled (or deleted).</summary>
    Disabled,
    /// <summary>The space that holds the CA is disabled (or deleted).</summary>
    SpaceDisabled,
    /// <summary>A CA above it is disabled.</summary>
    ParentDisabled,
    /// <summary>A CA above it is in a disabled (or deleted) space.</summary>
    ParentSpaceDisabled,
    /// <summary>A CA above it was deleted.</summary>
    ParentDeleted,
}

/// <summary>
/// A CA's service state (<see cref="CaServiceRule"/>) with the nearest cause when it is out of
/// service: the CA or space that stops it.
/// </summary>
/// <param name="Cause">Why the CA is out of service, or <see cref="CaServiceCause.InService"/>.</param>
/// <param name="CauseCaId">For a cause above the CA, the CA above it that is disabled, deleted or in a disabled space.</param>
/// <param name="CauseCaName">That CA's name.</param>
/// <param name="CauseSpaceName">For a space cause, the disabled space's name.</param>
/// <param name="CauseDeleted">Whether the CA or space that stops it was deleted rather than disabled.</param>
/// <param name="CauseIsParent">For a cause above the CA, whether it is the CA's direct parent.</param>
public sealed record CaServiceStatus(
    CaServiceCause Cause, Guid? CauseCaId = null, string? CauseCaName = null, string? CauseSpaceName = null,
    bool CauseDeleted = false, bool CauseIsParent = false)
{
    /// <summary>In service.</summary>
    public static readonly CaServiceStatus InService = new(CaServiceCause.InService);

    /// <summary>Disabled itself.</summary>
    public static readonly CaServiceStatus Self = new(CaServiceCause.Disabled);

    /// <summary>Deleted itself.</summary>
    public static readonly CaServiceStatus SelfDeleted = new(CaServiceCause.Disabled, CauseDeleted: true);

    /// <summary>In the disabled (or, with <paramref name="deleted"/>, deleted) space <paramref name="spaceName"/>.</summary>
    public static CaServiceStatus OwnSpace(string spaceName, bool deleted = false) => new(CaServiceCause.SpaceDisabled, CauseSpaceName: spaceName, CauseDeleted: deleted);

    /// <summary>Whether the CA is out of service, for any cause.</summary>
    public bool OutOfService => Cause != CaServiceCause.InService;

    /// <summary>
    /// The cause alone, as a sentence of its own: <paramref name="sentence"/> (one of
    /// <see cref="Sentence"/>'s) without its "Not issuing: " opening, so a refusal can
    /// say "CA 'X' is not issuing: a CA above it is disabled." without repeating itself.
    /// </summary>
    public static string ReasonOf(string sentence)
        => sentence.StartsWith(NotIssuingPrefix, StringComparison.Ordinal) ? sentence[NotIssuingPrefix.Length..] : sentence;

    private const string NotIssuingPrefix = "Not issuing: ";

    /// <summary>
    /// What a CA out of service means for its own certificate, said after an expiry notice: it is
    /// not renewed while the CA is not issuing. A CA disabled itself is told to be enabled; one
    /// stopped by its space or a CA above is renewed once it issues again. Null in service.
    /// </summary>
    public string? RenewalNote => Cause switch
    {
        CaServiceCause.InService => null,
        CaServiceCause.Disabled when !CauseDeleted => "Its certificate cannot be renewed while it is not issuing: enable the CA to renew it.",
        _ => "Its certificate cannot be renewed while it is not issuing: it is renewed once it issues again.",
    };

    /// <summary>Whether the CA is out of service only because of a CA above it.</summary>
    public bool StoppedFromAbove => Cause is CaServiceCause.ParentDisabled or CaServiceCause.ParentSpaceDisabled or CaServiceCause.ParentDeleted;

    /// <summary>
    /// The sentence the console and the API show for a CA out of service, null when it is in
    /// service: "Not issuing: Example Root is disabled." With <paramref name="causeVisible"/>
    /// false, for a reader who may not see the CA or space that stops it, neither is named. A CA
    /// or space that was deleted is never named.
    /// </summary>
    public string? Sentence(bool causeVisible = true) => Cause switch
    {
        CaServiceCause.Disabled => CauseDeleted ? "Not issuing: this CA was deleted." : "Not issuing: this CA is disabled.",
        CaServiceCause.SpaceDisabled when causeVisible && !CauseDeleted => $"Not issuing: its space {CauseSpaceName} is disabled.",
        CaServiceCause.SpaceDisabled => CauseDeleted ? "Not issuing: the space that holds it was deleted." : "Not issuing: the space that holds it is disabled.",
        CaServiceCause.ParentDeleted => CauseIsParent ? "Not issuing: its parent CA was deleted." : "Not issuing: a CA above it was deleted.",
        CaServiceCause.ParentDisabled when causeVisible => $"Not issuing: {CauseCaName} is disabled.",
        CaServiceCause.ParentSpaceDisabled when causeVisible && !CauseDeleted => $"Not issuing: {CauseCaName} is in the disabled space {CauseSpaceName}.",
        CaServiceCause.ParentSpaceDisabled when CauseDeleted => "Not issuing: a CA above it was deleted.",
        CaServiceCause.ParentDisabled or CaServiceCause.ParentSpaceDisabled => "Not issuing: a CA above it is disabled.",
        _ => null,
    };
}

/// <summary>
/// The service state of every CA of the instance, read in two queries (every CA's place in the
/// hierarchy, and the disabled spaces) and walked in memory, so a check costs the same at any
/// depth. Deleted CAs are read too, and a CA beneath one is out of service. Read afresh for each
/// decision, never cached: a change to the hierarchy applies to the next request. The walk itself
/// is <see cref="CaServiceHierarchy"/>, which the signer runs too.
/// </summary>
public sealed class CaServiceMap
{
    private readonly CaServiceHierarchy _hierarchy;

    private CaServiceMap(CaServiceHierarchy hierarchy) => _hierarchy = hierarchy;

    /// <summary>The spaces that take their CAs out of service: disabled or deleted.</summary>
    internal static IQueryable<SpaceEntity> OffSpaces(ModularCADbContext db) => CaServiceHierarchy.OffSpacesQuery(db);

    /// <summary>Reads the map.</summary>
    public static async Task<CaServiceMap> LoadAsync(ModularCADbContext db, CancellationToken ct = default)
        => new(await CaServiceHierarchy.LoadAsync(db, ct));

    /// <summary>Reads the map, for the callers that cannot wait (the EST trust anchors).</summary>
    public static CaServiceMap Load(ModularCADbContext db) => new(CaServiceHierarchy.Load(db));

    /// <summary>
    /// This map as it would be with the CA <paramref name="disabledCaId"/> disabled, or the space
    /// <paramref name="disabledSpaceId"/> disabled, or both: what a disable would leave, worked out
    /// before it is saved. This map is unchanged.
    /// </summary>
    /// <param name="disabledCaId">A CA to treat as disabled, or null.</param>
    /// <param name="disabledSpaceId">A space to treat as disabled, or null.</param>
    public CaServiceMap Assuming(Guid? disabledCaId = null, Guid? disabledSpaceId = null)
        => new(_hierarchy.Assuming(disabledCaId, disabledSpaceId));

    /// <summary>The state of the CA with id <paramref name="caId"/>; in service for an id the map does not hold.</summary>
    public CaServiceStatus StatusOf(Guid caId) => Status(_hierarchy.StopOf(caId));

    /// <summary>The state of <paramref name="ca"/>, with its own flags and space read from the entity.</summary>
    public CaServiceStatus StatusOf(CertificateAuthorityEntity ca)
        => Status(_hierarchy.StopOf(ca.Id, ca.ParentCaId, ca.IsEnabled, ca.IsDeleted, ca.SpaceId));

    /// <summary>The space of the CA with id <paramref name="caId"/>; null for an instance CA or an id the map does not hold.</summary>
    public Guid? SpaceOf(Guid caId) => _hierarchy.Nodes.TryGetValue(caId, out var row) ? row.SpaceId : null;

    /// <summary>
    /// The sentence for <paramref name="ca"/> (<see cref="CaServiceStatus.Sentence"/>), null when it
    /// is in service. The CA above it that stops it is named only when
    /// <paramref name="maySeeSpace"/> admits that CA's space, and the CA's own disabled space only
    /// when it admits that space.
    /// </summary>
    public string? SentenceFor(CertificateAuthorityEntity ca, Func<Guid?, bool> maySeeSpace)
    {
        var status = StatusOf(ca);
        return status.Sentence(CauseVisible(status, ca.SpaceId, maySeeSpace));
    }

    /// <summary>
    /// Whether a reader <paramref name="maySeeSpace"/> admits may be told the names in
    /// <paramref name="status"/>, the state of a CA in space <paramref name="caSpaceId"/>: the CA
    /// above that stops it is named when its space is admitted, the CA's own space when that is.
    /// </summary>
    public bool CauseVisible(CaServiceStatus status, Guid? caSpaceId, Func<Guid?, bool> maySeeSpace)
        => status.CauseCaId is Guid cause ? maySeeSpace(SpaceOf(cause)) : maySeeSpace(caSpaceId);

    /// <summary>Whether the CA with id <paramref name="caId"/> is out of service.</summary>
    public bool OutOfService(Guid caId) => _hierarchy.StopOf(caId).OutOfService;

    /// <summary>The ids of every CA out of service, for any cause.</summary>
    public HashSet<Guid> OutOfServiceIds() => _hierarchy.Nodes.Keys.Where(OutOfService).ToHashSet();

    /// <summary>
    /// The CAs beneath the CA with id <paramref name="caId"/> (children, their children and so on)
    /// that are in service in this map: the CAs that stop issuing when that CA is disabled, read
    /// before the change.
    /// </summary>
    public int InServiceBeneath(Guid caId)
    {
        var count = 0;
        var seen = new HashSet<Guid> { caId };
        var queue = new Queue<Guid>([caId]);
        while (queue.Count > 0)
        {
            var parent = queue.Dequeue();
            foreach (var child in _hierarchy.Nodes.Values.Where(r => r.ParentCaId == parent && seen.Add(r.Id)))
            {
                if (!OutOfService(child.Id))
                    count++;
                queue.Enqueue(child.Id);
            }
        }
        return count;
    }

    /// <summary>
    /// The CAs in service in this map that sit beneath a CA of space <paramref name="spaceId"/> and
    /// belong to another space or to none: the CAs outside the space that stop issuing when it is
    /// disabled, read before the change.
    /// </summary>
    public int InServiceElsewhereBeneath(Guid spaceId)
    {
        var rows = _hierarchy.Nodes;
        var count = 0;
        foreach (var row in rows.Values.Where(r => r.SpaceId != spaceId && !OutOfService(r.Id)))
        {
            var seen = new HashSet<Guid> { row.Id };
            for (var parentId = row.ParentCaId; parentId is Guid p && seen.Add(p) && rows.TryGetValue(p, out var parent); parentId = parent.ParentCaId)
            {
                if (parent.SpaceId == spaceId)
                {
                    count++;
                    break;
                }
            }
        }
        return count;
    }

    /// <summary>The <see cref="CaServiceStatus"/> for what the walk found.</summary>
    private static CaServiceStatus Status(CaServiceHierarchy.Stop stop) => stop.Kind switch
    {
        CaServiceHierarchy.StopKind.Self => stop.SelfDeleted ? CaServiceStatus.SelfDeleted : CaServiceStatus.Self,
        CaServiceHierarchy.StopKind.OwnSpace => CaServiceStatus.OwnSpace(stop.Space!.Name, stop.Space.Deleted),
        CaServiceHierarchy.StopKind.ParentDeleted => new CaServiceStatus(CaServiceCause.ParentDeleted, stop.Cause!.Id, stop.Cause.Name, CauseDeleted: true, CauseIsParent: stop.Direct),
        CaServiceHierarchy.StopKind.ParentDisabled => new CaServiceStatus(CaServiceCause.ParentDisabled, stop.Cause!.Id, stop.Cause.Name, CauseIsParent: stop.Direct),
        CaServiceHierarchy.StopKind.ParentSpace => new CaServiceStatus(CaServiceCause.ParentSpaceDisabled, stop.Cause!.Id, stop.Cause.Name, stop.Space!.Name, stop.Space.Deleted, stop.Direct),
        _ => CaServiceStatus.InService,
    };
}
