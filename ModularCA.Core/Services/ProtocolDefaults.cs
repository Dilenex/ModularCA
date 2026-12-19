using Microsoft.EntityFrameworkCore;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;

namespace ModularCA.Core.Services;

/// <summary>What one protocol starts with on a new CA, and where that came from.</summary>
/// <param name="Protocol">The protocol, upper case.</param>
/// <param name="Enabled">Whether the protocol is switched on for a new CA.</param>
/// <param name="CertProfileId">The certificate profile it issues under; null when no leaf profile exists at all.</param>
/// <param name="CertProfileName">That profile's name.</param>
/// <param name="Source">
/// The row that decided: <see cref="ProtocolDefaults.SourceSpace"/>,
/// <see cref="ProtocolDefaults.SourceInstance"/>, or <see cref="ProtocolDefaults.SourceBuiltIn"/>
/// when no row is stored.
/// </param>
/// <param name="StoredCertProfileId">
/// The profile the deciding row names, when it names one that can still be used; null when the
/// row leaves the choice to the built-in rule, or there is no row.
/// </param>
/// <param name="SetAsideCertProfileName">
/// The profile the deciding row names when it can no longer be a default (another scope now, a
/// CA profile, bound to a CA, or kept for the system's own certificates), so the built-in
/// profile is used instead; null otherwise. The row itself is left as it is.
/// </param>
/// <param name="RequestProfileId">
/// The request profile a new CA's protocol holds its requests to; null for none. The built-in
/// rule names none, and neither does a protocol that issues nothing (OCSP).
/// </param>
/// <param name="RequestProfileName">That request profile's name.</param>
/// <param name="SetAsideRequestProfileName">
/// The request profile the deciding row names when it can no longer be a default (it is bound
/// to a CA now, and a new CA is not that CA), so a new CA gets none; null otherwise. The row
/// itself is left as it is.
/// </param>
/// <param name="CertProfileFromRequestProfile">
/// True when the deciding row names no usable certificate profile and the certificate profile is
/// the one its request profile designates (<see cref="ProtocolDefaults.RequestProfileLeadAsync(ModularCADbContext, Guid, IReadOnlyList{CertProfileEntity})"/>)
/// rather than the built-in rule's.
/// </param>
/// <param name="RequestProfileLeadNotFollowed">
/// True when the request profile designates certificate profiles but a new CA here can use none
/// of them, so the built-in profile is used: a pair the request profile does not allow. Issuance
/// still works; the creator of the CA is told.
/// </param>
public sealed record ProtocolDefault(
    string Protocol, bool Enabled, Guid? CertProfileId, string? CertProfileName, string Source, Guid? StoredCertProfileId,
    string? SetAsideCertProfileName = null, Guid? RequestProfileId = null, string? RequestProfileName = null,
    string? SetAsideRequestProfileName = null, bool CertProfileFromRequestProfile = false, bool RequestProfileLeadNotFollowed = false);

/// <summary>The certificate profile a request profile leads a protocol to (<see cref="ProtocolDefaults.RequestProfileLeadAsync(ModularCADbContext, Guid, IReadOnlyList{CertProfileEntity})"/>).</summary>
/// <param name="Profile">The profile, or null when the caller keeps its own choice.</param>
/// <param name="CannotFollow">True when the request profile designates profiles but the CA can use none of them.</param>
public sealed record RequestProfileLead(CertProfileEntity? Profile, bool CannotFollow);

/// <summary>
/// What each protocol starts with on a CA created at run time
/// (<see cref="ProtocolDefaultEntity"/>): its switch, its certificate profile and its request
/// profile, from a space's row, else the instance's row, else the built-in rule. Read once, when
/// the CA is created; a CA that exists is never changed by it.
/// </summary>
public static class ProtocolDefaults
{
    /// <summary>The protocols that have a per-CA configuration, in the order a new CA's rows are written.</summary>
    public static readonly IReadOnlyList<string> Protocols = ["ACME", "EST", "SCEP", "CMP", "MSAE", "OCSP"];

    /// <summary>The default is the space's own row.</summary>
    public const string SourceSpace = "space";

    /// <summary>The default is the instance's row.</summary>
    public const string SourceInstance = "instance";

    /// <summary>No row is stored: the protocol is on, under the built-in choice of profile.</summary>
    public const string SourceBuiltIn = "builtIn";

    /// <summary>
    /// The leaf profile the built-in rule prefers, by the name the setup wizard gives it. It can
    /// be renamed or deleted; the rule then takes the first leaf profile by name.
    /// </summary>
    public const string PreferredLeafProfileName = "Main Certificate Profile";

    /// <summary>The canonical name of <paramref name="protocol"/>, or null when it is not one of <see cref="Protocols"/>.</summary>
    public static string? Canonical(string? protocol)
        => Protocols.FirstOrDefault(p => string.Equals(p, protocol?.Trim(), StringComparison.OrdinalIgnoreCase));

    /// <summary>Whether the protocol issues certificates under a profile. OCSP issues none.</summary>
    public static bool TakesProfile(string protocol) => ProtocolRunnability.TakesProfiles(protocol);

    /// <summary>
    /// Whether a certificate profile may be a default for the scope, as far as its own row says:
    /// a leaf profile, not one of the profiles the application finds by name for its own
    /// certificates (<see cref="SystemCertProfiles"/>), bound to no CA, and either instance-wide or
    /// of the space itself. An instance default takes instance-wide profiles only. A profile that
    /// passes may still be kept for the system's own certificates by its role or kind
    /// (<see cref="WhyNotDefaultAsync"/>).
    /// </summary>
    /// <param name="profile">The profile.</param>
    /// <param name="spaceId">The scope: a space, or null for the instance.</param>
    public static bool MayBeDefault(CertProfileEntity profile, Guid? spaceId)
        => !profile.IsCaProfile
           && !SystemCertProfiles.IsNameBound(profile.Name)
           && profile.CertificateAuthorityId == null
           && (profile.SpaceId == null || profile.SpaceId == spaceId);

    /// <summary>
    /// Why <paramref name="profile"/> cannot be a default for the scope, or null when it can: it
    /// fails <see cref="MayBeDefault"/>, or it is an infrastructure profile
    /// (<see cref="InfrastructureCertProfiles.WhyInfrastructureAsync"/>).
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="profile">The profile.</param>
    /// <param name="spaceId">The scope: a space, or null for the instance.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task<string?> WhyNotDefaultAsync(ModularCADbContext db, CertProfileEntity profile, Guid? spaceId, CancellationToken cancellationToken = default)
    {
        if (!MayBeDefault(profile, spaceId))
            return $"'{profile.Name}' cannot be a default: choose a certificate profile for end-entity certificates that is bound to no CA and is not one the system keeps for its own certificates.";
        return await InfrastructureCertProfiles.WhyInfrastructureAsync(db, profile, cancellationToken) is string reason
            ? $"{reason} It cannot be a default: choose a certificate profile for end-entity certificates."
            : null;
    }

    /// <summary>
    /// Whether a request profile bound to <paramref name="certificateAuthorityId"/> may be a
    /// default for new CAs: only an unbound one, since a CA that does not exist yet is bound to
    /// nothing. A bound one is refused when set and set aside when read.
    /// </summary>
    /// <param name="certificateAuthorityId">The CA the request profile is bound to, or null.</param>
    public static bool MayBeRequestProfileDefault(Guid? certificateAuthorityId) => certificateAuthorityId == null;

    /// <summary>
    /// The leaf profile the built-in rule gives a new CA <paramref name="caId"/> of
    /// <paramref name="spaceId"/>: of the leaf profiles <c>CertProfileScope</c> admits for it,
    /// leaving out the infrastructure profiles (<see cref="InfrastructureCertProfiles.InfrastructureIdsAsync"/>:
    /// those found by name, those a CA issues its own certificates from, and those that list
    /// time stamping or OCSP signing), <see cref="PreferredLeafProfileName"/> when it is among
    /// them, else the first by name then id. Null when there is none.
    /// </summary>
    public static async Task<CertProfileEntity?> BuiltInLeafProfileAsync(
        ModularCADbContext db, Guid caId, Guid? spaceId, CancellationToken cancellationToken = default)
        => (await UsableLeafProfilesAsync(db, caId, spaceId, cancellationToken)).FirstOrDefault();

    /// <summary>
    /// The leaf profiles the built-in rule may give a new CA <paramref name="caId"/> of
    /// <paramref name="spaceId"/>, in the order it prefers them (<see cref="BuiltInLeafProfileAsync"/>
    /// takes the first): those <c>CertProfileScope</c> admits for it, leaving out the profiles the
    /// application finds by name and the infrastructure profiles.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="caId">The CA's id, so a profile bound to it counts; empty when there is no CA yet.</param>
    /// <param name="spaceId">The CA's space, or null.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    /// <param name="noTracking">Reads the profiles without tracking them, for a caller that needs only their ids or names.</param>
    public static async Task<List<CertProfileEntity>> UsableLeafProfilesAsync(
        ModularCADbContext db, Guid caId, Guid? spaceId, CancellationToken cancellationToken = default, bool noTracking = false)
    {
        var reserved = SystemCertProfiles.Names.ToArray();
        var profiles = noTracking ? db.CertProfiles.AsNoTracking() : db.CertProfiles;
        var candidates = await profiles
            .Where(cp => !cp.IsCaProfile
                && !reserved.Contains(cp.Name)
                && ((cp.SpaceId == null && cp.CertificateAuthorityId == null)
                    || (cp.SpaceId == spaceId && (cp.CertificateAuthorityId == null || cp.CertificateAuthorityId == caId))))
            .OrderBy(cp => cp.Name == PreferredLeafProfileName ? 0 : 1).ThenBy(cp => cp.Name).ThenBy(cp => cp.Id)
            .ToListAsync(cancellationToken);
        var infrastructure = await InfrastructureCertProfiles.InfrastructureIdsAsync(db, candidates, cancellationToken);
        return candidates.Where(cp => !infrastructure.Contains(cp.Id)).ToList();
    }

    /// <summary>
    /// Whether the request profile of <paramref name="protocol"/> leads its certificate profile:
    /// ACME, EST, SCEP and CMP. A row that names no certificate profile takes the one its request
    /// profile designates (<see cref="RequestProfileLeadAsync(ModularCADbContext, Guid, IReadOnlyList{CertProfileEntity})"/>),
    /// and a pair the request profile does not allow is refused when it is saved. MSAE is left
    /// out: a Windows template names its own pair. OCSP issues nothing.
    /// </summary>
    /// <param name="protocol">The protocol, in any case.</param>
    public static bool RequestProfileLeads(string protocol)
        => protocol.Trim().ToUpperInvariant() is "ACME" or "EST" or "SCEP" or "CMP";

    /// <summary>
    /// The certificate profile the request profile <paramref name="requestProfileId"/> leads a
    /// protocol to: of the profiles it designates with its inheritance applied, its default first
    /// (<see cref="ModularCA.Core.Helpers.RequestProfileCertProfiles.DesignationAsync"/>), the
    /// first that is among <paramref name="usable"/>. <see cref="RequestProfileLead.Profile"/> is
    /// null when it designates none, does not exist, or none of its profiles can be used, and the
    /// caller keeps its own choice; <see cref="RequestProfileLead.CannotFollow"/> says it was the
    /// last, so the pair the caller stores is one the request profile does not allow.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="requestProfileId">The request profile.</param>
    /// <param name="usable">The profiles the CA may be given (<see cref="UsableLeafProfilesAsync"/>).</param>
    public static async Task<RequestProfileLead> RequestProfileLeadAsync(ModularCADbContext db, Guid requestProfileId, IReadOnlyList<CertProfileEntity> usable)
    {
        if (await ModularCA.Core.Helpers.RequestProfileCertProfiles.DesignationAsync(db, requestProfileId) is not { } designation
            || designation.Designated.Count == 0)
            return new RequestProfileLead(null, false);
        foreach (var id in designation.Designated)
            if (usable.FirstOrDefault(cp => cp.Id == id) is { } profile)
                return new RequestProfileLead(profile, false);
        return new RequestProfileLead(null, true);
    }

    /// <summary>
    /// <see cref="RequestProfileLeadAsync(ModularCADbContext, Guid, IReadOnlyList{CertProfileEntity})"/>
    /// for the CA <paramref name="caId"/> of <paramref name="spaceId"/>, with the profiles
    /// <see cref="UsableLeafProfilesAsync"/> gives it.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="requestProfileId">The request profile.</param>
    /// <param name="caId">The CA.</param>
    /// <param name="spaceId">The CA's space, or null.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task<RequestProfileLead> RequestProfileLeadAsync(
        ModularCADbContext db, Guid requestProfileId, Guid caId, Guid? spaceId, CancellationToken cancellationToken = default)
        => await RequestProfileLeadAsync(db, requestProfileId, await UsableLeafProfilesAsync(db, caId, spaceId, cancellationToken));

    /// <summary>
    /// What each protocol starts with on a CA created in <paramref name="spaceId"/> (null: an
    /// instance CA): for each of <see cref="Protocols"/>, the space's row when it has one, else
    /// the instance's, else on under the built-in profile with no request profile. A row that
    /// names no certificate profile takes, for a protocol whose request profile leads
    /// (<see cref="RequestProfileLeads"/>), the one its request profile designates when the CA can
    /// use it, else the built-in profile. A row whose
    /// profile is gone, or can no longer be a default for the scope (<see cref="WhyNotDefaultAsync"/>),
    /// keeps its switch and is treated as naming none; the profile it names is reported as set
    /// aside, and the row is not changed. A row's request profile that is bound to a CA now
    /// (<see cref="MayBeRequestProfileDefault"/>) is set aside the same way, leaving none.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="spaceId">The space the CA belongs to, or null.</param>
    /// <param name="caId">The new CA's id, so a profile bound to it counts for the built-in rule; empty when there is no CA yet.</param>
    /// <param name="cancellationToken">Cancels the read.</param>
    public static async Task<IReadOnlyList<ProtocolDefault>> ResolveAsync(
        ModularCADbContext db, Guid? spaceId, Guid caId = default, CancellationToken cancellationToken = default)
    {
        var rows = await db.ProtocolDefaults.AsNoTracking()
            .Include(d => d.CertProfile)
            .Include(d => d.RequestProfile)
            .Where(d => d.SpaceId == null || d.SpaceId == spaceId)
            .ToListAsync(cancellationToken);
        var usable = await UsableLeafProfilesAsync(db, caId, spaceId, cancellationToken);
        var builtIn = usable.FirstOrDefault();
        var infrastructure = await InfrastructureCertProfiles.InfrastructureIdsAsync(
            db, rows.Where(d => d.CertProfile != null).Select(d => d.CertProfile!).DistinctBy(p => p.Id).ToList(), cancellationToken);

        var resolved = new List<ProtocolDefault>(Protocols.Count);
        foreach (var protocol in Protocols)
        {
            var row = (spaceId != null ? rows.FirstOrDefault(d => d.SpaceId == spaceId && d.Protocol == protocol) : null)
                ?? rows.FirstOrDefault(d => d.SpaceId == null && d.Protocol == protocol);
            var source = row == null ? SourceBuiltIn : row.SpaceId == null ? SourceInstance : SourceSpace;
            var named = row?.CertProfile != null && TakesProfile(protocol) ? row.CertProfile : null;
            var stored = named != null && MayBeDefault(named, spaceId) && !infrastructure.Contains(named.Id) ? named : null;
            var namedRequest = row?.RequestProfile != null && TakesProfile(protocol) ? row.RequestProfile : null;
            var request = namedRequest != null && MayBeRequestProfileDefault(namedRequest.CertificateAuthorityId) ? namedRequest : null;
            var lead = stored == null && request != null && RequestProfileLeads(protocol)
                ? await RequestProfileLeadAsync(db, request.Id, usable)
                : new RequestProfileLead(null, false);
            var profile = stored ?? lead.Profile ?? builtIn;
            resolved.Add(new ProtocolDefault(protocol, row?.IsEnabled ?? true, profile?.Id, profile?.Name, source, stored?.Id,
                named != null && stored == null ? named.Name : null,
                request?.Id, request?.Name, namedRequest != null && request == null ? namedRequest.Name : null,
                CertProfileFromRequestProfile: lead.Profile != null, RequestProfileLeadNotFollowed: lead.CannotFollow && profile != null));
        }
        return resolved;
    }

    /// <summary>
    /// Whether a new CA with key <paramref name="caKeyAlgorithm"/> starts with the protocol on:
    /// the default's switch, and off whatever the default says when the protocol cannot run on
    /// that key (SCEP on a CA whose key is not RSA; <see cref="ProtocolCompatibility"/>). In a
    /// scope in PQC Only mode (<paramref name="pqcOnly"/>), SCEP and MSAE start off: SCEP enrolls RSA
    /// keys only, and MSAE's Windows clients enroll classical keys; ACME, EST and CMP follow the default.
    /// </summary>
    /// <param name="default">The protocol's default for the CA's scope.</param>
    /// <param name="caKeyAlgorithm">The new CA's key algorithm.</param>
    /// <param name="pqcOnly">Whether the new CA's scope is in PQC Only mode.</param>
    public static bool StartsEnabled(ProtocolDefault @default, string? caKeyAlgorithm, bool pqcOnly = false)
        => @default.Enabled && ProtocolCompatibility.RefusalForEnabling(@default.Protocol, caKeyAlgorithm) == null
            && !(pqcOnly && @default.Protocol.ToUpperInvariant() is "SCEP" or "MSAE");
}
