using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Authorization;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;

namespace ModularCA.Core.Services;

/// <summary>A profile a new enrollment token may name, as the console lists it.</summary>
/// <param name="Id">The profile's id.</param>
/// <param name="Name">The profile's name.</param>
/// <param name="RequireApproval">For a request profile, whether its requests wait for approval; false for the other kinds.</param>
public sealed record EnrollmentProfileOption(Guid Id, string Name, bool RequireApproval = false);

/// <summary>
/// What a new token for the public enrollment page at one CA starts with when the request leaves
/// a profile out (<see cref="EnrollmentTokenRules.PageDefaultsAsync"/>).
/// </summary>
/// <param name="SigningProfileId">The signing profile, or null when there is none to take.</param>
/// <param name="CertProfileId">The certificate profile, or null when there is none to take.</param>
/// <param name="RequestProfileId">The request profile, or null when there is none to take.</param>
/// <param name="FromProtocol">The protocol configuration the defaults were taken from, or null when none gave them.</param>
/// <param name="CertProfileFromRequestProfile">
/// True when the configuration pairs its request profile with a certificate profile it does not
/// allow, so the certificate profile is the one the request profile designates instead.
/// </param>
/// <param name="SettingsCertProfileId">
/// With <paramref name="CertProfileFromRequestProfile"/>, the certificate profile the
/// configuration names, which its request profile does not allow; null otherwise, and null when
/// a request profile the request named led instead of the configuration's.
/// </param>
public sealed record EnrollmentPageDefaults(Guid? SigningProfileId, Guid? CertProfileId, Guid? RequestProfileId, string? FromProtocol,
    bool CertProfileFromRequestProfile = false, Guid? SettingsCertProfileId = null);

/// <summary>
/// The rules a new enrollment token for the public enrollment page is held to at its CA: which
/// signing, certificate and request profiles it may name, and which it is given when the request
/// leaves one out. The console's form offers exactly these, and the server refuses anything else,
/// so the form is a convenience and never the check.
/// </summary>
public static class EnrollmentTokenRules
{
    /// <summary>
    /// The protocol configurations a token's defaults are read from, in order. EST comes first:
    /// like the public enrollment page it takes a PKCS#10 request from a client, and it is the
    /// configuration the page used before 0.4.7 for a token that named no profiles. The others
    /// follow in the order a new CA's configurations are written.
    /// </summary>
    public static readonly IReadOnlyList<string> DefaultsOrder = ["EST", "ACME", "CMP", "SCEP", "MSAE"];

    /// <summary>The longest name a token or credential may be given.</summary>
    public const int NameMaxLength = 100;

    /// <summary>
    /// Whether <paramref name="ca"/> is the System Signing CA, which signs the instance's own
    /// keystore entries and issues nothing to a client, so no enrollment credential is made for it.
    /// </summary>
    /// <param name="ca">The CA.</param>
    public static bool IsSystemSigningCa(CertificateAuthorityEntity ca)
        => string.Equals(ca.Label, PostQuantumReadinessService.SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase);

    /// <summary>The refusal of a credential at the System Signing CA (<c>MCA-CFG-054</c>).</summary>
    public const string SystemSigningCaRefusal =
        "The System Signing CA signs the instance's own keystore entries and issues no certificates to clients, so no enrollment credential is made for it. Choose another CA.";

    /// <summary>
    /// The signing profiles <paramref name="ca"/> issues under: those that issue from its current
    /// certificate, by name.
    /// </summary>
    public static async Task<List<EnrollmentProfileOption>> SigningProfilesAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        if (ca.CertificateId is not Guid certificateId)
            return [];
        return await db.SigningProfiles.AsNoTracking()
            .Where(p => p.IssuerId == certificateId)
            .OrderBy(p => p.Name).ThenBy(p => p.Id)
            .Select(p => new EnrollmentProfileOption(p.Id, p.Name, false))
            .ToListAsync(ct);
    }

    /// <summary>
    /// The certificate profiles a token at <paramref name="ca"/> may name: leaf profiles the CA's
    /// scope admits (<see cref="CertProfileScope"/>), leaving out those kept for the system's own
    /// certificates (<see cref="InfrastructureCertProfiles.InfrastructureIdsAsync"/>), by name.
    /// </summary>
    public static async Task<List<EnrollmentProfileOption>> CertProfilesAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        var candidates = await db.CertProfiles.AsNoTracking()
            .Where(p => !p.IsCaProfile
                && ((p.SpaceId == null && p.CertificateAuthorityId == null)
                    || (p.SpaceId == ca.SpaceId && (p.CertificateAuthorityId == null || p.CertificateAuthorityId == ca.Id))))
            .OrderBy(p => p.Name).ThenBy(p => p.Id)
            .ToListAsync(ct);
        var infrastructure = await InfrastructureCertProfiles.InfrastructureIdsAsync(db, candidates, ct);
        return candidates.Where(p => !infrastructure.Contains(p.Id))
            .Select(p => new EnrollmentProfileOption(p.Id, p.Name, false))
            .ToList();
    }

    /// <summary>
    /// The request profiles a token at <paramref name="ca"/> may name: those bound to no CA and
    /// those bound to this one (<see cref="RequestProfileEnforcement.BindingAdmits"/>), by name.
    /// </summary>
    public static async Task<List<EnrollmentProfileOption>> RequestProfilesAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
        => await db.RequestProfiles.AsNoTracking()
            .Where(p => p.CertificateAuthorityId == null || p.CertificateAuthorityId == ca.Id)
            .OrderBy(p => p.Name).ThenBy(p => p.Id)
            .Select(p => new EnrollmentProfileOption(p.Id, p.Name, p.RequireApproval))
            .ToListAsync(ct);

    /// <summary>Whether <paramref name="ca"/> issues under the signing profile <paramref name="signingProfileId"/>: it issues from the CA's current certificate.</summary>
    public static async Task<bool> SigningProfileUsableAsync(ModularCADbContext db, CertificateAuthorityEntity ca, Guid signingProfileId, CancellationToken ct = default)
    {
        var issuer = await db.SigningProfiles.AsNoTracking()
            .Where(p => p.Id == signingProfileId).Select(p => new { p.IssuerId }).FirstOrDefaultAsync(ct);
        return issuer != null && ProtocolRunnability.SigningProfileIssuesFrom(issuer.IssuerId, ca.CertificateId);
    }

    /// <summary>
    /// Whether a token at <paramref name="ca"/> may name the certificate profile
    /// <paramref name="certProfileId"/>: it exists, is a leaf profile the CA's scope admits, and
    /// is not kept for the system's own certificates.
    /// </summary>
    public static async Task<bool> CertProfileUsableAsync(ModularCADbContext db, CertificateAuthorityEntity ca, Guid certProfileId, CancellationToken ct = default)
    {
        var profile = await db.CertProfiles.AsNoTracking().FirstOrDefaultAsync(p => p.Id == certProfileId, ct);
        return profile != null
            && !profile.IsCaProfile
            && CertProfileScope.Admits(profile, ca)
            && await InfrastructureCertProfiles.WhyInfrastructureAsync(db, profile, ct) == null;
    }

    /// <summary>Whether a token at <paramref name="ca"/> may name the request profile <paramref name="requestProfileId"/>: it exists, bound to no CA or to this one.</summary>
    public static async Task<bool> RequestProfileUsableAsync(ModularCADbContext db, CertificateAuthorityEntity ca, Guid requestProfileId, CancellationToken ct = default)
    {
        var bound = await db.RequestProfiles.AsNoTracking()
            .Where(p => p.Id == requestProfileId).Select(p => new { p.CertificateAuthorityId }).FirstOrDefaultAsync(ct);
        return bound != null && RequestProfileEnforcement.BindingAdmits(bound.CertificateAuthorityId, ca.Id);
    }

    /// <summary>
    /// Why the request profile <paramref name="requestProfileId"/> does not allow the certificate
    /// profile <paramref name="certProfileId"/>, in the console's words, or null when it does
    /// (<see cref="RequestProfileCertProfiles.CheckAsync"/>, the rule the console's submission
    /// and the protocol configurations share). With <paramref name="ca"/> the sentence names only
    /// the allowed profiles that CA can use. Null too for a request profile that does not exist,
    /// which <see cref="RequestProfileUsableAsync"/> refuses.
    /// </summary>
    public static async Task<string?> CertProfileRefusalAsync(ModularCADbContext db, Guid requestProfileId, Guid certProfileId,
        CertificateAuthorityEntity? ca = null, CancellationToken ct = default)
    {
        var usable = ca == null ? null : await RequestProfileCertProfiles.UsableIdsAsync(db, ca.Id, ca.SpaceId, ct);
        var check = await RequestProfileCertProfiles.CheckAsync(db, requestProfileId, certProfileId, usable, ct);
        return check.RequestProfileFound ? check.Refusal : null;
    }

    /// <summary>
    /// The first certificate profile the request profile <paramref name="requestProfileId"/>
    /// designates, its default first, that a token at <paramref name="ca"/> could name; null when
    /// it designates none such, or does not exist.
    /// </summary>
    private static async Task<Guid?> LeadForTokenAsync(ModularCADbContext db, CertificateAuthorityEntity ca, Guid requestProfileId, CancellationToken ct)
    {
        if (await RequestProfileCertProfiles.DesignationAsync(db, requestProfileId, ct) is not { } designation)
            return null;
        foreach (var led in designation.Designated)
            if (await CertProfileUsableAsync(db, ca, led, ct))
                return led;
        return null;
    }

    /// <summary>
    /// What a new token for the public enrollment page at <paramref name="ca"/> is given for each
    /// profile the request leaves out: the signing, certificate and request profiles of the
    /// first of the CA's protocol configurations, in <see cref="DefaultsOrder"/> with the ones
    /// switched on before the ones switched off, whose signing and certificate profiles the token
    /// could name. When the token could name the configuration's request profile and it does not
    /// allow that certificate profile (<see cref="CertProfileRefusalAsync"/>), the request profile
    /// leads: the token is given the first certificate profile it designates, its default first,
    /// that the token could name, with <see cref="EnrollmentPageDefaults.CertProfileFromRequestProfile"/>
    /// set; only when there is none is the request profile left unset and the configuration's
    /// certificate profile kept. When no configuration qualifies, a CA with exactly one signing
    /// profile of its own is given that one and nothing else. The defaults are read once, when the
    /// token is made: a later change to the CA's protocol settings does not change a token.
    /// <para>
    /// With <paramref name="namedRequestProfileId"/>, the request profile a request names while it
    /// leaves the certificate profile out, the certificate profile follows that request profile
    /// instead: its first designated profile the token could name, else the configuration's when
    /// it allows that one, else none, which the caller refuses as not set (MCA-CFG-052).
    /// </para>
    /// </summary>
    public static async Task<EnrollmentPageDefaults> PageDefaultsAsync(ModularCADbContext db, CertificateAuthorityEntity ca,
        Guid? namedRequestProfileId = null, CancellationToken ct = default)
    {
        var configs = (await db.CaProtocolConfigs.AsNoTracking()
                .Where(c => c.CaId == ca.Id && c.SigningProfileId != null && c.CertProfileId != null)
                .ToListAsync(ct))
            .Where(c => DefaultsOrder.Contains(c.Protocol.ToUpperInvariant()))
            .OrderBy(c => c.IsEnabled ? 0 : 1)
            .ThenBy(c => DefaultsOrder.ToList().IndexOf(c.Protocol.ToUpperInvariant()))
            .ToList();
        foreach (var config in configs)
        {
            if (!await SigningProfileUsableAsync(db, ca, config.SigningProfileId!.Value, ct)
                || !await CertProfileUsableAsync(db, ca, config.CertProfileId!.Value, ct))
                continue;
            var protocol = config.Protocol.ToUpperInvariant();
            if (namedRequestProfileId is Guid named)
            {
                if (await LeadForTokenAsync(db, ca, named, ct) is Guid namedLead)
                    return new EnrollmentPageDefaults(config.SigningProfileId, namedLead, named, protocol, CertProfileFromRequestProfile: true);
                var check = await RequestProfileCertProfiles.CheckAsync(db, named, config.CertProfileId!.Value, ct: ct);
                return new EnrollmentPageDefaults(config.SigningProfileId, check.RequestProfileFound && check.Refusal == null ? config.CertProfileId : null, named, protocol);
            }
            if (config.RequestProfileId is not Guid rp || !await RequestProfileUsableAsync(db, ca, rp, ct))
                return new EnrollmentPageDefaults(config.SigningProfileId, config.CertProfileId, null, protocol);
            if (await CertProfileRefusalAsync(db, rp, config.CertProfileId!.Value, ct: ct) == null)
                return new EnrollmentPageDefaults(config.SigningProfileId, config.CertProfileId, rp, protocol);
            if (await LeadForTokenAsync(db, ca, rp, ct) is Guid led)
                return new EnrollmentPageDefaults(config.SigningProfileId, led, rp, protocol, CertProfileFromRequestProfile: true,
                    SettingsCertProfileId: config.CertProfileId);
            return new EnrollmentPageDefaults(config.SigningProfileId, config.CertProfileId, null, protocol);
        }

        var own = await SigningProfilesAsync(db, ca, ct);
        var lead = namedRequestProfileId is Guid onlyNamed ? await LeadForTokenAsync(db, ca, onlyNamed, ct) : null;
        return new EnrollmentPageDefaults(own.Count == 1 ? own[0].Id : null, lead, namedRequestProfileId, null, CertProfileFromRequestProfile: lead != null);
    }

    /// <summary>
    /// The signing profile a new CMP credential at <paramref name="ca"/> starts on in the console:
    /// the one the CA's CMP configuration names when it issues from the CA, else the CA's only
    /// signing profile, else none. A CMP credential issues under the CMP configuration whatever
    /// signing profile it was made with; the signing profile only names the CA.
    /// </summary>
    public static async Task<Guid?> CmpSigningProfileAsync(ModularCADbContext db, CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        var configured = await db.CaProtocolConfigs.AsNoTracking()
            .Where(c => c.CaId == ca.Id && c.Protocol == "CMP").Select(c => c.SigningProfileId).FirstOrDefaultAsync(ct);
        if (configured is Guid id && await SigningProfileUsableAsync(db, ca, id, ct))
            return id;
        var own = await SigningProfilesAsync(db, ca, ct);
        return own.Count == 1 ? own[0].Id : null;
    }

    /// <summary>
    /// Why a SCEP challenge password for a CA of <paramref name="spaceId"/> could never be used,
    /// or null when nothing lasting stops it: SCEP switched off instance-wide, a CA key that is
    /// not RSA (<paramref name="caKeyAlgorithm"/>, null for a token not bound to one CA), or a
    /// scope in PQC Only mode, where SCEP's RSA keys are refused. SCEP switched off for the CA
    /// alone is not a reason: it can be turned on.
    /// </summary>
    /// <param name="db">The database.</param>
    /// <param name="servedInstanceWide">Whether SCEP's system feature flag is on.</param>
    /// <param name="spaceId">The CA's or the token's space; null for the instance.</param>
    /// <param name="caKeyAlgorithm">The CA's key algorithm (<see cref="ProtocolCompatibility.KeyAlgorithmOf"/>), or null.</param>
    /// <param name="ct">Cancellation token.</param>
    public static async Task<string?> ScepUnavailableAsync(ModularCADbContext db, bool servedInstanceWide, Guid? spaceId, string? caKeyAlgorithm, CancellationToken ct = default)
    {
        if (!servedInstanceWide)
            return "SCEP is switched off instance-wide, so no CA serves it. Turn it on under Settings, Features, or choose another protocol.";
        if (caKeyAlgorithm != null && ProtocolCompatibility.RefusalForEnabling("SCEP", caKeyAlgorithm) is string keyRefusal)
            return keyRefusal;
        if (await new PqcOnly.PqcOnlyGuard(db).InModeAsync([spaceId], ct) is { Found: true } mode)
            return $"PQC Only is on for {mode.Describe()}, and SCEP enrolls RSA keys only, so every SCEP request is refused. Choose another protocol.";
        return null;
    }
}
