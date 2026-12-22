using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;

namespace ModularCA.Shared.Enrollment;

/// <summary>
/// What decides whether one protocol, switched on for one CA, can serve a request: the facts the
/// protocol endpoints and issuance refuse on, gathered so <see cref="ProtocolRunnability.Blockers"/>
/// can judge them without a database.
/// </summary>
public sealed record ProtocolRunFacts
{
    /// <summary>The protocol, e.g. <c>EST</c>.</summary>
    public required string Protocol { get; init; }

    /// <summary>Whether the protocol's system feature flag is on.</summary>
    public bool ServedInstanceWide { get; init; } = true;

    /// <summary>Whether the CA is enabled.</summary>
    public bool CaEnabled { get; init; } = true;

    /// <summary>
    /// For an enabled CA that is out of service all the same (its space, or a CA above it, is
    /// disabled), the sentence that says why, as <c>CaServiceStatus.Sentence</c> gives it; null
    /// when it issues.
    /// </summary>
    public string? CaNotIssuing { get; init; }

    /// <summary>The CA's key algorithm, read from its certificate; null when unknown.</summary>
    public string? KeyAlgorithm { get; init; }

    /// <summary>Whether the CA's certificate is revoked.</summary>
    public bool CaCertificateRevoked { get; init; }

    /// <summary>The CA certificate's validity, read from the certificate; null when it cannot be read.</summary>
    public (DateTime NotBefore, DateTime NotAfter)? CaValidity { get; init; }

    /// <summary>The id of the CA's current certificate.</summary>
    public Guid? CaCertificateId { get; init; }

    /// <summary>The signing profile the configuration names, or null.</summary>
    public Guid? SigningProfileId { get; init; }

    /// <summary>The certificate that signing profile issues from; null when it issues from none or does not exist.</summary>
    public Guid? SigningProfileIssuerId { get; init; }

    /// <summary>The certificate profile the configuration names, or null.</summary>
    public Guid? CertProfileId { get; init; }

    /// <summary>
    /// For ACME, EST, SCEP and CMP: the configuration's request profile does not allow its
    /// certificate profile (MCA-CFG-022), so every enrollment is refused.
    /// </summary>
    public bool CertProfileNotAllowed { get; init; }

    /// <summary>
    /// For MSAE: the CA has enabled Windows templates and the request profile of every one of them
    /// does not allow its certificate profile (MCA-CFG-022), so every enrollment is refused.
    /// </summary>
    public bool EveryTemplateNotAllowed { get; init; }

    /// <summary>EST: a client certificate is required.</summary>
    public bool EstRequireClientCert { get; init; }

    /// <summary>EST: HTTP authentication is accepted.</summary>
    public bool EstHttpAuthEnabled { get; init; }

    /// <summary>MSAE: username authentication is accepted.</summary>
    public bool MsaeAllowUsernameToken { get; init; } = true;

    /// <summary>MSAE: Kerberos authentication is accepted.</summary>
    public bool MsaeAllowKerberos { get; init; }

    /// <summary>OCSP: why every request for the CA is answered "unauthorized", from the responder readiness check; null when it is answered.</summary>
    public string? OcspProblem { get; init; }

    /// <summary>
    /// The CA's scope as a message names it ("space 'Lab'", "the instance") when that scope is in
    /// PQC Only mode; null when it is not.
    /// </summary>
    public string? PqcOnlyScope { get; init; }

    /// <summary>
    /// In PQC Only mode, whether the CA's key, or the key of a CA above it, is classical, so the CA
    /// issues nothing. Read only when <see cref="PqcOnlyScope"/> is set.
    /// </summary>
    public bool PqcOnlyCaStops { get; init; }

    /// <summary>
    /// The facts of <paramref name="config"/> on <paramref name="ca"/>, whose
    /// <see cref="CertificateAuthorityEntity.Certificate"/> must be loaded.
    /// </summary>
    /// <param name="ca">The CA, with its certificate.</param>
    /// <param name="config">The CA's configuration of the protocol.</param>
    /// <param name="signingProfileIssuerId">The certificate the configured signing profile issues from, or null.</param>
    /// <param name="servedInstanceWide">Whether the protocol's system feature flag is on.</param>
    /// <param name="keyAlgorithm">The CA's key algorithm (<see cref="ProtocolCompatibility.KeyAlgorithmOf"/>).</param>
    /// <param name="caValidity">The CA certificate's validity (<see cref="ProtocolRunnability.ValidityOf"/>).</param>
    /// <param name="ocspProblem">For OCSP, the responder readiness problem; null otherwise.</param>
    /// <param name="caNotIssuing">Why the CA is out of service (<see cref="ProtocolRunFacts.CaNotIssuing"/>); null when it issues or is disabled itself.</param>
    public static ProtocolRunFacts Of(CertificateAuthorityEntity ca, CaProtocolConfigEntity config, Guid? signingProfileIssuerId,
        bool servedInstanceWide, string? keyAlgorithm, (DateTime NotBefore, DateTime NotAfter)? caValidity, string? ocspProblem,
        string? caNotIssuing = null) => new()
    {
        Protocol = config.Protocol,
        ServedInstanceWide = servedInstanceWide,
        CaEnabled = ca.IsEnabled,
        CaNotIssuing = ca.IsEnabled ? caNotIssuing : null,
        KeyAlgorithm = keyAlgorithm,
        CaCertificateRevoked = ca.Certificate?.Revoked == true,
        CaValidity = caValidity,
        CaCertificateId = ca.CertificateId,
        SigningProfileId = config.SigningProfileId,
        SigningProfileIssuerId = signingProfileIssuerId,
        CertProfileId = config.CertProfileId,
        EstRequireClientCert = config.EstRequireClientCert,
        EstHttpAuthEnabled = config.EstHttpAuthEnabled,
        MsaeAllowUsernameToken = config.MsaeAllowUsernameToken,
        MsaeAllowKerberos = config.MsaeAllowKerberos,
        OcspProblem = ocspProblem,
    };
}

/// <summary>
/// Whether a protocol switched on for a CA can serve a request there, and if not, why: the one
/// judgement behind the protocol map, System Health, and the refusals of the endpoints that share
/// its rules (<c>CaResolverService</c>, the EST and MSAE authentication checks).
/// </summary>
/// <remarks>
/// Each reason names a refusal a request would meet: the edge gate of a protocol switched off
/// instance-wide (503), a disabled CA, a CA certificate that is revoked or outside its validity
/// (<c>IssuingCaGuard</c>), a configuration without both profiles or with a signing profile of
/// another certificate (<c>CaResolverService</c>), EST or MSAE with no authentication method,
/// a key the protocol cannot use (<see cref="ProtocolCompatibility"/>), a certificate profile
/// the request profile does not allow (<c>EnrollmentPipeline</c>), and an OCSP responder that
/// cannot sign (<c>OcspResponderReadiness</c>). The MSAE readiness checklist goes further
/// (the signer, realms, templates); it is not repeated here.
/// </remarks>
public static class ProtocolRunnability
{
    /// <summary>The reason code for a protocol whose system feature flag is off.</summary>
    public const string SwitchedOffInstanceWide = "ProtocolSwitchedOffInstanceWide";

    /// <summary>The reason code for a disabled CA.</summary>
    public const string CaDisabled = "CaDisabled";

    /// <summary>The reason code for a CA whose certificate is revoked.</summary>
    public const string CaCertificateRevoked = "CaCertificateRevoked";

    /// <summary>The reason code for a CA whose certificate is not yet valid or has expired.</summary>
    public const string CaCertificateOutsideValidity = "CaCertificateOutsideValidity";

    /// <summary>The reason code for a configuration without a signing or certificate profile.</summary>
    public const string ProfilesNotAssigned = "ProtocolProfilesNotAssigned";

    /// <summary>The reason code for a signing profile that does not issue from the CA's current certificate.</summary>
    public const string SigningProfileNotThisCa = "SigningProfileNotThisCa";

    /// <summary>The reason code for a configuration whose request profile does not allow its certificate profile.</summary>
    public const string CertProfileNotAllowedByRequestProfile = "CertProfileNotAllowedByRequestProfile";

    /// <summary>The reason code for EST with neither authentication method on.</summary>
    public const string EstNoAuthentication = "EstNoAuthentication";

    /// <summary>The reason code for MSAE with neither authentication method on.</summary>
    public const string MsaeNoAuthentication = "MsaeNoAuthentication";

    /// <summary>The reason code for an OCSP responder that cannot sign.</summary>
    public const string OcspResponderUnusable = "OcspResponderUnusable";

    /// <summary>The reason code for a CA whose key or chain is classical in a scope in PQC Only mode.</summary>
    public const string PqcOnlyCaStopped = "PqcOnlyCaStopped";

    /// <summary>The reason code for SCEP, which enrolls RSA keys only, in a scope in PQC Only mode.</summary>
    public const string PqcOnlyScepUnavailable = "PqcOnlyScepUnavailable";

    /// <summary>The reason code for MSAE in a scope in PQC Only mode: Windows clients' classical keys are refused.</summary>
    public const string PqcOnlyMsaeClassicalKeys = "PqcOnlyMsaeClassicalKeys";

    /// <summary>
    /// The advisory for MSAE on a post-quantum CA in a scope in PQC Only mode, which the protocol
    /// configuration also returns when MSAE is turned on there. The policy service advertises RSA
    /// templates only, so no template asks a client for a post-quantum key; the advisory names
    /// what can still be issued: a request carrying one, under a template whose certificate
    /// profile accepts it.
    /// </summary>
    /// <param name="scope">The scope as a message names it.</param>
    public static string PqcOnlyMsaeAdvisory(string scope)
        => $"PQC Only is on for {scope}, so Windows clients asking with RSA or ECDSA keys are refused; only a request with a post-quantum key, under a template whose certificate profile accepts one, can enroll.";

    /// <summary>Whether the protocol issues certificates under the configuration's profiles. OCSP issues none.</summary>
    public static bool TakesProfiles(string protocol) => !string.Equals(protocol, "OCSP", StringComparison.OrdinalIgnoreCase);

    /// <summary>Whether a configuration names both the signing and the certificate profile it issues with.</summary>
    public static bool HasBothProfiles(Guid? signingProfileId, Guid? certProfileId) => signingProfileId != null && certProfileId != null;

    /// <summary>
    /// Whether a signing profile issuing from <paramref name="signingProfileIssuerId"/> may sign
    /// for the CA whose current certificate is <paramref name="caCertificateId"/>: only when both
    /// are known and equal.
    /// </summary>
    public static bool SigningProfileIssuesFrom(Guid? signingProfileIssuerId, Guid? caCertificateId)
        => signingProfileIssuerId != null && signingProfileIssuerId == caCertificateId;

    /// <summary>Whether EST has an authentication method on; without one every enrollment is refused (403).</summary>
    public static bool EstHasAuthentication(bool requireClientCert, bool httpAuthEnabled) => requireClientCert || httpAuthEnabled;

    /// <summary>Whether MSAE has an authentication method on; without one no client can enroll.</summary>
    public static bool MsaeHasAuthentication(bool allowUsernameToken, bool allowKerberos) => allowUsernameToken || allowKerberos;

    /// <summary>The validity window of a stored certificate, read from the certificate itself; null when it cannot be read.</summary>
    public static (DateTime NotBefore, DateTime NotAfter)? ValidityOf(CertificateEntity? certificate)
    {
        if (certificate == null || string.IsNullOrWhiteSpace(certificate.Pem)) return null;
        try
        {
            var parsed = CertificateUtil.ParseFromPem(certificate.Pem);
            return (parsed.NotBefore.ToUniversalTime(), parsed.NotAfter.ToUniversalTime());
        }
        catch
        {
            // An unreadable certificate is not evidence of an expired one; nothing is said on a guess.
            return null;
        }
    }

    /// <summary>
    /// Every reason the protocol, switched on for the CA, cannot serve a request at
    /// <paramref name="nowUtc"/>; empty when nothing is known to stop it. The key reasons of
    /// <see cref="ProtocolCompatibility.Advisories"/> come first.
    /// </summary>
    public static IReadOnlyList<ProtocolAdvisory> Blockers(ProtocolRunFacts facts, DateTime nowUtc)
    {
        var protocol = (facts.Protocol ?? string.Empty).Trim().ToUpperInvariant();
        var found = new List<ProtocolAdvisory>(ProtocolCompatibility.Advisories(protocol, facts.KeyAlgorithm));

        if (!facts.ServedInstanceWide)
            found.Add(new(SwitchedOffInstanceWide, $"{protocol} is switched off instance-wide, so no CA serves it and every request is refused at the edge. Turn it on under Settings, Features."));
        // OCSP issues nothing and keeps answering for a CA that is not issuing, so nothing is said of it.
        if (protocol != "OCSP")
        {
            if (!facts.CaEnabled)
                found.Add(new(CaDisabled, "The CA is disabled, so it issues nothing; it still answers revocation and status requests through this protocol. Enable the CA, or turn the protocol off."));
            else if (facts.CaNotIssuing is { Length: > 0 } notIssuing)
                found.Add(new(CaDisabled, $"{notIssuing} The CA issues nothing; it still answers revocation and status requests through this protocol."));
        }
        if (facts.CaCertificateRevoked)
            found.Add(new(CaCertificateRevoked, "The CA's certificate is revoked, so the CA signs nothing and every request is refused at issuance. Serve the protocol from another CA."));
        else if (facts.CaValidity is { } validity && (nowUtc < validity.NotBefore || nowUtc > validity.NotAfter))
            found.Add(new(CaCertificateOutsideValidity, nowUtc > validity.NotAfter
                ? $"The CA's certificate expired on {validity.NotAfter:yyyy-MM-dd}, so the CA signs nothing and every request is refused at issuance. Renew the CA."
                : $"The CA's certificate is not valid until {validity.NotBefore:yyyy-MM-dd}, so the CA signs nothing and every request is refused until then."));

        if (TakesProfiles(protocol))
        {
            if (!HasBothProfiles(facts.SigningProfileId, facts.CertProfileId))
            {
                var missing = facts.SigningProfileId == null && facts.CertProfileId == null ? "signing profile or certificate profile"
                    : facts.SigningProfileId == null ? "signing profile" : "certificate profile";
                found.Add(new(ProfilesNotAssigned, $"{protocol} on this CA has no {missing} assigned, so every request is refused before issuance. Assign both profiles on its card, then save."));
            }
            else if (!SigningProfileIssuesFrom(facts.SigningProfileIssuerId, facts.CaCertificateId))
            {
                found.Add(new(SigningProfileNotThisCa, $"The signing profile {protocol} names does not issue from this CA's current certificate, so every request is refused. Choose one of the CA's own signing profiles."));
            }
            if (facts.CertProfileNotAllowed)
                found.Add(new(CertProfileNotAllowedByRequestProfile, $"{protocol} on this CA is set to a certificate profile its request profile does not allow, so every enrollment is refused. Choose an allowed certificate profile, then save."));
            else if (facts.EveryTemplateNotAllowed && string.Equals(protocol, "MSAE", StringComparison.OrdinalIgnoreCase))
                found.Add(new(CertProfileNotAllowedByRequestProfile, "Every enabled Windows template on this CA is set to a certificate profile its request profile does not allow, so every enrollment is refused. Choose an allowed certificate profile on each template."));
        }

        if (protocol == "EST" && !EstHasAuthentication(facts.EstRequireClientCert, facts.EstHttpAuthEnabled))
            found.Add(new(EstNoAuthentication, "EST on this CA has neither client-certificate nor HTTP authentication switched on, so every enrollment is refused with 403. Turn one of them on."));
        if (protocol == "MSAE" && !MsaeHasAuthentication(facts.MsaeAllowUsernameToken, facts.MsaeAllowKerberos))
            found.Add(new(MsaeNoAuthentication, "MSAE on this CA has neither username nor Kerberos authentication switched on, so no Windows client can enroll. Turn one of them on."));
        if (protocol == "OCSP" && !string.IsNullOrWhiteSpace(facts.OcspProblem))
            found.Add(new(OcspResponderUnusable, $"Every OCSP request for this CA is answered \"unauthorized\". {facts.OcspProblem} See the OCSP Responders card on System Health."));

        if (facts.PqcOnlyScope is { } scope && TakesProfiles(protocol))
        {
            if (facts.PqcOnlyCaStops)
                found.Add(new(PqcOnlyCaStopped, $"PQC Only is on for {scope}, and this CA's key or a CA above it is classical, so it issues nothing and every {protocol} request is refused. Serve {protocol} from a post-quantum CA."));
            else if (protocol == "SCEP")
                found.Add(new(PqcOnlyScepUnavailable, $"PQC Only is on for {scope}, and SCEP enrolls RSA keys only, so every SCEP request is refused. Turn SCEP off, and enroll with ACME, EST or CMP instead."));
            else if (protocol == "MSAE")
                found.Add(new(PqcOnlyMsaeClassicalKeys, PqcOnlyMsaeAdvisory(scope)));
        }

        return found;
    }
}
