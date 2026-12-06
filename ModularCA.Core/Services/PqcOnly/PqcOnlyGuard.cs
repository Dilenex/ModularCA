using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;

namespace ModularCA.Core.Services.PqcOnly;

/// <summary>
/// The one named exception a certificate issuance may carry past PQC Only mode. A caller passes
/// it explicitly; nothing infers it from the key, the profile or the subject.
/// </summary>
public enum PqcOnlyExemption
{
    /// <summary>No exemption: the mode applies in full.</summary>
    None = 0,

    /// <summary>
    /// The console's own TLS certificate with a classical key (decision D4, W1, as refined): an
    /// RSA or ECDSA key, kept for browsers that cannot open a post-quantum one. Honored only for an
    /// infrastructure request under the Web TLS certificate profile whose key is classical
    /// (<see cref="PqcOnlyGuard.AdmitsWebTlsExemption"/>); a console certificate with an ML-DSA key
    /// needs no exemption and gets none.
    /// </summary>
    WebTls = 1,
}

/// <summary>What a certificate issuance tells <see cref="PqcOnlyGuard.EnsureIssuanceAsync"/>.</summary>
/// <param name="IssuerCertificate">The issuing CA's certificate row; its recorded path to the root is walked.</param>
/// <param name="IssuerSpaceId">The issuing CA's space; null for an instance CA.</param>
/// <param name="IssuerName">The issuing CA's name, for the refusal.</param>
/// <param name="ForCaInScope">
/// For the certificate of a CA, the scope of that CA, which may differ from the issuer's (a new
/// intermediate under a parent of another space): its space id, or null for an instance CA,
/// wrapped in a one-element array. Null for any other certificate. Both scopes are asked.
/// </param>
/// <param name="SubjectKey">The key the certificate certifies.</param>
/// <param name="Exemption">The named exemption the caller claims; <see cref="PqcOnlyExemption.None"/> on every path but Web TLS.</param>
/// <param name="IsInfrastructureRequest">Whether the request row is an infrastructure request.</param>
/// <param name="CertProfileName">The name of the certificate profile the request is issued under.</param>
public sealed record PqcOnlyIssuance(
    CertificateEntity IssuerCertificate,
    Guid? IssuerSpaceId,
    string IssuerName,
    Guid?[]? ForCaInScope,
    AsymmetricKeyParameter SubjectKey,
    PqcOnlyExemption Exemption = PqcOnlyExemption.None,
    bool IsInfrastructureRequest = false,
    string? CertProfileName = null);

/// <summary>
/// The first certificate on a CA's recorded path to its root whose key is not post-quantum, or
/// the report that the path could not be read to a root.
/// </summary>
/// <param name="Certificate">The certificate found; for an unreadable path, the last one read.</param>
/// <param name="KeyDescription">Its key as a table names it (<c>RSA 4096</c>), or why it could not be read.</param>
/// <param name="PathUnreadable">True when the path ends at a certificate that is not a root, or loops.</param>
public sealed record PqcOnlyChainFinding(CertificateEntity Certificate, string KeyDescription, bool PathUnreadable);

/// <summary>
/// Enforces PQC Only mode on the node (<c>docs/plans/pqc-only-design.md</c>, section 3). A scope
/// is in the mode when <see cref="EffectivePolicy.PqcOnlySince"/> is set, for a space through its
/// own start or the instance's. Every check reads the mode as it stands when it is asked, so a
/// ceremony approved before the mode was turned on is refused when it is executed.
/// <para>
/// A refusal of a key is a <see cref="CertificatePolicyViolationException"/> with
/// <see cref="ErrorCodes.PqcOnlyKeyNotPostQuantum"/>; of a chain, with
/// <see cref="ErrorCodes.PqcOnlyChainNotPostQuantum"/>; of an SSH operation, with
/// <see cref="ErrorCodes.PqcOnlySshUnavailable"/>. Each violation starts with
/// <c>[PqcOnly]</c> (<see cref="PqcOnlyPolicy.RuleName"/>). The algorithm policy is separate and
/// both can refuse.
/// </para>
/// <para>
/// Outside the mode, by decision: the system signing CA and the journal key (D6), and the
/// console's Web TLS certificate when its issuance carries <see cref="PqcOnlyExemption.WebTls"/>
/// (D4). SSH stops under the instance's own mode only (D7).
/// </para>
/// </summary>
public sealed class PqcOnlyGuard(ModularCADbContext db, IEffectivePolicyResolver policies)
{
    /// <summary>The label of the system signing CA, which is outside the mode (D6).</summary>
    private const string SystemSigningCaLabel = "system-signing-ca";

    /// <summary>A guard over <paramref name="db"/> with the resolver over the same context.</summary>
    /// <param name="db">The database context.</param>
    public PqcOnlyGuard(ModularCADbContext db) : this(db, new EffectivePolicyResolver(db))
    {
    }

    /// <summary>Whether <paramref name="refusal"/> is one of this guard's refusals, by its code.</summary>
    /// <param name="refusal">A certificate-policy refusal.</param>
    public static bool IsPqcOnlyRefusal(RequestValidationException refusal)
        => refusal.Code is ErrorCodes.PqcOnlyKeyNotPostQuantum or ErrorCodes.PqcOnlyChainNotPostQuantum
            or ErrorCodes.PqcOnlySshUnavailable;

    /// <summary>
    /// The first of <paramref name="spaceIds"/> (null is the instance) whose scope is in PQC Only
    /// mode, or null when none is. A space that names no live space counts as in the mode
    /// (<see cref="EffectivePolicy.Unknown"/>).
    /// </summary>
    /// <param name="spaceIds">The scopes the operation touches.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<EffectivePolicy?> InModeAsync(IEnumerable<Guid?> spaceIds, CancellationToken ct = default)
    {
        foreach (var spaceId in spaceIds.Distinct())
        {
            var policy = await policies.ResolveAsync(spaceId, ct);
            if (policy.IsPqcOnly)
                return policy;
        }
        return null;
    }

    /// <summary>
    /// Refuses a new CA in a scope in the mode, before its key is generated: a key that is not
    /// post-quantum or that cannot sign (<see cref="PqcOnlyPolicy.AdmitsCaKey"/>), and for an
    /// intermediate a parent whose key, or the key of a CA above it, is not post-quantum. The
    /// scopes asked are the new CA's and, for an intermediate, its parent's: the new certificate is
    /// the certificate of a CA of the first and is signed by a CA of the second.
    /// </summary>
    /// <param name="spaceId">The new CA's space; null for an instance CA.</param>
    /// <param name="keyAlgorithm">The new CA's key algorithm.</param>
    /// <param name="parentCertificate">The parent CA's current certificate row; null for a root.</param>
    /// <param name="parentSpaceId">The parent CA's space; ignored for a root.</param>
    /// <param name="parentName">The parent CA's name, for the refusal.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the CA.</exception>
    public async Task EnsureNewCaAsync(Guid? spaceId, string keyAlgorithm, CertificateEntity? parentCertificate,
        Guid? parentSpaceId, string? parentName, CancellationToken ct = default)
    {
        var scopes = parentCertificate == null ? new[] { spaceId } : new[] { spaceId, parentSpaceId };
        if (await InModeAsync(scopes, ct) is not { } mode)
            return;
        if (!PqcOnlyPolicy.AdmitsCaKey(keyAlgorithm))
            throw KeyRefusal(
                $"The CA was not created: {Describe(mode)}, and its key algorithm {keyAlgorithm} is not post-quantum. "
                + "Choose ML-DSA, SLH-DSA or Composite ML-DSA for the new CA's key.");
        if (parentCertificate != null && await ChainFindingAsync(parentCertificate, ct) is not null)
            throw ChainRefusal(
                $"The CA was not created: {Describe(mode)}, and its parent CA '{parentName}' or a CA above it has a classical key, "
                + "so it cannot sign a CA here. Choose a post-quantum parent, or create a post-quantum root in this scope.");
    }

    /// <summary>
    /// Refuses a certificate in a scope in the mode, before it is signed: a subject key that is
    /// not post-quantum, and an issuing CA whose key, or the key of a CA above it on its recorded
    /// path to the root, is not post-quantum. The scopes asked are the issuer's and, for a CA
    /// certificate, the new CA's. The one exemption is the console's Web TLS certificate
    /// (<see cref="AdmitsWebTlsExemption"/>).
    /// </summary>
    /// <param name="issuance">What is being issued.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the certificate.</exception>
    public async Task EnsureIssuanceAsync(PqcOnlyIssuance issuance, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(issuance);
        if (await InModeAsync([issuance.IssuerSpaceId, .. issuance.ForCaInScope ?? []], ct) is not { } mode)
            return;
        if (AdmitsWebTlsExemption(issuance))
            return;
        if (!PqcOnlyPolicy.IsPostQuantum(issuance.SubjectKey))
            throw KeyRefusal(
                $"The certificate was not issued: {Describe(mode)}, and its subject key ({AlgorithmFamily.Describe(issuance.SubjectKey)}) is not post-quantum. "
                + $"Request it again with an {PqcOnlyPolicy.AdmittedText} key.");
        if (await ChainFindingAsync(issuance.IssuerCertificate, ct) is not null)
            throw ChainRefusal(
                $"The certificate was not issued: {Describe(mode)}, and the CA '{issuance.IssuerName}' that would sign it, or a CA above it, "
                + "has a classical key, so it issues nothing here. Request it from a CA whose key and chain are post-quantum.");
    }

    /// <summary>
    /// Whether <paramref name="issuance"/> is the console's Web TLS certificate as decision D4
    /// exempts it: the caller passed <see cref="PqcOnlyExemption.WebTls"/>, the request is an
    /// infrastructure request under the Web TLS certificate profile
    /// (<see cref="SystemCertProfiles.WebTls"/>), and its key is classical (RSA or ECDSA,
    /// <see cref="WebTlsKeyPolicy.IsClassical"/>). The claim alone is not enough, and neither is
    /// the profile or the key without the claim; an ML-DSA console key is never exempt.
    /// </summary>
    /// <param name="issuance">What is being issued.</param>
    public static bool AdmitsWebTlsExemption(PqcOnlyIssuance issuance)
        => issuance.Exemption == PqcOnlyExemption.WebTls
            && issuance.IsInfrastructureRequest
            && string.Equals(issuance.CertProfileName, SystemCertProfiles.WebTls, StringComparison.Ordinal)
            && WebTlsKeyPolicy.IsClassical(KeyAlgorithmPolicy.DetectKeyAlgorithm(issuance.SubjectKey),
                KeyAlgorithmPolicy.DetectKeySize(issuance.SubjectKey));

    /// <summary>
    /// Refuses, under decision D5, to renew the certificate of a CA in a scope in the mode whose key
    /// is not post-quantum, or one whose parent's chain is not. The scopes asked are the CA's and its
    /// parent's (the parent signs the renewed certificate). The system signing CA is outside the
    /// mode (D6) and is never refused here.
    /// </summary>
    /// <param name="ca">The CA whose certificate is renewed.</param>
    /// <param name="caCertificate">Its current certificate row.</param>
    /// <param name="parent">The parent CA; null for a root.</param>
    /// <param name="parentCertificate">The parent's current certificate row; null for a root.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the renewal.</exception>
    public async Task EnsureCaRenewalAsync(CertificateAuthorityEntity ca, CertificateEntity caCertificate,
        CertificateAuthorityEntity? parent, CertificateEntity? parentCertificate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ca);
        ArgumentNullException.ThrowIfNull(caCertificate);
        if (IsSystemSigningCa(ca))
            return;
        var scopes = parent == null ? new[] { ca.SpaceId } : new[] { ca.SpaceId, parent.SpaceId };
        if (await InModeAsync(scopes, ct) is not { } mode)
            return;
        if (!KeyIsPostQuantum(caCertificate, out var description))
            throw KeyRefusal(
                $"The certificate of CA '{ca.Name}' was not renewed: {Describe(mode)}, and the CA's key ({description}) is not post-quantum. "
                + "A classical CA in a PQC Only scope is not renewed; it keeps publishing CRLs and answering OCSP until it expires. "
                + "Create a post-quantum CA to take over its work.");
        if (await ChainFindingAsync(parentCertificate ?? caCertificate, ct) is not null)
            throw ChainRefusal(
                $"The certificate of CA '{ca.Name}' was not renewed: {Describe(mode)}, and a CA above it has a classical key. "
                + "Create the CA again under a post-quantum parent.");
    }

    /// <summary>
    /// Refuses the re-key of a CA in a scope in the mode (the CA's or, for an intermediate, its
    /// parent's) when the new key is not post-quantum (<see cref="PqcOnlyPolicy.AdmitsCaKey"/>) or
    /// when the parent, which certifies the new key, or a CA above it has a classical key
    /// (<c>docs/plans/pqc-only-design.md</c>, section 3). A CA whose present key is classical may
    /// be re-keyed to a post-quantum one: that is how it comes into the mode. A root signs its new
    /// certificate with the new key, so only that key is judged; its link certificates are judged
    /// by <see cref="RekeyLinksAdmittedAsync"/>.
    /// </summary>
    /// <param name="ca">The CA being re-keyed.</param>
    /// <param name="keyAlgorithm">The new key's algorithm.</param>
    /// <param name="parent">The parent CA; null for a root.</param>
    /// <param name="parentCertificate">The parent's current certificate row; null for a root.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the re-key.</exception>
    public async Task EnsureCaRekeyAsync(CertificateAuthorityEntity ca, string keyAlgorithm, CertificateAuthorityEntity? parent,
        CertificateEntity? parentCertificate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ca);
        Guid?[] scopes = parent == null ? [ca.SpaceId] : [ca.SpaceId, parent.SpaceId];
        if (await InModeAsync(scopes, ct) is not { } mode)
            return;
        if (!PqcOnlyPolicy.AdmitsCaKey(keyAlgorithm))
            throw KeyRefusal(
                $"CA '{ca.Name}' was not re-keyed: {Describe(mode)}, and the new key's algorithm {keyAlgorithm} is not post-quantum. "
                + "Choose ML-DSA, SLH-DSA or Composite ML-DSA for the new key.");
        if (parentCertificate != null && await ChainFindingAsync(parentCertificate, ct) is not null)
            throw ChainRefusal(
                $"CA '{ca.Name}' was not re-keyed: {Describe(mode)}, and its parent CA or a CA above it has a classical key, so it cannot "
                + "certify the new key here. Create a post-quantum CA under a post-quantum root to take over its work.");
    }

    /// <summary>
    /// Whether the mode admits the link certificates of a root re-key from a key of
    /// <paramref name="earlierKeyPostQuantum"/> to a new key of <paramref name="newKeyAlgorithm"/>:
    /// outside the mode, always; in it, only when both keys are post-quantum, since one link is
    /// signed by the earlier key and the other certifies it (a link signed by a classical key, or
    /// over one, is refused; <c>docs/plans/pqc-only-design.md</c>, section 3).
    /// </summary>
    /// <param name="ca">The root being re-keyed.</param>
    /// <param name="earlierKeyPostQuantum">Whether the root's active key is post-quantum.</param>
    /// <param name="newKeyAlgorithm">The new key's algorithm.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<bool> RekeyLinksAdmittedAsync(CertificateAuthorityEntity ca, bool earlierKeyPostQuantum, string newKeyAlgorithm, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ca);
        if (await InModeAsync([ca.SpaceId], ct) is null)
            return true;
        return earlierKeyPostQuantum && PqcOnlyPolicy.AdmitsCaKey(newKeyAlgorithm);
    }

    /// <summary>
    /// Refuses, in the mode, a link certificate of a root re-key that is signed by a classical key
    /// or certifies one (<see cref="RekeyLinksAdmittedAsync"/>): the check made just before a link
    /// is signed, in case the mode was turned on after the re-key was planned.
    /// </summary>
    /// <param name="ca">The root.</param>
    /// <param name="signerCertificate">The certificate over the key that signs the link.</param>
    /// <param name="subjectCertificate">The certificate over the key the link certifies.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the link.</exception>
    public async Task EnsureRekeyLinkAsync(CertificateAuthorityEntity ca, CertificateEntity signerCertificate, CertificateEntity subjectCertificate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ca);
        if (await InModeAsync([ca.SpaceId], ct) is not { } mode)
            return;
        foreach (var (row, role) in new[] { (signerCertificate, "signed by"), (subjectCertificate, "over") })
            if (!KeyIsPostQuantum(row, out var description))
                throw KeyRefusal(
                    $"No link certificate of root CA '{ca.Name}' was signed: {Describe(mode)}, and the link would be {role} its {description} key, "
                    + "which is not post-quantum.");
    }

    /// <summary>
    /// Refuses, in the mode, a cross-certificate between two roots when either root's scope is in
    /// it and either key is classical. A cross-certificate is in both roots' scopes
    /// (<c>docs/plans/pqc-only-design.md</c>, section 1: signed by a CA of one, the certificate of a
    /// CA of the other), and in a scope in the mode nothing is signed by or over a classical key.
    /// </summary>
    /// <param name="issuer">The root whose key signs the cross-certificate.</param>
    /// <param name="issuerCertificate">The issuer's current certificate row.</param>
    /// <param name="subject">The root whose key is certified.</param>
    /// <param name="subjectCertificate">The subject's current certificate row.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the cross-certificate.</exception>
    public async Task EnsureCrossCertificateAsync(CertificateAuthorityEntity issuer, CertificateEntity issuerCertificate,
        CertificateAuthorityEntity subject, CertificateEntity subjectCertificate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(subject);
        if (await InModeAsync([issuer.SpaceId, subject.SpaceId], ct) is not { } mode)
            return;
        foreach (var (row, role, ca) in new[] { (issuerCertificate, "signed by", issuer), (subjectCertificate, "over", subject) })
            if (!KeyIsPostQuantum(row, out var description))
                throw KeyRefusal(
                    $"No cross-certificate of root CA '{subject.Name}' by root CA '{issuer.Name}' was signed: {Describe(mode)}, and it would be {role} "
                    + $"the {description} key of '{ca.Name}', which is not post-quantum.");
    }

    /// <summary>
    /// Refuses, under decision D5, to reissue the OCSP responder, timestamp or CMP signer
    /// certificate of a CA in a scope in the mode whose key, or whose chain, is not post-quantum.
    /// The CA keeps signing CRLs and OCSP answers and timestamps with what it has.
    /// </summary>
    /// <param name="ca">The CA.</param>
    /// <param name="caCertificate">Its current certificate row.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the reissue.</exception>
    public async Task EnsureInfrastructureReissueAsync(CertificateAuthorityEntity ca, CertificateEntity caCertificate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ca);
        ArgumentNullException.ThrowIfNull(caCertificate);
        if (IsSystemSigningCa(ca) || await InModeAsync([ca.SpaceId], ct) is not { } mode)
            return;
        if (!KeyIsPostQuantum(caCertificate, out var description))
            throw KeyRefusal(
                $"The OCSP, timestamp and CMP signer certificates of CA '{ca.Name}' were not reissued: {Describe(mode)}, and the CA's key "
                + $"({description}) is not post-quantum. The CA keeps answering with the certificates it has until they expire; "
                + "create a post-quantum CA to take over its work.");
        if (await ChainFindingAsync(caCertificate, ct) is not null)
            throw ChainRefusal(
                $"The OCSP, timestamp and CMP signer certificates of CA '{ca.Name}' were not reissued: {Describe(mode)}, and a CA above it "
                + "has a classical key. Create a post-quantum CA under a post-quantum root to take over its work.");
    }

    /// <summary>
    /// Refuses a sign-in (mTLS) certificate from a CA in a scope in the mode, before its key is
    /// generated: the credential's key is always RSA 2048, which is not post-quantum.
    /// </summary>
    /// <param name="ca">The CA that would sign the credential.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the credential.</exception>
    public async Task EnsureSignInCredentialAsync(CertificateAuthorityEntity ca, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(ca);
        if (await InModeAsync([ca.SpaceId], ct) is not { } mode)
            return;
        throw KeyRefusal(
            $"No sign-in certificate was issued: {Describe(mode)} for CA '{ca.Name}', and a sign-in certificate has an RSA 2048 key, "
            + "which is not post-quantum. Sign in with a passkey or an authenticator app instead, or ask an administrator for a "
            + "sign-in CA outside PQC Only.");
    }

    /// <summary>
    /// Refuses a certificate request at intake, before its row is written, when the CA the signing
    /// profile issues from is in a scope in the mode and the request's key algorithm is not
    /// post-quantum, or the CA's chain is not. A signing profile whose CA has no row yet (the CA
    /// creation seam) is left to issuance, which checks again.
    /// </summary>
    /// <param name="issuerCertificateId">The certificate the signing profile issues from.</param>
    /// <param name="keyAlgorithm">The request's key algorithm, as the request row records it.</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The mode refuses the request.</exception>
    public async Task EnsureRequestAsync(Guid? issuerCertificateId, string keyAlgorithm, CancellationToken ct = default)
    {
        if (issuerCertificateId is not Guid certificateId)
            return;
        var ca = await db.CertificateAuthorities.AsNoTracking()
            .Where(c => c.CertificateId == certificateId)
            .Select(c => new { c.Name, c.SpaceId })
            .FirstOrDefaultAsync(ct);
        if (ca == null || await InModeAsync([ca.SpaceId], ct) is not { } mode)
            return;
        if (!PqcOnlyPolicy.IsPostQuantum(keyAlgorithm))
            throw KeyRefusal(
                $"The request was not accepted: {Describe(mode)}, and its key algorithm {keyAlgorithm} is not post-quantum. "
                + $"Make the request with an {PqcOnlyPolicy.AdmittedText} key.");
        var issuer = await db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == certificateId, ct);
        if (issuer == null || await ChainFindingAsync(issuer, ct) is not null)
            throw ChainRefusal(
                $"The request was not accepted: {Describe(mode)}, and the CA '{ca.Name}' it names, or a CA above it, has a classical key, "
                + "so it issues nothing here. Request the certificate from a CA whose key and chain are post-quantum.");
    }

    /// <summary>
    /// Refuses an SSH CA's creation or signature while the instance itself is in the mode (D7): no
    /// post-quantum SSH key type exists. A space in the mode never touches SSH, since SSH CAs are
    /// instance CAs.
    /// </summary>
    /// <param name="what">What was refused, as the start of the sentence ("No SSH CA was created").</param>
    /// <param name="ct">Cancellation token.</param>
    /// <exception cref="CertificatePolicyViolationException">The instance is in the mode.</exception>
    public async Task EnsureSshAsync(string what, CancellationToken ct = default)
    {
        var instance = await policies.ResolveAsync(null, ct);
        if (!instance.IsPqcOnly)
            return;
        throw new CertificatePolicyViolationException(
            [$"[{PqcOnlyPolicy.RuleName}] {what}: PQC Only is on for the whole instance, and no post-quantum SSH key type exists yet, "
             + "so SSH CAs sign nothing new and none can be created. Existing SSH certificates stay valid until they expire."],
            ErrorCodes.PqcOnlySshUnavailable);
    }

    /// <summary>
    /// The first certificate on the path from <paramref name="caCertificate"/> to its root, that
    /// certificate included, whose key is not post-quantum; a finding with
    /// <see cref="PqcOnlyChainFinding.PathUnreadable"/> when the recorded path
    /// (<see cref="IssuerChainResolver.ResolveIssuerPathAsync"/>) does not end at a root; null when
    /// every key on the path is post-quantum, which makes every signature on it post-quantum.
    /// </summary>
    /// <param name="caCertificate">The issuing CA's certificate row.</param>
    /// <param name="ct">Cancellation token.</param>
    public async Task<PqcOnlyChainFinding?> ChainFindingAsync(CertificateEntity caCertificate, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(caCertificate);
        ct.ThrowIfCancellationRequested();
        var path = new List<CertificateEntity> { caCertificate };
        path.AddRange(await IssuerChainResolver.ResolveIssuerPathAsync(db, caCertificate));
        foreach (var certificate in path)
        {
            if (!KeyIsPostQuantum(certificate, out var description))
                return new PqcOnlyChainFinding(certificate, description, PathUnreadable: false);
        }
        var top = path[^1];
        return IsRoot(top) ? null : new PqcOnlyChainFinding(top, "the path to its root is not recorded", PathUnreadable: true);
    }

    /// <summary>Whether <paramref name="ca"/> is the system signing CA, which is outside the mode (D6).</summary>
    private static bool IsSystemSigningCa(CertificateAuthorityEntity ca)
        => string.Equals(ca.Label, SystemSigningCaLabel, StringComparison.OrdinalIgnoreCase);

    /// <summary>A root: its issuer link points at itself, or, with no link, its subject and issuer names match.</summary>
    private static bool IsRoot(CertificateEntity certificate)
        => certificate.IssuerCertificateId is Guid issuer
            ? issuer == certificate.CertificateId
            : !string.IsNullOrEmpty(certificate.Issuer) && string.Equals(certificate.SubjectDN, certificate.Issuer, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Whether the key of the certificate a row holds is post-quantum, read from the certificate
    /// itself. A row whose certificate cannot be read is not.
    /// </summary>
    private static bool KeyIsPostQuantum(CertificateEntity row, out string description)
    {
        try
        {
            var certificate = row.RawCertificate is { Length: > 0 } raw ? new X509Certificate(raw) : CertificateUtil.ParseFromPem(row.Pem);
            var key = KeyCodec.PublicKeyOf(certificate);
            description = AlgorithmFamily.Describe(key);
            return PqcOnlyPolicy.IsPostQuantum(key);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            description = "a certificate that could not be read";
            return false;
        }
    }

    /// <summary>The scope a refusal names, as the clause after "was not issued:".</summary>
    private static string Describe(EffectivePolicy mode)
    {
        if (!mode.Found)
            return "the CA's space could not be found, so PQC Only is assumed";
        if (mode.SpaceId == null)
            return "PQC Only is on for the whole instance";
        return mode.PqcOnlySource == EffectivePolicy.PqcOnlyInstance
            ? $"space '{mode.Scope}' is PQC Only because the whole instance is"
            : $"space '{mode.Scope}' is PQC Only";
    }

    private static CertificatePolicyViolationException KeyRefusal(string message)
        => new([$"[{PqcOnlyPolicy.RuleName}] {message}"], ErrorCodes.PqcOnlyKeyNotPostQuantum);

    private static CertificatePolicyViolationException ChainRefusal(string message)
        => new([$"[{PqcOnlyPolicy.RuleName}] {message}"], ErrorCodes.PqcOnlyChainNotPostQuantum);
}
