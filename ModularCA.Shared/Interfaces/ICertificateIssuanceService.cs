using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Interfaces
{
    /// <summary>
    /// High-level service for issuing and reissuing certificates from approved CSRs.
    /// </summary>
    public interface ICertificateIssuanceService
    {
        /// <summary>
        /// Issues a certificate from an approved CSR and returns the PEM-encoded certificate
        /// along with any warnings (e.g. validity clamped to issuing CA expiry).
        /// The stored PEM includes the leaf certificate and all intermediate CA certificates (excludes root).
        /// </summary>
        /// <param name="csrId">The approved CSR to issue against.</param>
        /// <param name="notBefore">Optional explicit start; defaults to now, backdated for clock skew.</param>
        /// <param name="notAfter">Optional explicit expiry; defaults to the cert profile's default validity, or its maximum for a service certificate.</param>
        /// <param name="ceilingEnforcement">
        /// Whether this call site lets the space's <c>ValidityCeilingBehavior</c> refuse an
        /// over-reaching request. Leave at the default on any path whose caller cannot see or
        /// change the space ceiling — which is every enrollment protocol and every scheduled
        /// renewal. See <see cref="ValidityCeilingEnforcement"/>.
        /// </param>
        /// <param name="cancellationToken">Cancellation token.</param>
        Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten,
            CancellationToken cancellationToken = default);

        /// <summary>
        /// Issues a certificate signed by a CA the caller names explicitly: its certificate, the
        /// signer's reference to its key, and the context the signature is asked under. This is
        /// the CA creation seam: a new CA issues its infrastructure certificates (TSA, OCSP, CMP
        /// signer) before its row is committed and before the signer has bound its key to a
        /// certificate, so the ordinary resolution by row cannot find it; the caller passes the
        /// generated key's reference under the ceremony context that generated it. Infrastructure
        /// reissue uses the same path with the committed CA key. The key itself is never seen
        /// here: the signer judges the reference and the context like any other signature.
        /// </summary>
        Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            X509Certificate caCert, KeyRef caKey, SigningContext caSigningContext, CancellationToken cancellationToken = default);

        /// <summary>
        /// Issues one of a CA's own service certificates (its OCSP responder, timestamp signer or
        /// CMP signer) as the overload with a named CA does, saying which: <paramref name="serviceRole"/>
        /// is the role's key (<c>ocspResponder</c>, <c>tsa</c>, <c>cmpSigner</c>). Only the OCSP
        /// responder role can reach the one exception for a CA that is not issuing, and only when
        /// the request is exactly that CA's responder request. The default implementation is the
        /// overload without a role, which admits no exception.
        /// </summary>
        /// <param name="csrId">The service certificate's infrastructure request.</param>
        /// <param name="notBefore">Optional explicit start.</param>
        /// <param name="notAfter">Optional explicit expiry.</param>
        /// <param name="caCert">The CA's certificate.</param>
        /// <param name="caKey">The signer's reference to the CA's key.</param>
        /// <param name="caSigningContext">The context the signature is asked under.</param>
        /// <param name="serviceRole">The role's key.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        Task<IssuanceResult> IssueServiceCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            X509Certificate caCert, KeyRef caKey, SigningContext caSigningContext, string serviceRole, CancellationToken cancellationToken = default)
            => IssueCertificateAsync(csrId, notBefore, notAfter, caCert, caKey, caSigningContext, cancellationToken);

        /// <summary>
        /// Issues the instance's console (Web TLS) certificate from its infrastructure request. It is
        /// the one certificate PQC Only mode exempts by name (decision D4), while its key is RSA or
        /// ECDSA; with an ML-DSA key it is judged like any certificate. Only the paths that provision, reissue and renew
        /// the Web TLS certificate call this; every other issuance calls
        /// <see cref="IssueCertificateAsync(Guid, DateTime?, DateTime?, ValidityCeilingEnforcement, CancellationToken)"/>.
        /// The default implementation is that method, with no exemption, so an implementation that
        /// does not know the mode exempts nothing.
        /// </summary>
        /// <param name="csrId">The Web TLS certificate's infrastructure request.</param>
        /// <param name="notBefore">Optional explicit start.</param>
        /// <param name="notAfter">Optional explicit expiry.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        Task<IssuanceResult> IssueWebTlsCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default)
            => IssueCertificateAsync(csrId, notBefore, notAfter, cancellationToken: cancellationToken);

        /// <summary>
        /// Issues a CA certificate — one whose profile carries <c>IsCaProfile</c>, producing
        /// <c>cA=TRUE</c> basic constraints and a key that can sign further certificates.
        /// </summary>
        /// <remarks>
        /// This is the only entry point that permits a CA-flagged profile. Every other issuance
        /// method rejects one, because the cert profile id is caller-supplied on the public
        /// enrollment, integration, and protocol paths and was validated only for existence: a
        /// holder of an integration API key could name a CA profile's GUID and receive a
        /// <c>cA=TRUE</c> certificate signed by the production CA, auto-approved. The profile GUID
        /// is not a secret — the profile list endpoint returns every profile unfiltered.
        ///
        /// Intended for <c>CaCreationService</c>, which is the legitimate CA-creation path and
        /// applies its own authorization and ceremony controls before calling this. The issuing
        /// CA is the parent named by the CSR's signing profile, resolved and signed with like any
        /// other issuance: the parent is a registered CA whose key the signer holds.
        /// </remarks>
        Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default);

        /// <summary>
        /// <see cref="IssueCaCertificateAsync(Guid, DateTime?, DateTime?, CancellationToken)"/> for the
        /// certificate of a CA that will belong to <paramref name="subjectSpaceId"/> (null for an
        /// instance CA), which may be another scope than the issuing CA's: PQC Only mode is judged in
        /// both. The default implementation ignores the scope.
        /// </summary>
        /// <param name="csrId">The new CA's request.</param>
        /// <param name="notBefore">Optional explicit start.</param>
        /// <param name="notAfter">Optional explicit expiry.</param>
        /// <param name="subjectSpaceId">The new CA's space; null for an instance CA.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter, Guid? subjectSpaceId,
            CancellationToken cancellationToken = default)
            => IssueCaCertificateAsync(csrId, notBefore, notAfter, cancellationToken);

        /// <summary>
        /// Reissues a certificate by certificate ID, serial number, or CSR ID. Optional
        /// <paramref name="newSubjectDn"/> and <paramref name="newSans"/> override the original CSR's
        /// subject and SANs respectively; both still flow through profile validation before signing.
        /// </summary>
        /// <param name="certId">Reissue by certificate id.</param>
        /// <param name="certSN">Reissue by serial number.</param>
        /// <param name="csrId">Reissue by CSR id.</param>
        /// <param name="notBefore">Optional explicit start.</param>
        /// <param name="notAfter">Optional explicit expiry.</param>
        /// <param name="newSubjectDn">Optional replacement subject DN.</param>
        /// <param name="newSans">Optional replacement SAN list: null keeps the current SANs, an empty list removes
        /// them all (refused where a certificate without SANs is not valid, such as a TLS server certificate).</param>
        /// <param name="ceilingEnforcement">
        /// Whether this call site lets the space's <c>ValidityCeilingBehavior</c> refuse an
        /// over-reaching request; see <see cref="ValidityCeilingEnforcement"/>. The default never
        /// refuses.
        /// </param>
        Task<IssuanceResult> ReissueCertificateAsync(Guid? certId, string? certSN, Guid? csrId, DateTime? notBefore, DateTime? notAfter, string? newSubjectDn = null, List<string>? newSans = null,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten);
    }
}
