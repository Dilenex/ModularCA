using ModularCA.Shared.Models.Csr;
using Org.BouncyCastle.Crypto;

namespace ModularCA.Shared.Interfaces
{
    /// <summary>
    /// Manages certificate signing requests including generation, upload, and retrieval.
    /// </summary>
    public interface ICsrService
    {
        /// <summary>
        /// Generates a CSR for an infrastructure certificate (TSA signer, OCSP responder).
        /// Does not encrypt the private key onto the CSR entity — the caller writes it to the
        /// keystore. Sets Status="Approved" and IsInfrastructureCert=true. <paramref name="sans"/>
        /// are <c>TYPE:value</c> entries of any type issuance encodes (DNS, IP, EMAIL, URI, UPN);
        /// any other entry throws <see cref="InvalidOperationException"/> rather than being dropped.
        /// Callers that must restrict the types (the Web TLS paths) check them first.
        /// </summary>
        /// <returns>The CSR entity ID and the generated key pair (caller owns the private key).</returns>
        Task<(Guid csrId, AsymmetricCipherKeyPair keyPair)> GenerateInfrastructureCsrAsync(
            string subjectDn, string keyAlgorithm, int keySizeOrCurve,
            Guid certProfileId, Guid signingProfileId,
            List<string>? sans = null,
            bool isInfrastructure = true,
            Guid? requestorUserId = null);

        /// <summary>
        /// Generates an infrastructure CSR for a key the caller does not hold: the signer's key
        /// for a new CA or one of its infrastructure certificates. The request carries
        /// <paramref name="publicKey"/> and is signed by <paramref name="csrSigner"/>, which the
        /// caller builds over the signer, so proof of possession is made where the key is.
        /// Everything else is as the key-generating overload: profile validation, extensions,
        /// Status="Approved", IsInfrastructureCert.
        /// </summary>
        /// <returns>The CSR entity ID.</returns>
        Task<Guid> GenerateInfrastructureCsrAsync(
            string subjectDn, string keyAlgorithm, int keySizeOrCurve,
            Guid certProfileId, Guid signingProfileId,
            AsymmetricKeyParameter publicKey, ISignatureFactory csrSigner,
            List<string>? sans = null,
            bool isInfrastructure = true,
            Guid? requestorUserId = null);

        /// <summary>
        /// Generates a fresh key pair and a CSR signed by it, stores the CSR as a pending request
        /// with the private key held on the row under Data Protection, and returns the CSR. The
        /// key is delivered as PKCS#12 with the certificate once the request is issued, and
        /// deleted then; it never enters the keystore.
        /// </summary>
        Task<GeneratedCsr> GenerateCsrAsync(CreateCsrRequest request, Guid userId);

        /// <summary>
        /// Generates an ML-KEM key pair and stores a pending request for a certificate over it:
        /// no PKCS#10 (the key cannot sign one), the key's SubjectPublicKeyInfo with
        /// <c>ServerGenerated</c> as its proof of possession, and the private key held on the row
        /// for one PKCS#12 delivery, as for any key the CA generates. Refused, before a key is made,
        /// when the certificate profile does not list the parameter set by name, when its usages do
        /// not fit a key that only enciphers, and on every check a request with a PKCS#10 meets.
        /// </summary>
        /// <returns>The request's id.</returns>
        Task<Guid> GenerateKeyEstablishmentRequestAsync(KeyEstablishmentRequest request, Guid userId);

        /// <summary>
        /// Stores a pending request for a certificate over an ML-KEM key the holder made and proved
        /// with the product's decapsulation challenge: no PKCS#10, the key's SubjectPublicKeyInfo
        /// with <c>KemChallenge</c> as its proof of possession, and no private key held (the CA
        /// never had it). The caller has checked the challenge; <paramref name="spendProof"/> spends
        /// it once, after every check this request meets and before it is saved, and a false answer
        /// (already spent) refuses the request. Refused as
        /// <see cref="GenerateKeyEstablishmentRequestAsync"/> refuses, with the same remediation.
        /// </summary>
        /// <param name="request">The names and profiles; its key algorithm is taken from the key.</param>
        /// <param name="subjectPublicKeyInfoDer">The holder's ML-KEM SubjectPublicKeyInfo, DER.</param>
        /// <param name="userId">The requester.</param>
        /// <param name="spendProof">Claims the challenge once; false when it was already claimed.</param>
        /// <returns>The request's id.</returns>
        Task<Guid> SubmitKeyEstablishmentRequestAsync(KeyEstablishmentRequest request, byte[] subjectPublicKeyInfoDer, Guid userId, Func<Task<bool>> spendProof);

        /// <summary>
        /// Returns all pending (unapproved) certificate signing requests.
        /// When <paramref name="accessibleCaIds"/> is provided, results are filtered to only
        /// include CSRs whose signing profile's issuer certificate belongs to one of the
        /// accessible CAs (CLM-022 space scoping fix).
        /// </summary>
        /// <param name="accessibleCaIds">CAs to restrict to; <c>null</c> for all, an empty list for none.</param>
        Task<List<CertRequestDto>> GetPendingRequests(List<Guid>? accessibleCaIds = null);

        /// <summary>
        /// Uploads an externally generated PEM-encoded CSR and associates it with profiles.
        /// </summary>
        Task<string> UploadCsrAsync(string pem, Guid certProfileId, Guid signingProfileId, Guid userId);

        /// <summary>
        /// Uploads an externally generated PEM-encoded CSR with optional subject and SAN
        /// overrides, and an optional requested validity window that issuance falls back to
        /// when the issuer does not specify one. <paramref name="requestProfileId"/> is recorded
        /// on the request as the request profile it was made under; the caller has checked it.
        /// The request is one made by hand: <paramref name="userId"/> must be a person's account,
        /// and the request starts as <c>PendingApproval</c> where such a request needs an approver
        /// (<c>RequestProfileEnforcement.ByHandNeedsApprovalAsync</c>). A request for a system or
        /// integration client is not stored through here.
        /// </summary>
        Task<string> UploadCsrAsync(string pem, Guid certProfileId, Guid signingProfileId, Guid userId,
            Dictionary<string, string>? subjectOverrides, List<SanOverride>? sanOverrides,
            DateTime? requestedNotBefore = null, DateTime? requestedNotAfter = null, Guid? requestProfileId = null);

        /// <summary>
        /// Stores an uploaded CSR as <c>UploadCsrAsync</c> does, with the same checks, and answers
        /// the id of the request it stored, so the caller acts on exactly that row afterwards.
        /// </summary>
        Task<Guid> UploadCsrForIdAsync(string pem, Guid certProfileId, Guid signingProfileId, Guid userId,
            Dictionary<string, string>? subjectOverrides, List<SanOverride>? sanOverrides,
            DateTime? requestedNotBefore = null, DateTime? requestedNotAfter = null, Guid? requestProfileId = null);
    }

}
