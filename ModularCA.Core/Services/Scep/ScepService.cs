using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Operators.Utilities;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Store;
using System.Security.Cryptography;
using System.Text.Json;

using CmsAttribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using PkcsOids = Org.BouncyCastle.Asn1.Pkcs.PkcsObjectIdentifiers;
// Aliased rather than imported: this file's unqualified X509Certificate is BouncyCastle's, and
// pulling in System.Security.Cryptography.X509Certificates would make that name ambiguous.
using X509Loader = System.Security.Cryptography.X509Certificates.X509CertificateLoader;

namespace ModularCA.Core.Services.Scep;

/// <summary>
/// SCEP responder service implementing the Simple Certificate Enrollment Protocol (RFC 8894).
/// Handles GetCACert, GetCACaps, and PKIOperation messages.
/// </summary>
/// <remarks>
/// <para>
/// The middle of a PKCSReq — the CA, SCEP's enablement on it, the caller's authorization, the
/// effective profiles, the names against the request profile, the request row, issuance or
/// submission for approval, and the audit row — is <see cref="IEnrollmentPipeline"/>, the same
/// sequence every protocol runs. What stays here is SCEP's own: the CMS envelope on both sides,
/// the challenge password and the renewal signer checks that decide which credential is asking,
/// the transaction row and the replay detection keyed on it, <c>GetCertInitial</c>, and the
/// rendering of every answer as a signed CertRep.
/// </para>
/// <para>
/// Only PKCSReq goes through the pipeline. <c>GetCACert</c> and <c>GetCACaps</c> publish
/// configuration, and <c>GetCertInitial</c> asks after a request that has already been through it;
/// none of the three issues, so none has a middle to share.
/// </para>
/// </remarks>
public class ScepService : IScepService, IEnrollmentProtocol
{
    /// <summary>The protocol name as per-CA protocol configuration and audit rows record it.</summary>
    public const string Protocol = "SCEP";

    /// <inheritdoc />
    string IEnrollmentProtocol.Name => Protocol;

    /// <summary>
    /// What SCEP offers here: first issuance against a challenge password, re-enrollment where the
    /// PKCSReq is signed by the certificate being replaced (RFC 8894 §3.2.2), and
    /// <c>GetCertInitial</c>, which both asks after a request and fetches the certificate once
    /// there is one.
    /// </summary>
    /// <remarks>
    /// <see cref="EnrollmentCapabilities.Poll"/> and <see cref="EnrollmentCapabilities.Collect"/>
    /// are one message here, which is why both are declared: RFC 8894 §4.5 has the client re-send
    /// its subject and transaction id, and the answer is PENDING or the certificate. Not
    /// <see cref="EnrollmentCapabilities.Renew"/>: a SCEP renewal is credentialed by the
    /// certificate it replaces and carries no separate evidence naming one, which is
    /// re-enrollment. No revocation — RFC 8894 dropped it — and no server-side key generation.
    /// </remarks>
    EnrollmentCapabilities IEnrollmentProtocol.Capabilities =>
        EnrollmentCapabilities.Enroll | EnrollmentCapabilities.ReEnroll
        | EnrollmentCapabilities.Poll | EnrollmentCapabilities.Collect;


    // SCEP-defined OIDs for transaction attributes
    private static readonly DerObjectIdentifier IdTransactionId = new("2.16.840.1.113733.1.9.7");
    private static readonly DerObjectIdentifier IdMessageType = new("2.16.840.1.113733.1.9.2");
    private static readonly DerObjectIdentifier IdPkiStatus = new("2.16.840.1.113733.1.9.3");
    private static readonly DerObjectIdentifier IdFailInfo = new("2.16.840.1.113733.1.9.4");
    private static readonly DerObjectIdentifier IdSenderNonce = new("2.16.840.1.113733.1.9.5");
    private static readonly DerObjectIdentifier IdRecipientNonce = new("2.16.840.1.113733.1.9.6");

    // SCEP messageType values
    private const string MessageTypeRenewalReq = "17";
    private const string MessageTypePkcsReq = "19";
    private const string MessageTypeGetCertInitial = "20";
    private const string MessageTypeCertRep = "3";

    // SCEP pkiStatus values
    private const string PkiStatusSuccess = "0";
    private const string PkiStatusFailure = "2";
    private const string PkiStatusPending = "3";

    // SCEP failInfo values per RFC 8894 §3.2.1.4
    private const string FailInfoBadAlg = "0";
    private const string FailInfoBadMessageCheck = "1";
    private const string FailInfoBadRequest = "2";
    private const string FailInfoBadTime = "3";
    private const string FailInfoBadCertId = "4";

    private readonly ModularCADbContext _db;
    private readonly ICaResolverService _caResolver;
    private readonly IProtocolAuditService _protocolAudit;

    /// <summary>The shared middle every PKCSReq runs; see <see cref="IEnrollmentPipeline"/>.</summary>
    private readonly IEnrollmentPipeline _pipeline;
    private readonly ILogger<ScepService> _logger;

    /// <summary>
    /// Signs every response and opens every envelope. The service holds a <see cref="KeyRef"/>
    /// to the CA certificate and a context naming the CA; the key stays with the signer.
    /// </summary>
    private readonly ISigningService _signer;

    /// <summary>
    /// Encrypts an answer: <see cref="ScepResponseEnvelope.Seal"/>. Replaceable so a test can make
    /// it fail after issuance, which a requester key that passed the checks cannot.
    /// </summary>
    internal Func<byte[], X509Certificate, string, byte[]> SealAnswer { get; set; } = ScepResponseEnvelope.Seal;

    /// <summary>The caller identity SCEP signs under; the signer audits it with every decision.</summary>
    private const string SignerCaller = nameof(ScepService);

    /// <summary>
    /// The CA key a SCEP exchange signs and decrypts with, as the signer knows it: the reference
    /// to the CA certificate and the context holding the key to the CA the exchange is for.
    /// </summary>
    private sealed record ScepSignerKey(KeyRef Key, SigningContext Context);

    /// <summary>
    /// Constructs the responder over the database, the shared enrollment middle and the signer
    /// that holds the CA key.
    /// </summary>
    /// <remarks>
    /// Takes <see cref="IEnrollmentPipeline"/> rather than issuance, enrollment authorization and
    /// profile resolution separately: the middle of an enrollment is the same work in every
    /// protocol, and this service now supplies only what is SCEP's own — the CMS envelopes, the
    /// credential that decides whether a challenge password is required, the transaction row, and
    /// the CertRep rendering.
    /// </remarks>
    /// <param name="db">Database, for the transaction rows and the certificates a response carries.</param>
    /// <param name="caResolver">Resolves the CA and profiles an exchange addresses.</param>
    /// <param name="protocolAudit">Writes the SCEP audit rows the protocol tab shows.</param>
    /// <param name="pipeline">The shared enrollment middle; see <see cref="IEnrollmentPipeline"/>.</param>
    /// <param name="logger">Logger.</param>
    /// <param name="signer">Holds the CA key every response is signed with and every envelope opened with.</param>
    public ScepService(
        ModularCADbContext db,
        ICaResolverService caResolver,
        IProtocolAuditService protocolAudit,
        IEnrollmentPipeline pipeline,
        ILogger<ScepService> logger,
        ISigningService signer)
    {
        _db = db;
        _caResolver = caResolver;
        _protocolAudit = protocolAudit;
        _pipeline = pipeline;
        _logger = logger;
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
    }

    /// <summary>
    /// Answers GetCACert with the addressed CA's certificate and its issuers, each by its own
    /// issuer link (<see cref="ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync"/>, so
    /// a CA not yet re-certified after its parent's re-key answers with the parent's earlier
    /// certificate). Answered for a CA out of service (disabled, or in a disabled space) as long as
    /// SCEP is on for it: by <see cref="CaServiceRule"/> such a CA keeps responding through the
    /// protocols it has enabled, and a client needs the CA certificate to poll for a request it
    /// already made and to read the answer. Refused, after an
    /// unsuccessful audit row, when SCEP cannot run on that CA; see <see cref="EnsureScepCanRunAsync"/>.
    /// Refused too, with an <see cref="InvalidOperationException"/> after an unsuccessful audit row,
    /// when the CA has no stored certificate to answer with: it used to fall back to every trusted
    /// authority, every CA of the instance and every imported anchor, which told a client to trust
    /// CAs that are not the one it enrolls with.
    /// </summary>
    public async Task<(byte[] data, bool isPkcs7)> GetCaCertAsync(string? caLabel = null, string? sourceIp = null)
    {
        var context = await ResolveForScepAsync(caLabel, GetCaCertOperation, sourceIp, anyState: true, quietOutOfService: true);

        // If a CA entity is resolved, return its certificate chain
        if (context.Ca.CertificateId is Guid caCertificateId)
        {
            var served = await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(_db, caCertificateId);
            if (served.Count > 0)
            {
                var caCerts = served.Select(c => CertificateUtil.ParseFromPem(c.Pem)).ToList();

                // Deduplicate by serial number (self-signed root appears as both leaf and issuer)
                var seen = new HashSet<string>();
                var uniqueCerts = new List<X509Certificate>();
                foreach (var c in caCerts)
                {
                    var serial = CertificateUtil.FormatSerialNumber(c.SerialNumber);
                    if (seen.Add(serial))
                        uniqueCerts.Add(c);
                }

                if (uniqueCerts.Count == 1)
                    return (uniqueCerts[0].GetEncoded(), false);
                return (BuildCertsOnlyPkcs7(uniqueCerts), true);
            }
        }

        var reason = $"CA '{context.Ca.Name}' has no stored CA certificate, so GetCACert has nothing to return.";
        _logger.LogWarning("SCEP {Operation} at CA {CaLabel} refused: {Reason}", GetCaCertOperation, context.Ca.Label, reason);
        await _protocolAudit.LogScepAsync(GetCaCertOperation, subjectDN: null, certSerial: null,
            keyAlgorithm: null, keySize: null, caLabel: context.Ca.Label, transactionId: null, sourceIp: sourceIp,
            success: false, errorMessage: reason,
            certificateAuthorityId: context.Ca.Id, spaceId: context.Ca.SpaceId);
        throw new InvalidOperationException(reason);
    }

    /// <summary>
    /// Answers GetCACaps for the addressed CA. The capabilities are the same for every CA SCEP
    /// runs on, but they are a statement about one CA: it used to be answered without looking at
    /// the CA at all, so a client was told "POSTPKIOperation, SHA-256, ..." by a CA whose key is
    /// not RSA, by one with SCEP switched off, and under a label that names no CA. It is now
    /// refused as GetCACert is; see <see cref="ResolveForScepAsync"/>. Like GetCACert it is answered
    /// for a CA out of service while SCEP is on for it (<see cref="CaServiceRule"/>).
    /// <para>
    /// <c>Renewal</c> is listed: a RenewalReq (messageType 17) is taken, and runs through the same
    /// checks as a PKCSReq signed by the certificate it replaces (<see cref="HandlePkcsReqAsync"/>).
    /// The list is the same for a CA out of service: it says which messages and algorithms this
    /// responder understands, not whether the CA is issuing, and a PKCSReq is refused there just as
    /// a RenewalReq is, with badRequest. <c>AES</c> is the content encryption of every answer that
    /// carries a certificate (<see cref="ScepResponseEnvelope"/>); DES and triple DES are neither
    /// listed nor used.
    /// </para>
    /// </summary>
    public async Task<string> GetCaCapsAsync(string? caLabel = null, string? sourceIp = null)
    {
        await ResolveForScepAsync(caLabel, GetCaCapsOperation, sourceIp, anyState: true, quietOutOfService: true);

        // Return capabilities one per line (RFC 8894 §3.5.2)
        return string.Join("\n",
        [
            "POSTPKIOperation",
            "SHA-256",
            "SHA-512",
            "AES",
            "SCEPStandard",
            "Renewal",
        ]);
    }

    /// <summary>
    /// Processes a SCEP PKIOperation request. Parses the CMS SignedData envelope, verifies
    /// the message signature, dispatches by message type, and returns a properly-signed
    /// CMS response with appropriate SCEP failInfo codes on error. Refused, after an unsuccessful
    /// audit row, when SCEP cannot run on the addressed CA; see <see cref="EnsureScepCanRunAsync"/>.
    /// A CA out of service (disabled, or in a disabled space) still answers a CertPoll for a request
    /// it already holds; a PKCSReq or RenewalReq there gets failInfo badRequest (<see cref="CaServiceRule"/>).
    /// A PKCSReq, RenewalReq or CertPoll signed with a key that cannot receive an encrypted answer
    /// (anything but RSA of at least 2048 bits and P-256, P-384 or P-521; see
    /// <see cref="ScepResponseEnvelope"/>) gets failInfo badAlg before anything is stored or issued.
    /// So does a first enrollment that would await approval for a key that cannot receive one,
    /// since only a poll signed with that key could collect it. Every SUCCESS answer carries the
    /// certificates encrypted to the certificate the request was signed with.
    /// </summary>
    public async Task<byte[]> PkiOperationAsync(byte[] cmsRequest, string? caLabel = null, string? sourceIp = null)
    {
        var context = await ResolveForScepAsync(caLabel, PkiOperationOperation, sourceIp, anyState: true);
        var outOfService = context.Ca != null && await _caResolver.IsOutOfServiceAsync(context.Ca);

        // Resolve the CA signer that will sign SCEP responses
        var (caCert, caKey) = await ResolveSignerForCaAsync(context)
            ?? throw new InvalidOperationException($"The signer does not hold the key of CA '{context.Ca?.Name}', so SCEP cannot answer for it.");

        try
        {
            // Parse the outer CMS SignedData to extract SCEP transaction attributes
            CmsSignedData signedData;
            try
            {
                signedData = new CmsSignedData(cmsRequest);
            }
            catch (Exception)
            {
                await LogPkiOperationRejectedAsync(context, null, sourceIp, "The request is not a CMS SignedData message (badMessageCheck).");
                return await BuildFailureResponse(caCert, caKey, null, null, FailInfoBadMessageCheck);
            }

            var signerInfos = signedData.GetSignerInfos();
            var signerEnum = signerInfos.GetSigners().GetEnumerator();
            if (!signerEnum.MoveNext())
            {
                await LogPkiOperationRejectedAsync(context, null, sourceIp, "The CMS message has no signer (badMessageCheck).");
                return await BuildFailureResponse(caCert, caKey, null, null, FailInfoBadMessageCheck);
            }

            var signerInfo = (SignerInformation)signerEnum.Current;
            var signedAttrs = signerInfo.SignedAttributes;

            var transactionId = GetAttributeString(signedAttrs, IdTransactionId);
            var messageType = GetAttributeString(signedAttrs, IdMessageType);
            var senderNonce = GetAttributeBytes(signedAttrs, IdSenderNonce);

            // Validate senderNonce length is within RFC 8894 §3.2.1.5 bounds.
            if (senderNonce != null && (senderNonce.Length < 16 || senderNonce.Length > 32))
            {
                await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                    $"senderNonce is {senderNonce.Length} octets; 16 to 32 are accepted (badMessageCheck).");
                return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadMessageCheck);
            }

            // Verify the CMS signature on the request and capture the signer cert for
            // trust-chain analysis (High #5 renewal binding).
            X509Certificate? cmsSignerCert = null;
            try
            {
                bool verified = false;
                var signerCerts = signedData.GetCertificates();
                var certStore = signerCerts.EnumerateMatches(signerInfo.SignerID);
                foreach (X509Certificate signerCertCandidate in certStore)
                {
                    if (signerInfo.Verify(signerCertCandidate))
                    {
                        verified = true;
                        cmsSignerCert = signerCertCandidate;
                        break;
                    }
                }
                if (!verified)
                {
                    await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                        "The CMS signature does not verify under any certificate the message carries (badMessageCheck).");
                    return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadMessageCheck);
                }
            }
            catch (Exception)
            {
                // Signature verification failure — badMessageCheck
                await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                    "The CMS signature could not be verified (badMessageCheck).");
                return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadMessageCheck);
            }

            var issues = messageType == MessageTypePkcsReq || messageType == MessageTypeRenewalReq;
            if (issues && outOfService)
            {
                await LogPkiOperationRejectedAsync(context, transactionId, sourceIp, CaServiceRule.NotIssuing + " (badRequest)");
                return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
            }

            // Every message that can be answered with a certificate is answered encrypted to the
            // key that signed it (RFC 8894 §3.3.2). A key that cannot receive an encrypted answer
            // is refused here, before anything is stored, issued or looked up, rather than answered
            // in the clear.
            if (issues || messageType == MessageTypeGetCertInitial)
            {
                if (!ScepResponseEnvelope.CanReceive(cmsSignerCert!))
                {
                    await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                        $"The request is signed with {ScepResponseEnvelope.DescribeKey(cmsSignerCert!)}, which cannot receive "
                        + $"the encrypted answer SCEP requires; sign SCEP messages with {ScepResponseEnvelope.WhatCanReceive} (badAlg).");
                    return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadAlg);
                }
            }

            if (issues)
            {
                return await HandlePkcsReqAsync(signedData, caCert, caKey, transactionId, senderNonce, context, sourceIp, cmsSignerCert,
                    new ScepRequester(cmsSignerCert!, signedData), renewalRequest: messageType == MessageTypeRenewalReq);
            }

            if (messageType == MessageTypeGetCertInitial)
            {
                return await HandleGetCertInitialAsync(caCert, caKey, transactionId, senderNonce, context, cmsSignerCert,
                    new ScepRequester(cmsSignerCert!, signedData), sourceIp);
            }

            // Unsupported message type — return failure
            await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                $"Unsupported messageType '{messageType ?? "(none)"}' (badRequest).");
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SCEP PKIOperation at CA {CaLabel} failed.", context.Ca?.Label);
            // A refusal the enrollment pipeline passed on has its row already.
            if (!_refusalAudited)
                await LogPkiOperationRejectedAsync(context, null, sourceIp, "The request could not be processed (badRequest).");
            return await BuildFailureResponse(caCert, caKey, null, null, FailInfoBadRequest);
        }
    }

    /// <summary>
    /// Handles a SCEP PKCSReq or RenewalReq message by decrypting the enveloped CSR, validating
    /// enrollment authorization, issuing the certificate, and building a signed SCEP success
    /// response. A renewal, which is signed by a certificate issued directly by this CA's key, is
    /// refused when that certificate is revoked, when its serial is recorded as revoked with no
    /// certificate row (a tombstone), when this CA has no record of it, when it is a CA
    /// certificate, one of a CA's service certificates (current or replaced) or the Web TLS
    /// certificate, when it was not issued under the SCEP configuration's certificate profile, when
    /// it was renewed already or a renewal of it is open, or when the request asks for another
    /// subject or a name (by type and value) it does not hold. A PKCSReq whose signer this CA did not issue (self-signed, expired, another CA's)
    /// is a first enrollment and needs the challenge password; a RenewalReq whose signer this CA
    /// did not issue is refused (<c>badCertId</c>). A signer outside its validity is refused for
    /// either form by the CMS signature check before this runs (<c>badMessageCheck</c>); the
    /// RenewalReq check here is the backstop.
    /// </summary>
    /// <param name="requester">The certificate the request was signed with, which the SUCCESS answer is encrypted to, and the request.</param>
    /// <param name="renewalRequest">True for a RenewalReq (messageType 17), which must be a renewal.</param>
    private async Task<byte[]> HandlePkcsReqAsync(
        CmsSignedData signedData,
        X509Certificate caCert,
        ScepSignerKey caKey,
        string? transactionId,
        byte[]? senderNonce,
        ResolvedCaContext context,
        string? sourceIp,
        X509Certificate? cmsSignerCert,
        ScepRequester requester,
        bool renewalRequest = false)
    {
        var operation = renewalRequest ? RenewalReqOperation : PkcsReqOperation;

        // The inner content of the SignedData is an EnvelopedData containing the PKCS#10 CSR
        var contentBytes = ((CmsProcessableByteArray)signedData.SignedContent).GetInputStream();
        byte[] envelopedBytes;
        using (var ms = new MemoryStream())
        {
            contentBytes.CopyTo(ms);
            envelopedBytes = ms.ToArray();
        }

        // Open the EnvelopedData with the CA key, which the signer holds. The signer tries every
        // recipient the envelope names; an envelope none of them opens, a key the signer refuses
        // for this CA, or a backend that cannot decrypt all end the same way they did when the
        // key was opened here: badRequest.
        byte[]? csrDer;
        try
        {
            csrDer = await _signer.DecryptAsync(caKey.Key, envelopedBytes, caKey.Context);
        }
        catch (Exception ex)
        {
            _logger.LogDebug(ex, "SCEP PKCSReq envelope could not be opened with the CA key.");
            csrDer = null;
        }

        if (csrDer == null)
        {
            await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                "The PKCSReq envelope could not be opened with the CA key (badRequest).");
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
        }

        // Convert DER CSR to PEM and parse
        var csrPem = CertificateUtil.ConvertDerToPem(csrDer, "CERTIFICATE REQUEST");

        CertificateUtil.ParsedCsrInfo parsedCsr;
        try
        {
            parsedCsr = CertificateUtil.ParseCsr(csrPem);
        }
        catch (Exception)
        {
            await LogPkiOperationRejectedAsync(context, transactionId, sourceIp,
                "The PKCSReq envelope does not hold a readable PKCS#10 request (badRequest).");
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
        }

        // Split initial vs renewal (RFC 8894 §3.2.2). A renewal is authenticated by the CMS
        // signer certificate instead of the challenge password, so what counts as "issued by
        // this CA" is the whole security boundary of the SCEP endpoint.
        //
        // This used to be a DN *string* comparison: it read cmsSignerCert.IssuerDN and looked for
        // any CA row whose SubjectDN matched. Nothing about that proves issuance — the Issuer
        // field is attacker-authored text in a certificate the attacker generates. Fetching the
        // CA DN from the anonymous GetCACert endpoint, self-signing a certificate that carries it
        // as Issuer and the victim's name as Subject, and signing the PKCSReq with that key
        // satisfied every gate: signerInfo.Verify() passes (it is self-signed and the attacker
        // holds the key), issuedByUs was true, and the subject-match check compared two
        // attacker-chosen values. The challenge password was then skipped entirely, so the CA
        // issued to an unauthenticated caller. EstService.SimpleReenrollAsync documents this same
        // anti-pattern as closed in its own path; this is the SCEP half of that fix.
        //
        // A signer that fails to chain is NOT rejected outright — it falls through to initial
        // enrollment, which requires the challenge password. That keeps legitimate first-time
        // enrollment (self-signed signer, per RFC 8894 §2.3) working while removing the bypass.
        bool isRenewal = false;

        // The certificate a renewal replaces, once the signer has been proven to be one this CA
        // issued. SCEP's renewal checks are the protocol's own and stay where they are, ahead of
        // the middle, because they decide which credential is asking and therefore whether a
        // challenge password is required at all; what the middle is handed is the conclusion. See
        // EnrollmentRenewal.
        EnrollmentRenewal? renewal = null;

        // A RenewalReq is a renewal or nothing: it is never taken as a first enrollment. Its signer
        // must be a certificate this CA issued (RFC 8894 §2.3), so a self-signed one is refused
        // before anything else, and so is one outside its validity, which this CA does not renew.
        if (renewalRequest)
        {
            string? notRenewable = null;
            var failInfo = FailInfoBadRequest;
            if (cmsSignerCert == null || IsSelfSigned(cmsSignerCert))
            {
                notRenewable = "RenewalReq is not signed by a certificate this CA issued (self-signed signer).";
                failInfo = FailInfoBadCertId;
            }
            else if (!cmsSignerCert.IsValidNow)
            {
                notRenewable = "RenewalReq signer certificate is expired or not yet valid.";
            }
            if (notRenewable != null)
            {
                _logger.LogWarning("SCEP renewal rejected: {Reason}", notRenewable);
                await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp, notRenewable, operation);
                return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, failInfo);
            }
        }

        if (cmsSignerCert != null)
        {
            try
            {
                using var signerCert2 = X509Loader.LoadCertificate(cmsSignerCert.GetEncoded());
                using var anchorCert2 = X509Loader.LoadCertificate(caCert.GetEncoded());

                // Revocation is checked against our own database below rather than online here:
                // an unreachable OCSP responder must not turn a renewal into a hard failure on
                // an enrollment path, and the DB gate is authoritative for certificates we issued.
                // The CA's own issuers are therefore not loaded: the validator uses them for an
                // online revocation check alone, and issuance is decided without them.
                var chained = X509ChainValidationUtil.ValidateAgainstAnchor(
                    signerCert2, anchorCert2, requireRevocationCheck: false, out var chainErrors);
                // A signer issued before the CA was re-keyed chains to the head of a key the CA no
                // longer issues with but keeps in service; none is tried while the CA has one key.
                Guid? retainedHead = null;
                byte[]? retainedHeadRaw = null;
                if (!chained && context.Ca != null)
                {
                    foreach (var headId in (await ModularCA.Core.Helpers.CaKeyRing.InServiceHeadsAsync(_db, context.Ca.Id)).Skip(1))
                    {
                        var headRaw = await _db.Certificates.AsNoTracking()
                            .Where(c => c.CertificateId == headId)
                            .Select(c => c.RawCertificate)
                            .FirstOrDefaultAsync();
                        if (headRaw is not { Length: > 0 })
                            continue;
                        using var headCert = X509Loader.LoadCertificate(headRaw);
                        if (X509ChainValidationUtil.ValidateAgainstAnchor(signerCert2, headCert, requireRevocationCheck: false, out _))
                        {
                            chained = true;
                            retainedHead = headId;
                            retainedHeadRaw = headRaw;
                            break;
                        }
                    }
                }
                // Issued directly by this CA's key (or the retained key it chained to), not by a
                // subordinate CA the chain engine found on its own: the signature over the signer's
                // certificate must verify under that key.
                if (chained && !SignedDirectlyBy(cmsSignerCert,
                        retainedHeadRaw != null ? new X509CertificateParser().ReadCertificate(retainedHeadRaw) : caCert))
                {
                    chained = false;
                    chainErrors = "The signer certificate is not issued directly by this CA's key.";
                }
                if (chained)
                {
                    isRenewal = true;

                    // The signer must not be revoked. Scope by the issuer we just proved, because
                    // serial numbers are unique only within one issuer's namespace — an unscoped
                    // lookup can land on an unrelated CA's row and either miss a revocation or
                    // reject a healthy renewal. Rows with no IssuerCertificateId (legacy, pre-FK)
                    // are still considered so the check fails closed for them. A serial revoked with
                    // no certificate row (a tombstone) is revoked, and a signer with no row at all is
                    // refused: this CA signed it, yet nothing shows it is still good, which is the
                    // rule the mTLS gate and MSAE renewal apply.
                    var signerSerial = CertificateUtil.FormatSerialNumber(cmsSignerCert.SerialNumber);
                    // The issuer is the CA's key: every certificate the CA has had over it, since a
                    // renewed CA issued the signer's certificate under the earlier one.
                    var issuerScope = (retainedHead ?? context.Ca?.CertificateId) is Guid issuerCertId
                        ? await ModularCA.Core.Helpers.IssuerChainResolver.SameKeyScopeAsync(_db, issuerCertId)
                        : new List<Guid>();
                    var signerStanding = await ModularCA.Core.Helpers.PresentedCertificateRecord.ReadAsync(_db, signerSerial, issuerScope);
                    if (signerStanding.Revoked)
                    {
                        _logger.LogWarning(
                            "SCEP renewal rejected — signer certificate {Serial} is revoked.", signerSerial);
                        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                            "Renewal signer certificate is revoked.", operation);
                        return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
                    }
                    if (!signerStanding.OnRecord)
                    {
                        _logger.LogWarning(
                            "SCEP renewal rejected — signer certificate {Serial} is not on record with this CA.", signerSerial);
                        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                            "Renewal signer certificate is not on record with this CA.", operation);
                        return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
                    }

                    var signerSubject = cmsSignerCert.SubjectDN.ToString();
                    if (!SameSubject(cmsSignerCert, csrDer))
                    {
                        _logger.LogWarning("SCEP renewal rejected — signer subject does not match CSR subject. signer='{Signer}' csr='{Csr}'",
                            signerSubject, parsedCsr.SubjectName);
                        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                            "Renewal signer subject does not match CSR subject.", operation);
                        return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
                    }

                    // The subject match alone does not bound a renewal — SANs are where a TLS
                    // certificate's real identity lives, and nothing was checking them.
                    //
                    // A renewal skips the challenge password precisely because the signer
                    // certificate stands in for it; that makes the signer's own names the whole
                    // authorization. With only the DN compared, the holder of any certificate this
                    // CA issued could renew "itself" while adding DNS:vpn.example.com — or
                    // DNS:* where the profile permits wildcards — and the initial-enrollment
                    // SANRestriction that would have stopped it never runs on this path. A printer
                    // with a device certificate was one renewal away from a certificate for the
                    // CA's own web front end.
                    //
                    // Rule: every name asked for must already be a name the signer holds. Renewal
                    // preserves an identity; it does not extend one. Compared on values so the
                    // certificate parser's "Email:" and the CSR parser's prefix spelling cannot
                    // make two identical names look different. This mirrors the SAN subset check
                    // EstService.SimpleEnrollAsync applies to its mTLS clients.
                    var unheldSan = FirstSanNotHeldBySigner(
                        parsedCsr.SubjectAlternativeNames,
                        CertificateUtil.ParseCertificate(cmsSignerCert).SubjectAlternativeNames);
                    if (unheldSan != null)
                    {
                        _logger.LogWarning(
                            "SCEP renewal rejected — CSR requests SAN '{San}' that the signer certificate does not hold. signer='{Signer}'",
                            unheldSan, signerSubject);
                        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                            "Renewal CSR requests a SAN the signer certificate does not hold.", operation);
                        return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
                    }

                    // The signer's own row, so the new request row is linked to the certificate it
                    // replaces. Nothing recorded that link before: a SCEP renewal produced a
                    // request indistinguishable from a first enrollment, and the certificate it
                    // superseded could only be inferred from the subject. Scoped by the issuer for
                    // the same reason the revocation lookup above is.
                    var renewedRow = await _db.Certificates.AsNoTracking()
                        .Where(c => c.SerialNumber == signerSerial &&
                            (c.IssuerCertificateId == null || issuerScope.Contains(c.IssuerCertificateId.Value)))
                        .FirstOrDefaultAsync();

                    // What else a renewal must be: a certificate on record, an end-entity one that
                    // is not one of the CA's own (an OCSP responder, timestamp or CMP signer, current
                    // or replaced, or the console's Web TLS certificate), issued under the SCEP
                    // configuration's own certificate profile, and not renewed already. Anything
                    // else this CA issued (an ACME server certificate, say) is not a SCEP credential,
                    // and a renewal on its strength would skip the enrollment token and its limits.
                    // Both forms refuse it.
                    var notRenewable = await RenewalRefusalAsync(renewedRow, cmsSignerCert, context);
                    if (notRenewable != null)
                    {
                        _logger.LogWarning("SCEP renewal rejected — signer certificate {Serial}: {Reason}", signerSerial, notRenewable);
                        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp, notRenewable, operation);
                        return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
                    }
                    renewal = new EnrollmentRenewal(renewedRow!.CertificateId, signerSerial);
                }
                else if (renewalRequest)
                {
                    _logger.LogWarning(
                        "SCEP RenewalReq rejected — signer (subject={Subject}) does not chain to CA '{CaSubject}' ({ChainErrors}).",
                        cmsSignerCert.SubjectDN.ToString(), caCert.SubjectDN.ToString(), chainErrors);
                    await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                        "RenewalReq is not signed by a certificate this CA issued.", operation);
                    return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);
                }
                else
                {
                    _logger.LogInformation(
                        "SCEP PKCSReq signer (subject={Subject}) does not chain to CA '{CaSubject}' ({ChainErrors}) — treating as initial enrollment; challenge password required.",
                        cmsSignerCert.SubjectDN.ToString(), caCert.SubjectDN.ToString(), chainErrors);
                }
            }
            catch (Exception ex)
            {
                // Fail closed: any failure to *prove* issuance leaves isRenewal false, so the
                // request must satisfy the challenge password like any initial enrollment.
                isRenewal = false;
                renewal = null;
                _logger.LogWarning(ex, "SCEP signer certificate chain validation failed — treating as initial enrollment.");
            }
        }

        // A RenewalReq that did not prove a renewal (a check above could not be completed, or the
        // certificate it renews has no row here) is refused rather than taken as a first enrollment.
        if (renewalRequest && (!isRenewal || renewal == null))
        {
            await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                "RenewalReq: the certificate it renews could not be established.", operation);
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
        }

        var callerPrincipal = isRenewal && cmsSignerCert != null
            ? $"scep-renewal:{CertificateUtil.FormatSerialNumber(cmsSignerCert.SerialNumber)}"
            : "scep-initial";

        // The transaction row, written by the post-authorization check below and read again once
        // the middle has answered.
        ScepTransactionEntity? txRow = null;

        var submission = BuildSubmission(
            parsedCsr, csrPem, context, transactionId, sourceIp, callerPrincipal, isRenewal, renewal);
        submission = submission with
        {
            AfterAuthorization = authorized =>
            {
                txRow = null;
                return PersistTransactionAsync(
                    authorized, parsedCsr, context, transactionId, sourceIp, row => txRow = row, operation, cmsSignerCert,
                    isRenewal ? renewal : null);
            },
            AfterProfileValidation = async policy =>
            {
                await EnforceKeyAlgorithmAsync(parsedCsr, policy, context, transactionId, sourceIp, operation);
                if (!isRenewal)
                    await RefuseUncollectablePendingAsync(parsedCsr, policy, context, transactionId, sourceIp, operation);
            },
            Audit = record =>
            {
                if (record.Event == EnrollmentAuditEvent.Refused)
                    _refusalAudited = true;
                return WriteScepAuditAsync(record, sourceIp, callerPrincipal, renewalRequest);
            },
        };

        EnrollmentOutcome outcome;
        try
        {
            outcome = await _pipeline.SubmitAsync(submission);
        }
        catch (ScepRefusalException refusal)
        {
            // A check of SCEP's own refused, having already written its audit row: the replay
            // detection or the key-algorithm rule. Each carries the failInfo it has always
            // rendered, which is why it is thrown rather than returned — the middle has no failInfo
            // to carry and must not learn one.
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, refusal.FailInfo);
        }

        switch (outcome)
        {
            case EnrollmentOutcome.Issued issued:
            {
                var issuedCert = CertificateUtil.ParseFromPem(issued.CertificatePem);

                // Update the SCEP transaction row with the issued cert id
                // so GetCertInitial can return it to the legitimate polling client.
                if (txRow != null)
                {
                    var issuedEntity = await _db.Certificates.AsNoTracking().FirstOrDefaultAsync(c =>
                        c.SerialNumber == CertificateUtil.FormatSerialNumber(issuedCert.SerialNumber));
                    txRow.IssuedCertificateId = issuedEntity?.CertificateId;
                    txRow.Status = TransactionIssued;
                    await _db.SaveChangesAsync();
                }

                // The chain the middle walked through the signing profile's issuer links, which is
                // the same walk this method used to make for itself, in the same order.
                var certChain = new List<X509Certificate> { issuedCert };
                foreach (var issuerPem in issued.ChainPem)
                    certChain.Add(CertificateUtil.ParseFromPem(issuerPem));

                return await BuildSuccessResponse(
                    caCert, caKey, transactionId, senderNonce, BuildCertsOnlyPkcs7(certChain), requester,
                    issuedCert, context, sourceIp, operation);
            }

            // The request profile requires an approver. SCEP is the one protocol whose wire format
            // has always been able to say so — pkiStatus PENDING, RFC 8894 §3.2.1.2 — and the one
            // that never did: nothing on this path read RequireApproval, so a CA whose console
            // showed the gate as set issued to SCEP clients with no approver at all. The constant
            // for PENDING has been declared here since the responder was written and was never
            // used once.
            case EnrollmentOutcome.Pending pending:
            {
                if (txRow != null)
                {
                    // The link the poll follows once an approver acts. Written in the same save as
                    // the status and the extended TTL, because a row marked PendingApproval with
                    // no request named on it is a transaction nothing can ever complete.
                    txRow.CertRequestId = pending.RequestId;
                    txRow.Status = TransactionPendingApproval;
                    txRow.ExpiresAt = DateTime.UtcNow.Add(PendingApprovalTransactionTtl);
                    await _db.SaveChangesAsync();
                }
                _logger.LogInformation(
                    "SCEP PKCSReq at CA {CaLabel} awaits approval; answering PENDING (txId={TxId}).",
                    context.Ca?.Label, transactionId);
                return await BuildPendingResponse(caCert, caKey, transactionId, senderNonce);
            }

            // Already audited, by the writer above. The sentence reaches the audit row and the log
            // and never the client: SCEP answers a numeric failInfo and carries no text at all,
            // which is the strongest scrubbing of the five and needs no help to stay that way.
            case EnrollmentOutcome.Refused:
                return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);

            // A configuration fault, not a decision about the request. The middle does not audit
            // one, so the row is written here, and the client is answered badRequest.
            case EnrollmentOutcome.Failed failed:
                _logger.LogWarning("SCEP PKCSReq at CA {CaLabel} failed: {Reason}", context.Ca?.Label, failed.Message);
                await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp, failed.Message, operation);
                return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);

            default:
                throw new InvalidOperationException("Unrecognized enrollment outcome.");
        }
    }

    /// <summary>
    /// Turns a parsed PKCSReq into the normalized submission the shared middle takes: what the CSR
    /// asks for, and which credential is asking.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Static, and separate from <see cref="HandlePkcsReqAsync"/>, because everything a SCEP
    /// request becomes on its way into the middle is decided here and none of it was reachable in
    /// a test while it sat inside a method that also opened a CMS envelope. The three hooks and
    /// the audit writer need the service and are attached by the caller.
    /// </para>
    /// <para>
    /// The credential is the whole of what <paramref name="isRenewal"/> changes. An initial
    /// enrollment carries a challenge password inside the certification request and is not verified
    /// by SCEP itself, so <see cref="EnrollmentCaller.IsVerified"/> is false and the shared
    /// authorization step finds the password in <see cref="EnrollmentRequestMaterial.CsrPem"/> and
    /// consumes it — the same check, on the same CSR, at the same point in the order it has always
    /// run at. A renewal is verified here, by the signer checks above, and carries no password;
    /// it is verified, and the authorization step takes the signature for what it is.
    /// </para>
    /// </remarks>
    /// <param name="parsedCsr">The certification request, already parsed.</param>
    /// <param name="csrPem">The same request as PEM, which is what the request row stores.</param>
    /// <param name="context">The CA and profiles this exchange resolved before dispatching.</param>
    /// <param name="transactionId">The SCEP transaction id, carried into the audit row.</param>
    /// <param name="sourceIp">Caller address.</param>
    /// <param name="callerPrincipal">How the audit row names the caller.</param>
    /// <param name="isRenewal">Whether the PKCSReq was signed by a certificate this CA issued.</param>
    /// <param name="renewal">The certificate that signature names, when it is one this CA has a row for.</param>
    internal static EnrollmentSubmission BuildSubmission(
        CertificateUtil.ParsedCsrInfo parsedCsr,
        string csrPem,
        ResolvedCaContext context,
        string? transactionId,
        string? sourceIp,
        string callerPrincipal,
        bool isRenewal,
        EnrollmentRenewal? renewal)
        => new()
        {
            Protocol = Protocol,
            CaLabel = context.Ca?.Label,
            SourceIp = sourceIp,
            Correlation = transactionId,
            ResolvedContext = context,
            Renewal = renewal,
            Caller = new EnrollmentCaller(
                Principal: callerPrincipal,
                AuthMethod: isRenewal
                    ? EnrollmentAuthMethod.MessageSignature
                    : EnrollmentAuthMethod.SharedSecret,
                IsVerified: isRenewal),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = csrPem,
                Subject = parsedCsr.SubjectName,
                SubjectAlternativeNames = parsedCsr.SubjectAlternativeNames,
                KeyAlgorithm = parsedCsr.KeyAlgorithm,
                KeySize = parsedCsr.KeySize,
                SignatureAlgorithm = parsedCsr.SignatureAlgorithm,
            },
        };

    /// <summary>
    /// Writes the SCEP transaction row, which is also the replay check: the unique index on
    /// (CaId, TransactionId) is what a replayed PKCSReq collides with. A row whose lifetime has
    /// passed is removed first, and so is the finished exchange that issued the certificate a
    /// proven renewal is signed with, so a client may keep one transaction id for one key.
    /// </summary>
    /// <remarks>
    /// Runs from the pipeline's post-authorization hook, which is the place in the order it already
    /// had — after the caller is authorized, before any profile is read — so a caller who fails
    /// both is told about the credential and not about the replay. It settles nothing about the
    /// request and returns what it was given.
    /// </remarks>
    /// <param name="authorized">The request as the middle now holds it.</param>
    /// <param name="parsedCsr">The parsed request, for the subject and the public key hash.</param>
    /// <param name="context">The CA this exchange addresses.</param>
    /// <param name="transactionId">The client's transaction id; no row is written without one.</param>
    /// <param name="sourceIp">Caller address, for the audit row a replay writes.</param>
    /// <param name="captured">Receives the row, so the caller can complete it once the middle answers.</param>
    /// <param name="operation">The message type the audit row of a replay is recorded under.</param>
    /// <param name="requestSigner">
    /// The certificate the PKCSReq or RenewalReq was signed with, whose key the row records: the
    /// key every SUCCESS answer to this transaction is encrypted to, and the one a client signs its
    /// polls with. Without one, the requested key is recorded.
    /// </param>
    /// <param name="renewal">The certificate a proven renewal replaces; null for an initial enrollment.</param>
    private async Task<EnrollmentAuthorizedRequest> PersistTransactionAsync(
        EnrollmentAuthorizedRequest authorized,
        CertificateUtil.ParsedCsrInfo parsedCsr,
        ResolvedCaContext context,
        string? transactionId,
        string? sourceIp,
        Action<ScepTransactionEntity> captured,
        string operation = PkcsReqOperation,
        X509Certificate? requestSigner = null,
        EnrollmentRenewal? renewal = null)
    {
        if (string.IsNullOrEmpty(transactionId))
            return authorized;

        // The key that signed the request, which a poll must prove it holds. The requested key,
        // when it differs, proves it too (HandleGetCertInitialAsync).
        var pubKeyHash = Convert.ToHexString(SHA256.HashData(
            requestSigner?.CertificateStructure.SubjectPublicKeyInfo?.GetDerEncoded()
            ?? parsedCsr.PublicKeyDer ?? Array.Empty<byte>()));
        // A client that derives its transaction id from its key sends the same id when it renews
        // with that key. Two rows with that id no longer guard anything and are removed first: one
        // past its lifetime, which the scheduled sweep has not reached yet, and the finished
        // exchange that issued the very certificate this renewal is signed with. A renewal is
        // proven before this runs, and a certificate renews once, so a replayed RenewalReq is
        // refused there and never reaches this row.
        var caId = context.Ca?.Id;
        var now = DateTime.UtcNow;
        Guid? renewedId = renewal?.RenewedCertificateId;
        var lapsed = await _db.ScepTransactions
            .Where(t => t.CaId == caId && t.TransactionId == transactionId
                && (t.ExpiresAt < now
                    || (renewedId != null && t.Status == TransactionIssued && t.IssuedCertificateId == renewedId)))
            .ToListAsync();
        // Removed in the save that writes the new row, so the id is never left without one.
        _db.ScepTransactions.RemoveRange(lapsed);

        var txRow = new ScepTransactionEntity
        {
            CaId = context.Ca?.Id,
            TransactionId = transactionId,
            Subject = parsedCsr.SubjectName,
            RequesterPublicKeyHash = pubKeyHash,
            Status = TransactionPending,
            ExpiresAt = DateTime.UtcNow.Add(TransactionTtl)
        };
        _db.ScepTransactions.Add(txRow);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateException)
        {
            // Duplicate transaction id → replay. A row another request or the sweep removed first
            // lands here too, and is answered the same way.
            _db.Entry(txRow).State = EntityState.Detached;
            foreach (var row in lapsed)
                _db.Entry(row).State = EntityState.Detached;
            await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp,
                "Duplicate SCEP transaction id (replay).", operation);
            throw new ScepRefusalException(FailInfoBadRequest, "Duplicate SCEP transaction id (replay).");
        }

        captured(txRow);
        return authorized;
    }

    /// <summary>
    /// Holds the CSR's key algorithm to what the certificate profile the request resolved to
    /// permits, refusing with <c>badAlg</c> as SCEP always has.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Kept as SCEP's own check rather than handed to the middle because no other protocol makes
    /// one before issuance, and because <c>badAlg</c> is the only failInfo SCEP renders that a
    /// shared refusal reason could ever reach: every other refusal the middle can produce comes
    /// out as <c>badRequest</c>. Issuance applies the same rule again, against the effective
    /// profile, for every protocol including this one.
    /// </para>
    /// <para>
    /// The list is JSON — <c>["RSA","ECDSA"]</c> — and this check used to split the raw column on
    /// commas. Nothing then matched: a profile left at its default <c>[]</c> produced the single
    /// token <c>[]</c>, which equals no key algorithm, so the check refused every PKCSReq that
    /// reached it with <c>badAlg</c>. No test covered the SCEP enrollment path at all, so it held.
    /// Reading the list as what it is means the rule now refuses what the profile actually forbids
    /// and permits everything else, which is a deliberate change to what a client is answered.
    /// </para>
    /// </remarks>
    /// <param name="parsedCsr">The parsed request, for the key algorithm and the subject.</param>
    /// <param name="policy">What the middle settled: the CA, the profiles, the names.</param>
    /// <param name="context">The CA this exchange addresses, for the audit row.</param>
    /// <param name="transactionId">The client's transaction id, for the audit row.</param>
    /// <param name="sourceIp">Caller address, for the audit row.</param>
    /// <param name="operation">The message type the audit row of a refusal is recorded under.</param>
    private async Task EnforceKeyAlgorithmAsync(
        CertificateUtil.ParsedCsrInfo parsedCsr,
        EnrollmentPolicyContext policy,
        ResolvedCaContext context,
        string? transactionId,
        string? sourceIp,
        string operation = PkcsReqOperation)
    {
        var allowed = await _db.CertProfiles.AsNoTracking()
            .Where(p => p.Id == policy.CertProfileId)
            .Select(p => p.AllowedKeyAlgorithms)
            .FirstOrDefaultAsync();
        if (KeyAlgorithmPermitted(allowed, parsedCsr.KeyAlgorithm))
            return;

        var message = $"CSR key algorithm '{parsedCsr.KeyAlgorithm}' not permitted by certificate profile.";
        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp, message, operation);
        throw new ScepRefusalException(FailInfoBadAlg, message);
    }

    /// <summary>
    /// Refuses, with <c>badAlg</c>, a first enrollment that would await approval when the key it
    /// asks a certificate for cannot receive an encrypted answer (<see cref="ScepResponseEnvelope.CanReceive(SubjectPublicKeyInfo)"/>).
    /// </summary>
    /// <remarks>
    /// A client may sign its PKCSReq with an RSA key and ask for a certificate for an Ed25519 or
    /// ML-DSA key. Issued at once, the answer goes to the RSA certificate. Awaiting approval, it can
    /// be collected only by a poll signed with the requested key, which the transaction records and
    /// which cannot receive the answer: the poll would be refused for ever and the approved
    /// certificate never delivered. Such a request is refused here, before the request row exists
    /// and before an approver is asked. Whether it will await approval is what the shared middle
    /// settled from the effective request profile (<see cref="EnrollmentPolicyContext.RequireApproval"/>).
    /// A renewal is not refused here: its poll may be
    /// signed with the certificate it renews, which signed the request and passed the same check.
    /// </remarks>
    /// <param name="parsedCsr">The parsed request, for its key and subject.</param>
    /// <param name="policy">What the middle settled, for whether the request will await approval.</param>
    /// <param name="context">The CA this exchange addresses, for the audit row.</param>
    /// <param name="transactionId">The client's transaction id, for the audit row.</param>
    /// <param name="sourceIp">Caller address, for the audit row.</param>
    /// <param name="operation">The message type the audit row of a refusal is recorded under.</param>
    private async Task RefuseUncollectablePendingAsync(
        CertificateUtil.ParsedCsrInfo parsedCsr,
        EnrollmentPolicyContext policy,
        ResolvedCaContext context,
        string? transactionId,
        string? sourceIp,
        string operation)
    {
        if (!policy.RequireApproval)
            return;
        var requestedKey = parsedCsr.PublicKeyDer is { Length: > 0 } der ? SubjectPublicKeyInfo.GetInstance(der) : null;
        if (ScepResponseEnvelope.CanReceive(requestedKey))
            return;

        var described = requestedKey != null
            ? ScepResponseEnvelope.DescribeKey(requestedKey, parsedCsr.KeyAlgorithm)
            : "a key that cannot be read";
        var message = $"The request would await approval, and its certificate could then be collected only by a poll signed with "
            + $"the requested key, {described}, which cannot receive the encrypted answer SCEP requires; request a certificate for "
            + $"{ScepResponseEnvelope.WhatCanReceive}, or enroll this key over EST (badAlg).";
        await LogPkcsReqRejectedAsync(parsedCsr.SubjectName, context, transactionId, sourceIp, message, operation);
        throw new ScepRefusalException(FailInfoBadAlg, message);
    }

    /// <summary>
    /// Whether a certificate profile's allowed-key-algorithm list permits an algorithm. An empty
    /// or absent list permits everything, which is what an unconstrained profile means.
    /// </summary>
    /// <remarks>
    /// The column holds a JSON array. A value that is not JSON is read as a comma-separated list
    /// instead, so a profile edited by hand into <c>RSA,ECDSA</c> is understood rather than
    /// silently refusing every request — which is what the comma-only reading did to every profile
    /// the application itself writes.
    /// </remarks>
    /// <param name="allowedKeyAlgorithms">The profile's list, as stored.</param>
    /// <param name="keyAlgorithm">The CSR's key algorithm.</param>
    internal static bool KeyAlgorithmPermitted(string? allowedKeyAlgorithms, string? keyAlgorithm)
    {
        if (string.IsNullOrWhiteSpace(allowedKeyAlgorithms))
            return true;

        string[] allowed;
        var trimmed = allowedKeyAlgorithms.Trim();
        if (trimmed.StartsWith('['))
        {
            try
            {
                allowed = JsonSerializer.Deserialize<string[]>(trimmed) ?? [];
            }
            catch (JsonException)
            {
                return true;
            }
        }
        else
        {
            allowed = trimmed.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        }

        if (allowed.Length == 0)
            return true;
        return allowed.Any(a => string.Equals(a, keyAlgorithm, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Writes the shared audit fields the pipeline supplies as a SCEP row, in SCEP's own message
    /// types.
    /// </summary>
    /// <param name="record">The shared fields; see <see cref="EnrollmentAuditRecord"/>.</param>
    /// <param name="sourceIp">Caller address.</param>
    /// <param name="callerPrincipal">How the row names the caller.</param>
    /// <param name="renewalRequest">True for a RenewalReq, recorded as <c>RenewalReq</c> and <c>RenewalReqPending</c>.</param>
    private Task WriteScepAuditAsync(EnrollmentAuditRecord record, string? sourceIp, string callerPrincipal, bool renewalRequest = false)
        => record.Event switch
        {
            EnrollmentAuditEvent.Issued => _protocolAudit.LogScepAsync(
                renewalRequest ? RenewalReqOperation : PkcsReqOperation, record.Subject, record.SerialNumber,
                record.KeyAlgorithm, record.KeySize, record.CaLabel, record.Correlation, sourceIp,
                certificateAuthorityId: record.CaId, spaceId: record.SpaceId,
                callerPrincipal: callerPrincipal),

            // Not a failure: the client is answered PENDING and may come back for it. Recorded
            // under its own message type so the SCEP tab tells a request awaiting an approver from
            // one that was issued and from one that was refused.
            EnrollmentAuditEvent.Pending => _protocolAudit.LogScepAsync(
                renewalRequest ? RenewalReqPendingOperation : PkcsReqPendingOperation, record.Subject, null,
                record.KeyAlgorithm, record.KeySize, record.CaLabel, record.Correlation, sourceIp,
                certificateAuthorityId: record.CaId, spaceId: record.SpaceId,
                callerPrincipal: callerPrincipal),

            _ => _protocolAudit.LogScepAsync(
                renewalRequest ? RenewalReqOperation : PkcsReqOperation, record.Subject, null,
                record.KeyAlgorithm, record.KeySize, record.CaLabel, record.Correlation, sourceIp,
                success: false, errorMessage: record.Message ?? "Enrollment refused.",
                certificateAuthorityId: record.CaId, spaceId: record.SpaceId,
                callerPrincipal: callerPrincipal),
        };

    /// <summary>
    /// A refusal one of SCEP's own checks made, carrying the failInfo that check has always
    /// rendered. Thrown rather than returned because the pipeline's hooks refuse by throwing, and
    /// caught immediately around the pipeline call.
    /// </summary>
    private sealed class ScepRefusalException : Exception
    {
        /// <summary>Constructs a refusal carrying a SCEP failInfo code.</summary>
        /// <param name="failInfo">The failInfo value, per RFC 8894 §3.2.1.4.</param>
        /// <param name="message">The sentence, for the log; it never reaches the client.</param>
        public ScepRefusalException(string failInfo, string message) : base(message)
        {
            FailInfo = failInfo;
        }

        /// <summary>The failInfo the response carries.</summary>
        public string FailInfo { get; }
    }

    /// <summary>
    /// Resolves the CA a SCEP request addresses and refuses it when SCEP cannot run there.
    /// A CA whose key is not RSA normally has SCEP switched off, because enabling it is refused, so
    /// the configuration does not resolve and the client would get only the generic failure. For
    /// such a CA the lasting reason is given instead (no audit row: the protocol is off, and the
    /// request is anonymous). Every other unresolved case is rethrown as it was.
    /// </summary>
    /// <param name="caLabel">The CA label from the route, or null for the default CA.</param>
    /// <param name="operation">The SCEP operation, as the audit row records it.</param>
    /// <param name="sourceIp">Caller address, for the audit row.</param>
    /// <exception cref="ProtocolIncompatibleException">SCEP cannot run on this CA.</exception>
    /// <param name="anyState">Whether a CA out of service still resolves: for GetCACert and GetCACaps, and for PKIOperation, which answers CertPoll there and refuses what would issue.</param>
    /// <param name="quietOutOfService">
    /// For GetCACert and GetCACaps: a CA out of service that SCEP is off on, or cannot run on, is
    /// refused as an unknown label is, with no reason, so these anonymous reads say no more about
    /// such a CA than they did before they answered for it.
    /// </param>
    /// <exception cref="InvalidOperationException">The CA is unknown, or SCEP is off or not configured on it.</exception>
    private async Task<ResolvedCaContext> ResolveForScepAsync(string? caLabel, string operation, string? sourceIp,
        bool anyState = false, bool quietOutOfService = false)
    {
        ResolvedCaContext context;
        try
        {
            context = anyState
                ? await _caResolver.ResolveInAnyStateAsync(caLabel, "SCEP")
                : await _caResolver.ResolveAsync(caLabel, "SCEP");
        }
        catch (InvalidOperationException)
        {
            var addressed = anyState ? await _caResolver.ResolveCaEntityInAnyStateAsync(caLabel) : await _caResolver.ResolveCaEntityAsync(caLabel);
            if (addressed != null && !addressed.IsSshCa
                && !(quietOutOfService && await _caResolver.IsOutOfServiceAsync(addressed)))
                await EnsureScepCanRunAsync(addressed, operation, sourceIp, audit: false);
            throw;
        }

        if (quietOutOfService && context.Ca != null && await _caResolver.IsOutOfServiceAsync(context.Ca))
        {
            if (await ScepRefusalAdvisoryAsync(context.Ca) is { } advisory)
            {
                _logger.LogWarning("SCEP {Operation} at CA {CaLabel}, which is out of service, refused: {Reason}",
                    operation, context.Ca.Label, advisory.Message);
                throw new InvalidOperationException($"SCEP cannot run on CA '{context.Ca.Name}'.");
            }
            return context;
        }

        await EnsureScepCanRunAsync(context.Ca, operation, sourceIp, audit: true);
        return context;
    }

    /// <summary>
    /// Why SCEP cannot run on <paramref name="ca"/>, as <see cref="ProtocolCompatibility"/> judges
    /// it from the CA's certificate, or null when it can (or the CA has no certificate yet).
    /// </summary>
    /// <param name="ca">The CA the exchange addresses.</param>
    private async Task<ProtocolAdvisory?> ScepRefusalAdvisoryAsync(CertificateAuthorityEntity? ca)
    {
        if (ca?.CertificateId == null)
            return null;
        var certificate = await _db.Certificates.AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == ca.CertificateId);
        return ProtocolCompatibility.Advisories(Protocol, ProtocolCompatibility.KeyAlgorithmOf(certificate)).FirstOrDefault();
    }

    /// <summary>
    /// Refuses the exchange when SCEP cannot run on the addressed CA at all, as
    /// <see cref="ProtocolCompatibility"/> judges it from the CA's certificate: today, a key that is
    /// not RSA, which no SCEP client can envelope a request to. Writes an unsuccessful audit row
    /// carrying the reason first. Checked on every request because a configuration enabled before
    /// enabling was refused still resolves; the row itself is left as it is.
    /// </summary>
    /// <param name="ca">The CA the exchange addresses.</param>
    /// <param name="operation">The SCEP operation, as the audit row records it.</param>
    /// <param name="sourceIp">Caller address, for the audit row.</param>
    /// <param name="audit">False where SCEP is switched off on the CA: the refusal is then only logged.</param>
    /// <exception cref="ProtocolIncompatibleException">SCEP cannot run on this CA.</exception>
    private async Task EnsureScepCanRunAsync(CertificateAuthorityEntity? ca, string operation, string? sourceIp, bool audit)
    {
        if (await ScepRefusalAdvisoryAsync(ca) is not { } advisory || ca == null)
            return;

        _logger.LogWarning("SCEP {Operation} at CA {CaLabel} refused: {Reason}", operation, ca.Label, advisory.Message);
        if (audit)
            await _protocolAudit.LogScepAsync(operation, subjectDN: null, certSerial: null,
                keyAlgorithm: null, keySize: null, caLabel: ca.Label, transactionId: null, sourceIp: sourceIp,
                success: false, errorMessage: advisory.Message,
                certificateAuthorityId: ca.Id, spaceId: ca.SpaceId);
        throw new ProtocolIncompatibleException(advisory);
    }

    /// <summary>Audit operation recorded for a GetCACert refused because SCEP cannot run on the CA.</summary>
    private const string GetCaCertOperation = "GetCACert";

    /// <summary>Audit operation recorded for a GetCACaps refused because SCEP cannot run on the CA.</summary>
    private const string GetCaCapsOperation = "GetCACaps";

    /// <summary>
    /// Audit operation recorded for a PKIOperation refused before its message is read, because SCEP
    /// cannot run on the CA.
    /// </summary>
    private const string PkiOperationOperation = "PKIOperation";

    /// <summary>Audit message type recorded for a poll whose answer could not be delivered.</summary>
    private const string GetCertInitialOperation = "GetCertInitial";

    /// <summary>Audit message type recorded for a PKCSReq that was issued or refused.</summary>
    private const string PkcsReqOperation = "PKCSReq";

    /// <summary>Audit message type recorded for a PKCSReq an approver now owns.</summary>
    private const string PkcsReqPendingOperation = "PKCSReqPending";

    /// <summary>Audit message type recorded for a RenewalReq that was issued or refused.</summary>
    private const string RenewalReqOperation = "RenewalReq";

    /// <summary>Audit message type recorded for a RenewalReq an approver now owns.</summary>
    private const string RenewalReqPendingOperation = "RenewalReqPending";

    /// <summary>Transaction status while the request is in flight.</summary>
    private const string TransactionPending = "Pending";

    /// <summary>Transaction status once the certificate exists and the client may collect it.</summary>
    private const string TransactionIssued = "Issued";

    /// <summary>
    /// Transaction status while an approver owns the request row, so <c>GetCertInitial</c> answers
    /// PENDING rather than badCertId.
    /// </summary>
    private const string TransactionPendingApproval = "PendingApproval";

    /// <summary>How long a transaction row is kept for a client that will poll within the exchange.</summary>
    private static readonly TimeSpan TransactionTtl = TimeSpan.FromMinutes(10);

    /// <summary>
    /// How long a transaction row is kept once an approver owns the request. Ten minutes is a
    /// client's retry window; an approval is a person's, and a row swept before they act would
    /// turn a PENDING answer into badCertId with nothing having gone wrong.
    /// </summary>
    private static readonly TimeSpan PendingApprovalTransactionTtl = TimeSpan.FromDays(7);

    /// <summary>
    /// Handles GetCertInitial (RFC 8894 §4.5) by looking up the
    /// stored SCEP transaction row, verifying the polling client's CMS signer public key
    /// hash matches the original requester's hash, and returning the associated cert.
    /// No match → <c>FailInfoBadCertId</c> (no more "most recent cert" leak across spaces).
    /// Collection is repeatable: until the transaction expires, every poll from the client that made
    /// the request is answered with the same certificate, encrypted to the certificate that signed
    /// that poll, so a client whose SUCCESS answer was lost asks again and gets it; nothing is issued
    /// again. The client is the holder of the key that signed the request (recorded on the
    /// transaction), of the requested key, or, after a renewal, of the certificate renewed.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is a poll and a collection in one message, and it is not the shared middle. The design
    /// carried a <c>PollAsync</c> on the pipeline and it was dropped while migrating Windows
    /// autoenrollment; SCEP is the second poller and confirms the drop rather than reversing it.
    /// The two are keyed on different things — a request row identifier there, a CA and a
    /// transaction id here — and prove ownership differently: autoenrollment checks the account
    /// that submitted the row, and SCEP checks that the polling client holds the key that signed
    /// the original PKCSReq, because a SCEP client has no account. What is left over once both are
    /// removed is "has this row been issued yet", which is a database read and not a middle.
    /// </para>
    /// <para>
    /// A request an approver owns is followed through <see cref="ScepTransactionEntity.CertRequestId"/>,
    /// written when the PKCSReq was answered PENDING: still waiting is PENDING again, approved and
    /// issued is the certificate rendered exactly as an immediate enrollment renders it, and
    /// rejected or cancelled is the failInfo a refused PKCSReq already carries. The ownership proof
    /// runs before any of that is read, so the approval state is only ever disclosed to the client
    /// that made the request.
    /// </para>
    /// <para>
    /// After a renewal (a RenewalReq, or a PKCSReq signed by the certificate it replaces) the poll
    /// is signed with the key of the certificate renewed, as the renewal was, or with the new
    /// request's key: either proves the poller is the client (<see cref="SignedByRequestedKeyAsync"/>,
    /// <see cref="SignedByRenewedCertificateKeyAsync"/>, which also covers a transaction recorded
    /// with the requested key). Once the certificate renewed is revoked or on hold, nothing is handed
    /// out for the renewal (<c>badRequest</c>).
    /// </para>
    /// </remarks>
    /// <param name="caCert">The CA certificate the response is signed under.</param>
    /// <param name="caKey">The key the signer holds for it.</param>
    /// <param name="transactionId">The transaction id the client is asking after.</param>
    /// <param name="senderNonce">The client's nonce, echoed as the recipient nonce.</param>
    /// <param name="context">The CA and profiles this exchange addresses.</param>
    /// <param name="cmsSignerCert">The certificate that signed the poll, when the CMS carried one.</param>
    /// <param name="requester">The certificate that signed the poll, which the SUCCESS answer is encrypted to, and the poll.</param>
    /// <param name="sourceIp">Caller address, for the audit row of an answer that could not be delivered.</param>
    private async Task<byte[]> HandleGetCertInitialAsync(
        X509Certificate caCert,
        ScepSignerKey caKey,
        string? transactionId,
        byte[]? senderNonce,
        ResolvedCaContext context,
        X509Certificate? cmsSignerCert,
        ScepRequester requester,
        string? sourceIp)
    {
        if (string.IsNullOrEmpty(transactionId))
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);

        var tx = await _db.ScepTransactions
            .AsNoTracking()
            .FirstOrDefaultAsync(t => t.CaId == context.Ca!.Id && t.TransactionId == transactionId);

        // A request an approver owns is answered PENDING again, not badCertId: nothing has gone
        // wrong and the client is right to keep asking. This branch exists only because the
        // PKCSReq path now reads the approval gate at all; before that no transaction row could
        // ever be in this state.
        var underApproval = tx != null
            && tx.Status == TransactionPendingApproval
            && tx.IssuedCertificateId == null
            && tx.ExpiresAt >= DateTime.UtcNow;

        if (tx == null || (tx.IssuedCertificateId == null && !underApproval))
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);

        if (tx.ExpiresAt < DateTime.UtcNow)
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);

        // Verify the polling client's CMS signer public key matches
        // the one recorded at PKCSReq time. Prevents a random caller with a captured
        // transactionId from collecting someone else's cert.
        if (cmsSignerCert != null)
        {
            var signerPubKeyDer = cmsSignerCert.CertificateStructure
                .SubjectPublicKeyInfo?.GetDerEncoded();
            if (signerPubKeyDer != null)
            {
                var signerHash = Convert.ToHexString(SHA256.HashData(signerPubKeyDer));
                if (!string.Equals(signerHash, tx.RequesterPublicKeyHash, StringComparison.OrdinalIgnoreCase)
                    && !await SignedByRequestedKeyAsync(tx, signerHash)
                    && !await SignedByRenewedCertificateKeyAsync(tx, signerHash))
                {
                    _logger.LogWarning(
                        "SCEP GetCertInitial rejected — CMS signer key hash does not match stored requester hash (txId={TxId}).",
                        transactionId);
                    return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);
                }
            }
        }

        // A renewal of a certificate revoked or put on hold since it was requested is not handed
        // out: the key that asked for it may be the reason the certificate was revoked.
        if (await RenewedCertificateOfAsync(tx) is { Revoked: true })
        {
            _logger.LogWarning(
                "SCEP GetCertInitial refused — the certificate the request renews is revoked or on hold (txId={TxId}).", transactionId);
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);
        }

        // Proven to be the client that made the request. What the approver has since done with the
        // request row is the whole of what is left to answer, and it is only asked after the proof
        // above: a caller who guessed the transaction id learns nothing about its state.
        var certificateId = tx.IssuedCertificateId;
        if (underApproval)
        {
            var (state, approvedCertificateId) = await ResolveApprovalAsync(tx, transactionId);
            switch (state)
            {
                // Nobody has acted yet: PENDING again, which is what the client is asking for.
                case ApprovalPollState.StillPending:
                    return await BuildPendingResponse(caCert, caKey, transactionId, senderNonce);

                // An operator refused it. badRequest is the failInfo a refused PKCSReq already
                // renders, so a refusal reads the same whether it arrived at submission or later.
                case ApprovalPollState.Refused:
                    return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadRequest);

                // Approved and issued — fall through to the rendering every successful poll uses.
                case ApprovalPollState.Issued:
                    certificateId = approvedCertificateId;
                    break;

                // The link is missing or the row it named is gone: nothing to collect and nothing
                // to wait for, which is what badCertId says.
                default:
                    return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);
            }
        }

        var recentCertEntity = await _db.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == certificateId!.Value);
        if (recentCertEntity == null)
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadCertId);

        var signingProfileId = context.SigningProfileId;

        // Build success response with the certificate
        var issuedCert = CertificateUtil.ParseFromPem(recentCertEntity.Pem);
        var certChain = new List<X509Certificate> { issuedCert };

        // Walk issuer chain
        var signingProfile = await _db.SigningProfiles.FindAsync(signingProfileId);
        if (signingProfile?.IssuerId != null)
        {
            var visited = new HashSet<Guid>();
            var issuerId = signingProfile.IssuerId;
            while (issuerId.HasValue && visited.Add(issuerId.Value))
            {
                var issuerEntity = await _db.Certificates
                    .Include(c => c.SigningProfile)
                    .FirstOrDefaultAsync(c => c.CertificateId == issuerId.Value);
                if (issuerEntity == null) break;
                certChain.Add(CertificateUtil.ParseFromPem(issuerEntity.Pem));
                issuerId = issuerEntity.SigningProfile?.IssuerId;
            }
        }

        var pkcs7Bytes = BuildCertsOnlyPkcs7(certChain);
        return await BuildSuccessResponse(caCert, caKey, transactionId, senderNonce, pkcs7Bytes, requester,
            issuedCert, context, sourceIp, GetCertInitialOperation);
    }

    /// <summary>
    /// Whether <paramref name="signerHash"/> is the key the transaction's request asked to have
    /// certified: the key of the certification request on the request row the transaction names
    /// (an approver owned it) or that issued its certificate. The transaction records the key that signed the
    /// request; when the request was signed with another key (a transport key, or the certificate a
    /// renewal replaces), a poll signed with the requested key proves the poller is the client too.
    /// </summary>
    /// <param name="tx">The transaction being polled.</param>
    /// <param name="signerHash">The SHA-256 of the poll signer's SubjectPublicKeyInfo, hex.</param>
    private async Task<bool> SignedByRequestedKeyAsync(ScepTransactionEntity tx, string signerHash)
    {
        string? csr = null;
        if (tx.CertRequestId is Guid requestId)
            csr = await _db.CertificateRequests.AsNoTracking()
                .Where(r => r.Id == requestId).Select(r => r.CSR).FirstOrDefaultAsync();
        else if (tx.IssuedCertificateId is Guid issuedId)
            csr = await _db.CertificateRequests.AsNoTracking()
                .Where(r => r.IssuedCertificateId == issuedId).Select(r => r.CSR).FirstOrDefaultAsync();
        if (string.IsNullOrEmpty(csr))
            return false;

        byte[]? requestedKey;
        try { requestedKey = CertificateUtil.ParseCsr(csr).PublicKeyDer; }
        catch (Exception) { return false; }
        return requestedKey != null
            && string.Equals(Convert.ToHexString(SHA256.HashData(requestedKey)), signerHash, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Whether <paramref name="signerHash"/> is the key of the certificate the transaction's request
    /// renews. A renewal is signed with the key of the certificate it replaces (RFC 8894 §2.3), and
    /// so is a poll after it, while the transaction records the key of the new request, which may be
    /// a new key: the key that authenticated the renewal proves the poller is its client as well.
    /// </summary>
    /// <param name="tx">The transaction being polled.</param>
    /// <param name="signerHash">The SHA-256 of the poll signer's SubjectPublicKeyInfo, hex.</param>
    private async Task<bool> SignedByRenewedCertificateKeyAsync(ScepTransactionEntity tx, string signerHash)
    {
        var renewed = await RenewedCertificateOfAsync(tx);
        if (renewed == null || string.IsNullOrEmpty(renewed.Pem))
            return false;
        var renewedKey = CertificateUtil.ParseFromPem(renewed.Pem).CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded();
        return string.Equals(Convert.ToHexString(SHA256.HashData(renewedKey)), signerHash, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The certificate the transaction's request renews, read now, or null when the request is
    /// not a renewal: the request is the one the transaction names (an approver owned it), or the
    /// one that issued the transaction's certificate.
    /// </summary>
    private async Task<CertificateEntity?> RenewedCertificateOfAsync(ScepTransactionEntity tx)
    {
        var requestId = tx.CertRequestId;
        if (requestId == null && tx.IssuedCertificateId is Guid issuedId)
            requestId = await _db.CertificateRequests.AsNoTracking()
                .Where(r => r.IssuedCertificateId == issuedId)
                .Select(r => (Guid?)r.Id)
                .FirstOrDefaultAsync();
        if (requestId == null)
            return null;
        var renewedId = await _db.CertificateRequests.AsNoTracking()
            .Where(r => r.Id == requestId)
            .Select(r => r.RenewalOfCertificateId)
            .FirstOrDefaultAsync();
        return renewedId == null
            ? null
            : await _db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == renewedId.Value);
    }

    /// <summary>What a poll found had become of the request an approver owns.</summary>
    private enum ApprovalPollState
    {
        /// <summary>The request row is still waiting for an approver, or approved but not yet issued.</summary>
        StillPending,

        /// <summary>The request was issued; the certificate is named alongside this state.</summary>
        Issued,

        /// <summary>An operator rejected or cancelled the request.</summary>
        Refused,

        /// <summary>
        /// Nothing can be resolved: the transaction names no request row, or names one the database
        /// no longer has.
        /// </summary>
        Unresolvable,
    }

    /// <summary>
    /// Follows a pending transaction's <see cref="ScepTransactionEntity.CertRequestId"/> to what the
    /// approver did with it, and completes the transaction row when a certificate exists.
    /// </summary>
    /// <remarks>
    /// The completion is the same bookkeeping an immediate enrollment does in
    /// <c>HandlePkcsReqAsync</c> — the issued certificate recorded on the transaction and the status
    /// moved to <c>Issued</c> — so a second poll is answered by the ordinary collection path and
    /// returns the same certificate rather than re-resolving the approval. A rejection leaves the
    /// row as it is: every further poll then reads the refusal the same way, until the row reaches
    /// its TTL and the sweep removes it.
    /// </remarks>
    /// <param name="tx">The transaction row, as read for the poll.</param>
    /// <param name="transactionId">The transaction id, for the log.</param>
    /// <returns>The state, and the issued certificate's id when there is one.</returns>
    private async Task<(ApprovalPollState State, Guid? CertificateId)> ResolveApprovalAsync(
        ScepTransactionEntity tx, string transactionId)
    {
        if (tx.CertRequestId == null)
        {
            // A row written before this link existed. It can never be completed, and saying so is
            // better than answering PENDING to a client that would poll until its TTL for nothing.
            _logger.LogWarning(
                "SCEP GetCertInitial cannot complete transaction {TxId}: it names no request row.",
                transactionId);
            return (ApprovalPollState.Unresolvable, null);
        }

        var request = await _db.CertificateRequests
            .AsNoTracking()
            .FirstOrDefaultAsync(r => r.Id == tx.CertRequestId.Value);
        if (request == null)
            return (ApprovalPollState.Unresolvable, null);

        if (request.IssuedCertificateId != null)
        {
            var completed = await _db.ScepTransactions.FirstOrDefaultAsync(t => t.Id == tx.Id);
            if (completed != null)
            {
                completed.IssuedCertificateId = request.IssuedCertificateId;
                completed.Status = TransactionIssued;
                await _db.SaveChangesAsync();
            }
            _logger.LogInformation(
                "SCEP GetCertInitial collected the approved certificate for transaction {TxId}.",
                transactionId);
            return (ApprovalPollState.Issued, request.IssuedCertificateId);
        }

        return request.Status switch
        {
            RequestRejectedStatus or RequestCancelledStatus => (ApprovalPollState.Refused, null),
            _ => (ApprovalPollState.StillPending, null),
        };
    }

    /// <summary>Request-row status an operator's refusal writes.</summary>
    private const string RequestRejectedStatus = "Rejected";

    /// <summary>Request-row status an operator's withdrawal writes.</summary>
    private const string RequestCancelledStatus = "Cancelled";

    /// <summary>
    /// The certificate and key of the CA this exchange addresses, or null when its certificate is
    /// not stored or the signer does not hold its key. No other CA's key stands in: a client that
    /// trusts the addressed CA would be answered, and its request opened, by a CA it did not ask.
    /// </summary>
    private async Task<(X509Certificate cert, ScepSignerKey key)?> ResolveSignerForCaAsync(ResolvedCaContext context)
    {
        if (context.Ca != null)
        {
            var certEntity = await _db.Certificates.FindAsync(context.Ca.CertificateId);
            if (certEntity != null)
            {
                var caCert = CertificateUtil.ParseFromPem(certEntity.Pem);
                var key = new ScepSignerKey(
                    new KeyRef(certEntity.CertificateId),
                    SigningContext.ForCa(SignerCaller, SigningPurpose.Scep, context.Ca.Id, context.Ca.SpaceId));
                var held = await _signer.ListKeysAsync(key.Context);
                if (Helpers.X509SignerKeys.Holds(held, key.Key.CertificateId))
                    return (caCert, key);
            }
        }

        return null;
    }

    /// <summary>
    /// Records a SCEP PKCSReq rejection on the protocol audit tab. SCEP previously logged
    /// only successful enrollments, so rejected requests (bad challenge, bad algorithm,
    /// profile violation, replay, renewal-binding mismatch) never appeared on the SCEP tab. A
    /// RenewalReq's rejection is recorded under <c>RenewalReq</c> (<paramref name="operation"/>).
    /// </summary>
    private Task LogPkcsReqRejectedAsync(string? subject, ResolvedCaContext context,
        string? transactionId, string? sourceIp, string reason, string operation = PkcsReqOperation)
        => _protocolAudit.LogScepAsync(operation, subject, certSerial: null,
            keyAlgorithm: null, keySize: null, caLabel: context.Ca?.Label,
            transactionId: transactionId, sourceIp: sourceIp,
            success: false, errorMessage: reason,
            certificateAuthorityId: context.Ca?.Id, spaceId: context.Ca?.SpaceId);

    /// <summary>Whether the enrollment pipeline wrote this request's refusal row. The service is scoped to one request.</summary>
    private bool _refusalAudited;

    /// <summary>
    /// Records a PKIOperation the responder could not read or authenticate (the CMS envelope, its
    /// signature, the nonce, the message type, the enveloped request) on the SCEP audit tab. Those
    /// were answered with a failInfo and recorded nowhere. An audit failure is logged and does not
    /// change the answer.
    /// </summary>
    /// <param name="context">The CA the request addressed.</param>
    /// <param name="transactionId">The SCEP transactionID, when it could be read.</param>
    /// <param name="sourceIp">Caller address.</param>
    /// <param name="reason">What was wrong, with the failInfo the client received.</param>
    private async Task LogPkiOperationRejectedAsync(ResolvedCaContext context, string? transactionId,
        string? sourceIp, string reason)
    {
        try
        {
            await _protocolAudit.LogScepAsync(PkiOperationOperation, subjectDN: null, certSerial: null,
                keyAlgorithm: null, keySize: null, caLabel: context.Ca?.Label,
                transactionId: transactionId, sourceIp: sourceIp,
                success: false, errorMessage: reason,
                certificateAuthorityId: context.Ca?.Id, spaceId: context.Ca?.SpaceId);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "SCEP rejection audit failed for CA {CaLabel}", context.Ca?.Label);
        }
    }

    /// <summary>
    /// Builds a signed CertRep carrying SUCCESS and the certs-only PKCS#7 as its pkcsPKIEnvelope:
    /// an EnvelopedData encrypted to the certificate the request was signed with (RFC 8894 §3.3.2),
    /// as <see cref="ScepResponseEnvelope.Seal"/> makes it, with the content encryption chosen from
    /// the request (<see cref="ScepResponseEnvelope.ContentEncryptionFor"/>). Never in the clear.
    /// The certificate exists by now, so an envelope that cannot be made is not a refusal: it is
    /// audited as issued and not delivered, and answered with failInfo badAlg under the client's own
    /// transaction id and nonce.
    /// </summary>
    /// <param name="caCert">The CA certificate the response is signed under.</param>
    /// <param name="caKey">The key the signer holds for it.</param>
    /// <param name="transactionId">The client's transaction id, echoed back.</param>
    /// <param name="senderNonce">The client's nonce, echoed as the recipient nonce.</param>
    /// <param name="certsPkcs7Content">The certs-only PKCS#7: the certificate and its issuers.</param>
    /// <param name="requester">Who the envelope is encrypted to, and the request it answers.</param>
    /// <param name="issuedCert">The certificate the answer carries, for the audit row.</param>
    /// <param name="context">The CA this exchange addresses, for the audit row.</param>
    /// <param name="sourceIp">Caller address, for the audit row.</param>
    /// <param name="operation">The message type the audit row is recorded under.</param>
    private async Task<byte[]> BuildSuccessResponse(
        X509Certificate caCert,
        ScepSignerKey caKey,
        string? transactionId,
        byte[]? senderNonce,
        byte[] certsPkcs7Content,
        ScepRequester requester,
        X509Certificate issuedCert,
        ResolvedCaContext context,
        string? sourceIp,
        string operation)
    {
        byte[] envelope;
        try
        {
            envelope = SealAnswer(certsPkcs7Content, requester.Certificate,
                ScepResponseEnvelope.ContentEncryptionFor(SignedContentOf(requester.Request)));
        }
        catch (Exception ex)
        {
            var serial = CertificateUtil.FormatSerialNumber(issuedCert.SerialNumber);
            _logger.LogError(ex, "SCEP {Operation} at CA {CaLabel}: certificate {Serial} is issued but the answer could not be encrypted (txId={TxId}).",
                operation, context.Ca?.Label, serial, transactionId);
            try
            {
                await _protocolAudit.LogScepAsync(operation, issuedCert.SubjectDN.ToString(), serial,
                    keyAlgorithm: null, keySize: null, caLabel: context.Ca?.Label,
                    transactionId: transactionId, sourceIp: sourceIp,
                    success: false,
                    errorMessage: $"Certificate {serial} is issued but was not delivered: the answer could not be encrypted to "
                        + $"{ScepResponseEnvelope.DescribeKey(requester.Certificate)} that signed the request (badAlg).",
                    certificateAuthorityId: context.Ca?.Id, spaceId: context.Ca?.SpaceId);
            }
            catch (Exception auditEx)
            {
                _logger.LogWarning(auditEx, "SCEP delivery-failure audit failed for CA {CaLabel}", context.Ca?.Label);
            }
            return await BuildFailureResponse(caCert, caKey, transactionId, senderNonce, FailInfoBadAlg);
        }
        return await BuildScepResponse(caCert, caKey, transactionId, senderNonce,
            PkiStatusSuccess, null, envelope);
    }

    /// <summary>
    /// The requester an answer is encrypted to: the certificate its request was signed with (the
    /// self-signed one of a first enrollment, the existing certificate of a renewal or a poll), and
    /// the request, whose own envelope chooses the content encryption once an answer is built.
    /// </summary>
    private sealed record ScepRequester(X509Certificate Certificate, CmsSignedData Request);

    /// <summary>The encapsulated content of a request, or null when it carries none.</summary>
    private static byte[]? SignedContentOf(CmsSignedData signedData)
    {
        if (signedData.SignedContent is not CmsProcessableByteArray content)
            return null;
        using var ms = new MemoryStream();
        content.GetInputStream().CopyTo(ms);
        return ms.ToArray();
    }

    /// <summary>
    /// Builds a signed CertRep carrying PENDING: the request exists and an approver owns it, and
    /// the client should ask after it with <c>GetCertInitial</c> (RFC 8894 §3.2.1.2).
    /// </summary>
    /// <param name="caCert">The CA certificate the response is signed under.</param>
    /// <param name="caKey">The key the signer holds for it.</param>
    /// <param name="transactionId">The client's transaction id, echoed back.</param>
    /// <param name="senderNonce">The client's nonce, echoed as the recipient nonce.</param>
    private Task<byte[]> BuildPendingResponse(
        X509Certificate caCert,
        ScepSignerKey caKey,
        string? transactionId,
        byte[]? senderNonce)
    {
        return BuildScepResponse(caCert, caKey, transactionId, senderNonce,
            PkiStatusPending, null, null);
    }

    /// <summary>Builds a signed CertRep carrying FAILURE and the given failInfo.</summary>
    private Task<byte[]> BuildFailureResponse(
        X509Certificate caCert,
        ScepSignerKey caKey,
        string? transactionId,
        byte[]? senderNonce,
        string failInfo)
    {
        return BuildScepResponse(caCert, caKey, transactionId, senderNonce,
            PkiStatusFailure, failInfo, null);
    }

    /// <summary>
    /// Builds the CMS SignedData of a CertRep: the SCEP attributes, the content digest, and a
    /// signature over the signed attributes made by the signer with the CA key. The SignerInfo
    /// names the algorithm the signer used, with its parameters (RSASSA-PSS needs them), not the
    /// one the CA certificate was signed with.
    /// </summary>
    private async Task<byte[]> BuildScepResponse(
        X509Certificate caCert,
        ScepSignerKey caKey,
        string? transactionId,
        byte[]? senderNonce,
        string pkiStatus,
        string? failInfo,
        byte[]? encapsulatedContent)
    {
        // Build signed attributes
        var signedAttrs = new Asn1EncodableVector();

        // messageType = CertRep (3)
        signedAttrs.Add(new CmsAttribute(
            IdMessageType, new DerSet(new DerPrintableString(MessageTypeCertRep))));

        // pkiStatus
        signedAttrs.Add(new CmsAttribute(
            IdPkiStatus, new DerSet(new DerPrintableString(pkiStatus))));

        // transactionID (echo back)
        if (transactionId != null)
        {
            signedAttrs.Add(new CmsAttribute(
                IdTransactionId, new DerSet(new DerPrintableString(transactionId))));
        }

        // recipientNonce = senderNonce from request
        if (senderNonce != null)
        {
            signedAttrs.Add(new CmsAttribute(
                IdRecipientNonce, new DerSet(new DerOctetString(senderNonce))));
        }

        // senderNonce (new random nonce for the response)
        var responseNonce = new byte[16];
        new SecureRandom().NextBytes(responseNonce);
        signedAttrs.Add(new CmsAttribute(
            IdSenderNonce, new DerSet(new DerOctetString(responseNonce))));

        // failInfo (if failure)
        if (failInfo != null)
        {
            signedAttrs.Add(new CmsAttribute(
                IdFailInfo, new DerSet(new DerPrintableString(failInfo))));
        }

        // Build a CMS SignedData with the SCEP attributes.
        // The encapsulated content is the pkcsPKIEnvelope (on success) or empty (otherwise).
        var content = encapsulatedContent ?? [];
        var cmsContentInfo = new Org.BouncyCastle.Asn1.Cms.ContentInfo(PkcsOids.Data, new DerOctetString(content));

        var resolvedSigAlg = ReplySignatureAlgorithm(KeyCodec.PublicKeyOf(caCert));
        var signatureAlgorithm = SignatureAlgorithm.FromName(resolvedSigAlg).ToAlgorithmIdentifier();
        var digestAlgOid = GetDigestAlgOid(resolvedSigAlg);

        // Compute digest of the content
        var digest = DigestUtilities.GetDigest(digestAlgOid);
        var contentDigest = new byte[digest.GetDigestSize()];
        digest.BlockUpdate(content, 0, content.Length);
        digest.DoFinal(contentDigest, 0);

        // Add content-type and message-digest to signed attributes
        signedAttrs.Add(new CmsAttribute(
            CmsAttributes.ContentType, new DerSet(PkcsOids.Data)));
        signedAttrs.Add(new CmsAttribute(
            CmsAttributes.MessageDigest, new DerSet(new DerOctetString(contentDigest))));

        var signedAttrSet = new DerSet(signedAttrs);

        // Sign the signed attributes through the signer, which holds the CA key
        var sigAlgName = resolvedSigAlg;
        var encodedSignedAttrs = signedAttrSet.GetDerEncoded();
        var signature = await _signer.SignAsync(caKey.Key, SignatureAlgorithm.FromName(sigAlgName), encodedSignedAttrs, caKey.Context);

        // Build IssuerAndSerialNumber for the SignerInfo
        var issuerAndSerial = new Org.BouncyCastle.Asn1.Cms.IssuerAndSerialNumber(
            caCert.IssuerDN, caCert.SerialNumber);

        var signerInfoObj = new Org.BouncyCastle.Asn1.Cms.SignerInfo(
            new SignerIdentifier(issuerAndSerial),
            new AlgorithmIdentifier(new DerObjectIdentifier(digestAlgOid)),
            signedAttrSet,
            signatureAlgorithm,
            new DerOctetString(signature),
            null); // unsignedAttributes

        // Build the CA cert ASN1 for inclusion
        var caCertAsn1 = Asn1Object.FromByteArray(caCert.GetEncoded());

        // Build the outer SignedData
        var outerSignedData = new Org.BouncyCastle.Asn1.Cms.SignedData(
            new DerSet(new AlgorithmIdentifier(new DerObjectIdentifier(digestAlgOid))),
            cmsContentInfo,
            new DerSet(caCertAsn1),
            null, // crls
            new DerSet(signerInfoObj));

        var outerContentInfo = new Org.BouncyCastle.Asn1.Cms.ContentInfo(PkcsOids.SignedData, outerSignedData);
        return outerContentInfo.GetDerEncoded();
    }

    /// <summary>
    /// The algorithm a SCEP reply is signed with. An RSA CA signs it with PKCS #1 v1.5 over
    /// SHA-256 whatever the node's RSA default is: SCEP clients read no RSASSA-PSS SignerInfo,
    /// so a reply signed that way delivered nothing while the certificate was already issued.
    /// </summary>
    internal static string ReplySignatureAlgorithm(AsymmetricKeyParameter caPublicKey)
        => caPublicKey is Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters
            ? "SHA256withRSA"
            : CertificateUtil.NormalizeSigAlgName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(caPublicKey));

    /// <summary>
    /// Maps a CA certificate's signature algorithm name to the digest OID used for the
    /// outer SCEP SignedData. SHA-1 and other deprecated digests are rejected — ModularCA
    /// will not downgrade SCEP responses to a legacy digest even if a legacy CA somehow
    /// slips into the pipeline. Defaults to SHA-256 when the signature algorithm name
    /// does not carry an explicit digest (e.g. Ed25519, ML-DSA, SLH-DSA — these build the
    /// outer signed-data with SHA-256 as the message digest).
    /// </summary>
    private static string GetDigestAlgOid(string sigAlgName)
    {
        var upper = (sigAlgName ?? string.Empty).ToUpperInvariant();
        if (upper.Contains("SHA-256") || upper.Contains("SHA256"))
            return "2.16.840.1.101.3.4.2.1"; // SHA-256
        if (upper.Contains("SHA-384") || upper.Contains("SHA384"))
            return "2.16.840.1.101.3.4.2.2"; // SHA-384
        if (upper.Contains("SHA-512") || upper.Contains("SHA512"))
            return "2.16.840.1.101.3.4.2.3"; // SHA-512

        // Refuse to build SCEP responses over SHA-1 or MD5 signed CAs. If a
        // SHA-1/MD5 CA somehow reaches this path it is a configuration error and SCEP
        // must fail loudly rather than silently downgrade the outer signed-data digest.
        if (upper.Contains("SHA-1") || upper.Contains("SHA1") || upper.Contains("MD5"))
            throw new NotSupportedException($"SCEP refuses to operate over a CA signature algorithm '{sigAlgName}': legacy digests are not permitted.");

        // Default to SHA-256 for non-hash-then-sign algorithms (EdDSA, ML-DSA, SLH-DSA).
        return "2.16.840.1.101.3.4.2.1";
    }

    /// <summary>
    /// Whether a PKIOperation message is a <c>CertPoll</c> (<c>GetCertInitial</c>, messageType 20),
    /// read exactly as <see cref="PkiOperationAsync"/> reads it to dispatch: the messageType of the
    /// first signer. False for any other type and for a message that cannot be read. The controller
    /// asks this to decide the message's instance-mode class before the service runs.
    /// </summary>
    /// <param name="cmsRequest">The PKIOperation message, a CMS SignedData.</param>
    public static bool IsCertPoll(byte[] cmsRequest)
    {
        try
        {
            var signer = new CmsSignedData(cmsRequest).GetSignerInfos().GetSigners().Cast<SignerInformation>().FirstOrDefault();
            return signer != null && GetAttributeString(signer.SignedAttributes, IdMessageType) == MessageTypeGetCertInitial;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Retrieves a string value from a CMS attribute table by OID, returning null if not found or empty.
    /// </summary>
    private static string? GetAttributeString(Org.BouncyCastle.Asn1.Cms.AttributeTable? attrs, DerObjectIdentifier oid)
    {
        var attr = attrs?[oid];
        if (attr == null || attr.AttrValues == null || attr.AttrValues.Count == 0) return null;
        var val = attr.AttrValues[0];
        if (val is DerPrintableString ps) return ps.GetString();
        if (val is DerUtf8String us) return us.GetString();
        return val.ToString();
    }

    /// <summary>
    /// Retrieves a byte array value from a CMS attribute table by OID, returning null if not found or empty.
    /// </summary>
    private static byte[]? GetAttributeBytes(Org.BouncyCastle.Asn1.Cms.AttributeTable? attrs, DerObjectIdentifier oid)
    {
        var attr = attrs?[oid];
        if (attr == null || attr.AttrValues == null || attr.AttrValues.Count == 0) return null;
        var val = attr.AttrValues[0];
        if (val is Asn1OctetString os) return os.GetOctets();
        return null;
    }

    /// <summary>
    /// Use BouncyCastle's <see cref="CmsSignedDataGenerator"/> to
    /// produce a canonical degenerate PKCS#7 (certs-only, empty signerInfos/digestAlgorithms).
    /// BC handles the ASN.1 tagging corner cases that strict clients (sscep, Cisco IOS) need.
    /// It is encoded with definite lengths and the certificates in the order given, the issued one
    /// first. The generator's default, indefinite-length BER, the micromdm client could not read
    /// ("ber2der: Invalid BER format"); DER sorts the set, which put a shorter CA certificate first,
    /// and that client takes the first certificate as the one it was issued.
    /// </summary>
    internal static byte[] BuildCertsOnlyPkcs7(IList<X509Certificate> certificates)
    {
        var generator = new CmsSignedDataGenerator();
        var store = CollectionUtilities.CreateStore(certificates);
        generator.AddCertificates(store);
        var signed = generator.Generate(
            new CmsProcessableByteArray(Array.Empty<byte>()), encapsulate: false);
        return signed.GetEncoded(Asn1Encodable.DL);
    }

    /// <summary>
    /// Helper: normalize a DN string for RFC 8894 renewal-binding
    /// comparison. Not ideal — a future follow-up should use X500Name canonical form.
    /// </summary>
    /// <summary>
    /// Returns the first requested SAN that the renewal signer's certificate does not already
    /// carry, or <c>null</c> when every requested name is one the signer holds.
    /// </summary>
    /// <remarks>
    /// A renewal preserves an identity; it does not extend one. This is the SAN half of that rule,
    /// alongside the subject-DN match — and it was missing, so a renewal could add any name the
    /// request profile happened to tolerate while skipping the challenge password that would
    /// otherwise have bounded it.
    /// <para>
    /// Compared as whole typed entries: a signer's <c>Email:a@corp</c> does not cover a requested
    /// <c>UPN:a@corp</c>. The type is read in one spelling whatever the parser wrote ("Email",
    /// "EMAIL" and "rfc822" are one type), and the value without regard to case.
    /// </para>
    /// </remarks>
    internal static string? FirstSanNotHeldBySigner(
        IEnumerable<string> requestedSans, IEnumerable<string> signerSans)
    {
        var held = signerSans.Select(SanEntry).ToList();
        foreach (var requested in requestedSans)
        {
            var (type, value) = SanEntry(requested);
            if (string.IsNullOrWhiteSpace(value)) continue;
            if (!held.Any(h => h.Type == type && string.Equals(h.Value, value, StringComparison.OrdinalIgnoreCase)))
                return requested;
        }
        return null;
    }

    /// <summary>
    /// A SAN entry as its type, in one spelling whatever the parser wrote (<c>Email</c>,
    /// <c>EMAIL</c> and <c>rfc822</c> are one type), and its value.
    /// </summary>
    private static (string Type, string Value) SanEntry(string entry)
    {
        var idx = entry.IndexOf(':');
        if (idx <= 0)
            return (string.Empty, entry.Trim());
        var type = entry[..idx].Trim().ToUpperInvariant() switch
        {
            "EMAIL" or "E-MAIL" or "RFC822" or "RFC822NAME" => "EMAIL",
            "DNS" or "DNSNAME" => "DNS",
            "IP" or "IPADDRESS" => "IP",
            "URI" or "URL" => "URI",
            var other => other,
        };
        return (type, entry[(idx + 1)..].Trim());
    }

    /// <summary>
    /// Why the certificate <paramref name="renewed"/> (the signer's row, scoped to this CA's key) is
    /// not one a SCEP renewal may stand on, or null when it is: on record, an end-entity
    /// certificate, not one of a CA's service certificates (current or replaced) nor the Web TLS
    /// certificate, issued under the certificate profile the SCEP configuration issues under now
    /// (a certificate from before a change of that profile is not renewed), and not named by an
    /// issued certificate or an open request as the certificate it renews. A reissue under new
    /// names counts only once issued (<see cref="CertificateRequestLineage.CountsAsRenewal"/>), so
    /// one awaiting approval never blocks a device's renewal.
    /// </summary>
    private async Task<string?> RenewalRefusalAsync(CertificateEntity? renewed, X509Certificate signer, ResolvedCaContext context)
    {
        if (renewed == null)
            return "Renewal signer certificate has no row with this CA, so the certificate it renews cannot be established.";
        if (renewed.IsCA || signer.GetBasicConstraints() >= 0)
            return "Renewal signer is a CA certificate.";
        if (await CaServiceCertificates.UseOfAsync(_db, renewed.CertificateId) != null
            || (await CaServiceCertificates.IssuedAsServiceCertificatesAsync(_db, [renewed])).Contains(renewed.CertificateId)
            || (await InfrastructureCertificates.LoadAsync(_db, [renewed.CertificateId])).Contains(renewed))
            return "Renewal signer is a CA's service certificate or the Web TLS certificate.";
        var profileId = renewed.CertProfileId ?? await _db.CertificateRequests.IgnoreQueryFilters().AsNoTracking()
            .Where(r => r.IssuedCertificateId == renewed.CertificateId)
            .Select(r => r.CertProfileId)
            .FirstOrDefaultAsync();
        if (profileId != context.CertProfileId)
            return "Renewal signer was not issued under the SCEP configuration's certificate profile.";
        // A reissue under new names counts only once issued (CertificateRequestLineage.CountsAsRenewal).
        if (await _db.CertificateRequests.AsNoTracking().Where(CertificateRequestLineage.CountsAsRenewal).AnyAsync(r => r.RenewalOfCertificateId == renewed.CertificateId
                && (r.IssuedCertificateId != null || r.Status == "Pending" || r.Status == "PendingApproval"
                    || r.Status == "PartiallyApproved" || r.Status == "Approved")))
            return "Renewal signer certificate has already been renewed, or a renewal of it is open.";
        return null;
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> was signed by the key of <paramref name="issuer"/>
    /// itself, and not by a CA below it.
    /// </summary>
    internal static bool SignedDirectlyBy(X509Certificate certificate, X509Certificate issuer)
    {
        try
        {
            ModularCA.Shared.Signing.SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(issuer));
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Whether the certification request <paramref name="csrDer"/> asks for exactly the subject of
    /// <paramref name="signer"/>, compared as parsed names, attribute by attribute in order, so a
    /// comma inside a value cannot make two different names read the same.
    /// </summary>
    internal static bool SameSubject(X509Certificate signer, byte[] csrDer)
    {
        try
        {
            var request = new Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest(csrDer);
            return signer.SubjectDN.Equivalent(request.GetCertificationRequestInfo().Subject, true);
        }
        catch (Exception)
        {
            return false;
        }
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> is self-signed: its issuer is its subject and its
    /// signature verifies under its own key.
    /// </summary>
    internal static bool IsSelfSigned(X509Certificate certificate)
    {
        if (!certificate.IssuerDN.Equivalent(certificate.SubjectDN))
            return false;
        try
        {
            ModularCA.Shared.Signing.SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(certificate));
            return true;
        }
        catch (Exception)
        {
            return false;
        }
    }
}

/// <summary>
/// Minimal helper so <see cref="ScepService"/> can pass an <see cref="IList{X509Certificate}"/>
/// to <see cref="Org.BouncyCastle.Cms.CmsSignedDataGenerator.AddCertificates"/>. BC expects an
/// <see cref="Org.BouncyCastle.Utilities.Collections.IStore{T}"/>; this shim wraps a list.
/// </summary>
internal static class CollectionUtilities
{
    public static Org.BouncyCastle.Utilities.Collections.IStore<X509Certificate> CreateStore(
        IList<X509Certificate> certs)
        => Org.BouncyCastle.Utilities.Collections.CollectionUtilities.CreateStore(certs);
}
