using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cmp;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using System.Text.Json;
using ModularCA.Core.Helpers;

namespace ModularCA.Core.Services.Cmp;

/// <summary>
/// CMP responder service implementing the Certificate Management Protocol (RFC 4210).
/// Handles ir (initialization), cr (certification), kur (key update),
/// rr (revocation), certConf (certificate confirm), and genm (general message).
/// Transport per RFC 6712 (CMP over HTTP).
/// </summary>
/// <remarks>
/// <para>
/// The middle of a certificate-issuing exchange — the CA, CMP's enablement on it, the caller's
/// authorization, the effective profiles, the names against the request profile, the request row,
/// issuance or submission for approval, and the audit row — is <see cref="IEnrollmentPipeline"/>,
/// the same sequence every protocol runs. What stays here is CMP's own: the ASN.1 and the
/// PKIMessage, both kinds of protection, proof of possession, the transaction and nonce handling,
/// the signer-name binding, revocation, confirmation, general messages, and the rendering of every
/// answer as a PKIMessage.
/// </para>
/// <para>
/// Only <c>ir</c>, <c>cr</c> and <c>kur</c> go through the pipeline, because only they issue.
/// <c>rr</c> revokes, <c>certConf</c> acknowledges and <c>genm</c> answers a question; none of them
/// produces a certificate, so none of them has a middle to share.
/// </para>
/// </remarks>
public class CmpService : ICmpService, IEnrollmentProtocol
{
    /// <summary>The protocol name as per-CA protocol configuration and audit rows record it.</summary>
    public const string Protocol = "CMP";

    /// <inheritdoc />
    string IEnrollmentProtocol.Name => Protocol;

    /// <summary>
    /// What CMP offers here: enrollment (<c>ir</c>, <c>cr</c>), key update as a renewal carrying
    /// the certificate it replaces (<c>kur</c>), and revocation (<c>rr</c>).
    /// </summary>
    /// <remarks>
    /// Not <see cref="EnrollmentCapabilities.ReEnroll"/>: a signature-protected <c>cr</c> is
    /// credentialed by an existing certificate, but CMP has no operation that means "replace the
    /// certificate that authenticated me" other than <c>kur</c>, which is
    /// <see cref="EnrollmentCapabilities.Renew"/>. Not
    /// <see cref="EnrollmentCapabilities.Poll"/> or <see cref="EnrollmentCapabilities.Collect"/>:
    /// RFC 4210's <c>pollReq</c>/<c>pollRep</c> are not implemented, and <c>certConf</c> is the
    /// client acknowledging a certificate it already holds, not collecting one. No server-side key
    /// generation — encryption-only proof of possession is refused with a reason saying so.
    /// </remarks>
    EnrollmentCapabilities IEnrollmentProtocol.Capabilities =>
        EnrollmentCapabilities.Enroll | EnrollmentCapabilities.Renew | EnrollmentCapabilities.Revoke;

    /// <summary>
    /// Audit message type recorded for an issued certificate: the request that was made, <c>IR</c>,
    /// <c>CR</c> or <c>KUR</c>. Every issuance was recorded as <c>IR</c>, so a key update could not
    /// be told from a first enrollment on the CMP tab.
    /// </summary>
    /// <param name="reqCtx">Per-request CMP state; a request type not read yet counts as <c>ir</c>.</param>
    internal static string IssueOperation(CmpRequestContext reqCtx) => reqCtx.RequestType switch
    {
        "cr" => "CR",
        "kur" => "KUR",
        _ => "IR",
    };

    /// <summary>
    /// Audit message type recorded for a request the middle refused. CMP wrote no audit row at
    /// all for a refused enrollment before the migration: every policy refusal was thrown, scrubbed
    /// into a system-failure response and recorded nowhere, so the CMP tab showed issuance and
    /// revocation and never a rejection. Named after the request, as <see cref="IssueOperation"/>
    /// is: <c>IRRejected</c>, <c>CRRejected</c> or <c>KURRejected</c>.
    /// </summary>
    /// <param name="reqCtx">Per-request CMP state.</param>
    internal static string RejectOperation(CmpRequestContext reqCtx) => IssueOperation(reqCtx) + "Rejected";

    // PKIBody type tags per RFC 4210 §5.1.2
    private const int TypeIr = 0;   // Initialization Request
    private const int TypeIp = 1;   // Initialization Response
    private const int TypeCr = 2;   // Certification Request
    private const int TypeCp = 3;   // Certification Response
    private const int TypeKur = 7;  // Key Update Request
    private const int TypeKup = 8;  // Key Update Response
    private const int TypeRr = 11;  // Revocation Request
    private const int TypeRp = 12;  // Revocation Response
    private const int TypeCertConf = 24;  // Certificate Confirm
    private const int TypePkiConf = 19;   // PKI Confirm (empty response)
    private const int TypeGenm = 21; // General Message
    private const int TypeGenp = 22; // General Response
    private const int TypeError = 23; // Error Message

    // PKIStatus values per RFC 4210 §5.2.3
    private const int StatusGranted = 0;
    private const int StatusGrantedWithMods = 1;
    private const int StatusRejection = 2;

    // PKIFailureInfo bits per RFC 4210 §5.2.3
    private const int FailBadAlg = 0;
    private const int FailBadMessageCheck = 1;
    private const int FailBadRequest = 2;
    private const int FailBadTime = 3;
    private const int FailBadDataFormat = 5;
    private const int FailBadPop = 9;
    private const int FailBadCertTemplate = 19;
    private const int FailNotAuthorized = 23;
    private const int FailSystemUnavail = 24;
    private const int FailSystemFailure = 25;

    private readonly ModularCADbContext _db;
    private readonly ICertificateRevocationService _revocationService;
    private readonly ICaResolverService _caResolver;
    private readonly IProtocolAuditService _protocolAudit;
    private readonly IEnrollmentTokenService _enrollmentTokens;

    /// <summary>The shared middle every issuing exchange runs; see <see cref="IEnrollmentPipeline"/>.</summary>
    private readonly IEnrollmentPipeline _pipeline;
    private readonly Microsoft.Extensions.Logging.ILogger<CmpService> _logger;

    /// <summary>
    /// Signs every signature-protected response. The service holds a <see cref="KeyRef"/> to
    /// the CMP signer certificate, or to the CA certificate when the CA has no dedicated
    /// signer, and a context naming the CA; the key stays with the signer.
    /// </summary>
    private readonly ISigningService _signer;

    /// <summary>The caller identity CMP signs under; the signer audits it with every decision.</summary>
    private const string SignerCaller = nameof(CmpService);

    /// <summary>
    /// The key a CMP exchange signs its responses with, as the signer knows it: the reference
    /// to the signing certificate and the context holding the key to the CA the exchange is for.
    /// </summary>
    private sealed record CmpSignerKey(KeyRef Key, SigningContext Context);

    /// <summary>
    /// Initializes a new instance. Per-request state (source IP, CA label, protection mode,
    /// PBMAC artifacts) flows through <see cref="CmpRequestContext"/> rather than instance
    /// fields so the per-request data lives on the call stack and cannot cross-contaminate
    /// concurrent requests through accidentally-shared mutable state.
    /// </summary>
    public CmpService(
        ModularCADbContext db,
        ICertificateRevocationService revocationService,
        ICaResolverService caResolver,
        IProtocolAuditService protocolAudit,
        IEnrollmentPipeline pipeline,
        IEnrollmentTokenService enrollmentTokens,
        Microsoft.Extensions.Logging.ILogger<CmpService> logger,
        ISigningService signer)
    {
        _db = db;
        _revocationService = revocationService;
        _caResolver = caResolver;
        _protocolAudit = protocolAudit;
        _pipeline = pipeline;
        _enrollmentTokens = enrollmentTokens;
        _logger = logger;
        _signer = signer ?? throw new ArgumentNullException(nameof(signer));
    }

    /// <summary>
    /// Per-request CMP context. Replaces the old
    /// <c>_sourceIp</c>/<c>_caLabel</c> instance fields so a singleton DI flip
    /// doesn't cross-contaminate concurrent requests. Carries the detected protection
    /// mode so responses can echo the client's selection (High #6).
    /// </summary>
    internal sealed class CmpRequestContext
    {
        public string? SourceIp { get; init; }
        public string? CaLabel { get; init; }

        /// <summary>The CA the exchange resolved to, which the audit rows of refused requests name.</summary>
        public CertificateAuthorityEntity? Ca { get; init; }

        /// <summary>The request's PKIBody type as the audit row names it (ir, cr, kur, rr, ...), once read.</summary>
        public string? RequestType { get; set; }

        /// <summary>
        /// The message's transactionID, hex. Carried into the audit row as CMP's own correlation
        /// value, which the CMP tab has a column for and nothing ever filled.
        /// </summary>
        public string? TransactionIdHex { get; set; }
        public CmpProtectionMode ProtectionMode { get; set; } = CmpProtectionMode.None;

        /// <summary>
        /// The CA certificate, when responses are signed by a dedicated CMP signer rather than the
        /// CA itself. Attached to <c>extraCerts</c> so a client holding only the CA as its trust
        /// anchor can chain the signer. Null when the CA signs directly.
        /// </summary>
        public X509Certificate? SignerIssuerCert { get; set; }

        /// <summary>
        /// The certificates the addressed CA's served chain carries above the CA's own
        /// (<see cref="ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync"/>): its parents
        /// up to the root and the root's one bridge, a re-key link or a cross-certificate turned on.
        /// Attached to <c>extraCerts</c> of a signed response after the signer and the CA, as EST
        /// <c>cacerts</c> and enrollment chains carry them. Empty when no CA was addressed.
        /// </summary>
        public List<X509Certificate> ChainCerts { get; set; } = [];

        /// <summary>
        /// SANs held by the signing certificate, in <c>TYPE:value</c> form, for signature-protected
        /// requests. What a request may ask for is bounded by these.
        /// </summary>
        public List<string> SignerSans { get; set; } = [];

        /// <summary>For PBMAC responses: reference value to echo in senderKID (bytes).</summary>
        public byte[]? PbmReferenceValue { get; set; }

        /// <summary>
        /// The raw shared secret that verified the request's PBMAC, retained so the response MAC
        /// key can be derived correctly.
        /// <para>
        /// RFC 4210 §5.1.3.1 derives the MAC key as <c>OWF^iterations(secret || salt)</c>. The
        /// response carries its own freshly generated salt, so the response key must be derived
        /// from the SAME secret against the NEW salt. Deriving it from the request's derived key
        /// instead — which is what the response builder used to do, for want of the secret at that
        /// point — produces a key no conforming client can reproduce, because the client only ever
        /// has the secret. Every PBMAC-protected response was therefore unverifiable.
        /// </para>
        /// <para>Zeroed by <see cref="ProcessRequestAsync"/> once the response has been built.</para>
        /// </summary>
        public byte[]? PbmSecret { get; set; }

        /// <summary>
        /// The one-way function, MAC algorithm and iteration count the client selected. Echoed on
        /// the response instead of the hardcoded SHA-1 / HMAC-SHA1 pair, so a client that
        /// negotiated SHA-256 is not handed a SHA-1 MAC it will not check for.
        /// </summary>
        public AlgorithmIdentifier? PbmOwf { get; set; }
        public AlgorithmIdentifier? PbmMac { get; set; }
        public int PbmIterationCount { get; set; } = 1024;

        /// <summary>
        /// The enrollment-token row whose shared secret authenticated a PBMAC request. Carries the
        /// credential's <c>SubjectRestriction</c> / <c>SANRestriction</c>, which bound what this
        /// credential may enroll and revoke.
        /// </summary>
        public EnrollmentTokenEntity? PbmToken { get; set; }

        /// <summary>
        /// Subject DN of the certificate that signed a signature-protected request, and its serial.
        /// These are the requester's identity: revocation is authorized against them so a peer
        /// cannot revoke certificates that are not its own.
        /// </summary>
        public string? SignerSubjectDn { get; set; }
        public string? SignerSerialHex { get; set; }

        /// <summary>Owner of the matched CMP PBMAC credential, used in audit as callerPrincipal.</summary>
        public string? CallerPrincipal { get; set; }

        /// <summary>
        /// RFC 4210 §5.2.8.2: <c>raVerified</c> POP is only acceptable when the CMP message
        /// itself has been authenticated AND the authenticated principal is explicitly
        /// recognized as an RA authorized to attest POP on behalf of end-entities. Default is
        /// <c>false</c> (fail-closed): no code path currently elevates an authenticated peer
        /// to RA status, so <c>raVerified</c> is uniformly refused until an RA-authorization
        /// mechanism (e.g. thumbprint allowlist or group-based check) is added. This prevents
        /// attackers who can reach the CMP endpoint with an unprotected — or weakly protected
        /// — IR from skipping proof-of-possession by asserting <c>raVerified</c>.
        /// </summary>
        public bool IsAuthorizedRa { get; set; } = false;
    }

    internal enum CmpProtectionMode
    {
        None = 0,
        PbMac = 1,
        Signature = 2,
    }

    /// <summary>
    /// Answers one DER CMP message for the CA <paramref name="caLabel"/> names. A CA out of service
    /// (disabled, in a disabled space or beneath a disabled CA) still answers a revocation request (rr) and a confirmation
    /// (certConf) of a transaction already complete; every other request is refused there with a
    /// signed error saying the CA is not issuing (<see cref="CaServiceRule"/>). Its answers carry in
    /// <c>extraCerts</c> only the certificate that signs them, and its issuer for a dedicated CMP
    /// signer, which RFC 4210 section 5.1.3.3 asks the sender to include; not the rest of the chain.
    /// </summary>
    public async Task<byte[]> ProcessRequestAsync(byte[] derRequest, string? caLabel = null, string? sourceIp = null)
    {
        var context = await _caResolver.ResolveInAnyStateAsync(caLabel, "CMP");
        var outOfService = context.Ca != null && await _caResolver.IsOutOfServiceAsync(context.Ca);
        var reqCtx = new CmpRequestContext { SourceIp = sourceIp, CaLabel = caLabel, Ca = context.Ca };
        var (caCert, caKey, signerIssuer) = await ResolveSignerForCaAsync(context)
            ?? throw new InvalidOperationException($"The signer does not hold the key of CA '{context.Ca?.Name}', so CMP cannot answer for it.");
        reqCtx.SignerIssuerCert = signerIssuer;
        // A CA out of service hands out no chain: its answers carry only the certificate that signs
        // them (and its issuer, for a dedicated CMP signer), which the client needs to verify them.
        reqCtx.ChainCerts = outOfService ? [] : await ChainAboveCaAsync(context.Ca);

        PkiMessage request;
        try
        {
            request = PkiMessage.GetInstance(Asn1Object.FromByteArray(derRequest));
        }
        catch (Exception)
        {
            return await BuildErrorResponseAsync(caCert, caKey, null, reqCtx, StatusRejection, FailBadDataFormat,
                "Invalid CMP PKIMessage encoding.");
        }

        var header = request.Header;
        var body = request.Body;
        reqCtx.RequestType = BodyTypeName(body.Type);

        // A CA out of service answers only revocation and the confirmation of a finished transaction.
        if (outOfService && body.Type is not (TypeRr or TypeCertConf))
        {
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailNotAuthorized,
                CaServiceRule.NotIssuing);
        }

        // MessageTime freshness window (±300s). Clients with clocks
        // drifting more than five minutes get FailBadTime so captured messages can't be
        // replayed once the legit requestor notices and bumps their clock.
        if (header.MessageTime != null)
        {
            try
            {
                var clientTime = header.MessageTime.ToDateTime();
                var skew = Math.Abs((DateTime.UtcNow - clientTime).TotalSeconds);
                if (skew > 300)
                {
                    return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadTime,
                        "messageTime outside the acceptable freshness window.");
                }
            }
            catch
            {
                return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadTime,
                    "messageTime could not be parsed.");
            }
        }

        // RFC 9483 section 3.1 (Lightweight CMP Profile) requires transactionID, senderNonce and
        // messageTime in every message; RFC 4210 left them optional. Both checks were therefore
        // opt-in by the attacker: omit messageTime and there was no freshness window, omit
        // transactionID and no replay record was kept. A captured protected request that left
        // both out replayed indefinitely. They are required here for every request.
        if (header.MessageTime == null)
        {
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadTime,
                "messageTime is required (RFC 9483 section 3.1).");
        }
        if (header.TransactionID == null)
        {
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadRequest,
                "transactionID is required (RFC 9483 section 3.1).");
        }

        reqCtx.TransactionIdHex = Convert.ToHexString(header.TransactionID.GetOctets());

        // Sender/transaction nonce length minimums (RFC 4210 §5.1.1; the same
        // invariant is carried into SCEP). Reject absurdly short
        // nonces outright.
        if (header.SenderNonce != null && header.SenderNonce.GetOctets().Length < 16)
        {
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadMessageCheck,
                "senderNonce must be at least 16 octets.");
        }

        // ───────── Protection validation ──────────────────────────────────
        // OID 1.2.840.113533.7.66.13 = id-PasswordBasedMac
        if (header.ProtectionAlg != null && request.Protection != null
            && header.ProtectionAlg.Algorithm.Id == "1.2.840.113533.7.66.13")
        {
            reqCtx.ProtectionMode = CmpProtectionMode.PbMac;

            var pbmProblem = PbmParametersProblem(header.ProtectionAlg.Parameters);
            if (pbmProblem != null)
            {
                return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadAlg,
                    pbmProblem);
            }

            // CmpRequireSignature means "signature protection specifically", not merely "protected",
            // so it is enforced here where the protection mode is known, and before the credential
            // is looked up so a refused request does not spend one of its uses.
            if (context.Ca == null || await CaRequiresCmpSignatureAsync(_db, context.Ca.Id))
            {
                return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadMessageCheck,
                    "This CA requires signature-based CMP protection; PBMAC is not accepted.");
            }

            // Lookup per-reference-value secret via enrollment tokens.
            var pbmVerified = await TryVerifyPbmAsync(header, request, body, context.Ca?.Id, caLabel, reqCtx);
            if (!pbmVerified)
            {
                return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadRequest,
                    "PBMAC verification failed — unknown reference value or invalid shared secret.");
            }
        }
        else if (header.ProtectionAlg != null && request.Protection != null)
        {
            // Signature-based protection (RFC 4210 §5.1.3.3).
            reqCtx.ProtectionMode = CmpProtectionMode.Signature;
            // Verify the client's signing certificate against the ISSUING CA, not against whatever
            // signs our responses. When a dedicated CMP signer is configured, caCert is that signer
            // (subject "... CMP Signer") and SignerIssuerCert holds the real CA; verifying the
            // client cert's issuer against the signer's subject would reject every legitimate kur.
            var verificationCaCert = SelectRequestVerificationCert(caCert, reqCtx.SignerIssuerCert);
            var sigError = await VerifySignatureProtectionAsync(request, header, body, verificationCaCert, reqCtx);
            if (sigError != null)
            {
                return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadMessageCheck,
                    sigError);
            }
        }
        else if (header.ProtectionAlg != null)
        {
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadMessageCheck,
                "Message protection is required but verification failed.");
        }
        else
        {
            // No protectionAlg at all. Every branch above is gated on `header.ProtectionAlg != null`,
            // so without this final else an entirely unprotected PKIMessage matched none of them and
            // fell straight through to PersistOrCheckTransactionAsync and HandleCertRequestAsync with
            // ProtectionMode == None. Downstream, ValidateCmp returned success whenever
            // CmpRequireSignature was false — and it defaults to false — leaving POP as the only
            // remaining gate, which an attacker satisfies by signing the CertRequest with their own
            // key. The result was that an unauthenticated remote could POST an unprotected `ir` and
            // receive a certificate. RFC 4210 §5.1.3 requires protection; reject outright.
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadMessageCheck,
                "CMP messages must carry signature-based or password-based MAC protection (RFC 4210 5.1.3).");
        }

        // TransactionId replay protection. Reject duplicates for IR/CR/KUR.
        // Insert before dispatching so reads of existing transactions on certConf work.
        var replayCheck = await PersistOrCheckTransactionAsync(header, body.Type, context.Ca?.Id, reqCtx);
        if (replayCheck != null)
        {
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadRequest,
                replayCheck);
        }

        try
        {
            return body.Type switch
            {
                TypeIr => await HandleCertRequestAsync(body, header, caCert, caKey, TypeIp, context, reqCtx),
                TypeCr => await HandleCertRequestAsync(body, header, caCert, caKey, TypeCp, context, reqCtx),
                TypeKur => await HandleCertRequestAsync(body, header, caCert, caKey, TypeKup, context, reqCtx),
                TypeRr => await HandleRevocationRequestAsync(body, header, caCert, caKey, reqCtx),
                TypeCertConf => HandleCertConfirm(body, header, caCert, caKey, reqCtx),
                TypeGenm => HandleGeneralMessage(header, caCert, caKey, reqCtx),
                _ => await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailBadRequest,
                    $"Unsupported PKIBody type: {body.Type}.")
            };
        }
        catch (Exception ex)
        {
            // Never leak exception text to unauthenticated remotes.
            var correlationId = Guid.NewGuid().ToString("N")[..12];
            _logger.LogError(ex, "CMP processing failure [{CorrelationId}] caLabel={CaLabel}", correlationId, caLabel);
            return await BuildErrorResponseAsync(caCert, caKey, header, reqCtx, StatusRejection, FailSystemFailure,
                $"Certificate issuance failed; contact administrator (ref {correlationId})");
        }
        finally
        {
            // The shared secret lives only as long as it takes to protect the response.
            if (reqCtx.PbmSecret != null)
            {
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(reqCtx.PbmSecret);
                reqCtx.PbmSecret = null;
            }
        }
    }

    /// <summary>
    /// Whether the CA a CMP exchange resolved to requires signature-based protection, read from
    /// that CA's own CMP configuration row. A CA with no CMP row does not require it.
    /// </summary>
    /// <remarks>
    /// This used to take the first CMP row in the database matching the label, with no CA id and,
    /// on the label-less route, no filter at all, so a PBMAC request to a CA that requires
    /// signatures was judged by another CA's setting.
    /// </remarks>
    /// <param name="db">The database.</param>
    /// <param name="caId">The CA the exchange resolved to.</param>
    internal static async Task<bool> CaRequiresCmpSignatureAsync(ModularCADbContext db, Guid caId)
        => await db.CaProtocolConfigs
            .AsNoTracking()
            .Where(c => c.CaId == caId && c.Protocol == Protocol)
            .Select(c => (bool?)c.CmpRequireSignature)
            .FirstOrDefaultAsync() ?? false;

    /// <summary>
    /// One-way functions accepted for PBMAC key derivation: the SHA-2 family. The refusal text in
    /// <see cref="PbmParametersProblem(AlgorithmIdentifier?, AlgorithmIdentifier?, int)"/> lists them.
    /// </summary>
    private static readonly HashSet<string> AllowedPbmOwfs =
    [
        "2.16.840.1.101.3.4.2.4", // SHA-224
        "2.16.840.1.101.3.4.2.1", // SHA-256
        "2.16.840.1.101.3.4.2.2", // SHA-384
        "2.16.840.1.101.3.4.2.3", // SHA-512
    ];

    /// <summary>
    /// MAC algorithms accepted for PBMAC: HMAC over the SHA-2 family, and HMAC-SHA1, which is
    /// RFC 4210's own default and the default <c>openssl cmp -mac</c> sends. HMAC-SHA1 is not
    /// weakened by SHA-1 collisions; anything else (HMAC-MD5, truncated or block-cipher MACs) is.
    /// </summary>
    private static readonly HashSet<string> AllowedPbmMacs =
    [
        "1.3.6.1.5.5.8.1.2",      // hMAC-SHA1 (RFC 4210, OpenSSL's default)
        "1.2.840.113549.2.7",     // hmacWithSHA1
        "1.2.840.113549.2.8",     // hmacWithSHA224
        "1.2.840.113549.2.9",     // hmacWithSHA256
        "1.2.840.113549.2.10",    // hmacWithSHA384
        "1.2.840.113549.2.11",    // hmacWithSHA512
    ];

    /// <summary>
    /// Highest PBMAC iteration count accepted. OpenSSL sends 500 and BouncyCastle 1000 by default,
    /// and RFC 4211 section 4.4 suggests 1000. The limit bounds the hashing an unauthenticated
    /// request can make the server do before the MAC is checked.
    /// </summary>
    internal const int MaxPbmIterations = 10_000;

    /// <summary>
    /// Why the PBMAC parameters a request carries are refused, or null when they are acceptable.
    /// The client chooses them and the server does the work they describe before it knows who is
    /// asking, so they are held to SHA-2 one-way functions, HMAC (see
    /// <see cref="AllowedPbmMacs"/>) and an iteration count from 1 to <see cref="MaxPbmIterations"/>.
    /// </summary>
    /// <param name="owf">The one-way function the request names.</param>
    /// <param name="mac">The MAC algorithm the request names.</param>
    /// <param name="iterationCount">The iteration count the request names.</param>
    internal static string? PbmParametersProblem(AlgorithmIdentifier? owf, AlgorithmIdentifier? mac, int iterationCount)
    {
        if (owf == null || !AllowedPbmOwfs.Contains(owf.Algorithm.Id))
            return $"PBMAC one-way function {owf?.Algorithm.Id ?? "(none)"} is not accepted; use SHA-224, SHA-256, SHA-384 or SHA-512.";
        if (mac == null || !AllowedPbmMacs.Contains(mac.Algorithm.Id))
            return $"PBMAC MAC algorithm {mac?.Algorithm.Id ?? "(none)"} is not accepted; use HMAC with SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512.";
        if (iterationCount < 1 || iterationCount > MaxPbmIterations)
            return $"PBMAC iteration count {iterationCount} is outside 1 to {MaxPbmIterations}.";
        return null;
    }

    /// <summary>
    /// <see cref="PbmParametersProblem(AlgorithmIdentifier?, AlgorithmIdentifier?, int)"/> for the
    /// encoded PBMParameter a protectionAlg carries; unreadable parameters are a problem too.
    /// </summary>
    /// <param name="parameters">The protectionAlg's parameters.</param>
    internal static string? PbmParametersProblem(Asn1Encodable? parameters)
    {
        try
        {
            var pbm = PbmParameter.GetInstance(parameters);
            if (pbm == null)
                return "PBMAC parameters are missing.";
            return PbmParametersProblem(pbm.Owf, pbm.Mac, pbm.IterationCount.IntValueExact);
        }
        catch (Exception)
        {
            return "PBMAC parameters could not be read.";
        }
    }

    /// <summary>
    /// Verify a PBMAC-protected CMP request by looking up the
    /// client's senderKID against an EnrollmentToken row. Returns true on success
    /// and populates <paramref name="reqCtx"/> with the derived key so the response can
    /// be PBMAC-protected as well (High #6).
    /// </summary>
    private async Task<bool> TryVerifyPbmAsync(PkiHeader header, PkiMessage request, PkiBody body,
        Guid? caId, string? caLabel, CmpRequestContext reqCtx)
    {
        try
        {
            var pbmParam = PbmParameter.GetInstance(header.ProtectionAlg.Parameters);
            var salt = pbmParam.Salt.GetOctets();
            var iterCount = pbmParam.IterationCount.IntValueExact;
            var owf = pbmParam.Owf;
            var macAlg = pbmParam.Mac;

            // Answered with badAlg by the caller already; kept so this method never derives a key
            // under parameters it was not meant to accept.
            if (PbmParametersProblem(owf, macAlg, iterCount) != null)
                return false;

            // Resolve candidate secret(s): senderKID → EnrollmentToken.CmpReferenceValue.
            var candidates = new List<(byte[] secret, string principal, EnrollmentTokenEntity? token)>();

            string? senderKidHex = null;
            if (header.SenderKID != null)
            {
                var senderKidBytes = header.SenderKID.GetOctets();
                senderKidHex = Convert.ToHexString(senderKidBytes);
                var referenceValue = System.Text.Encoding.UTF8.GetString(senderKidBytes);
                // The usable credentials of the reference value at this CA. A CMP shared secret
                // authenticates to the CA it was minted for and to no other: the lookup once matched
                // the reference value alone, so every CMP-enabled CA accepted every credential. A
                // credential bound to no CA answers only where no CA is resolved, as before. Each
                // usable one is tried, since two
                // made at the same moment can both stand; an expired, used-up or revoked one, or
                // one of another CA, never answers.
                var tokens = await EnrollmentTokenService.UsableCmpCredential(_db.EnrollmentTokens, referenceValue, DateTime.UtcNow)
                    .Where(t => t.CertificateAuthorityId == caId)
                    .ToListAsync();
                if (tokens.Count == 0
                    && await EnrollmentTokenService.UsableCmpCredential(_db.EnrollmentTokens, referenceValue, DateTime.UtcNow).AnyAsync())
                {
                    // Logged distinctly so an operator can tell "wrong CA" from "wrong secret",
                    // which the generic PBMAC failure response deliberately does not reveal.
                    _logger.LogWarning(
                        "A CMP PBMAC credential for this reference value was presented to CA '{CaLabel}', which holds none — rejected.",
                        caLabel ?? "(default)");
                }

                foreach (var tokenEntity in tokens)
                {
                    // PBMAC needs the secret itself, not a hash: verification recomputes the MAC.
                    // The row holds it wrapped, under a key the signer derives from the keystore,
                    // so recovering it is a call to the signer — which this transaction is about
                    // to make anyway to sign its response. An unreachable signer therefore stops
                    // PBMAC the same way it already stops issuance.
                    if (string.IsNullOrEmpty(tokenEntity.CmpSecretWrapped))
                    {
                        _logger.LogWarning(
                            "CMP PBMAC credential {TokenId} has no stored shared secret — rejected.",
                            tokenEntity.Id);
                        continue;
                    }

                    byte[]? secret = null;
                    try
                    {
                        secret = await _signer.UnwrapSecretAsync(
                            Convert.FromBase64String(tokenEntity.CmpSecretWrapped),
                            new SigningContext(SignerCaller, SigningPurpose.Cmp, tokenEntity.SpaceId, caId));
                    }
                    catch (SigningRefusedException ex)
                    {
                        _logger.LogWarning(
                            "CMP PBMAC credential {TokenId} could not be unwrapped by the signer ({Reason}) — rejected.",
                            tokenEntity.Id, ex.Reason);
                    }
                    catch (FormatException)
                    {
                        _logger.LogWarning(
                            "CMP PBMAC credential {TokenId} does not hold a wrapped secret — rejected.",
                            tokenEntity.Id);
                    }

                    if (secret != null)
                        candidates.Add((secret, referenceValue, tokenEntity));
                }
            }

            if (candidates.Count == 0) return false;

            // BouncyCastle's ProtectedPkiMessage.Verify is the canonical PBMAC verification path,
            // but it only accepts a PKMacBuilder, so the MAC is computed here directly.
            var receivedMac = request.Protection.GetBytes();
            var protectedPartBytes = new DerSequence(header, body).GetDerEncoded();

            foreach (var (secret, principal, token) in candidates)
            {
                // Same derivation the response builder uses — see DerivePbmKey.
                var dk = DerivePbmKey(secret, salt, owf, iterCount);

                var mac = MacUtilities.GetMac(macAlg.Algorithm);
                mac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(dk));
                mac.BlockUpdate(protectedPartBytes, 0, protectedPartBytes.Length);
                var computedMac = new byte[mac.GetMacSize()];
                mac.DoFinal(computedMac, 0);

                if (Org.BouncyCastle.Utilities.Arrays.FixedTimeEquals(computedMac, receivedMac))
                {
                    System.Security.Cryptography.CryptographicOperations.ZeroMemory(dk);
                    reqCtx.PbmReferenceValue = header.SenderKID?.GetOctets();
                    reqCtx.CallerPrincipal = $"cmp-pbmac:{principal}";

                    // Carry the secret and the client's negotiated parameters forward: the response
                    // MAC key has to be derived from the secret against the response's own salt.
                    reqCtx.PbmSecret = (byte[])secret.Clone();
                    reqCtx.PbmOwf = owf;
                    reqCtx.PbmMac = macAlg;
                    reqCtx.PbmIterationCount = iterCount;
                    reqCtx.PbmToken = token;

                    // Atomic consume — see EnrollmentTokenService.TryConsumeUseAsync. A losing
                    // race here means another request already spent the token's last use, so the
                    // PBMAC that just verified must not authorize an issuance.
                    if (token != null &&
                        !await EnrollmentTokenService.TryConsumeUseAsync(_db, token))
                    {
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(reqCtx.PbmSecret);
                        reqCtx.PbmSecret = null;
                        return false;
                    }
                    return true;
                }

                // Zero the rejected key.
                System.Security.Cryptography.CryptographicOperations.ZeroMemory(dk);
            }

            return false;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "PBMAC verification error");
            return false;
        }
    }

    /// <summary>
    /// Minimal RFC 4210 §5.1.3.3 signature-based protection.
    /// Locates the signing cert in <c>extraCerts</c>, verifies it is issued by one of
    /// our CAs, enforces NotBefore/NotAfter + revocation, then verifies the protected-part
    /// signature (SEQUENCE(header, body)) against the signing cert's public key using an
    /// allow-list of signature algorithms. For <c>kur</c>, additionally requires the
    /// signing cert's subject to match the CertTemplate subject (key-identity binding).
    /// Returns null on success or a public-safe error string on failure.
    /// </summary>
    /// <summary>
    /// Chooses the certificate a signature-protected request is verified against: the issuing CA,
    /// never the certificate that signs our responses.
    /// </summary>
    /// <remarks>
    /// <c>ResolveSignerForCaAsync</c> returns the response signer as its first element, which is the
    /// dedicated CMP signer when one is configured. That signer's subject is "... CMP Signer", not
    /// the CA, so verifying an incoming client certificate's issuer against it rejects every
    /// legitimate signature-protected request (kur, or a signed ir). The real CA travels alongside
    /// as <paramref name="signerIssuer"/> whenever a delegated signer is in use, and is null when
    /// the CA signs directly — in which case <paramref name="responseSigner"/> is already the CA.
    /// </remarks>
    internal static X509Certificate SelectRequestVerificationCert(
        X509Certificate responseSigner, X509Certificate? signerIssuer)
        => signerIssuer ?? responseSigner;

    /// <summary>
    /// Verifies RFC 4210 section 5.1.3.3 signature protection. The signing certificate in
    /// <c>extraCerts</c> must be issued by <paramref name="caCert"/>, be within its validity,
    /// be on record with that CA and not be revoked there: its row is looked up under the CA's own
    /// certificates, and a serial recorded as revoked with no certificate row (a tombstone)
    /// counts as revoked. The protected-part signature is then verified under the signing
    /// certificate's key, with an allow-list of signature algorithms.
    /// </summary>
    /// <param name="request">The message.</param>
    /// <param name="header">Its header.</param>
    /// <param name="body">Its body.</param>
    /// <param name="caCert">The certificate of the CA the request addresses.</param>
    /// <param name="reqCtx">Per-request state; receives the verified signer's identity.</param>
    /// <returns>Null on success, or an error string that is safe to send to the caller.</returns>
    private async Task<string?> VerifySignatureProtectionAsync(
        PkiMessage request, PkiHeader header, PkiBody body, X509Certificate caCert, CmpRequestContext reqCtx)
    {
        var allowedSigAlgs = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "1.2.840.113549.1.1.11", // sha256WithRSA
            "1.2.840.113549.1.1.12", // sha384WithRSA
            "1.2.840.113549.1.1.13", // sha512WithRSA
            "1.2.840.10045.4.3.2",   // ecdsa-with-SHA256
            "1.2.840.10045.4.3.3",   // ecdsa-with-SHA384
            "1.2.840.10045.4.3.4",   // ecdsa-with-SHA512
            "1.2.840.113549.1.1.10", // id-RSASSA-PSS
            "1.3.101.112",           // Ed25519
            "1.3.101.113",           // Ed448
        };
        // ML-DSA and SLH-DSA, pure variants.
        allowedSigAlgs.UnionWith(KeyAlgorithmPolicy.PostQuantumOids);

        var sigOid = header.ProtectionAlg.Algorithm.Id;
        // Composite ML-DSA (RFC 10073): every algorithm the library signs and verifies.
        var compositeSigAlg = CompositeMlDsaAlgorithm.FindByOid(sigOid);
        if (compositeSigAlg is { IsSupported: false })
            return $"Unsupported CMP signature algorithm: {compositeSigAlg.ProductName}";
        if (compositeSigAlg is null && !allowedSigAlgs.Contains(sigOid))
            return $"Unsupported CMP signature algorithm: {sigOid}";

        // Extract signing cert from extraCerts. BouncyCastle's PkiMessage exposes extraCerts
        // as CmpCertificate[] — the first entry is the signing cert per RFC 4210.
        var extraCerts = request.GetExtraCerts();
        if (extraCerts == null || extraCerts.Length == 0)
            return "Signed CMP request missing signing certificate in extraCerts.";

        X509Certificate signingCert;
        try
        {
            var signingCmpCert = extraCerts[0];
            // CmpCertificate wraps an X509CertificateStructure (choice 0).
            var x509Struct = signingCmpCert.X509v3PKCert;
            if (x509Struct == null)
                return "extraCerts[0] does not contain a v3 X.509 certificate.";
            signingCert = new X509Certificate(x509Struct);
        }
        catch
        {
            return "Invalid signing certificate in extraCerts.";
        }

        var now = DateTime.UtcNow;
        if (now < signingCert.NotBefore || now > signingCert.NotAfter)
            return "Signing certificate is not within its validity window.";

        // Chain validation — the signing certificate must have been issued by THE CA THIS
        // REQUEST ADDRESSES, not merely by some CA in the deployment.
        //
        // This used to search every CA row whose subject matched the signer's issuer DN and accept
        // a signature that verified against any of them. A certificate issued by a lab or space CA
        // therefore authenticated CMP requests to the production CA: the caller picked the target
        // by URL, and nothing tied the credential to it. Combined with revocation being authorized
        // for anything the addressed CA had issued, that was a cross-CA revocation primitive.
        //
        // There is no RA concept here (CmpRequestContext.IsAuthorizedRa is hardwired false), so
        // there is no legitimate case for a credential from another CA — a client that enrolled
        // against this CA holds a certificate from this CA.
        if (!DnEquals(signingCert.IssuerDN.ToString(), caCert.SubjectDN.ToString()))
            return "Signing certificate was not issued by the CA this request addresses.";

        try
        {
            SignatureVerification.VerifyCertificate(signingCert, KeyCodec.PublicKeyOf(caCert));
        }
        catch
        {
            return "Signing certificate signature does not verify against this CA.";
        }

        // The signer's standing, read under the CA just verified: a serial is unique only within
        // one issuer, so an unscoped lookup can land on another CA's row, and one that finds
        // several rows must not read as "not revoked". A serial revoked with no certificate row (a
        // tombstone) is revoked, and a signer with no row at all is refused: this CA signed it, yet
        // nothing shows it is still good, which is the rule the mTLS gate and MSAE renewal apply.
        var signingCertSerial = CertificateUtil.FormatSerialNumber(signingCert.SerialNumber);
        var signerIssuerScope = reqCtx.Ca?.CertificateId is Guid issuerCertificateId
            ? await IssuerChainResolver.SameKeyScopeAsync(_db, issuerCertificateId)
            : new List<Guid>();
        var signerStanding = await PresentedCertificateRecord.ReadAsync(_db, signingCertSerial, signerIssuerScope);
        if (signerStanding.Revoked)
            return "Signing certificate has been revoked.";
        if (!signerStanding.OnRecord)
            return "Signing certificate is not on record with the CA this request addresses.";

        // Verify the actual protected-part signature. Per RFC 4210 §5.1.3 the protected
        // bytes are the DER encoding of SEQUENCE { header, body }. We use BC's signer
        // utilities with the allow-listed algorithm OID.
        try
        {
            var sigAlgName = CertificateUtil.NormalizeSigAlgName(sigOid);

            var protectedPart = new DerSequence(header, body).GetDerEncoded();

            var sigBytes = request.Protection.GetBytes();
            // A composite signature is named with its parameters absent, and both halves verify or neither counts.
            var verified = compositeSigAlg is not null
                ? SignatureVerification.VerifyRaw(header.ProtectionAlg, KeyCodec.PublicKeyOf(signingCert), protectedPart, sigBytes)
                : SignatureVerification.VerifyRaw(sigAlgName, KeyCodec.PublicKeyOf(signingCert), protectedPart, sigBytes);
            if (!verified)
                return "Protected-part signature did not verify.";
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "CMP signature verification failed");
            return "Protected-part signature could not be verified.";
        }

        reqCtx.CallerPrincipal = $"cmp-sig:{signingCertSerial}";
        reqCtx.SignerSubjectDn = signingCert.SubjectDN.ToString();
        reqCtx.SignerSerialHex = signingCertSerial;

        // The names this signer may request are the names it holds. Captured here; enforced per
        // CertRequest in ProcessSingleCertRequestAsync, for ir, cr and kur alike. This replaces
        // a kur-only subject comparison that left ir and cr unbound, so any device with any
        // unrevoked certificate from this CA could sign a request for any name.
        try
        {
            reqCtx.SignerSans = ExtractSans(signingCert.CertificateStructure.TbsCertificate.Extensions, lenient: true);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "CMP signing certificate SANs could not be parsed");
            return "Signing certificate SANs could not be parsed.";
        }

        return null;
    }

    /// <summary>
    /// Reads a SubjectAlternativeName extension into the <c>TYPE:value</c> strings the issuance
    /// pipeline and the name-restriction checks use.
    /// </summary>
    /// <param name="extensions">The extension block, or null.</param>
    /// <param name="lenient">
    /// When false, an entry type the builder cannot re-encode (otherName, dirName, registeredID)
    /// is an error, because accepting it into a request only produces a confusing failure at
    /// issuance. When true such entries are skipped, which is right for a signing certificate:
    /// this product issues UPN otherNames routinely, and a signer carrying one must still be able
    /// to sign.
    /// </param>
    private static List<string> ExtractSans(X509Extensions? extensions, bool lenient)
    {
        var sans = new List<string>();
        var sanExtension = extensions?.GetExtension(X509Extensions.SubjectAlternativeName);
        if (sanExtension == null)
            return sans;

        var generalNames = GeneralNames.GetInstance(sanExtension.GetParsedValue());
        foreach (var gn in generalNames.GetNames())
        {
            if (gn.TagNo == GeneralName.IPAddress && gn.Name is Asn1OctetString ipOctets)
            {
                sans.Add($"IP:{new System.Net.IPAddress(ipOctets.GetOctets())}");
                continue;
            }

            var prefix = gn.TagNo switch
            {
                GeneralName.DnsName => "DNS",
                GeneralName.Rfc822Name => "EMAIL",
                GeneralName.UniformResourceIdentifier => "URI",
                _ => null
            };
            if (prefix == null)
            {
                if (lenient)
                    continue;
                throw new InvalidOperationException(
                    $"Unsupported SAN type in CMP certTemplate (GeneralName tag {gn.TagNo}). " +
                    "Supported types: DNS, IP, URI, EMAIL.");
            }
            sans.Add($"{prefix}:{gn.Name}");
        }
        return sans;
    }

    private static string NormalizeForCompare(string dn) =>
        string.Join(",", dn.Split(',', StringSplitOptions.RemoveEmptyEntries)
            .Select(p => p.Trim().ToUpperInvariant())
            .OrderBy(p => p));

    /// <summary>
    /// Compares two X.500 DN strings for equality with tolerance for whitespace and RDN-order
    /// differences. Tries exact case-insensitive equality first (cheap fast-path for the
    /// common case), then falls back to BouncyCastle's <see cref="X509Name"/> structural
    /// comparison via <c>Equivalent(other, inOrder: false)</c> which correctly honors RFC 4514
    /// escape sequences (<c>CN=Smith\, John</c> is one RDN with a comma in the value, not two
    /// fragments). The previous fallback used a naive comma-split that mis-parsed escaped
    /// commas and could let two distinct DNs collide. Returns false if either string fails to
    /// parse as an X.500 name — fail closed.
    /// </summary>
    /// <summary>
    /// Whether a CA whose subject is <paramref name="caSubjectDn"/> is permitted to revoke a
    /// certificate whose stored issuer DN is <paramref name="certIssuerDn"/>.
    /// </summary>
    /// <remarks>
    /// Fails closed on a missing or blank issuer: an unknown owner is not a matching owner. The
    /// CMP revocation path looks the target certificate up by serial across ALL certificates,
    /// so this is what stops one CA revoking another CA's certificate.
    /// </remarks>
    internal static bool IsRevocableByCa(string? certIssuerDn, string caSubjectDn) =>
        !string.IsNullOrWhiteSpace(certIssuerDn)
        && !string.IsNullOrWhiteSpace(caSubjectDn)
        && DnEquals(certIssuerDn, caSubjectDn);

    /// <summary>
    /// Decides whether the authenticated CMP peer may revoke <paramref name="certEntity"/>.
    /// Returns the denial reason for the log when it may not; the wire response stays generic.
    /// </summary>
    /// <remarks>
    /// <para>
    /// <b>Signature-protected requests.</b> The peer is the subject of its signing certificate, so
    /// it may revoke that certificate itself and any other certificate carrying the same subject
    /// DN — which is what makes "revoke my old certificate after rekey" work. It may not reach a
    /// different subject.
    /// </para>
    /// <para>
    /// <b>PBMAC-protected requests.</b> The peer is a shared secret, whose scope is exactly the
    /// name restrictions recorded on its enrollment-token row. A credential with no restrictions
    /// has no scope to speak of, so it is refused rather than treated as unlimited: a bare shared
    /// secret must not be a CA-wide revocation key. Give the credential a
    /// <c>SubjectRestriction</c> covering the names it is meant to manage.
    /// </para>
    /// <para>RFC 4210 §5.3.9 leaves this policy to the CA; leaving it unstated meant "anyone".</para>
    /// </remarks>
    private static (bool Allowed, string Reason) AuthorizeRevocation(
        CertificateEntity certEntity, CmpRequestContext reqCtx)
    {
        if (reqCtx.ProtectionMode == CmpProtectionMode.Signature)
        {
            return SignerMayRevoke(
                reqCtx.SignerSerialHex, reqCtx.SignerSubjectDn,
                certEntity.SerialNumber, certEntity.SubjectDN);
        }

        if (reqCtx.ProtectionMode == CmpProtectionMode.PbMac)
        {
            var token = reqCtx.PbmToken;
            if (token == null)
                return (false, "no PBMAC credential recorded for this request");

            List<string> targetSans;
            try
            {
                targetSans = string.IsNullOrWhiteSpace(certEntity.SubjectAlternativeNamesJson)
                    ? []
                    : JsonSerializer.Deserialize<List<string>>(certEntity.SubjectAlternativeNamesJson) ?? [];
            }
            catch (JsonException)
            {
                // An unreadable SAN column cannot be shown to satisfy a restriction.
                return (false, "target SAN list could not be parsed");
            }

            return CredentialMayRevoke(
                token.SubjectRestriction, token.SANRestriction, certEntity.SubjectDN, targetSans);
        }

        return (false, "request carried no verified protection");
    }

    /// <summary>
    /// Whether the holder of a signature-protection certificate may revoke a given target.
    /// It may revoke that certificate itself, and any other certificate carrying the same subject
    /// DN — which is what makes "revoke my previous certificate after rekey" work — and nothing
    /// beyond that.
    /// </summary>
    internal static (bool Allowed, string Reason) SignerMayRevoke(
        string? signerSerialHex, string? signerSubjectDn, string targetSerial, string? targetSubjectDn)
    {
        if (!string.IsNullOrWhiteSpace(signerSerialHex)
            && string.Equals(
                CertificateUtil.NormalizeSerialForLookup(signerSerialHex),
                CertificateUtil.NormalizeSerialForLookup(targetSerial),
                StringComparison.OrdinalIgnoreCase))
        {
            return (true, string.Empty);
        }

        if (!string.IsNullOrWhiteSpace(signerSubjectDn)
            && !string.IsNullOrWhiteSpace(targetSubjectDn)
            && DnEquals(signerSubjectDn!, targetSubjectDn!))
        {
            return (true, string.Empty);
        }

        return (false, "signing certificate is neither the target nor shares its subject DN");
    }

    /// <summary>
    /// Whether a PBMAC shared-secret credential may revoke a given target. The credential's scope
    /// is exactly the name restrictions recorded on its enrollment-token row; a credential with no
    /// restrictions has no scope, and is refused rather than treated as unlimited.
    /// </summary>
    internal static (bool Allowed, string Reason) CredentialMayRevoke(
        string? subjectRestriction, string? sanRestriction,
        string? targetSubjectDn, IEnumerable<string> targetSans)
    {
        var hasScope = EnrollmentNameRestriction.ParsePatterns(subjectRestriction).Count > 0
            || EnrollmentNameRestriction.ParsePatterns(sanRestriction).Count > 0;
        if (!hasScope)
            return (false, "PBMAC credential carries no subject or SAN restriction to scope it");

        if (!EnrollmentNameRestriction.SubjectSatisfies(targetSubjectDn, subjectRestriction, out var subjectFailure))
            return (false, $"target subject outside credential scope: {subjectFailure}");

        if (!EnrollmentNameRestriction.SansSatisfy(targetSans, sanRestriction, out var sanFailure))
            return (false, $"target SANs outside credential scope: {sanFailure}");

        return (true, string.Empty);
    }

    internal static bool DnEquals(string a, string b)
    {
        if (string.Equals(a, b, StringComparison.OrdinalIgnoreCase))
            return true;
        try
        {
            var nameA = new X509Name(a);
            var nameB = new X509Name(b);
            return nameA.Equivalent(nameB, inOrder: false);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Persists CMP transaction state and returns an error string when
    /// replay is detected. For ir/cr/kur, inserts a new row and relies on the unique
    /// (CaId, TransactionId) index to reject duplicates. For certConf, verifies that a
    /// matching row exists and was recent.
    /// </summary>
    private async Task<string?> PersistOrCheckTransactionAsync(
        PkiHeader header, int bodyType, Guid? caId, CmpRequestContext reqCtx)
    {
        if (header.TransactionID == null) return null;
        var txidBytes = header.TransactionID.GetOctets();
        var txidHex = Convert.ToHexString(txidBytes);
        // Reject (don't truncate) when the txid exceeds the persisted column width.
        // Truncating would silently collide two distinct transactionIDs that share a
        // 128-byte (256 hex char) prefix on the unique (CaId, TransactionId) index,
        // making the second one look like a replay.
        if (txidHex.Length > 256)
            return "CMP transactionId exceeds maximum length (128 octets) — rejected.";

        if (bodyType == TypeIr || bodyType == TypeCr || bodyType == TypeKur)
        {
            var existing = await _db.CmpTransactions
                .AsNoTracking()
                .FirstOrDefaultAsync(t => t.CaId == caId && t.TransactionId == txidHex);
            if (existing != null)
                return "CMP transactionId already processed — replay rejected.";

            var row = new CmpTransactionEntity
            {
                CaId = caId,
                TransactionId = txidHex,
                SenderNonce = header.SenderNonce != null ? Convert.ToHexString(header.SenderNonce.GetOctets()) : null,
                MessageTime = header.MessageTime?.ToDateTime(),
                Status = "Pending",
                PbmReferenceValue = reqCtx.PbmReferenceValue != null ? Convert.ToHexString(reqCtx.PbmReferenceValue) : null
            };
            _db.CmpTransactions.Add(row);
            try
            {
                await _db.SaveChangesAsync();
            }
            catch (DbUpdateException ex) when (PostgresErrorUtil.IsUniqueViolation(ex))
            {
                // MySQL ER_DUP_ENTRY (1062) on the unique (CaId, TransactionId) index from a
                // concurrent insert race — the canonical replay signal. Other DbUpdateException
                // variants (transient connection drops, schema mismatches) bubble so the
                // operator sees a real error instead of a misleading "replay rejected".
                return "CMP transactionId already processed — replay rejected.";
            }
        }
        else if (bodyType == TypeCertConf)
        {
            var existing = await _db.CmpTransactions
                .AsNoTracking()
                .FirstOrDefaultAsync(t => t.CaId == caId && t.TransactionId == txidHex);
            if (existing == null)
                return "certConf does not match any prior ip/cp transaction.";

            // Atomic conditional update: only one concurrent certConf can flip Status from
            // anything-but-Confirmed to Confirmed. The second caller gets rows == 0 and we
            // reject so the audit trail reflects exactly one confirmation per txid.
            var rows = await _db.CmpTransactions
                .Where(t => t.CaId == caId && t.TransactionId == txidHex && t.Status != "Confirmed")
                .ExecuteUpdateAsync(setters => setters.SetProperty(t => t.Status, "Confirmed"));
            if (rows == 0)
                return "CMP certConf already processed for this transactionId.";
        }
        return null;
    }

    /// <summary>
    /// Answers an <c>ir</c>, <c>cr</c> or <c>kur</c>: each CertReqMsg's proof of possession is
    /// checked and its request issued, and each is answered in one CertRepMessage. A request that
    /// fails is answered rejection: <c>badCertTemplate</c> for a validity period this CA does not
    /// issue, a scrubbed <c>systemFailure</c> with a log reference for anything else.
    /// </summary>
    private async Task<byte[]> HandleCertRequestAsync(
        PkiBody body,
        PkiHeader requestHeader,
        X509Certificate caCert,
        CmpSignerKey caKey,
        int responseType,
        ResolvedCaContext context,
        CmpRequestContext reqCtx)
    {
        // Parse CertReqMessages from the body
        var certReqMessages = CertReqMessages.GetInstance(body.Content);
        var reqMsgs = certReqMessages.ToCertReqMsgArray();

        if (reqMsgs.Length == 0)
        {
            return await BuildErrorResponseAsync(caCert, caKey, requestHeader, reqCtx, StatusRejection, FailBadRequest,
                "No certificate request messages in PKIBody.");
        }

        // A key update renews the certificate that signed the message; see
        // ResolveKeyUpdateRenewalAsync. Resolved once for the message rather than once per
        // CertReqMsg, because the protection is the message's and not the request's.
        var renewal = RenewsExistingCertificate(responseType) ? await ResolveKeyUpdateRenewalAsync(reqCtx) : null;

        var responses = new List<CertResponse>();

        foreach (var reqMsg in reqMsgs)
        {
            var certReq = reqMsg.CertReq;
            var certReqId = certReq.CertReqID;

            try
            {
                // Validate Proof of Possession (RFC 4210 §5.2.1 / §5.2.8.2). reqCtx is
                // consulted so raVerified can be refused on unprotected messages or
                // messages authenticated as a non-RA peer (fail-closed; see
                // CmpRequestContext.IsAuthorizedRa).
                var (popOk, popError, popFailInfo) = ValidateProofOfPossession(reqMsg, certReq, reqCtx);
                if (!popOk)
                {
                    var popFail = new PkiStatusInfo(
                        StatusRejection,
                        new PkiFreeText(new DerUtf8String(popError ?? "Invalid or missing Proof of Possession")),
                        FailureInfo(popFailInfo));
                    responses.Add(new CertResponse(certReqId, popFail));
                    continue;
                }

                var certResponse = await ProcessSingleCertRequestAsync(certReq, context, reqCtx, renewal);
                responses.Add(certResponse);
            }
            catch (ModularCA.Shared.Errors.RequestValidationException ex)
                when (ModularCA.Shared.Errors.ErrorCodes.IsValidityRefusal(ex.Code))
            {
                // The client's OptionalValidity, or the default for none, is one this CA does not
                // issue: badCertTemplate names the field without naming the policy.
                var correlationId = Guid.NewGuid().ToString("N")[..12];
                _logger.LogWarning(ex, "CMP cert request refused for its validity [{CorrelationId}]", correlationId);
                var failStatus = new PkiStatusInfo(
                    StatusRejection,
                    new PkiFreeText(new DerUtf8String($"The requested validity is outside what this CA issues (ref {correlationId})")),
                    FailureInfo(FailBadCertTemplate));
                responses.Add(new CertResponse(certReqId, failStatus));
            }
            catch (ModularCA.Shared.Errors.RequestValidationException ex)
                when (ex.Code == ModularCA.Shared.Errors.ErrorCodes.KeyRevokedForCompromise)
            {
                // Already audited by the pipeline; the client is told to use a new key and nothing
                // about which certificate the key was revoked under.
                _logger.LogWarning("CMP cert request refused: its key was revoked as compromised.");
                var failStatus = new PkiStatusInfo(
                    StatusRejection,
                    new PkiFreeText(new DerUtf8String(CompromisedKeyGuard.RefusalMessage)),
                    FailureInfo(FailBadCertTemplate));
                responses.Add(new CertResponse(certReqId, failStatus));
            }
            catch (Exception ex)
            {
                // Scrub exception text from per-entry errors too.
                var correlationId = Guid.NewGuid().ToString("N")[..12];
                _logger.LogError(ex, "CMP cert request failure [{CorrelationId}]", correlationId);
                var failStatus = new PkiStatusInfo(
                    StatusRejection,
                    new PkiFreeText(new DerUtf8String($"Certificate issuance failed; contact administrator (ref {correlationId})")),
                    FailureInfo(FailSystemFailure));
                responses.Add(new CertResponse(certReqId, failStatus));
            }
        }

        // Build the CertRepMessage body
        // caPubs carries the CA's certificate, not that of a dedicated CMP signer.
        var caCertBc = Org.BouncyCastle.Asn1.X509.X509CertificateStructure.GetInstance(
            Asn1Object.FromByteArray(SelectRequestVerificationCert(caCert, reqCtx.SignerIssuerCert).GetEncoded()));
        var caPkiCert = new CmpCertificate(caCertBc);

        var certRepMessage = new CertRepMessage(
            [caPkiCert],
            responses.ToArray());

        var responseBody = new PkiBody(responseType, certRepMessage);
        return BuildPkiMessage(requestHeader, responseBody, caCert, caKey, reqCtx);
    }

    /// <summary>
    /// Which of the three issuing bodies renews a certificate rather than enrolling a new one:
    /// <c>kur</c> alone, answered with <c>kup</c>.
    /// </summary>
    /// <remarks>
    /// <c>ir</c> and <c>cr</c> differ in what a client means by them — a first certificate against
    /// a bootstrap credential, and a further one — and neither names a certificate it replaces.
    /// RFC 4210 §5.3.5 gives that meaning to <c>kur</c> only, and it is the signature over the
    /// protected part that says which certificate: see <see cref="ResolveKeyUpdateRenewalAsync"/>.
    /// Named rather than compared inline so the rule is one a test can state.
    /// </remarks>
    /// <param name="responseType">The PKIBody type of the response being built.</param>
    internal static bool RenewsExistingCertificate(int responseType) => responseType == TypeKup;

    /// <summary>
    /// Runs one CertReqMsg's certification request through the shared middle and renders what it
    /// became as a <see cref="CertResponse"/>.
    /// </summary>
    /// <remarks>
    /// <para>
    /// What is CMP's own and stays here: reading the subject, the alternative names, the public key
    /// and the requested window out of the CertTemplate; holding the requested names to the
    /// credential that carried the message, which runs from the pipeline's post-authorization hook
    /// so it keeps the place in the order it has always had; and turning the answer into a
    /// CertResponse.
    /// </para>
    /// <para>
    /// A refusal is thrown rather than rendered here, because that is how this method has always
    /// refused: the caller catches it, logs it against a correlation reference and answers with a
    /// scrubbed system-failure status, or with <c>badCertTemplate</c> when the refusal is of the
    /// validity period. Rendering the middle's sentence instead would tell a remote which policy it
    /// failed.
    /// </para>
    /// <para>
    /// The pipeline audits what it issues, pends and refuses, but not a
    /// <see cref="EnrollmentOutcome.Failed"/> configuration fault; that row is written here, an
    /// <c>IRRejected</c> (or the <c>cr</c> or <c>kur</c> form) carrying the fault's sentence, so the failure reaches the CMP tab and not
    /// only the log.
    /// A validity refusal issuance passes on is written the same way before it is thrown, and the
    /// pipeline has closed its request row.
    /// </para>
    /// </remarks>
    /// <param name="certReq">The certification request carried by the CertReqMsg.</param>
    /// <param name="context">The CA and profiles this exchange resolved before dispatching.</param>
    /// <param name="reqCtx">Per-request CMP state: the protection, the credential, the transaction.</param>
    /// <param name="renewal">
    /// The certificate a key update renews, or null; see <see cref="ResolveKeyUpdateRenewalAsync"/>.
    /// </param>
    private async Task<CertResponse> ProcessSingleCertRequestAsync(
        CertRequest certReq,
        ResolvedCaContext context,
        CmpRequestContext reqCtx,
        EnrollmentRenewal? renewal)
    {
        var certReqId = certReq.CertReqID;

        var submission = BuildSubmission(certReq, context, reqCtx, renewal, out var notBeforeRaised, _logger);
        if (notBeforeRaised)
            _logger.LogInformation("CMP requested a notBefore in the past; raised to the issuance floor.");

        // The audit writer is the one part of the submission that needs this instance, so it is
        // attached here rather than built with the rest.
        EnrollmentOutcome outcome;
        try
        {
            outcome = await _pipeline.SubmitAsync(
                submission with { Audit = record => WriteCmpAuditAsync(record, reqCtx) });
        }
        catch (ModularCA.Shared.Errors.RequestValidationException ex)
            when (ModularCA.Shared.Errors.ErrorCodes.IsValidityRefusal(ex.Code))
        {
            // The pipeline closed the request row and does not audit a refusal it passes on, so
            // the rejection is written here; the caller answers it with badCertTemplate.
            await WriteCmpAuditAsync(new EnrollmentAuditRecord(
                Protocol, EnrollmentAuditEvent.Refused, EnrollmentRefusalReason.IssuanceRefusedByProfile, ex.Message,
                submission.Request.Subject, null, submission.Request.KeyAlgorithm, submission.Request.KeySize,
                context.Ca?.Label ?? reqCtx.CaLabel, context.Ca?.Id, context.Ca?.SpaceId,
                reqCtx.SourceIp, null, submission.Correlation), reqCtx);
            throw;
        }
        switch (outcome)
        {
            case EnrollmentOutcome.Issued issued:
            {
                var issuedCert = CertificateUtil.ParseFromPem(issued.CertificatePem);
                var issuedCertStructure = Org.BouncyCastle.Asn1.X509.X509CertificateStructure.GetInstance(
                    Asn1Object.FromByteArray(issuedCert.GetEncoded()));

                var status = new PkiStatusInfo(StatusGranted);
                var certifiedKeyPair = new CertifiedKeyPair(
                    new CertOrEncCert(new CmpCertificate(issuedCertStructure)));

                return new CertResponse(certReqId, status, certifiedKeyPair, null);
            }

            // There is no pollReq/pollRep here, so a request an approver owns is a request this
            // client can never collect: it has no message to ask after it with. ACME's finalize
            // reached the same wall and answered it the same way — close the row so the approval
            // queue does not fill with requests nobody will come back for, and refuse. Issuing
            // anyway, which is what CMP did while nothing on this path read RequireApproval at all,
            // is the one answer that is certainly wrong.
            case EnrollmentOutcome.Pending pending:
                await CloseUncollectableRequestAsync(pending.RequestId);
                throw new InvalidOperationException(ApprovalUnsupported);

            // Already audited, by the writer above. The sentence reaches the log and never the
            // client: the caller scrubs it into a system-failure status with a correlation
            // reference, which is what every refusal on this path has always looked like on the
            // wire.
            case EnrollmentOutcome.Refused { Reason: EnrollmentRefusalReason.KeyCompromised }:
                throw CompromisedKeyGuard.Refusal();
            case EnrollmentOutcome.Refused refused:
                throw new InvalidOperationException(refused.Message);

            // A configuration fault, not a decision about the request. The middle does not audit
            // one, so the row is written here through the same writer, as the rejection the
            // client receives, against the request as it arrived; then it is thrown like every
            // other refusal on this path.
            case EnrollmentOutcome.Failed failed:
                await WriteCmpAuditAsync(new EnrollmentAuditRecord(
                    Protocol, EnrollmentAuditEvent.Refused, null, failed.Message,
                    submission.Request.Subject, null, submission.Request.KeyAlgorithm, submission.Request.KeySize,
                    context.Ca?.Label ?? reqCtx.CaLabel, context.Ca?.Id, context.Ca?.SpaceId,
                    reqCtx.SourceIp, null, submission.Correlation), reqCtx);
                throw new InvalidOperationException(failed.Message);

            default:
                throw new InvalidOperationException("Unrecognized enrollment outcome.");
        }
    }

    /// <summary>
    /// Turns one CertReqMsg's certification request into the normalized submission the shared
    /// middle takes: what the CertTemplate asks for, which credential is asking, and which
    /// certificate a key update replaces.
    /// </summary>
    /// <remarks>
    /// Separate from <see cref="ProcessSingleCertRequestAsync"/>, and static, because everything a
    /// CMP request becomes on its way into the middle is decided here — the CA and profiles this
    /// exchange resolved, the window, the clamp CMP has always applied to it, the credential the
    /// protection proved, the placeholder that stands in for a PKCS#10 CMP never carries — and none
    /// of it was reachable in a test while it sat inside a method that also issued. Only the audit
    /// writer is left to the caller, being the one part that needs the service.
    /// </remarks>
    /// <param name="certReq">The certification request carried by the CertReqMsg.</param>
    /// <param name="context">The CA and profiles this exchange resolved before dispatching.</param>
    /// <param name="reqCtx">Per-request CMP state: the protection, the credential, the transaction.</param>
    /// <param name="renewal">The certificate a key update renews, or null.</param>
    /// <param name="notBeforeRaised">
    /// Whether the start the client asked for was in the past and the middle will raise it, for the
    /// caller to log.
    /// </param>
    /// <param name="logger">Where a key that cannot be read is reported, when there is one.</param>
    internal static EnrollmentSubmission BuildSubmission(
        CertRequest certReq,
        ResolvedCaContext context,
        CmpRequestContext reqCtx,
        EnrollmentRenewal? renewal,
        out bool notBeforeRaised,
        Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        var certTemplate = certReq.CertTemplate;

        // Extract subject from the template
        var subject = certTemplate.Subject?.ToString() ?? string.Empty;

        // Extract SANs from extensions if present, in the TYPE:value form the rest of the
        // pipeline speaks.
        var sans = ExtractSans(certTemplate.Extensions, lenient: false);

        // Determine key algorithm from the template's public key
        var publicKeyInfo = certTemplate.PublicKey;
        var keyAlgorithm = "RSA";
        var keySize = "2048";

        if (publicKeyInfo != null)
        {
            var algOid = publicKeyInfo.Algorithm.Algorithm.Id;
            (keyAlgorithm, keySize) = MapKeyAlgorithm(algOid, publicKeyInfo, logger);
        }

        // CMP uses CertTemplate (not PKCS#10 CSR). Store the public key as a
        // base64-encoded SubjectPublicKeyInfo DER so the issuance pipeline can
        // extract it without needing a real CSR signature.
        var pubKeyDer = publicKeyInfo?.GetDerEncoded() ?? Array.Empty<byte>();
        var csrPlaceholder = $"-----CMP-PUBKEY-----\n{Convert.ToBase64String(pubKeyDer)}\n-----END CMP-PUBKEY-----";

        // Pick the appropriate signature algorithm based on key algorithm + curve (centralised
        // in KeyAlgorithmPolicy so ECDSA curves are paired with NIST-recommended hashes).
        var sigAlgorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(keyAlgorithm, keySize);

        var (requestedNotBefore, requestedNotAfter) = RequestedWindow(certTemplate, out notBeforeRaised);

        // The middle: this CA's CMP configuration, the caller's authorization against it, the
        // effective profiles, the names against the request profile, the request row, the issuance
        // and the audit row.
        return new EnrollmentSubmission
        {
            Protocol = Protocol,
            CaLabel = reqCtx.CaLabel,
            SourceIp = reqCtx.SourceIp,
            Correlation = reqCtx.TransactionIdHex,
            ResolvedContext = context,
            Renewal = renewal,
            RequestedNotBefore = requestedNotBefore,
            RequestedNotAfter = requestedNotAfter,
            // CMP has always shortened an over-long OptionalValidity rather than refusing it; see
            // EnrollmentSubmission.ClampRequestedNotAfterToProfileMax.
            ClampRequestedNotAfterToProfileMax = true,
            Caller = new EnrollmentCaller(
                Principal: reqCtx.CallerPrincipal,
                AuthMethod: reqCtx.ProtectionMode switch
                {
                    CmpProtectionMode.PbMac => EnrollmentAuthMethod.SharedSecret,
                    CmpProtectionMode.Signature => EnrollmentAuthMethod.MessageSignature,
                    _ => EnrollmentAuthMethod.None,
                },
                // CMP carries its identity inside the PKIMessage protection, which is verified
                // before anything is dispatched; an unprotected message never reaches here.
                IsVerified: reqCtx.ProtectionMode != CmpProtectionMode.None),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = csrPlaceholder,
                Subject = subject,
                SubjectAlternativeNames = sans,
                KeyAlgorithm = keyAlgorithm,
                KeySize = keySize,
                SignatureAlgorithm = sigAlgorithm,
            },
            AfterAuthorization = authorized =>
            {
                BindNamesToCredential(authorized.Request, reqCtx);
                return Task.FromResult(authorized);
            },
        };
    }

    /// <summary>
    /// What a request gated behind an approver is refused with, and recorded as: CMP has no way to
    /// hand the client a certificate an operator approves later.
    /// </summary>
    private const string ApprovalUnsupported =
        "The request profile for this CA requires approval, which CMP cannot wait for.";

    /// <summary>
    /// The validity window the CertTemplate asked for: each end as the client named it, or null
    /// for the default. The floor under the start and the ceiling of the certificate profile's
    /// maximum are applied by the middle; see
    /// <see cref="EnrollmentSubmission.ClampRequestedNotAfterToProfileMax"/>.
    /// </summary>
    /// <param name="certTemplate">The CertTemplate, whose OptionalValidity is read.</param>
    /// <param name="notBeforeRaised">
    /// Whether the start the client asked for was in the past and the middle will raise it. Reported
    /// rather than logged here so this stays a reading of the template and nothing else, which is
    /// what lets it be tested without a service.
    /// </param>
    internal static (DateTime? NotBefore, DateTime? NotAfter) RequestedWindow(
        CertTemplate certTemplate, out bool notBeforeRaised)
    {
        notBeforeRaised = false;
        var validity = certTemplate.Validity;
        if (validity == null)
            return (null, null);

        DateTime? notBefore = null;
        if (validity.NotBefore != null)
        {
            notBefore = validity.NotBefore.ToDateTime();
            CertificateValidityUtil.ClampRequestedNotBefore(notBefore, out notBeforeRaised);
        }

        return (notBefore, validity.NotAfter?.ToDateTime());
    }

    /// <summary>
    /// Holds the requested names to what the credential that carried the message vouches for: a
    /// PBMAC credential to its enrollment token's name restrictions, a signature to the names its
    /// signing certificate holds.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Run from the pipeline's post-authorization hook, which is the place in the order these
    /// checks already had: after the caller is authorized to enroll at this CA, and before any
    /// profile is read, so a caller who may not enroll here is told that and nothing more.
    /// </para>
    /// <para>
    /// It settles nothing and only refuses, by throwing, exactly as before. CMP's names come from
    /// the CertTemplate in every case, including a key update: the signer-name binding requires a
    /// signature-protected request to name its signer, so a renewal is already bound to the
    /// certificate being replaced and has no names to take from it. That is what distinguishes this
    /// from Windows autoenrollment, whose renewal PKCS#10 carries no subject at all and must have
    /// one settled from the certificate it renews.
    /// </para>
    /// </remarks>
    /// <param name="request">The certification request as the middle now holds it.</param>
    /// <param name="reqCtx">Per-request CMP state carrying the verified credential.</param>
    internal static void BindNamesToCredential(EnrollmentRequestMaterial request, CmpRequestContext reqCtx)
    {
        var subject = request.Subject ?? string.Empty;
        var sans = request.SubjectAlternativeNames;

        // A PBMAC credential may only enroll the names it is scoped to.
        //
        // Enrollment tokens carry SubjectRestriction / SANRestriction, and every other consumer of
        // them — the public enrollment controller and the SCEP challenge path — enforces both. CMP
        // read the row only to verify the MAC and consume a use, so the restrictions were inert
        // here: a shared secret issued to enroll one device could name any subject and any SAN the
        // request profile happened to permit, up to and including the CA's own service names.
        if (reqCtx.PbmToken is { } pbmToken)
        {
            if (!EnrollmentNameRestriction.SubjectSatisfies(subject, pbmToken.SubjectRestriction, out var subjFailure))
                throw new InvalidOperationException($"Subject not permitted for this CMP credential: {subjFailure}");
            if (!EnrollmentNameRestriction.SansSatisfy(sans, pbmToken.SANRestriction, out var sanFailure))
                throw new InvalidOperationException($"SAN not permitted for this CMP credential: {sanFailure}");
        }

        // A signature-protected request may only name its signer. See CmpSignerNameBinding for
        // why this is the rule and how an RA gets wider scope.
        if (reqCtx.ProtectionMode == CmpProtectionMode.Signature)
        {
            var bindingError = CmpSignerNameBinding.Check(subject, sans, reqCtx.SignerSubjectDn, reqCtx.SignerSans, DnEquals);
            if (bindingError != null)
                throw new InvalidOperationException($"Request not permitted for this signing certificate: {bindingError}");
        }
    }

    /// <summary>
    /// The certificate a key update renews: the one whose private key signed the message.
    /// </summary>
    /// <remarks>
    /// <para>
    /// RFC 4210 §5.3.5 has a <c>kur</c> signed by the certificate being updated, and the signature
    /// over the protected part is what proves the holder of that certificate's private key made the
    /// request — the same conclusion Windows autoenrollment draws from a CMC wrapper, which is why
    /// it fits <see cref="EnrollmentRenewal"/>. The evidence is proven before the pipeline is
    /// called, by the protection check, which already required the signer to be this CA's, within
    /// its validity window and unrevoked; and the signer-name binding requires the request to name
    /// that signer, so a key update cannot drift to a name the old certificate did not hold. There
    /// is nothing left to prove once the caller is authorized, so this is resolved up front rather
    /// than from the post-authorization hook.
    /// </para>
    /// <para>
    /// This never refuses. A <c>kur</c> protected by a shared secret names no certificate to renew
    /// and is issued unlinked, as every CMP request was before; so is one whose signer has no
    /// stored row. The link is what stops the renewal job queueing a second renewal for a
    /// certificate the client has already replaced, and a request that cannot be linked is no worse
    /// off than it was.
    /// </para>
    /// </remarks>
    /// <param name="reqCtx">Per-request CMP state carrying the verified signer's serial.</param>
    private async Task<EnrollmentRenewal?> ResolveKeyUpdateRenewalAsync(CmpRequestContext reqCtx)
    {
        if (reqCtx.ProtectionMode != CmpProtectionMode.Signature || reqCtx.SignerSerialHex == null)
            return null;

        var signer = await _db.Certificates
            .AsNoTracking()
            .ResolveBySerialOrNullAsync(reqCtx.SignerSerialHex);
        if (signer == null)
        {
            _logger.LogInformation(
                "CMP key update signed by serial {Serial}, which is not a stored certificate; the new request is not linked to it.",
                reqCtx.SignerSerialHex);
            return null;
        }

        return new EnrollmentRenewal(signer.CertificateId, signer.SerialNumber);
    }

    /// <summary>
    /// Closes a request row no client can ever come back for, so the approval queue does not
    /// accumulate requests whose protocol has no way to collect them.
    /// </summary>
    /// <param name="requestId">The row the middle wrote before the approval gate stopped it.</param>
    private async Task CloseUncollectableRequestAsync(Guid requestId)
    {
        var request = await _db.CertificateRequests.FirstOrDefaultAsync(c => c.Id == requestId);
        if (request == null) return;
        request.Status = "Rejected";
        await _db.SaveChangesAsync();
    }

    /// <summary>
    /// Writes the shared audit fields the pipeline supplies as a CMP row, in CMP's own message
    /// types and with the transactionID the CMP tab has a column for and nothing ever filled.
    /// </summary>
    /// <param name="record">The shared fields; see <see cref="EnrollmentAuditRecord"/>.</param>
    /// <param name="reqCtx">Per-request CMP state, for the caller and the address.</param>
    private Task WriteCmpAuditAsync(EnrollmentAuditRecord record, CmpRequestContext reqCtx)
        => record.Event switch
        {
            EnrollmentAuditEvent.Issued => _protocolAudit.LogCmpAsync(
                IssueOperation(reqCtx), record.Subject, record.SerialNumber,
                record.KeyAlgorithm, record.KeySize, record.CaLabel, record.Correlation, null, reqCtx.SourceIp,
                certificateAuthorityId: record.CaId, spaceId: record.SpaceId,
                callerPrincipal: reqCtx.CallerPrincipal),

            // A request an approver owns is one this client can never collect, so it is recorded as
            // the refusal it becomes rather than as something still in flight.
            EnrollmentAuditEvent.Pending => _protocolAudit.LogCmpAsync(
                RejectOperation(reqCtx), record.Subject, null,
                record.KeyAlgorithm, record.KeySize, record.CaLabel, record.Correlation, null, reqCtx.SourceIp,
                success: false, errorMessage: ApprovalUnsupported,
                certificateAuthorityId: record.CaId, spaceId: record.SpaceId,
                callerPrincipal: reqCtx.CallerPrincipal),

            _ => _protocolAudit.LogCmpAsync(
                RejectOperation(reqCtx), record.Subject, null,
                record.KeyAlgorithm, record.KeySize, record.CaLabel, record.Correlation, null, reqCtx.SourceIp,
                success: false, errorMessage: record.Message ?? "Enrollment refused.",
                certificateAuthorityId: record.CaId, spaceId: record.SpaceId,
                callerPrincipal: reqCtx.CallerPrincipal),
        };

    /// <summary>
    /// Handles CMP revocation requests (rr). Validates that each certificate exists,
    /// was issued by the current CA (issuer DN check), and is not already revoked
    /// before performing the revocation. Returns per-request PKIStatus codes. A revocation the
    /// signer's journal does not record changes nothing and is rejected with
    /// <c>systemUnavail</c>; the other entries of the request are still tried.
    /// </summary>
    private async Task<byte[]> HandleRevocationRequestAsync(
        PkiBody body,
        PkiHeader requestHeader,
        X509Certificate caCert,
        CmpSignerKey caKey,
        CmpRequestContext reqCtx)
    {
        RevReqContent revReqContent;
        try
        {
            revReqContent = RevReqContent.GetInstance(body.Content);
        }
        catch (Exception)
        {
            return await BuildErrorResponseAsync(caCert, caKey, requestHeader, reqCtx, StatusRejection, FailBadDataFormat,
                "Invalid revocation request content.");
        }

        var revDetails = revReqContent.ToRevDetailsArray();
        // With a dedicated CMP signer, caCert is the signer; what is revoked was issued by the CA.
        var issuingCaSubject = SelectRequestVerificationCert(caCert, reqCtx.SignerIssuerCert).SubjectDN.ToString();

        if (revDetails.Length == 0)
        {
            return await BuildErrorResponseAsync(caCert, caKey, requestHeader, reqCtx, StatusRejection, FailBadRequest,
                "Empty revocation request — no RevDetails provided.");
        }

        var statusList = new List<PkiStatusInfo>();

        foreach (var detail in revDetails)
        {
            try
            {
                var certTemplate = detail.CertDetails;
                var serialNumber = certTemplate.SerialNumber?.Value;
                var issuerName = certTemplate.Issuer?.ToString();

                if (serialNumber == null)
                {
                    statusList.Add(new PkiStatusInfo(
                        StatusRejection,
                        new PkiFreeText(new DerUtf8String("Missing serial number in revocation request.")),
                        FailureInfo(FailBadRequest)));
                    await LogRevocationRefusedAsync(null, null, "Missing serial number in revocation request.", reqCtx);
                    continue;
                }

                // Look up the certificate by serial number
                var serialHex = CertificateUtil.FormatSerialNumber(serialNumber);
                var certEntity = await _db.Certificates
                    .ResolveBySerialOrNullAsync(serialHex);

                if (certEntity == null)
                {
                    statusList.Add(new PkiStatusInfo(
                        StatusRejection,
                        new PkiFreeText(new DerUtf8String($"Certificate with serial {serialHex} not found.")),
                        FailureInfo(FailBadRequest)));
                    await LogRevocationRefusedAsync(null, serialHex, "No certificate has this serial.", reqCtx);
                    continue;
                }

                // Validate the certificate belongs to the requesting entity: the issuer DN
                // in the revocation request must match the CA's subject DN. Use exact +
                // RDN-normalized comparison so a CA with subject "CN=Foo" cannot revoke
                // certs issued by a CA with subject "CN=FooBar" (the prior Contains-based
                // fallback was a substring match and matched any superstring).
                if (!string.IsNullOrEmpty(issuerName))
                {
                    if (!DnEquals(issuerName, issuingCaSubject))
                    {
                        statusList.Add(new PkiStatusInfo(
                            StatusRejection,
                            new PkiFreeText(new DerUtf8String(
                                $"Certificate issuer does not match this CA. Cannot revoke certificates issued by another CA.")),
                            FailureInfo(FailBadRequest)));
                        await LogRevocationRefusedAsync(certEntity.SubjectDN, serialHex, "The issuer named in the request is not this CA.", reqCtx);
                        continue;
                    }
                }

                // The authoritative ownership check: the stored issuer DN must match this CA.
                // UNCONDITIONAL and fail-closed. It used to be wrapped in
                // `if (!string.IsNullOrEmpty(certEntity.Issuer))`, so a row with a blank issuer
                // skipped the check entirely and became revocable by ANY CMP-enabled CA. The
                // preceding check reads the issuer out of the request, which the caller
                // controls and can simply omit, so this is the only guard that can be trusted.
                if (!IsRevocableByCa(certEntity.Issuer, issuingCaSubject))
                {
                    statusList.Add(new PkiStatusInfo(
                        StatusRejection,
                        new PkiFreeText(new DerUtf8String(
                            $"Certificate with serial {serialHex} was not issued by this CA.")),
                        FailureInfo(FailBadRequest)));
                    await LogRevocationRefusedAsync(certEntity.SubjectDN, serialHex, "The certificate was not issued by this CA.", reqCtx);
                    continue;
                }

                // Ownership by CA is not authorization. Everything above proves only that THIS CA
                // issued the target; it says nothing about whether THIS CALLER may revoke it.
                //
                // Without the check below, any peer able to authenticate a CMP message to a CA
                // could revoke every certificate that CA had ever issued, one serial at a time —
                // including the operator's mTLS admin credential and the Web TLS certificate
                // serving the admin UI, since those are ordinary rows with the CA's issuer DN. A
                // single device shared secret was a deployment-wide denial of service, and the
                // audit row recorded it as a well-formed revocation.
                var (revAllowed, revDenial) = AuthorizeRevocation(certEntity, reqCtx);
                if (!revAllowed)
                {
                    _logger.LogWarning(
                        "CMP revocation refused for serial {Serial} — {Reason} (caller {Caller}).",
                        serialHex, revDenial, reqCtx.CallerPrincipal ?? "unknown");
                    statusList.Add(new PkiStatusInfo(
                        StatusRejection,
                        new PkiFreeText(new DerUtf8String(
                            "Not authorized to revoke this certificate.")),
                        FailureInfo(FailNotAuthorized)));
                    await LogRevocationRefusedAsync(certEntity.SubjectDN, serialHex, $"Not authorized to revoke this certificate: {revDenial}", reqCtx);
                    continue;
                }

                // Check if the certificate is already revoked
                if (certEntity.Revoked)
                {
                    statusList.Add(new PkiStatusInfo(
                        StatusRejection,
                        new PkiFreeText(new DerUtf8String(
                            $"Certificate with serial {serialHex} is already revoked.")),
                        FailureInfo(FailBadRequest)));
                    await LogRevocationRefusedAsync(certEntity.SubjectDN, serialHex, "The certificate is already revoked.", reqCtx);
                    continue;
                }

                // Extract revocation reason from CRL entry extensions if present.
                // The revocation service now takes a strongly-typed RevocationReason enum.
                var reason = ModularCA.Shared.Enums.RevocationReason.Unspecified;
                var crlEntryExts = detail.CrlEntryDetails;
                if (crlEntryExts != null)
                {
                    var reasonExt = crlEntryExts.GetExtension(X509Extensions.ReasonCode);
                    if (reasonExt != null)
                    {
                        var reasonEnum = DerEnumerated.GetInstance(reasonExt.GetParsedValue());
                        reason = MapCrlReason(reasonEnum.IntValueExact);
                    }
                }

                await _revocationService.RevokeCertificateAsync(
                    certEntity.CertificateId, null, reason);

                await _protocolAudit.LogCmpAsync("RR", certEntity.SubjectDN,
                    serialHex, null, null, reqCtx.CaLabel, null, reason.ToString(), reqCtx.SourceIp,
                    callerPrincipal: reqCtx.CallerPrincipal);

                statusList.Add(new PkiStatusInfo(StatusGranted));
            }
            catch (ModularCA.Shared.Errors.RevocationNotJournaledException ex)
            {
                // Nothing changed; the same request succeeds once the signer's journal records again.
                _logger.LogWarning("CMP revocation refused: {Reason}", ex.Message);
                await LogRevocationRefusedAsync(null, null, ex.Message, reqCtx);
                statusList.Add(new PkiStatusInfo(
                    StatusRejection,
                    new PkiFreeText(new DerUtf8String(ex.Message + " Try again later.")),
                    FailureInfo(FailSystemUnavail)));
            }
            catch (Exception ex)
            {
                // Keep exception text out of wire responses.
                var correlationId = Guid.NewGuid().ToString("N")[..12];
                _logger.LogError(ex, "CMP revocation failure [{CorrelationId}]", correlationId);
                await LogRevocationRefusedAsync(null, null, $"Revocation failed (ref {correlationId}).", reqCtx);
                statusList.Add(new PkiStatusInfo(
                    StatusRejection,
                    new PkiFreeText(new DerUtf8String($"Revocation failed; contact administrator (ref {correlationId})")),
                    FailureInfo(FailSystemFailure)));
            }
        }

        // RevRepContent has no public constructor in BC 2.x — build via ASN.1
        var statusSeq = new DerSequence(statusList.ToArray());
        var revRepContent = RevRepContent.GetInstance(new DerSequence((Asn1Encodable)statusSeq));
        var responseBody = new PkiBody(TypeRp, revRepContent);
        return BuildPkiMessage(requestHeader, responseBody, caCert, caKey, reqCtx);
    }

    /// <summary>Audit message type recorded for a revocation request that was refused.</summary>
    private const string RevocationRejectOperation = "RRRejected";

    /// <summary>
    /// Writes an unsuccessful <c>RRRejected</c> row for one refused entry of a revocation request.
    /// A granted revocation wrote an <c>RR</c> row; a refused one, including an attempt to revoke a
    /// certificate the caller has no right to, reached only the log file.
    /// </summary>
    /// <param name="subject">Subject of the certificate named, when it was found.</param>
    /// <param name="serialHex">Serial named in the request, when it could be read.</param>
    /// <param name="reason">Why it was refused, for the audit row; fuller than the wire text.</param>
    /// <param name="reqCtx">Per-request CMP state, for the caller and the address.</param>
    private Task LogRevocationRefusedAsync(string? subject, string? serialHex, string reason, CmpRequestContext reqCtx)
        => _protocolAudit.LogCmpAsync(RevocationRejectOperation, subject, serialHex, null, null,
            reqCtx.Ca?.Label ?? reqCtx.CaLabel, reqCtx.TransactionIdHex, null, reqCtx.SourceIp,
            success: false, errorMessage: reason,
            certificateAuthorityId: reqCtx.Ca?.Id, spaceId: reqCtx.Ca?.SpaceId,
            callerPrincipal: reqCtx.CallerPrincipal);

    /// <summary>
    /// Handles CMP CertConf (certificate confirmation, type 24) per RFC 4210 §5.3.18.
    /// Parses the CertStatus entries to verify the client accepted or rejected each issued
    /// certificate. If a certificate is rejected (non-zero PKIStatus), it is logged.
    /// Always responds with PKIConfirm (empty body, type 19) to prevent client retries.
    /// </summary>
    private byte[] HandleCertConfirm(
        PkiBody body,
        PkiHeader requestHeader,
        X509Certificate caCert,
        CmpSignerKey caKey,
        CmpRequestContext reqCtx)
    {
        // CertConfirm is an acknowledgement from the client that it received
        // and accepted (or rejected) the certificate.
        try
        {
            // Parse the CertConfirmContent — a SEQUENCE of CertStatus entries
            var certConfirmContent = CertConfirmContent.GetInstance(body.Content);
            var statusArray = certConfirmContent.ToCertStatusArray();

            foreach (var certStatus in statusArray)
            {
                var certReqId = certStatus.CertReqID?.IntValueExact ?? -1;
                var statusInfo = certStatus.StatusInfo;

                // If the client reports a non-granted status, log the rejection
                if (statusInfo != null)
                {
                    var status = statusInfo.Status?.IntValueExact ?? 0;
                    if (status != StatusGranted && status != StatusGrantedWithMods)
                    {
                        // Client rejected the certificate — log this event. Fire-and-forget
                        // (the response must not wait on audit DB), but a faulted audit must
                        // still surface in logs so we don't silently lose rejection records.
                        var statusText = statusInfo.StatusString?.ToString() ?? "rejected";
                        _ = _protocolAudit.LogCmpAsync("CertConf-Rejected", $"certReqId={certReqId}",
                            null, null, null, reqCtx.CaLabel, null, statusText, reqCtx.SourceIp,
                            callerPrincipal: reqCtx.CallerPrincipal)
                            .ContinueWith(t =>
                            {
                                if (t.Exception != null)
                                    _logger.LogWarning(t.Exception,
                                        "CMP CertConf-Rejected audit failed (certReqId={CertReqId}, status={Status})",
                                        certReqId, statusText);
                            }, TaskContinuationOptions.OnlyOnFaulted);
                    }
                }
            }
        }
        catch (Exception)
        {
            // Even if parsing fails, RFC 4210 says we must respond with PKIConfirm
            // to prevent the client from retrying indefinitely.
        }

        var responseBody = new PkiBody(TypePkiConf, DerNull.Instance);
        return BuildPkiMessage(requestHeader, responseBody, caCert, caKey, reqCtx);
    }

    /// <summary>
    /// Answers a general message with id-it-caCerts: the addressed CA's certificate and the chain
    /// served above it, as EST <c>cacerts</c> and SCEP GetCACert answer. It used to list every CA
    /// of the instance, which told a client about, and to trust, CAs it did not ask for.
    /// </summary>
    private byte[] HandleGeneralMessage(
        PkiHeader requestHeader,
        X509Certificate caCert,
        CmpSignerKey caKey,
        CmpRequestContext reqCtx)
    {
        // General Message — respond with the CA certificates (GenRepContent).
        // The most common genm request is for CA certs (id-it-caCerts).
        var certVector = new Asn1EncodableVector();
        foreach (var certificate in reqCtx.ChainCerts.Prepend(reqCtx.SignerIssuerCert ?? caCert))
            certVector.Add(new CmpCertificate(certificate.CertificateStructure));

        // Build InfoTypeAndValue with id-it-caCerts (1.3.6.1.5.5.7.4.17)
        var caCertsOid = new DerObjectIdentifier("1.3.6.1.5.5.7.4.17");
        var caCertsSeq = new DerSequence(certVector);
        var infoTypeAndValue = new InfoTypeAndValue(caCertsOid, caCertsSeq);

        var genRepContent = new GenRepContent(infoTypeAndValue);
        var responseBody = new PkiBody(TypeGenp, genRepContent);
        return BuildPkiMessage(requestHeader, responseBody, caCert, caKey, reqCtx);
    }

    /// <summary>
    /// Builds a protected CMP response. When the inbound request used
    /// PBMAC, the response is also PBMAC-protected using the same derived key so clients
    /// that have not yet bootstrapped the CA's certificate can still validate.
    /// </summary>
    private byte[] BuildPkiMessage(
        PkiHeader requestHeader,
        PkiBody responseBody,
        X509Certificate caCert,
        CmpSignerKey caKey,
        CmpRequestContext reqCtx)
    {
        var sender = new GeneralName(caCert.SubjectDN);
        var recipient = requestHeader.Sender;
        var transactionId = requestHeader.TransactionID;
        var senderNonce = requestHeader.SenderNonce;

        var responseNonce = new byte[16];
        new SecureRandom().NextBytes(responseNonce);

        // Mirror the inbound protection mode. PBMAC-in → PBMAC-out
        // with the same derived key so clients bootstrapping without the CA cert can
        // still validate. Signature-in / None-in → signature-out with the CA key.
        if (reqCtx.ProtectionMode == CmpProtectionMode.PbMac && reqCtx.PbmSecret != null)
        {
            return BuildPbmProtectedMessage(sender, recipient, responseBody, transactionId,
                senderNonce, responseNonce, reqCtx);
        }

        // Use BouncyCastle's ProtectedPkiMessageBuilder which correctly computes
        // the signature over ProtectedPart per RFC 4210 §5.1.3
        var builder = new ProtectedPkiMessageBuilder(sender, recipient);
        builder.SetBody(responseBody);

        if (transactionId != null)
            builder.SetTransactionId(transactionId.GetOctets());
        if (senderNonce != null)
            builder.SetRecipNonce(senderNonce.GetOctets());
        builder.SetSenderNonce(responseNonce);
        builder.SetMessageTime(DateTime.UtcNow);

        // Include the CA cert in extraCerts so the client can verify the signature
        builder.AddCmpCertificate(caCert);
        // With a delegated signer, the client needs the issuer as well to chain it to the trust
        // anchor it holds (RFC 4210 section 5.1.3.3 asks the sender to include what the recipient
        // needs to verify).
        if (reqCtx.SignerIssuerCert != null)
            builder.AddCmpCertificate(reqCtx.SignerIssuerCert);
        // The rest of the CA's served chain, its bridge included, so a client that trusts the
        // root under either key (or the other root of a cross-certification) builds the path.
        foreach (var above in reqCtx.ChainCerts)
            if (!above.Equals(caCert) && !above.Equals(reqCtx.SignerIssuerCert))
                builder.AddCmpCertificate(above);

        // Sign through the signer with the algorithm the signing key's type calls for
        var sigAlg = CertificateUtil.NormalizeSigAlgName(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(KeyCodec.PublicKeyOf(caCert)));
        var sigFactory = new SigningServiceSignatureFactory(_signer, caKey.Key, SignatureAlgorithm.FromName(sigAlg), caKey.Context);
        var protectedMsg = builder.Build(sigFactory);

        return protectedMsg.ToAsn1Message().GetDerEncoded();
    }

    /// <summary>
    /// The certificates above <paramref name="ca"/>'s own in the chain served for it
    /// (<see cref="ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync"/>), nearest first,
    /// the root's bridge last; empty for no CA, and, logged, when the chain cannot be read, which
    /// leaves the response as it was before the chain was carried.
    /// </summary>
    private async Task<List<X509Certificate>> ChainAboveCaAsync(CertificateAuthorityEntity? ca)
    {
        if (ca?.CertificateId is not Guid head)
            return [];
        try
        {
            var served = await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(_db, head);
            return served.Skip(1)
                .Select(c => c.RawCertificate is { Length: > 0 } der ? new X509Certificate(der) : CertificateUtil.ParseFromPem(c.Pem))
                .ToList();
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "CMP: the served chain of CA {CaLabel} could not be read; responses carry the CA certificate only.", ca.Label);
            return [];
        }
    }

    /// <summary>
    /// Builds a PBMAC-protected response, deriving the response MAC key from the shared secret
    /// that authenticated the request.
    /// <para>
    /// The response carries a freshly generated salt, and RFC 4210 §5.1.3.1 defines the MAC key as
    /// <c>OWF^iterations(secret || salt)</c> — so the client will derive the response key from the
    /// secret it holds and the salt it reads out of this header. This method must do the same.
    /// </para>
    /// <para>
    /// It previously derived the response key from the <em>request's</em> derived key instead of
    /// from the secret, because the secret was not carried past verification. Its own comment
    /// claimed "clients that implement PBM verify correctly will accept this"; they cannot. The
    /// client computes <c>OWF^n(secret || salt')</c>, the responder computed
    /// <c>OWF^1024(OWF^n(secret || salt) || salt')</c>, and the two never agree — so every
    /// PBMAC-protected response failed verification at every conforming client, which is the
    /// bootstrap case PBMAC exists to serve. It also hardcoded SHA-1 and HMAC-SHA1 regardless of
    /// what the client selected; the client's own algorithms are echoed now.
    /// </para>
    /// </summary>
    internal static byte[] BuildPbmProtectedMessage(
        GeneralName sender, GeneralName recipient, PkiBody body,
        Asn1OctetString? transactionId, Asn1OctetString? requestNonce,
        byte[] responseNonce, CmpRequestContext reqCtx)
    {
        var secret = reqCtx.PbmSecret
            ?? throw new InvalidOperationException("PBMAC response requested without a verified shared secret.");
        var owfAlg = reqCtx.PbmOwf
            ?? new AlgorithmIdentifier(Org.BouncyCastle.Asn1.Oiw.OiwObjectIdentifiers.IdSha1, DerNull.Instance);
        var macAlg = reqCtx.PbmMac
            ?? new AlgorithmIdentifier(new DerObjectIdentifier("1.3.6.1.5.5.8.1.2"), DerNull.Instance);
        var iterCount = reqCtx.PbmIterationCount > 0 ? reqCtx.PbmIterationCount : 1024;

        var headerBuilder = new PkiHeaderBuilder(PkiHeader.CMP_2000, sender, recipient);
        headerBuilder.SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow));
        if (transactionId != null) headerBuilder.SetTransactionID(transactionId);
        if (requestNonce != null) headerBuilder.SetRecipNonce(requestNonce);
        headerBuilder.SetSenderNonce(new DerOctetString(responseNonce));
        // Same senderKID as the request, so the client knows which credential validates this.
        if (reqCtx.PbmReferenceValue != null)
            headerBuilder.SetSenderKID(new DerOctetString(reqCtx.PbmReferenceValue));

        // Fresh salt: response protection stays independent of the request's.
        var salt = new byte[16];
        new SecureRandom().NextBytes(salt);
        var pbm = new PbmParameter(salt, owfAlg, iterCount, macAlg);
        var protectionAlg = new AlgorithmIdentifier(
            new DerObjectIdentifier("1.2.840.113533.7.66.13"), pbm);
        headerBuilder.SetProtectionAlg(protectionAlg);

        var header = headerBuilder.Build();

        var dk = DerivePbmKey(secret, salt, owfAlg, iterCount);
        try
        {
            var protectedPartBytes = new DerSequence(header, body).GetDerEncoded();
            var mac = MacUtilities.GetMac(macAlg.Algorithm);
            mac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(dk));
            mac.BlockUpdate(protectedPartBytes, 0, protectedPartBytes.Length);
            var macBytes = new byte[mac.GetMacSize()];
            mac.DoFinal(macBytes, 0);

            var pkiMessage = new PkiMessage(header, body, new DerBitString(macBytes));
            return pkiMessage.GetDerEncoded();
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(dk);
        }
    }

    /// <summary>
    /// RFC 4210 §5.1.3.1 password-based MAC key derivation:
    /// <c>K = OWF^iterations(secret || salt)</c>, where each iteration after the first hashes the
    /// previous digest. Shared by request verification and response generation so the two cannot
    /// drift apart — they did, and PBMAC responses were unverifiable as a result.
    /// </summary>
    internal static byte[] DerivePbmKey(byte[] secret, byte[] salt, AlgorithmIdentifier owf, int iterations)
    {
        var digest = DigestUtilities.GetDigest(owf.Algorithm);
        var baseKey = new byte[secret.Length + salt.Length];
        try
        {
            Array.Copy(secret, 0, baseKey, 0, secret.Length);
            Array.Copy(salt, 0, baseKey, secret.Length, salt.Length);

            var dk = new byte[digest.GetDigestSize()];
            digest.BlockUpdate(baseKey, 0, baseKey.Length);
            digest.DoFinal(dk, 0);
            for (int i = 1; i < iterations; i++)
            {
                digest.Reset();
                digest.BlockUpdate(dk, 0, dk.Length);
                digest.DoFinal(dk, 0);
            }
            return dk;
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(baseKey);
        }
    }

    /// <summary>Audit message type recorded for a request answered with a CMP error message.</summary>
    private const string ErrorOperation = "Error";

    /// <summary>
    /// Writes the CMP audit row for a request answered with an error message, then builds that
    /// answer. These refusals (bad encoding, stale messageTime, failed protection, PBMAC refused,
    /// replay, unsupported body) were answered on the wire and recorded nowhere, so the CMP tab
    /// showed none of them.
    /// </summary>
    /// <remarks>
    /// The row names the request's body type and the failInfo with the text the client received.
    /// An audit failure is logged and does not change the answer.
    /// </remarks>
    private async Task<byte[]> BuildErrorResponseAsync(
        X509Certificate caCert,
        CmpSignerKey caKey,
        PkiHeader? requestHeader,
        CmpRequestContext reqCtx,
        int pkiStatus,
        int failInfo,
        string errorText)
    {
        try
        {
            await _protocolAudit.LogCmpAsync(ErrorOperation, subjectDN: null, certSerial: null,
                keyAlgorithm: null, keySize: null, reqCtx.Ca?.Label ?? reqCtx.CaLabel, reqCtx.TransactionIdHex,
                revocationReason: null, reqCtx.SourceIp,
                success: false, errorMessage: $"{reqCtx.RequestType ?? "unreadable message"}: {errorText} ({FailInfoName(failInfo)})",
                certificateAuthorityId: reqCtx.Ca?.Id, spaceId: reqCtx.Ca?.SpaceId,
                callerPrincipal: reqCtx.CallerPrincipal);
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "CMP error-response audit failed for CA {CaLabel}", reqCtx.CaLabel);
        }

        return BuildErrorResponse(caCert, caKey, requestHeader, reqCtx, pkiStatus, failInfo, errorText);
    }

    /// <summary>
    /// A PKIFailureInfo with the one named bit set, numbered as RFC 4210 section 5.2.3 numbers
    /// them (badAlg is 0, systemFailure 25).
    /// </summary>
    /// <remarks>
    /// BouncyCastle's <c>PkiFailureInfo(int)</c> takes its own bit mask (<c>PkiFailureInfo.BadAlg</c>
    /// is <c>1 &lt;&lt; 7</c>), not a bit number, so passing the RFC numbers to it put the wrong bits on
    /// the wire: badRequest went out as wrongAuthority and badAlg as no bit at all.
    /// </remarks>
    /// <param name="bit">The RFC 4210 bit number.</param>
    internal static PkiFailureInfo FailureInfo(int bit)
    {
        var bytes = new byte[bit / 8 + 1];
        bytes[bit / 8] = (byte)(0x80 >> (bit % 8));
        return new PkiFailureInfo(new DerBitString(bytes, 7 - bit % 8));
    }

    /// <summary>The RFC 4210 name of a request's PKIBody type, for the audit row.</summary>
    private static string BodyTypeName(int type) => type switch
    {
        TypeIr => "ir",
        TypeCr => "cr",
        TypeKur => "kur",
        TypeRr => "rr",
        TypeCertConf => "certConf",
        TypeGenm => "genm",
        _ => $"body type {type}",
    };

    /// <summary>The RFC 4210 name of a PKIFailureInfo bit this responder sends.</summary>
    private static string FailInfoName(int failInfo) => failInfo switch
    {
        FailBadAlg => "badAlg",
        FailBadMessageCheck => "badMessageCheck",
        FailBadRequest => "badRequest",
        FailBadTime => "badTime",
        FailBadDataFormat => "badDataFormat",
        FailNotAuthorized => "notAuthorized",
        FailBadPop => "badPOP",
        FailBadCertTemplate => "badCertTemplate",
        FailSystemFailure => "systemFailure",
        _ => $"failInfo {failInfo}",
    };

    /// <summary>Builds the CMP error message itself; see <see cref="BuildErrorResponseAsync"/>.</summary>
    private byte[] BuildErrorResponse(
        X509Certificate caCert,
        CmpSignerKey caKey,
        PkiHeader? requestHeader,
        CmpRequestContext reqCtx,
        int pkiStatus,
        int failInfo,
        string errorText)
    {
        var statusInfo = new PkiStatusInfo(
            pkiStatus,
            new PkiFreeText(new DerUtf8String(errorText)),
            FailureInfo(failInfo));

        var errorMsgContent = new ErrorMsgContent(statusInfo);
        var responseBody = new PkiBody(TypeError, errorMsgContent);

        if (requestHeader != null)
        {
            return BuildPkiMessage(requestHeader, responseBody, caCert, caKey, reqCtx);
        }

        // No request header available — build a minimal header
        var sender = new GeneralName(caCert.SubjectDN);
        var recipient = new GeneralName(new X509Name("CN=unknown"));

        var headerBuilder = new PkiHeaderBuilder(
            PkiHeader.CMP_2000,
            sender,
            recipient);
        headerBuilder.SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow));

        var header = headerBuilder.Build();
        var pkiMessage = new PkiMessage(header, responseBody);
        return pkiMessage.GetDerEncoded();
    }

    // CAs already warned about signing CMP responses directly, so the warning is once per CA per
    // process rather than once per request. A CA can serve thousands of requests an hour.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<Guid, byte> DirectSignerWarned = new();

    /// <summary>
    /// Resolves the certificate and the signer key reference that sign CMP responses for the
    /// addressed CA: the dedicated CMP signer when one is configured and usable, otherwise the
    /// CA itself. Whether a key is present is asked of the signer while choosing, so an
    /// unregistered signer key falls back to the CA. Null when the CA's own key is not held
    /// either: no other CA's key stands in for it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A CA certificate whose key usage is <c>keyCertSign, cRLSign</c> does not carry
    /// <c>digitalSignature</c>, and OpenSSL refuses such a certificate as a CMP message signer
    /// ("no suitable sender cert"): every signature-protected exchange fails at the client while
    /// PBMAC exchanges, whose responses are MAC-protected, work. A dedicated signer issued from
    /// the CA detail page carries the right bit and is rotated without touching the CA
    /// certificate. The CA-direct path is kept as the fallback so an unconfigured CA still
    /// answers; it warns once per process, and says whether this CA's certificate carries
    /// <c>digitalSignature</c>, since a CA created from a profile that lists it does.
    /// </para>
    /// <para>
    /// The third element is the CA certificate when a delegated signer is in use, for
    /// <c>extraCerts</c>: a client that trusts only the CA needs the issuer alongside the signer
    /// to build the chain.
    /// </para>
    /// </remarks>
    private async Task<(X509Certificate cert, CmpSignerKey key, X509Certificate? signerIssuer)?> ResolveSignerForCaAsync(ResolvedCaContext context)
    {
        if (context.Ca != null)
        {
            var certEntity = await _db.Certificates.FindAsync(context.Ca.CertificateId);
            if (certEntity != null)
            {
                var caCert = CertificateUtil.ParseFromPem(certEntity.Pem);
                var caContext = SigningContext.ForCa(SignerCaller, SigningPurpose.Cmp, context.Ca.Id, context.Ca.SpaceId);
                var held = await _signer.ListKeysAsync(caContext);

                if (context.Ca.CmpSigningCertificateId != null)
                {
                    var signerEntity = await _db.Certificates.AsNoTracking()
                        .FirstOrDefaultAsync(c => c.CertificateId == context.Ca.CmpSigningCertificateId && !c.Revoked);
                    if (signerEntity != null)
                    {
                        var signerCert = CertificateUtil.ParseFromPem(signerEntity.Pem);
                        var now = DateTime.UtcNow;
                        var signerKeyHeld = now >= signerCert.NotBefore && now <= signerCert.NotAfter
                            && X509SignerKeys.Holds(held, signerEntity.CertificateId);
                        if (signerKeyHeld)
                            return (signerCert, new CmpSignerKey(new KeyRef(signerEntity.CertificateId), caContext), caCert);

                        _logger.LogWarning(
                            "CMP signer {SignerId} for CA {CaLabel} is expired or its key is not registered; signing responses with the CA certificate instead.",
                            context.Ca.CmpSigningCertificateId, context.Ca.Label);
                    }
                    else
                    {
                        _logger.LogWarning(
                            "CMP signer {SignerId} for CA {CaLabel} is missing or revoked; signing responses with the CA certificate instead.",
                            context.Ca.CmpSigningCertificateId, context.Ca.Label);
                    }
                }
                else if (DirectSignerWarned.TryAdd(context.Ca.Id, 0))
                {
                    if (CertificateUtil.CarriesDigitalSignature(caCert))
                        _logger.LogWarning(
                            "CA {CaLabel} has no CMP signing certificate. Signature-protected CMP responses will be signed with the CA certificate. " +
                            "Issue a CMP signer from the CA detail page to keep the CA key out of CMP traffic.",
                            context.Ca.Label);
                    else
                        _logger.LogWarning(
                            "CA {CaLabel} has no CMP signing certificate. Signature-protected CMP responses will be signed with the CA certificate, " +
                            "which lacks digitalSignature and is rejected by OpenSSL-based clients. Issue one from the CA detail page.",
                            context.Ca.Label);
                }

                if (X509SignerKeys.Holds(held, certEntity.CertificateId))
                    return (caCert, new CmpSignerKey(new KeyRef(certEntity.CertificateId), caContext), null);
            }
        }

        return null;
    }

    /// <summary>
    /// The refusal of a CMP request for an ML-KEM key, naming the routes that issue one. CMP
    /// proves possession of a KEM key only by the encrypted-certificate route of RFC 9810, which
    /// is not built.
    /// </summary>
    /// <param name="algorithm">The ML-KEM parameter set the request names.</param>
    internal static string KemNotEnrolledByCmp(string algorithm)
        => $"An {algorithm} key cannot sign, and CMP does not enroll ML-KEM keys yet. Request an ML-KEM certificate with a key the CA "
           + "generates: in the console under Request Certificate (/user/request), or with POST /api/v1/user/requests/request-with-key.";

    /// <summary>
    /// Maps a CertTemplate public key's algorithm OID to the algorithm and size the request row
    /// records. Static, and logging through the logger it is given rather than the service's, so
    /// the reading of a CertTemplate can be exercised without a service; see
    /// <see cref="BuildSubmission"/>. An ML-KEM key is refused with <see cref="KemNotEnrolledByCmp"/>.
    /// </summary>
    /// <param name="algOid">The SubjectPublicKeyInfo algorithm OID.</param>
    /// <param name="publicKeyInfo">The key itself, for the size or curve.</param>
    /// <param name="logger">Where a parse failure is reported, when there is one to report it to.</param>
    internal static (string algorithm, string size) MapKeyAlgorithm(
        string algOid, SubjectPublicKeyInfo publicKeyInfo, Microsoft.Extensions.Logging.ILogger? logger = null)
    {
        return algOid switch
        {
            "1.2.840.113549.1.1.1" => ("RSA", EstimateRsaKeySize(publicKeyInfo, logger)),
            "1.2.840.10045.2.1" => ("ECDSA", EstimateEcKeySize(publicKeyInfo, logger)),
            "1.3.101.112" => ("Ed25519", "256"),
            "1.3.101.113" => ("Ed448", "456"),
            _ when KeyAlgorithmPolicy.PostQuantumOids.Contains(algOid) => (PostQuantumKeyName(publicKeyInfo, logger), "0"),
            _ when CompositeMlDsaAlgorithm.FindByOid(algOid) is { } composite => (CompositeKeyName(composite, publicKeyInfo, logger), "0"),
            _ when ModularCA.Shared.Signing.Kem.MlKem.NameOfOid(algOid) is { } mlKem => throw new InvalidOperationException(KemNotEnrolledByCmp(mlKem)),
            _ => throw new InvalidOperationException($"Unsupported key algorithm OID '{algOid}' in CMP request")
        };
    }

    /// <summary>
    /// The product name of a Composite ML-DSA key ("MLDSA65-ECDSA-P384-SHA512"), which is the one
    /// name the request row records for it: a composite key has no size or curve of its own. A
    /// key that names a composite algorithm and does not decode as one, or one of an algorithm
    /// the library does not support, is refused.
    /// </summary>
    /// <param name="composite">The algorithm the SubjectPublicKeyInfo names.</param>
    /// <param name="publicKeyInfo">The key to name.</param>
    /// <param name="logger">Where a parse failure is reported, when there is one to report it to.</param>
    private static string CompositeKeyName(CompositeMlDsaAlgorithm composite, SubjectPublicKeyInfo publicKeyInfo, Microsoft.Extensions.Logging.ILogger? logger)
    {
        try
        {
            if (composite.IsSupported && KeyCodec.PublicKey(publicKeyInfo) is CompositeMlDsaPublicKey key)
                return KeyAlgorithmPolicy.DetectKeyAlgorithm(key);
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "CMP could not parse a Composite ML-DSA SubjectPublicKeyInfo; rejecting the request.");
        }
        throw new InvalidOperationException($"Unable to read the {composite.ProductName} public key in the CMP request.");
    }

    /// <summary>
    /// The parameter set of an ML-DSA or SLH-DSA key ("ML-DSA-65", "SLH-DSA-SHA2-128F"), read from
    /// the key itself. A key that does not parse as one is refused.
    /// </summary>
    /// <param name="publicKeyInfo">The key to name.</param>
    /// <param name="logger">Where a parse failure is reported, when there is one to report it to.</param>
    private static string PostQuantumKeyName(SubjectPublicKeyInfo publicKeyInfo, Microsoft.Extensions.Logging.ILogger? logger)
    {
        try
        {
            var name = KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKey(publicKeyInfo));
            if (name.StartsWith("ML-DSA-", StringComparison.Ordinal) || name.StartsWith("SLH-DSA-", StringComparison.Ordinal))
                return name;
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "CMP could not parse a post-quantum SubjectPublicKeyInfo; rejecting the request.");
        }
        throw new InvalidOperationException("Unable to read the post-quantum public key in the CMP request.");
    }

    /// <summary>
    /// Extracts the RSA modulus bit-length from a <see cref="SubjectPublicKeyInfo"/>.
    /// Previously a parse failure was swallowed and the method
    /// defaulted to "2048", which let sub-2048-bit keys slip past key-strength policy.
    /// Now throws <see cref="InvalidOperationException"/> on parse failure so the caller
    /// rejects the enrollment rather than silently accepting a weak key.
    /// </summary>
    /// <param name="publicKeyInfo">The key to measure.</param>
    /// <param name="logger">Where a parse failure is reported, when there is one to report it to.</param>
    private static string EstimateRsaKeySize(SubjectPublicKeyInfo publicKeyInfo, Microsoft.Extensions.Logging.ILogger? logger)
    {
        try
        {
            var keyParams = KeyCodec.PublicKey(publicKeyInfo);
            if (keyParams is Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters rsa)
                return rsa.Modulus.BitLength.ToString();
            throw new InvalidOperationException(
                $"CMP public key parsed as non-RSA type '{keyParams?.GetType().Name ?? "null"}' under RSA OID.");
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            logger?.LogWarning(ex,
                "CMP EstimateRsaKeySize failed to parse SubjectPublicKeyInfo; rejecting request to fail closed on key-size policy.");
            throw new InvalidOperationException(
                "Unable to determine RSA key size from CMP request; rejecting to enforce key-strength policy.", ex);
        }
    }

    /// <summary>
    /// Extracts the named EC curve from a <see cref="SubjectPublicKeyInfo"/>.
    /// Previously a parse failure was swallowed and the method
    /// defaulted to "P-256", which could allow non-compliant curves to bypass policy.
    /// Now throws <see cref="InvalidOperationException"/> on parse failure so the caller
    /// rejects the enrollment rather than silently accepting an unknown curve.
    /// </summary>
    /// <param name="publicKeyInfo">The key whose curve is read.</param>
    /// <param name="logger">Where a parse failure is reported, when there is one to report it to.</param>
    private static string EstimateEcKeySize(SubjectPublicKeyInfo publicKeyInfo, Microsoft.Extensions.Logging.ILogger? logger)
    {
        try
        {
            var algParams = publicKeyInfo.Algorithm.Parameters;
            if (algParams is DerObjectIdentifier oid)
            {
                return oid.Id switch
                {
                    "1.2.840.10045.3.1.7" => "P-256",
                    "1.3.132.0.34" => "P-384",
                    "1.3.132.0.35" => "P-521",
                    _ => throw new InvalidOperationException(
                        $"Unsupported EC curve OID '{oid.Id}' in CMP request")
                };
            }
            throw new InvalidOperationException(
                "EC SubjectPublicKeyInfo missing named-curve OID parameters; rejecting CMP request.");
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            logger?.LogWarning(ex,
                "CMP EstimateEcKeySize failed to parse SubjectPublicKeyInfo; rejecting request to fail closed on curve policy.");
            throw new InvalidOperationException(
                "Unable to determine EC curve from CMP request; rejecting to enforce curve policy.", ex);
        }
    }

    private static ModularCA.Shared.Enums.RevocationReason MapCrlReason(int reason)
    {
        return reason switch
        {
            0 => ModularCA.Shared.Enums.RevocationReason.Unspecified,
            1 => ModularCA.Shared.Enums.RevocationReason.KeyCompromise,
            2 => ModularCA.Shared.Enums.RevocationReason.CACompromise,
            3 => ModularCA.Shared.Enums.RevocationReason.AffiliationChanged,
            4 => ModularCA.Shared.Enums.RevocationReason.Superseded,
            5 => ModularCA.Shared.Enums.RevocationReason.CessationOfOperation,
            6 => ModularCA.Shared.Enums.RevocationReason.CertificateHold,
            9 => ModularCA.Shared.Enums.RevocationReason.PrivilegeWithdrawn,
            10 => ModularCA.Shared.Enums.RevocationReason.AaCompromise,
            _ => ModularCA.Shared.Enums.RevocationReason.Unspecified
        };
    }

    /// <summary>
    /// Validates Proof of Possession per RFC 4210 §5.2.1 / §5.2.8.2. POP types:
    /// raVerified(0), signature(1), keyEncipherment(2), keyAgreement(3).
    /// Encryption-only POP (keyEncipherment / keyAgreement) returns a clear error
    /// string instead of a silent reject — full challenge/response POP is deferred.
    /// Security fix (RFC 4210 §5.2.8.2): <c>raVerified</c> is now only accepted when
    /// the surrounding CMP message was authenticated AND the authenticated principal is
    /// explicitly flagged as an authorized RA on the request context. Prior behavior
    /// unconditionally trusted <c>raVerified</c>, letting an attacker with access to an
    /// unprotected-IR-accepting endpoint skip POP entirely and obtain a certificate for
    /// a public key they did not control. Caller receives a
    /// <see cref="FailBadPop"/> PKIFailureInfo so the wire-level failure matches the
    /// semantic reason (bad proof-of-possession) rather than a generic bad-request.
    /// A template over an ML-KEM key is refused before any proof is looked at, with
    /// <see cref="KemNotEnrolledByCmp"/>.
    /// </summary>
    /// <returns>
    /// Tuple of (Ok, Error, PkiFailureInfo). <c>PkiFailureInfo</c> is the RFC 4210
    /// §5.2.3 bit to set when <c>Ok</c> is <c>false</c>. Defaults to <see cref="FailBadRequest"/>
    /// for legacy parity; POP-specific failures emit <see cref="FailBadPop"/>.
    /// </returns>
    private static (bool Ok, string? Error, int PkiFailureInfo) ValidateProofOfPossession(
        CertReqMsg reqMsg, CertRequest certReq, CmpRequestContext reqCtx)
    {
        var popo = reqMsg.Pop;

        // An ML-KEM key, whatever proof is offered: it cannot sign, and the encrypted-certificate
        // proof is not built. The sentence names the routes that do issue one.
        if (ModularCA.Shared.Signing.Kem.MlKem.NameOfOid(certReq.CertTemplate.PublicKey?.Algorithm.Algorithm.Id) is { } mlKem)
            return (false, KemNotEnrolledByCmp(mlKem), FailBadPop);

        if (popo == null)
            return (false, "Missing proof-of-possession (POP) structure.", FailBadPop);

        var popType = popo.Type;

        switch (popType)
        {
            case ProofOfPossession.TYPE_RA_VERIFIED:
                // RFC 4210 §5.2.8.2: raVerified is an RA vouching for POP on behalf of
                // the end-entity. Accepting it on an unprotected message lets anyone
                // bypass POP entirely. Require (a) the message itself was authenticated
                // and (b) the authenticated principal is explicitly flagged as an RA.
                if (reqCtx.ProtectionMode == CmpProtectionMode.None)
                {
                    return (false,
                        "raVerified proof-of-possession requires an authenticated CMP message.",
                        FailBadPop);
                }
                if (!reqCtx.IsAuthorizedRa)
                {
                    // No RA-authorization mechanism is wired up yet (no thumbprint
                    // allowlist, no RA group membership check). Fail closed rather than
                    // letting any signed/PBMAC peer assert raVerified for arbitrary keys.
                    return (false,
                        "raVerified proof-of-possession is only accepted from an authorized RA principal.",
                        FailBadPop);
                }
                return (true, null, 0);

            case ProofOfPossession.TYPE_SIGNING_KEY:
                try
                {
                    var popSigning = PopoSigningKey.GetInstance(popo.Object);
                    var algId = popSigning.AlgorithmIdentifier;
                    var signature = popSigning.Signature.GetBytes();

                    var certReqDer = certReq.GetDerEncoded();

                    var certTemplate = certReq.CertTemplate;
                    var pubKeyInfo = certTemplate.PublicKey;
                    if (pubKeyInfo == null)
                        return (false, "CertTemplate has no public key for POP verification.", FailBadPop);

                    var pubKey = KeyCodec.PublicKey(pubKeyInfo);

                    return SignatureVerification.VerifyRaw(algId, pubKey, certReqDer, signature)
                        ? (true, null, 0)
                        : (false, "POP signature verification failed.", FailBadPop);
                }
                catch
                {
                    return (false, "POP signature could not be verified.", FailBadPop);
                }

            case ProofOfPossession.TYPE_KEY_ENCIPHERMENT:
            case ProofOfPossession.TYPE_KEY_AGREEMENT:
                // Deferred — explicit error instead of silent reject.
                return (false, "encryption-only CMP enrollment is not yet supported; use key-with-signing-capability for now", FailBadPop);

            default:
                return (false, $"Unsupported POP type: {popType}", FailBadPop);
        }
    }
}
