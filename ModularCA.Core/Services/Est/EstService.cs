using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Database;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using System.Text.Json;
using ModularCA.Shared.Errors;

namespace ModularCA.Core.Services.Est;

/// <summary>
/// Thrown when an EST enrollment request requires manual approval before issuance.
/// The controller should catch this and return HTTP 202 Accepted.
/// </summary>
public class EstPendingApprovalException : Exception
{
    public EstPendingApprovalException(string message) : base(message) { }
}

/// <summary>
/// Implements the EST (Enrollment over Secure Transport) protocol for certificate enrollment and renewal.
/// </summary>
public class EstService : IEstService, IEnrollmentProtocol
{
    /// <summary>The protocol name as per-CA protocol configuration and audit rows record it.</summary>
    public const string Protocol = "EST";

    /// <inheritdoc />
    string IEnrollmentProtocol.Name => Protocol;

    /// <summary>
    /// What EST offers here: first issuance, and re-enrollment on the certificate the client
    /// already holds (RFC 7030 4.2.1 and 4.2.2).
    /// </summary>
    /// <remarks>
    /// Not <see cref="EnrollmentCapabilities.Poll"/> or <see cref="EnrollmentCapabilities.Collect"/>:
    /// an approval-gated EST request is answered 202 and RFC 7030 has the client retry the whole
    /// enrollment rather than ask after the one it made. Not
    /// <see cref="EnrollmentCapabilities.ServerKeyGeneration"/> either; <c>/serverkeygen</c> is not
    /// implemented.
    /// </remarks>
    EnrollmentCapabilities IEnrollmentProtocol.Capabilities =>
        EnrollmentCapabilities.Enroll | EnrollmentCapabilities.ReEnroll;

    private readonly ModularCADbContext _db;
    private readonly IKeystoreCertificates _keystore;
    private readonly ICaResolverService _caResolver;
    private readonly IProtocolAuditService _protocolAudit;
    private readonly RequestProfileValidationService _requestProfileValidation;
    private readonly ISecurityPolicyService _securityPolicy;
    private readonly IEnrollmentPipeline _pipeline;
    private readonly ILogger<EstService> _logger;

    /// <summary>
    /// Constructs the EST protocol service. Takes <see cref="ISecurityPolicyService"/> so
    /// re-enrollment's client-certificate chain build honours the same
    /// <see cref="ModularCA.Shared.Entities.SecurityPolicyEntity.RequireMtlsOcspCheck"/> switch
    /// the mTLS login path uses, instead of EST having its own implicit revocation policy.
    /// <para>
    /// Takes <see cref="IEnrollmentPipeline"/> rather than issuance, authorization and profile
    /// resolution separately: the middle of an enrollment is the same work in every protocol, and
    /// this service now supplies only what is EST's own — decoding the request, binding it to the
    /// credential that was presented, and rendering PKCS#7.
    /// </para>
    /// </summary>
    public EstService(
        ModularCADbContext db,
        IKeystoreCertificates keystore,
        ICaResolverService caResolver,
        IProtocolAuditService protocolAudit,
        RequestProfileValidationService requestProfileValidation,
        ISecurityPolicyService securityPolicy,
        IEnrollmentPipeline pipeline,
        ILogger<EstService> logger)
    {
        _db = db;
        _keystore = keystore;
        _caResolver = caResolver;
        _protocolAudit = protocolAudit;
        _requestProfileValidation = requestProfileValidation;
        _securityPolicy = securityPolicy;
        _pipeline = pipeline;
        _logger = logger;
    }

    /// <summary>
    /// EST <c>/cacerts</c> (RFC 7030 4.1): the CA certificates of the issuance path, from the
    /// signing profile's issuer up to the root, excluding unrelated certificates such as the
    /// system signing certificate. After a root re-key the root's rollover set (RFC 4210 4.4,
    /// <see cref="ModularCA.Core.Helpers.CaKeyRing.RolloverSetAsync"/>) is added: the root's
    /// certificate over each in-service key and the link certificates between them, so a client
    /// holding either root certificate can move to the other. The root's cross-certificates in
    /// service (<see cref="ModularCA.Core.Helpers.CaKeyRing.CrossCertificatesAsync"/>) are added
    /// too, so a client that trusts the other root builds a path. With no signing profile issuer,
    /// or an issuer with no stored certificate, it is refused with an
    /// <see cref="InvalidOperationException"/> after an unsuccessful <c>EstCaCertsRejected</c>
    /// audit row: it used to fall back to every trusted authority, every CA of the instance and
    /// every imported anchor, which told a client to trust CAs that are not its issuer's. A CA out
    /// of service (disabled, in a disabled space or beneath a disabled CA) answers as before:
    /// providing its certificates counts as answering (<see cref="CaServiceRule"/>).
    /// </summary>
    public async Task<byte[]> GetCaCertsAsync(string? caLabel = null, string? sourceIp = null)
    {
        var context = await _caResolver.ResolveInAnyStateAsync(caLabel, "EST");
        var signingProfile = await _db.SigningProfiles.FindAsync(context.SigningProfileId);

        var rows = signingProfile?.IssuerId is Guid issuerId
            ? await ModularCA.Core.Helpers.IssuerChainResolver.ServedChainAsync(_db, issuerId)
            : [];
        if (rows.Count == 0)
        {
            var reason = signingProfile?.IssuerId == null
                ? $"The EST signing profile of CA '{context.Ca.Name}' names no issuing CA certificate, so there is no chain to return. Choose one of the CA's signing profiles in Protocol Configuration."
                : $"The issuing CA certificate of CA '{context.Ca.Name}' is not stored, so there is no chain to return.";
            _logger.LogWarning("EST cacerts at CA {CaLabel} refused: {Reason}", context.Ca.Label, reason);
            await _protocolAudit.LogEstAsync(CaCertsRejectedOperation, null, null, null, null, context.Ca.Label, sourceIp,
                success: false, errorMessage: reason, certificateAuthorityId: context.Ca.Id, spaceId: context.Ca.SpaceId);
            throw new InvalidOperationException(reason);
        }
        var root = rows.LastOrDefault(r => r.IssuerCertificateId == r.CertificateId || string.Equals(r.SubjectDN, r.Issuer, StringComparison.OrdinalIgnoreCase));
        // A root the start-time pass has not given a key generation yet is found by its CA row.
        var rootCaId = root == null
            ? null
            : (await ModularCA.Core.Helpers.CaKeyRing.GenerationOfCertificateAsync(_db, root.CertificateId))?.CertificateAuthorityId
              ?? await _db.CertificateAuthorities.AsNoTracking()
                  .Where(c => c.CertificateId == root.CertificateId && !c.IsSshCa)
                  .Select(c => (Guid?)c.Id)
                  .FirstOrDefaultAsync();
        if (rootCaId is Guid caId)
        {
            rows.AddRange(await ModularCA.Core.Helpers.CaKeyRing.RolloverSetAsync(_db, caId, DateTime.UtcNow));
            rows.AddRange((await ModularCA.Core.Helpers.CaKeyRing.CrossCertificatesAsync(_db, caId, DateTime.UtcNow)).Select(c => c.Certificate));
        }
        var seen = new HashSet<Guid>();
        var caCerts = rows.Where(r => seen.Add(r.CertificateId)).Select(r => CertificateUtil.ParseFromPem(r.Pem)).ToList();
        return Pkcs7Util.BuildCertsOnly(caCerts);
    }

    /// <summary>
    /// Performs EST simple enrollment by decoding the base64-encoded CSR, resolving the CA context
    /// and certificate/signing profiles, issuing the certificate, and returning the result as PKCS#7.
    /// </summary>
    public Task<byte[]> SimpleEnrollAsync(string base64Csr, string? caLabel = null, string? sourceIp = null,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert = null, bool isAuthenticated = false,
        string? callerUsername = null)
        => SimpleEnrollCoreAsync(base64Csr, caLabel, sourceIp, clientCert, isAuthenticated, callerUsername,
            presentedCertVerified: false);

    /// <summary>
    /// The EST half of an enrollment, shared by <see cref="SimpleEnrollAsync"/> and
    /// <see cref="SimpleReenrollAsync"/>: decode the request, bind it to the credential that was
    /// presented, hand it to <see cref="IEnrollmentPipeline"/>, and render what comes back.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Everything between authorization and issuance — resolving the CA, refusing a disabled
    /// protocol, authorizing the caller, resolving the profiles, validating the names, recording
    /// the request, issuing it or taking it under submission, and auditing the outcome — is the
    /// pipeline's, and is the same sequence every protocol runs. What stays here is what is EST's
    /// own: base64 and PKCS#10 decoding, the identity binding below, the SAN binding once the
    /// profile is known, the EST audit shape, and PKCS#7 rendering.
    /// </para>
    /// <para>
    /// The CSR is parsed before the submission is built, but a parse failure is held and raised
    /// from the post-authorization check rather than thrown here. EST has always authorized before
    /// it read the request, so an unauthorized caller is told they are unauthorized whatever their
    /// CSR contains — and that refusal is the one that reaches the EST audit tab.
    /// </para>
    /// <para>
    /// The pipeline audits what it issues, pends and refuses, but not a
    /// <see cref="EnrollmentOutcome.Failed"/> configuration fault (no certificate profile, a
    /// configured profile row missing). That row is written here, an <c>EstEnrollRejected</c>
    /// carrying the fault's sentence, so the failure reaches the EST tab and not only the log.
    /// </para>
    /// </remarks>
    /// <param name="presentedCertVerified">
    /// True when the caller has already proven that <paramref name="clientCert"/> chains to the
    /// target CA and is unrevoked, as re-enrollment does before it gets here. False for a direct
    /// enrollment, which must prove it itself. Before this flag existed, direct enrollment never
    /// proved it at all: the TLS handshake had validated the certificate against <em>some</em>
    /// trust anchor, and this method trusted that a certificate was present. A human login
    /// certificate satisfied <c>EstRequireClientCert</c>; a device certificate from one CA
    /// enrolled at another; a revoked certificate enrolled a replacement for itself.
    /// </param>
    /// <param name="renewal">For a re-enrollment, the presented certificate's row, which the request renews; null otherwise.</param>
    private async Task<byte[]> SimpleEnrollCoreAsync(string base64Csr, string? caLabel, string? sourceIp,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert, bool isAuthenticated,
        string? callerUsername, bool presentedCertVerified, EnrollmentRenewal? renewal = null)
    {
        try
        {
            return await SimpleEnrollStepsAsync(base64Csr, caLabel, sourceIp, clientCert, isAuthenticated, callerUsername, presentedCertVerified, renewal);
        }
        catch (Exception ex) when (!_auditRowWritten && ex is not OperationCanceledException)
        {
            // Every refusal the steps know of writes its own row before it throws. One that
            // reaches here unrecorded (a CA that cannot be resolved, a profile that does not suit
            // the request, a fault nobody foresaw) was answered with a fixed sentence and left
            // nothing in the console: the reason was in the log file alone.
            try
            {
                await AuditEstAsync(presentedCertVerified ? "EstReenrollRejected" : "EstEnrollRejected", null, null,
                    null, null, caLabel, sourceIp, success: false,
                    errorMessage: Truncate($"{ex.GetType().Name}: {ex.Message}", 500),
                    callerPrincipal: !string.IsNullOrEmpty(callerUsername) ? $"basic:{callerUsername}" : null);
            }
            catch (Exception auditFault)
            {
                _logger.LogError(auditFault, "The audit row of a refused EST enrollment could not be written");
            }
            throw;
        }
    }

    /// <summary>Whether this request has written an EST audit row yet. The service is scoped to one request.</summary>
    private bool _auditRowWritten;

    /// <summary>
    /// Writes an EST audit row and notes that this request has one, so that
    /// <see cref="SimpleEnrollCoreAsync"/> can tell a refusal that was recorded from one that was not.
    /// </summary>
    private Task AuditEstAsync(string operation, string? subjectDN, string? certSerial,
        string? keyAlgorithm, string? keySize, string? caLabel, string? sourceIp,
        bool success = true, string? errorMessage = null,
        Guid? certificateAuthorityId = null, Guid? spaceId = null,
        string? callerPrincipal = null)
    {
        _auditRowWritten = true;
        return _protocolAudit.LogEstAsync(operation, subjectDN, certSerial, keyAlgorithm, keySize, caLabel, sourceIp,
            success, errorMessage, certificateAuthorityId, spaceId, callerPrincipal);
    }

    /// <summary>Audit operation recorded for a <c>/cacerts</c> refused because no issuing CA certificate resolves.</summary>
    private const string CaCertsRejectedOperation = "EstCaCertsRejected";

    /// <summary>The first <paramref name="max"/> characters of <paramref name="text"/>.</summary>
    private static string Truncate(string text, int max) => text.Length <= max ? text : text[..max];

    /// <summary>The steps of <see cref="SimpleEnrollCoreAsync"/>, which adds the audit row of a refusal that wrote none.</summary>
    private async Task<byte[]> SimpleEnrollStepsAsync(string base64Csr, string? caLabel, string? sourceIp,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert, bool isAuthenticated,
        string? callerUsername, bool presentedCertVerified, EnrollmentRenewal? renewal)
    {
        var csrPem = DecodeCsrFromBase64(base64Csr);

        var parsedCsr = new CertificateUtil.ParsedCsrInfo();
        System.Runtime.ExceptionServices.ExceptionDispatchInfo? parseFailure = null;
        try
        {
            parsedCsr = CertificateUtil.ParseCsr(csrPem);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            parseFailure = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(ex);
        }
        catch (Exception ex)
        {
            // Whatever the ASN.1 or key decoding threw (a Composite ML-DSA key that does not decode
            // throws InvalidKeyException), the request is one that cannot be read: a 400, not a fault.
            parseFailure = System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(
                new InvalidRequestException($"The CSR could not be read ({ex.GetType().Name})."));
        }

        // Set by the identity binding when the caller authenticated with a username; the SAN
        // binding below needs it, and it is only known once the binding has run.
        string? basicBoundUsername = null;

        var submission = new EnrollmentSubmission
        {
            Protocol = Protocol,
            CaLabel = caLabel,
            SourceIp = sourceIp,
            Renewal = renewal,
            Caller = new EnrollmentCaller(
                Principal: AuditPrincipal(clientCert, callerUsername),
                AuthMethod: clientCert != null
                    ? EnrollmentAuthMethod.ClientCertificate
                    : isAuthenticated ? EnrollmentAuthMethod.HttpCredential : EnrollmentAuthMethod.None,
                IsVerified: isAuthenticated,
                Username: callerUsername,
                ClientCertificate: clientCert),
            Request = new EnrollmentRequestMaterial
            {
                CsrPem = csrPem,
                Subject = parsedCsr.SubjectName,
                SubjectAlternativeNames = parsedCsr.SubjectAlternativeNames,
                KeyAlgorithm = parsedCsr.KeyAlgorithm,
                KeySize = parsedCsr.KeySize,
                SignatureAlgorithm = parsedCsr.SignatureAlgorithm,
            },
            AfterAuthorization = async authorized =>
            {
                parseFailure?.Throw();
                basicBoundUsername = await BindCallerIdentityAsync(
                    parsedCsr, caLabel, sourceIp, clientCert, isAuthenticated, callerUsername, presentedCertVerified);
                // EST binds the request to the credential; it never replaces what the request says,
                // so what it was given is what the middle goes on with.
                return authorized;
            },
            AfterProfileValidation = async policy =>
            {
                if (basicBoundUsername != null)
                {
                    await EnforceBasicAuthSanBindingAsync(
                        parsedCsr, basicBoundUsername, policy.RequestProfileId, caLabel, sourceIp);
                }
            },
            Audit = record => WriteEstAuditAsync(record, caLabel, sourceIp, clientCert, callerUsername, reenroll: presentedCertVerified),
        };

        var outcome = await _pipeline.SubmitAsync(submission);
        switch (outcome)
        {
            case EnrollmentOutcome.Issued issued:
                return BuildCertResponsePkcs7(issued);

            // RFC 7030 4.2.3: the controller turns this into 202 Accepted.
            case EnrollmentOutcome.Pending:
                throw new EstPendingApprovalException("Certificate request requires approval");

            // Already audited, by the writer above. A compromised key is the one refusal the
            // client is told about: it needs a new key, and is not told which certificate it was.
            case EnrollmentOutcome.Refused { Reason: EnrollmentRefusalReason.KeyCompromised }:
                throw CompromisedKeyGuard.Refusal();
            case EnrollmentOutcome.Refused refused:
                throw new InvalidOperationException(refused.Message);

            // A configuration fault, not a decision about the request. The middle does not audit
            // one, so the row is written here, as SCEP writes it, against the request as it
            // arrived.
            case EnrollmentOutcome.Failed failed:
                _logger.LogWarning("EST enrollment at CA {CaLabel} failed: {Reason}", caLabel, failed.Message);
                await AuditEstAsync(presentedCertVerified ? "EstReenrollRejected" : "EstEnrollRejected", parsedCsr.SubjectName, null,
                    parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                    success: false, errorMessage: failed.Message,
                    callerPrincipal: AuditPrincipal(clientCert, callerUsername));
                throw new InvalidOperationException(failed.Message);

            default:
                throw new InvalidOperationException("Unrecognized enrollment outcome.");
        }
    }

    /// <summary>
    /// Cross-checks the CSR's subject and SANs against the identity the caller authenticated as,
    /// and returns the username the SAN binding should later hold the request to, or null when the
    /// caller authenticated with a certificate instead.
    /// </summary>
    /// <remarks>
    /// A client authenticated as "alice" must NOT be able to submit a CSR with subject
    /// CN=root-admin and receive it. The request profile can still override patterns downstream,
    /// but the caller-identity binding is enforced here so privilege escalation via EST is closed
    /// by default. Every refusal writes its own EST audit row before throwing, which is why this
    /// runs as the protocol's own check rather than as part of the shared middle.
    /// </remarks>
    private async Task<string?> BindCallerIdentityAsync(
        CertificateUtil.ParsedCsrInfo parsedCsr, string? caLabel, string? sourceIp,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert,
        bool isAuthenticated, string? callerUsername, bool presentedCertVerified)
    {
        if (clientCert != null)
        {
            // The identity binding below trusts this certificate's CN and SANs. That trust is only
            // warranted once the certificate is known to have been issued by the CA being enrolled
            // against, and not since revoked. The handshake cannot establish either: it validates
            // against an anchor set, not a target, and runs revocation Offline with unknown status
            // tolerated.
            if (!presentedCertVerified)
            {
                await VerifyPresentedCertificateAsync(clientCert, caLabel,
                    reason => ThrowEnrollRejectedAsync(reason, caLabel, sourceIp, clientCert));
            }

            // Gather the client cert's subject CN + SANs. Any parse failure in these
            // extractors fails closed (they throw InvalidOperationException) — we emit
            // the EstEnrollRejected audit before propagating so the operator can trace
            // the rejection.
            string? clientCn;
            List<string> clientSans;
            string? csrCn;
            try
            {
                clientCn = ExtractCommonName(clientCert.Subject);
                clientSans = ExtractClientCertSans(clientCert);
                csrCn = ExtractCommonName(parsedCsr.SubjectName);
            }
            catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
            {
                await AuditEstAsync("EstEnrollRejected", parsedCsr.SubjectName, null,
                    parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                    success: false, errorMessage: $"Malformed identity input: {ex.Message}",
                    callerPrincipal: $"mtls:{clientCert.Subject ?? "?"}");
                throw;
            }

            bool subjectOk = string.IsNullOrEmpty(csrCn)
                || (clientCn != null && string.Equals(csrCn, clientCn, StringComparison.OrdinalIgnoreCase));

            bool sansOk = CsrSansHeldByClient(parsedCsr.SubjectAlternativeNames, clientSans);

            if (!subjectOk || !sansOk)
            {
                await AuditEstAsync("EstEnrollRejected", parsedCsr.SubjectName, null,
                    parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                    success: false, errorMessage: "CSR subject/SAN does not match mTLS client identity",
                    callerPrincipal: $"mtls:{clientCn ?? "?"}");
                throw new InvalidOperationException(
                    "CSR subject or SANs do not match the authenticated mTLS client identity.");
            }

            return null;
        }

        if (isAuthenticated && !string.IsNullOrEmpty(callerUsername))
        {
            // HTTP Basic / bearer path: CSR CN must match the authenticated username.
            // The SANs are bound further down, once the request profile is known.
            string? csrCn;
            try
            {
                csrCn = ExtractCommonName(parsedCsr.SubjectName);
            }
            catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
            {
                await AuditEstAsync("EstEnrollRejected", parsedCsr.SubjectName, null,
                    parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                    success: false, errorMessage: $"Malformed CSR DN: {ex.Message}",
                    callerPrincipal: $"basic:{callerUsername}");
                throw;
            }
            if (!string.IsNullOrEmpty(csrCn) &&
                !string.Equals(csrCn, callerUsername, StringComparison.OrdinalIgnoreCase))
            {
                await AuditEstAsync("EstEnrollRejected", parsedCsr.SubjectName, null,
                    parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                    success: false, errorMessage: "CSR CN does not match authenticated username",
                    callerPrincipal: $"basic:{callerUsername}");
                throw new InvalidOperationException(
                    "CSR CN does not match the authenticated caller username.");
            }
            return callerUsername;
        }

        if (isAuthenticated)
        {
            // Authenticated, no client certificate, and no username could be resolved. There is
            // nothing to bind the CSR to, so the subject and SAN checks above would be skipped
            // entirely and the caller could enroll any identity.
            //
            // This is the shape of the original defect: the caller name arrived null because the
            // controller read a claim the token never carried, and the binding quietly did not
            // apply. Refuse rather than fall through, so a future mis-wiring fails visibly
            // instead of silently disabling the control.
            await AuditEstAsync("EstEnrollRejected", parsedCsr.SubjectName, null,
                parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                success: false, errorMessage: "Authenticated caller has no resolvable username to bind the CSR to",
                callerPrincipal: "unknown");
            throw new InvalidOperationException(
                "Authenticated EST caller could not be identified; enrollment refused.");
        }

        return null;
    }

    /// <summary>
    /// How the EST audit tab names the caller: the mTLS subject when a certificate was presented,
    /// otherwise the authenticated username, otherwise nothing.
    /// </summary>
    private static string? AuditPrincipal(
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert, string? callerUsername)
        => clientCert != null ? $"mtls:{clientCert.Subject}"
            : !string.IsNullOrEmpty(callerUsername) ? $"basic:{callerUsername}" : null;

    /// <summary>
    /// Writes the pipeline's shared audit fields as an EST row, in EST's own operation names.
    /// </summary>
    /// <remarks>
    /// The audit tables are per protocol, so the pipeline supplies the facts and this decides the
    /// shape. A refusal reached before the request was read — an unknown CA, a disabled protocol,
    /// an unauthorized caller — carries no subject or key detail, because EST authorizes before it
    /// parses and has never claimed to know what such a request asked for. A refusal after that
    /// carries the request's own details and no principal, which is the row a rejected enrollment
    /// has always produced.
    /// <para>
    /// A re-enrollment is named as one: <c>SimpleReenroll</c>, <c>SimpleReenroll-PendingApproval</c>
    /// and <c>EstReenrollRejected</c>. Both operations share this path, and every row it wrote was
    /// named after enrollment, so a renewal could not be told from a first enrollment on the EST tab.
    /// </para>
    /// </remarks>
    /// <param name="reenroll">True when the request came in as <c>/simplereenroll</c>.</param>
    private Task WriteEstAuditAsync(EnrollmentAuditRecord record, string? caLabel, string? sourceIp,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert, string? callerUsername,
        bool reenroll)
        => record.Event switch
        {
            EnrollmentAuditEvent.Issued => AuditEstAsync(reenroll ? "SimpleReenroll" : "SimpleEnroll", record.Subject,
                record.SerialNumber, record.KeyAlgorithm, record.KeySize, caLabel, sourceIp),

            EnrollmentAuditEvent.Pending => AuditEstAsync(
                reenroll ? "SimpleReenroll-PendingApproval" : "SimpleEnroll-PendingApproval",
                record.Subject, null, record.KeyAlgorithm, record.KeySize, caLabel, sourceIp),

            _ when RefusedBeforeTheRequestWasRead(record.Reason) => AuditEstAsync(
                reenroll ? "EstReenrollRejected" : "EstEnrollRejected", null, null, null, null, caLabel, sourceIp,
                success: false, errorMessage: record.Message ?? "Enrollment not authorized",
                callerPrincipal: AuditPrincipal(clientCert, callerUsername)),

            _ => AuditEstAsync(reenroll ? "EstReenrollRejected" : "EstEnrollRejected", record.Subject, null,
                record.KeyAlgorithm, record.KeySize, caLabel, sourceIp,
                success: false, errorMessage: record.Message ?? "Enrollment refused"),
        };

    /// <summary>
    /// Whether a refusal reason is one the pipeline reaches before the request itself is looked
    /// at, and whose audit row therefore names the caller rather than the request.
    /// </summary>
    private static bool RefusedBeforeTheRequestWasRead(EnrollmentRefusalReason? reason)
        => reason is EnrollmentRefusalReason.CaNotFound
            or EnrollmentRefusalReason.ProtocolDisabledOnCa
            or EnrollmentRefusalReason.CredentialMissing
            or EnrollmentRefusalReason.CredentialInvalid
            or EnrollmentRefusalReason.CallerNotAuthorized;

    /// <summary>
    /// Performs EST simple re-enrollment (RFC 7030 4.2.2). The presenting mTLS client
    /// certificate must be currently valid, must cryptographically chain to the CA being
    /// re-enrolled against, must not be revoked, must be inside the renewal window (last 30% of
    /// validity), and its Subject must match the CSR Subject - only then is the request handed to
    /// the normal enrollment pipeline, as a renewal of the presented certificate.
    /// <para>
    /// The issuer check used to be a DN <em>string</em> comparison: it loaded the CA
    /// certificate row, normalized <c>caCert.SubjectDN</c> and <c>clientCert.Issuer</c>, and
    /// compared the two strings. Nothing about that proves issuance - the Issuer field is
    /// attacker-controlled text in a certificate the attacker generates. Anyone who could
    /// complete the TLS handshake could present a self-signed certificate carrying a victim's
    /// Subject and the CA's Subject copied into its Issuer field and pass every gate below
    /// (expiry, revocation-by-serial, "issuer", renewal window, CSR subject match), and the CA
    /// would then mint a genuine certificate for an identity the caller does not control. Worse,
    /// the check silently fell through to success whenever the signing profile had no
    /// <c>IssuerId</c>, the CA row was missing, or either DN string was empty. It is now a real
    /// <see cref="System.Security.Cryptography.X509Certificates.X509Chain"/> build against the CA
    /// certificate as the sole trust anchor, and every one of those former skip-paths is a hard
    /// reject audited on the EST protocol tab.
    /// </para>
    /// </summary>
    public async Task<byte[]> SimpleReenrollAsync(string base64Csr, string? caLabel = null, string? sourceIp = null,
        System.Security.Cryptography.X509Certificates.X509Certificate2? clientCert = null, bool isAuthenticated = false,
        string? callerUsername = null)
    {
        // RFC 7030 4.2.2: the client's existing certificate is what authenticates a renewal.
        // EstController already answers 401 when no client certificate is on the connection, but
        // the service must not lean on its caller for that: every renewal gate below used to sit
        // inside `if (clientCert != null)`, so a null certificate meant *all* of them were
        // skipped and the request fell straight through to SimpleEnrollAsync. Fail closed here so
        // the guarantee belongs to the service, not to one controller.
        if (clientCert == null)
        {
            await AuditEstAsync("EstReenrollRejected", null, null,
                null, null, caLabel, sourceIp, success: false,
                errorMessage: "Re-enrollment attempted without an mTLS client certificate.",
                callerPrincipal: !string.IsNullOrEmpty(callerUsername) ? $"basic:{callerUsername}" : null);
            throw new InvalidOperationException(
                "EST re-enrollment requires an mTLS client certificate (RFC 7030 4.2.2).");
        }

        // 1. Verify the client certificate is not expired
        // X509Certificate2 gives its validity in local time; everything below is in UTC.
        var now = DateTime.UtcNow;
        var certNotBefore = clientCert.NotBefore.ToUniversalTime();
        var certNotAfter = clientCert.NotAfter.ToUniversalTime();
        if (now > certNotAfter)
            await ThrowReenrollRejectedAsync("Client certificate has expired and cannot be used for re-enrollment.", caLabel, sourceIp, clientCert);
        if (now < certNotBefore)
            await ThrowReenrollRejectedAsync("Client certificate is not yet valid.", caLabel, sourceIp, clientCert);

        // 2-3. Prove the target CA issued this certificate, and that it has not been revoked.
        //       Shared with direct enrollment; see VerifyPresentedCertificateAsync.
        var presentedIssuer = await VerifyPresentedCertificateAsync(clientCert, caLabel,
            reason => ThrowReenrollRejectedAsync(reason, caLabel, sourceIp, clientCert));

        // 4. Only allow re-enrollment within the last 30% of the validity period
        var totalValidity = certNotAfter - certNotBefore;
        var renewalWindowStart = certNotBefore + TimeSpan.FromTicks((long)(totalValidity.Ticks * 0.70));
        if (now < renewalWindowStart)
            await ThrowReenrollRejectedAsync(
                $"Re-enrollment is only allowed within the renewal window (last 30% of validity). " +
                $"Renewal opens on {renewalWindowStart:u}.", caLabel, sourceIp, clientCert);

        // 5. Verify the CSR subject matches the original certificate subject.
        //    Compared as parsed ASN.1 names, not as normalized strings: this is the gate that
        //    decides what identity the renewed certificate carries, so it must not rest on a
        //    text heuristic. See TryParseCsrSubject for what the old string path allowed.
        var csrPem = DecodeCsrFromBase64(base64Csr);
        var csrSubject = TryParseCsrSubject(csrPem);
        var certSubject = TryParseCertificateSubject(clientCert.RawData);
        if (csrSubject == null || certSubject == null)
            await ThrowReenrollRejectedAsync(
                "The subject DN of the CSR or of the presented certificate could not be parsed; re-enrollment cannot verify identity.",
                caLabel, sourceIp, clientCert);
        // inOrder: true - RDN sequence order is part of a DN's identity; a reordered DN is a
        // different name and must not be accepted as "the same subject".
        if (!csrSubject!.Equivalent(certSubject!, true))
            await ThrowReenrollRejectedAsync(
                "CSR subject must match the original certificate subject for re-enrollment.", caLabel, sourceIp, clientCert);

        // The new certificate is recorded as a renewal of the presented one, so a revocation of
        // either can be followed to the other.
        return await SimpleEnrollCoreAsync(base64Csr, caLabel, sourceIp, clientCert, isAuthenticated, callerUsername,
            presentedCertVerified: true, renewal: await PresentedRenewalAsync(clientCert, presentedIssuer));
    }

    /// <summary>
    /// Bounds the SANs a username-authenticated EST caller may ask for.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The mTLS branch of <see cref="SimpleEnrollAsync"/> requires every CSR SAN to be a name the
    /// client certificate already carries. The HTTP-auth branch checked only the CN, so the two
    /// paths to the same endpoint were not equally bound: an account with nothing but enrollment
    /// rights could submit <c>CN=&lt;its own username&gt;</c> — passing the CN check exactly — with
    /// <c>DNS:vpn.example.com</c> in the SAN extension and be issued a server certificate for a
    /// host it has no relationship to. The CN is not where a TLS certificate's identity lives.
    /// </para>
    /// <para>A SAN is accepted when it is:</para>
    /// <list type="bullet">
    /// <item>the caller's own username, or the CN that was already pinned to it — so the ordinary
    /// <c>CN=printer1, DNS:printer1</c> shape keeps working; or</item>
    /// <item>of a type whose values the protocol's request profile pins with an explicit pattern —
    /// the operator has then declared the namespace, and
    /// <c>RequestProfileValidationService.ValidateAsync</c> has already held this value to it.</item>
    /// </list>
    /// <para>
    /// Anything else is refused. That is deliberately stricter than "a profile exists": a profile
    /// that allows the DNS type without pinning its values permits every hostname there is, which
    /// is the state a default install is in.
    /// </para>
    /// </remarks>
    /// <summary>
    /// Whether a SAN value is one the authenticated caller has already been pinned to — its own
    /// username, or the CSR CN that had to equal that username to get this far.
    /// </summary>
    /// <remarks>
    /// Keeping the ordinary <c>CN=printer1</c> plus <c>DNS:printer1</c> shape working is the whole
    /// reason this is not simply "the SAN must equal the username": a CSR that repeats its own
    /// subject in the SAN extension is asserting nothing new.
    /// </remarks>
    internal static bool SanIsBoundToCaller(string sanValue, string callerUsername, string? csrCn)
    {
        if (string.IsNullOrWhiteSpace(sanValue)) return false;
        if (string.Equals(sanValue, callerUsername, StringComparison.OrdinalIgnoreCase)) return true;
        return !string.IsNullOrEmpty(csrCn)
            && string.Equals(sanValue, csrCn, StringComparison.OrdinalIgnoreCase);
    }

    private async Task EnforceBasicAuthSanBindingAsync(
        CertificateUtil.ParsedCsrInfo parsedCsr, string callerUsername, Guid? requestProfileId,
        string? caLabel, string? sourceIp)
    {
        if (parsedCsr.SubjectAlternativeNames.Count == 0)
            return;

        string? csrCn;
        try
        {
            csrCn = ExtractCommonName(parsedCsr.SubjectName);
        }
        catch (Exception ex) when (ex is RequestValidationException or InvalidOperationException)
        {
            csrCn = null;
        }

        foreach (var entry in parsedCsr.SubjectAlternativeNames)
        {
            if (string.IsNullOrWhiteSpace(entry)) continue;

            var separator = entry.IndexOf(':');
            var sanType = separator > 0 ? entry[..separator].Trim() : "DNS";
            var sanValue = separator > 0 ? entry[(separator + 1)..].Trim() : entry.Trim();

            if (SanIsBoundToCaller(sanValue, callerUsername, csrCn))
                continue;

            if (requestProfileId != null &&
                await _requestProfileValidation.ConstrainsSanValuesAsync(requestProfileId.Value, sanType))
            {
                continue;
            }

            await AuditEstAsync("EstEnrollRejected", parsedCsr.SubjectName, null,
                parsedCsr.KeyAlgorithm, parsedCsr.KeySize, caLabel, sourceIp,
                success: false,
                errorMessage: $"SAN '{entry}' is not bound to the authenticated caller",
                callerPrincipal: $"basic:{callerUsername}");
            throw new InvalidOperationException(
                $"SAN '{entry}' is not bound to the authenticated caller and no request profile " +
                $"constrains SAN values of type '{sanType}'.");
        }
    }

    /// <summary>
    /// Records an EST re-enrollment rejection on the protocol audit tab, then throws.
    /// The renewal-gating checks in <see cref="SimpleReenrollAsync"/> previously threw with
    /// no audit row, so rejected renewals never appeared on the EST tab. Always throws.
    /// </summary>
    /// <summary>
    /// Proves that a presented client certificate was issued by the CA being enrolled against, is
    /// on record with it, and has been neither revoked nor retired. A serial recorded as revoked
    /// with no certificate row (a tombstone) counts as revoked. Calls <paramref name="reject"/>
    /// (which must throw) on any failure. The anchor is the signing profile's issuer and, when the
    /// certificate does not chain to it, the head of each key of that CA still in service for
    /// revocation (<see cref="ModularCA.Core.Helpers.CaKeyRing.InServiceHeadsWithAsync"/>; none
    /// while the CA has one key); the revocation scope is that of the anchor it chained to.
    /// </summary>
    /// <remarks>
    /// <para>
    /// This is the certificate-side counterpart of the username membership check in
    /// <c>EnrollmentAuthorizationService</c>: possession of a certificate proves who is asking,
    /// and chaining to the target CA proves they may ask here. Extracted from re-enrollment,
    /// which had always done this, so that direct enrollment does it too.
    /// </para>
    /// <para>
    /// Chain validation runs before the revocation lookup on purpose: a serial number is unique
    /// only per issuer, so the revocation query is meaningful only once the issuer is known.
    /// </para>
    /// <para>
    /// RFC 7030 section 3.3.2 does allow a client to authenticate initial enrollment with a
    /// certificate from a third party, such as a manufacturer-installed identity. That is a
    /// deliberately narrower policy here: a third-party certificate is accepted only where an
    /// operator has made that CA an EST-enabled CA of this system. Deployments that need
    /// manufacturer certificates bootstrap with HTTP Basic instead. EST reads no enrollment
    /// token: those are redeemed on the public enrollment page and as a SCEP challenge password
    /// only (<c>EnrollmentTokenService.ConsumedProtocols</c>).
    /// </para>
    /// </remarks>
    /// <returns>The <c>CertificateId</c> of the verified issuing CA certificate.</returns>
    private async Task<Guid> VerifyPresentedCertificateAsync(
        System.Security.Cryptography.X509Certificates.X509Certificate2 clientCert,
        string? caLabel,
        Func<string, Task> reject)
    {
        var context = await _caResolver.ResolveAsync(caLabel, "EST");
        var signingProfile = await _db.SigningProfiles.FindAsync(context.SigningProfileId);
        if (signingProfile?.IssuerId == null)
            await reject("The EST signing profile has no issuing CA configured, so the presenting certificate's issuer cannot be verified.");

        var caCertEntity = await _db.Certificates
            .AsNoTracking()
            .FirstOrDefaultAsync(c => c.CertificateId == signingProfile!.IssuerId);
        if (caCertEntity == null)
            await reject("The issuing CA certificate configured for this EST signing profile is missing, so issuance cannot be verified.");

        System.Security.Cryptography.X509Certificates.X509Certificate2? caCert = null;
        try
        {
            caCert = LoadIssuerCertificate(caCertEntity!);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex,
                "EST could not load the issuing CA certificate {CertificateId}; rejecting the request.",
                caCertEntity!.CertificateId);
        }
        if (caCert == null)
            await reject("The issuing CA certificate could not be parsed, so issuance cannot be verified.");

        // Honour the same operator switch the mTLS login path uses. When OCSP is not
        // required, revocation is still caught by the database gate immediately below.
        // When it is, the CA's own issuers are handed over as well, where this instance
        // holds them, so the check has a complete chain to run on under an intermediate CA.
        // A post-quantum chain is validated in managed code and cannot be checked online; the
        // database gate below is then what decides its revocation, which the flag says.
        var requireRevocationCheck = (await _securityPolicy.GetAsync()).RequireMtlsOcspCheck;
        Guid? verifiedIssuer = null;
        string? chainErrors;
        using (var anchorCert = caCert!)
        {
            using var anchorIssuers = await ModularCA.Core.Helpers.AnchorIssuerPath.LoadAsync(
                _db, caCertEntity!, requireRevocationCheck);
            if (X509ChainValidationUtil.ValidateAgainstAnchor(
                    clientCert, anchorCert, anchorIssuers.Certificates, requireRevocationCheck,
                    revocationDecidedByCallerRecords: true, out chainErrors))
                verifiedIssuer = caCertEntity!.CertificateId;
        }
        // A client certificate issued before the CA was re-keyed chains to the head of a key the
        // CA no longer issues with but keeps in service; none is tried while the CA has one key.
        if (verifiedIssuer == null)
        {
            foreach (var headId in (await ModularCA.Core.Helpers.CaKeyRing.InServiceHeadsWithAsync(_db, caCertEntity!.CertificateId)).Skip(1))
            {
                var head = await _db.Certificates.AsNoTracking().FirstOrDefaultAsync(c => c.CertificateId == headId);
                if (head == null || TryLoadIssuerCertificate(head) is not { } headCert)
                    continue;
                using (headCert)
                {
                    using var headIssuers = await ModularCA.Core.Helpers.AnchorIssuerPath.LoadAsync(_db, head, requireRevocationCheck);
                    if (X509ChainValidationUtil.ValidateAgainstAnchor(
                            clientCert, headCert, headIssuers.Certificates, requireRevocationCheck,
                            revocationDecidedByCallerRecords: true, out _))
                    {
                        verifiedIssuer = head.CertificateId;
                        break;
                    }
                }
            }
        }
        if (verifiedIssuer == null)
        {
            _logger.LogWarning(
                "EST chain validation failed for subject '{Subject}' against CA '{CaSubject}': {ChainErrors}",
                clientCert.Subject, caCertEntity!.SubjectDN, chainErrors);
            await reject("Client certificate does not chain to the CA being enrolled against.");
        }
        var verifiedIssuerCertificateId = verifiedIssuer!.Value;

        // Scoped to the issuer just verified: serial numbers are unique only within one issuer's
        // namespace. Rows with no IssuerCertificateId (legacy, pre-FK) are still considered so the
        // check fails closed for them. The serial is normalised to the stored form, so a formatting
        // mismatch cannot hide a revocation. A serial revoked with no certificate row (a tombstone)
        // is revoked, and a certificate with no row at all is refused: this CA signed it, yet
        // nothing shows it is still good, which is the rule the mTLS gate and MSAE renewal apply.
        var clientSerialHex = CertificateUtil.NormalizeSerialForLookup(clientCert.SerialNumber);
        // Every certificate the issuing CA has had over this key: a CA whose certificate was
        // renewed issued the client certificate under the earlier one.
        var issuerScope = await ModularCA.Core.Helpers.IssuerChainResolver.SameKeyScopeAsync(_db, verifiedIssuerCertificateId);
        var standing = await ModularCA.Core.Helpers.PresentedCertificateRecord.ReadAsync(_db, clientSerialHex, issuerScope);
        if (standing.Revoked)
            await reject("Client certificate has been revoked and cannot be used for enrollment.");
        if (standing.Retired)
            await reject("Client certificate was retired and cannot be used for enrollment; enroll a new certificate with another credential.");
        if (!standing.OnRecord)
            await reject("Client certificate is not on record with the CA being enrolled against and cannot be used for enrollment.");

        return verifiedIssuerCertificateId;
    }

    /// <summary>
    /// The renewal a re-enrollment makes: the row of <paramref name="clientCert"/> under
    /// <paramref name="verifiedIssuerCertificateId"/>'s key, which
    /// <see cref="VerifyPresentedCertificateAsync"/> has found on record. Null in the unlikely case
    /// the row is not found again, which only leaves the new certificate unlinked.
    /// </summary>
    private async Task<EnrollmentRenewal?> PresentedRenewalAsync(
        System.Security.Cryptography.X509Certificates.X509Certificate2 clientCert, Guid verifiedIssuerCertificateId)
    {
        var serial = CertificateUtil.NormalizeSerialForLookup(clientCert.SerialNumber);
        var issuerScope = await ModularCA.Core.Helpers.IssuerChainResolver.SameKeyScopeAsync(_db, verifiedIssuerCertificateId);
        var rowId = await _db.Certificates.AsNoTracking()
            .Where(c => c.SerialNumber == serial && c.IssuerCertificateId != null && issuerScope.Contains(c.IssuerCertificateId.Value))
            .Select(c => (Guid?)c.CertificateId)
            .FirstOrDefaultAsync();
        return rowId is Guid id ? new EnrollmentRenewal(id, serial) : null;
    }

    /// <summary>
    /// Audits a rejected direct enrollment on the EST protocol tab and throws. Always throws.
    /// </summary>
    private async Task ThrowEnrollRejectedAsync(string reason, string? caLabel, string? sourceIp,
        System.Security.Cryptography.X509Certificates.X509Certificate2 clientCert)
    {
        await AuditEstAsync("EstEnrollRejected", clientCert.Subject, null,
            null, null, caLabel, sourceIp, success: false, errorMessage: reason,
            callerPrincipal: $"mtls:{clientCert.Subject}");
        throw new InvalidOperationException(reason);
    }

    private async Task ThrowReenrollRejectedAsync(string reason, string? caLabel, string? sourceIp,
        System.Security.Cryptography.X509Certificates.X509Certificate2 clientCert)
    {
        await AuditEstAsync("EstReenrollRejected", clientCert.Subject, null,
            null, null, caLabel, sourceIp, success: false, errorMessage: reason,
            callerPrincipal: $"mtls:{clientCert.Subject}");
        throw new InvalidOperationException(reason);
    }

    /// <summary>
    /// Materializes a stored CA certificate row as an
    /// <see cref="System.Security.Cryptography.X509Certificates.X509Certificate2"/> for use as a
    /// chain trust anchor. Prefers the stored DER (<c>RawCertificate</c>) and falls back to the
    /// PEM column for rows written before DER was persisted. Throws when the row carries neither,
    /// so the caller rejects the renewal rather than silently skipping the issuer check.
    /// Callers own the returned instance and must dispose it.
    /// </summary>
    private static System.Security.Cryptography.X509Certificates.X509Certificate2 LoadIssuerCertificate(
        CertificateEntity entity)
    {
        if (entity.RawCertificate is { Length: > 0 } der)
            return System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(der);
        if (!string.IsNullOrWhiteSpace(entity.Pem))
            return System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(entity.Pem);
        throw new InvalidOperationException(
            $"CA certificate row {entity.CertificateId} contains neither DER nor PEM certificate data.");
    }

    /// <summary>As <see cref="LoadIssuerCertificate"/>, or null when the row cannot be read.</summary>
    private static System.Security.Cryptography.X509Certificates.X509Certificate2? TryLoadIssuerCertificate(CertificateEntity entity)
    {
        try { return LoadIssuerCertificate(entity); }
        catch (Exception) { return null; }
    }

    /// <summary>
    /// Parses a PKCS#10 CSR and returns its subject as a BouncyCastle
    /// <see cref="X509Name"/>, or <c>null</c> when the CSR cannot be parsed.
    /// <para>
    /// Re-enrollment compares subjects as parsed ASN.1 names rather than as normalized DN
    /// strings. The previous <c>NormalizeDn</c> helper rendered both sides to text and, when
    /// BouncyCastle's parser threw, fell back to "split on comma, upper-case, sort" - a heuristic
    /// that discards RDN order, treats an escaped comma inside a value as a separator, and cannot
    /// see multi-valued RDNs. That fallback was tolerable while it only had to keep renewal
    /// convenient, but it is now load-bearing for identity, so both sides are parsed properly and
    /// an unparseable name is a rejection instead of a guess.
    /// </para>
    /// </summary>
    private static X509Name? TryParseCsrSubject(string csrPem)
    {
        try
        {
            using var reader = new StringReader(csrPem);
            var request = new Org.BouncyCastle.OpenSsl.PemReader(reader).ReadObject()
                as Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest;
            return request?.GetCertificationRequestInfo().Subject;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Parses DER certificate bytes and returns the subject as a BouncyCastle
    /// <see cref="X509Name"/>, or <c>null</c> when the certificate cannot be parsed. Reading the
    /// name from the certificate's own ASN.1 rather than from
    /// <c>X509Certificate2.Subject</c> also removes a format mismatch: .NET and BouncyCastle
    /// render some attribute types differently (for example <c>S=</c> versus <c>ST=</c>), which
    /// made a text comparison between a .NET-rendered certificate subject and a
    /// BouncyCastle-rendered CSR subject unreliable.
    /// </summary>
    private static X509Name? TryParseCertificateSubject(byte[] der)
    {
        try
        {
            var parsed = new X509CertificateParser().ReadCertificate(der);
            return parsed?.SubjectDN;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Extract CN from an X.500 DN string. Returns null when no CN is present.
    /// Prefers BouncyCastle's <see cref="X509Name"/> parser so escaped commas survive.
    /// Now throws <see cref="InvalidOperationException"/> on
    /// malformed DN input rather than silently returning null. A swallowed parse failure
    /// allowed CSR CN-subset checks to pass trivially (string.IsNullOrEmpty(csrCn) -> true),
    /// which was a subject-binding bypass under the EST mTLS identity check.
    /// </summary>
    private string? ExtractCommonName(string? dn)
    {
        if (string.IsNullOrWhiteSpace(dn)) return null;
        try
        {
            var x500 = new X509Name(dn);
            var oids = x500.GetOidList();
            var values = x500.GetValueList();
            for (int i = 0; i < oids.Count; i++)
            {
                if (((Org.BouncyCastle.Asn1.DerObjectIdentifier)oids[i]!).Id == X509Name.CN.Id)
                    return values[i]?.ToString();
            }
            return null;
        }
        catch (Exception ex)
        {
            _logger.LogWarning(ex,
                "EST ExtractCommonName failed to parse DN '{Dn}'; rejecting enrollment to fail closed on subject-binding check.",
                dn);
            throw new InvalidOperationException(
                "Malformed X.500 DN; cannot verify subject-binding for EST enrollment.", ex);
        }
    }

    /// <summary>
    /// The SANs an mTLS client certificate holds, typed as the CSR parser types them
    /// (<c>DNS:host</c>, <c>IP:addr</c>, <c>EMAIL:addr</c>, <c>UPN:name</c>, ...). See
    /// <see cref="ClientCertSanCandidates"/> for what counts. Throws
    /// <see cref="InvalidOperationException"/> on a malformed SAN extension rather than returning
    /// an empty list, which would weaken the mTLS client-identity binding.
    /// </summary>
    private List<string> ExtractClientCertSans(System.Security.Cryptography.X509Certificates.X509Certificate2 cert)
    {
        try
        {
            return ClientCertSanCandidates(cert.Extensions
                    .Where(e => e.Oid?.Value == "2.5.29.17")
                    .Select(e => e.RawData),
                ExtractCommonName(cert.Subject));
        }
        catch (Exception ex) when (ex is not InvalidOperationException)
        {
            _logger.LogWarning(ex,
                "EST ExtractClientCertSans failed to parse SAN extension for client cert subject '{Subject}' thumbprint '{Thumbprint}'; rejecting enrollment.",
                cert.Subject, cert.Thumbprint);
            throw new InvalidOperationException(
                "Malformed Subject Alternative Name extension on mTLS client cert; cannot verify SAN-binding for EST enrollment.", ex);
        }
    }

    /// <summary>
    /// The typed SANs an mTLS client certificate vouches for: each entry of its SAN extension,
    /// and its common name as a DNS name when the certificate has no DNS SAN of its own and the
    /// common name is a host name.
    /// </summary>
    /// <remarks>
    /// The values used to be compared with their types stripped, and the common name was a
    /// candidate for every type, so a certificate whose CN or email SAN read <c>admin@corp</c>
    /// could ask for a UPN of <c>admin@corp</c>, and one named <c>10.0.0.1</c> for that IP
    /// address. The common name still stands for the DNS name of a device certificate that
    /// carries no SAN, the one case a client relies on it for.
    /// </remarks>
    /// <param name="sanExtensions">The raw value of each SAN extension on the certificate.</param>
    /// <param name="commonName">The certificate's subject CN, or null.</param>
    internal static List<string> ClientCertSanCandidates(IEnumerable<byte[]> sanExtensions, string? commonName)
    {
        var result = new List<string>();
        foreach (var raw in sanExtensions)
        {
            var gns = Org.BouncyCastle.Asn1.X509.GeneralNames.GetInstance(
                Org.BouncyCastle.Asn1.Asn1Object.FromByteArray(raw));
            result.AddRange(gns.GetNames().Select(UpnSanEncoding.Describe));
        }

        if (!string.IsNullOrWhiteSpace(commonName)
            && !result.Any(s => s.StartsWith("DNS:", StringComparison.OrdinalIgnoreCase))
            && Uri.CheckHostName(commonName) == UriHostNameType.Dns)
        {
            result.Add($"DNS:{commonName}");
        }
        return result;
    }

    /// <summary>
    /// Whether every SAN a CSR asks for is one the mTLS client certificate holds, compared as
    /// typed <c>TYPE:value</c> pairs (case-insensitively), so a value is only ever matched by the
    /// same value of the same type. A CSR with no SANs asks for nothing.
    /// </summary>
    /// <param name="csrSans">The CSR's SANs as the CSR parser renders them.</param>
    /// <param name="clientSans">The certificate's SANs; see <see cref="ClientCertSanCandidates"/>.</param>
    internal static bool CsrSansHeldByClient(IReadOnlyCollection<string> csrSans, IReadOnlyCollection<string> clientSans)
        => csrSans.All(csrSan => clientSans.Any(cs => string.Equals(cs, csrSan, StringComparison.OrdinalIgnoreCase)));

    /// <summary>
    /// CSR attributes advertised to EST clients. Previously this
    /// advertised <c>Pkcs9AtChallengePassword</c> but EST never extracted/validated it —
    /// misleading clients into embedding a credential the server silently discarded. Now
    /// the response only advertises the extension-request attribute so clients know to
    /// include SAN/EKU extensions in the PKCS#10.
    /// </summary>
    public byte[] GetCsrAttributes()
    {
        var attrs = new Asn1EncodableVector();
        attrs.Add(new DerSequence(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest));
        var seq = new DerSequence(attrs);
        return seq.GetDerEncoded();
    }

    private static string DecodeCsrFromBase64(string base64Body)
    {
        // EST sends the CSR as base64-encoded DER (no PEM armor)
        var trimmed = base64Body.Trim();
        byte[] derBytes;
        try
        {
            derBytes = Convert.FromBase64String(trimmed);
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("Invalid base64 encoding in EST request body.");
        }

        return CertificateUtil.ConvertDerToPem(derBytes, "CERTIFICATE REQUEST");
    }

    /// <summary>
    /// Renders an issued certificate and its issuer chain as a certs-only PKCS#7, which is what
    /// an EST client expects in answer to /simpleenroll and /simplereenroll.
    /// </summary>
    /// <remarks>
    /// The chain comes from the pipeline, which walked the signing profile's issuer links while it
    /// still had the profile in hand; this used to be a second walk of the same links from a
    /// reloaded request row.
    /// </remarks>
    private static byte[] BuildCertResponsePkcs7(EnrollmentOutcome.Issued issued)
    {
        var certs = new List<X509Certificate> { CertificateUtil.ParseFromPem(issued.CertificatePem) };
        foreach (var issuerPem in issued.ChainPem)
            certs.Add(CertificateUtil.ParseFromPem(issuerPem));
        return Pkcs7Util.BuildCertsOnly(certs);
    }

}
