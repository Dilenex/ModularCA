using ModularCA.Shared.Errors;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Storage;
using ModularCA.Core.Models;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using System.Security.Cryptography;
using Microsoft.Extensions.Logging;
using ModularCA.Shared.Enums;
using System.Text;
using System.Text.Json;
using ModularCA.Core.Helpers;
using ModularCA.Core.Services.PqcOnly;

namespace ModularCA.Core.Services
{
    /// <summary>
    /// Orchestrates the certificate issuance and reissue workflows. Loads the CSR, delegates
    /// validation to <see cref="IssuanceValidationService"/>, certificate construction to
    /// <see cref="CertificateBuilderService"/>, and persists the result to the database.
    /// </summary>
    public class CertificateIssuanceService : ICertificateIssuanceService, ICertificateReissueService, IIssuanceValidityCheck
    {
        /// <summary>Why nothing is renewed or reissued from a retired certificate (<see cref="ErrorCodes.CertificateRetired"/>).</summary>
        public const string RetiredMessage = "This certificate was retired, so it is not renewed or reissued. Enroll a new certificate for its subject.";

        private readonly ModularCADbContext _db;
        private readonly IEffectivePolicyResolver _policies;
        private readonly IKeystoreCertificates _keystore;
        private readonly ICertificateStore _certStore;
        private readonly IssuanceValidationService _validation;
        private readonly CertificateBuilderService _builder;
        private readonly IProfileResolutionService _profileResolver;
        private readonly ICtSubmissionService _ctSubmission;
        private readonly ICertPolicyService _certPolicy;
        private readonly IQuotaService _quotaService;
        private readonly IAuditService _audit;
        private readonly ICertificateAccessService _certificateAccessService;
        private readonly ICertificateRevocationService _revocation;
        private readonly ILogger<CertificateIssuanceService> _logger;
        private readonly PqcOnlyGuard _pqcOnly;

        /// <summary>
        /// Initializes a new instance of <see cref="CertificateIssuanceService"/>.
        /// </summary>
        /// <param name="db">Database context for CSR and certificate queries.</param>
        /// <param name="keystore">Keystore for CA certificate and private key resolution.</param>
        /// <param name="certStore">Store for persisting issued certificates.</param>
        /// <param name="validation">Service for validating issuance parameters against profiles.</param>
        /// <param name="builder">Service for building and signing X.509 certificates.</param>
        /// <param name="profileResolver">Service for resolving effective (merged/inherited) profiles.</param>
        /// <param name="ctSubmission">Service for submitting certificates to CT logs.</param>
        /// <param name="certPolicy">Service for evaluating system-wide certificate policy rules.</param>
        /// <param name="quotaService">Service for checking certificate quota limits per CA.</param>
        /// <param name="audit">Audit service for logging CT submission failures.</param>
        /// <param name="certificateAccessService">Service for managing certificate-level access control entries.</param>
        /// <param name="revocation">Revocation service used by the reissue flow to mark the previous certificate as Superseded through the proper revocation pipeline (CRL trigger, audit, notifications).</param>
        /// <param name="logger">Logger instance.</param>
        /// <param name="policies">Resolves the issuing CA's scope policy; defaults to one over <paramref name="db"/>.</param>
        public CertificateIssuanceService(
            ModularCADbContext db,
            IKeystoreCertificates keystore,
            ICertificateStore certStore,
            IssuanceValidationService validation,
            CertificateBuilderService builder,
            IProfileResolutionService profileResolver,
            ICtSubmissionService ctSubmission,
            ICertPolicyService certPolicy,
            IQuotaService quotaService,
            IAuditService audit,
            ICertificateAccessService certificateAccessService,
            ICertificateRevocationService revocation,
            ILogger<CertificateIssuanceService> logger,
            IEffectivePolicyResolver? policies = null)
        {
            _db = db;
            _policies = policies ?? new EffectivePolicyResolver(db);
            _keystore = keystore;
            _certStore = certStore;
            _validation = validation;
            _builder = builder;
            _profileResolver = profileResolver;
            _ctSubmission = ctSubmission;
            _certPolicy = certPolicy;
            _quotaService = quotaService;
            _audit = audit;
            _certificateAccessService = certificateAccessService;
            _revocation = revocation;
            _logger = logger;
            _pqcOnly = new PqcOnlyGuard(db, _policies);
        }

        /// <summary>
        /// Issues a certificate from an approved CSR. Validates profile constraints, resolves the CA key,
        /// builds the certificate, and stores it in the database. The stored PEM includes the leaf
        /// certificate and all intermediate CA certificates (root is always excluded per best practice).
        /// </summary>
        /// <param name="csrId">The ID of the approved CSR.</param>
        /// <param name="notBefore">Optional explicit NotBefore date (defaults to now).</param>
        /// <param name="notAfter">Optional explicit NotAfter date (defaults to the profile's default validity, or its maximum for a service certificate).</param>
        /// <returns>The PEM-encoded certificate with intermediate chain and any issuance warnings.</returns>
        /// <inheritdoc />
        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten,
            CancellationToken cancellationToken = default)
            => IssueCertificateInternalAsync(csrId, notBefore, notAfter, null, allowCaProfile: false, ceilingEnforcement, cancellationToken);

        /// <summary>
        /// Issues the console's Web TLS certificate as <see cref="IssueCertificateAsync(Guid, DateTime?, DateTime?, ValidityCeilingEnforcement, CancellationToken)"/>
        /// does, carrying <see cref="PqcOnlyExemption.WebTls"/> to the PQC Only guard: in a PQC Only
        /// scope the certificate keeps its RSA or ECDSA key (decision D4) when the request is an
        /// infrastructure request under the Web TLS certificate profile
        /// (<see cref="PqcOnlyGuard.AdmitsWebTlsExemption"/>). Any other request issued here, a
        /// console certificate with an ML-DSA key included, is judged by the mode in full.
        /// </summary>
        /// <inheritdoc />
        public Task<IssuanceResult> IssueWebTlsCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default)
            => IssueCertificateInternalAsync(csrId, notBefore, notAfter, null, allowCaProfile: false, ValidityCeilingEnforcement.AlwaysShorten,
                cancellationToken, PqcOnlyExemption.WebTls);

        /// <inheritdoc />
        public Task<IssuanceResult> IssueCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            X509Certificate caCert, KeyRef caKey, SigningContext caSigningContext, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(caCert);
            ArgumentNullException.ThrowIfNull(caKey);
            ArgumentNullException.ThrowIfNull(caSigningContext);
            // No enforcement parameter: this overload exists for infrastructure certificates issued
            // before the CA is registered, and those are exempt from the space ceiling
            // altogether, so there is nothing for a space policy to refuse.
            return IssueCertificateInternalAsync(csrId, notBefore, notAfter, new PreResolvedCa(caCert, caKey, caSigningContext),
                allowCaProfile: false, ValidityCeilingEnforcement.AlwaysShorten, cancellationToken);
        }

        /// <inheritdoc />
        public Task<IssuanceResult> IssueServiceCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            X509Certificate caCert, KeyRef caKey, SigningContext caSigningContext, string serviceRole, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(caCert);
            ArgumentNullException.ThrowIfNull(caKey);
            ArgumentNullException.ThrowIfNull(caSigningContext);
            return IssueCertificateInternalAsync(csrId, notBefore, notAfter, new PreResolvedCa(caCert, caKey, caSigningContext, serviceRole),
                allowCaProfile: false, ValidityCeilingEnforcement.AlwaysShorten, cancellationToken);
        }

        /// <inheritdoc />
        public Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            CancellationToken cancellationToken = default)
            => IssueCertificateInternalAsync(csrId, notBefore, notAfter, null, allowCaProfile: true, ValidityCeilingEnforcement.AlwaysShorten, cancellationToken);

        /// <summary>
        /// <see cref="IssueCaCertificateAsync(Guid, DateTime?, DateTime?, CancellationToken)"/> for a CA
        /// of the scope <paramref name="subjectSpaceId"/> names (null for an instance CA): the PQC Only
        /// guard asks that scope as well as the issuing CA's.
        /// </summary>
        /// <inheritdoc />
        public Task<IssuanceResult> IssueCaCertificateAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter, Guid? subjectSpaceId,
            CancellationToken cancellationToken = default)
            => IssueCertificateInternalAsync(csrId, notBefore, notAfter, null, allowCaProfile: true, ValidityCeilingEnforcement.AlwaysShorten,
                cancellationToken, forCaInScope: [subjectSpaceId]);

        /// <summary>
        /// The issuing CA as the CA creation seam names it: the certificate, the signer's
        /// reference to its key and the context the signature is asked under, and for one of the
        /// CA's service certificates the role's key (<see cref="InfrastructureCertRole.Key"/>).
        /// </summary>
        private sealed record PreResolvedCa(X509Certificate Certificate, KeyRef Key, SigningContext Context, string? ServiceRole = null);

        /// <summary>
        /// What the PQC Only guard is told of a request besides its issuer and key: the exemption
        /// the entry point claims, the scope of the CA a CA certificate is for, and whether the
        /// request is an infrastructure request under which certificate profile.
        /// </summary>
        private sealed record PqcOnlyFacts(PqcOnlyExemption Exemption, Guid?[]? ForCaInScope, bool IsInfrastructureRequest, string CertProfileName)
        {
            /// <summary>
            /// The guard's question for a certificate signed by the CA whose row is
            /// <paramref name="issuerRow"/>: its scope is <paramref name="issuer"/>'s, or, at the CA
            /// creation seam where the row is not committed, <paramref name="seamSpaceId"/>.
            /// </summary>
            public PqcOnlyIssuance For(CertificateEntity issuerRow, CertificateAuthorityEntity? issuer, Guid? seamSpaceId,
                X509Certificate issuerCertificate, AsymmetricKeyParameter subjectKey)
                => new(issuerRow, issuer != null ? issuer.SpaceId : seamSpaceId, issuer?.Name ?? issuerCertificate.SubjectDN.ToString(),
                    ForCaInScope, subjectKey, Exemption, IsInfrastructureRequest, CertProfileName);
        }

        /// <summary>
        /// Issues the CSR's certificate. A leaf profile outside the issuing CA's scope is refused
        /// (<see cref="ModularCA.Core.Authorization.CertProfileScope"/>), whatever the entry point.
        /// The request is reserved first (<see cref="ReserveRequestAsync"/>) and stays reserved until
        /// the certificate and the request's Issued status commit together, so concurrent issuances
        /// of one request sign and store one certificate; the others are refused with
        /// <see cref="ErrorCodes.CsrStateNotEligible"/> before they sign. Certificate Transparency
        /// submission, metrics and the audit record follow the commit.
        /// A leaf whose profile lists no extended key usages is refused under a signing profile
        /// that restricts them; only CA and infrastructure certificates may be issued with none
        /// (<see cref="IssuanceValidationService.SetupAllowedExtendedOids"/>). The profile's
        /// maximum validity is measured from the requested notBefore when one is given
        /// (<see cref="IssuanceValidationService.MaximumNotAfter"/>), so a backdated start cannot
        /// lengthen the certificate. The key is read through <see cref="CertificateRequestKey"/>:
        /// a PKCS#10 verified against its own key, a CMP request's key, or the public key of a
        /// request for an ML-KEM key (<see cref="KeyEstablishmentKeyOf"/>), whose subject is the
        /// one the row records. A request not flagged <c>IsInfrastructureCert</c> under a profile
        /// the system keeps for its own certificates is refused
        /// (<see cref="InfrastructureCertProfiles.EnsureRequestableAsync"/>, <see cref="ErrorCodes.InfrastructureProfileAsDefault"/>).
        /// A key that a certificate of the instance was revoked for as compromised, under any CA, is
        /// refused before anything is signed (<see cref="CompromisedKeyGuard"/>,
        /// <see cref="ErrorCodes.KeyRevokedForCompromise"/>). A renewal of a certificate flagged for
        /// review carries the flag to the new certificate once it has committed
        /// (<see cref="RenewalFlags.CarryAsync"/>).
        /// </summary>
        /// <param name="allowCaProfile">
        /// Whether a cert profile carrying <c>IsCaProfile</c> may be used. False on every public
        /// entry point; only <see cref="IssueCaCertificateAsync"/> passes true. See
        /// <see cref="ICertificateIssuanceService.IssueCaCertificateAsync"/> for why. It doubles as
        /// one of the three space-ceiling exemptions — see <see cref="ApplySpaceValidityCeiling"/>.
        /// </param>
        /// <param name="preResolvedCa">
        /// The CA creation seam, or null. The issuing CA is refused by <see cref="IssuingCaGuard"/>
        /// either way; only this seam may proceed without a committed authority row.
        /// </param>
        /// <param name="ceilingEnforcement">
        /// Whether the caller is one that may be refused by a space configured to refuse
        /// over-reaching validity. Every path through this method passes it explicitly rather than
        /// relying on a default, so that adding an entry point forces the question to be answered.
        /// </param>
        /// <param name="pqcOnlyExemption">
        /// The named PQC Only exemption the entry point claims: <see cref="PqcOnlyExemption.WebTls"/>
        /// from <see cref="IssueWebTlsCertificateAsync"/> alone, none from every other.
        /// </param>
        /// <param name="forCaInScope">For a CA certificate whose CA's scope is known, that scope; see <see cref="PqcOnlyIssuance.ForCaInScope"/>.</param>
        private async Task<IssuanceResult> IssueCertificateInternalAsync(
            Guid csrId, DateTime? notBefore, DateTime? notAfter,
            PreResolvedCa? preResolvedCa,
            bool allowCaProfile,
            ValidityCeilingEnforcement ceilingEnforcement,
            CancellationToken cancellationToken = default,
            PqcOnlyExemption pqcOnlyExemption = PqcOnlyExemption.None,
            Guid?[]? forCaInScope = null,
            bool revokeSuperseded = true,
            RevocationActor? supersedeActor = null)
        {
            var issuanceDiagnostics = new List<Diagnostic>();

            // Reserve the request before anything is judged or signed: the request's row is locked
            // until the certificate and the request's Issued status commit together, so a second
            // issuance of the same request waits here and then reads it as Issued. Without this,
            // both read the request as Approved, both signed, and both stored a certificate; the
            // loser's xmin conflict came only when it marked the request, after its certificate
            // was already signed and committed.
            var alreadyTracked = _db.ChangeTracker.Entries<CertRequestEntity>().Any(e => e.Entity.Id == csrId);
            await using var issuanceTransaction = await ReserveRequestAsync(csrId, cancellationToken);

            var csrEntity = await _db.CertificateRequests
                .Include(c => c.SigningProfile)
                .FirstOrDefaultAsync(c => c.Id == csrId);

            if (csrEntity == null)
                throw new ResourceNotFoundException("CSR", "CSR not found.");

            // A request the caller's context already tracked is not re-read by the query above, so
            // its state is refreshed from the locked row before it is judged.
            if (alreadyTracked && _db.Database.IsNpgsql() && _db.Entry(csrEntity).State == EntityState.Unchanged)
                await _db.Entry(csrEntity).ReloadAsync(cancellationToken);

            if (ValidateCsrStatus(csrEntity) == false)
                throw new ResourceConflictException("CSR is not in a valid state for issuance", ErrorCodes.CsrStateNotEligible);

            if (csrEntity.RenewalOfCertificateId is Guid renewedId
                && await _db.Certificates.AsNoTracking().AnyAsync(c => c.CertificateId == renewedId && c.RetiredAt != null, cancellationToken))
                throw new ResourceConflictException(RetiredMessage, ErrorCodes.CertificateRetired);

            // A request that supersedes a certificate (a console reissue under new names that waited
            // for approval) replaces it once: one already replaced, by another reissue or by
            // another such request, or renewed into a certificate still valid, is not replaced
            // again. Its row is locked as a reissue locks it, and as a renewal of it does below.
            CertificateEntity? superseded = null;
            if (csrEntity.SupersedesCertificateId is Guid supersededId)
            {
                await LockReplacedCertificateAsync(supersededId, cancellationToken);
                superseded = await _db.Certificates.FirstOrDefaultAsync(c => c.CertificateId == supersededId, cancellationToken)
                    ?? throw new ResourceNotFoundException("Certificate", "The certificate this request replaces no longer exists.");
                if (_db.Database.IsNpgsql() && _db.Entry(superseded).State == EntityState.Unchanged)
                    await _db.Entry(superseded).ReloadAsync(cancellationToken);
                if (superseded.IsReissued)
                {
                    // It can never be issued now, so it is closed in the same step rather than left
                    // open, where an approved one would keep the certificate from being renewed.
                    await CloseAlreadyReplacedAsync(csrEntity, issuanceTransaction, SupersededAlreadyReplacedReason, supersedeActor, cancellationToken);
                    throw new ResourceConflictException(SupersededAlreadyReplacedMessage, ErrorCodes.AlreadyReissued);
                }
                // Renewed meanwhile (auto-renewal, a protocol's renewal): issuing this as well would
                // leave two valid successors, one under the old names. The renewal is what to rename.
                if (await LiveSuccessorAsync(supersededId, csrEntity.Id, cancellationToken) is { } successor)
                {
                    await CloseAlreadyReplacedAsync(csrEntity, issuanceTransaction, RenewedMeanwhileReason(successor.Serial), supersedeActor, cancellationToken);
                    throw new ResourceConflictException(RenewedMeanwhileMessage(successor.Serial, successor.Subject), ErrorCodes.AlreadyReissued);
                }
            }
            else if (csrEntity.RenewalOfCertificateId is Guid renewalOf)
            {
                // A renewal takes the same lock, so it and the issuance of a request that replaces
                // the same certificate run one at a time, and the second sees what the first did.
                // A certificate a reissue replaced is renewed only when the operator chose to keep
                // it valid, which is recorded with the reissue: a device may still hold only it.
                // Otherwise its revocation, made after the reissue commits, may not have landed
                // yet or may have failed, and a renewal now would issue under the replaced names.
                await LockReplacedCertificateAsync(renewalOf, cancellationToken);
                if (await _db.Certificates.AsNoTracking()
                        .AnyAsync(c => c.CertificateId == renewalOf && c.IsReissued && !c.KeptValidAfterReissue, cancellationToken))
                    throw new ResourceConflictException(
                        "The certificate this request renews has been replaced by a reissue, so the renewal is not issued.", ErrorCodes.AlreadyReissued);
            }

            // A renewal of a certificate revoked or put on hold since the request was made (one an
            // approver held, say) is not issued. A superseding request is still issued when the
            // certificate it replaces was revoked as superseded or for cessation of operation, the
            // reasons a reissue accepts; it is then not revoked again.
            if (csrEntity.RenewalOfCertificateId is Guid revokedId
                && !(superseded != null && revokedId == superseded.CertificateId && superseded.Revoked
                    && AllowedReissueReasons.Contains(superseded.RevocationReason, StringComparer.OrdinalIgnoreCase))
                && await _db.Certificates.AsNoTracking().AnyAsync(c => c.CertificateId == revokedId && c.Revoked, cancellationToken))
                throw new ResourceConflictException(
                    "The certificate this request renews is revoked or on hold, so the renewal is not issued.", ErrorCodes.RenewedCertificateRevoked);

            if (!csrEntity.IsInfrastructureCert)
                await new RequestProfileEnforcement(_db, _profileResolver).EnsureApprovedAsync(csrEntity);

            if (csrEntity.SigningProfile == null)
                throw new ConfigurationValidationException("No signing profile associated with CSR");

            var requestKey = CertificateRequestKey.Read(csrEntity);
            if (!requestKey.HasKey)
                throw new InvalidRequestException("CSR field is empty", ErrorCodes.CsrEmpty);

            // CMP requests store a SubjectPublicKeyInfo DER instead of a PKCS#10 CSR, and so does a
            // request for an ML-KEM key, in a column of its own with how its possession was proved.
            bool isCmpRequest = requestKey.Kind == CertificateRequestKeyKind.LegacyCmp;
            bool isPublicKeyRequest = requestKey.Kind == CertificateRequestKeyKind.PublicKey;
            Pkcs10CertificationRequest? csr = null;
            AsymmetricKeyParameter? publicKeyOverride = null;

            if (isCmpRequest)
            {
                // Proof-of-Possession for CMP is verified upstream in
                // ModularCA.Core/Services/Cmp/CmpService.ValidateProofOfPossession
                // (RFC 4210 §5.2.1). That check runs BEFORE the CSR row is ever
                // persisted — any CMP request that reaches this service has already
                // passed signature-based POP, TYPE_RA_VERIFIED, or rejected outright
                // for TYPE_KEY_ENCIPHERMENT / TYPE_KEY_AGREEMENT (unimplemented). We
                // re-assert the contract here as a tripwire: if a future change
                // persists a CMP CSR without running POP, this comment block plus
                // the CmpService test suite should break at the same time.
                //
                // DO NOT add a code path that ingests CMP requests elsewhere without
                // routing them through CmpService.ProcessSingleCertRequestAsync.
                publicKeyOverride = requestKey.PublicKey();
                _logger.LogDebug(
                    "CMP issuance request {CsrId}: trusting upstream POP verification from CmpService.",
                    csrEntity.Id);
            }
            else if (isPublicKeyRequest)
            {
                publicKeyOverride = KeyEstablishmentKeyOf(requestKey, csrEntity);
            }
            else
            {
                csr = requestKey.Pkcs10();

                EnsureRequestSignedByItsKey(csr);
            }

            if (csrEntity.CertProfileId == null)
                throw new ConfigurationValidationException("No certificate profile associated with CSR");

            // Resolve the effective (merged/inherited) cert profile instead of using the raw entity
            var effectiveCertProfile = await _profileResolver.ResolveCertProfileAsync(csrEntity.CertProfileId.Value);

            // A CA-flagged profile may only be used through IssueCaCertificateAsync. The profile id
            // reaches here from the request body on the integration, cert-manager, public
            // enrollment, and protocol paths, validated only for existence — so without this gate
            // naming a CA profile's GUID yields a cA=TRUE certificate signed by the production CA.
            if (effectiveCertProfile.IsCaProfile && !allowCaProfile)
            {
                _logger.LogWarning(
                    "Blocked issuance of CA-flagged cert profile {ProfileId} through a non-CA issuance path for CSR {CsrId}.",
                    effectiveCertProfile.SourceProfileId, csrId);
                throw new ConfigurationValidationException(
                    "The selected certificate profile is a CA profile and cannot be used for certificate issuance. " +
                    "CA certificates are created through the CA creation workflow.", ErrorCodes.CaProfileOnLeafIssuance);
            }

            // A profile the system keeps for its own certificates (a CA's OCSP responder, TSA or CMP
            // signer, the Web TLS certificate, or one listing OCSP signing or time stamping) issues
            // only a request the system itself made and flagged. Every other path (a person, an
            // integration key, a protocol, a token, a renewal) is refused here, whatever let the
            // request row be written: the gates in front of those paths are the first line, this
            // is the backstop.
            if (!csrEntity.IsInfrastructureCert && !allowCaProfile)
                await InfrastructureCertProfiles.EnsureRequestableAsync(_db, csrEntity.CertProfileId, cancellationToken);

            EnsureWithinProfileWindow(notBefore, notAfter, effectiveCertProfile, csrEntity.IsInfrastructureCert);

            EnsureKeyAllowedBySystemPolicy(publicKeyOverride ?? KeyCodec.PublicKeyOf(csr!));
            _validation.ValidateAgainstCertProfile(csrEntity.KeyAlgorithm, csrEntity.KeySize, csrEntity.SignatureAlgorithm, effectiveCertProfile);
            _validation.ValidateAgainstSigningProfile(csrEntity.KeyAlgorithm, csrEntity.SignatureAlgorithm, csrEntity.SigningProfile);

            // Infrastructure certs (TSA, OCSP) bypass quota enforcement
            if (!csrEntity.IsInfrastructureCert)
                await EnforceQuotaAsync(csrEntity.SigningProfile);

            // Resolve the CA certificate and its row. The key itself is never resolved here: the
            // builder signs through the signer with a reference to this row. A pre-resolved CA is
            // the CA creation seam, for a new CA whose infrastructure certificates are issued
            // before its row is committed; that path signs with the reference and context the
            // caller supplied, and the signer judges them as it judges any other signature.
            X509Certificate caMatch;
            CertificateEntity refCACert;
            if (preResolvedCa != null)
            {
                caMatch = preResolvedCa.Certificate;
                refCACert = await _db.Certificates
                    .FirstOrDefaultAsync(c => c.CertificateId == csrEntity.SigningProfile.IssuerId, cancellationToken)
                    ?? throw new InvalidOperationException("CA certificate entity not found for pre-resolved CA.");
            }
            else
            {
                (caMatch, refCACert) = await ResolveCaAsync(csrEntity.SigningProfile);
            }

            // A revoked, expired, disabled, deleted or unregistered CA does not sign. The CA creation
            // seam alone may lack an authority row, because the new CA's row is not committed yet.
            // That seam is also the only way to the one exception for a CA out of service: its own
            // OCSP responder certificate (CaServiceRule.OwnOcspResponderExceptionAsync).
            var ownOcspResponderException = preResolvedCa?.ServiceRole != null
                && await CaServiceRule.OwnOcspResponderExceptionAsync(_db, refCACert.CertificateId, caMatch, csrEntity, preResolvedCa.ServiceRole, cancellationToken);
            var issuingCaEntity = await IssuingCaGuard.EnsureUsableAsync(
                _db, refCACert, caMatch, requireAuthority: preResolvedCa == null, DateTime.UtcNow, cancellationToken, ownOcspResponderException);
            // Hoisted out of the block below because the validity ceiling further down needs it too.
            // An instance CA (no space) gets the instance's policy, never none.
            EffectivePolicy? caSpace = null;
            if (issuingCaEntity != null)
            {
                caSpace = await _policies.ResolveAsync(issuingCaEntity.SpaceId, cancellationToken);
                EnsureScopeIssues(caSpace, ownOcspResponderException);

                // The System Signing CA signs keystore entries only — never end-entity
                // certs or sub-CAs. A signing profile pointing at it would exfiltrate
                // the internal identity into issuance; refuse at the service layer so
                // every caller (admin, ACME, EST, SCEP, CMP, public enrollment) hits
                // the same block regardless of which entry point they came through.
                if (string.Equals(issuingCaEntity.Label, "system-signing-ca", StringComparison.OrdinalIgnoreCase))
                    throw new ConfigurationValidationException("The system signing CA is reserved for keystore signing only and cannot issue certificates. Reconfigure the signing profile to use a non-system CA.", ErrorCodes.SystemSigningCaReserved);
            }

            // The profile must be in the issuing CA's scope, on every path that reaches here.
            var issuingScope = issuingCaEntity != null
                ? (CaId: (Guid?)issuingCaEntity.Id, SpaceId: issuingCaEntity.SpaceId)
                : (CaId: preResolvedCa?.Context.CaId, preResolvedCa?.Context.SpaceId);
            if (!allowCaProfile && issuingScope.CaId is Guid scopeCaId)
            {
                var profileScope = await _db.CertProfiles.AsNoTracking()
                    .Where(p => p.Id == csrEntity.CertProfileId.Value)
                    .Select(p => new { p.SpaceId, p.CertificateAuthorityId })
                    .FirstOrDefaultAsync(cancellationToken)
                    ?? throw new ConfigurationValidationException("The CSR's certificate profile no longer exists.");
                ModularCA.Core.Authorization.CertProfileScope.Ensure(
                    profileScope.SpaceId, profileScope.CertificateAuthorityId, scopeCaId, issuingScope.SpaceId);
            }

            // A key revoked as compromised under any CA of the instance is not certified again, by
            // whatever path the request came; read now, so a revocation since the request was made counts.
            await new CompromisedKeyGuard(_db, _audit, _logger).EnsureNotCompromisedAsync(
                publicKeyOverride ?? KeyCodec.PublicKeyOf(csr!), "Issuance", cancellationToken, issuingScope.CaId, issuingScope.SpaceId);

            var (validFrom, validTo) = IssuerBoundWindow(notBefore, notAfter, effectiveCertProfile,
                csrEntity.IsInfrastructureCert, isCaCertificate: allowCaProfile || effectiveCertProfile.IsCaProfile,
                caSpace, caMatch, ceilingEnforcement, issuanceDiagnostics);

            // Generate 128-bit random serial number (CA/BF BR §7.1
            // requires ≥64 bits from CSPRNG). Use 17 bytes with a forced 0x00
            // leading byte so the BigInteger is guaranteed positive AND the
            // trailing 16 bytes are fully random (no masking loss, no edge case
            // where a natural 0x00 high byte would shrink the serial).
            var serialBytes = new byte[17];
            serialBytes[0] = 0x00;
            RandomNumberGenerator.Fill(serialBytes.AsSpan(1));
            var serialNumber = new BigInteger(1, serialBytes);
            var subjectPublicKey = publicKeyOverride ?? KeyCodec.PublicKeyOf(csr!);

            // The names to issue, overrides applied: the rule the request pages show them by.
            var (subjectDn, effectiveSans) = NamesToIssue(csrEntity, requestKey.Kind, csr);

            // Overrides or none: a CMP or ML-KEM subject is encoded from its text too.
            RequestProfileEnforcement.EnsureCarried(subjectDn);

            // Re-validate overridden subject DN and SANs against profile rules
            ValidateOverridesAgainstProfile(subjectDn, effectiveSans, csrEntity.SubjectOverrides, csrEntity.SanOverrides, effectiveCertProfile.AllowWildcard);

            // The names are final here, overrides included: hold them to the request profile
            // the request was made under.
            await new RequestProfileEnforcement(_db, _profileResolver).EnsureSatisfiedAsync(csrEntity, subjectDn, effectiveSans);

            // Evaluate system-wide certificate policy rules before building the certificate
            EnforceCertPolicy(csrEntity.KeyAlgorithm, csrEntity.KeySize, csrEntity.SignatureAlgorithm,
                validFrom, validTo, subjectDn.ToString(), ParseSanJson(effectiveSans),
                effectiveCertProfile.SourceProfileId.ToString(), csrEntity.IsInfrastructureCert,
                isCaCertificate: allowCaProfile || effectiveCertProfile.IsCaProfile);

            // Validate subject DN and SANs against the name constraints of every CA in the path
            await ValidateNameConstraintsAsync(caMatch, refCACert, subjectDn, ParseSanJson(effectiveSans),
                isCaCertificate: allowCaProfile || effectiveCertProfile.IsCaProfile, cancellationToken);

            var extendedOids = _validation.SetupAllowedExtendedOids(effectiveCertProfile.ExtendedKeyUsages, csrEntity.SigningProfile.AllowedEKUs, issuanceDiagnostics,
                allowNoExtendedKeyUsage: effectiveCertProfile.IsCaProfile || csrEntity.IsInfrastructureCert);
            var standardOids = _validation.SetupAllowedStandardOids(effectiveCertProfile.KeyUsages);

            // Refuse a subject the Certificates row cannot hold. Signing happens on the next line
            // and cannot be undone by a failed INSERT: when this column was narrower than the DN
            // the application permits, the certificate was signed by the production CA and then
            // lost — no row, so never on a CRL, never revocable, invisible to OCSP. Checking before
            // signing is the only ordering that cannot produce that outcome.
            EnsureSubjectDnIsStorable(subjectDn);

            // What the signer is told about this issuance for its journal record: what the
            // request answers, the tokens it spent, what it renews and what it belongs to.
            var origin = await ModularCA.Core.Services.Journal.IssuanceNotes.TakeAsync(
                _db, csrEntity, effectiveCertProfile.SourceProfileId, issuingCaEntity?.SpaceId ?? preResolvedCa?.Context.SpaceId,
                cancellationToken: cancellationToken);

            // Build and sign the certificate
            var issuedCert = await BuildSignedAsync(
                serialNumber, caMatch, refCACert, issuingCaEntity, preResolvedCa, subjectDn, subjectPublicKey,
                validFrom, validTo, standardOids, extendedOids,
                effectiveSans, csrEntity.SigningProfile,
                effectiveCertProfile.IsCaProfile,
                effectiveCertProfile.AllowWildcard,
                RequestedExtension.FromJson(csrEntity.AdditionalExtensions),
                new PqcOnlyFacts(pqcOnlyExemption, forCaInScope, csrEntity.IsInfrastructureCert, effectiveCertProfile.Name),
                origin);

            // Stored cert.Pem is leaf-only. Chain endpoints rebuild the issuer chain on demand.
            var certPem = EncodeCertPem(issuedCert);

            // A key the CA generated before re-download ended is stored, wrapped, on the request
            // row. It is carried to the certificate row as it is, wrap, wrap marker and wrapping-CA
            // serial together, so its holder can still export it until the certificate expires. Nothing
            // is unwrapped here and nothing new is ever stored: a request made since carries no key.
            var certIv = csrEntity.AesKeyEncryptionIv;
            var certEncryptedAes = csrEntity.EncryptedAesForPrivateKey;
            var certEncryptedPrivKey = csrEntity.EncryptedPrivateKey;
            var encryptionCertSerial = certEncryptedPrivKey != null ? csrEntity.EncryptionCertSerialNumber : null;

            // Save to DB
            var certModel = BuildCertModel(issuedCert, certPem, standardOids, extendedOids,
                effectiveCertProfile.SourceProfileId, csrEntity.SigningProfile.Id, certIv, certEncryptedAes, certEncryptedPrivKey,
                encryptionCertSerial, isCa: effectiveCertProfile.IsCaProfile,
                issuerCertificateId: refCACert.CertificateId,
                expiryWarnings: effectiveCertProfile.ExpiryWarnings);
            certModel.PrivateKeyWrap = certEncryptedAes != null ? csrEntity.PrivateKeyWrap : null;

            await _certStore.SaveCertificateAsync(issuedCert.GetEncoded(), certModel);

            await SetCsrStatus(_db, csrEntity, certModel.SerialNumber);

            // The certificate a superseding request replaces is marked reissued with the
            // replacement, as a reissue marks its predecessor. Whether it is still in service is
            // read here, so one that has expired or was revoked meanwhile is not revoked again.
            var revokeReplaced = false;
            if (superseded != null)
            {
                var inService = !superseded.Revoked && superseded.NotAfter >= DateTime.UtcNow;
                revokeReplaced = revokeSuperseded && inService;
                superseded.IsReissued = true;
                superseded.KeptValidAfterReissue = inService && !revokeSuperseded;
                await _db.SaveChangesAsync(cancellationToken);
            }

            // The certificate row and the request's Issued status commit together, releasing the
            // reservation taken at the top. Nothing after this point can undo the issuance.
            if (issuanceTransaction != null)
                await issuanceTransaction.CommitAsync(cancellationToken);

            // Then the replaced certificate is revoked as superseded, as a reissue revokes its
            // predecessor: after the replacement has committed, with its fact queued for the
            // signer's journal. A failure leaves both valid, never neither, and is reported as a
            // warning naming the certificate to revoke by hand.
            if (revokeReplaced)
            {
                try
                {
                    await _revocation.RevokeCertificateAsync(superseded!.CertificateId, null, Shared.Enums.RevocationReason.Superseded, null,
                        supersedeActor ?? new RevocationActor(null, "system"), RevocationJournaling.Queued);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex,
                        "Request {CsrId} was issued as {NewSerial} but the certificate it replaces, {OldSerial}, could not be revoked; revoke it (Superseded) manually.",
                        csrEntity.Id, certModel.SerialNumber, superseded!.SerialNumber);
                    issuanceDiagnostics.Add(Diagnostic.Warning(ErrorCodes.CertificateRevocationState, "Replaced certificate not revoked",
                        $"The certificate was issued, but revoking the certificate it replaces ({superseded.SerialNumber}) failed: {ex.Message}",
                        remediation: "Revoke the replaced certificate by hand, with the reason Superseded."));
                    await AuditReplacedCertificateNotRevokedAsync(superseded, certModel.SerialNumber, csrEntity, issuingCaEntity, ex);
                }
            }

            await CarryReviewFlagsAsync(csrEntity.RenewalOfCertificateId, csrEntity.IssuedCertificateId, CancellationToken.None);

            // Submit to Certificate Transparency logs (fire-and-forget — never blocks issuance).
            // After the commit, so the request's lock is not held across calls to the logs.
            await SubmitToCTLogsIfEnabledAsync(issuedCert, caMatch, effectiveCertProfile, certModel.SerialNumber);

            // Increment Prometheus metrics for certificate issuance
            var caLabel = caMatch.SubjectDN?.ToString() ?? "unknown";
            var profileName = csrEntity.SigningProfile?.Name ?? "unknown";
            MetricsService.CertsIssued.WithLabels(caLabel, profileName).Inc();

            // Always emit CertificateIssued to the general AuditLogs
            // table after a successful issue. Previously only AdminIssuanceController wrote
            // this row — EST/SCEP/CMP/ACME paths only wrote their protocol-specific tables
            // so cross-channel queries had to UNION 5+ tables. This gives a single source
            // of truth for "every certificate this CA issued, by any path". The protocol
            // audit tables stay as additive per-protocol forensics.
            await EmitCertificateIssuedAuditAsync(csrEntity, certModel, issuingCaEntity);

            return new IssuanceResult(certPem, issuanceDiagnostics);
        }

        /// <summary>
        /// Carries the open review flags of <paramref name="predecessorId"/> to its renewal or
        /// replacement (<see cref="RenewalFlags.CarryAsync"/>), after the new certificate has
        /// committed: a failure is logged and leaves the certificate issued, and the compliance scan
        /// raises a flag that was not carried (<see cref="RenewalFlags.ReconcileAsync"/>).
        /// </summary>
        private async Task CarryReviewFlagsAsync(Guid? predecessorId, Guid? newCertificateId, CancellationToken cancellationToken)
        {
            try
            {
                await RenewalFlags.CarryAsync(_db, predecessorId, newCertificateId, DateTime.UtcNow, cancellationToken);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                foreach (var entry in _db.ChangeTracker.Entries<CertComplianceFindingEntity>().Where(e => e.State == EntityState.Added).ToList())
                    entry.State = EntityState.Detached;
                _logger.LogWarning(ex, "The review flags of certificate {Predecessor} could not be carried to {Certificate}; the compliance scan raises them later.",
                    predecessorId, newCertificateId);
            }
        }

        /// <summary>
        /// Audits <see cref="AuditActionType.ReplacedCertificateNotRevoked"/> against the serial of
        /// <paramref name="kept"/>, the certificate a replacement was issued for and that could not
        /// then be revoked as superseded, so both stay valid. An audit failure is logged, never
        /// thrown: the replacement is already committed.
        /// </summary>
        /// <param name="kept">The replaced certificate, still valid.</param>
        /// <param name="replacementSerial">The serial of the replacement just issued.</param>
        /// <param name="request">The request the replacement was issued from.</param>
        /// <param name="issuingCa">The CA that issued the replacement, or null.</param>
        /// <param name="failure">Why the revocation failed.</param>
        private async Task AuditReplacedCertificateNotRevokedAsync(CertificateEntity kept, string replacementSerial,
            CertRequestEntity request, CertificateAuthorityEntity? issuingCa, Exception failure)
        {
            try
            {
                await _audit.LogAsync(
                    AuditActionType.ReplacedCertificateNotRevoked,
                    actorUserId: null,
                    actorUsername: "system",
                    targetEntityType: "Certificate",
                    targetEntityId: kept.SerialNumber,
                    details: new
                    {
                        Reason = "Revoking the replaced certificate failed, so both certificates are valid. Revoke it by hand, with the reason Superseded.",
                        ReplacementSerial = replacementSerial,
                        CsrId = request.Id,
                        Error = failure.Message,
                    },
                    certificateAuthorityId: issuingCa?.Id,
                    spaceId: issuingCa?.SpaceId);
            }
            catch (Exception auditEx)
            {
                _logger.LogError(auditEx, "Could not audit that certificate {Serial} was not revoked after its replacement was issued.", kept.SerialNumber);
            }
        }

        /// <summary>
        /// The username of the account that made a request, a deleted account's included; null when
        /// no account made it, or the name could not be read (the entry then carries the id alone).
        /// </summary>
        private async Task<string?> RequesterNameAsync(Guid? requesterId)
        {
            if (requesterId is not Guid id)
                return null;
            try
            {
                return await _db.Users.AsNoTracking().IgnoreQueryFilters()
                    .Where(u => u.Id == id).Select(u => u.Username).FirstOrDefaultAsync();
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "The username of requester {UserId} could not be read for the CertificateIssued audit entry.", id);
                return null;
            }
        }

        /// <summary>
        /// Unified CertificateIssued audit emission used by both
        /// <see cref="IssueCertificateAsync"/> and <see cref="ReissueCertificateAsync"/>.
        /// The actor is the requesting user, by id and username, or the system for a request no
        /// account made. Failures are swallowed at Warning level: the certificate has already been
        /// issued, and the AuditService handles its own FailMode policy.
        /// </summary>
        private async Task EmitCertificateIssuedAuditAsync(
            CertRequestEntity csrEntity,
            CertificateInfoModel certModel,
            CertificateAuthorityEntity? issuingCaEntity)
        {
            try
            {
                await _audit.LogAsync(
                    AuditActionType.CertificateIssued,
                    actorUserId: csrEntity.RequestorUserId,
                    actorUsername: await RequesterNameAsync(csrEntity.RequestorUserId),
                    targetEntityType: "Certificate",
                    targetEntityId: certModel.SerialNumber,
                    details: new
                    {
                        CsrId = csrEntity.Id,
                        certModel.SerialNumber,
                        Subject = certModel.SubjectDN,
                        Profile = csrEntity.SigningProfile?.Name,
                        RequestorUserId = csrEntity.RequestorUserId,
                    },
                    certificateAuthorityId: issuingCaEntity?.Id,
                    spaceId: issuingCaEntity?.SpaceId);
            }
            catch (Exception auditEx)
            {
                _logger.LogWarning(auditEx,
                    "CertificateIssued audit emission failed for serial {Serial}",
                    certModel.SerialNumber);
            }
        }

        /// <summary>
        /// Reissues a certificate identified by certificate ID, serial number, or CSR ID.
        /// Refuses first when the issuing CA is revoked, outside its validity, disabled, deleted or
        /// unregistered (see <see cref="IssuingCaGuard"/>), when a CA names the certificate as its OCSP
        /// responder, TSA or CMP signer (409 <see cref="ErrorCodes.CaServiceCertificateReissue"/>, see
        /// <see cref="CaServiceCertificates"/>; it is reissued from the CA's page), or when the CSR's certificate profile is
        /// no longer in that CA's scope (<see cref="ModularCA.Core.Authorization.CertProfileScope"/>),
        /// so the predecessor is not auto-revoked
        /// for a reissue that cannot happen. Every other check that can refuse the reissue (revocation
        /// reason, CSR, profiles, quota, validity, overrides, certificate policy, name constraints
        /// across the chain, subject storability) also runs before anything changes. The new
        /// certificate is then built, stored and linked, and only after that is the previous
        /// certificate revoked as Superseded (when it is not already revoked or expired), so a
        /// refused reissue leaves the predecessor in service. Should that final revocation fail,
        /// the replacement stands, the predecessor is marked reissued, and the error says to revoke
        /// it by hand. The request is reserved before the predecessor is read
        /// (<see cref="ReserveRequestAsync"/>) until the replacement, the request's status, the
        /// predecessor's reissued flag and the link commit together, so a concurrent reissue of the
        /// same certificate is refused with <see cref="ErrorCodes.AlreadyReissued"/> before it signs.
        /// it by hand. As on first issuance, a leaf whose profile lists no extended key usages is
        /// refused under a signing profile that restricts them, and the profile's maximum validity
        /// is measured from the requested notBefore when one is given.
        /// </summary>
        /// <param name="certId">Optional certificate ID to look up the original CSR.</param>
        /// <param name="certSN">Optional serial number to look up the original CSR.</param>
        /// <param name="csrId">Optional CSR ID for direct lookup.</param>
        /// <param name="notBefore">Optional explicit NotBefore date.</param>
        /// <param name="notAfter">Optional explicit NotAfter date.</param>
        /// <param name="newSubjectDn">Optional new subject DN string (e.g. "CN=api.example.com,O=Example,C=US")
        /// that overrides whatever subject overrides were stored on the original CSR. The override is parsed
        /// into RDN components, persisted into the CSR's <c>SubjectOverrides</c> field as JSON, and is then
        /// re-validated against the resolved certificate profile via the existing override pipeline.</param>
        /// <param name="newSans">Optional new SAN list (entries formatted as "DNS:host" / "IP:1.2.3.4") that
        /// overrides whatever SAN overrides were stored on the original CSR. The list is JSON-serialized into the
        /// CSR's <c>SanOverrides</c> field and re-validated against the resolved certificate profile. Null keeps
        /// the current SANs; an empty list removes them all, refused with 400 before the predecessor is revoked
        /// when a certificate without SANs is not valid (<see cref="EnsureSanlessCertificateIsValid"/>).</param>
        /// <param name="ceilingEnforcement">Whether the space's validity-ceiling behaviour may refuse
        /// this caller rather than shorten it; see <see cref="ValidityCeilingEnforcement"/>. Defaults to
        /// shortening, so an automated reissue path added later cannot start refusing by omission.</param>
        /// <returns>The PEM-encoded reissued certificate with intermediate chain and any warnings.</returns>
        public async Task<IssuanceResult> ReissueCertificateAsync(Guid? certId, string? certSN, Guid? csrId, DateTime? notBefore, DateTime? notAfter, string? newSubjectDn = null, List<string>? newSans = null,
            ValidityCeilingEnforcement ceilingEnforcement = ValidityCeilingEnforcement.AlwaysShorten)
        {
            var outcome = await ReissueCoreAsync(certId, certSN, csrId, notBefore, notAfter, newSubjectDn, newSans, ceilingEnforcement, ReissueOptions.Default);
            if (outcome.PredecessorRevocationFailure is { } failure)
                throw failure;
            return outcome.Issuance!;
        }

        /// <summary>
        /// Reissues <paramref name="certificateId"/> as <see cref="ReissueCertificateAsync"/> does,
        /// from its stored request and over the same subject key, with what
        /// <paramref name="options"/> change: another signing profile (and so, possibly, another
        /// CA), the predecessor left unrevoked, or a dry run. A dry run makes every check a real
        /// reissue makes, in the same order and by the same code, and returns before the signer
        /// is asked; a refusal is the same exception either way. A reissue under another signing
        /// profile is also refused when the request profile the certificate was requested under
        /// is bound to another CA than the one that would sign. A replacement that was issued
        /// while its predecessor could not be revoked is reported in the outcome, not thrown.
        /// </summary>
        /// <param name="certificateId">The certificate to replace.</param>
        /// <param name="options">What differs from a single reissue.</param>
        /// <param name="cancellationToken">Cancellation, observed before anything is signed.</param>
        public Task<ReissueOutcome> ReissueAsync(Guid certificateId, ReissueOptions options, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(options);
            cancellationToken.ThrowIfCancellationRequested();
            return ReissueCoreAsync(certificateId, null, null, null, null, null, null, ValidityCeilingEnforcement.AlwaysShorten, options);
        }

        /// <summary>
        /// Issues a request as <see cref="IssueCertificateAsync(Guid, DateTime?, DateTime?, ValidityCeilingEnforcement, CancellationToken)"/>
        /// does, choosing for a request that supersedes a certificate
        /// (<see cref="CertRequestEntity.SupersedesCertificateId"/>) whether that certificate is
        /// revoked as superseded once the replacement has committed; it is marked reissued either
        /// way. For any other request <paramref name="revokeReplaced"/> changes nothing.
        /// </summary>
        /// <param name="csrId">The request.</param>
        /// <param name="notBefore">The start, or null for now.</param>
        /// <param name="notAfter">The end, or null for the profile's default.</param>
        /// <param name="ceilingEnforcement">Whether the space's validity ceiling may refuse.</param>
        /// <param name="revokeReplaced">Whether the certificate the request supersedes is revoked.</param>
        /// <param name="actor">Who the revocation is recorded under.</param>
        /// <param name="cancellationToken">Cancellation.</param>
        public Task<IssuanceResult> IssueReplacementAsync(Guid csrId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement, bool revokeReplaced, RevocationActor? actor, CancellationToken cancellationToken = default)
            => IssueCertificateInternalAsync(csrId, notBefore, notAfter, null, allowCaProfile: false, ceilingEnforcement, cancellationToken,
                revokeSuperseded: revokeReplaced, supersedeActor: actor);

        /// <summary>
        /// The console's reissue (<see cref="ICertificateReissueService.ReissueByHandAsync"/>): the
        /// reissue of <see cref="ReissueCertificateAsync"/>, except that one whose names differ from
        /// the predecessor's (<see cref="ReissueNames"/>), when a request made by hand under the
        /// request's profiles needs an approver (<see cref="RequestProfileEnforcement.ByHandNeedsApprovalAsync"/>),
        /// is stored as a new request awaiting approval instead of being signed, and the
        /// predecessor is left as it is. The names compared are those the replacement would carry,
        /// whether the caller gives them or the stored request holds them.
        /// </summary>
        /// <param name="reissue">The certificate, the new validity and names, and who asks.</param>
        /// <param name="cancellationToken">Cancellation, observed before anything is signed.</param>
        public async Task<ReissueOutcome> ReissueByHandAsync(ReissueByHand reissue, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(reissue);
            cancellationToken.ThrowIfCancellationRequested();
            var outcome = await ReissueCoreAsync(reissue.CertificateId, reissue.SerialNumber, reissue.RequestId, reissue.NotBefore, reissue.NotAfter,
                reissue.NewSubjectDn, reissue.NewSans, reissue.CeilingEnforcement, ReissueOptions.Default, holdChangedNamesFor: reissue.RequesterUserId);
            if (outcome.PredecessorRevocationFailure is { } failure)
                throw failure;
            return outcome;
        }

        /// <summary>
        /// The reissue behind <see cref="ReissueCertificateAsync"/> and <see cref="ReissueAsync"/>.
        /// The key is read through <see cref="CertificateRequestKey"/>: a stored PKCS#10, or the
        /// stored public key of a request for an ML-KEM key, which the link row carries on. A CMP
        /// request's key is refused, as it always was, by the PKCS#10 parse. A request not flagged
        /// <c>IsInfrastructureCert</c> under a profile the system keeps for its own certificates is
        /// refused before the predecessor is touched (<see cref="InfrastructureCertProfiles.EnsureRequestableAsync"/>).
        /// So is a key revoked as compromised under any certificate of the instance
        /// (<see cref="CompromisedKeyGuard"/>), a dry run included. A predecessor flagged for review
        /// passes its flag to the replacement once it has committed (<see cref="RenewalFlags.CarryAsync"/>).
        /// A predecessor revoked for key compromise, or a CA certificate revoked for CA or AA
        /// compromise, is not reissued over the same key (<see cref="ErrorCodes.KeyReuseAfterCompromise"/>).
        /// With <paramref name="holdChangedNamesFor"/>, a reissue whose names (given or stored) differ from
        /// the predecessor's, under profiles a request made by hand needs an approver for, is stored
        /// as a request awaiting approval by that user once every check has passed, and nothing is
        /// signed or revoked (<see cref="ReissueByHandAsync"/>). New names are held apart from the
        /// predecessor's request row until the replacement is stored; a refused or held reissue
        /// leaves that row's names as they were. Overriding SANs are held to the shapes the
        /// submission forms require (<see cref="EnsureOverrideSanShape"/>).
        /// </summary>
        private async Task<ReissueOutcome> ReissueCoreAsync(Guid? certId, string? certSN, Guid? csrId, DateTime? notBefore, DateTime? notAfter, string? newSubjectDn, List<string>? newSans,
            ValidityCeilingEnforcement ceilingEnforcement, ReissueOptions options, Guid? holdChangedNamesFor = null)
        {
            var issuanceDiagnostics = new List<Diagnostic>();
            CertRequestEntity? csrEntity = null;
            if (certId != null)
            {
                csrEntity = await _db.CertificateRequests
                    .Include(c => c.SigningProfile)
                    .Include(c => c.CertProfile)
                    .ThatIssued(certId.Value)
                    .FirstOrDefaultAsync();
                if (csrEntity == null)
                    throw new Exception("Certificate not found.");
            }
            else if (!string.IsNullOrWhiteSpace(certSN))
            {
                var certEntity = await _db.Certificates.ResolveBySerialOrNullAsync(certSN);
                if (certEntity == null)
                    throw new Exception("Certificate not found.");

                csrEntity = await _db.CertificateRequests
                    .Include(c => c.SigningProfile)
                    .Include(c => c.CertProfile)
                    .ThatIssued(certEntity.CertificateId)
                    .FirstOrDefaultAsync();
                if (csrEntity == null)
                    throw new Exception("Certificate not found.");
            }
            else if (csrId != null)
            {
                csrEntity = await _db.CertificateRequests
                    .Include(c => c.SigningProfile)
                    .Include(c => c.CertProfile)
                    .FirstOrDefaultAsync(c => c.Id == csrId);
                if (csrEntity == null)
                    throw new Exception("Certificate not found.");
            }

            if (csrEntity == null)
                throw new ResourceNotFoundException("CSR", "CSR not found for reissue.");

            // The certificate being replaced. Captured here, before issuance mutates anything,
            // because it is the only trustworthy identification of the predecessor: all three
            // entry points above resolve to this CSR, and its IssuedCertificateId is the cert
            // they were asked to reissue. ACL inheritance keys off this rather than searching
            // for a certificate with a matching subject DN.
            var predecessorCertId = csrEntity.IssuedCertificateId;

            if (predecessorCertId is Guid serviceCandidate
                && await CaServiceCertificates.UseOfAsync(_db, serviceCandidate) is { } serviceUse)
                throw CaServiceCertificates.ReissueRefusal(serviceUse);

            // Reserve the request as a fresh issuance does (see ReserveRequestAsync): a second
            // reissue of the same certificate waits here, then finds the predecessor already marked
            // reissued and is refused before it signs. Both rows were read before the lock, so they
            // are refreshed from the database once it is held.
            // A dry run reserves nothing: it writes nothing a second reissue could collide with.
            await using var issuanceTransaction = options.DryRun ? null : await ReserveRequestAsync(csrEntity.Id, CancellationToken.None);
            if (_db.Database.IsNpgsql() && _db.Entry(csrEntity).State == EntityState.Unchanged)
                await _db.Entry(csrEntity).ReloadAsync();
            // The predecessor's row too: an approved reissue waiting to replace it is issued under
            // the same lock (LockReplacedCertificateAsync), so only one of them marks it reissued.
            if (!options.DryRun && predecessorCertId is Guid lockedPredecessor)
                await LockReplacedCertificateAsync(lockedPredecessor, CancellationToken.None);

            var prevCert = await _db.Certificates
                .Where(c => c.CertificateId == predecessorCertId)
                .FirstOrDefaultAsync();

            if (prevCert == null)
                throw new ResourceNotFoundException("Certificate", "Previous certificate not found for reissue.");

            if (_db.Database.IsNpgsql() && _db.Entry(prevCert).State == EntityState.Unchanged)
                await _db.Entry(prevCert).ReloadAsync();

            if (prevCert.IsReissued)
                throw new ResourceConflictException("Certificate has already been reissued", ErrorCodes.AlreadyReissued);

            if (prevCert.RetiredAt != null)
                throw new ResourceConflictException(RetiredMessage, ErrorCodes.CertificateRetired);

            if (csrEntity == null)
                throw new ResourceNotFoundException("CSR", "CSR not found.");

            // Note: the fresh-issuance helper ValidateCsrStatus requires Status=Approved|Pending
            // AND IssuedCertificateId==null, which is correct for the initial issue path but
            // impossible here — any CSR we looked up by IssuedCertificateId is by definition
            // non-null, and SetCsrStatus flipped Status to "Issued" the moment the original
            // cert was signed. For reissue we accept any status EXCEPT terminal "Rejected":
            // Pending (bootstrap-seeded before approval), Approved (post-approval, pre-issue,
            // unusual but harmless), and Issued (the normal case — the CSR was already used to
            // issue the cert we're now reissuing).
            if (csrEntity.Status == "Rejected")
                throw new ResourceConflictException("CSR is in a Rejected state and cannot be reissued.", ErrorCodes.CsrStateNotEligible);

            if (csrEntity.SigningProfile == null)
                throw new ConfigurationValidationException("No signing profile associated with CSR");

            // The signing profile the replacement is issued under: the request's own, or the one
            // the caller names. Every check below is made against this one.
            var signingProfile = csrEntity.SigningProfile;
            var movesProfile = options.TargetSigningProfileId is Guid wanted && wanted != signingProfile.Id;
            if (movesProfile)
                signingProfile = await _db.SigningProfiles.FirstOrDefaultAsync(p => p.Id == options.TargetSigningProfileId)
                    ?? throw new ConfigurationValidationException("The signing profile to reissue under no longer exists.", ErrorCodes.ReissueTargetUnusable);

            // The key the replacement certifies: the stored PKCS#10's, or for an ML-KEM key the
            // stored public key. A CMP request's key is refused here as before, by the PKCS#10 parse.
            var reissueKey = CertificateRequestKey.Read(csrEntity);
            if (!reissueKey.HasKey)
                throw new InvalidRequestException("CSR field is empty");

            // Reissue has no CA-creation caller — CaCreationService issues, it never reissues — so
            // a CA-flagged profile here is always the escalation described on
            // ICertificateIssuanceService.IssueCaCertificateAsync, reached through a certificate or
            // CSR id instead of a profile id.
            //
            // This sits ahead of the auto-revocation below on purpose: refusing after revoking the
            // predecessor would take a certificate out of service on a request that was never going
            // to be honoured.
            if (csrEntity.CertProfileId != null)
            {
                var reissueProfile = await _profileResolver.ResolveCertProfileAsync(csrEntity.CertProfileId.Value);
                if (reissueProfile.IsCaProfile)
                {
                    _logger.LogWarning(
                        "Blocked reissue against CA-flagged cert profile {ProfileId} (certId={CertId}, certSN={CertSN}, csrId={CsrId}).",
                        reissueProfile.SourceProfileId, certId, certSN, csrId);
                    throw new ConfigurationValidationException(
                        "The selected certificate profile is a CA profile and cannot be used for reissuance. " +
                        "CA certificates are managed through the CA creation workflow.", ErrorCodes.CaProfileOnLeafIssuance);
                }
            }

            // As on issuance: a profile the system keeps for its own certificates is reissued only
            // for a request the system flagged, and refused before the predecessor is touched.
            if (!csrEntity.IsInfrastructureCert)
                await InfrastructureCertProfiles.EnsureRequestableAsync(_db, csrEntity.CertProfileId);

            // The issuing CA is judged before the predecessor is auto-revoked below, so a reissue
            // the CA can never sign does not take the predecessor out of service first.
            var (caMatch, refCACert) = await ResolveCaAsync(signingProfile);
            var reissueCaEntity = (await IssuingCaGuard.EnsureUsableAsync(
                _db, refCACert, caMatch, requireAuthority: true, DateTime.UtcNow))!;
            var caSpace = await _policies.ResolveAsync(reissueCaEntity.SpaceId);
            EnsureScopeIssues(caSpace);
            if (string.Equals(reissueCaEntity.Label, "system-signing-ca", StringComparison.OrdinalIgnoreCase))
                throw new ConfigurationValidationException("The system signing CA is reserved for keystore signing only and cannot issue certificates. Reconfigure the signing profile to use a non-system CA.", ErrorCodes.SystemSigningCaReserved);

            // A request profile bound to one CA is not carried to another.
            if (movesProfile)
                await new RequestProfileEnforcement(_db, _profileResolver).EnsureBindingAdmitsAsync(csrEntity, reissueCaEntity.Id);

            // The profile must still be in the issuing CA's scope, checked before the predecessor is revoked.
            if (csrEntity.CertProfileId is Guid reissueProfileId)
            {
                var reissueScope = await _db.CertProfiles.AsNoTracking()
                    .Where(p => p.Id == reissueProfileId)
                    .Select(p => new { p.SpaceId, p.CertificateAuthorityId })
                    .FirstOrDefaultAsync()
                    ?? throw new ConfigurationValidationException("The CSR's certificate profile no longer exists.");
                ModularCA.Core.Authorization.CertProfileScope.Ensure(
                    reissueScope.SpaceId, reissueScope.CertificateAuthorityId, reissueCaEntity.Id, reissueCaEntity.SpaceId);
            }

            // An explicit empty SAN list replaces the SANs with none; refused here, before the
            // predecessor is revoked, where a certificate without SANs is not valid.
            if (newSans is { Count: 0 } && csrEntity.CertProfileId is Guid sanlessProfileId)
            {
                var sanlessProfile = await _profileResolver.ResolveCertProfileAsync(sanlessProfileId);
                EnsureSanlessCertificateIsValid(
                    string.IsNullOrWhiteSpace(newSubjectDn) ? prevCert.SubjectDN : newSubjectDn,
                    _validation.SetupAllowedExtendedOids(sanlessProfile.ExtendedKeyUsages, signingProfile.AllowedEKUs,
                        allowNoExtendedKeyUsage: sanlessProfile.IsCaProfile || csrEntity.IsInfrastructureCert));
            }

            // Reissue requires the previous certificate to be revoked with a non-compromise reason
            // (RFC 5280 §5.3.1). When the operator hasn't already revoked it, it is revoked as
            // Superseded through ICertificateRevocationService (CRL regeneration, audit,
            // notifications), but only once the replacement has been issued and stored: every check
            // that can refuse the reissue runs first, so a refused reissue never takes the
            // predecessor out of service. An already-revoked predecessor must carry an allowed
            // reason. "Expired" is no longer a stored revocation reason: natural expiry is detected
            // via NotAfter < now, and an expired predecessor is not revoked. Bootstrap-seeded certs
            // (e.g. the Web TLS cert) carry an empty reason while unrevoked, which reads as "not yet revoked".
            var allowedReissueReasons = AllowedReissueReasons;
            var isExpired = prevCert.NotAfter < DateTime.UtcNow;
            var predecessorInService = !isExpired && !prevCert.Revoked;
            // A caller that keeps the predecessor leaves it valid until it expires; it is still marked reissued.
            var revokePredecessor = predecessorInService && options.RevokePredecessor;
            if (!isExpired && !predecessorInService && !allowedReissueReasons.Contains(prevCert.RevocationReason, StringComparer.OrdinalIgnoreCase))
                throw new ConfigurationValidationException($"Reissue is only allowed for revoked certificates with reasons:" +
                    $" {string.Join(", ", allowedReissueReasons)} (or naturally expired).\nIn the event of a key compromise, create a new CSR.", ErrorCodes.ReissueReasonNotPermitted);

            Pkcs10CertificationRequest? csr = null;
            AsymmetricKeyParameter reissuePublicKey;
            if (reissueKey.Kind == CertificateRequestKeyKind.PublicKey)
            {
                reissuePublicKey = KeyEstablishmentKeyOf(reissueKey, csrEntity);
            }
            else
            {
                csr = reissueKey.Pkcs10();
                EnsureRequestSignedByItsKey(csr, signatureInvalidCode: null);
                reissuePublicKey = KeyCodec.PublicKeyOf(csr);
            }

            // CLM-007: When the previous certificate was revoked for KeyCompromise (or
            // CACompromise), the old key MUST NOT be reused — the whole point of a
            // compromise revocation is that the key material is no longer trustworthy.
            // Compare the SubjectPublicKeyInfo DER bytes of the old cert against the
            // new CSR's public key; if they match, reject with a clear message.
            //
            // The refusal used to be thrown inside a try whose `catch (InvalidOperationException)
            // { throw; }` was meant to pass it on. ConfigurationValidationException is not an
            // InvalidOperationException, so the general catch swallowed it, logged "allowing
            // reissue" and the CA signed a fresh certificate for the compromised key. The
            // comparison now runs on its own, and a comparison that cannot be made refuses
            // rather than allows: a compromise check that fails open is no check.
            //
            // Which reasons count is the compromised-key check's rule: key compromise always, CA
            // or AA compromise only on a CA certificate. A leaf revoked because its issuer was
            // compromised keeps a good key, so a bulk reissue under a new CA may certify it again.
            if (CompromisedKeyGuard.IsCompromiseFor(prevCert.RevocationReason, prevCert.IsCA))
            {
                if (ReusesCompromisedKey(prevCert, reissuePublicKey, out var compareError))
                {
                    if (compareError != null)
                        _logger.LogWarning(compareError,
                            "CLM-007: Could not compare public keys for key-compromise reuse check on certificate {CertId}; refusing the reissue.",
                            prevCert.CertificateId);
                    throw new ConfigurationValidationException(
                        "Cannot reuse the same key for a certificate that was revoked due to key compromise. " +
                        "Generate a new key pair and submit a fresh CSR.", ErrorCodes.KeyReuseAfterCompromise);
                }
            }

            // The same key revoked as compromised under any other certificate, at any CA, refuses
            // the reissue too, before the predecessor is touched.
            // A dry run (a bulk reissue plan) refuses alike but writes no audit row.
            await new CompromisedKeyGuard(_db, options.DryRun ? null : _audit, _logger).EnsureNotCompromisedAsync(
                reissuePublicKey, "Reissue", CancellationToken.None, reissueCaEntity.Id, reissueCaEntity.SpaceId);

            if (csrEntity.CertProfileId == null)
                throw new ConfigurationValidationException("No certificate profile associated with CSR");

            // Resolve the effective (merged/inherited) cert profile instead of using the raw entity
            var effectiveCertProfile = await _profileResolver.ResolveCertProfileAsync(csrEntity.CertProfileId.Value);

            if (!_validation.NotBeyondMaximumDate(notBefore, notAfter, effectiveCertProfile))
                throw new ConfigurationValidationException($"The reissued certificate's NotAfter exceeds the certificate profile's maximum validity ({effectiveCertProfile.ValidityPeriodMax ?? "P1Y (default)"} from its start). Reduce the validity period or update the cert profile.",
                    ErrorCodes.ValidityExceedsProfileMaximum);

            if (!_validation.ValidityDurationMeetsMinimum(notBefore, notAfter, effectiveCertProfile))
                throw new ConfigurationValidationException($"Reissued certificate validity duration is shorter than the profile's minimum ({effectiveCertProfile.ValidityPeriodMin ?? "not set"}). Extend NotAfter or use a different profile.",
                    ErrorCodes.ValidityBelowProfileMinimum);

            EnsureKeyAllowedBySystemPolicy(reissuePublicKey);
            _validation.ValidateAgainstCertProfile(csrEntity.KeyAlgorithm, csrEntity.KeySize, csrEntity.SignatureAlgorithm, effectiveCertProfile);
            _validation.ValidateAgainstSigningProfile(csrEntity.KeyAlgorithm, csrEntity.SignatureAlgorithm, signingProfile);

            // Infrastructure certs (TSA, OCSP) bypass quota enforcement. A dry run reads it here;
            // a run takes it below, once it is known that a certificate will be signed, so a
            // reissue stored for approval is not refused, nor raises the quota alert, for a
            // certificate it does not issue.
            if (!csrEntity.IsInfrastructureCert && options.DryRun)
                await EnforceQuotaAsync(signingProfile, readOnly: true);

            var now = DateTime.UtcNow;
            // As on issuance: the default expiry from the requested start (from now when none was
            // requested). A reissue does not copy its predecessor's length.
            var timeDefault = DefaultExpiry(notBefore, effectiveCertProfile,
                useMaximum: csrEntity.IsInfrastructureCert || effectiveCertProfile.IsCaProfile);

            // Backdate an auto-generated start time so the certificate is valid on verifiers whose
            // clocks trail ours. An explicitly requested notBefore is honoured as given.
            // AsUtc: a requested window read back from the database arrives as
            // DateTimeKind.Unspecified, and every comparison, clamp and audit record below should
            // see the same instant the certificate will carry. See CertificateValidityUtil.AsUtc.
            var validFrom = CertificateValidityUtil.AsUtc(notBefore) ?? CertificateValidityUtil.DefaultNotBefore();
            var validTo = CertificateValidityUtil.AsUtc(notAfter) ?? timeDefault;

            // The space ceiling is applied before the issuing CA's own expiry so that a
            // certificate limited by both reports both reasons rather than only the tighter one.
            // isCaCertificate is the resolved profile flag alone: reissue has no CA-creation caller
            // and refuses a CA-flagged profile outright further up, so this can only ever be false
            // here — it is passed for the same reason the guard above exists, so that a future
            // change which admits a CA profile to this path does not silently shorten it.
            validTo = ApplySpaceValidityCeiling(
                validTo, validFrom, caSpace,
                csrEntity.IsInfrastructureCert,
                isCaCertificate: effectiveCertProfile.IsCaProfile,
                ceilingEnforcement,
                issuanceDiagnostics);

            // Clamp certificate validity to the issuing CA's NotAfter with a 5-minute margin.
            var reissueCaNotAfterMargin = caMatch.NotAfter - TimeSpan.FromMinutes(5);
            if (validTo > reissueCaNotAfterMargin)
            {
                var originalValidTo = validTo;
                validTo = reissueCaNotAfterMargin;
                var msg = $"Certificate validity clamped from {originalValidTo:yyyy-MM-dd} to {validTo:yyyy-MM-dd} because the issuing CA expires on {caMatch.NotAfter:yyyy-MM-dd}.";
                _logger.LogWarning(msg);
                issuanceDiagnostics.Add(Diagnostic.Warning(
                    ErrorCodes.ValidityClampedToIssuer,
                    "Validity shortened",
                    msg,
                    remediation: "Renew or replace the issuing CA to issue for the full requested period.",
                    field: "validTo"));

                // After clamping, verify the shortened validity still meets the profile's minimum.
                if (!_validation.ValidityDurationMeetsMinimum(validFrom, validTo, effectiveCertProfile))
                {
                    var minDuration = effectiveCertProfile.ValidityPeriodMin ?? "P0D";
                    throw new ConfigurationValidationException(
                        $"Cannot reissue certificate: the issuing CA expires on {caMatch.NotAfter:yyyy-MM-dd}, " +
                        $"which would produce a validity shorter than the profile's minimum ({minDuration}). " +
                        $"Either reduce the profile's minimum validity, extend the CA's lifetime, or use a different CA.", ErrorCodes.IssuingCaExpiresTooSoon);
                }
            }

            // Raise to the issuer's start rather than refusing. A leaf cannot be valid before its
            // issuer, so the issuer's notBefore is the correct earliest value — and this is what
            // makes backdating safe against CAs whose own notBefore was not backdated, including
            // every CA created before that change. Consistent with how the notAfter clamp above
            // adjusts and warns instead of throwing.
            validFrom = CertificateValidityUtil.ClampToIssuer(validFrom, caMatch.NotBefore, out var startClamped);
            if (startClamped)
            {
                var startMsg = $"Certificate NotBefore raised to the issuing CA's start date ({caMatch.NotBefore:O}); "
                             + "a certificate cannot be valid before its issuer.";
                _logger.LogWarning(startMsg);
                issuanceDiagnostics.Add(Diagnostic.Warning(
                    ErrorCodes.NotBeforeRaisedToIssuer,
                    "Start date raised",
                    startMsg,
                    field: "validFrom"));
            }
            CertificateValidityUtil.EnsureUsableWindow(validFrom, validTo);

            // 17 bytes with leading 0x00 → 128 bits of random magnitude, positive.
            var reissueSerialBytes = new byte[17];
            reissueSerialBytes[0] = 0x00;
            RandomNumberGenerator.Fill(reissueSerialBytes.AsSpan(1));
            var serialNumber = new BigInteger(1, reissueSerialBytes);

            // Caller-supplied overrides (newSubjectDn / newSans) take priority over whatever was stored
            // on the original CSR. They are held in locals and go through the same
            // ApplySubjectOverrides / ApplySanOverrides path; profile validation below re-validates the
            // final subject/SANs, so this cannot bypass any rules. The request row takes them only
            // once the replacement is signed and stored, so a check that refuses leaves nothing on
            // the tracked row for a later save to write.
            var reissueSubjectOverrides = csrEntity.SubjectOverrides;
            var reissueSanOverrides = csrEntity.SanOverrides;
            if (!string.IsNullOrWhiteSpace(newSubjectDn))
            {
                var parsedRdns = RequestProfileValidationService.ParseSubjectDn(newSubjectDn);
                if (parsedRdns.Count == 0)
                    throw new InvalidRequestException(
                        $"Reissue subject DN override could not be parsed: '{newSubjectDn}'. " +
                        "Expected comma-separated RDNs such as 'CN=api.example.com,O=Example,C=US'.", ErrorCodes.SubjectDnOverrideInvalid);
                // Overrides hold values as the subject's value list does (SubjectDnText.AsConverterInput).
                reissueSubjectOverrides = JsonSerializer.Serialize(parsedRdns.ToDictionary(r => r.Key, r => SubjectDnText.AsConverterInput(r.Value)));
            }

            if (newSans != null)
            {
                reissueSanOverrides = JsonSerializer.Serialize(newSans);
            }

            // Apply subject DN overrides if present
            var reissueSubjectDn = ApplySubjectOverrides(
                csr != null ? _builder.ResolveSubjectDn(csr, csrEntity) : new X509Name(csrEntity.Subject), reissueSubjectOverrides);
            RequestProfileEnforcement.EnsureCarried(reissueSubjectDn);

            // Apply SAN overrides if present
            var reissueEffectiveSans = ApplySanOverrides(csrEntity.SubjectAlternativeNames, reissueSanOverrides);

            // Re-validate overridden subject DN and SANs against profile rules
            ValidateOverridesAgainstProfile(reissueSubjectDn, reissueEffectiveSans, reissueSubjectOverrides, reissueSanOverrides, effectiveCertProfile.AllowWildcard);

            // A reissue under new names is held to the original request's profile as well.
            await new RequestProfileEnforcement(_db, _profileResolver).EnsureSatisfiedAsync(csrEntity, reissueSubjectDn, reissueEffectiveSans);

            // Evaluate system-wide certificate policy rules before building the certificate
            EnforceCertPolicy(csrEntity.KeyAlgorithm, csrEntity.KeySize, csrEntity.SignatureAlgorithm,
                validFrom, validTo, reissueSubjectDn.ToString(), ParseSanJson(reissueEffectiveSans),
                effectiveCertProfile.SourceProfileId.ToString(), csrEntity.IsInfrastructureCert,
                isCaCertificate: effectiveCertProfile.IsCaProfile);

            // Validate subject DN and SANs against issuing CA name constraints
            await ValidateNameConstraintsAsync(caMatch, refCACert, reissueSubjectDn, ParseSanJson(reissueEffectiveSans), isCaCertificate: false);

            var extendedOids = _validation.SetupAllowedExtendedOids(effectiveCertProfile.ExtendedKeyUsages, signingProfile.AllowedEKUs, issuanceDiagnostics,
                allowNoExtendedKeyUsage: effectiveCertProfile.IsCaProfile || csrEntity.IsInfrastructureCert);
            var standardOids = _validation.SetupAllowedStandardOids(effectiveCertProfile.KeyUsages);

            // Refuse a subject the Certificates row cannot hold. Signing happens on the next line
            // and cannot be undone by a failed INSERT: when this column was narrower than the DN
            // the application permits, the certificate was signed by the production CA and then
            // lost — no row, so never on a CRL, never revocable, invisible to OCSP. Checking before
            // signing is the only ordering that cannot produce that outcome.
            EnsureSubjectDnIsStorable(reissueSubjectDn);

            // PQC Only, judged here as well as where the certificate is signed, so a dry run sees the refusal a run would.
            var reissuePqcOnly = new PqcOnlyFacts(PqcOnlyExemption.None, null, csrEntity.IsInfrastructureCert, effectiveCertProfile.Name);
            await _pqcOnly.EnsureIssuanceAsync(reissuePqcOnly.For(refCACert, reissueCaEntity, null, caMatch, reissuePublicKey));

            // Every check that can refuse has been made. A dry run ends here, with nothing signed or written.
            if (options.DryRun)
                return new ReissueOutcome(null, null, null, issuanceDiagnostics);

            // New names under profiles a request made by hand needs an approver for: the reissue
            // becomes a request awaiting approval, by the person who asked, over the same key and
            // naming the certificate it replaces. Nothing is signed, and the predecessor stays in
            // service until the replacement is issued and someone revokes it. The names compared
            // are those the replacement would carry, whether the caller gave them or the stored
            // request holds them (overrides that differ from the certificate, or a reissue from an
            // older request of the same key).
            if (holdChangedNamesFor is Guid requesterId
                && !ReissueNames.Same(prevCert, reissueSubjectDn, reissueEffectiveSans)
                && await new RequestProfileEnforcement(_db, _profileResolver).ByHandNeedsApprovalAsync(csrEntity.RequestProfileId, csrEntity.CertProfileId))
            {
                // A request that could never be issued as the replacement is not stored.
                if (!predecessorInService)
                    throw new ResourceConflictException(
                        "This certificate is already revoked or expired, so a reissue under new names cannot wait for approval as its replacement. "
                        + "Make a new request with these names instead.", ErrorCodes.ReplacedCertificateNotInService);
                // One reissue under new names waits for each certificate at a time.
                if (await _db.CertificateRequests.AsNoTracking().AnyAsync(r => r.SupersedesCertificateId == prevCert.CertificateId
                        && r.IssuedCertificateId == null && OpenStatuses.Contains(r.Status)))
                    throw new ResourceConflictException(
                        "A reissue of this certificate under new names already waits for approval. Approve, deny or cancel that request first.",
                        ErrorCodes.ReissueAwaitingApproval);
                var held = new CertRequestEntity
                {
                    Subject = csrEntity.Subject,
                    SubjectAlternativeNames = csrEntity.SubjectAlternativeNames,
                    KeyAlgorithm = csrEntity.KeyAlgorithm,
                    KeySize = csrEntity.KeySize,
                    SignatureAlgorithm = csrEntity.SignatureAlgorithm,
                    Status = "PendingApproval",
                    RequestorUserId = requesterId,
                    CertProfileId = csrEntity.CertProfileId,
                    SigningProfileId = signingProfile.Id,
                    IsInfrastructureCert = csrEntity.IsInfrastructureCert,
                    SubmittedAt = DateTime.UtcNow,
                    RenewalOfCertificateId = prevCert.CertificateId,
                    SupersedesCertificateId = prevCert.CertificateId,
                    RequestedNotBefore = notBefore,
                    RequestedNotAfter = notAfter,
                };
                CertificateRequestKey.CarryTo(csrEntity, held);
                CertificateRequestLineage.CarryForward(csrEntity, held, reusesCsr: true);
                held.SubjectOverrides = reissueSubjectOverrides;
                held.SanOverrides = reissueSanOverrides;
                _db.CertificateRequests.Add(held);
                await _db.SaveChangesAsync();
                if (issuanceTransaction != null)
                    await issuanceTransaction.CommitAsync();
                return new ReissueOutcome(null, null, null, issuanceDiagnostics, HeldForApprovalRequestId: held.Id);
            }

            if (!csrEntity.IsInfrastructureCert)
                await EnforceQuotaAsync(signingProfile);

            // A reissue replaces the certificate the request last issued; the signer's journal
            // record says so.
            var origin = await ModularCA.Core.Services.Journal.IssuanceNotes.TakeAsync(
                _db, csrEntity, effectiveCertProfile.SourceProfileId, reissueCaEntity.SpaceId,
                replacesCertificateId: csrEntity.IssuedCertificateId ?? certId);

            // Build and sign the certificate
            var issuedCert = await BuildSignedAsync(
                serialNumber, caMatch, refCACert, reissueCaEntity, null, reissueSubjectDn, reissuePublicKey,
                validFrom, validTo, standardOids, extendedOids,
                reissueEffectiveSans, signingProfile,
                effectiveCertProfile.IsCaProfile,
                effectiveCertProfile.AllowWildcard,
                RequestedExtension.FromJson(csrEntity.AdditionalExtensions), reissuePqcOnly, origin);

            // Stored cert.Pem is leaf-only. Chain endpoints rebuild the issuer chain on demand.
            var certPem = EncodeCertPem(issuedCert);

            // Save to DB
            var certModel = BuildCertModel(issuedCert, certPem, standardOids, extendedOids,
                effectiveCertProfile.SourceProfileId, signingProfile.Id, null, null, null,
                isCa: effectiveCertProfile.IsCaProfile,
                issuerCertificateId: refCACert.CertificateId,
                expiryWarnings: effectiveCertProfile.ExpiryWarnings);

            await _certStore.SaveCertificateAsync(issuedCert.GetEncoded(), certModel);

            // The request row follows its certificate to the signing profile it is now issued
            // under, so a later renewal or reissue of the replacement stays at that CA.
            if (movesProfile)
            {
                csrEntity.SigningProfileId = signingProfile.Id;
                csrEntity.SigningProfile = signingProfile;
            }

            // The request row now describes the replacement, so a later renewal or reissue of it
            // starts from the names it carries.
            csrEntity.SubjectOverrides = reissueSubjectOverrides;
            csrEntity.SanOverrides = reissueSanOverrides;
            await SetCsrStatus(_db, csrEntity, certModel.SerialNumber);

            // Re-query the previous certificate to avoid overwriting concurrent changes
            await _db.Entry(prevCert).ReloadAsync();
            prevCert.IsReissued = true;
            prevCert.KeptValidAfterReissue = predecessorInService && !options.RevokePredecessor;
            _db.Update(prevCert);
            await _db.SaveChangesAsync();

            // Link the new certificate to a CSR record so subsequent reissues can find it.
            // Clone the original CSR entity with the new cert's ID.
            var newCertForLink = await _db.Certificates
                .ResolveBySerialOrNullAsync(certModel.SerialNumber);
            if (newCertForLink != null)
            {
                var reissueCsr = new CertRequestEntity
                {
                    Subject = csrEntity.Subject,
                    SubjectAlternativeNames = csrEntity.SubjectAlternativeNames,
                    CSR = csrEntity.CSR,
                    KeyAlgorithm = csrEntity.KeyAlgorithm,
                    KeySize = csrEntity.KeySize,
                    SignatureAlgorithm = csrEntity.SignatureAlgorithm,
                    Status = "Issued",
                    RequestorUserId = csrEntity.RequestorUserId,
                    CertProfileId = csrEntity.CertProfileId,
                    SigningProfileId = csrEntity.SigningProfileId,
                    IssuedCertificateId = newCertForLink.CertificateId,
                    IsInfrastructureCert = csrEntity.IsInfrastructureCert,
                    SubmittedAt = DateTime.UtcNow,
                    RenewalOfCertificateId = prevCert.CertificateId,
                };
                CertificateRequestKey.CarryTo(csrEntity, reissueCsr);
                CertificateRequestLineage.CarryForward(csrEntity, reissueCsr, reusesCsr: true);
                _db.CertificateRequests.Add(reissueCsr);
                await _db.SaveChangesAsync();
            }

            // The replacement, the request's status, the predecessor's reissued flag and the link
            // commit together, releasing the reservation taken above.
            if (issuanceTransaction != null)
                await issuanceTransaction.CommitAsync();

            if (newCertForLink != null)
                await CarryReviewFlagsAsync(prevCert.CertificateId, newCertForLink.CertificateId, CancellationToken.None);

            // Submit to Certificate Transparency logs (fire-and-forget — never blocks issuance)
            await SubmitToCTLogsIfEnabledAsync(issuedCert, caMatch, effectiveCertProfile, certModel.SerialNumber);

            // Increment Prometheus metrics for certificate reissuance
            var reissueCaLabel = caMatch.SubjectDN?.ToString() ?? "unknown";
            var reissueProfileName = signingProfile.Name ?? "unknown";
            MetricsService.CertsIssued.WithLabels(reissueCaLabel, reissueProfileName).Inc();

            // Always emit CertificateIssued to the general audit log
            // after a successful reissue too, so the cross-channel query surface has a
            // single table with every issuance event. Reissue path already resolved the
            // CA entity earlier in the method (reissueCaEntity) for the space-enabled
            // check — reuse it here.
            await EmitCertificateIssuedAuditAsync(csrEntity, certModel, reissueCaEntity);

            // Copy ACLs from the old certificate to the newly issued certificate
            try
            {
                var newCertEntity = await _db.Certificates
                    .AsNoTracking()
                    .ResolveBySerialOrNullAsync(certModel.SerialNumber);
                if (newCertEntity != null)
                {
                    await _certificateAccessService.UpdatePermissionsOntoReissuedCertificate(
                        newCertEntity.CertificateId, csrEntity.RequestorUserId ?? Guid.Empty, predecessorCertId);
                }
                else
                {
                    _logger.LogWarning("Could not find newly issued certificate {Serial} to copy ACLs", certModel.SerialNumber);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "Failed to copy ACLs from previous certificate to reissued certificate {Serial}", certModel.SerialNumber);
            }

            // The replacement is issued, stored and linked; only now is the predecessor revoked. A
            // failure here leaves both certificates valid, never neither: the predecessor is
            // already marked reissued, so a retry cannot issue a second replacement. The
            // supersession is the product's own consequence of the reissue, so its fact takes the
            // queue rather than waiting for the signer's journal before the commit.
            Exception? revocationFailure = null;
            if (revokePredecessor)
            {
                try
                {
                    var actor = options.Actor ?? new RevocationActor(null, "system");
                    if (options.QuietRevocation)
                        await _revocation.RevokeQuietlyAsync(prevCert.CertificateId, Shared.Enums.RevocationReason.Superseded, actor, RevocationJournaling.Queued);
                    else
                        await _revocation.RevokeCertificateAsync(prevCert.CertificateId, null, Shared.Enums.RevocationReason.Superseded, null, actor, RevocationJournaling.Queued);
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex,
                        "Reissue issued {NewSerial} but could not revoke its predecessor {OldSerial}; revoke it (Superseded) manually.",
                        certModel.SerialNumber, prevCert.SerialNumber);
                    await AuditReplacedCertificateNotRevokedAsync(prevCert, certModel.SerialNumber, csrEntity, reissueCaEntity, ex);
                    revocationFailure = new InvalidOperationException(
                        $"The replacement certificate {certModel.SerialNumber} was issued, but revoking its predecessor "
                        + $"{prevCert.SerialNumber} failed: {ex.Message} Revoke the predecessor (reason Superseded) manually.", ex);
                }
            }

            return new ReissueOutcome(new IssuanceResult(certPem, issuanceDiagnostics), newCertForLink?.CertificateId, certModel.SerialNumber,
                issuanceDiagnostics, PredecessorRevoked: revokePredecessor && revocationFailure == null, PredecessorRevocationFailure: revocationFailure);
        }

        /// <summary>
        /// Submits the issued certificate to Certificate Transparency logs if the effective profile
        /// has CT enabled. Stores the returned SCTs on the certificate entity. Failures are caught
        /// and logged — CT submission never prevents certificate issuance.
        /// </summary>
        /// <param name="issuedCert">The issued BouncyCastle certificate.</param>
        /// <param name="caCert">The issuing CA certificate.</param>
        /// <param name="effectiveProfile">The resolved effective certificate profile.</param>
        /// <param name="serialNumber">The serial number of the stored certificate entity.</param>
        private async Task SubmitToCTLogsIfEnabledAsync(
            X509Certificate issuedCert,
            X509Certificate caCert,
            Models.EffectiveCertProfile effectiveProfile,
            string serialNumber)
        {
            try
            {
                if (!effectiveProfile.CtEnabled)
                    return;

                List<Guid>? ctLogIds = null;
                if (!string.IsNullOrWhiteSpace(effectiveProfile.CtLogIds))
                    ctLogIds = JsonSerializer.Deserialize<List<Guid>>(effectiveProfile.CtLogIds, SafeJsonOptions.Default);

                var scts = await _ctSubmission.SubmitToCTLogsAsync(
                    issuedCert.GetEncoded(),
                    caCert.GetEncoded(),
                    ctLogIds);

                if (scts.Count > 0)
                {
                    var sctBase64List = scts.Select(Convert.ToBase64String).ToList();
                    var sctJson = JsonSerializer.Serialize(sctBase64List);

                    var certEntity = await _db.Certificates
                        .ResolveBySerialOrNullAsync(serialNumber);
                    if (certEntity != null)
                    {
                        certEntity.SctJson = sctJson;
                        await _db.SaveChangesAsync();
                    }

                    _logger.LogInformation("Stored {SctCount} SCT(s) for certificate {SerialNumber}", scts.Count, serialNumber);
                }
            }
            catch (Exception ex)
            {
                _logger.LogWarning(ex, "CT log submission failed for certificate {SerialNumber} — issuance unaffected", serialNumber);
                await _audit.LogAsync(
                    AuditActionType.CertificateIssued,
                    actorUserId: null, actorUsername: null,
                    targetEntityType: "Certificate", targetEntityId: serialNumber,
                    details: new { CtSubmission = "Failed", Error = ex.Message },
                    sourceIp: null, success: false,
                    errorMessage: $"CT submission failed: {ex.Message}");
            }
        }

        /// <summary>
        /// The subject and subject alternative names issuing <paramref name="request"/> gives its
        /// certificate: the subject the request asks for (a CMP request's sanitized subject text,
        /// an ML-KEM request's subject text, or the CSR's subject with
        /// <see cref="CertificateBuilderService.SubjectOf"/>'s fallback to the first DNS name),
        /// then <see cref="ApplySubjectOverrides"/> and <see cref="ApplySanOverrides"/>. Issuance
        /// and the request pages both read the names from here.
        /// </summary>
        /// <param name="request">The stored request.</param>
        /// <param name="kind">How the request carries its key (<see cref="CertificateRequestKey.Kind"/>).</param>
        /// <param name="csr">The parsed PKCS#10, required for <see cref="CertificateRequestKeyKind.Pkcs10"/>.</param>
        /// <returns>The subject, and the SANs as a JSON array of <c>TYPE:value</c> strings or null.</returns>
        internal static (X509Name Subject, string? SansJson) NamesToIssue(CertRequestEntity request, CertificateRequestKeyKind kind, Pkcs10CertificationRequest? csr)
        {
            var subject = kind switch
            {
                CertificateRequestKeyKind.LegacyCmp => new X509Name(SanitizeCmpSubject(request.Subject)),
                CertificateRequestKeyKind.PublicKey => new X509Name(request.Subject),
                _ => CertificateBuilderService.SubjectOf(csr ?? throw new InvalidOperationException("A PKCS#10 request needs its CSR to name its subject."), request),
            };
            return (ApplySubjectOverrides(subject, request.SubjectOverrides),
                ApplySanOverrides(request.SubjectAlternativeNames, request.SanOverrides));
        }

        /// <summary>
        /// The names issuing the stored <paramref name="request"/> would give its certificate
        /// (<see cref="NamesToIssue(CertRequestEntity, CertificateRequestKeyKind, Pkcs10CertificationRequest?)"/>),
        /// for showing: the subject as text and the SANs as <c>TYPE:value</c> strings. Null when the
        /// request holds no key or its names cannot be read (an override issuance would refuse).
        /// </summary>
        /// <param name="request">The stored request.</param>
        public static (string Subject, List<string> Sans)? NamesToIssue(CertRequestEntity request)
        {
            ArgumentNullException.ThrowIfNull(request);
            try
            {
                var key = CertificateRequestKey.Read(request);
                if (!key.HasKey)
                    return null;
                var (subject, sans) = NamesToIssue(request, key.Kind, key.Kind == CertificateRequestKeyKind.Pkcs10 ? key.Pkcs10() : null);
                return (subject.ToString(), ParseSanJson(sans));
            }
            catch (Exception)
            {
                return null;
            }
        }

        /// <summary>
        /// The names a request list shows for <paramref name="request"/>: those issuing it gives
        /// (<see cref="NamesToIssue(CertRequestEntity)"/>) when it carries overrides or is still open,
        /// else those it was made with, under which it was issued. Null when it carries overrides and
        /// its names cannot be read, which issuance refuses.
        /// </summary>
        /// <param name="request">The stored request.</param>
        /// <param name="requestedSans">The SANs the request was made with, as <c>TYPE:value</c> strings.</param>
        public static (string Subject, List<string> Sans)? NamesToShow(CertRequestEntity request, List<string> requestedSans)
        {
            ArgumentNullException.ThrowIfNull(request);
            var hasOverrides = HasNameOverrides(request);
            var effective = hasOverrides || request.Status is not ("Issued" or "Rejected" or "Cancelled")
                ? NamesToIssue(request)
                : (request.Subject, requestedSans);
            return effective == null && !hasOverrides ? (request.Subject, requestedSans) : effective;
        }

        /// <summary>Whether <paramref name="request"/> carries subject or SAN overrides, so its certificate's names are not those it was made with.</summary>
        /// <param name="request">The stored request.</param>
        public static bool HasNameOverrides(CertRequestEntity request)
            => !string.IsNullOrWhiteSpace(request.SubjectOverrides) || !string.IsNullOrWhiteSpace(request.SanOverrides);

        /// <summary>
        /// Parses a JSON-encoded list of Subject Alternative Names from the CSR entity.
        /// Returns an empty list if the input is null, empty, or not valid JSON.
        /// </summary>
        /// <param name="sanJson">The JSON string containing SANs, or null.</param>
        /// <returns>A list of SAN strings.</returns>
        private static List<string> ParseSanJson(string? sanJson)
        {
            if (string.IsNullOrWhiteSpace(sanJson))
                return new List<string>();

            try
            {
                return JsonSerializer.Deserialize<List<string>>(sanJson, SafeJsonOptions.Default) ?? new List<string>();
            }
            catch
            {
                return new List<string>();
            }
        }

        /// <summary>
        /// Whether <paramref name="csr"/> carries the same public key as the compromised
        /// certificate <paramref name="compromised"/> (CLM-007). Fails closed: when the keys
        /// cannot be compared (an unreadable certificate or key), this returns true and sets
        /// <paramref name="error"/>, so the caller refuses rather than reissues.
        /// </summary>
        /// <param name="compromised">The predecessor, revoked for KeyCompromise or CACompromise.</param>
        /// <param name="csr">The request the reissue would sign.</param>
        /// <param name="error">Why the comparison could not be made, or null when it was.</param>
        /// <returns>True when the key is reused, or when that cannot be ruled out.</returns>
        internal static bool ReusesCompromisedKey(CertificateEntity compromised, Pkcs10CertificationRequest csr, out Exception? error)
            => ReusesCompromisedKey(compromised, () => KeyCodec.PublicKeyOf(csr), out error);

        /// <summary>
        /// <see cref="ReusesCompromisedKey(CertificateEntity, Pkcs10CertificationRequest, out Exception?)"/>
        /// for a request whose key is held without a PKCS#10 (an ML-KEM key), failing closed the same way.
        /// </summary>
        /// <param name="compromised">The predecessor, revoked for KeyCompromise or CACompromise.</param>
        /// <param name="publicKey">The key the reissue would certify.</param>
        /// <param name="error">Why the comparison could not be made, or null when it was.</param>
        internal static bool ReusesCompromisedKey(CertificateEntity compromised, AsymmetricKeyParameter publicKey, out Exception? error)
            => ReusesCompromisedKey(compromised, () => publicKey, out error);

        private static bool ReusesCompromisedKey(CertificateEntity compromised, Func<AsymmetricKeyParameter> requestKey, out Exception? error)
        {
            error = null;
            try
            {
                var prevBcCert = new X509CertificateParser().ReadCertificate(compromised.RawCertificate)
                    ?? throw new InvalidDataException("The compromised certificate could not be read.");
                var oldPubKeyDer = KeyCodec.SubjectPublicKeyInfoOf(KeyCodec.PublicKeyOf(prevBcCert)).GetEncoded();
                var newPubKeyDer = KeyCodec.SubjectPublicKeyInfoOf(requestKey()).GetEncoded();
                return oldPubKeyDer.AsSpan().SequenceEqual(newPubKeyDer);
            }
            catch (Exception e)
            {
                error = e;
                return true;
            }
        }

        /// <summary>
        /// Refuses a stored PKCS#10 that is not signed by the key it asks to certify: with
        /// <see cref="ErrorCodes.CsrKeyCannotSign"/> when that key cannot sign at all (ML-KEM), and
        /// otherwise with <paramref name="signatureInvalidCode"/>.
        /// </summary>
        /// <param name="csr">The request.</param>
        /// <param name="signatureInvalidCode">The code of a signature that does not verify; null for the unclassified one.</param>
        /// <exception cref="InvalidRequestException">The request does not verify.</exception>
        internal static void EnsureRequestSignedByItsKey(Pkcs10CertificationRequest csr, string? signatureInvalidCode = ErrorCodes.CsrSignatureInvalid)
        {
            if (SignatureVerification.AsksToCertifyKeyThatCannotSign(csr))
                throw new InvalidRequestException(
                    CertificateUtil.CsrKeyCannotSignMessage(MlKem.NameOfOid(csr.GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm.Algorithm.Id)!),
                    ErrorCodes.CsrKeyCannotSign);
            if (!SignatureVerification.VerifyRequest(csr))
                throw new InvalidRequestException("CSR signature verification failed", signatureInvalidCode);
        }

        /// <summary>
        /// The key of a request that holds a public key and no PKCS#10, once the row's account of it
        /// holds up: possession proved in a way this version accepts (the CA generated the key,
        /// <see cref="RequestKeyProof.ServerGenerated"/>, or the holder answered the decapsulation
        /// challenge, <see cref="RequestKeyProof.KemChallenge"/>; nothing else), the key one that
        /// cannot sign (ML-KEM; a signature key proves possession with a PKCS#10), and the key the
        /// algorithm the row records. Read for issuance and reissue alike.
        /// </summary>
        /// <param name="requestKey">The row's key, as <see cref="CertificateRequestKey.Read"/> gave it.</param>
        /// <param name="request">The row.</param>
        /// <exception cref="InvalidRequestException">The row's account of its key does not hold up.</exception>
        internal static AsymmetricKeyParameter KeyEstablishmentKeyOf(CertificateRequestKey requestKey, CertRequestEntity request)
        {
            if (requestKey.Proof is not (RequestKeyProof.ServerGenerated or RequestKeyProof.KemChallenge))
                throw new InvalidRequestException(
                    $"The request's key has no proof of possession this version accepts (recorded: {requestKey.Proof ?? "none"}).",
                    ErrorCodes.CsrSignatureInvalid);
            var publicKey = requestKey.PublicKey();
            if (!KeyAlgorithmPolicy.IsKeyEstablishmentOnly(publicKey))
                throw new InvalidRequestException(
                    "A request without a PKCS#10 is for an ML-KEM key only; a key that can sign proves possession with a PKCS#10.",
                    ErrorCodes.CsrSignatureInvalid);
            if (!string.Equals(KeyAlgorithmPolicy.DetectKeyAlgorithm(publicKey), request.KeyAlgorithm, StringComparison.OrdinalIgnoreCase))
                throw new InvalidRequestException(
                    $"The request records {request.KeyAlgorithm} and holds an {KeyAlgorithmPolicy.DetectKeyAlgorithm(publicKey)} key.",
                    ErrorCodes.CsrSignatureInvalid);
            return publicKey;
        }

        /// <summary>
        /// The key that, present in a subject-override dictionary, makes the overrides the whole
        /// subject rather than changes to the CSR's (see <see cref="ApplySubjectOverrides"/>). Not
        /// a valid attribute name, so no ordinary override can collide with it.
        /// </summary>
        internal const string ReplaceSubjectKey = "*";

        /// <summary>
        /// Applies subject DN overrides from the CSR entity. Parses the JSON dictionary of
        /// field overrides and reconstructs the X509Name by replacing matched RDN components.
        /// Returns the original subject DN unchanged when no overrides are present. When the
        /// dictionary carries <see cref="ReplaceSubjectKey"/>, the overrides are the whole subject
        /// and nothing of <paramref name="originalSubject"/> survives. Override values are held in
        /// the value converter's input form (<see cref="SubjectDnText.AsConverterInput"/>); each
        /// kept value of the original encodes as it did, a text value that begins with '#' as text.
        /// An override value that begins with '#' unescaped is read as hex only when the overrides
        /// replace the subject; otherwise it is text.
        /// </summary>
        /// <param name="originalSubject">The original subject DN resolved from the CSR.</param>
        /// <param name="subjectOverridesJson">JSON dictionary of subject field overrides, or null.</param>
        /// <returns>The subject DN with overrides applied.</returns>
        internal static X509Name ApplySubjectOverrides(X509Name originalSubject, string? subjectOverridesJson)
        {
            if (string.IsNullOrWhiteSpace(subjectOverridesJson))
                return originalSubject;

            Dictionary<string, string>? overrides;
            try
            {
                overrides = JsonSerializer.Deserialize<Dictionary<string, string>>(subjectOverridesJson, SafeJsonOptions.Default);
            }
            catch
            {
                return originalSubject;
            }

            if (overrides == null || overrides.Count == 0)
                return originalSubject;

            // A protocol that settled the subject itself (MSAE with a Kerberos identity) asks for
            // exactly that subject: the CSR's own components are dropped, not merely overridden.
            var replace = overrides.Remove(ReplaceSubjectKey);

            // Run every override value through the DN sanitizer before
            // we touch the X509Name. This blocks NULs, control chars, BIDI overrides,
            // unpaired surrogates, and enforces CA/B Forum BR length caps (CN=64,
            // O/OU=128). A rejected value aborts issuance with a clear error instead
            // of silently producing a spoofable DN.
            var sanitized = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in overrides)
            {
                var maxLen = DnComponentSanitizer.GetMaxLength(kvp.Key);
                var value = kvp.Value ?? string.Empty;
                // The converter reads a leading backslash as an escape, so the sanitizer checks the text it leaves.
                var escaped = value.StartsWith('\\');
                var trimmed = DnComponentSanitizer.Sanitize(kvp.Key, escaped ? value[1..] : value, maxLen);
                // Text stays text: an escaped value, one that began with a blank (the sanitizer
                // trims), and, unless the overrides replace the subject, one that begins with '#'
                // (a row stored before override values were held as text). Only a replaced subject
                // (MSAE) carries a value that is not text, as '#' and the hex of its DER.
                var asText = escaped || (value.Length > 0 && char.IsWhiteSpace(value[0])) || (!replace && trimmed.StartsWith('#'));
                sanitized[kvp.Key] = asText ? SubjectDnText.AsConverterInput(trimmed) : trimmed;
            }
            overrides = sanitized;

            // Map common field names to BouncyCastle OIDs
            var fieldOidMap = new Dictionary<string, DerObjectIdentifier>(StringComparer.OrdinalIgnoreCase)
            {
                ["CN"] = X509Name.CN,
                ["O"] = X509Name.O,
                ["OU"] = X509Name.OU,
                ["C"] = X509Name.C,
                ["ST"] = X509Name.ST,
                ["L"] = X509Name.L,
                ["E"] = X509Name.EmailAddress,
                ["EMAILADDRESS"] = X509Name.EmailAddress,
                ["SERIALNUMBER"] = X509Name.SerialNumber,
                ["DC"] = X509Name.DC,
                ["UID"] = X509Name.UID,
                ["T"] = X509Name.T,
                ["STREET"] = X509Name.Street,
            };

            // Extract current RDN OIDs and values (none, when the overrides replace the subject),
            // each in the form the value converter takes back unchanged: a string value as its
            // text, kept from being read as hex when it begins with '#', and any other value as
            // the hex of its DER, which the converter decodes to the same value.
            var oids = new List<DerObjectIdentifier>();
            var values = new List<string>();
            if (!replace)
            {
                foreach (var rdn in Asn1Sequence.GetInstance(originalSubject.ToAsn1Object()))
                {
                    foreach (var element in Asn1Set.GetInstance(rdn))
                    {
                        var attribute = Asn1Sequence.GetInstance(element);
                        oids.Add(DerObjectIdentifier.GetInstance(attribute[0]));
                        var value = attribute[1].ToAsn1Object();
                        values.Add(value is IAsn1String text && value is not DerUniversalString
                            ? SubjectDnText.AsConverterInput(text.GetString())
                            : "#" + Org.BouncyCastle.Utilities.Encoders.Hex.ToHexString(value.GetEncoded()));
                    }
                }
            }

            // Apply overrides
            var appliedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var kvp in overrides)
            {
                if (!fieldOidMap.TryGetValue(kvp.Key, out var oid))
                    continue;

                bool found = false;
                for (int i = 0; i < oids.Count; i++)
                {
                    if (oids[i].Equals(oid))
                    {
                        values[i] = kvp.Value;
                        found = true;
                        // Don't break — allow replacing multiple OU entries, etc.
                    }
                }

                if (!found)
                {
                    // Add the field if it didn't exist in the original subject
                    oids.Add(oid);
                    values.Add(kvp.Value);
                }

                appliedKeys.Add(kvp.Key);
            }

            return new X509Name(oids, values);
        }

        /// <summary>id-kp-serverAuth (RFC 5280 §4.2.1.12).</summary>
        private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";

        /// <summary>
        /// Throws <see cref="InvalidRequestException"/> (<see cref="ErrorCodes.SanOverrideInvalid"/>, 400)
        /// when a certificate with <paramref name="subjectDn"/> and the extended key usages
        /// <paramref name="ekuOids"/> would not be valid without any SAN: an empty subject needs a
        /// SAN (RFC 5280 §4.2.1.6), and a TLS server certificate (serverAuth) is matched to its host
        /// by SAN alone (RFC 6125 §6.4.4, CA/B Forum BR §7.1.2.7.12).
        /// </summary>
        internal static void EnsureSanlessCertificateIsValid(string? subjectDn, IEnumerable<string> ekuOids)
        {
            if (string.IsNullOrWhiteSpace(subjectDn))
                throw new InvalidRequestException(
                    "A certificate with an empty subject must carry at least one Subject Alternative Name (RFC 5280 §4.2.1.6).",
                    ErrorCodes.SanOverrideInvalid);
            if (ekuOids.Contains(ServerAuthOid, StringComparer.Ordinal))
                throw new InvalidRequestException(
                    "A TLS server certificate (serverAuth) needs at least one Subject Alternative Name: clients match the host "
                    + "name against SANs only. Keep at least one DNS or IP name, or reissue under a profile without serverAuth.",
                    ErrorCodes.SanOverrideInvalid);
        }

        /// <summary>
        /// Returns the SAN overrides as a JSON array of <c>TYPE:value</c> strings when they can be
        /// read (<see cref="SanOverrideJson.Read"/>: the stored string form, or the
        /// <c>{Type, Value}</c> objects CSR upload stored before), otherwise the original SANs from
        /// the CSR entity. An empty array is an override that replaces the SANs with none; only an
        /// absent (null or blank) or malformed override keeps the originals. The returned value is
        /// a JSON array string suitable for passing to
        /// <see cref="CertificateBuilderService.BuildCertificateAsync"/>.
        /// </summary>
        /// <param name="originalSansJson">The original SANs JSON array from the CSR, or null.</param>
        /// <param name="sanOverridesJson">The SAN overrides JSON array, or null.</param>
        /// <returns>The effective SANs JSON string.</returns>
        internal static string? ApplySanOverrides(string? originalSansJson, string? sanOverridesJson)
        {
            var overrides = SanOverrideJson.Read(sanOverridesJson);
            return overrides == null ? originalSansJson : JsonSerializer.Serialize(overrides);
        }

        /// <summary>
        /// Re-validates the effective subject DN and SANs after overrides have been applied.
        /// Ensures that overridden fields use only well-known RDN types and that SAN entries follow
        /// the expected TYPE:value format. When the SANs are overridden, each entry is also held to
        /// the shape the submission forms require (<see cref="SanShapeValidator.ValidateShape"/>:
        /// a strict IPv4 dotted quad or an IPv6 address, an ASCII host name), and a DNS name or
        /// email address outside ASCII is refused, since the certificate encodes those as IA5
        /// text and cannot carry such a character; so is a subject E or DC outside ASCII. The caller
        /// has already refused any other subject value the certificate would not carry as given
        /// (<see cref="RequestProfileEnforcement.EnsureCarried"/>). Logs a warning when overrides are present so that post-issuance
        /// auditing can flag certificates whose overrides bypassed the original request-profile validation.
        /// </summary>
        /// <param name="effectiveSubjectDn">The subject DN after overrides have been applied.</param>
        /// <param name="effectiveSansJson">The SANs JSON after overrides have been applied.</param>
        /// <param name="subjectOverridesJson">The raw subject override JSON from the CSR entity (for logging).</param>
        /// <param name="sanOverridesJson">The raw SAN override JSON from the CSR entity (for logging).</param>
        /// <param name="allowWildcardSans">When false, any DNS SAN containing <c>*</c> is rejected. Sourced from the resolved cert profile's <c>AllowWildcard</c> column.</param>
        private void ValidateOverridesAgainstProfile(
            X509Name effectiveSubjectDn,
            string? effectiveSansJson,
            string? subjectOverridesJson,
            string? sanOverridesJson,
            bool allowWildcardSans)
        {
            bool hasSubjectOverrides = !string.IsNullOrWhiteSpace(subjectOverridesJson);
            bool hasSanOverrides = !string.IsNullOrWhiteSpace(sanOverridesJson);

            if (!hasSubjectOverrides && !hasSanOverrides)
                return;

            // Log that overrides were applied — this provides an audit trail
            if (hasSubjectOverrides)
                _logger.LogWarning("Subject DN overrides applied at issuance. Overrides: {SubjectOverrides}", subjectOverridesJson);
            if (hasSanOverrides)
                _logger.LogWarning("SAN overrides applied at issuance. Overrides: {SanOverrides}", sanOverridesJson);

            // Validate the overridden subject DN uses only well-known RDN types
            var allowedOids = new HashSet<DerObjectIdentifier>
            {
                X509Name.CN, X509Name.O, X509Name.OU, X509Name.C, X509Name.ST,
                X509Name.L, X509Name.EmailAddress, X509Name.SerialNumber,
                X509Name.DC, X509Name.UID, X509Name.T, X509Name.Street
            };

            var oids = effectiveSubjectDn.GetOidList().Cast<DerObjectIdentifier>().ToList();
            var values = effectiveSubjectDn.GetValueList().Cast<string>().ToList();
            for (var i = 0; i < oids.Count; i++)
            {
                var oid = oids[i];
                if (!allowedOids.Contains(oid))
                {
                    throw new InvalidRequestException(
                        $"Subject DN override produced an unsupported RDN type: OID {oid}. " +
                        "Only standard subject fields (CN, O, OU, C, ST, L, E, SERIALNUMBER, DC, UID, T, STREET) are allowed.", ErrorCodes.SubjectDnOverrideInvalid);
                }
                // E and DC are IA5 text in the certificate: a character outside ASCII would be written as '?'.
                var ia5Field = oid.Equals(X509Name.EmailAddress) ? "E" : oid.Equals(X509Name.DC) ? "DC" : null;
                if (ia5Field != null && i < values.Count && SanShapeValidator.SubjectFieldShape(ia5Field, values[i]) is string notAscii)
                    throw new InvalidRequestException(notAscii, ErrorCodes.SubjectDnOverrideInvalid);
            }

            // Validate overridden SANs use a recognized TYPE:value format
            var parsedSans = ParseSanJson(effectiveSansJson);
            var allowedSanTypes = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "DNS", "IP", "EMAIL", "URI", "UPN" };
            foreach (var san in parsedSans)
            {
                var colonIndex = san.IndexOf(':');
                if (colonIndex <= 0)
                {
                    throw new InvalidRequestException(
                        $"SAN override contains invalid format: '{san}'. Expected TYPE:value (e.g. DNS:example.com).", ErrorCodes.SanOverrideInvalid);
                }

                var sanType = san.Substring(0, colonIndex).Trim().ToUpperInvariant();
                if (!allowedSanTypes.Contains(sanType))
                {
                    throw new InvalidRequestException(
                        $"SAN override contains unsupported type '{sanType}'. Allowed types: {string.Join(", ", allowedSanTypes)}.", ErrorCodes.SanOverrideInvalid);
                }

                if (hasSanOverrides)
                    EnsureOverrideSanShape(sanType, san[(colonIndex + 1)..].Trim());

                // Enforce CA/B Forum BR §7.1.4.2.1 wildcard rules on DNS SANs
                // (at most one '*', leftmost label only, ≥2 additional labels) and gate the
                // very presence of wildcards on the resolved cert profile's AllowWildcard
                // flag. When false, any DNS SAN containing '*' is rejected outright.
                if (sanType == "DNS")
                {
                    var dnsValue = san[(colonIndex + 1)..].Trim();
                    DnComponentSanitizer.ValidateDnsName(dnsValue, allowWildcardSans);
                }

                // A UPN names an Active Directory account, and Windows decides which account a
                // smart-card logon authenticates from it. Validate it here as well as at build
                // time so a malformed or wrapper-syntax value is refused at the override boundary
                // rather than reaching the certificate.
                if (sanType == "UPN")
                    DnComponentSanitizer.ValidateUpn(san[(colonIndex + 1)..].Trim());
            }
        }

        /// <summary>
        /// Throws <see cref="InvalidRequestException"/> (<see cref="ErrorCodes.SanOverrideInvalid"/>)
        /// when an overriding SAN is not of the shape its type needs: a DNS name or email address
        /// with a character outside ASCII (the certificate carries those as IA5 text, so the name
        /// would be written wrongly; the A-label form is asked for instead), or a value
        /// <see cref="SanShapeValidator.ValidateShape"/> refuses, as the submission forms do.
        /// </summary>
        /// <param name="sanType">The SAN type, upper case.</param>
        /// <param name="value">The SAN value, trimmed.</param>
        internal static void EnsureOverrideSanShape(string sanType, string value)
        {
            if (SanShapeValidator.ValidateShape(sanType, value) is string shapeError)
                throw new InvalidRequestException(shapeError, ErrorCodes.SanOverrideInvalid);
        }

        /// <summary>
        /// Sanitizes the raw CMP subject string stored on the CSR entity
        /// before it is parsed into an <see cref="X509Name"/>. Walks each
        /// comma-separated RDN, validates the value via <see cref="DnComponentSanitizer"/>,
        /// and rebuilds the string. Prevents an attacker who gets a subject past the
        /// CMP ingestion layer from smuggling control chars / BIDI overrides into the
        /// final cert's DN.
        /// </summary>
        private static string SanitizeCmpSubject(string subject)
        {
            if (string.IsNullOrWhiteSpace(subject))
                return subject;

            var parts = subject.Split(',');
            var rebuilt = new List<string>(parts.Length);
            foreach (var raw in parts)
            {
                var eq = raw.IndexOf('=');
                if (eq <= 0)
                {
                    throw new InvalidRequestException($"CMP subject component '{raw}' is missing '='.");
                }
                var field = raw[..eq].Trim();
                var value = raw[(eq + 1)..];
                var sanitized = DnComponentSanitizer.Sanitize(
                    field, value, DnComponentSanitizer.GetMaxLength(field));
                rebuilt.Add($"{field}={sanitized}");
            }
            return string.Join(",", rebuilt);
        }

        /// <summary>
        /// Refuses issuance under a CA whose scope does not issue: a disabled space
        /// (<c>SpaceDisabled</c>), or a space that no longer exists or is soft-deleted
        /// (<c>IssuingCaDisabled</c>), which has no policy to issue under and never means "no
        /// ceiling". An instance CA resolves to the instance, which always issues. A disabled space
        /// does not refuse the CA's own OCSP responder certificate when
        /// <paramref name="ownOcspResponderException"/> says it is admitted
        /// (<see cref="CaServiceRule.OwnOcspResponderExceptionAsync"/>).
        /// </summary>
        private static void EnsureScopeIssues(EffectivePolicy scope, bool ownOcspResponderException = false)
        {
            if (!scope.Found)
                throw new ConfigurationValidationException(
                    $"Certificate issuance is blocked — the issuing CA's space {scope.SpaceId} no longer exists.", ErrorCodes.IssuingCaDisabled);
            if (!scope.IsEnabled && !ownOcspResponderException)
                throw new ConfigurationValidationException("Certificate issuance is blocked — the space is disabled.", ErrorCodes.SpaceDisabled);
        }

        /// <summary>
        /// Refuses a requested window the certificate profile does not allow: an expiry past its
        /// maximum validity measured from the requested start (<see cref="ErrorCodes.ValidityExceedsProfileMaximum"/>),
        /// or a duration under its minimum (<see cref="ErrorCodes.ValidityBelowProfileMinimum"/>), which an
        /// infrastructure certificate is not held to here because its caller may already have
        /// clamped it to the parent CA's expiry; <see cref="IssuerBoundWindow"/> checks it after the
        /// clamp. Issuance and <see cref="ValidityRefusalAsync"/> both run it.
        /// </summary>
        private void EnsureWithinProfileWindow(DateTime? notBefore, DateTime? notAfter, EffectiveCertProfile effectiveCertProfile, bool isInfrastructureCert)
        {
            // Measured from the requested start, not from now: an explicit notBefore is honoured
            // as given below, so measuring from now let a backdated start stretch the lifetime.
            if (!_validation.NotBeyondMaximumDate(notBefore, notAfter, effectiveCertProfile))
            {
                var maxNotAfter = _validation.MaximumNotAfter(notBefore, effectiveCertProfile);
                throw new ConfigurationValidationException($"NotAfter date exceeds the certificate profile's maximum validity. Max allowed: {effectiveCertProfile.ValidityPeriodMax ?? "P1Y (default)"} from the certificate's start (until {maxNotAfter:yyyy-MM-dd}). Reduce the validity period or update the cert profile.",
                    ErrorCodes.ValidityExceedsProfileMaximum);
            }

            if (!isInfrastructureCert && !_validation.ValidityDurationMeetsMinimum(notBefore, notAfter, effectiveCertProfile))
                throw new ConfigurationValidationException($"Certificate validity duration is shorter than the profile's minimum ({effectiveCertProfile.ValidityPeriodMin ?? "not set"}). Either extend NotAfter, clear the minimum on the cert profile, or use a different profile.",
                    ErrorCodes.ValidityBelowProfileMinimum);
        }

        /// <summary>
        /// The window a certificate is signed for: the requested start (or the backdated default)
        /// and expiry (or the profile's default), shortened to the space's validity ceiling (or
        /// refused where the scope refuses and <paramref name="ceilingEnforcement"/> lets it), clamped
        /// to the issuing CA's end (refused, <see cref="ErrorCodes.IssuingCaExpiresTooSoon"/>, when
        /// that leaves less than the profile's minimum) and raised to its start, and refused when
        /// what is left is no usable window. Issuance and <see cref="ValidityRefusalAsync"/> both run it.
        /// </summary>
        private (DateTime ValidFrom, DateTime ValidTo) IssuerBoundWindow(
            DateTime? notBefore, DateTime? notAfter, EffectiveCertProfile effectiveCertProfile,
            bool isInfrastructureCert, bool isCaCertificate, EffectivePolicy? caSpace, X509Certificate caMatch,
            ValidityCeilingEnforcement ceilingEnforcement, List<Diagnostic> issuanceDiagnostics)
        {
            // The default expiry is measured from the requested start (from now when none was
            // requested), so a backdated start without an expiry cannot outlive the profile either.
            var timeDefault = DefaultExpiry(notBefore, effectiveCertProfile,
                useMaximum: isInfrastructureCert || isCaCertificate);

            // Backdate an auto-generated start time so the certificate is valid on verifiers whose
            // clocks trail ours. An explicitly requested notBefore is honoured as given.
            // AsUtc: a requested window read back from the database arrives as
            // DateTimeKind.Unspecified, and every comparison, clamp and audit record below should
            // see the same instant the certificate will carry. See CertificateValidityUtil.AsUtc.
            var validFrom = CertificateValidityUtil.AsUtc(notBefore) ?? CertificateValidityUtil.DefaultNotBefore();
            var validTo = CertificateValidityUtil.AsUtc(notAfter) ?? timeDefault;

            // The space ceiling is applied before the issuing CA's own expiry so that a
            // certificate limited by both reports both reasons rather than only the tighter one.
            validTo = ApplySpaceValidityCeiling(
                validTo, validFrom, caSpace,
                isInfrastructureCert,
                isCaCertificate,
                ceilingEnforcement,
                issuanceDiagnostics);

            // Clamp certificate validity to the issuing CA's NotAfter with a 5-minute margin
            // for clock skew. Both auto-generated and explicitly requested dates are clamped
            // rather than rejected — the caller receives a warning in the IssuanceResult so
            // they know the date was adjusted.
            var caNotAfterMargin = caMatch.NotAfter - TimeSpan.FromMinutes(5);
            if (validTo > caNotAfterMargin)
            {
                var originalValidTo = validTo;
                validTo = caNotAfterMargin;
                var msg = $"Certificate validity clamped from {originalValidTo:yyyy-MM-dd} to {validTo:yyyy-MM-dd} because the issuing CA expires on {caMatch.NotAfter:yyyy-MM-dd}.";
                _logger.LogWarning(msg);
                issuanceDiagnostics.Add(Diagnostic.Warning(
                    ErrorCodes.ValidityClampedToIssuer,
                    "Validity shortened",
                    msg,
                    remediation: "Renew or replace the issuing CA to issue for the full requested period.",
                    field: "validTo"));

                // After clamping, verify the shortened validity still meets the profile's minimum.
                if (!_validation.ValidityDurationMeetsMinimum(validFrom, validTo, effectiveCertProfile))
                {
                    var minDuration = effectiveCertProfile.ValidityPeriodMin ?? "P0D";
                    throw new ConfigurationValidationException(
                        $"Cannot issue certificate: the issuing CA expires on {caMatch.NotAfter:yyyy-MM-dd}, " +
                        $"which would produce a validity shorter than the profile's minimum ({minDuration}). " +
                        $"Either reduce the profile's minimum validity, extend the CA's lifetime, or use a different CA.", ErrorCodes.IssuingCaExpiresTooSoon);
                }
            }

            // Raise to the issuer's start rather than refusing. A leaf cannot be valid before its
            // issuer, so the issuer's notBefore is the correct earliest value — and this is what
            // makes backdating safe against CAs whose own notBefore was not backdated, including
            // every CA created before that change. Consistent with how the notAfter clamp above
            // adjusts and warns instead of throwing.
            validFrom = CertificateValidityUtil.ClampToIssuer(validFrom, caMatch.NotBefore, out var startClamped);
            if (startClamped)
            {
                var startMsg = $"Certificate NotBefore raised to the issuing CA's start date ({caMatch.NotBefore:O}); "
                             + "a certificate cannot be valid before its issuer.";
                _logger.LogWarning(startMsg);
                issuanceDiagnostics.Add(Diagnostic.Warning(
                    ErrorCodes.NotBeforeRaisedToIssuer,
                    "Start date raised",
                    startMsg,
                    field: "validFrom"));
            }
            CertificateValidityUtil.EnsureUsableWindow(validFrom, validTo);
            return (validFrom, validTo);
        }

        /// <inheritdoc />
        public async Task<RequestValidationException?> ValidityRefusalAsync(
            Guid signingProfileId, Guid certProfileId, DateTime? notBefore, DateTime? notAfter,
            ValidityCeilingEnforcement ceilingEnforcement, CancellationToken cancellationToken = default)
        {
            try
            {
                var effectiveCertProfile = await _profileResolver.ResolveCertProfileAsync(certProfileId);
                EnsureWithinProfileWindow(notBefore, notAfter, effectiveCertProfile, isInfrastructureCert: false);

                var signingProfile = await _db.SigningProfiles.AsNoTracking()
                    .FirstOrDefaultAsync(p => p.Id == signingProfileId, cancellationToken);
                if (signingProfile == null)
                    return null;
                var (caMatch, refCACert) = await ResolveCaAsync(signingProfile);
                var issuingCaEntity = await IssuingCaGuard.EnsureUsableAsync(
                    _db, refCACert, caMatch, requireAuthority: true, DateTime.UtcNow, cancellationToken);
                var caSpace = issuingCaEntity != null
                    ? await _policies.ResolveAsync(issuingCaEntity.SpaceId, cancellationToken)
                    : null;
                IssuerBoundWindow(notBefore, notAfter, effectiveCertProfile, isInfrastructureCert: false,
                    isCaCertificate: effectiveCertProfile.IsCaProfile, caSpace, caMatch, ceilingEnforcement, []);
                return null;
            }
            catch (RequestValidationException refusal) when (ErrorCodes.IsValidityRefusal(refusal.Code))
            {
                return refusal;
            }
            catch (RequestValidationException)
            {
                // Not a refusal of the window (the CA cannot issue, a profile is gone): issuance
                // says so itself when it is asked to issue.
                return null;
            }
        }

        /// <summary>
        /// The expiry a certificate gets when its request names none: the profile's default validity
        /// (<see cref="IssuanceValidationService.DefaultNotAfter"/>), or its maximum
        /// (<see cref="IssuanceValidationService.MaximumNotAfter"/>) when <paramref name="useMaximum"/>
        /// says the certificate is a CA certificate or a service certificate the system issues for
        /// itself (a CA's TSA, OCSP responder or CMP signer, the console's Web TLS certificate).
        /// Either way it is never later than the maximum.
        /// </summary>
        /// <param name="notBefore">The requested start, or null when issuance chooses it.</param>
        /// <param name="profile">The effective certificate profile.</param>
        /// <param name="useMaximum">True for a CA or service certificate.</param>
        private DateTime DefaultExpiry(DateTime? notBefore, EffectiveCertProfile profile, bool useMaximum)
            => useMaximum ? _validation.MaximumNotAfter(notBefore, profile) : _validation.DefaultNotAfter(notBefore, profile);

        /// <summary>
        /// Applies the owning space's validity ceiling to a certificate's expiry: shortens it and
        /// records <c>MCA-ISS-004</c>, or — for an interactive caller against a space configured to
        /// refuse — throws <c>MCA-ISS-005</c> instead of issuing something shorter than was asked
        /// for.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Shortening is the default and the only behaviour the ceiling originally had. Every
        /// enrollment protocol — ACME, EST, SCEP, CMP — and both renewal jobs derive their requested
        /// expiry from the certificate profile's <c>ValidityPeriodMax</c> without any knowledge of
        /// the space, so a profile that out-reaches its space would refuse every enrollment and
        /// every renewal against it, for a condition the enrolling client can neither see nor fix.
        /// Those callers pass <see cref="ValidityCeilingEnforcement.AlwaysShorten"/>, which is also
        /// the default, so a call site added later cannot start refusing by omission. The
        /// certificate an operator gets is still not the one they asked for, which is precisely what
        /// <c>MCA-ISS-004</c> exists to say out loud.
        /// </para>
        /// <para>
        /// Refusal exists because a human at the admin form is in the opposite position from an ACME
        /// client: they can see the ceiling, they can shorten the request, and a certificate that
        /// comes back quietly shorter than asked for is a defect that surfaces years later as an
        /// unexpected expiry. It fires only when the caller passes
        /// <see cref="ValidityCeilingEnforcement.HonourSpacePolicy"/> <em>and</em> the space is set
        /// to <see cref="ValidityCeilingBehavior.Refuse"/> — both conditions, never either.
        /// </para>
        /// <para>
        /// <b>Three exemptions, and the reason there are three.</b> Infrastructure certificates (TSA,
        /// OCSP, Web TLS) are exempt for the same reason they skip the other issuance limits: they
        /// are artifacts of the CA's own lifecycle rather than subscriber certificates. CA
        /// certificates are exempt because shortening one is the worst outcome this whole feature can
        /// produce — a ten-year intermediate silently reissued as a two-year one takes every
        /// certificate beneath it down with it when it expires, years after anyone remembers this
        /// setting was changed. CA issuance was previously exempt only <em>incidentally</em>:
        /// <c>CaCreationService</c> happens to build its CSR through
        /// <c>GenerateInfrastructureCsrAsync</c>, which defaults <c>isInfrastructure: true</c>, and a
        /// CA-creation path that forgot that flag would have been shortened without a word. So the
        /// exemption is now stated twice more, in terms that cannot be forgotten by a new call site:
        /// the resolved profile's <c>IsCaProfile</c> flag, and the <c>allowCaProfile</c> entry-point
        /// gate that <see cref="IssueCaCertificateAsync"/> is the only caller of. Sub-CAs are still
        /// clamped to the parent CA's expiry, which <c>CaCreationService</c> does itself before
        /// calling in.
        /// </para>
        /// </remarks>
        /// <param name="validTo">The expiry resolved so far.</param>
        /// <param name="validFrom">The certificate's start, which the ceiling is measured from.</param>
        /// <param name="space">
        /// The issuing CA's scope policy (the instance's for an instance CA), or null when there is
        /// no issuing CA row.
        /// </param>
        /// <param name="isInfrastructureCert">True for a TSA/OCSP/Web TLS certificate; exempt.</param>
        /// <param name="isCaCertificate">True when this issuance produces a CA certificate; exempt.</param>
        /// <param name="enforcement">Whether this caller may be refused by the space's behaviour.</param>
        /// <param name="diagnostics">Collects the advisory when the expiry is shortened.</param>
        /// <returns>The expiry to use, never later than the one passed in.</returns>
        /// <exception cref="ConfigurationValidationException">
        /// The request exceeds the ceiling, the scope refuses rather than shortens, and the caller
        /// is one that can act on a refusal.
        /// </exception>
        private DateTime ApplySpaceValidityCeiling(
            DateTime validTo,
            DateTime validFrom,
            EffectivePolicy? space,
            bool isInfrastructureCert,
            bool isCaCertificate,
            ValidityCeilingEnforcement enforcement,
            List<Diagnostic> diagnostics)
        {
            // No issuing CA row means no ceiling to apply — a system-wide signing profile with no
            // CA behind it, which the decision function has no way to represent.
            if (space is null)
                return validTo;

            // The decision — exemptions, enforcement mode, space behaviour, clamp — is a pure
            // function so that the tests cover the real rule rather than a restatement of it. What
            // is left here is the reporting.
            var decision = CertificateValidityUtil.DecideValidityCeiling(
                validTo, validFrom, space.MaxValidityDays,
                space.ValidityCeilingBehavior, enforcement,
                isInfrastructureCert, isCaCertificate);

            if (decision.Outcome == ValidityCeilingOutcome.Unchanged)
                return validTo;

            var requestedDays = (int)Math.Round((validTo - validFrom).TotalDays);
            var scope = space.SpaceId == null ? "the instance" : $"space '{space.Scope}'";

            if (decision.Outcome == ValidityCeilingOutcome.Refused)
            {
                var refusal =
                    $"Requested validity of {requestedDays} days exceeds the {space.MaxValidityDays}-day ceiling on " +
                    $"{scope}, which is configured to refuse over-long requests rather than shorten them.";
                _logger.LogWarning(
                    "Refused issuance: requested {RequestedDays} days exceeds {Scope} ceiling of {CeilingDays} days.",
                    requestedDays, scope, space.MaxValidityDays);
                throw new ConfigurationValidationException(
                    refusal,
                    ErrorCodes.ValidityExceedsSpaceCeiling,
                    remediation: $"Request at most {space.MaxValidityDays} days, raise the ceiling on " +
                                 $"{scope}, or set it to shorten instead of refuse.");
            }

            var msg = $"Certificate validity shortened from {requestedDays} days to {space.MaxValidityDays} days " +
                      $"because {scope} caps certificate validity at {space.MaxValidityDays} days.";
            _logger.LogWarning(msg);
            diagnostics.Add(Diagnostic.Warning(
                ErrorCodes.ValidityClampedToSpace,
                "Validity shortened",
                msg,
                remediation: $"Raise the validity ceiling on {scope}, or request a shorter validity period.",
                field: "validTo"));

            return decision.NotAfter;
        }

        /// <summary>
        /// Evaluates system-wide certificate policy rules and enforces the result.
        /// Error-level violations throw an <see cref="InvalidOperationException"/> to block issuance.
        /// Warning-level violations are logged but allow issuance to proceed.
        /// </summary>
        /// <param name="keyAlgorithm">The key algorithm (e.g., "RSA", "ECDSA").</param>
        /// <param name="keySize">The key size or curve name.</param>
        /// <param name="signatureAlgorithm">The signature algorithm.</param>
        /// <param name="notBefore">The certificate validity start date.</param>
        /// <param name="notAfter">The certificate validity end date.</param>
        /// <param name="subjectDn">The subject distinguished name.</param>
        /// <param name="sans">The list of Subject Alternative Names.</param>
        /// <param name="certProfileName">The certificate profile identifier.</param>
        /// <param name="isInfrastructureCert">Whether the certificate is one a CA issues for its own use.</param>
        /// <param name="isCaCertificate">Whether the certificate is a CA certificate, which decides the algorithm rules scoped to one kind.</param>
        private void EnforceCertPolicy(string keyAlgorithm, string keySize, string signatureAlgorithm,
            DateTime notBefore, DateTime notAfter, string subjectDn, List<string>? sans, string certProfileName,
            bool isInfrastructureCert = false, bool isCaCertificate = false)
        {
            var context = new CertificateIssuanceContext
            {
                KeyAlgorithm = keyAlgorithm ?? string.Empty,
                KeySize = keySize ?? string.Empty,
                SignatureAlgorithm = signatureAlgorithm ?? string.Empty,
                NotBefore = notBefore,
                NotAfter = notAfter,
                SubjectDn = subjectDn ?? string.Empty,
                SubjectAlternativeNames = sans ?? new List<string>(),
                CertProfileName = certProfileName ?? string.Empty,
                IsInfrastructureCert = isInfrastructureCert,
                IsCaCertificate = isCaCertificate,
            };

            var violations = _certPolicy.Evaluate(context);
            if (violations.Count == 0)
                return;

            var errors = violations.Where(v => string.Equals(v.Severity, "Error", StringComparison.OrdinalIgnoreCase)).ToList();
            var warnings = violations.Where(v => string.Equals(v.Severity, "Warning", StringComparison.OrdinalIgnoreCase)).ToList();

            foreach (var warning in warnings)
            {
                _logger.LogWarning("Certificate policy warning [{Rule}]: {Message}", warning.Rule, warning.Message);
            }

            if (errors.Count > 0)
            {
                // Typed so the API layer can answer 400. A policy ceiling being hit is a normal
                // answer to an over-reaching request — it was surfacing as a 500 with a full
                // stack trace, which is indistinguishable in the journal from the CA breaking.
                throw new CertificatePolicyViolationException(
                    errors.Select(e => $"[{e.Rule}] {e.Message}").ToList());
            }
        }

        /// <summary>
        /// Validates the certificate's subject DN (when not empty), its subject emailAddress values
        /// and every SAN against the NameConstraints extension (RFC 5280 §4.2.1.10) of every CA
        /// certificate in its path: the issuing CA and each ancestor up to and including the root
        /// (<see cref="IssuerChainResolver.ResolveIssuerPathAsync"/>), as path validation would.
        /// All five subtree types are enforced (<see cref="NameConstraintEnforcer"/>); a violation
        /// refuses issuance with <see cref="CertificatePolicyViolationException"/>
        /// (<see cref="ErrorCodes.NameConstraintViolation"/>) naming the name, the CA and the
        /// subtrees. A NameConstraints extension that cannot be parsed, or an ancestor certificate
        /// that cannot be read, refuses every issuance under it. A self-issued CA certificate (a CA
        /// certificate whose subject is its issuer's) is exempt, as RFC 5280 §6.1.3 (b) exempts a
        /// self-issued intermediate; the constraints still bind every certificate issued under it.
        /// </summary>
        /// <param name="issuerCert">The issuing CA's X.509 certificate.</param>
        /// <param name="issuerRow">The issuing CA certificate's row, from which the ancestors are walked.</param>
        /// <param name="subjectDn">The subject DN of the certificate being issued.</param>
        /// <param name="sans">The list of Subject Alternative Names (prefixed, e.g. "DNS:example.com").</param>
        /// <param name="isCaCertificate">Whether the certificate being issued is a CA certificate.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        private async Task ValidateNameConstraintsAsync(X509Certificate issuerCert, CertificateEntity issuerRow,
            X509Name subjectDn, List<string> sans, bool isCaCertificate, CancellationToken cancellationToken = default)
        {
            if (isCaCertificate && subjectDn.Equivalent(issuerCert.SubjectDN, true))
            {
                _logger.LogInformation(
                    "Self-issued CA certificate {Subject}: its names are exempt from the path's name constraints (RFC 5280 6.1.3).",
                    subjectDn);
                return;
            }

            var path = new List<X509Certificate> { issuerCert };
            foreach (var ancestor in await IssuerChainResolver.ResolveIssuerPathAsync(_db, issuerRow))
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (ancestor.CertificateId == issuerRow.CertificateId)
                    continue;
                try
                {
                    path.Add(CertificateUtil.ParseFromPem(ancestor.Pem));
                }
                catch (Exception ex)
                {
                    _logger.LogError(ex, "Ancestor CA certificate {CaSubject} of {Issuer} cannot be read — refusing to issue.",
                        ancestor.SubjectDN, issuerCert.SubjectDN);
                    throw new InvalidOperationException(
                        $"The ancestor CA certificate '{ancestor.SubjectDN}' cannot be read, so its name constraints cannot be "
                        + "verified. Issuance is refused rather than proceeding unconstrained.", ex);
                }
            }

            List<NameConstraintEnforcer.CaConstraints> constraints;
            try
            {
                constraints = NameConstraintEnforcer.Collect(path);
            }
            catch (InvalidOperationException ex)
            {
                // Fail closed: a constraint that cannot be read is one no certificate can be shown to satisfy.
                _logger.LogError(ex, "Failed to parse NameConstraints in the path of issuing CA {CaSubject} — refusing to issue.",
                    issuerCert.SubjectDN);
                throw;
            }

            NameConstraintEnforcer.Enforce(constraints, subjectDn, sans);
        }

        /// <summary>
        /// Resolves the CA from the signing profile's issuer and checks whether the certificate
        /// quota allows another issuance. Throws <see cref="ResourceConflictException"/>
        /// (<see cref="ErrorCodes.QuotaExceeded"/>) if the quota is exceeded.
        /// </summary>
        /// <remarks>
        /// The quota counts the CA's live certificates, so two issuances that counted at the same
        /// time both saw room for one more and the CA overshot its quota. For a CA with a limit,
        /// the count is taken under <see cref="LockCaQuotaAsync"/>, which holds until the issuance
        /// commits its certificate: the next issuance for that CA counts only once the previous
        /// one's certificate is stored or rolled back. A CA without a limit takes no lock, so its
        /// issuances still run side by side.
        /// </remarks>
        /// <param name="signingProfile">The signing profile whose issuer identifies the CA.</param>
        /// <param name="readOnly">
        /// A dry run: the quota is read (<see cref="IQuotaService.CheckQuotaAsync"/>) and judged by
        /// its own <c>IsExceeded</c>, with no lock taken and no quota alert raised.
        /// </param>
        private async Task EnforceQuotaAsync(SigningProfileEntity signingProfile, bool readOnly = false)
        {
            if (signingProfile.IssuerId == null)
                return; // Self-signed; no quota applies

            var ca = await _db.CertificateAuthorities
                .AsNoTracking()
                .FirstOrDefaultAsync(c => c.CertificateId == signingProfile.IssuerId);

            if (ca == null)
                return; // CA entity not registered; skip quota check

            var quota = await _quotaService.CheckQuotaAsync(ca.Id);
            if (quota.MaxCertificates == 0)
                return; // Unlimited

            bool canIssue;
            if (readOnly)
            {
                canIssue = !quota.IsExceeded;
            }
            else
            {
                await LockCaQuotaAsync(ca.Id);
                canIssue = await _quotaService.CanIssueCertificateAsync(ca.Id);
            }
            if (!canIssue)
                throw new ResourceConflictException(
                    $"Certificate quota exceeded for CA '{ca.Name}'. No further certificates can be issued until the quota is increased or existing certificates expire/are revoked.", ErrorCodes.QuotaExceeded);
        }

        /// <summary>
        /// Takes a transaction-scoped PostgreSQL advisory lock on the CA's quota, held until the
        /// issuance's transaction (<see cref="ReserveRequestAsync"/>) commits or rolls back, so
        /// counting a limited CA's certificates and storing the new one happen one issuance at a
        /// time. An advisory lock rather than a counter column: the quota counts live certificates,
        /// and a stored counter could not follow certificates leaving the count by expiry. A no-op
        /// without a transaction or on providers without advisory locks (the unit tests).
        /// </summary>
        /// <param name="caId">The CA whose quota is about to be counted.</param>
        private async Task LockCaQuotaAsync(Guid caId)
        {
            if (!_db.Database.IsNpgsql() || _db.Database.CurrentTransaction == null)
                return;
            await _db.Database.ExecuteSqlInterpolatedAsync(
                $"SELECT pg_advisory_xact_lock({QuotaLockNamespace}, {QuotaLockKey(caId)})");
        }

        /// <summary>First key of the two-key advisory lock <see cref="LockCaQuotaAsync"/> takes ("QUOT").</summary>
        private const int QuotaLockNamespace = 0x51554F54;

        /// <summary>Folds a CA id into the second key of its quota lock.</summary>
        private static int QuotaLockKey(Guid caId)
        {
            var bytes = caId.ToByteArray();
            return BitConverter.ToInt32(bytes, 0) ^ BitConverter.ToInt32(bytes, 4) ^ BitConverter.ToInt32(bytes, 8) ^ BitConverter.ToInt32(bytes, 12);
        }

        /// <summary>The caller identity issuance signs under; the signer audits it with every decision.</summary>
        private const string SignerCaller = nameof(CertificateIssuanceService);

        /// <summary>
        /// Signs the certificate through the builder. The ordinary path hands the builder a
        /// <see cref="KeyRef"/> to the CA row and a context naming the CA and its space, and the
        /// signer holds the key to that; the CA creation seam hands it the reference and context
        /// the caller supplied, because the CA's row is not committed yet. A signer that has no
        /// key for the CA, or is locked, is reported as the same configuration error the keystore
        /// lookup used to raise; a policy refusal is a wiring bug and surfaces as itself.
        /// <paramref name="origin"/> rides the context to the signer, which writes it into the
        /// certificate's journal record; a context the caller supplied keeps what it carries.
        /// Its first act is the PQC Only guard (<see cref="PqcOnlyGuard.EnsureIssuanceAsync"/>), with
        /// what <paramref name="pqcOnly"/> says of the request: every certificate this service signs
        /// is judged here.
        /// </summary>
        private async Task<X509Certificate> BuildSignedAsync(
            BigInteger serialNumber, X509Certificate caMatch, CertificateEntity refCACert,
            CertificateAuthorityEntity? caEntity, PreResolvedCa? preResolvedCa,
            X509Name subjectDn, AsymmetricKeyParameter subjectPublicKey,
            DateTime validFrom, DateTime validTo, List<string> standardOids, List<string> extendedOids,
            string? sans, SigningProfileEntity signingProfile, bool isCa, bool allowWildcardSans,
            IReadOnlyList<RequestedExtension>? additionalExtensions, PqcOnlyFacts pqcOnly, IssuanceOrigin? origin = null)
        {
            await _pqcOnly.EnsureIssuanceAsync(pqcOnly.For(refCACert, caEntity, preResolvedCa?.Context.SpaceId, caMatch, subjectPublicKey));

            KeyRef caKey;
            SigningContext context;
            if (preResolvedCa != null)
            {
                caKey = preResolvedCa.Key;
                context = preResolvedCa.Context;
            }
            else
            {
                if (caEntity == null)
                    throw new ConfigurationValidationException(
                        $"No certificate authority record names CA certificate {refCACert.CertificateId}; the signer cannot attribute its key.",
                        ErrorCodes.IssuingCaKeyUnavailable);
                caKey = new KeyRef(refCACert.CertificateId);
                context = SigningContext.ForCa(SignerCaller, SigningPurpose.Certificate, caEntity.Id, caEntity.SpaceId);
            }

            if (origin != null)
                context = context with { Issuance = origin };

            try
            {
                return await _builder.BuildCertificateAsync(
                    serialNumber, caMatch, caKey, context,
                    subjectDn, subjectPublicKey, validFrom, validTo, standardOids, extendedOids,
                    sans, refCACert.CertificateId, signingProfile, isCa, allowWildcardSans, additionalExtensions);
            }
            catch (SigningRefusedException ex) when (ex.Reason is SigningRefusalReason.UnknownKey or SigningRefusalReason.SignerLocked)
            {
                throw new ConfigurationValidationException($"Private key not found for CA: {caMatch.SubjectDN} ({ex.Message})", ErrorCodes.IssuingCaKeyUnavailable);
            }
        }

        /// <summary>
        /// Resolves the CA certificate and its database row for the given signing profile. The
        /// private key is not resolved: the signer holds it, and is asked by reference to the row.
        /// </summary>
        private async Task<(X509Certificate caMatch, CertificateEntity refCACert)> ResolveCaAsync(SigningProfileEntity signingProfile)
        {
            var refCACert = await _db.Certificates
                .FirstOrDefaultAsync(c => c.CertificateId == signingProfile.IssuerId);
            if (refCACert == null)
                throw new ConfigurationValidationException($"CA certificate not found. Is this a self-signed certificate request?");

            // Match the DB cert row to the in-memory trusted authority by raw DER bytes
            // (unambiguous — avoids BouncyCastle vs DB DN formatting mismatches like
            // "CN=X, O=Y" vs "CN=X,O=Y").
            var trustedCAs = _keystore.GetTrustedAuthorities();
            X509Certificate? caMatch = null;
            if (refCACert.RawCertificate != null && refCACert.RawCertificate.Length > 0)
            {
                caMatch = trustedCAs.Find(ca =>
                    ca.GetEncoded().AsSpan().SequenceEqual(refCACert.RawCertificate));
            }
            // A CA certificate the registry has not been told of yet (one just renewed, on a node
            // that has not refreshed) is read from its own row. Without this the match below
            // would pick an earlier certificate of the same CA, with its earlier validity.
            if (caMatch == null && refCACert.RawCertificate is { Length: > 0 }
                && await _db.CertificateAuthorities.AsNoTracking().AnyAsync(a => a.CertificateId == refCACert.CertificateId))
                caMatch = new X509Certificate(refCACert.RawCertificate);
            caMatch ??= MatchTrustedAuthority(refCACert, trustedCAs);
            if (caMatch == null)
                throw new ResourceNotFoundException("Certificate authority", $"No CA found with subject matching: {refCACert.SubjectDN}");

            return (caMatch, refCACert);
        }

        /// <summary>
        /// The trusted authority that is the CA certificate of <paramref name="row"/> when its DER
        /// matched none (a legacy row without <c>RawCertificate</c>, or a CA certificate the registry
        /// lists only as another certificate over the same key). The subject must be an equivalent
        /// name, never a substring of one; and the key must be the row's own when the row's
        /// certificate can be read, else the serial must be the row's. Of several that fit, the one
        /// with the row's serial, else the newest. Null when none fits.
        /// </summary>
        internal static X509Certificate? MatchTrustedAuthority(CertificateEntity row, IReadOnlyList<X509Certificate> trusted)
        {
            X509Certificate? own;
            try
            {
                own = row.RawCertificate is { Length: > 0 } raw ? new X509Certificate(raw)
                    : !string.IsNullOrWhiteSpace(row.Pem) ? CertificateUtil.ParseFromPem(row.Pem) : null;
            }
            catch (Exception)
            {
                own = null;
            }

            X509Name subject;
            try
            {
                subject = own?.SubjectDN ?? new X509Name(row.SubjectDN);
            }
            catch (Exception)
            {
                return null;
            }

            var ownKey = own?.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded();
            var fits = trusted
                .Where(ca => ca.SubjectDN.Equivalent(subject, true))
                .Where(ca => ownKey != null
                    ? ca.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded().AsSpan().SequenceEqual(ownKey)
                    : CertificateUtil.SameSerial(CertificateUtil.FormatSerialNumber(ca.SerialNumber), row.SerialNumber))
                .ToList();
            return fits.FirstOrDefault(ca => CertificateUtil.SameSerial(CertificateUtil.FormatSerialNumber(ca.SerialNumber), row.SerialNumber))
                ?? fits.OrderByDescending(ca => ca.NotBefore).FirstOrDefault();
        }

        /// <summary>
        /// Encodes a single issued certificate to PEM. The stored <see cref="CertificateEntity.Pem"/>
        /// holds the leaf only; chain endpoints (<c>/chain</c>, ACME finalize, EST/SCEP/CMP) build
        /// the bundle on demand by walking <c>SigningProfile.IssuerId</c> → <c>ParentCaId</c>. A
        /// previous version of this method appended the intermediates argument into the stored
        /// blob, which produced a double-root in the chain endpoint when a leaf was issued
        /// directly by a root CA (the chain endpoint walked up and added the root that was
        /// already inside <c>cert.Pem</c>).
        /// </summary>
        /// <param name="issuedCert">The leaf certificate.</param>
        /// <returns>PEM-encoded single certificate.</returns>
        private static string EncodeCertPem(X509Certificate issuedCert)
        {
            var output = new StringBuilder();
            using (var writer = new StringWriter(output))
            {
                var pemWriter = new PemWriter(writer);
                pemWriter.WriteObject(issuedCert);
            }
            return output.ToString();
        }

        /// <summary>
        /// Throws when a subject DN is longer than the Certificates table can store.
        /// </summary>
        /// <remarks>
        /// The DN is bounded per-RDN by <c>DnComponentSanitizer</c> but not in total, so a subject
        /// that satisfies every field rule can still exceed the column. This is deliberately a
        /// pre-signing check: the failure it prevents is a certificate that exists and is trusted
        /// but has no database row, which cannot be revoked or published in a CRL.
        /// </remarks>
        private static void EnsureSubjectDnIsStorable(X509Name subjectDn)
        {
            DnComponentSanitizer.ValidateSubjectDnLength(
                subjectDn.ToString(), CertificateEntity.SubjectDnMaxLength);
        }

        /// <summary>
        /// Builds a <see cref="CertificateInfoModel"/> from the issued certificate and metadata,
        /// including the serial number of the CA certificate whose public key encrypted the private key,
        /// and the expiry warning and alert instants <paramref name="expiryWarnings"/> (the effective
        /// certificate profile's settings) give it. Every issuance and reissue goes through here.
        /// The key usages recorded are those of <paramref name="standardOids"/> the issued
        /// certificate carries (<see cref="CarriedKeyUsages"/>), not the profile's whole list.
        /// </summary>
        private static CertificateInfoModel BuildCertModel(
            X509Certificate issuedCert, string certPem,
            List<string> standardOids, List<string> extendedOids,
            Guid certProfileId, Guid signingProfileId,
            byte[]? certIv, byte[]? certEncryptedAes, byte[]? certEncryptedPrivKey,
            string? encryptionCertSerialNumber = null,
            bool isCa = false,
            Guid? issuerCertificateId = null,
            ExpiryWarningSettings? expiryWarnings = null)
        {
            var (expiryWarningAt, expiryAlertAt) = ExpiryWarningRule.Compute(issuedCert.NotBefore, issuedCert.NotAfter, isCa, expiryWarnings);
            return new CertificateInfoModel
            {
                Pem = certPem,
                SubjectDN = issuedCert.SubjectDN.ToString(),
                Issuer = issuedCert.IssuerDN.ToString(),
                SerialNumber = CertificateUtil.FormatSerialNumber(issuedCert.SerialNumber),
                NotBefore = issuedCert.NotBefore,
                NotAfter = issuedCert.NotAfter,
                IsCA = isCa,
                Revoked = false,
                Iv = certIv,
                EncryptedAesKey = certEncryptedAes,
                EncryptedPrivateKey = certEncryptedPrivKey,
                EncryptionCertSerialNumber = encryptionCertSerialNumber,
                RevocationReason = String.Empty,
                Thumbprints = GetCertThumbprints(issuedCert),
                CertProfileId = certProfileId,
                SigningProfileId = signingProfileId,
                KeyUsages = CarriedKeyUsages(issuedCert, standardOids ?? []),
                ExtendedKeyUsages = extendedOids ?? [],
                SubjectAlternativeNames = ExtractSansFromCert(issuedCert),
                // Propagate the issuing CA's certificate FK so
                // CertificateStore persists it and CRL generation can use it directly
                // instead of the DN-based fallback resolver.
                IssuerCertificateId = issuerCertificateId,
                ExpiryWarningAt = expiryWarningAt,
                ExpiryAlertAt = expiryAlertAt,
            };
        }

        /// <summary>
        /// The names of <paramref name="profileKeyUsages"/> whose bit the issued certificate's key
        /// usage extension carries, in the profile's order and spelling. The builder leaves out of
        /// an end-entity certificate the usages its key cannot perform
        /// (<see cref="SubjectKeyUsageRules"/>); reading the certificate itself keeps the recorded
        /// list from saying more than the certificate does, whatever the builder decides.
        /// </summary>
        /// <param name="issuedCert">The certificate as issued.</param>
        /// <param name="profileKeyUsages">The key usage names resolved from the certificate profile.</param>
        internal static List<string> CarriedKeyUsages(X509Certificate issuedCert, List<string> profileKeyUsages)
        {
            var extension = issuedCert.GetExtensionValue(X509Extensions.KeyUsage);
            var carried = extension == null
                ? 0
                : KeyUsage.GetInstance(Org.BouncyCastle.X509.Extension.X509ExtensionUtilities.FromExtensionValue(extension)).IntValue;
            return profileKeyUsages.Where(name => (KeyUsageFriendlyNames.Parse(name) & carried) != 0).ToList();
        }

        /// <summary>
        /// Extracts Subject Alternative Names from a signed certificate as a list of prefixed strings.
        /// </summary>
        private static List<string> ExtractSansFromCert(X509Certificate cert)
        {
            var result = new List<string>();
            var sanExt = cert.GetExtensionValue(X509Extensions.SubjectAlternativeName);
            if (sanExt == null)
                return result;

            var sanSeq = Asn1Sequence.GetInstance(X509ExtensionUtilities.FromExtensionValue(sanExt));
            foreach (Asn1Encodable entry in sanSeq)
            {
                // UpnSanEncoding.Describe, not a local switch. This was a local switch with no
                // OtherName case, so a UPN fell through to `_ => "Other"` and was stored as the
                // BouncyCastle ASN.1 dump:
                //
                //   Other:[1.3.6.1.4.1.311.20.2.3, [CONTEXT 0]testuser@local.private]
                //
                // which is what the user interface then displayed, having been handed exactly that
                // string. Describe decodes the otherName and yields UPN:testuser@local.private.
                // Its own remarks say every SAN decode path routes through it "so the four copies
                // of this switch cannot disagree again" — this was a fifth the consolidation
                // missed. The switch in CmpService is deliberately NOT this: it parses an incoming
                // certTemplate and refuses otherName outright, because accepting a name the
                // builder cannot re-encode only defers the failure to issuance.
                result.Add(UpnSanEncoding.Describe(GeneralName.GetInstance(entry)));
            }
            return result;
        }

        /// <summary>
        /// Computes SHA-1 and SHA-256 thumbprints for the certificate and returns them as a JSON dictionary.
        /// </summary>
        private static string GetCertThumbprints(X509Certificate cert)
        {
            byte[] sha1hash = SHA1.HashData(cert.GetEncoded());
            string sha1thumbprint = BitConverter.ToString(sha1hash).Replace("-", "").ToUpperInvariant();
            byte[] sha256hash = SHA256.HashData(cert.GetEncoded());
            string sha256thumbprint = BitConverter.ToString(sha256hash).Replace("-", "").ToUpperInvariant();
            var thumbprintDict = new Dictionary<string, string>
            {
                { "SHA 1", sha1thumbprint },
                { "SHA 256", sha256thumbprint }
            };
            return JsonSerializer.Serialize(thumbprintDict);
        }

        /// <summary>The revocation reasons a certificate may carry and still be reissued or replaced.</summary>
        private static readonly string[] AllowedReissueReasons = ["Superseded", "CessationOfOperation"];

        /// <summary>What issuing a request answers when the certificate it would replace has been replaced already.</summary>
        /// <summary>The reason a request is cancelled with when the certificate it would replace was replaced first.</summary>
        internal const string SupersededAlreadyReplacedReason =
            "Canceled at issue: the certificate it replaces had already been replaced.";

        /// <summary>The reason a request is canceled with when the certificate it would replace was renewed into a certificate still valid.</summary>
        /// <param name="successorSerial">The serial of that renewal.</param>
        internal static string RenewedMeanwhileReason(string successorSerial)
            => $"Canceled at issue: the certificate it replaces had already been renewed as {successorSerial}.";

        /// <summary>The refusal when a request's certificate to replace was renewed meanwhile; names the renewal and what to do instead.</summary>
        /// <param name="successorSerial">The renewal's serial.</param>
        /// <param name="successorSubject">The renewal's subject.</param>
        internal static string RenewedMeanwhileMessage(string successorSerial, string? successorSubject)
            => $"The certificate this request replaces was renewed meanwhile as {successorSerial} ({successorSubject}), which is still valid, "
                + $"so the request is not issued and has been canceled. To change the names, reissue {successorSerial} under the new names.";

        /// <summary>How many generations below a replaced certificate <see cref="LiveSuccessorAsync"/> looks.</summary>
        internal const int SuccessorGenerations = 32;

        /// <summary>
        /// A live certificate (not expired, and not revoked or only on hold) that descends from
        /// <paramref name="certificateId"/> through renewals and reissues issued from requests
        /// other than <paramref name="exceptRequestId"/>: its renewal, or a renewal or reissue of
        /// that, and so on, generation by generation up to <see cref="SuccessorGenerations"/>, each
        /// certificate looked at once; the newest live one of the nearest generation that has one.
        /// Null when none is live.
        /// </summary>
        /// <param name="certificateId">The certificate renewed.</param>
        /// <param name="exceptRequestId">The request being issued, never its own successor.</param>
        /// <param name="ct">Cancellation.</param>
        private async Task<(string Serial, string? Subject)?> LiveSuccessorAsync(Guid certificateId, Guid exceptRequestId, CancellationToken ct)
        {
            var now = DateTime.UtcNow;
            const string hold = nameof(RevocationReason.CertificateHold);
            var seen = new HashSet<Guid> { certificateId };
            var generation = new List<Guid> { certificateId };
            for (var depth = 0; depth < SuccessorGenerations && generation.Count > 0; depth++)
            {
                var parents = generation;
                var children = await (
                    from r in _db.CertificateRequests.AsNoTracking()
                    where r.Id != exceptRequestId && r.IssuedCertificateId != null
                        && ((r.RenewalOfCertificateId != null && parents.Contains(r.RenewalOfCertificateId.Value))
                            || (r.SupersedesCertificateId != null && parents.Contains(r.SupersedesCertificateId.Value)))
                    join c in _db.Certificates.AsNoTracking() on r.IssuedCertificateId equals (Guid?)c.CertificateId
                    select new { c.CertificateId, c.SerialNumber, c.SubjectDN, c.Revoked, c.RevocationReason, c.NotAfter, c.NotBefore })
                    .ToListAsync(ct);
                var live = children
                    .Where(c => (!c.Revoked || c.RevocationReason == hold) && c.NotAfter > now)
                    .OrderByDescending(c => c.NotBefore).FirstOrDefault();
                if (live != null)
                    return (live.SerialNumber, live.SubjectDN);
                generation = children.Select(c => c.CertificateId).Where(seen.Add).ToList();
            }
            return null;
        }

        /// <summary>
        /// Cancels <paramref name="request"/>, a request that replaces a certificate which has since
        /// been replaced or renewed, with <paramref name="reason"/>, and commits that at once (with
        /// <paramref name="transaction"/> when there is one), so the refusal that follows does not
        /// roll it back. The cancellation is audited as the cancel route audits one, against the
        /// request's CA and space and by <paramref name="actor"/>, once it is committed: under a
        /// transaction the caller holds, the refusal rolls the cancellation back, so nothing is audited.
        /// </summary>
        /// <param name="request">The open request being issued.</param>
        /// <param name="transaction">The reservation of the request, or null.</param>
        /// <param name="reason">Why it is canceled.</param>
        /// <param name="actor">Who issued it, or null for the system.</param>
        /// <param name="ct">Cancellation.</param>
        private async Task CloseAlreadyReplacedAsync(CertRequestEntity request, IDbContextTransaction? transaction, string reason,
            RevocationActor? actor, CancellationToken ct)
        {
            request.Status = "Cancelled";
            request.RejectionReason = reason;
            await _db.SaveChangesAsync(ct);
            if (transaction != null)
                await transaction.CommitAsync(ct);
            else if (_db.Database.CurrentTransaction != null)
                return;
            try
            {
                var issuerId = request.SigningProfile?.IssuerId
                    ?? await _db.SigningProfiles.AsNoTracking().Where(sp => sp.Id == request.SigningProfileId).Select(sp => sp.IssuerId).FirstOrDefaultAsync(ct);
                var ca = issuerId == null ? null : await _db.CertificateAuthorities.AsNoTracking()
                    .Where(c => c.CertificateId == issuerId).Select(c => new { c.Id, c.SpaceId }).FirstOrDefaultAsync(ct);
                await _audit.LogAsync(AuditActionType.CsrRejected, actor?.UserId, actor?.Username ?? (actor?.UserId == null ? "system" : null),
                    "CertificateRequest", request.Id.ToString(),
                    new { Reason = reason, request.Subject, Action = "Cancelled" },
                    sourceIp: actor?.SourceIp, certificateAuthorityId: ca?.Id, spaceId: ca?.SpaceId);
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Could not audit the cancellation of request {CsrId}.", request.Id);
            }
        }

        /// <summary>The refusal when a request's certificate to replace was replaced first; the request is cancelled with it.</summary>
        internal const string SupersededAlreadyReplacedMessage =
            "The certificate this request replaces has already been replaced, so the request is not issued and has been canceled. "
            + "Make a new request if the new names are still wanted.";

        /// <summary>The statuses of a request that may still be issued.</summary>
        internal static readonly string[] OpenStatuses = ["Pending", "PendingApproval", "PartiallyApproved", "Approved"];

        /// <summary>
        /// Locks the row of a certificate about to be replaced until the current transaction ends,
        /// so a reissue of it, a renewal of it and the issuance of a request that supersedes it
        /// (<see cref="CertRequestEntity.SupersedesCertificateId"/>) run one at a time and only one
        /// marks it reissued. The lock is <c>FOR NO KEY UPDATE</c>: it excludes those and a
        /// revocation of the certificate (which waits, then judges the committed state), and lets
        /// rows that only refer to it, a new request renewing it, be written meanwhile. It is the
        /// only certificate row an issuance locks: no column of <c>Certificates</c> is a foreign
        /// key to another certificate (<c>IssuerCertificateId</c>, like the request's
        /// <c>RenewalOfCertificateId</c> and <c>SupersedesCertificateId</c>, is a plain column),
        /// so inserting the replacement takes no lock on the CA certificate it is issued under.
        /// A no-op without a transaction or on providers without row locks (the unit tests).
        /// </summary>
        /// <param name="certificateId">The certificate.</param>
        /// <param name="cancellationToken">Cancellation.</param>
        private async Task LockReplacedCertificateAsync(Guid certificateId, CancellationToken cancellationToken)
        {
            if (!_db.Database.IsNpgsql() || _db.Database.CurrentTransaction == null)
                return;
            await _db.Database.ExecuteSqlInterpolatedAsync(
                $"SELECT 1 FROM \"Certificates\" WHERE \"CertificateId\" = {certificateId} FOR NO KEY UPDATE", cancellationToken);
        }

        /// <summary>
        /// Reserves a request for issuance: opens a transaction, unless the caller already has one,
        /// and takes a row lock on the request for the rest of it (PostgreSQL only). A concurrent
        /// issuance of the same request waits on the lock and then reads the first one's committed
        /// outcome, so it is refused before it signs anything. Returns the transaction this call
        /// opened, which the caller commits once the certificate and the request's status are
        /// saved, or null when there is none to commit here (the caller's own transaction, or a
        /// provider without row locks, as in the unit tests).
        /// </summary>
        /// <param name="csrId">The request about to be issued.</param>
        /// <param name="cancellationToken">Cancels the wait for the lock.</param>
        private async Task<IDbContextTransaction?> ReserveRequestAsync(Guid csrId, CancellationToken cancellationToken)
        {
            if (!_db.Database.IsNpgsql())
                return null;

            var transaction = _db.Database.CurrentTransaction == null
                ? await _db.Database.BeginTransactionAsync(cancellationToken)
                : null;
            try
            {
                await _db.Database.ExecuteSqlInterpolatedAsync(
                    $"SELECT 1 FROM \"CertificateRequests\" WHERE \"Id\" = {csrId} FOR UPDATE", cancellationToken);
            }
            catch
            {
                if (transaction != null)
                    await transaction.DisposeAsync();
                throw;
            }
            return transaction;
        }

        /// <summary>
        /// Updates the CSR status to "Issued" and links it to the issued certificate.
        /// </summary>
        private static async Task SetCsrStatus(ModularCADbContext db, CertRequestEntity csr, string certSN)
        {
            var cert = await db.Certificates.ResolveBySerialOrNullAsync(certSN);
            if (cert == null)
                throw new InvalidOperationException("Certificate not found when setting CSR status.");

            csr.Status = "Issued";
            csr.IssuedCertificateId = cert.CertificateId;
            db.CertificateRequests.Update(csr);
            await db.SaveChangesAsync();
        }

        /// <summary>
        /// Refuses a subject key the system key policy (<see cref="KeyAlgorithmPolicy"/>) does not
        /// allow, judged from the key the certificate would certify. The profiles' own lists are
        /// checked separately and can only narrow this.
        /// </summary>
        /// <remarks>
        /// The policy was applied where a request entered through the console (CSR upload and
        /// generation, CA creation) and to ACME account keys, but not here, so a protocol CSR —
        /// EST, SCEP, CMP, ACME, MSAE, token enrollment — with an RSA-1024 key or a key on a
        /// non-NIST curve was issued whenever its profile listed no key sizes.
        /// </remarks>
        /// <exception cref="CertificatePolicyViolationException">The key is not allowed.</exception>
        internal static void EnsureKeyAllowedBySystemPolicy(AsymmetricKeyParameter subjectPublicKey)
            => KeyAlgorithmPolicy.EnsureSubjectKeyAllowed(subjectPublicKey);

        /// <summary>
        /// Validates that the CSR is in "Pending" status and has not yet been issued.
        /// </summary>
        /// <summary>
        /// Validates that the CSR is in a state eligible for issuance (Pending or Approved) and has not yet been issued.
        /// </summary>
        private static bool ValidateCsrStatus(CertRequestEntity csr)
        {
            return (csr.Status == "Pending" || csr.Status == "Approved") && csr.IssuedCertificateId == null;
        }
    }
}
