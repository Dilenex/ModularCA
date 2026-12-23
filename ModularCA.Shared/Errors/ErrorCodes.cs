using System.Reflection;

namespace ModularCA.Shared.Errors;

/// <summary>
/// Stable identifiers for the failure classes this CA can refuse a request with.
/// </summary>
/// <remarks>
/// <para>
/// A message explains; a code identifies. The two do different jobs and the codebase needed
/// both. Prose gets reworded — for clarity, for tone, because someone fixed a typo — and every
/// rewording breaks the runbook entry, the support ticket search, and the log filter that
/// matched on it. A code survives all of that, which is what makes it worth pasting into a
/// ticket and searching a wiki for.
/// </para>
/// <para>
/// Format is <c>MCA-AREA-NNN</c>. The area says which subsystem refused:
/// </para>
/// <list type="bullet">
///   <item><description><c>REQ</c> — the request content itself is malformed or unusable.</description></item>
///   <item><description><c>CFG</c> — the request is well-formed and configuration forbids it.</description></item>
///   <item><description><c>RES</c> — a named resource is missing, or collides with existing state.</description></item>
///   <item><description><c>POL</c> — a deliberate certificate-policy limit was exceeded.</description></item>
///   <item><description><c>PRF</c> — the chosen profile does not permit the key parameters.</description></item>
///   <item><description><c>MOD</c> — the instance's mode (restricted, DR mode) holds the operation back.</description></item>
///   <item><description><c>SGN</c> — the signer, or its journal, cannot do now what the operation needs.</description></item>
/// </list>
/// <para>
/// <b>Codes are append-only.</b> Never renumber one, and never reuse a retired number for a
/// different failure: somewhere there is a runbook, a saved search or a monitoring rule keyed
/// on it, and silently repointing it is worse than having no code at all. Reword the message
/// freely; the code is the part that is promised to stay put.
/// </para>
/// <para>
/// Every code ending <c>-000</c> is the unclassified member of its area. Those are real codes,
/// not placeholders — they mean "a configuration refusal we have not given its own identity
/// yet" — and narrowing one later is an ordinary, non-breaking refinement.
/// </para>
/// </remarks>
public static class ErrorCodes
{
    // ---- REQ: the request content is wrong -------------------------------------------------

    /// <summary>Request content is unusable and no configuration change would accept it.</summary>
    public const string RequestInvalid = "MCA-REQ-000";

    /// <summary>The CSR's self-signature did not verify against its own public key.</summary>
    public const string CsrSignatureInvalid = "MCA-REQ-001";

    /// <summary>The stored CSR body is empty, so there is nothing to issue against.</summary>
    public const string CsrEmpty = "MCA-REQ-002";

    /// <summary>A subject DN override could not be parsed into RDNs.</summary>
    public const string SubjectDnOverrideInvalid = "MCA-REQ-003";

    /// <summary>A SAN override was malformed, or named a SAN type this CA cannot encode.</summary>
    public const string SanOverrideInvalid = "MCA-REQ-004";

    /// <summary>The CSR could not be read: it is not a PKCS#10, or its public key does not decode.</summary>
    public const string CsrUnreadable = "MCA-REQ-005";

    /// <summary>
    /// The CSR asks to certify a key that cannot sign (an ML-KEM key), so its signature cannot
    /// prove possession of that key, whatever key made it. Each protocol answers it with its own
    /// refusal (ACME <c>badCSR</c>, EST 400, and so on); an ML-KEM certificate is requested from
    /// the console or the API with a key the CA generates.
    /// </summary>
    public const string CsrKeyCannotSign = "MCA-REQ-006";

    /// <summary>
    /// The proof of possession of a holder's ML-KEM key did not hold up: the challenge token is
    /// not this instance's, was altered, expired, was issued to another account or for another
    /// key, was already used, or the HMAC over it does not match. A new challenge is the remedy.
    /// </summary>
    public const string KemChallengeFailed = "MCA-REQ-007";

    /// <summary>
    /// A CA's public base URL is not an absolute http or https URL with a host and nothing after
    /// its path: no query, fragment or user name. Every certificate the CA issues carries it in its
    /// CRL distribution point and authority information access.
    /// </summary>
    public const string PublicBaseUrlInvalid = "MCA-REQ-008";

    /// <summary>
    /// The request asks to certify a public key that a certificate of this instance, under any CA,
    /// was revoked for: key compromise, CA compromise or AA compromise. A compromised key is not
    /// certified again; a new key pair is the remedy. Matched on the key itself, whatever form the
    /// request encodes it in. The refusal does not say which certificate or whose key it was.
    /// Each protocol answers it in its own terms (ACME <c>badPublicKey</c>, CMP
    /// <c>badCertTemplate</c>, SCEP <c>badRequest</c>, EST 400).
    /// </summary>
    public const string KeyRevokedForCompromise = "MCA-REQ-009";

    // ---- CFG: configuration forbids an otherwise well-formed request -----------------------

    /// <summary>Configuration forbids the operation; no narrower classification yet.</summary>
    public const string ConfigurationRefused = "MCA-CFG-000";

    /// <summary>A CA-flagged certificate profile was used on a leaf issuance path.</summary>
    public const string CaProfileOnLeafIssuance = "MCA-CFG-001";

    /// <summary>The signing profile omits an EKU the infrastructure certificate requires.</summary>
    public const string SigningProfileMissingRequiredEku = "MCA-CFG-002";

    /// <summary>The signing profile's AllowedEKUs value could not be read as a list.</summary>
    public const string SigningProfileEkusUnreadable = "MCA-CFG-003";

    /// <summary>The issuing CA is revoked, so anything it signs will be rejected.</summary>
    public const string IssuingCaRevoked = "MCA-CFG-004";

    /// <summary>No usable private key is available for the issuing CA.</summary>
    public const string IssuingCaKeyUnavailable = "MCA-CFG-005";

    /// <summary>The owning space is disabled, which blocks issuance beneath it.</summary>
    public const string SpaceDisabled = "MCA-CFG-006";

    /// <summary>The reserved system signing CA was asked to issue a non-keystore certificate.</summary>
    public const string SystemSigningCaReserved = "MCA-CFG-007";

    /// <summary>The issuing CA expires too soon to satisfy the profile's minimum validity.</summary>
    public const string IssuingCaExpiresTooSoon = "MCA-CFG-008";

    /// <summary>Reuse of a key belonging to a certificate revoked for key compromise.</summary>
    public const string KeyReuseAfterCompromise = "MCA-CFG-009";

    /// <summary>The previous certificate's revocation reason does not permit reissue.</summary>
    public const string ReissueReasonNotPermitted = "MCA-CFG-010";

    /// <summary>
    /// Retired in 0.4.0, never to be reused: the issuing CA carried IP, email, URI or DN name
    /// constraints, which issuance could not enforce and refused. All five types are enforced now,
    /// and a violation is <see cref="NameConstraintViolation"/>; see <see cref="Retired"/>.
    /// </summary>
    public const string NameConstraintTypeUnsupported = "MCA-CFG-011";

    /// <summary>
    /// A CA certificate was asked to assert keyEncipherment, dataEncipherment or keyAgreement.
    /// </summary>
    public const string CaKeyUsageForbidden = "MCA-CFG-012";

    /// <summary>
    /// A CA certificate was asked to carry an ExtendedKeyUsage, which would constrain every
    /// certificate beneath it.
    /// </summary>
    public const string CaExtendedKeyUsageForbidden = "MCA-CFG-013";

    /// <summary>The issuing CA certificate is not yet valid or has expired.</summary>
    public const string IssuingCaOutsideValidity = "MCA-CFG-014";

    /// <summary>The issuing CA (X.509 or SSH) is disabled or deleted, or the space that owns it no longer exists.</summary>
    public const string IssuingCaDisabled = "MCA-CFG-015";

    /// <summary>No certificate authority record names the issuing CA certificate.</summary>
    public const string IssuingCaUnregistered = "MCA-CFG-016";

    /// <summary>
    /// Retired in 0.4.0, never to be reused: a second space was refused in single-organisation
    /// mode. Creating a space no longer refuses; see <see cref="Retired"/>.
    /// </summary>
    public const string MultipleOrganizationsDisabled = "MCA-CFG-017";

    /// <summary>
    /// Bootstrap found a space already in the database it was about to seed, so the
    /// database reset before it did not happen.
    /// </summary>
    public const string BootstrapDatabaseNotEmpty = "MCA-CFG-018";

    /// <summary>
    /// The certificate profile belongs to another scope than the issuing CA: another space, or a
    /// CA other than the issuing one. See <c>CertProfileScope</c>.
    /// </summary>
    public const string CertProfileOutOfScope = "MCA-CFG-019";

    /// <summary>
    /// A ceremony was not opened because no account other than its initiator could approve it.
    /// See <see cref="CeremonyQuorumUnreachableException"/>.
    /// </summary>
    public const string CeremonyNoApprover = "MCA-CFG-020";

    /// <summary>
    /// A ceremony was not opened because fewer accounts other than its initiator could approve it
    /// than it needs approvals. See <see cref="CeremonyQuorumUnreachableException"/>.
    /// </summary>
    public const string CeremonyQuorumUnreachable = "MCA-CFG-021";

    /// <summary>
    /// The request profile a certificate request was made under does not permit it: its names,
    /// its certificate profile or its CA. Raised when the request is submitted, approved or issued,
    /// and when an enrollment token or a protocol configuration (a CA's, or a default for new CAs)
    /// pairs a request profile with a certificate profile it does not allow.
    /// </summary>
    public const string RequestProfileRefused = "MCA-CFG-022";

    /// <summary>
    /// The CA chosen as the parent of a new intermediate may not sign another CA: its own
    /// certificate is not a CA certificate, or limits the chain below it to end-entity
    /// certificates (path length 0), as every intermediate this product creates does. Raised
    /// before a ceremony is opened or a key generated; the signer refuses the same certificate.
    /// </summary>
    public const string ParentCaCannotSignCa = "MCA-CFG-023";

    /// <summary>
    /// The certificate profile's key usages leave the requested key none it can perform: they are
    /// all encipherment (or key agreement), and only an RSA key enciphers. Usages a key cannot
    /// perform are otherwise left out of the certificate without a refusal; see
    /// <c>SubjectKeyUsageRules</c>. Raised when the certificate is built, and when an end-entity
    /// certificate profile is saved whose usages leave every key it allows none.
    /// </summary>
    public const string KeyUsageUnusableForKey = "MCA-CFG-024";

    /// <summary>
    /// The certificate profile chosen for a protocol to issue end-entity certificates under, on a
    /// CA or as a default for new CAs, is an infrastructure profile: one the application finds by
    /// name, one a CA issues its timestamp signer, OCSP responder or CMP signer from, or one that
    /// lists time stamping or OCSP signing. See <c>InfrastructureCertProfiles.WhyInfrastructureAsync</c>.
    /// Also raised when a signed-in person's certificate request names such a profile, or when
    /// one is renewed, reissued, approved or issued under it
    /// (<c>InfrastructureCertProfiles.EnsureRequestableAsync</c>).
    /// </summary>
    public const string InfrastructureProfileAsDefault = "MCA-CFG-025";

    /// <summary>
    /// The CA or signing profile a reissue names as its target cannot be used: it does not exist,
    /// it is an SSH CA or the system signing CA, or the signing profile is not one of the target
    /// CA's. Raised when a bulk reissue is planned, and when a certificate is reissued under a
    /// signing profile that has since been deleted.
    /// </summary>
    public const string ReissueTargetUnusable = "MCA-CFG-026";

    /// <summary>
    /// The target CA of a bulk reissue belongs to another space than the CA whose certificates
    /// it would move. A certificate does not leave its space.
    /// </summary>
    public const string ReissueTargetOutsideSpace = "MCA-CFG-027";

    /// <summary>
    /// PQC Only mode cannot be turned off for a space while the instance is in it: the instance's
    /// mode puts every space in the mode, and a space cannot leave it on its own.
    /// </summary>
    public const string PqcOnlyInheritedFromInstance = "MCA-CFG-028";

    /// <summary>
    /// PQC Only mode was not turned on because the request did not acknowledge every reason code
    /// of the impact preview: the CAs that stop issuing, the profiles and protocols it affects.
    /// </summary>
    public const string PqcOnlyImpactNotAcknowledged = "MCA-CFG-029";

    /// <summary>
    /// A re-key was asked for a CA this version does not re-key: the system signing CA (a later
    /// slice of <c>docs/plans/ca-rekey-design.md</c>) or an SSH CA.
    /// </summary>
    public const string CaRekeyNotBuiltForCa = "MCA-CFG-030";

    /// <summary>
    /// A re-key was asked for a CA whose key is held on a PKCS#11 token. This version re-keys a CA
    /// whose key the signer holds in software only.
    /// </summary>
    public const string CaRekeyHsmKeyUnsupported = "MCA-CFG-031";

    /// <summary>
    /// A re-key was asked for a CA with no public base URL. Without one its certificates carry no
    /// CRL distribution point and its CRLs no issuing distribution point, so the CRLs of its two
    /// keys, which share one issuer name, could not be told apart.
    /// </summary>
    public const string CaRekeyNeedsPublicBaseUrl = "MCA-CFG-032";

    /// <summary>
    /// A re-key was asked for a CA that still has certificates recorded with no issuer link, which
    /// are attributed by issuer name, and an issuer name alone cannot say which of two keys signed
    /// them. The issuer back-fill links them first.
    /// </summary>
    public const string CaRekeyUnlinkedCertificates = "MCA-CFG-033";

    /// <summary>
    /// A re-certification was asked for a CA whose current certificate is already signed by its
    /// parent's active key: there is nothing to certify again. Re-certification follows a re-key
    /// of the parent (<c>docs/plans/ca-rekey-design.md</c>, R4).
    /// </summary>
    public const string CaRecertificationNotNeeded = "MCA-CFG-034";

    /// <summary>
    /// A retirement of a CA's earlier key was refused because something still depends on it: a
    /// child CA whose only certificate in service was signed by that key and has not been
    /// certified again by the active key; a key generation of a child CA whose only certificates
    /// that key signed while it still has unexpired certificates below it; or, without the
    /// operator's acknowledgment, unexpired certificates below the child CA certificates it
    /// revokes (<c>docs/plans/ca-rekey-design.md</c>, section 6, step 1).
    /// </summary>
    public const string CaKeyRetirementBlocked = "MCA-CFG-035";

    /// <summary>
    /// A cross-certification was asked for two CAs that cannot be cross-certified: each must be an
    /// enabled X.509 root of this instance with a current, unrevoked certificate and a software
    /// key, not the system signing CA, and the two must be distinct with distinct subjects
    /// (<c>docs/plans/ca-rekey-design.md</c>, section 8).
    /// </summary>
    public const string CaCrossCertificationIneligible = "MCA-CFG-036";

    /// <summary>
    /// A certificate template names something that does not fit its CA: a signing profile that
    /// does not issue from the CA's current certificate, a CA certificate profile, a request
    /// profile bound to another CA, or an SSH CA.
    /// </summary>
    public const string TemplateProfileNotForCa = "MCA-CFG-037";

    /// <summary>
    /// A certificate template request sent <c>offerToWindows: false</c> for an enabled template.
    /// Since 0.4.7 every enabled template is offered to Windows; disabling it keeps it from them.
    /// </summary>
    public const string TemplateOfferRetired = "MCA-CFG-038";

    /// <summary>
    /// A protocol configuration, a protocol default for new CAs or a new enrollment token names a
    /// request profile it cannot use: one that does not exist or is bound to another CA (a default
    /// takes unbound request profiles only). The two cases read alike, so the answer tells nothing
    /// of a profile the caller may not see.
    /// </summary>
    public const string ProtocolRequestProfileNotUsable = "MCA-CFG-039";

    /// <summary>
    /// An ACME external account binding key was asked to be bound to a CA that never serves ACME:
    /// an SSH CA, or one with a reserved <c>system-</c> label.
    /// </summary>
    public const string AcmeEabKeyCaUnusable = "MCA-CFG-040";

    /// <summary>
    /// A role capability was limited to one resource the authorization never reads it on: a
    /// resource type other than a certificate, signing or request profile, a capability other
    /// than <c>profile.use</c>, a type without an id, or a profile that does not exist. Such a
    /// binding would save and grant nothing.
    /// </summary>
    public const string RoleCapabilityLimitUnusable = "MCA-CFG-041";

    /// <summary>
    /// A new enrollment credential does not name one CA: a token the public enrollment page
    /// accepts was asked for a space, for the instance's CAs or for no CA, a CMP credential's
    /// signing profile issues from no CA, or the CA named is an SSH CA. A token's profiles belong
    /// to one CA; only a token restricted to SCEP, which issues under the CA's SCEP configuration,
    /// may be accepted across a space or the instance's CAs.
    /// </summary>
    public const string EnrollmentTokenNeedsOneCa = "MCA-CFG-050";

    /// <summary>
    /// A new enrollment token names a signing or certificate profile its CA cannot issue under: a
    /// signing profile that does not issue from the CA's current certificate, or a certificate
    /// profile that does not exist, is outside the CA's scope, is a CA profile or is kept for the
    /// system's own certificates. A profile that does not exist and one of another scope read
    /// alike. Also a SCEP token that names a certificate or request profile: SCEP issues under the
    /// CA's SCEP configuration.
    /// </summary>
    public const string EnrollmentTokenProfileNotUsable = "MCA-CFG-051";

    /// <summary>
    /// A new token for the public enrollment page left out a profile, and the CA's protocol
    /// settings name none to take in its place. Name it in the request.
    /// </summary>
    public const string EnrollmentTokenProfileNotSet = "MCA-CFG-052";

    /// <summary>
    /// A new token restricted to SCEP is for a CA or scope where SCEP cannot run: SCEP is switched
    /// off instance-wide, the CA's key is not RSA, or the scope is in PQC Only mode.
    /// </summary>
    public const string EnrollmentProtocolUnavailable = "MCA-CFG-053";

    /// <summary>
    /// A new enrollment token or CMP credential names the System Signing CA. That CA signs the
    /// instance's own keystore entries and issues no certificate to a client (issuance refuses it,
    /// <see cref="SystemSigningCaReserved"/>), so such a credential could never be used.
    /// </summary>
    public const string EnrollmentCredentialAtSystemCa = "MCA-CFG-054";

    // ---- RES: missing resource, or collision with existing state ---------------------------

    /// <summary>A resource the request named does not exist or is not of the required kind.</summary>
    public const string ResourceNotFound = "MCA-RES-000";

    /// <summary>The request collides with existing state; no narrower classification yet.</summary>
    public const string ResourceConflict = "MCA-RES-001";

    /// <summary>A CA or space certificate quota is already at its ceiling.</summary>
    public const string QuotaExceeded = "MCA-RES-002";

    /// <summary>A CA label, or an auto-generated group name, is already taken.</summary>
    public const string NameAlreadyTaken = "MCA-RES-003";

    /// <summary>The certificate has already been reissued once.</summary>
    public const string AlreadyReissued = "MCA-RES-004";

    /// <summary>The CSR is not in a state from which this operation can proceed.</summary>
    public const string CsrStateNotEligible = "MCA-RES-005";

    /// <summary>
    /// The CA has issued certificates, so its label, which is in their CRL, OCSP and AIA URLs,
    /// cannot change.
    /// </summary>
    public const string CaLabelLocked = "MCA-RES-006";

    /// <summary>
    /// The certificate profile is one the application finds by name, or one a CA issues its own
    /// signers from, so the change asked for would leave something unable to be issued; or, on a
    /// delete, anything else still uses it or it has history (see <see cref="ProfileInUse"/>). Also
    /// raised (400) when a CA names, for one of its own certificates, a profile anything else uses.
    /// </summary>
    public const string CertProfileInUse = "MCA-RES-007";

    /// <summary>
    /// The certificate was retired, so nothing is renewed or reissued from it; its subject needs a
    /// new enrollment.
    /// </summary>
    public const string CertificateRetired = "MCA-RES-008";

    /// <summary>
    /// A renewal is not issued because the certificate it renews was revoked or put on hold after
    /// the request was made.
    /// </summary>
    public const string RenewedCertificateRevoked = "MCA-RES-026";

    /// <summary>
    /// A reissue of the certificate under new names already waits for approval, so another is not
    /// stored: approve, deny or cancel the one that waits first.
    /// </summary>
    public const string ReissueAwaitingApproval = "MCA-RES-028";

    /// <summary>
    /// A reissue under new names would wait for approval, but the certificate it would replace is
    /// already revoked or expired, so the request could never be issued as its replacement; a new
    /// request under those names is made instead.
    /// </summary>
    public const string ReplacedCertificateNotInService = "MCA-RES-029";

    /// <summary>
    /// The certificate's revocation state does not allow the change: it is already revoked
    /// permanently, already on hold, or not on hold when a release was asked for. See
    /// <see cref="CertificateRevocationStateException"/>.
    /// </summary>
    public const string CertificateRevocationState = "MCA-RES-009";

    /// <summary>
    /// A certificate serial number matched more than one certificate. Serials are unique only
    /// within an issuer, so a serial alone cannot say which certificate was meant; the request is
    /// retried with the certificate ID. Answers 409, as the admin serial endpoints already did.
    /// </summary>
    public const string CertificateSerialAmbiguous = "MCA-RES-010";

    /// <summary>
    /// A bulk reissue is already running for the CA. One runs at a time for each source CA; the
    /// next starts when it has ended or been canceled.
    /// </summary>
    public const string BulkReissueRunActive = "MCA-RES-011";

    /// <summary>
    /// The bulk reissue plan is not in a state the action applies to: it is still being computed,
    /// it has already been run or canceled, or it was computed too long ago to run and has to be
    /// planned again.
    /// </summary>
    public const string BulkReissuePlanState = "MCA-RES-012";

    /// <summary>
    /// A re-key of the CA is already under way: its new key is pending or staged. One runs at a
    /// time for each CA; activate or abort it first.
    /// </summary>
    public const string CaRekeyInProgress = "MCA-RES-013";

    /// <summary>
    /// The CA's re-key is not in a state the action applies to: there is no staged key to
    /// activate, nothing to abort, or the new key is already active and the change cannot be
    /// taken back.
    /// </summary>
    public const string CaRekeyState = "MCA-RES-014";

    /// <summary>
    /// The certificate was issued by a CA key that has been retired. The key signs nothing ever
    /// again, so its last CRL is final and the certificate's revocation status can no longer change.
    /// </summary>
    public const string CaKeyRetired = "MCA-RES-015";

    /// <summary>
    /// The cross-certificate is not in a state the action applies to: one over the same keys is
    /// already in service, or it is already withdrawn.
    /// </summary>
    public const string CaCrossCertificateState = "MCA-RES-016";

    /// <summary>
    /// The certificate is a CA's OCSP responder, timestamp (TSA) signer or CMP signer, which the
    /// ordinary reissue would revoke while the CA still points at it. It is reissued from the
    /// CA's page, which points the CA at the replacement. Also a person's approval, issuance,
    /// rejection or cancellation of a request the system wrote for one of its own certificates: the
    /// path that wrote it issues it.
    /// </summary>
    public const string CaServiceCertificateReissue = "MCA-RES-017";

    /// <summary>
    /// The CA certificate already has a full CRL schedule. Each has one full schedule and at most
    /// one delta schedule: two full ones would sign two CRLs under one issuer name and one number
    /// sequence. Change the existing schedule instead.
    /// </summary>
    public const string CrlScheduleDuplicate = "MCA-RES-018";

    /// <summary>
    /// The CRL schedule has published CRLs and cannot be deleted: they are kept under it, and the
    /// CRL a relying party fetches is one of them. Disable the schedule instead.
    /// </summary>
    public const string CrlScheduleHasCrls = "MCA-RES-019";

    /// <summary>
    /// The signing, request or SSH profile is still used (by a protocol, a template, another
    /// profile, an open request or token) or has history (past requests, certificates), so it is
    /// not deleted. The refusal names the users the caller may see. A certificate profile answers
    /// <see cref="CertProfileInUse"/> for the same refusal.
    /// </summary>
    public const string ProfileInUse = "MCA-RES-020";

    /// <summary>
    /// The ACME account is already deactivated, by its client or by an administrator, and cannot
    /// be deactivated again.
    /// </summary>
    public const string AcmeAccountNotActive = "MCA-RES-021";

    /// <summary>
    /// A role was to be assigned to a built-in group (a system group, or a group the instance made
    /// for a CA or a space), or its base role, the built-in role of its template, taken from it.
    /// Their roles are fixed so that every instance is set up alike; give the role to a custom
    /// group instead. An extra role such a group already holds can still be removed.
    /// </summary>
    public const string BuiltInGroupRolesFixed = "MCA-RES-022";

    /// <summary>
    /// A CMP credential was asked for a reference value (senderKID) that a usable credential
    /// already has: one not revoked, not expired and not used up. Revoke it first, or choose
    /// another reference value. An expired, used-up or revoked credential does not block it.
    /// </summary>
    public const string CmpReferenceValueInUse = "MCA-RES-025";

    /// <summary>
    /// The infrastructure integration API was asked to revoke or renew a CA certificate, a CA's
    /// OCSP responder, timestamp (TSA) signer or CMP signer certificate (current or replaced), or
    /// the console's own Web TLS certificate. Revoking one, or renewing it (a renewal revokes the
    /// certificate it replaces), takes a CA, its services or the console out of service, which the
    /// console does with a step-up and, where the space asks for one, a ceremony; an API key has
    /// neither, so nothing is changed. Answers 403.
    /// </summary>
    public const string CaCertificateNotForIntegration = "MCA-RES-027";

    // ---- POL: deliberate certificate-policy limits ------------------------------------------

    /// <summary>One or more certificate-policy rules were violated.</summary>
    public const string PolicyViolation = "MCA-POL-000";

    /// <summary>A requested name falls outside the issuing CA's name constraints.</summary>
    public const string NameConstraintViolation = "MCA-POL-001";

    /// <summary>
    /// PQC Only mode: a key that is not post-quantum was refused for a certificate in a scope in
    /// the mode, as a new CA's key, a subject key or a sign-in credential's RSA key; or a classical
    /// CA in the scope was asked to renew its certificate or reissue its OCSP, timestamp or CMP
    /// signer. See <c>PqcOnlyPolicy</c> and <c>PqcOnlyGuard</c>.
    /// </summary>
    public const string PqcOnlyKeyNotPostQuantum = "MCA-POL-002";

    /// <summary>
    /// PQC Only mode: the issuing CA of a certificate in a scope in the mode, or a CA above it on
    /// its recorded path to the root, has a key that is not post-quantum, or that path cannot be
    /// read to a root.
    /// </summary>
    public const string PqcOnlyChainNotPostQuantum = "MCA-POL-003";

    /// <summary>
    /// PQC Only mode: a protocol that cannot carry post-quantum certificates (SCEP) was asked to
    /// be turned on for a CA in a scope in the mode.
    /// </summary>
    public const string PqcOnlyProtocolUnavailable = "MCA-POL-004";

    /// <summary>
    /// PQC Only mode for the whole instance: no post-quantum SSH key type exists, so no SSH CA is
    /// created and none signs a certificate.
    /// </summary>
    public const string PqcOnlySshUnavailable = "MCA-POL-005";

    /// <summary>
    /// PQC Only mode: a profile owned by a scope in the mode was saved with a classical algorithm
    /// added to one of its lists, or as a new profile with no key algorithm listed.
    /// </summary>
    public const string PqcOnlyProfileClassical = "MCA-POL-006";

    // ---- ISS: issuance succeeded, but not exactly as asked ----------------------------------
    //
    // Advisory rather than refusal. They share the catalog with the refusal codes on purpose —
    // severity is a separate axis from identity, and an operator searching a code should not
    // have to know in advance whether the thing they hit stopped the issuance or merely bent it.

    /// <summary>The certificate was issued, but not exactly as requested.</summary>
    public const string IssuanceAdjusted = "MCA-ISS-000";

    /// <summary>Validity was shortened because the issuing CA expires first.</summary>
    public const string ValidityClampedToIssuer = "MCA-ISS-001";

    /// <summary>notBefore was raised because a certificate cannot precede its issuer.</summary>
    public const string NotBeforeRaisedToIssuer = "MCA-ISS-002";

    /// <summary>
    /// An extended key usage the certificate profile asked for was removed because the signing
    /// profile's AllowedEKUs ceiling does not permit it. The certificate was still issued.
    /// </summary>
    public const string ExtendedKeyUsageDropped = "MCA-ISS-003";

    /// <summary>
    /// Validity was shortened because the owning space caps how long its certificates may live.
    /// Distinct from <see cref="ValidityClampedToIssuer"/> because the remedies have nothing in
    /// common: a CA that expires first is fixed by renewing the CA, whereas this is a deliberate
    /// policy ceiling and the only way through it is for someone with space authority to raise it.
    /// </summary>
    public const string ValidityClampedToSpace = "MCA-ISS-004";

    /// <summary>
    /// Issuance was refused because the request asked for longer validity than the owning space
    /// permits, and that space is configured to refuse rather than shorten.
    /// <para>
    /// The one refusal in a block of advisories, and the distinction from
    /// <see cref="ValidityClampedToSpace"/> is the space's <c>ValidityCeilingBehavior</c> and
    /// nothing else: the same request, against the same ceiling, raises MCA-ISS-004 and a
    /// certificate on a space set to Shorten, and this with no certificate on a space set to
    /// Refuse. It lives here rather than in the CFG block so that an operator who has seen
    /// MCA-ISS-004 finds its counterpart next to it — severity is a separate axis from identity,
    /// which is the same reason this block already shares the catalog with the refusal codes.
    /// </para>
    /// <para>
    /// It reaches interactive and admin issuance only. ACME, EST, SCEP, CMP and the renewal jobs
    /// always shorten, so a client that sees this code came from a path where a human can shorten
    /// the request or raise the space ceiling — which is exactly the remedy.
    /// </para>
    /// </summary>
    public const string ValidityExceedsSpaceCeiling = "MCA-ISS-005";

    /// <summary>
    /// Issuance was refused because the certificate would end later than the certificate
    /// profile's maximum validity allows, measured from its start. The profile is never shortened
    /// to: only the space ceiling and the issuing CA's own end shorten a request.
    /// </summary>
    public const string ValidityExceedsProfileMaximum = "MCA-ISS-006";

    /// <summary>
    /// Issuance was refused because the certificate would be valid for less time than the
    /// certificate profile's minimum validity.
    /// </summary>
    public const string ValidityBelowProfileMinimum = "MCA-ISS-007";

    /// <summary>
    /// Issuance was refused because the window left once every limit was applied (the profile,
    /// the space ceiling, the issuing CA's start and end) would leave the certificate expired, or
    /// all but expired, when it is issued: an expiry in the past, or before the issuing CA's start.
    /// </summary>
    public const string ValidityWindowUnusable = "MCA-ISS-008";

    /// <summary>
    /// Whether <paramref name="code"/> refuses a certificate for its validity period: longer than
    /// the certificate profile's maximum or the space ceiling, shorter than the profile's minimum,
    /// shorter than that minimum because the issuing CA ends first, or no usable window at all.
    /// </summary>
    /// <param name="code">An error code, or null.</param>
    public static bool IsValidityRefusal(string? code) => code is ValidityExceedsProfileMaximum
        or ValidityBelowProfileMinimum or ValidityExceedsSpaceCeiling or IssuingCaExpiresTooSoon or ValidityWindowUnusable;

    // ---- LIC: the installation is not licensed for what was asked --------------------------
    //
    // Distinct from CFG on purpose. A configuration refusal is fixed by changing a profile; a
    // licensing refusal is fixed commercially, and sending an operator to the profile editor for
    // one of these wastes their afternoon.

    /// <summary>Licensing refusal; no narrower classification yet.</summary>
    public const string LicenseRefused = "MCA-LIC-000";

    /// <summary>The licence does not grant this feature at all.</summary>
    public const string FeatureNotEntitled = "MCA-LIC-001";

    /// <summary>A licensed ceiling is already reached. No ceiling is defined today; spaces are never counted.</summary>
    public const string LicenseLimitReached = "MCA-LIC-002";

    /// <summary>
    /// The feature is entitled perpetually, but it shipped after the licence's maintenance
    /// window ended. Separate from <see cref="FeatureNotEntitled"/> because "renew maintenance"
    /// and "purchase this feature" are different conversations, and rendering them identically
    /// makes the renewal path worse for a customer who has already paid.
    /// </summary>
    public const string MaintenanceLapsed = "MCA-LIC-003";

    // ---- MOD: the instance's mode does not allow what was asked ------------------------------
    //
    // Nothing is wrong with the request or the configuration: the hub, or an administrator, put
    // the instance in a mode that holds this class of operation back. See InstanceModeGate.

    /// <summary>The instance's mode refused the operation; no narrower classification.</summary>
    public const string InstanceModeRefused = "MCA-MOD-000";

    /// <summary>The instance is restricted, and the operation is one that waits for full mode.</summary>
    public const string InstanceRestricted = "MCA-MOD-001";

    /// <summary>The instance is in DR mode, which allows signing in to manage and repair it and nothing else.</summary>
    public const string InstanceInDisasterRecovery = "MCA-MOD-002";

    /// <summary>The instance is in maintenance mode, which issues nothing and changes nothing about how it is run, and still revokes.</summary>
    public const string InstanceInMaintenance = "MCA-MOD-003";

    // ---- SGN: the signer cannot do now what the operation needs ---------------------------
    //
    // Nothing is wrong with the request: the same request succeeds once the signer, or its
    // journal, is healthy again. Answered with 503.

    /// <summary>The signer could not do what the operation needed; no narrower classification.</summary>
    public const string SignerCannotNow = "MCA-SGN-000";

    /// <summary>
    /// A revocation, a hold or a release was asked for and the signer's journal did not record
    /// it, so nothing was changed (<c>docs/architecture/signer-journal.md</c>, section 10).
    /// </summary>
    public const string RevocationNotJournaled = "MCA-SGN-001";

    // ---- PRF: profile key-parameter refusals ------------------------------------------------

    /// <summary>The profile does not permit the submitted key or signature parameters.</summary>
    public const string KeyParametersNotPermitted = "MCA-PRF-000";

    /// <summary>
    /// A certificate profile's expiry warning settings are not valid: a percent outside 1 to 100,
    /// an alert later in the lifetime than the warning, or a window that is not a positive ISO 8601
    /// duration. See <c>ExpiryWarningRule.Problem</c>.
    /// </summary>
    public const string ExpiryWarningSettingsInvalid = "MCA-PRF-001";

    /// <summary>
    /// A certificate profile names a key usage or an extended key usage the OID catalog does not
    /// hold, by name or OID, or names <c>anyExtendedKeyUsage</c>. Issuance would leave it out of
    /// the certificate, so the profile is refused when it is written. See
    /// <c>CertProfileUsageValidation</c>.
    /// </summary>
    public const string CertProfileUsageNotInCatalog = "MCA-PRF-002";

    /// <summary>
    /// A certificate profile's default validity is not valid: not a positive ISO 8601 duration,
    /// longer than the profile's effective maximum, shorter than its effective minimum, or set on
    /// a CA profile or a profile the application finds by name, which always take the maximum.
    /// See <c>ValidityDefaultRule.Problem</c>.
    /// </summary>
    public const string ValidityDefaultInvalid = "MCA-PRF-003";

    /// <summary>
    /// A certificate profile that is not a CA profile lists the key usage keyCertSign or cRLSign.
    /// Only a CA certificate signs certificates and CRLs, so the signer would refuse every
    /// certificate of that profile. See <c>CaCertificateRules.EndEntityProfileRefusal</c>.
    /// </summary>
    public const string EndEntityProfileCaKeyUsage = "MCA-PRF-004";

    /// <summary>
    /// Codes nothing raises any more. They stay in <see cref="All"/> so their numbers are never
    /// reused, and so a log line or runbook that names one still resolves.
    /// </summary>
    public static IReadOnlyCollection<string> Retired { get; } = [NameConstraintTypeUnsupported, MultipleOrganizationsDisabled];

    /// <summary>
    /// Every code declared above, discovered by reflection so the list cannot drift from the
    /// declarations the way a hand-maintained array does.
    /// </summary>
    public static IReadOnlyList<string> All { get; } =
        typeof(ErrorCodes)
            .GetFields(BindingFlags.Public | BindingFlags.Static | BindingFlags.FlattenHierarchy)
            .Where(f => f is { IsLiteral: true, IsInitOnly: false } && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();
}
