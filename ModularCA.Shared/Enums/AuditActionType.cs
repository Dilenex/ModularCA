namespace ModularCA.Shared.Enums;

public static class AuditActionType
{
    // Certificate lifecycle
    public const string CertificateIssued = "CertificateIssued";
    public const string CertificateRevoked = "CertificateRevoked";
    public const string CertificateHeld = "CertificateHeld";
    public const string CertificateUnheld = "CertificateUnheld";
    public const string CertificateReissued = "CertificateReissued";
    /// <summary>
    /// A reissue asked for in the console changed the certificate's names under a profile that
    /// needs an approver, so it was stored as a request awaiting approval instead of issued; the
    /// certificate it replaces stays valid. The target is the request; details name the
    /// certificate it replaces and the new names.
    /// </summary>
    public const string CertificateReissueAwaitingApproval = "CertificateReissueAwaitingApproval";
    /// <summary>
    /// A request that replaces a certificate (a reissue under new names that waited for approval)
    /// was issued with the operator choosing to keep the certificate it replaces valid, so both
    /// are valid until someone revokes the earlier one. The target is the kept certificate.
    /// </summary>
    public const string ReplacedCertificateKeptValid = "ReplacedCertificateKeptValid";
    /// <summary>
    /// A replacement was issued (a reissue, or a request that replaces a certificate) but revoking
    /// the certificate it replaces then failed, so both are valid until someone revokes the earlier
    /// one by hand. The target is the certificate still valid; details name the replacement's
    /// serial, the request and the error.
    /// </summary>
    public const string ReplacedCertificateNotRevoked = "ReplacedCertificateNotRevoked";
    /// <summary>
    /// A request was refused because its public key is the key of a certificate revoked as
    /// compromised (key, CA or AA compromise), under any CA of the instance. Details name the path
    /// that refused it, the compromised certificate and its revocation reason, and the key's
    /// SHA-256 fingerprint; the requester is told none of them.
    /// </summary>
    public const string CompromisedKeyRefused = "CompromisedKeyRefused";
    /// <summary>
    /// A revocation flagged the live certificates renewed from the revoked one, directly or
    /// through other renewals, for review. Details name the revoked certificate, the reason, and
    /// the serials flagged. Nothing is revoked by it; each flag is a compliance finding of type
    /// <c>RenewedFromRevoked</c> on the renewed certificate.
    /// </summary>
    public const string CertificateRenewalsFlagged = "CertificateRenewalsFlagged";
    /// <summary>
    /// A bulk reissue was planned for a CA: a dry run that issued nothing. Details name the plan,
    /// the source and target CA, the filters and the options.
    /// </summary>
    public const string BulkReissuePlanned = "BulkReissuePlanned";
    /// <summary>
    /// An administrator started the run of a bulk reissue plan. Details name the plan, both CAs,
    /// the options and the plan's totals: what was approved to run.
    /// </summary>
    public const string BulkReissueStarted = "BulkReissueStarted";
    /// <summary>
    /// An administrator asked for a bulk reissue to be canceled, or discarded a plan that was
    /// never run. Details name the plan and the state it was in.
    /// </summary>
    public const string BulkReissueCancelRequested = "BulkReissueCancelRequested";
    /// <summary>
    /// The run of a bulk reissue ended: it reached every certificate of its plan, or was
    /// canceled. Details name the plan, who started it, the final state and the totals by
    /// outcome and by reason. Each certificate it reissued has its own
    /// <see cref="CertificateIssued"/> and <see cref="CertificateReissued"/> record.
    /// </summary>
    public const string BulkReissueFinished = "BulkReissueFinished";
    public const string CertificateExported = "CertificateExported";
    /// <summary>
    /// A serial was recorded as revoked for a CA with no certificate row behind it (a tombstone).
    /// Details name the serial, the reason, the administrator's note and until when the CRL lists it.
    /// </summary>
    public const string RevokedSerialRecorded = "RevokedSerialRecorded";
    /// <summary>
    /// A revocation the signer's journal holds and the database had lost (it had gone back in
    /// time) was made again by the node, without an administrator. Details name the CA, the
    /// serial, the date and reason as the journal has them, what was made (a certificate
    /// revoked, or a serial recorded with no certificate), and where the entry comes from: a
    /// CRL's number and its journal sequence, or the sequence of a revocation the node recorded.
    /// </summary>
    public const string RevocationMergedFromJournal = "RevocationMergedFromJournal";
    /// <summary>
    /// Many revocations the signer's journal holds and the database had lost were made again by
    /// the node in one save: the form the merge uses for a CA and pass that has more to make than
    /// its limit for records of their own (1,000). The target is the CA. Details name the CA, the
    /// batch's number in the pass and its count, and under <c>Revocations</c> each serial with
    /// its date, reason, what was made, the certificate where one was revoked, and its source.
    /// It is never mixed with <see cref="RevocationMergedFromJournal"/> in one pass.
    /// </summary>
    public const string RevocationsMergedFromJournalBatch = "RevocationsMergedFromJournalBatch";
    /// <summary>
    /// One pass of the merge made revocations again for a CA: how many, from which journaled
    /// CRL, and in which form they are audited (<c>AuditForm</c> "individual": a
    /// <see cref="RevocationMergedFromJournal"/> row for each; "batch": <c>BatchRecords</c>
    /// <see cref="RevocationsMergedFromJournalBatch"/> rows). One row for each CA and pass.
    /// </summary>
    public const string JournalRevocationMergeCompleted = "JournalRevocationMergeCompleted";
    /// <summary>
    /// A certificate the signer's journal holds and the database had lost was written back by
    /// the node, without an administrator: rebuilt from the journal's record and verified under
    /// the CA's key. The target is the new certificate row. Details name the CA, the serial, the
    /// record's sequence, whether the journal vouches for the record, what was taken from it
    /// (profile, request or order linked) and what was not, and whether a revocation was made
    /// part of the row. No escrowed private key is restored.
    /// </summary>
    public const string CertificateRestoredFromJournal = "CertificateRestoredFromJournal";
    /// <summary>
    /// Many certificates written back from the signer's journal in one save, once a pass has
    /// written more than its limit for records of their own (1,000). The target is the CA.
    /// Details carry each certificate's serial, row, sequence and what was linked.
    /// </summary>
    public const string CertificatesRestoredFromJournalBatch = "CertificatesRestoredFromJournalBatch";
    /// <summary>
    /// One pass of the comparison of a CA's certificates with the signer's journal wrote
    /// certificates back, or found records it could not use: how many were restored, the first
    /// and last journal sequence, those refused and why, the requests and orders left as they
    /// were, and the CA certificates passed over. One row for each CA and pass that had anything to say.
    /// </summary>
    public const string JournalCertificateMergeCompleted = "JournalCertificateMergeCompleted";
    /// <summary>
    /// An administrator revoked, in one act, every serial the signer reports missing from a
    /// CA's refused CRL that the CA holds no certificate for. Details name the CA, the count
    /// and the journaled CRL number the administrator confirmed, how many were recorded and
    /// refused, the note, and in which form the serials are audited beside it.
    /// </summary>
    public const string AllMissingSerialsRevoked = "AllMissingSerialsRevoked";
    /// <summary>
    /// Many serials were recorded as revoked with no certificate in one save, as part of an
    /// <see cref="AllMissingSerialsRevoked"/> act above the limit for records of their own.
    /// Details carry the serials under <c>Serials</c>, each with its reason.
    /// </summary>
    public const string RevokedSerialsRecordedBatch = "RevokedSerialsRecordedBatch";
    /// <summary>
    /// A certificate supplied from outside was verified under a CA's key and adopted as a
    /// certificate row with no known requester. Details name the serial and subject, the note,
    /// and whether it was adopted revoked (and whether that came from a tombstone).
    /// </summary>
    public const string CertificateAdopted = "CertificateAdopted";

    // Authentication
    public const string UserLogin = "UserLogin";
    public const string UserLoginFailed = "UserLoginFailed";
    /// <summary>A session was refreshed from a changed address or client, or without proof of its key, and was allowed.</summary>
    public const string SessionRefreshNotice = "SessionRefreshNotice";
    public const string UserCertLogin = "UserCertLogin";
    /// <summary>
    /// A sign-out. From <c>logout</c>, every session of the account ended (details:
    /// <c>allSessions</c> true and the refresh tokens revoked). From <c>session/end</c>, one
    /// browser's session ended (details: <c>allSessions</c> false, the <c>reason</c> the client
    /// gave, <c>presentedToken</c> as <c>live</c> or <c>rotated</c>, whether the session was bound
    /// to a key and what <c>proof</c> came, <c>boundSessionEndedWithoutItsProof</c>,
    /// <c>presentedAccessTokenRevoked</c> (true only when the access token sent with the request
    /// was stopped; others of the session run until they expire, at most 7 minutes), the refresh
    /// tokens revoked and the session family).
    /// </summary>
    public const string UserLogout = "UserLogout";
    /// <summary>
    /// Every session of an account was ended (security stamp rotated, refresh tokens revoked)
    /// because an mTLS sign-in credential of it was revoked, its certificate was revoked or put
    /// on hold, or a WebAuthn credential or the TOTP authenticator of it was removed. Details name
    /// the reason, the credential or certificate, and how many refresh tokens were revoked.
    /// </summary>
    public const string UserSessionsEnded = "UserSessionsEnded";
    /// <summary>
    /// A refresh token that had already been rotated was presented again (a replay, or the loser
    /// of a concurrent rotation that got no second chance): its family was revoked and every
    /// session of the account ended. Written as a failure, with the session family in the error
    /// message; also raised as the security alert <c>RefreshTokenReuse</c>. A token revoked by a
    /// logout or a credential change and presented again is not this: it stays <see cref="UserLoginFailed"/>,
    /// saying the session had already ended.
    /// </summary>
    public const string RefreshTokenReuse = "RefreshTokenReuse";

    // MFA
    public const string MfaTokenInvalid = "MfaTokenInvalid";
    public const string MfaTotpFailed = "MfaTotpFailed";
    public const string MfaTotpVerified = "MfaTotpVerified";
    public const string MfaWebAuthnFailed = "MfaWebAuthnFailed";
    public const string MfaWebAuthnVerified = "MfaWebAuthnVerified";
    public const string MfaMtlsVerified = "MfaMtlsVerified";
    public const string MfaTotpSetup = "MfaTotpSetup";
    public const string MfaTotpRemoved = "MfaTotpRemoved";
    // Dedicated removal action types mirroring MfaTotpRemoved for
    // WebAuthn and mTLS. Used by TotpController/WebAuthnController/MtlsController
    // removal endpoints so SIEM queries can filter on a stable enum string instead of
    // parsing DetailsJson.Action.
    public const string MfaWebAuthnRemoved = "MfaWebAuthnRemoved";
    public const string MfaMtlsRemoved = "MfaMtlsRemoved";
    // Emitted whenever a step-up MFA verification fails (TOTP code
    // wrong, WebAuthn assertion wrong, rate-limit lockout hit). Symmetric counterpart
    // of the MfaStepUpVerified success record so SIEM can alert on brute-force
    // attempts against high-value operations.
    public const string MfaStepUpFailed = "MfaStepUpFailed";
    public const string MfaStepUpVerified = "MfaStepUpVerified";

    // User management
    public const string UserCreated = "UserCreated";
    public const string UserDeleted = "UserDeleted";
    public const string UserUpdated = "UserUpdated";
    public const string UserRoleAdded = "UserRoleAdded";
    public const string UserRoleRemoved = "UserRoleRemoved";
    public const string UserPasswordChanged = "UserPasswordChanged";
    public const string UserPasswordReset = "UserPasswordReset";

    /// <summary>
    /// An <c>Inherit</c> account's password was accepted by the directory, so its password source
    /// became <c>Directory</c>: from then on only the directory checks its password. The actor is
    /// the account itself; details carry the old and new source and the sign-in path
    /// (<c>login</c> or the protocol, e.g. <c>EST</c>).
    /// </summary>
    public const string UserPasswordSourceLearned = "UserPasswordSourceLearned";

    /// <summary>
    /// An account's password source was set on the host with <c>--set-password-source</c>, outside
    /// the API. The actor is <c>host:break-glass</c>; details carry the old and new source, the host
    /// and the operating-system user.
    /// </summary>
    public const string UserPasswordSourceSetOnHost = "UserPasswordSourceSetOnHost";

    /// <summary>
    /// An account was claimed: a one-time claim token set its password through
    /// <c>POST /api/v1/auth/claim</c>, and the claim was used up. The actor is the account itself;
    /// details carry what issued the claim (<c>bootstrap</c> or <c>host:break-glass</c>) and when.
    /// A refused claim is recorded as <see cref="UserLoginFailed"/> with source <c>claim</c>.
    /// </summary>
    public const string UserAccountClaimed = "UserAccountClaimed";

    /// <summary>
    /// A claim token was issued for an account on the host with <c>--issue-claim-token</c>, outside
    /// the API, replacing any claim the account had. The actor is <c>host:break-glass</c>; details
    /// carry when the claim expires, whether it replaced one, the host and the operating-system user.
    /// Never the token.
    /// </summary>
    public const string UserClaimTokenIssuedOnHost = "UserClaimTokenIssuedOnHost";

    /// <summary>
    /// The headless bootstrap created the first administrator with no password and a one-time
    /// claim, because bootstrap.yaml gave <c>Administration.ClaimTokenSha256</c>. The actor is
    /// <c>bootstrap</c>; details carry the username, when the claim expires and the host. Never
    /// the token, which the bootstrap never sees, or its hash.
    /// </summary>
    public const string UserClaimTokenIssuedAtBootstrap = "UserClaimTokenIssuedAtBootstrap";

    /// <summary>
    /// An administrator changed an account's password source, directly or by executing a
    /// controlled-user ceremony. Details carry the old and new source (<c>Old</c>, <c>New</c>) and,
    /// for a ceremony, its id. A change to anything but <c>Directory</c> can bring the account's
    /// local password into use, so it counts as a password change by that administrator.
    /// </summary>
    public const string UserPasswordSourceChanged = "UserPasswordSourceChanged";

    // CSR operations
    public const string CsrSubmitted = "CsrSubmitted";
    public const string CsrApproved = "CsrApproved";
    public const string CsrRejected = "CsrRejected";
    /// <summary>
    /// A certificate issued from the console by the person who made its request: in one step,
    /// under a request profile that requires no approval, or later from the Requests page. Written
    /// in place of the console's <see cref="CertificateIssued"/> entry; issuance still writes its
    /// own, which every issuance path has and which names the requester. Details carry the request (<c>CsrId</c>), <c>SubjectDN</c>, <c>RequestProfileId</c>,
    /// <c>OneStep</c> and the approvals it had (<c>ApprovalCount</c>).
    /// </summary>
    public const string CsrIssuedByRequester = "CsrIssuedByRequester";
    /// <summary>A private key the CA held for a request left as PKCS#12 with its certificate, and was deleted.</summary>
    public const string HeldKeyDelivered = "HeldKeyDelivered";
    /// <summary>A held private key was deleted undelivered: the request ended or its certificate is no longer usable.</summary>
    public const string HeldKeyDiscarded = "HeldKeyDiscarded";

    // CRL operations
    public const string CrlGenerated = "CrlGenerated";

    // ACME protocol
    public const string AcmeAccountCreated = "AcmeAccountCreated";
    public const string AcmeAccountDeactivated = "AcmeAccountDeactivated";
    public const string AcmeAccountKeyChanged = "AcmeAccountKeyChanged";
    public const string AcmeOrderFinalized = "AcmeOrderFinalized";

    // SSH CA
    /// <summary>An SSH CA was created and its key committed to the signer, or the attempt failed.</summary>
    public const string SshCaKeyCreated = "SshCaKeyCreated";
    /// <summary>
    /// An SSH CA key that was a plaintext file on the node was imported into the signer; the
    /// details name the key, its fingerprint and the file. Written once per key.
    /// </summary>
    public const string SshCaKeyImported = "SshCaKeyImported";
    public const string SshCertIssued = "SshCertIssued";
    public const string SshCertRevoked = "SshCertRevoked";
    public const string SshCaKeyDisabled = "SshCaKeyDisabled";
    /// <summary>A login name was granted on an SSH CA key to a user or a group; the details name the key, the name and the target.</summary>
    public const string SshLoginNameGranted = "SshLoginNameGranted";
    /// <summary>A login name grant's limit, end or note was changed.</summary>
    public const string SshLoginNameGrantChanged = "SshLoginNameGrantChanged";
    /// <summary>A login name grant was removed, by an administrator or with its user or group.</summary>
    public const string SshLoginNameGrantRemoved = "SshLoginNameGrantRemoved";
    /// <summary>Whether everyone may log in as their own username was changed on an SSH CA key.</summary>
    public const string SshOwnUsernameChanged = "SshOwnUsernameChanged";
    /// <summary>The advisory review date of an SSH CA key was moved; the details name the key, the new date and the one before.</summary>
    public const string SshCaKeyReviewDateChanged = "SshCaKeyReviewDateChanged";

    /// <summary>
    /// A host started with its configured Web TLS certificate missing and serves a temporary
    /// self-signed one instead; the details name the path, the mode and the temporary
    /// certificate's SHA-256 fingerprint.
    /// </summary>
    public const string WebTlsTemporaryCertificateServed = "WebTlsTemporaryCertificateServed";

    // Scheduled jobs
    public const string TlsCertificateRenewed = "TlsCertificateRenewed";
    public const string CrlExported = "CrlExported";
    public const string AcmeCleanupCompleted = "AcmeCleanupCompleted";
    public const string ProtocolCleanupCompleted = "ProtocolCleanupCompleted";
    /// <summary>A periodic SSH login name sweep revoked at least one certificate; the details count them per reason.</summary>
    public const string SshLoginNameSweepCompleted = "SshLoginNameSweepCompleted";
    /// <summary>
    /// The expired-certificate count found certificates past their end that are not revoked; the
    /// details give the count. It revokes nothing. Rows recorded before 0.5.0 carry
    /// <see cref="RetiredExpiredCertificatesRevoked"/>; an audit search for either name finds both.
    /// </summary>
    public const string ExpiredCertificatesCounted = "ExpiredCertificatesCounted";
    /// <summary>
    /// Retired in 0.5.0: the name <see cref="ExpiredCertificatesCounted"/> had until then, though
    /// the job never revoked anything. Recorded rows keep it, because the action name is part of
    /// each record's hash. It is never written; it stays in <see cref="All"/> so older records can be
    /// filtered for, and <see cref="Synonyms"/> pairs it with the current name.
    /// </summary>
    public const string RetiredExpiredCertificatesRevoked = "ExpiredCertificatesRevoked";
    // Emitted by SchedulerService.RunJobAsync when a scheduled
    // job's outer catch fires. Distinct from the individual job's own audit event
    // (e.g. CrlExported) so SIEM can alert on "scheduler dispatch crashed" without
    // having to parse per-job reason strings.
    public const string SchedulerJobFailed = "SchedulerJobFailed";

    // Keystore operations
    /// <summary>Emitted when a keystore file is successfully loaded + signature-verified at startup or on demand.</summary>
    public const string KeystoreLoaded = "KeystoreLoaded";
    /// <summary>Emitted when entries are appended to an existing keystore (new CA, cross-sign, intermediate creation, etc.).</summary>
    public const string KeystoreAppended = "KeystoreAppended";
    /// <summary>Emitted when file-level or per-entry signature verification rejects a keystore — possible tamper, pin rewrite, or forged file.</summary>
    public const string KeystoreSignatureFailed = "KeystoreSignatureFailed";
    /// <summary>Emitted when the SPKI-pin MAC check fails — DB-side pin has been swapped or the secondary passphrase rotated without re-saving.</summary>
    public const string KeystorePinMacFailed = "KeystorePinMacFailed";
    /// <summary>Emitted when a keystore could not be decrypted at unlock: a wrong passphrase, or a damaged file, wrapped passphrase or passphrase file. Names the keystore and the kind of failure; never holds a passphrase or anything derived from one.</summary>
    public const string KeystoreUnlockFailed = "KeystoreUnlockFailed";

    // Configuration changes
    public const string ConfigUpdated = "ConfigUpdated";
    /// <summary>A settings change that was recorded and then not saved; names the revision of the <see cref="ConfigUpdated"/> record it cancels.</summary>
    public const string ConfigUpdateAborted = "ConfigUpdateAborted";
    public const string ApplicationRestarted = "ApplicationRestarted";

    // Integration API keys
    public const string ApiKeyCreated = "ApiKeyCreated";
    public const string ApiKeyRevoked = "ApiKeyRevoked";

    // Profile management
    public const string CertProfileCreated = "CertProfileCreated";
    public const string CertProfileUpdated = "CertProfileUpdated";
    public const string CertProfileDeleted = "CertProfileDeleted";
    public const string SigningProfileCreated = "SigningProfileCreated";
    public const string SigningProfileUpdated = "SigningProfileUpdated";
    public const string SigningProfileDeleted = "SigningProfileDeleted";

    // Feature flags
    public const string FeatureFlagUpdated = "FeatureFlagUpdated";

    // Security policy
    public const string PasswordPolicyUpdated = "PasswordPolicyUpdated";
    public const string SecurityPolicyUpdated = "SecurityPolicyUpdated";
    public const string LdapPublisherPolicyUpdated = "LdapPublisherPolicyUpdated";
    public const string RateLimitPolicyUpdated = "RateLimitPolicyUpdated";

    // CT logs
    public const string CtLogCreated = "CtLogCreated";
    public const string CtLogUpdated = "CtLogUpdated";
    public const string CtLogDeleted = "CtLogDeleted";

    // Enrollment tokens
    public const string EnrollmentTokenGenerated = "EnrollmentTokenGenerated";
    public const string EnrollmentTokenRevoked = "EnrollmentTokenRevoked";
    public const string QrEnrollmentCompleted = "QrEnrollmentCompleted";
    /// <summary>A token (QR or link) enrollment was refused before issuance.</summary>
    public const string QrEnrollmentRejected = "QrEnrollmentRejected";

    // Protocol configuration
    public const string ProtocolConfigUpdated = "ProtocolConfigUpdated";

    // CA management
    /// <summary>
    /// A CA's settings were changed: its name, label, default flag, service URLs, user quorum or
    /// infrastructure profiles. Until 0.5.0 it also recorded disabling and enabling a CA, which
    /// <see cref="CaDisabled"/> and <see cref="CaEnabled"/> record now.
    /// </summary>
    public const string CaUpdated = "CaUpdated";
    /// <summary>A CA was disabled. Details carry how many CAs beneath it stopped issuing with it (<c>CasBeneathStopIssuing</c>) and what stopped for client certificate sign-in.</summary>
    public const string CaDisabled = "CaDisabled";
    /// <summary>A CA was enabled. Details carry how many CAs beneath it issue again with it (<c>CasBeneathResumeIssuing</c>).</summary>
    public const string CaEnabled = "CaEnabled";
    public const string CaCreated = "CaCreated";
    /// <summary>A CA's certificate was renewed over the same key: a new serial and validity; the earlier certificate stays valid.</summary>
    public const string CaCertificateRenewed = "CaCertificateRenewed";
    /// <summary>A re-key of a CA was asked for: the new key was planned and, where the CA's scope requires one, a <c>RekeyCa</c> ceremony opened; or the request was refused.</summary>
    public const string CaRekeyRequested = "CaRekeyRequested";
    /// <summary>A CA's new key was generated, certified by its parent and committed: staged, signing nothing yet.</summary>
    public const string CaRekeyStaged = "CaRekeyStaged";
    /// <summary>A CA's staged key became its active key; the key it replaced signs revocation for what it issued and nothing new.</summary>
    public const string CaRekeyActivated = "CaRekeyActivated";
    /// <summary>A CA's re-key was abandoned before activation: the new key signs nothing and its certificate is revoked.</summary>
    public const string CaRekeyAborted = "CaRekeyAborted";
    /// <summary>A CA's re-key that stopped part way was completed from what the signer had already done.</summary>
    public const string CaRekeyReconciled = "CaRekeyReconciled";
    /// <summary>A link certificate of a re-keyed root was withdrawn: revoked and no longer served. Nothing else was revoked.</summary>
    public const string CaRekeyLinkWithdrawn = "CaRekeyLinkWithdrawn";
    /// <summary>Whether enrollment chains carry a re-keyed root's NewWithOld link was changed for one of its key generations.</summary>
    public const string CaRekeyLinkInChainsChanged = "CaRekeyLinkInChainsChanged";
    /// <summary>A retirement of a CA's earlier key was asked for: planned and, where the CA's scope requires one, a <c>RetireCaKey</c> ceremony opened; or the request was refused.</summary>
    public const string CaKeyRetirementRequested = "CaKeyRetirementRequested";
    /// <summary>A CA's earlier key was retired: its certificates still valid were revoked, its last CRL signed, and the key signs nothing ever again.</summary>
    public const string CaKeyRetired = "CaKeyRetired";
    /// <summary>A cross-certification between two roots was asked for: planned and, where either root's scope requires one, a <c>CrossCertifyCa</c> ceremony opened; or the request was refused.</summary>
    public const string CaCrossCertificationRequested = "CaCrossCertificationRequested";
    /// <summary>A cross-certificate was signed by one root over another root's key and recorded.</summary>
    public const string CaCrossCertificateIssued = "CaCrossCertificateIssued";
    /// <summary>A cross-certificate was withdrawn: revoked, listed on the issuing root's CRL and no longer served. Nothing else was revoked.</summary>
    public const string CaCrossCertificateWithdrawn = "CaCrossCertificateWithdrawn";
    /// <summary>Whether enrollment chains under a root carry one of its cross-certificates as the bridge to the issuing root was changed.</summary>
    public const string CaCrossCertificateInChainsChanged = "CaCrossCertificateInChainsChanged";
    // Placeholder constants for the future CA decommissioning
    // workflow. Adding them now means any later [HttpDelete] handler that forgets
    // the audit call has a compile-time candidate to reach for. CA removal is a
    // critical security event — it implies private key destruction, CRL freezing,
    // and trust chain breakage and must never land silently.
    public const string CaDeleted = "CaDeleted";
    public const string CaDecommissioned = "CaDecommissioned";
    public const string CaArchived = "CaArchived";

    // Keystore lifecycle events. Any code path that mutates the
    // keystore file (initial creation, runtime append, backup export) must emit
    // one of these so forensic responders can attribute "who touched the CA
    // private key store, and when." System-actor events (ActorUserId=null) are
    // still valuable — the calling process identity and call-site context is
    // captured in DetailsJson.
    public const string KeystoreInitialized = "KeystoreInitialized";
    public const string KeystoreUnlocked = "KeystoreUnlocked";
    public const string KeystoreKeyAdded = "KeystoreKeyAdded";
    public const string KeystoreKeyRemoved = "KeystoreKeyRemoved";
    public const string KeystoreKeyReplaced = "KeystoreKeyReplaced";
    public const string KeystoreBackupCreated = "KeystoreBackupCreated";
    public const string KeystoreBackfillRun = "KeystoreBackfillRun";
    /// <summary>
    /// A pass of the start-time re-wrap of stored end-entity keys looked at one row or more: the
    /// details carry how many were moved off RSA-OAEP, how many were already on the
    /// passphrase-derived wrap and marked, how many were left and for which reasons, and how
    /// many still await it. Counts and reasons only; nothing of a key.
    /// </summary>
    public const string StoredKeyRewrapRun = "StoredKeyRewrapRun";
    /// <summary>
    /// A pass of the start-time re-seal of the secrets kept behind the signer (secret settings,
    /// CMP shared secrets) looked at one secret or more: the details carry how many were sealed
    /// again under the keystore's secondary passphrase and the system key together, how many
    /// were left and for which reasons, and how many are still sealed under the system key
    /// alone. Counts and reasons only; nothing of a secret or an envelope.
    /// </summary>
    public const string SealedSecretResealRun = "SealedSecretResealRun";
    /// <summary>
    /// A step of <c>--role signer --rekey-identity</c> (prepare, promote or finish) ran on the
    /// signer: the details name the step and its outcome (done, already done, or refused and why)
    /// and the new pins it added or the old ones it removed. Pins only; nothing of a key or a password.
    /// </summary>
    public const string SignerIdentityRotated = "SignerIdentityRotated";

    // Trust anchors (cross-certification)
    public const string TrustAnchorImported = "TrustAnchorImported";
    public const string TrustAnchorDeleted = "TrustAnchorDeleted";
    public const string TrustAnchorToggled = "TrustAnchorToggled";

    // The instance's mode and the hub's local connection
    /// <summary>The instance's mode was set, by the hub or by an administrator; the record names who, the old and new mode, and the reason.</summary>
    public const string InstanceModeChanged = "InstanceModeChanged";
    /// <summary>An operation was refused because the instance's mode does not allow its class.</summary>
    public const string InstanceModeRefused = "InstanceModeRefused";
    /// <summary>A request on the hub's local connection was served. The actor is the hub; the operator name it claimed is in the details.</summary>
    public const string HubRequestServed = "HubRequestServed";
    /// <summary>A request on the hub's local connection was refused: a wrong or missing token, an operation outside the list, a version this instance does not speak, or a request that was not valid.</summary>
    public const string HubRequestRefused = "HubRequestRefused";
    /// <summary>The hash of the hub's affiliation token was set or replaced, over the local connection or on the host.</summary>
    public const string HubAffiliationTokenReplaced = "HubAffiliationTokenReplaced";

    // Software update from the console
    /// <summary>A signed software update package was uploaded, verified and staged.</summary>
    public const string UpdateStaged = "UpdateStaged";
    /// <summary>An uploaded software update package was refused; the details carry the reason code.</summary>
    public const string UpdateStagingRefused = "UpdateStagingRefused";
    /// <summary>The staged software update package was discarded.</summary>
    public const string UpdateDiscarded = "UpdateDiscarded";
    /// <summary>The host helper was asked to install the staged software update.</summary>
    public const string UpdateRequested = "UpdateRequested";
    /// <summary>The host helper reported that it installed a software update; recorded once, at the next start or status read.</summary>
    public const string UpdateApplied = "UpdateApplied";
    /// <summary>The host helper reported that it refused or failed to install a software update; recorded once.</summary>
    public const string UpdateFailed = "UpdateFailed";

    // Backup and restore
    public const string BackupCreated = "BackupCreated";
    public const string BackupRestored = "BackupRestored";
    public const string BackupListed = "BackupListed";
    /// <summary>An encrypted backup archive was downloaded from the console; the details give its name and size.</summary>
    public const string BackupDownloaded = "BackupDownloaded";
    /// <summary>A backup archive was uploaded into the backup directory from the console, or an upload was refused (success false, with the reason).</summary>
    public const string BackupUploaded = "BackupUploaded";
    /// <summary>An archive uploaded from the console was deleted from the backup directory, or a deletion was refused (success false, with the reason).</summary>
    public const string BackupUploadDeleted = "BackupUploadDeleted";
    /// <summary>Old backup archives were deleted from the backup directory at the hub's request; the details list them.</summary>
    public const string BackupsPruned = "BackupsPruned";
    /// <summary>A restore raised the CRL number counters so no number already published is reused (RFC 5280 §5.2.3).</summary>
    public const string CrlNumbersRaisedOnRestore = "CrlNumbersRaisedOnRestore";

    // Rollback continuity
    /// <summary>
    /// A start found the instance running from an earlier or copied state: its incarnation
    /// differs from the one the database last saw, or a CRL it published carries a higher number
    /// than the database knows. Details name the detector, the old and new tag, the newest record
    /// the database holds, and what was done (the CRL number floor; no journal was replayed).
    /// </summary>
    public const string InstanceIncarnationChanged = "InstanceIncarnationChanged";
    /// <summary>The machine stopped reporting an incarnation the database held one for; "none" was stored. Written once.</summary>
    public const string InstanceIncarnationSourceLost = "InstanceIncarnationSourceLost";
    /// <summary>An administrator acknowledged a continuity event with step-up, which ends its standing notice.</summary>
    public const string InstanceContinuityAcknowledged = "InstanceContinuityAcknowledged";

    // ACME EAB keys
    public const string AcmeEabKeyCreated = "AcmeEabKeyCreated";
    public const string AcmeEabKeyDeleted = "AcmeEabKeyDeleted";

    // Group management
    public const string GroupCreated = "GroupCreated";
    public const string GroupUpdated = "GroupUpdated";
    public const string GroupDeleted = "GroupDeleted";
    public const string GroupMemberAdded = "GroupMemberAdded";
    public const string GroupMemberRemoved = "GroupMemberRemoved";

    // cert-manager integration
    public const string CertManagerSignCompleted = "CertManagerSignCompleted";
    public const string CertManagerSignFailed = "CertManagerSignFailed";

    // Key ceremony workflow
    public const string KeyCeremonyInitiated = "KeyCeremonyInitiated";
    public const string KeyCeremonyApproved = "KeyCeremonyApproved";
    public const string KeyCeremonyRejected = "KeyCeremonyRejected";
    public const string KeyCeremonyExecuted = "KeyCeremonyExecuted";
    /// <summary>
    /// A pending ceremony was canceled by its initiator. Rows recorded before 0.4.6 carry
    /// <see cref="RetiredKeyCeremonyCancelled"/>; an audit search for either name finds both.
    /// </summary>
    public const string KeyCeremonyCanceled = "KeyCeremonyCanceled";
    /// <summary>
    /// Retired in 0.4.6: the name <see cref="KeyCeremonyCanceled"/> had until then. Recorded rows
    /// keep it, because the action name is part of each record's hash. It is never written, and
    /// <see cref="All"/> leaves it out; <see cref="Synonyms"/> still takes it.
    /// </summary>
    public const string RetiredKeyCeremonyCancelled = "KeyCeremonyCancelled";
    public const string KeyCeremonyExpired = "KeyCeremonyExpired";

    /// <summary>Retired in 0.4.0: recorded rows keep it. New events use <see cref="SpacePolicyChangeApplied"/>.</summary>
    public const string TenantPolicyChangeApplied = "TenantPolicyChangeApplied";

    /// <summary>
    /// Emitted when a <c>ControlledUserChange</c> ceremony executes and actually applies a
    /// controlled user's privilege change (promote/demote/delete). Distinct from
    /// <c>KeyCeremonyExecuted</c> so privilege-lifecycle changes have their own audit action.
    /// </summary>
    public const string ControlledUserChangeApplied = "ControlledUserChangeApplied";

    // Policy sync
    public const string PolicySyncExecuted = "PolicySyncExecuted";
    public const string PolicySyncImported = "PolicySyncImported";

    // Retired in 0.4.0: recorded rows keep them. New events use SpaceCreated, SpaceUpdated and SpaceDisabled.
    public const string TenantCreated = "TenantCreated";
    public const string TenantUpdated = "TenantUpdated";
    public const string TenantDisabled = "TenantDisabled";

    // IP Whitelist management
    public const string WhitelistCreated = "WhitelistCreated";
    public const string WhitelistUpdated = "WhitelistUpdated";
    public const string WhitelistDeleted = "WhitelistDeleted";

    // LDAP group sync
    public const string LdapMappingUpdated = "LdapMappingUpdated";
    public const string LdapSyncTriggered = "LdapSyncTriggered";

    // LDAP publisher management
    public const string LdapPublisherCreated = "LdapPublisherCreated";
    public const string LdapPublisherUpdated = "LdapPublisherUpdated";
    public const string LdapPublisherDeleted = "LdapPublisherDeleted";

    // OID catalog management
    public const string OidOptionCreated = "OidOptionCreated";
    public const string OidOptionDeleted = "OidOptionDeleted";

    // Certificate renewal
    public const string CertificateRenewalInitiated = "CertificateRenewalInitiated";

    // Expiry handling: retiring a certificate, dismissing its expiry warning, and undoing either
    public const string CertificateRetired = "CertificateRetired";
    public const string CertificateRetirementUndone = "CertificateRetirementUndone";
    public const string CertificateExpiryWarningDismissed = "CertificateExpiryWarningDismissed";
    public const string CertificateExpiryWarningRestored = "CertificateExpiryWarningRestored";

    // Quota management
    public const string QuotaUpdated = "QuotaUpdated";

    // Privileged access / system-admin bypass events. Emitted from the
    // authorization service when a system admin accesses a CA or space's rows without a
    // direct CA-scoped group membership.
    public const string SystemAdminElevatedAccess = "SystemAdminElevatedAccess";

    // Certificate permission management
    public const string CertPermissionViewGranted = "CertPermissionViewGranted";
    public const string CertPermissionManageGranted = "CertPermissionManageGranted";
    public const string CertPermissionDowngraded = "CertPermissionDowngraded";
    public const string CertPermissionRevoked = "CertPermissionRevoked";

    // SSH profile management
    public const string SshSigningProfileCreated = "SshSigningProfileCreated";
    public const string SshSigningProfileUpdated = "SshSigningProfileUpdated";
    public const string SshSigningProfileDeleted = "SshSigningProfileDeleted";
    public const string SshCertProfileCreated = "SshCertProfileCreated";
    public const string SshCertProfileUpdated = "SshCertProfileUpdated";
    public const string SshCertProfileDeleted = "SshCertProfileDeleted";
    public const string SshRequestProfileCreated = "SshRequestProfileCreated";
    public const string SshRequestProfileUpdated = "SshRequestProfileUpdated";
    public const string SshRequestProfileDeleted = "SshRequestProfileDeleted";

    // SSH template management
    public const string SshTemplateCreated = "SshTemplateCreated";
    public const string SshTemplateUpdated = "SshTemplateUpdated";
    public const string SshTemplateDeleted = "SshTemplateDeleted";

    // CRL schedule management
    public const string CrlScheduleCreated = "CrlScheduleCreated";
    public const string CrlScheduleUpdated = "CrlScheduleUpdated";
    public const string CrlScheduleDeleted = "CrlScheduleDeleted";
    public const string CrlScheduleStatusChanged = "CrlScheduleStatusChanged";

    // Scheduler admin operations
    public const string SchedulerJobUpdated = "SchedulerJobUpdated";
    public const string SchedulerJobManualRun = "SchedulerJobManualRun";
    public const string SchedulerScheduleUpdated = "SchedulerScheduleUpdated";
    public const string SchedulerScheduleDeleted = "SchedulerScheduleDeleted";
    public const string SchedulerScheduleManualRun = "SchedulerScheduleManualRun";
    public const string SchedulerConfigUpdated = "SchedulerConfigUpdated";

    // Compliance
    /// <summary>
    /// An operator cleared a compliance finding. The resolve endpoint was removed in 0.4.7, when
    /// accepting replaced it; kept because recorded audit rows name it.
    /// </summary>
    public const string ComplianceFindingResolved = "ComplianceFindingResolved";
    /// <summary>An operator accepted a compliance finding. Details carry the finding, the reason and the end date, if any.</summary>
    public const string ComplianceFindingAccepted = "ComplianceFindingAccepted";
    /// <summary>An operator undid the acceptance of a compliance finding. Details carry the finding and the acceptance it ended.</summary>
    public const string ComplianceFindingReopened = "ComplianceFindingReopened";

    // Access badges
    /// <summary>A session put a badge on, took one off, or switched badges. Details name both sides.</summary>
    public const string BadgeSwitched = "BadgeSwitched";
    public const string BadgeCreated = "BadgeCreated";
    public const string BadgeUpdated = "BadgeUpdated";
    public const string BadgeDeleted = "BadgeDeleted";

    // Kerberos realm bindings (Windows autoenrollment)
    /// <summary>A forest was bound to a space. Details name the realm, SPN and enrollment user; never a key.</summary>
    public const string KerberosRealmCreated = "KerberosRealmCreated";
    public const string KerberosRealmUpdated = "KerberosRealmUpdated";
    public const string KerberosRealmDisabled = "KerberosRealmDisabled";
    public const string KerberosRealmDeleted = "KerberosRealmDeleted";
    /// <summary>A key version was imported or derived. Details carry the version and types, never the key.</summary>
    public const string KerberosRealmKeyAdded = "KerberosRealmKeyAdded";
    public const string KerberosRealmKeyRetired = "KerberosRealmKeyRetired";

    // Tenant hostnames, retired in 0.4.0; kept because recorded audit rows name them
    /// <summary>A hostname was added to a tenant. Details name the host and the issuing CA.</summary>
    public const string TenantHostnameCreated = "TenantHostnameCreated";
    public const string TenantHostnameDeleted = "TenantHostnameDeleted";
    /// <summary>An endpoint certificate was issued or renewed for a tenant hostname. Details carry the serials.</summary>
    public const string TenantHostnameCertificateIssued = "TenantHostnameCertificateIssued";
    /// <summary>The node a tenant hostname is routed to by the ingress was set or cleared. Details carry the old and new upstream.</summary>
    public const string TenantHostnameUpstreamChanged = "TenantHostnameUpstreamChanged";

    // Service identities (permission-only accounts that cannot sign in)
    public const string ServiceIdentityCreated = "ServiceIdentityCreated";
    public const string ServiceIdentityUpdated = "ServiceIdentityUpdated";
    public const string ServiceIdentityGroupsChanged = "ServiceIdentityGroupsChanged";
    public const string ServiceIdentityDeleted = "ServiceIdentityDeleted";

    /// <summary>
    /// An approved <c>ControlledUserChange</c> ceremony was refused at execute because it would remove
    /// the last dominating user of its scope. The ceremony stays Approved and may be executed later.
    /// </summary>
    public const string ControlledUserChangeRefused = "ControlledUserChangeRefused";

    /// <summary>An <c>InstancePolicyChange</c> ceremony executed. Details carry the before/after values.</summary>
    public const string InstancePolicyChangeApplied = "InstancePolicyChangeApplied";

    /// <summary>
    /// Appended as the last record of a retired per-tenant audit chain (0.4.0 S3). Details name the
    /// reason, the migration, and the chain's final record id and hash before the seal.
    /// </summary>
    public const string AuditChainSealed = "AuditChainSealed";

    /// <summary>
    /// Appended to the instance chain when a retired chain is sealed. Details name the sealed
    /// chain and its final hash, anchoring the retired chain's tail in the live chain.
    /// </summary>
    public const string AuditChainSuccession = "AuditChainSuccession";

    /// <summary>
    /// An account was unlocked on the host with <c>--unlock-user</c>, outside the API. The actor is
    /// <c>host:break-glass</c>; details name the host and the operating-system user.
    /// </summary>
    public const string UserUnlockedOnHost = "UserUnlockedOnHost";

    /// <summary>A space was created. Details name it and whether a licence was recommended.</summary>
    public const string SpaceCreated = "SpaceCreated";

    /// <summary>A space's name, description, validity ceiling, ceremony policy or quorum changed.</summary>
    public const string SpaceUpdated = "SpaceUpdated";

    /// <summary>A space was disabled.</summary>
    public const string SpaceDisabled = "SpaceDisabled";

    /// <summary>
    /// A <c>SpacePolicyChange</c> ceremony executed and changed the space's ceremony policy.
    /// Details carry the before/after values.
    /// </summary>
    public const string SpacePolicyChangeApplied = "SpacePolicyChangeApplied";

    /// <summary>
    /// PQC Only mode was turned on for the instance or a space. Details name the scope, the new
    /// start ("since") and the reason codes of the impact preview the administrator acknowledged.
    /// </summary>
    public const string PqcOnlyTurnedOn = "PqcOnlyTurnedOn";

    /// <summary>
    /// An administrator who is not a system-super asked for PQC Only mode to be turned off: a
    /// <c>SpacePolicyChange</c> or <c>InstancePolicyChange</c> ceremony was opened. Details name the
    /// scope, the start being ended and the ceremony.
    /// </summary>
    public const string PqcOnlyTurnOffRequested = "PqcOnlyTurnOffRequested";

    /// <summary>
    /// PQC Only mode was turned off for the instance or a space, by a system-super directly or by an
    /// executed ceremony. Details name the scope, the start that ended and the ceremony, if any.
    /// </summary>
    public const string PqcOnlyTurnedOff = "PqcOnlyTurnedOff";

    private static readonly Dictionary<string, string> RetiredNames = new(StringComparer.Ordinal)
    {
        [SpaceCreated] = TenantCreated,
        [SpaceUpdated] = TenantUpdated,
        [SpaceDisabled] = TenantDisabled,
        [SpacePolicyChangeApplied] = TenantPolicyChangeApplied,
        [KeyCeremonyCanceled] = RetiredKeyCeremonyCancelled,
        [ExpiredCertificatesCounted] = RetiredExpiredCertificatesRevoked,
    };

    /// <summary>
    /// Retired names that differ from the current name of the same action in spelling only. A list
    /// of actions to choose from leaves them out, so the action is offered once.
    /// </summary>
    private static readonly HashSet<string> RespelledNames = new(StringComparer.Ordinal)
    {
        RetiredKeyCeremonyCancelled,
    };

    /// <summary>
    /// Every action name declared here, sorted, for a list to choose from. A retired name that
    /// only respells a current one (<see cref="RetiredKeyCeremonyCancelled"/>) is left out; the
    /// retired tenant names, which recorded rows carry, are listed.
    /// </summary>
    public static IReadOnlyList<string> All { get; } = typeof(AuditActionType)
        .GetFields(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static)
        .Where(f => f.IsLiteral && f.FieldType == typeof(string))
        .Select(f => (string)f.GetRawConstantValue()!)
        .Where(n => !RespelledNames.Contains(n))
        .Distinct(StringComparer.Ordinal)
        .OrderBy(n => n, StringComparer.Ordinal)
        .ToList();

    /// <summary>
    /// The action types an audit search for <paramref name="actionType"/> matches: the type itself,
    /// plus the retired name recorded rows carry for the same action, or the current name when
    /// <paramref name="actionType"/> is the retired one. That pairs each space event with the
    /// name it had before 0.4.0, <see cref="KeyCeremonyCanceled"/> with
    /// <see cref="RetiredKeyCeremonyCancelled"/>, and <see cref="ExpiredCertificatesCounted"/> with
    /// <see cref="RetiredExpiredCertificatesRevoked"/>.
    /// </summary>
    public static IReadOnlyList<string> Synonyms(string actionType)
    {
        if (RetiredNames.TryGetValue(actionType, out var retired))
            return [actionType, retired];
        foreach (var (current, old) in RetiredNames)
            if (old == actionType)
                return [actionType, current];
        return [actionType];
    }
}
