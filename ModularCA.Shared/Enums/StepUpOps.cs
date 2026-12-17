namespace ModularCA.Shared.Enums;

/// <summary>
/// Canonical, compile-time-safe constants for every step-up MFA
/// protected operation. Every call-site that invokes
/// <c>MfaStepUpController.ValidateStepUpTokenAsync</c> must pass one of these
/// constants instead of a raw string literal so the registry cannot drift from
/// reality and renames are caught at compile time.
/// <para>
/// The <see cref="All"/> set is the enforcement allow-list: it is consulted inside
/// <c>MfaStepUpController.IssueStepUpTokenAsync</c> so a client cannot request a
/// token for an arbitrary operation string.
/// </para>
/// <para>
/// Every operation needs an authenticator app or a security key. A client certificate satisfies
/// step-up for none of them.
/// </para>
/// </summary>
public static class StepUpOps
{
    // Certificate revocation
    /// <summary>Broadening a session's access badge: taking one off, or switching to one that keeps more.</summary>
    public const string SwitchBadge = "switch-badge";
    /// <summary>Creating, changing, keying or deleting a Kerberos realm binding for Windows autoenrollment.</summary>
    public const string ManageKerberosRealm = "manage-kerberos-realm";
    public const string RevokeCert = "revoke-cert";
    public const string HoldCert = "hold-cert";
    public const string UnholdCert = "unhold-cert";
    /// <summary>Recording a serial as revoked for a CA with no certificate row behind it (a tombstone).</summary>
    public const string RevokeSerial = "revoke-serial";
    /// <summary>
    /// Revoking, in one act, every serial the signer reports missing from a CA's refused CRL.
    /// Not the operation of revoking one serial or the ones selected: a token for those does
    /// not reach it.
    /// </summary>
    public const string RevokeAllMissingSerials = "revoke-all-missing-serials";
    /// <summary>Adopting a certificate supplied from outside as a row of the CA whose key signed it.</summary>
    public const string AdoptCertificate = "adopt-certificate";
    /// <summary>Acknowledging the standing notice that the instance runs from an earlier or copied state.</summary>
    public const string AcknowledgeContinuityEvent = "acknowledge-continuity-event";

    // User self-service revocation of an owned end-entity certificate
    public const string RevokeSelfCert = "revoke-self-cert";

    // Certificate reissuance
    public const string ReissueCert = "reissue-cert";
    /// <summary>
    /// Starting the run of a bulk reissue plan: every certificate the plan would reissue, under
    /// one token bound to the plan. Not the operation of reissuing one certificate: a token for
    /// that does not reach it.
    /// </summary>
    public const string BulkReissue = "bulk-reissue";

    // Certificate export
    public const string ExportCert = "export-cert";

    // Per-certificate ACL changes (grant/change/revoke a user's view/manage access on a cert)
    public const string UpdateCertAcl = "update-cert-acl";

    // User management
    public const string CreateUser = "create-user";
    public const string UpdateUser = "update-user";
    public const string DeleteUser = "delete-user";

    // Group membership
    public const string AddGroupMember = "add-group-member";
    public const string RemoveGroupMember = "remove-group-member";

    // Bulk user-group edit (add + remove groups for one user in a single step-up-gated batch; each
    // controlled change still spawns its own ceremony)
    public const string UpdateUserGroups = "update-user-groups";

    // Group lifecycle (CA-scoped authorization groups)
    public const string CreateGroup = "create-group";
    public const string DeleteGroup = "delete-group";
    public const string UpdateGroup = "update-group";

    // Direct user capability grants
    public const string GrantUserCapability = "grant-user-capability";
    public const string RevokeUserCapability = "revoke-user-capability";

    // Role catalog (named bundles of capabilities)
    public const string CreateRole = "create-role";
    public const string UpdateRole = "update-role";
    public const string DeleteRole = "delete-role";

    // Role assignments (binding a role to a user/group with optional scope)
    public const string AssignRole = "assign-role";
    public const string UnassignRole = "unassign-role";

    // Password & MFA resets
    public const string ResetPassword = "reset-password";
    public const string ResetMfa = "reset-mfa";
    public const string ChangePassword = "change-password";

    // Self-service email change (account detail page). Email is an identity/recovery field, so a
    // user changing their own email must re-verify with step-up MFA.
    public const string ChangeEmail = "change-email";

    // Backup & restore
    public const string CreateBackup = "create-backup";
    public const string RestoreBackup = "restore-backup";
    public const string SetBackupPassword = "set-backup-password";
    public const string ChangeBackupEncryptionMode = "change-backup-encryption-mode";
    /// <summary>Downloading an encrypted backup archive: it carries the whole instance, sealed under the backup key or password.</summary>
    public const string DownloadBackup = "download-backup";
    /// <summary>Uploading a backup archive into the backup directory, from which it can then be restored.</summary>
    public const string UploadBackup = "upload-backup";
    /// <summary>Deleting an archive uploaded from the console; the instance's own backups are never deleted this way.</summary>
    public const string DeleteBackupUpload = "delete-backup-upload";

    // CA management
    public const string CreateCa = "create-ca";
    public const string UpdateCa = "update-ca";
    public const string RevokeCa = "revoke-ca";

    /// <summary>
    /// Reissuing a CA's delegated OCSP responder or TSA certificate. Gated because it mints a new
    /// signing identity for the CA and repoints the CA at it — get it wrong and the CA's OCSP
    /// answers unauthorized for every request, which is exactly how this operation came to exist.
    /// </summary>
    public const string ReissueInfrastructureCerts = "reissue-infrastructure-certs";

    /// <summary>
    /// Renewing a CA's own certificate over the key it has: a new certificate that everything the
    /// CA issues from then on names as its issuer. Gated like creating the CA, and bound to the CA.
    /// </summary>
    public const string RenewCaCertificate = "renew-ca-certificate";

    /// <summary>
    /// Re-keying a CA: planning and staging a new key, activating it, abandoning it, or completing
    /// a re-key that stopped part way. Gated at least as strictly as renewing the CA's certificate,
    /// and bound to the CA.
    /// </summary>
    public const string RekeyCa = "rekey-ca";

    // Profile management
    public const string UpdateSigningProfile = "update-signing-profile";
    public const string DeleteSigningProfile = "delete-signing-profile";
    public const string UpdateCertProfile = "update-cert-profile";
    public const string DeleteCertProfile = "delete-cert-profile";
    public const string UpdateRequestProfile = "update-request-profile";
    public const string DeleteRequestProfile = "delete-request-profile";

    // Whitelist management
    public const string CreateWhitelist = "create-whitelist";
    public const string UpdateWhitelist = "update-whitelist";
    public const string DeleteWhitelist = "delete-whitelist";

    // Policy sync
    public const string PolicySync = "policy-sync";
    public const string PolicyImport = "policy-import";

    // Protocol / system config
    public const string UpdateProtocolConfig = "update-protocol-config";
    public const string UpdateConfig = "update-config";
    public const string Restart = "restart";

    // SSH CA management
    public const string CreateSshCa = "create-ssh-ca";
    public const string DisableSshCa = "disable-ssh-ca";

    // Key ceremony workflow
    public const string InitiateCeremony = "initiate-ceremony";
    public const string ApproveCeremony = "approve-ceremony";
    public const string RejectCeremony = "reject-ceremony";
    public const string CancelCeremony = "cancel-ceremony";
    public const string ExecuteCeremony = "execute-ceremony";
    public const string DisableCeremonyRequirement = "disable-ceremony-requirement";

    // Scheduler admin operations
    public const string UpdateSchedulerJob = "update-scheduler-job";
    public const string RunSchedulerJob = "run-scheduler-job";
    public const string UpdateSchedulerSchedule = "update-scheduler-schedule";
    public const string DeleteSchedulerSchedule = "delete-scheduler-schedule";
    public const string RunSchedulerSchedule = "run-scheduler-schedule";
    public const string UpdateSchedulerConfig = "update-scheduler-config";

    // CRL schedule administration (per-CA CRL generation configurations).
    // Distinct from the scheduler aggregator constants above: these gate the
    // existing AdminCrlScheduleController which manipulates CrlConfigurationEntity rows directly.
    public const string CreateCrlSchedule = "create-crl-schedule";
    public const string UpdateCrlSchedule = "update-crl-schedule";
    public const string DeleteCrlSchedule = "delete-crl-schedule";
    public const string ToggleCrlSchedule = "toggle-crl-schedule";

    // OID catalog administration. The catalog is global and decides what usages every CA in the
    // deployment may issue, so widening it is a system-wide change, not a per-CA one.
    public const string ManageOidCatalog = "manage-oid-catalog";

    // LDAP publisher administration (per-CA LDAP publishing configurations).
    public const string CreateLdapPublisher = "create-ldap-publisher";
    public const string UpdateLdapPublisher = "update-ldap-publisher";
    public const string DeleteLdapPublisher = "delete-ldap-publisher";

    // Bulk distribution-config operations (Distribution page): a single token authorizes a
    // batch of enable/disable/delete actions across several CRL schedules or LDAP publishers,
    // so operating on a multi-row selection prompts for step-up exactly once instead of per row.
    // BulkCrlSchedule is batch-scoped (no target) because a selection can span CAs; BulkLdapPublisher
    // is bound to the owning CA id because LDAP publishers are addressed under a single CA route.
    public const string BulkCrlSchedule = "bulk-crl-schedule";
    public const string BulkLdapPublisher = "bulk-ldap-publisher";

    // Certificate Transparency log catalog. CT log URL + public key are system-wide
    // artifacts — corrupting them silently breaks SCT embedding for every space,
    // so mutations require step-up MFA on top of the SystemOperator policy.
    public const string CreateCtLog = "create-ct-log";
    public const string UpdateCtLog = "update-ct-log";
    public const string DeleteCtLog = "delete-ct-log";

    // Certificate template catalog (bundles CA + signing profile + cert profile).
    // Global artifacts that affect every space's enrollment flow; mutations require
    // step-up MFA on top of the SystemOperator policy.
    public const string CreateCertificateTemplate = "create-certificate-template";
    public const string UpdateCertificateTemplate = "update-certificate-template";
    public const string DeleteCertificateTemplate = "delete-certificate-template";

    // Per-CA service URL configuration (CDP / AIA / OCSP base URL). Mutating these
    // can silently redirect revocation lookups and issuer fetches — a classic
    // certificate-poisoning vector — so writes require step-up MFA.
    public const string UpdateCaServiceUrl = "update-ca-service-url";
    public const string DeleteCaServiceUrl = "delete-ca-service-url";

    // Feature flag catalog. Flipping a flag can disable Syslog/EventLog/metrics
    // emission or other security gates without code review, so writes require
    // step-up MFA on top of the SystemOperator policy.
    public const string UpdateFeatureFlag = "update-feature-flag";

    /// <summary>
    /// Deleting an ACME External Account Binding key. The admin UI has always requested step-up
    /// for this, but the operation was missing here and the endpoint carried no attribute — so
    /// MfaStepUpController rejected the request with 400 invalid_step_up_operation and the key
    /// could not be deleted at all. An EAB key authorizes ACME account binding, so it gets the
    /// same protection as every other destructive admin action.
    /// </summary>
    public const string DeleteEabKey = "delete-eab-key";

    // SSH profile catalog (signing / cert / request profiles all bind to the same
    // SSH CA key catalog). Reused across all three profile types because they
    // converge on the same signing material.
    public const string CreateSshProfile = "create-ssh-profile";
    public const string UpdateSshProfile = "update-ssh-profile";
    public const string DeleteSshProfile = "delete-ssh-profile";

    // MFA enrollment (also allowed via mTLS)
    public const string TotpSetup = "totp-setup";
    public const string TotpVerifySetup = "totp-verify-setup";
    public const string TotpRemove = "totp-remove";
    public const string WebAuthnRegister = "webauthn-register";
    public const string WebAuthnDelete = "webauthn-delete";
    public const string MtlsEnroll = "mtls-enroll";
    public const string MtlsDelete = "mtls-delete";

    // Spaces
    public const string EnableSpace = "enable-space";
    public const string DisableSpace = "disable-space";

    // Combined space-settings save (detail page): a single token authorizes one atomic update of
    // a space's ceilings, per-CA issuance quotas, and space/CA user-approval quorums — so editing
    // several sensitive fields at once prompts for step-up exactly once.
    public const string UpdateSpaceSettings = "update-space-settings";

    /// <summary>
    /// Turning PQC Only mode on or off, for the instance (a token with no target) or for one space
    /// (a token bound to the space's id).
    /// </summary>
    public const string ChangePqcOnly = "change-pqc-only";

    // Gated in 0.4.0: mutations that had no step-up while their siblings did.
    /// <summary>Starting a new epoch of the audit hash chain.</summary>
    public const string RestartAuditChain = "restart-audit-chain";
    /// <summary>Importing, enabling, disabling or deleting a trust anchor.</summary>
    public const string ManageTrustAnchor = "manage-trust-anchor";
    /// <summary>Revoking an SSH certificate.</summary>
    public const string RevokeSshCert = "revoke-ssh-cert";
    /// <summary>Creating an enrollment token or a CMP shared secret.</summary>
    public const string CreateEnrollmentSecret = "create-enrollment-secret";
    /// <summary>Creating an ACME external account binding key.</summary>
    public const string CreateEabKey = "create-eab-key";
    /// <summary>Creating, changing or deleting another user's access badge.</summary>
    public const string ManageUserBadge = "manage-user-badge";
    /// <summary>Creating a space.</summary>
    public const string CreateSpace = "create-space";
    /// <summary>Creating a certificate profile.</summary>
    public const string CreateCertProfile = "create-cert-profile";
    /// <summary>Creating a request profile.</summary>
    public const string CreateRequestProfile = "create-request-profile";
    /// <summary>Creating a signing profile.</summary>
    public const string CreateSigningProfile = "create-signing-profile";
    /// <summary>Creating, changing or deleting an SSH certificate template.</summary>
    public const string ManageSshTemplate = "manage-ssh-template";
    /// <summary>Approving a certificate request.</summary>
    public const string ApproveRequest = "approve-request";
    /// <summary>Rejecting a certificate request.</summary>
    public const string RejectRequest = "reject-request";

    /// <summary>Creating an API key for an integration.</summary>
    public const string CreateApiKey = "create-api-key";
    /// <summary>Revoking an integration's API key.</summary>
    public const string RevokeApiKey = "revoke-api-key";
    /// <summary>Replacing the JWT secret with a newly generated one.</summary>
    public const string RotateJwtSecret = "rotate-jwt-secret";
    /// <summary>Setting the instance's mode by hand: full, restricted or DR mode.</summary>
    public const string SetInstanceMode = "set-instance-mode";

    /// <summary>Granting, changing or removing SSH login names on an SSH CA key, or switching its own-username rule.</summary>
    public const string ManageSshLoginNames = "manage-ssh-login-names";

    /// <summary>Signing an SSH certificate through the admin routes: a user certificate for a user or a service identity, or a host certificate.</summary>
    public const string SignSshCert = "sign-ssh-cert";

    /// <summary>Retiring a certificate, so nothing renews, reissues or re-enrolls from it.</summary>
    public const string RetireCert = "retire-cert";
    /// <summary>Undoing a certificate's retirement, so it can be renewed again.</summary>
    public const string UndoRetireCert = "undo-retire-cert";

    /// <summary>Uploading a signed software update package to stage it, or discarding the staged one.</summary>
    public const string StageUpdate = "stage-update";
    /// <summary>Asking the host helper to install the staged software update, which restarts the service.</summary>
    public const string ApplyUpdate = "apply-update";

    /// <summary>
    /// The canonical allow-list consulted by <c>IssueStepUpTokenAsync</c>. Any operation
    /// string not present here is rejected at issuance time with
    /// <c>invalid_step_up_operation</c>.
    /// </summary>
    public static readonly IReadOnlySet<string> All = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        SwitchBadge,
        ManageKerberosRealm,
        RevokeCert, HoldCert, UnholdCert,
        RevokeSerial, RevokeAllMissingSerials, AdoptCertificate, AcknowledgeContinuityEvent,
        RevokeSelfCert,
        ReissueCert, BulkReissue,
        ExportCert,
        UpdateCertAcl,
        CreateUser, UpdateUser, DeleteUser,
        AddGroupMember, RemoveGroupMember, UpdateUserGroups,
        CreateGroup, DeleteGroup, UpdateGroup,
        GrantUserCapability, RevokeUserCapability,
        CreateRole, UpdateRole, DeleteRole,
        AssignRole, UnassignRole,
        ResetPassword, ResetMfa, ChangePassword, ChangeEmail,
        CreateBackup, RestoreBackup, SetBackupPassword, ChangeBackupEncryptionMode, DownloadBackup, UploadBackup, DeleteBackupUpload,
        CreateCa, UpdateCa, RevokeCa, ReissueInfrastructureCerts, RenewCaCertificate, RekeyCa, CreateSshCa, DisableSshCa,
        UpdateSigningProfile, DeleteSigningProfile,
        UpdateCertProfile, DeleteCertProfile,
        UpdateRequestProfile, DeleteRequestProfile,
        CreateWhitelist, UpdateWhitelist, DeleteWhitelist,
        PolicySync, PolicyImport,
        UpdateProtocolConfig, UpdateConfig, Restart,
        InitiateCeremony, ApproveCeremony, RejectCeremony, CancelCeremony, ExecuteCeremony, DisableCeremonyRequirement,
        UpdateSchedulerJob, RunSchedulerJob,
        UpdateSchedulerSchedule, DeleteSchedulerSchedule, RunSchedulerSchedule,
        UpdateSchedulerConfig,
        CreateCrlSchedule, UpdateCrlSchedule, DeleteCrlSchedule, ToggleCrlSchedule,
        CreateLdapPublisher, UpdateLdapPublisher, DeleteLdapPublisher,
        ManageOidCatalog,
        BulkCrlSchedule, BulkLdapPublisher,
        CreateCtLog, UpdateCtLog, DeleteCtLog,
        CreateCertificateTemplate, UpdateCertificateTemplate, DeleteCertificateTemplate,
        UpdateCaServiceUrl, DeleteCaServiceUrl,
        UpdateFeatureFlag,
        DeleteEabKey,
        CreateApiKey, RevokeApiKey, RotateJwtSecret, SetInstanceMode,
        CreateSshProfile, UpdateSshProfile, DeleteSshProfile,
        TotpSetup, TotpVerifySetup, TotpRemove,
        WebAuthnRegister, WebAuthnDelete,
        MtlsEnroll, MtlsDelete,
        EnableSpace, DisableSpace, UpdateSpaceSettings, ChangePqcOnly,
        RestartAuditChain, ManageTrustAnchor, RevokeSshCert, CreateEnrollmentSecret, CreateEabKey, ManageUserBadge,
        CreateSpace, CreateCertProfile, CreateRequestProfile, CreateSigningProfile, ManageSshTemplate, ApproveRequest, RejectRequest,
        ManageSshLoginNames, SignSshCert,
        RetireCert, UndoRetireCert,
        StageUpdate, ApplyUpdate,
    };
}
