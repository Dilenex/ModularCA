import { actionMatches } from './auditActionNames';

/**
 * The audit Action filter's groups. The server lists action names without a category, so the
 * grouping lives here, following the sections of ModularCA.Shared/Enums/AuditActionType.cs. A
 * test reads that file and checks every declared name sits in exactly one group; a name the
 * server returns that no group lists falls into "Other".
 */
export interface ActionGroup {
    label: string;
    names: string[];
}

export const OTHER_GROUP = 'Other';

export const ACTION_GROUPS: readonly ActionGroup[] = [
    {
        label: 'Certificates',
        names: [
            'CertificateIssued', 'CertificateRevoked', 'CertificateHeld', 'CertificateUnheld', 'CertificateReissued', 'CertificateReissueAwaitingApproval', 'ReplacedCertificateKeptValid', 'ReplacedCertificateNotRevoked', 'CertificateExported',
            'CertificateAdopted', 'CertificateRenewalInitiated', 'CertificateRetired', 'CertificateRetirementUndone',
            'CertificateExpiryWarningDismissed', 'CertificateExpiryWarningRestored',
            'CompromisedKeyRefused', 'CertificateRenewalsFlagged',
            'BulkReissuePlanned', 'BulkReissueStarted', 'BulkReissueCancelRequested', 'BulkReissueFinished',
            'RevokedSerialRecorded', 'RevokedSerialsRecordedBatch', 'AllMissingSerialsRevoked',
            'RevocationMergedFromJournal', 'RevocationsMergedFromJournalBatch', 'JournalRevocationMergeCompleted',
            'CertificateRestoredFromJournal', 'CertificatesRestoredFromJournalBatch', 'JournalCertificateMergeCompleted',
            'CertPermissionViewGranted', 'CertPermissionManageGranted', 'CertPermissionDowngraded', 'CertPermissionRevoked',
            'CertManagerSignCompleted', 'CertManagerSignFailed',
        ],
    },
    {
        label: 'Requests and enrollment',
        names: [
            'CsrSubmitted', 'CsrApproved', 'CsrRejected', 'CsrIssuedByRequester', 'HeldKeyDelivered', 'HeldKeyDiscarded',
            'EnrollmentTokenGenerated', 'EnrollmentTokenRevoked', 'QrEnrollmentCompleted', 'QrEnrollmentRejected',
            'AcmeAccountCreated', 'AcmeAccountDeactivated', 'AcmeAccountKeyChanged', 'AcmeOrderFinalized',
            'AcmeEabKeyCreated', 'AcmeEabKeyDeleted', 'ProtocolConfigUpdated',
            'KerberosRealmCreated', 'KerberosRealmUpdated', 'KerberosRealmDisabled', 'KerberosRealmDeleted',
            'KerberosRealmKeyAdded', 'KerberosRealmKeyRetired',
        ],
    },
    {
        label: 'CRLs',
        names: ['CrlGenerated', 'CrlExported', 'CrlScheduleCreated', 'CrlScheduleUpdated', 'CrlScheduleDeleted', 'CrlScheduleStatusChanged'],
    },
    {
        label: 'Sign-in and access',
        names: [
            'UserLogin', 'UserLoginFailed', 'SessionRefreshNotice', 'UserCertLogin', 'UserLogout', 'UserSessionsEnded', 'RefreshTokenReuse',
            'SystemAdminElevatedAccess', 'BadgeSwitched', 'BadgeCreated', 'BadgeUpdated', 'BadgeDeleted',
        ],
    },
    {
        label: 'MFA and step-up',
        names: [
            'MfaTokenInvalid', 'MfaTotpFailed', 'MfaTotpVerified', 'MfaWebAuthnFailed', 'MfaWebAuthnVerified', 'MfaMtlsVerified',
            'MfaTotpSetup', 'MfaTotpRemoved', 'MfaWebAuthnRemoved', 'MfaMtlsRemoved', 'MfaStepUpFailed', 'MfaStepUpVerified',
        ],
    },
    {
        label: 'Users and groups',
        names: [
            'UserCreated', 'UserDeleted', 'UserUpdated', 'UserRoleAdded', 'UserRoleRemoved', 'UserPasswordChanged', 'UserPasswordReset',
            'UserPasswordSourceLearned', 'UserPasswordSourceSetOnHost', 'UserPasswordSourceChanged', 'UserAccountClaimed',
            'UserClaimTokenIssuedOnHost', 'UserClaimTokenIssuedAtBootstrap', 'UserUnlockedOnHost',
            'GroupCreated', 'GroupUpdated', 'GroupDeleted', 'GroupMemberAdded', 'GroupMemberRemoved',
            'ServiceIdentityCreated', 'ServiceIdentityUpdated', 'ServiceIdentityGroupsChanged', 'ServiceIdentityDeleted',
            'LdapMappingUpdated', 'LdapSyncTriggered',
        ],
    },
    {
        label: 'Key ceremonies',
        names: [
            'KeyCeremonyInitiated', 'KeyCeremonyApproved', 'KeyCeremonyRejected', 'KeyCeremonyExecuted', 'KeyCeremonyCanceled',
            'KeyCeremonyExpired', 'ControlledUserChangeApplied', 'ControlledUserChangeRefused', 'InstancePolicyChangeApplied',
            'SpacePolicyChangeApplied', 'TenantPolicyChangeApplied',
        ],
    },
    {
        label: 'CAs and trust anchors',
        names: [
            'CaCreated', 'CaUpdated', 'CaDisabled', 'CaEnabled', 'CaCertificateRenewed', 'CaRekeyRequested', 'CaRekeyStaged', 'CaRekeyActivated', 'CaRekeyAborted',
            'CaRekeyReconciled', 'CaRekeyLinkWithdrawn', 'CaRekeyLinkInChainsChanged', 'CaKeyRetirementRequested', 'CaKeyRetired',
            'CaCrossCertificationRequested', 'CaCrossCertificateIssued', 'CaCrossCertificateWithdrawn', 'CaCrossCertificateInChainsChanged',
            'CaDeleted', 'CaDecommissioned', 'CaArchived', 'TrustAnchorImported', 'TrustAnchorDeleted', 'TrustAnchorToggled',
        ],
    },
    {
        label: 'Keystore and keys',
        names: [
            'KeystoreLoaded', 'KeystoreAppended', 'KeystoreSignatureFailed', 'KeystorePinMacFailed', 'KeystoreUnlockFailed',
            'KeystoreInitialized', 'KeystoreUnlocked', 'KeystoreKeyAdded', 'KeystoreKeyRemoved', 'KeystoreKeyReplaced',
            'KeystoreBackupCreated', 'KeystoreBackfillRun', 'StoredKeyRewrapRun', 'SealedSecretResealRun', 'SignerIdentityRotated',
        ],
    },
    {
        label: 'Profiles',
        names: [
            'CertProfileCreated', 'CertProfileUpdated', 'CertProfileDeleted', 'SigningProfileCreated', 'SigningProfileUpdated',
            'SigningProfileDeleted', 'OidOptionCreated', 'OidOptionDeleted',
        ],
    },
    {
        label: 'SSH',
        names: [
            'SshCaKeyCreated', 'SshCaKeyImported', 'SshCertIssued', 'SshCertRevoked', 'SshCaKeyDisabled', 'SshCaKeyReviewDateChanged',
            'SshLoginNameGranted', 'SshLoginNameGrantChanged', 'SshLoginNameGrantRemoved', 'SshOwnUsernameChanged', 'SshLoginNameSweepCompleted',
            'SshSigningProfileCreated', 'SshSigningProfileUpdated', 'SshSigningProfileDeleted', 'SshCertProfileCreated',
            'SshCertProfileUpdated', 'SshCertProfileDeleted', 'SshRequestProfileCreated', 'SshRequestProfileUpdated',
            'SshRequestProfileDeleted', 'SshTemplateCreated', 'SshTemplateUpdated', 'SshTemplateDeleted',
        ],
    },
    {
        label: 'Settings and policy',
        names: [
            'ConfigUpdated', 'ConfigUpdateAborted', 'FeatureFlagUpdated', 'PasswordPolicyUpdated', 'SecurityPolicyUpdated',
            'RateLimitPolicyUpdated', 'LdapPublisherPolicyUpdated', 'LdapPublisherCreated', 'LdapPublisherUpdated', 'LdapPublisherDeleted',
            'CtLogCreated', 'CtLogUpdated', 'CtLogDeleted', 'WhitelistCreated', 'WhitelistUpdated', 'WhitelistDeleted',
            'ApiKeyCreated', 'ApiKeyRevoked', 'PolicySyncExecuted', 'PolicySyncImported', 'ComplianceFindingResolved',
            'ComplianceFindingAccepted', 'ComplianceFindingReopened', 'PqcOnlyTurnedOn', 'PqcOnlyTurnOffRequested', 'PqcOnlyTurnedOff',
        ],
    },
    {
        label: 'Spaces',
        names: [
            'SpaceCreated', 'SpaceUpdated', 'SpaceDisabled', 'QuotaUpdated', 'TenantCreated', 'TenantUpdated', 'TenantDisabled',
            'TenantHostnameCreated', 'TenantHostnameDeleted', 'TenantHostnameCertificateIssued', 'TenantHostnameUpstreamChanged',
        ],
    },
    {
        label: 'Scheduler',
        names: [
            'AcmeCleanupCompleted', 'ProtocolCleanupCompleted', 'ExpiredCertificatesCounted', 'ExpiredCertificatesRevoked', 'TlsCertificateRenewed', 'SchedulerJobFailed',
            'SchedulerJobUpdated', 'SchedulerJobManualRun', 'SchedulerScheduleUpdated', 'SchedulerScheduleDeleted',
            'SchedulerScheduleManualRun', 'SchedulerConfigUpdated',
        ],
    },
    {
        label: 'Instance, backup and updates',
        names: [
            'ApplicationRestarted', 'InstanceModeChanged', 'InstanceModeRefused', 'HubRequestServed', 'HubRequestRefused',
            'HubAffiliationTokenReplaced', 'UpdateStaged', 'UpdateStagingRefused', 'UpdateDiscarded', 'UpdateRequested', 'UpdateApplied',
            'UpdateFailed', 'BackupCreated', 'BackupRestored', 'BackupListed', 'BackupDownloaded', 'BackupUploaded', 'BackupUploadDeleted', 'BackupsPruned',
            'CrlNumbersRaisedOnRestore',
            'InstanceIncarnationChanged', 'InstanceIncarnationSourceLost', 'InstanceContinuityAcknowledged',
            'WebTlsTemporaryCertificateServed',
        ],
    },
    {
        label: 'Audit trail',
        // AuditChainRestarted and AuditChainPruned are written by the hash chain service and are not in the server's list.
        names: ['AuditChainSealed', 'AuditChainSuccession', 'AuditChainRestarted', 'AuditChainPruned'],
    },
];

/** The group each known name belongs to. */
const GROUP_OF: ReadonlyMap<string, string> = new Map(ACTION_GROUPS.flatMap((g) => g.names.map((n) => [n, g.label] as const)));

/** The group `name` is listed under, or "Other" for a name no group lists. */
export function actionGroupOf(name: string): string {
    return GROUP_OF.get(name) ?? OTHER_GROUP;
}

/**
 * `names` (as the server lists them) in their groups, in the order of {@link ACTION_GROUPS},
 * each group's names sorted; names no group lists come last, under "Other". Empty groups are left out.
 */
export function groupActionNames(names: readonly string[]): ActionGroup[] {
    const byGroup = new Map<string, string[]>();
    for (const name of new Set(names)) {
        const label = actionGroupOf(name);
        const list = byGroup.get(label) ?? [];
        list.push(name);
        byGroup.set(label, list);
    }
    const order = [...ACTION_GROUPS.map((g) => g.label), OTHER_GROUP];
    return order.filter((l) => byGroup.has(l)).map((label) => ({ label, names: byGroup.get(label)!.sort() }));
}

/**
 * The groups narrowed to the names whose code name or plain name contains `text` (any case); a
 * group whose label contains the text keeps all its names. An empty text keeps everything.
 */
export function filterActionGroups(groups: readonly ActionGroup[], text: string): ActionGroup[] {
    const q = text.trim().toLowerCase();
    if (!q) return groups.map((g) => ({ label: g.label, names: [...g.names] }));
    return groups
        .map((g) => ({ label: g.label, names: g.label.toLowerCase().includes(q) ? [...g.names] : g.names.filter((n) => actionMatches(n, q)) }))
        .filter((g) => g.names.length > 0);
}
