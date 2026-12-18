/// <summary>
/// What each system job of the scheduler is called in the console and what it does. The keys are
/// the job names the server's SchedulerJobRegistry dispatches (ModularCA.Core/Services/
/// SchedulerJobRegistry.cs); logs and config.yaml use those names, so the page shows both.
/// </summary>

export interface SchedulerJobLink {
    to: string;
    label: string;
}

export interface SchedulerJobInfo {
    friendlyName: string;
    description: string;
    link?: SchedulerJobLink;
    /** What else stops when this job is disabled, for the confirmation. */
    disableNote?: string;
    /** The job this one runs after on their shared schedule, while that one is enabled. */
    follows?: string;
}

export const SCHEDULER_JOB_CATALOG: Readonly<Record<string, SchedulerJobInfo>> = {
    BackupCreation: {
        friendlyName: 'Backup creation',
        description: 'Writes a new backup archive to the backup directory and removes the oldest beyond the retention settings. Shares its cron expression with Backup verification, which runs after it.',
        link: { to: '/backup', label: 'Backup & Restore' },
        disableNote: 'No scheduled backup is written while it is off. Backup verification keeps running and alerts once the newest archive is too old; turn it off too if you keep no backups here.',
    },
    BackupVerification: {
        friendlyName: 'Backup verification',
        description: 'Checks that a recent backup exists and that the newest archive is a readable ZIP with a manifest, and raises an alert when one is missing, stale or damaged. Shares its cron expression with Backup creation and runs after it, whether the backup succeeded or not.',
        link: { to: '/backup', label: 'Backup & Restore' },
        disableNote: 'Backup creation keeps running, but nothing checks its archives or alerts when a backup is missing.',
        follows: 'BackupCreation',
    },
    AuditRetention: {
        friendlyName: 'Audit retention',
        description: 'Deletes audit entries older than their retention window, in batches, and can archive them to a gzip file first.',
    },
    AutoRenewal: {
        friendlyName: 'Certificate auto-renewal',
        description: 'Creates renewal requests for issued end-entity certificates (not CA certificates) that are within the renewal window of their expiry, and issues them at once when auto-approve is on and the profile needs no approval. A CA\'s OCSP responder, TSA or CMP signer is replaced through its CA instead, as its Services tab does. The console\'s own TLS certificate is renewed by Web TLS renewal.',
        link: { to: '/certificates/requests', label: 'Certificate requests' },
    },
    Compliance: {
        friendlyName: 'Compliance scan',
        description: 'Scans active certificates for weak keys, deprecated signature algorithms, overlong validity, missing names and similar findings, and closes the findings whose problem is gone, accepted ones included, and those of certificates no longer active.',
        link: { to: '/intel/compliance', label: 'Compliance' },
    },
    CertExpiryNotification: {
        friendlyName: 'Expiry notifications',
        description: 'Tells administrators by email and alert about certificates entering their expiry warning, once per step, and reminds them of SSH CA keys due for review.',
        link: { to: '/certificates/expiry', label: 'Expiry calendar' },
    },
    CertExpire: {
        friendlyName: 'Expired certificate count',
        description: 'Counts certificates past their end date that are not revoked and writes one audit entry with the count. It changes no certificate and revokes nothing.',
    },
    AcmeCleanup: {
        friendlyName: 'ACME cleanup',
        description: 'Expires stale ACME orders and authorizations, deletes expired nonces and settles challenges stuck in processing.',
        link: { to: '/acme', label: 'ACME' },
    },
    ProtocolCleanup: {
        friendlyName: 'Protocol cleanup',
        description: 'Removes enrollment requests a protocol left pending and unissued past the grace period, SCEP and CMP transactions past their lifetime, held request keys that can no longer be delivered, and retired Kerberos keys.',
    },
    SshLoginNameSweep: {
        friendlyName: 'SSH login name sweep',
        description: 'Revokes live SSH certificates whose user is no longer active, was deleted, renamed or may no longer request, or that carry a login name the user no longer holds. A backstop for the revocation made when the change is saved.',
    },
    LdapGroupSync: {
        friendlyName: 'LDAP group sync',
        description: 'Updates the CA group memberships of every active user who has signed in before from their LDAP groups. A user the directory cannot answer for is left unchanged.',
        link: { to: '/groups', label: 'Groups' },
    },
    TlsRenewal: {
        friendlyName: 'Web TLS renewal',
        description: 'Renews the TLS certificate the console and API are served with once it is inside its renewal window, while it is a certificate the instance issued itself. Issued certificates are renewed by Certificate auto-renewal.',
        link: { to: '/webtls', label: 'Web TLS Certificate' },
    },
};

/// <summary>
/// Jobs with no enabled switch on the server (their registry entry has no setEnabled): they always
/// run on their schedule, and the server answers 400 to a request to disable one.
/// </summary>
export const CONTINUOUS_JOBS: ReadonlySet<string> = new Set(['AcmeCleanup', 'ProtocolCleanup', 'SshLoginNameSweep', 'TlsRenewal']);

/// <summary>
/// The console's name, description and link for a job. A name the catalog does not know (a job
/// added on the server first) keeps its internal name and has no description.
/// </summary>
export function schedulerJobInfo(name: string): SchedulerJobInfo {
    return Object.prototype.hasOwnProperty.call(SCHEDULER_JOB_CATALOG, name)
        ? SCHEDULER_JOB_CATALOG[name]
        : { friendlyName: name, description: '' };
}

/// <summary>True when the job has a friendly name distinct from its internal name.</summary>
export function hasFriendlyName(name: string): boolean {
    return schedulerJobInfo(name).friendlyName !== name;
}

/// <summary>
/// What a job's schedule adds when it runs after another on their shared schedule, e.g.
/// "after Backup creation", while that one is enabled among `jobs`; null otherwise.
/// </summary>
export function followsNote(name: string, jobs: readonly { name: string; enabled: boolean }[]): string | null {
    const follows = schedulerJobInfo(name).follows;
    if (!follows || !jobs.some((j) => j.name === follows && j.enabled)) return null;
    return `after ${schedulerJobInfo(follows).friendlyName}`;
}
