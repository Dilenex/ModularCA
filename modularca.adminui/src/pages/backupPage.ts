/**
 * The pure half of the Backup & Restore page: the status line, the names of the encryption
 * modes, the verification label of an archive, the check on a file chosen for upload, and the
 * page's fixed notices. No React, so the web tests cover it.
 */

export type VerificationState = 'passed' | 'failed' | 'unchecked';

/** What the archive list says of an archive's integrity check (BackupArchiveVerification on the server). */
export interface BackupVerification {
    state: VerificationState;
    checkedAtUtc: string | null;
    issues: string[] | null;
    /** `job`: the verification job; `upload`: the check when it was uploaded. */
    source: 'job' | 'upload' | null;
}

/** One row of GET /api/v1/admin/backup. */
export interface BackupEntry {
    fileName: string;
    sizeBytes: number;
    createdUtc: string;
    encrypted?: boolean;
    uploaded?: boolean;
    verification?: BackupVerification | null;
}

/** The BackupCreation row of GET /api/v1/admin/scheduler/jobs, as far as the page uses it. */
export interface BackupSchedule {
    enabled: boolean;
    nextRunUtc: string | null;
}

/** The server's mode values and the names the page shows for them. */
export const ENCRYPTION_MODE_NAMES: Record<string, string> = {
    RandomKey: 'Key file',
    StoredPassword: 'Password',
};

/** The visible name of an encryption mode; an unknown value is shown as it is. */
export function encryptionModeName(mode: string | null | undefined): string {
    if (!mode) return 'Unknown';
    return ENCRYPTION_MODE_NAMES[mode] ?? mode;
}

/** The newest archive this instance made itself; uploaded archives are not backups of this instance. */
export function latestBackup(entries: readonly BackupEntry[]): BackupEntry | null {
    let latest: BackupEntry | null = null;
    for (const entry of entries) {
        if (entry.uploaded) continue;
        if (!latest || Date.parse(entry.createdUtc) > Date.parse(latest.createdUtc)) latest = entry;
    }
    return latest;
}

export interface VerificationLabel {
    /** The badge text. */
    text: string;
    /** The badge's status color: green passed, red failed, grey not checked. */
    status: 'active' | 'revoked' | 'disabled';
    /** The longer explanation, for a tooltip or the status line. */
    detail: string;
}

/**
 * The Verified column's badge for an archive. The job checks an encrypted archive's header only;
 * it holds no key and decrypts nothing, and the label says so rather than claim more.
 */
export function verificationLabel(v: BackupVerification | null | undefined, formatDate: (iso: string | null) => string): VerificationLabel {
    if (!v || v.state === 'unchecked') {
        return { text: 'Not checked', status: 'disabled', detail: 'Not checked yet. The verification job checks the newest archives when the backup schedule runs.' };
    }
    const when = v.checkedAtUtc ? formatDate(v.checkedAtUtc) : 'an unknown time';
    if (v.state === 'failed') {
        const why = v.issues && v.issues.length > 0 ? ` ${v.issues.join('; ')}.` : '';
        return { text: 'Failed', status: 'revoked', detail: `Failed its check on ${when}.${why}` };
    }
    if (v.source === 'upload') {
        return { text: 'Passed', status: 'active', detail: `Header checked when it was uploaded, ${when}. Nothing was decrypted.` };
    }
    return { text: 'Passed', status: 'active', detail: `Header checked by the verification job on ${when}. Nothing was decrypted.` };
}

export interface StatusLine {
    last: string;
    /** The text of the one badge that says what the last backup's check found; no words repeat it. */
    verified: string | null;
    next: string;
}

/**
 * The status line at the top of the page: the last backup (when, size), what its check found, and
 * when the next scheduled backup runs. `schedule` is null when the scheduler could not be read.
 */
export function backupStatusLine(
    latest: BackupEntry | null,
    schedule: BackupSchedule | null,
    formatDate: (iso: string | null) => string,
    formatSize: (bytes: number) => string,
): StatusLine {
    const last = latest ? `Last backup ${formatDate(latest.createdUtc)}, ${formatSize(latest.sizeBytes)}` : 'No backup yet';
    let verified: string | null = null;
    if (latest) {
        const v = latest.verification;
        verified = !v || v.state === 'unchecked'
            ? 'Not checked yet'
            : v.state === 'failed'
                ? 'Check failed'
                : 'Header check passed';
    }
    const next = schedule === null
        ? 'Next scheduled backup: see Schedules'
        : !schedule.enabled
            ? 'Scheduled backups are off'
            : schedule.nextRunUtc
                ? `Next scheduled backup ${formatDate(schedule.nextRunUtc)}`
                : 'No next run is scheduled';
    return { last, verified, next };
}

/** The largest archive the console upload accepts (BackupArchiveFiles.MaxUploadBytes). */
export const MAX_UPLOAD_BYTES = 2 * 1024 * 1024 * 1024;

const UPLOAD_NAME = /^modularca-(?:backup|upload)-([A-Za-z0-9-]{1,120})\.enc$/;

/** The name the server keeps an upload under (BackupArchiveFiles.StoredNameForUpload), or null for a name it refuses. */
export function storedUploadName(name: string): string | null {
    const match = UPLOAD_NAME.exec(name);
    return match ? `modularca-upload-${match[1]}.enc` : null;
}

/**
 * Why a file chosen for upload would be refused, before it is sent; null when it would not.
 * `existing` are the archive names already listed: an upload never replaces one.
 */
export function uploadProblem(name: string, size: number, existing: readonly string[] = []): string | null {
    const stored = storedUploadName(name);
    if (!stored) {
        return 'The file must keep the name it was downloaded with, modularca-backup-<date>-<time>-<suffix>.enc: letters, digits and hyphens, ending in .enc.';
    }
    if (existing.includes(stored)) return `${stored} is already in the list, and an upload never replaces an archive.`;
    if (size > MAX_UPLOAD_BYTES) return 'The archive is larger than the 2 GiB the console accepts. Copy it onto the host and restore it from the command line.';
    if (size < 82) return 'The file is too small to be an encrypted backup archive.';
    return null;
}

/** Amber, near the top of the page: what a restore needs that no archive holds. */
export const RESTORE_NEEDS_NOTICE =
    'Keep the backup key file or password and the keystore passphrases off this host: every restore needs them, and no archive holds them. '
    + "Archives also leave out the database credentials and the web certificate's key.";

/** Red, above the restore controls. */
export const RESTORE_WARNING =
    "A restore replaces this instance's database, keystores and configuration with the archive's. "
    + 'While it runs this node answers nothing else; afterward it restarts by itself and everyone signs in again.';

/** Amber, in the command-line card: the service is stopped for a command-line restore only. */
export const CLI_RESTORE_NOTE =
    'Before a command-line restore, stop the service and start it again afterward; it is refused while a node or the signer service runs. '
    + 'A restore from this page pauses this node itself; stop any other nodes first.';
