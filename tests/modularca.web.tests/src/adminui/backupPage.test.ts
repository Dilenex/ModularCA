import { describe, expect, it } from 'vitest';
import {
    CLI_RESTORE_NOTE, ENCRYPTION_MODE_NAMES, MAX_UPLOAD_BYTES, RESTORE_NEEDS_NOTICE, RESTORE_WARNING, UPLOADS_NOT_PRUNED, archivesOnHostNotice,
    backupSettingsSummary, backupStatusLine, deleteUploadMessage, encryptionModeName, latestBackup, shortArchiveName, storedUploadName, uploadProblem, verificationLabel,
    type BackupEntry,
} from '@adminui/pages/backupPage';

/**
 * The pure half of the Backup & Restore page: the status line at the top, the names the
 * encryption modes are shown by, the Verified column, the check on a file chosen for upload, and
 * the length and wording of the page's notices.
 */

const words = (text: string) => text.trim().split(/\s+/).length;
const date = (iso: string | null) => (iso ? `<${iso}>` : '-');
const size = (bytes: number) => `${bytes} B`;

const backup = (fileName: string, createdUtc: string, extra: Partial<BackupEntry> = {}): BackupEntry =>
    ({ fileName, createdUtc, sizeBytes: 100, encrypted: true, ...extra });

describe('the encryption mode names', () => {
    it('shows Key file and Password for the server values, and an unknown value as it is', () => {
        expect(encryptionModeName('RandomKey')).toBe('Key file');
        expect(encryptionModeName('StoredPassword')).toBe('Password');
        expect(encryptionModeName('SomethingNew')).toBe('SomethingNew');
        expect(encryptionModeName(undefined)).toBe('Unknown');
        expect(Object.values(ENCRYPTION_MODE_NAMES)).not.toContain('RandomKey');
    });
});

describe('the latest backup', () => {
    it('is the newest archive this instance made, never an uploaded one', () => {
        const rows = [
            backup('modularca-backup-a.enc', '2026-12-01T02:00:00Z'),
            backup('modularca-upload-z.enc', '2026-12-15T09:00:00Z', { uploaded: true }),
            backup('modularca-backup-b.enc', '2026-12-02T02:00:00Z'),
        ];
        expect(latestBackup(rows)?.fileName).toBe('modularca-backup-b.enc');
        expect(latestBackup([rows[1]])).toBeNull();
        expect(latestBackup([])).toBeNull();
    });
});

describe('the status line', () => {
    const latest = backup('modularca-backup-b.enc', '2026-12-02T02:00:00Z', {
        sizeBytes: 2048, verification: { state: 'passed', checkedAtUtc: '2026-12-03T02:00:00Z', issues: null, source: 'job' },
    });

    it('gives the last backup, its check and the next scheduled run', () => {
        expect(backupStatusLine(latest, { enabled: true, nextRunUtc: '2026-12-16T02:00:00Z' }, date, size)).toEqual({
            last: 'Last backup <2026-12-02T02:00:00Z>, 2048 B',
            verified: 'Header OK',
            next: 'Next scheduled backup <2026-12-16T02:00:00Z>',
        });
    });

    it('says when the backup failed its check or has not been checked', () => {
        expect(backupStatusLine({ ...latest, verification: { state: 'failed', checkedAtUtc: null, issues: ['x'], source: 'job' } }, null, date, size).verified)
            .toBe('Check failed');
        expect(backupStatusLine({ ...latest, verification: null }, null, date, size).verified).toBe('Not checked');
    });

    it('does not invent a next run: off when scheduled backups are off, and a pointer to Schedules when unknown', () => {
        expect(backupStatusLine(latest, { enabled: false, nextRunUtc: '2026-12-16T02:00:00Z' }, date, size).next).toBe('Scheduled backups are off');
        expect(backupStatusLine(latest, null, date, size).next).toBe('Next scheduled backup: see Schedules');
        expect(backupStatusLine(latest, { enabled: true, nextRunUtc: null }, date, size).next).toBe('No next run is scheduled');
    });

    it('says there is no backup yet, with no verdict', () => {
        expect(backupStatusLine(null, null, date, size)).toMatchObject({ last: 'No backup yet', verified: null });
    });
});

describe('the Verified column', () => {
    it('is green for a pass, red with the reasons for a failure, grey when not checked', () => {
        const passed = verificationLabel({ state: 'passed', checkedAtUtc: '2026-12-03T02:00:00Z', issues: null, source: 'job' }, date);
        expect(passed).toMatchObject({ text: 'Header OK', status: 'active' });
        expect(passed.detail).toContain('<2026-12-03T02:00:00Z>');

        const failed = verificationLabel({ state: 'failed', checkedAtUtc: '2026-12-03T02:00:00Z', issues: ['Bad version', 'No ciphertext'], source: 'job' }, date);
        expect(failed).toMatchObject({ text: 'Check failed', status: 'revoked' });
        expect(failed.detail).toContain('Bad version; No ciphertext');

        expect(verificationLabel({ state: 'unchecked', checkedAtUtc: null, issues: null, source: null }, date)).toMatchObject({ text: 'Not checked', status: 'disabled' });
        expect(verificationLabel(undefined, date)).toMatchObject({ text: 'Not checked', status: 'disabled' });
    });

    it('never claims more than a header check, and names an upload check as one', () => {
        const job = verificationLabel({ state: 'passed', checkedAtUtc: '2026-12-03T02:00:00Z', issues: null, source: 'job' }, date);
        const upload = verificationLabel({ state: 'passed', checkedAtUtc: '2026-12-03T02:00:00Z', issues: null, source: 'upload' }, date);
        expect(job.detail).toMatch(/Header checked.*Nothing was decrypted/);
        expect(upload.detail).toMatch(/when it was uploaded/);
        expect([job.text, upload.text]).toEqual(['Header OK', 'Header OK']);
        expect(job.text).not.toMatch(/passed/i);
    });

    it('says the contents were read only for a plain archive, which the job opens', () => {
        const plain = verificationLabel({ state: 'passed', checkedAtUtc: '2026-12-03T02:00:00Z', issues: null, source: 'job' }, date, false);
        expect(plain.text).toBe('Contents OK');
    });

    it('uses the same words in the top line and in the table', () => {
        const v = { state: 'passed' as const, checkedAtUtc: '2026-12-03T02:00:00Z', issues: null, source: 'job' as const };
        const row = backup('modularca-backup-b.enc', '2026-12-02T02:00:00Z', { verification: v });
        expect(backupStatusLine(row, null, date, size).verified).toBe(verificationLabel(v, date).text);
    });
});

describe('an archive name in the list', () => {
    it('cuts the random part of a name the instance gave, keeping the date, the time and the extension', () => {
        const name = 'modularca-backup-20261201-020000-0123456789abcdef0123456789abcdef.enc';
        expect(shortArchiveName(name)).toBe('modularca-backup-20261201-020000-012345….enc');
        expect(shortArchiveName('modularca-upload-20261201-020000-0123456789abcdef0123456789abcdef.enc')).toBe('modularca-upload-20261201-020000-012345….enc');
    });

    it('keeps a short name whole and cuts any other long name before its extension', () => {
        expect(shortArchiveName('modularca-backup-20200101-000000.zip')).toBe('modularca-backup-20200101-000000.zip');
        const long = `modularca-upload-${'x'.repeat(80)}.enc`;
        const cut = shortArchiveName(long);
        expect(cut.length).toBe(48);
        expect(cut.endsWith('….enc')).toBe(true);
    });
});

describe('a file chosen for upload', () => {
    it('must keep the name of an encrypted archive', () => {
        expect(uploadProblem('modularca-backup-20261201-020000-0123abcd.enc', 1000)).toBeNull();
        expect(uploadProblem('modularca-upload-20261201-020000.enc', 1000)).toBeNull();
        for (const name of ['backup.enc', 'modularca-backup-20261201 (1).enc', 'modularca-backup-20261201.zip', 'pre-restore-20261201.enc']) {
            expect(uploadProblem(name, 1000)).toMatch(/name/);
        }
    });

    it('is kept under the upload prefix, and is refused when that name is already listed', () => {
        expect(storedUploadName('modularca-backup-20261201-020000-ab.enc')).toBe('modularca-upload-20261201-020000-ab.enc');
        expect(storedUploadName('modularca-upload-20261201-020000-ab.enc')).toBe('modularca-upload-20261201-020000-ab.enc');
        expect(storedUploadName('modularca-backup-x.zip')).toBeNull();
        expect(uploadProblem('modularca-backup-20261201-020000-ab.enc', 1000, ['modularca-upload-20261201-020000-ab.enc'])).toMatch(/never replaces/);
        expect(uploadProblem('modularca-backup-20261201-020000-ab.enc', 1000, ['modularca-backup-20261201-020000-ab.enc'])).toBeNull();
    });

    it('must be no larger than the cap and large enough to hold a header', () => {
        expect(uploadProblem('modularca-backup-x.enc', MAX_UPLOAD_BYTES + 1)).toMatch(/2 GiB/);
        expect(uploadProblem('modularca-backup-x.enc', MAX_UPLOAD_BYTES)).toBeNull();
        expect(uploadProblem('modularca-backup-x.enc', 10)).toMatch(/too small/);
    });
});

describe('the page notices', () => {
    it('keep a notice to 20-40 words and the restore warning to 40, without a WARNING label', () => {
        expect(words(RESTORE_NEEDS_NOTICE)).toBeGreaterThanOrEqual(20);
        expect(words(RESTORE_NEEDS_NOTICE)).toBeLessThanOrEqual(40);
        expect(words(CLI_RESTORE_NOTE)).toBeGreaterThanOrEqual(20);
        expect(words(CLI_RESTORE_NOTE)).toBeLessThanOrEqual(40);
        expect(words(RESTORE_WARNING)).toBeLessThanOrEqual(40);
        expect(RESTORE_WARNING).not.toMatch(/warning/i);
    });

    it('name the three things a restore depends on that no archive holds', () => {
        expect(RESTORE_NEEDS_NOTICE).toMatch(/backup key file or password/);
        expect(RESTORE_NEEDS_NOTICE).toMatch(/keystore passphrases/);
        expect(RESTORE_NEEDS_NOTICE).toMatch(/database credentials/);
        expect(RESTORE_NEEDS_NOTICE).toMatch(/web certificate's key/);
    });

    it('say the archives are only on this host and name the directory, in 20-40 words', () => {
        const text = archivesOnHostNotice('/opt/modularca/backups');
        expect(text).toContain('only on this host');
        expect(text).toContain('/opt/modularca/backups');
        expect(words(text)).toBeGreaterThanOrEqual(20);
        expect(words(text)).toBeLessThanOrEqual(40);
        expect(archivesOnHostNotice(null)).toContain('backup directory');
    });

    it('say uploads are not pruned, and name the file a deletion removes', () => {
        expect(UPLOADS_NOT_PRUNED).toMatch(/not pruned automatically/);
        expect(deleteUploadMessage('modularca-upload-x.enc')).toContain('modularca-upload-x.enc');
    });

    it('say the service is stopped for a command-line restore only', () => {
        expect(CLI_RESTORE_NOTE).toMatch(/command-line restore/);
        expect(CLI_RESTORE_NOTE).toMatch(/from this page/);
    });
});

describe('the Backup Settings card when closed', () => {
    it('says how many archives are kept and where', () => {
        expect(backupSettingsSummary({ retentionCount: 10, outputPath: 'backups' })).toBe('Keeps 10 archives · in backups');
        expect(backupSettingsSummary({ retentionCount: 1, outputPath: '/var/lib/modularca/backups' })).toBe('Keeps 1 archive · in /var/lib/modularca/backups');
        expect(backupSettingsSummary({ retentionCount: null, outputPath: ' ' })).toBe('Keeps 0 archives · in the default directory');
    });
});
