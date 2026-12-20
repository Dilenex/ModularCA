import React, { useState, useEffect, useCallback, useRef } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { FieldHint } from '@shared/components/forms';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { copyText } from '@shared/clipboard';
import { errorNotice } from '@shared-auth/api/notices';
import { api, apiGet, apiBlobWithMfa, apiPostWithMfa, apiLogout, API_BASE } from '../api/client';
import { isApiError } from '@shared-auth/api/problem';
import { restoreGateToasts } from '@shared-auth/api/restoreGate';
import {
    KEYS_SET_ASIDE_WARNING, RESTORE_POLL_MS, classifyHealth, followNotices, manifestSummary, onHealth, onRestoreAnswer, quietsOtherNotices,
    restoreRefusal, shouldPoll, startFollow, type RestoreAnswer, type RestoreFollowState, type RestorePreview,
} from './restoreFollow';
import {
    CLI_RESTORE_NOTE, RESTORE_NEEDS_HELP, RESTORE_WARNING, UPLOADS_NOT_PRUNED, archivesOnHostNotice, backupStatusLine, deleteUploadMessage,
    encryptionModeName, isEncryptedArchive, latestBackup, shortArchiveName, uploadProblem, verificationLabel, type BackupEntry, type BackupSchedule,
} from './backupPage';
import { listDate } from './listDisplay';
import { actionButton, actionButtonDanger } from '@shared/components/actionButtons';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { useStepUp } from '../components/StepUpMfaContext';
import { StepUpOps } from '@shared/generated';
import ConfirmModal from '../components/ConfirmModal';
import { BackupSettingsCard } from '../components/BackupSettingsCard';
import { BACKUP_COLUMN_SIZES, backupCards } from './backupLayout';
import { CardLayout } from '@shared/components/CardLayout';

const formatDate = (d: string | null) => listDate(d);

function formatSize(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function saveBlob(blob: Blob, filename: string) {
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
}

const secondaryButton = actionButton;

/* ─── Status Line ─── */
const BackupStatusSection: React.FC<{ backups: BackupEntry[]; loading: boolean }> = ({ backups, loading }) => {
    const [schedule, setSchedule] = useState<BackupSchedule | null>(null);
    // Where the archives are kept, from the DR status; the notice still says "this host" without it.
    const [directory, setDirectory] = useState<string | null>(null);

    useEffect(() => {
        apiGet<{ name: string; enabled: boolean; nextRunUtc: string | null }[]>('/api/v1/admin/scheduler/jobs', { toast: false })
            .then((jobs) => {
                const job = Array.isArray(jobs) ? jobs.find((j) => j.name === 'BackupCreation') : undefined;
                setSchedule(job ? { enabled: job.enabled, nextRunUtc: job.nextRunUtc } : null);
            })
            .catch(() => setSchedule(null));
        apiGet<{ backupDirectory?: string | null }>('/api/v1/admin/backup/dr-status', { toast: false })
            .then((status) => setDirectory(status?.backupDirectory ?? null))
            .catch(() => setDirectory(null));
    }, []);

    const latest = latestBackup(backups);
    const line = backupStatusLine(latest, schedule, formatDate, formatSize);
    const label = latest ? verificationLabel(latest.verification, formatDate, isEncryptedArchive(latest.fileName, latest.encrypted)) : null;

    return (
        <div className="space-y-3">
            <div className="bg-raised border border-line rounded-lg px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-sm text-ink" aria-live="polite">
                {loading ? (
                    <span className="text-ink-muted">Loading...</span>
                ) : (
                    <>
                        <span>{line.last}</span>
                        {label && line.verified && <span title={label.detail}><StatusBadge status={label.status} label={line.verified} /></span>}
                        <span className="text-ink-faint" aria-hidden="true">·</span>
                        <span>{line.next}</span>
                        <Link to="/schedules" className="text-accent hover:text-accent-hover underline">Schedules</Link>
                    </>
                )}
            </div>
            <InlineNotice notice={{ severity: 'warning', detail: archivesOnHostNotice(directory) }} />
        </div>
    );
};

/* ─── Backup History Section ─── */
const FileNameCell: React.FC<{ entry: BackupEntry }> = ({ entry }) => {
    const [copied, setCopied] = useState(false);
    const copy = async () => {
        if (await copyText(entry.fileName)) {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
        }
    };
    return (
        <div className="flex items-center gap-2 min-w-0">
            <span className="data-mono text-ink truncate whitespace-nowrap min-w-0" title={entry.fileName}>{shortArchiveName(entry.fileName)}</span>
            {entry.uploaded && <Tag label="Uploaded" />}
            <button type="button" onClick={copy} aria-label={`Copy ${entry.fileName}`}
                className="shrink-0 px-1.5 py-0.5 text-[11px] rounded border border-line bg-raised text-ink-muted hover:bg-hover hover:text-ink transition-colors">
                {copied ? 'Copied' : 'Copy'}
            </button>
        </div>
    );
};

const BackupHistorySection: React.FC<{
    backups: BackupEntry[];
    loading: boolean;
    error: NoticeInput | null;
    onRefresh: () => void;
    onRestore: (fileName: string) => void;
    onDeleted: (fileName: string) => void;
}> = ({ backups, loading, error, onRefresh, onRestore, onDeleted }) => {
    const { requireStepUp } = useStepUp();
    const [downloading, setDownloading] = useState<string | null>(null);
    const [downloadError, setDownloadError] = useState<NoticeInput | null>(null);
    // The uploaded archive whose deletion is being confirmed, and the outcome of the last deletion.
    const [confirmDelete, setConfirmDelete] = useState<string | null>(null);
    const [deleting, setDeleting] = useState(false);
    const [deleteNotice, setDeleteNotice] = useState<NoticeInput | null>(null);

    const deleteUpload = async () => {
        const fileName = confirmDelete;
        if (!fileName) return;
        setDeleting(true);
        setDeleteNotice(null);
        try {
            await apiPostWithMfa('/api/v1/admin/backup/delete-upload', { fileName }, requireStepUp, StepUpOps.DeleteBackupUpload);
            setDeleteNotice({ severity: 'success', detail: `Deleted ${fileName}.` });
            onDeleted(fileName);
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setDeleteNotice(errorNotice(err, 'The archive could not be deleted.'));
        } finally {
            setDeleting(false);
            setConfirmDelete(null);
        }
    };

    const download = async (fileName: string) => {
        setDownloading(fileName);
        setDownloadError(null);
        try {
            const resp = await apiBlobWithMfa(
                '/api/v1/admin/backup/download',
                { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ fileName }) },
                requireStepUp,
                StepUpOps.DownloadBackup,
            );
            saveBlob(await resp.blob(), fileName);
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setDownloadError(errorNotice(err, 'The download failed.'));
        } finally {
            setDownloading(null);
        }
    };

    const columns: DataTableColumn<BackupEntry>[] = [
        { key: 'created', header: 'Created', ...BACKUP_COLUMN_SIZES.created, sortable: true, card: 'fact', sortValue: (b) => (b.createdUtc ? new Date(b.createdUtc) : null), exportValue: (b) => formatDate(b.createdUtc), render: (b) => <span className="text-xs text-ink-muted whitespace-nowrap">{formatDate(b.createdUtc)}</span> },
        { key: 'fileName', header: 'Filename', ...BACKUP_COLUMN_SIZES.fileName, truncate: false, sortable: true, card: 'title', exportValue: (b) => b.fileName, render: (b) => <FileNameCell entry={b} /> },
        { key: 'size', header: 'Size', ...BACKUP_COLUMN_SIZES.size, align: 'right', sortable: true, sortValue: (b) => b.sizeBytes ?? null, exportValue: (b) => b.sizeBytes ?? '', render: (b) => <span className="text-xs text-ink-muted tabular-nums">{formatSize(b.sizeBytes)}</span> },
        {
            key: 'verified', header: 'Verified', ...BACKUP_COLUMN_SIZES.verified, truncate: false, sortable: true, card: 'status',
            headerTitle: 'What the last integrity check found. For an encrypted archive it checks the header only; nothing is decrypted.',
            sortValue: (b) => b.verification?.state ?? 'unchecked',
            exportValue: (b) => verificationLabel(b.verification, formatDate, isEncryptedArchive(b.fileName, b.encrypted)).detail,
            render: (b) => {
                const label = verificationLabel(b.verification, formatDate, isEncryptedArchive(b.fileName, b.encrypted));
                return <span title={label.detail}><StatusBadge status={label.status} label={label.text} /></span>;
            },
        },
        {
            key: 'actions', header: '', ...BACKUP_COLUMN_SIZES.actions, align: 'right', truncate: false, hideable: false, resizable: false, exportValue: () => '',
            render: (b) => (
                <div className="flex justify-end gap-1.5">
                    <button type="button" onClick={() => download(b.fileName)} disabled={downloading !== null || !b.fileName.endsWith('.enc')}
                        title={b.fileName.endsWith('.enc') ? 'Download the encrypted archive (step-up MFA)' : 'A plain archive is not downloaded from the console'}
                        className={secondaryButton}>
                        {downloading === b.fileName ? 'Downloading...' : 'Download'}
                    </button>
                    <button type="button" onClick={() => onRestore(b.fileName)} className={secondaryButton}>Restore...</button>
                    {b.uploaded && (
                        <button type="button" onClick={() => { setDeleteNotice(null); setConfirmDelete(b.fileName); }} disabled={deleting}
                            title="Delete this uploaded archive from the backup directory (step-up MFA)" className={actionButtonDanger}>
                            Delete...
                        </button>
                    )}
                </div>
            ),
        },
    ];

    return (
        <div className="space-y-2">
            {downloadError && <InlineNotice notice={downloadError} className="max-w-3xl" onDismiss={() => setDownloadError(null)} />}
            {deleteNotice && <InlineNotice notice={deleteNotice} className="max-w-3xl" onDismiss={() => setDeleteNotice(null)} />}

            <DataTable<BackupEntry>
                width="full"
                tableId="backups"
                title="Backup History"
                rows={backups}
                rowKey={(b) => b.fileName}
                loading={loading}
                error={error}
                onRefresh={onRefresh}
                empty="No backups found. Create one to get started."
                sort={{ key: 'created', dir: 'desc' }}
                columns={columns}
            />
            {!loading && !error && backups.some((b) => b.uploaded) && <FieldHint>{UPLOADS_NOT_PRUNED}</FieldHint>}

            <ConfirmModal
                isOpen={confirmDelete !== null}
                title="Delete the uploaded archive?"
                message={<p className="break-all">{confirmDelete ? deleteUploadMessage(confirmDelete) : ''}</p>}
                confirmLabel="Delete"
                loading={deleting}
                onConfirm={deleteUpload}
                onCancel={() => setConfirmDelete(null)}
            />
        </div>
    );
};

/* ─── Create Backup Section ─── */
const CreateBackupSection: React.FC<{ onBackupCreated: () => void }> = ({ onBackupCreated }) => {
    const { requireStepUp } = useStepUp();
    const [creating, setCreating] = useState(false);
    const [status, setStatus] = useState<NoticeInput | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);

    const handleCreateBackup = async () => {
        setCreating(true);
        setStatus({ severity: 'info', detail: 'Creating the backup. This may take a moment.' });
        setError(null);
        try {
            const result = await apiPostWithMfa<any>(
                '/api/v1/admin/backup',
                {},
                requireStepUp,
                StepUpOps.CreateBackup,
            );
            setStatus({ severity: 'success', detail: `Backup created: ${result.fileName}` });
            onBackupCreated();
        } catch (err: any) {
            if (err.message === 'Step-up MFA cancelled') {
                setStatus(null);
                setCreating(false);
                return;
            }
            setError(errorNotice(err, 'The request failed.'));
            setStatus(null);
        } finally {
            setCreating(false);
        }
    };

    return (
        <div className="bg-raised border border-line rounded-lg p-6 space-y-4">
            <div className="flex items-center justify-between">
                <h3 className="text-ink font-semibold">Create Backup</h3>
                <button
                    onClick={handleCreateBackup}
                    disabled={creating}
                    className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                >
                    {creating ? 'Creating...' : 'Create Backup Now'}
                </button>
            </div>
            <p className="text-ink-muted text-sm">
                Creates a full backup archive containing the application database, audit database,
                keystores and configuration files. SSH CA keys travel inside the signer's SSH keystore.
            </p>

            <details className="bg-ground border border-line rounded p-4 text-sm text-ink">
                <summary className="font-medium text-ink cursor-pointer select-none hover:text-ink-muted">What a backup includes, and what it leaves out</summary>
                <ul className="mt-2 space-y-1 list-disc list-inside text-ink-muted">
                    <li>Application database (certificates, profiles, users, feature flags)</li>
                    <li>Audit database (all audit logs)</li>
                    <li>Keystores (CA private keys -- encrypted)</li>
                    <li>Configuration files (config.yaml)</li>
                    <li>SSH CA keys, inside the signer's SSH keystore (ssh-ca.keystore)</li>
                </ul>
                {/* What the archive leaves out, by BackupSecretDenylist. The list above once named two of these as included. */}
                <p className="font-medium text-ink mt-3 mb-2">Not in the backup, so keep them off this host yourself:</p>
                <ul className="space-y-1 list-disc list-inside text-ink-muted">
                    <li>The backup key (backup.key) or the backup password: a restore needs it</li>
                    <li>The keystore passphrases (keystore.yaml): a restore needs them</li>
                    <li>The database credentials (db.yaml) and the web certificate's key (api-tls.pfx); a restored node issues itself a new web certificate</li>
                </ul>
            </details>

            {status && <InlineNotice notice={status} />}
            {error && <InlineNotice notice={error} />}
        </div>
    );
};

/* ─── Restore Section ─── */

/** One look at `/health`: its status, or null when the node did not answer at all. */
async function readHealth(): Promise<{ status: number | null; body: unknown }> {
    try {
        const resp = await fetch(`${API_BASE}/health`, { cache: 'no-store', credentials: 'same-origin' });
        const body = await resp.json().catch(() => null);
        return { status: resp.status, body };
    } catch {
        return { status: null, body: null };
    }
}

/** Takes an archive in from this computer; restoring it is the separate step below. */
const UploadArchive: React.FC<{ disabled: boolean; existing: string[]; onUploaded: (fileName: string) => void }> = ({ disabled, existing, onUploaded }) => {
    const { requireStepUp } = useStepUp();
    const [open, setOpen] = useState(false);
    const [file, setFile] = useState<File | null>(null);
    const [busy, setBusy] = useState(false);
    const [notice, setNotice] = useState<NoticeInput | null>(null);
    const input = useRef<HTMLInputElement | null>(null);

    const problem = file ? uploadProblem(file.name, file.size, existing) : null;

    const close = () => {
        setOpen(false);
        setFile(null);
        if (input.current) input.current.value = '';
    };

    const upload = async () => {
        if (!file || problem) return;
        setNotice(null);
        let token: string;
        try {
            token = await requireStepUp(StepUpOps.UploadBackup);
        } catch {
            return;
        }
        setBusy(true);
        try {
            const form = new FormData();
            form.append('archive', file, file.name);
            const result = await api<{ fileName: string }>('/api/v1/admin/backup/upload', {
                method: 'POST', body: form, headers: { 'X-MFA-Token': token }, toast: false,
            });
            setNotice({ severity: 'success', detail: `Uploaded as ${result.fileName} and selected below. Nothing is restored until you choose Restore from Selected Backup.` });
            close();
            onUploaded(result.fileName);
        } catch (err) {
            setNotice(errorNotice(err, 'The upload failed. Nothing was kept.'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <div className="space-y-2">
            {!open ? (
                <button type="button" onClick={() => { setOpen(true); setNotice(null); }} disabled={disabled} className={secondaryButton}>
                    Upload an archive...
                </button>
            ) : (
                <div className="bg-ground border border-line rounded p-3 space-y-2">
                    <label className="block text-xs text-ink-muted" htmlFor="backup-upload-file">Archive from this computer (.enc)</label>
                    <input id="backup-upload-file" ref={input} type="file" accept=".enc" disabled={busy} aria-describedby="backup-upload-file-hint"
                        onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                        className="block text-sm text-ink file:mr-3 file:px-3 file:py-1.5 file:rounded file:border-0 file:bg-sunken file:text-ink hover:file:bg-hover" />
                    {problem
                        ? <FieldHint id="backup-upload-file-hint" tone="warn">{problem}</FieldHint>
                        : <FieldHint id="backup-upload-file-hint">Uploading adds the archive to the list and restores nothing. Up to 2 GiB; it never replaces an archive already there, and it is not pruned automatically.</FieldHint>}
                    <div className="flex gap-2">
                        <button type="button" onClick={upload} disabled={busy || !file || !!problem}
                            className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors">
                            {busy ? 'Uploading...' : 'Upload'}
                        </button>
                        <button type="button" onClick={close} disabled={busy}
                            className="px-4 py-2 bg-sunken hover:bg-hover text-ink text-sm font-medium rounded transition-colors">
                            Cancel
                        </button>
                    </div>
                </div>
            )}
            {notice && <InlineNotice notice={notice} onDismiss={() => setNotice(null)} />}
        </div>
    );
};

/** A request from elsewhere on the page to choose an archive for restore; `seq` makes a repeat of the same name count. */
interface RestoreChoice { fileName: string; seq: number }

const RestoreSection: React.FC<{ backups: BackupEntry[]; choice: RestoreChoice | null; onUploaded: (fileName: string) => void }> = ({ backups, choice, onUploaded }) => {
    const { requireStepUp } = useStepUp();
    const [selectedFile, setSelectedFile] = useState('');
    const [previewing, setPreviewing] = useState(false);
    const [preview, setPreview] = useState<RestorePreview | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [recoveryPassword, setRecoveryPassword] = useState('');
    // Off by default: a restore keeps this instance's audit history unless the operator asks
    // for the archive's audit trail instead (the API's restoreAudit, the CLI's --restore-audit).
    const [restoreAudit, setRestoreAudit] = useState(false);
    // What the last refusal said: the restore's own last line, and the keys it would set aside.
    const [verdict, setVerdict] = useState<string | null>(null);
    const [keysSetAside, setKeysSetAside] = useState<string[]>([]);
    const [acceptKeysSetAside, setAcceptKeysSetAside] = useState(false);
    // The restore this tab started, from the click to the sign-in page of the restarted node.
    const [follow, setFollow] = useState<RestoreFollowState | null>(null);
    const [now, setNow] = useState(() => Date.now());
    const followRef = useRef<RestoreFollowState | null>(null);
    followRef.current = follow;
    const sectionRef = useRef<HTMLDivElement | null>(null);

    const following = follow !== null && shouldPoll(follow);
    // Nothing in progress: no restore followed, or one whose outcome this tab could not learn.
    const idle = follow === null || follow.phase === 'unknown';
    const restoring = follow?.phase === 'restoring';

    // While the node restores or restarts, refused requests from this tab raise no toasts: the
    // notices below say what is happening.
    useEffect(() => {
        restoreGateToasts.setFollowing(follow !== null && quietsOtherNotices(follow));
    }, [follow]);
    useEffect(() => () => restoreGateToasts.setFollowing(false), []);

    useEffect(() => {
        if (!following) return;
        let stopped = false;
        const tick = async () => {
            const seen = await readHealth();
            if (stopped) return;
            const at = Date.now();
            setNow(at);
            setFollow((s) => (s ? onHealth(s, classifyHealth(seen.status, seen.body), at) : s));
        };
        const timer = window.setInterval(tick, RESTORE_POLL_MS);
        return () => { stopped = true; window.clearInterval(timer); };
    }, [following]);

    // The restarted node answers: the session is from before the restore, so sign in again.
    useEffect(() => {
        if (follow?.phase === 'back') void apiLogout();
    }, [follow?.phase]);

    const resetChoice = () => {
        setPreview(null);
        setError(null);
        if (follow?.phase === 'unknown') setFollow(null);
    };

    const choose = (fileName: string) => {
        setSelectedFile(fileName);
        resetChoice();
        setVerdict(null);
        setKeysSetAside([]);
        setAcceptKeysSetAside(false);
    };

    // An archive deleted from the list is no longer offered.
    useEffect(() => {
        if (selectedFile && idle && !previewing && !backups.some((b) => b.fileName === selectedFile)) choose('');
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [backups]);

    // A row's Restore button or a finished upload picks the archive here.
    useEffect(() => {
        if (!choice || !idle || previewing) return;
        choose(choice.fileName);
        sectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [choice]);

    const handlePreview = async () => {
        if (!selectedFile) return;
        setPreviewing(true);
        setError(null);
        if (follow?.phase === 'unknown') setFollow(null);
        try {
            const result = await apiPostWithMfa<RestorePreview>(
                '/api/v1/admin/backup/preview-restore',
                { fileName: selectedFile },
                requireStepUp,
                StepUpOps.RestoreBackup,
            );
            setPreview(result);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') setError(errorNotice(err, 'The archive could not be read.'));
        } finally {
            setPreviewing(false);
        }
    };

    const handleRestore = async () => {
        if (!preview || !idle) return;
        setError(null);
        setNow(Date.now());
        setFollow(startFollow(Date.now()));
        let answer: RestoreAnswer;
        let failure: unknown = null;
        try {
            const body = await apiPostWithMfa<unknown>(
                '/api/v1/admin/backup/restore',
                {
                    fileName: preview.fileName,
                    password: recoveryPassword ? recoveryPassword : undefined,
                    restoreAudit,
                    acceptKeysSetAside: acceptKeysSetAside || undefined,
                    confirmationToken: preview.confirmationToken,
                },
                requireStepUp,
                StepUpOps.RestoreBackup,
                undefined,
                { toast: false },
            );
            answer = { kind: 'ok', body };
        } catch (err: any) {
            if (err?.message === 'Step-up MFA cancelled') {
                setFollow(null);
                return;
            }
            failure = err;
            answer = isApiError(err) ? { kind: 'failed', status: err.status, body: err.problem.raw } : { kind: 'lost' };
        }
        const next = onRestoreAnswer(followRef.current ?? startFollow(Date.now()), answer, Date.now());
        setNow(Date.now());
        setRecoveryPassword('');
        // The confirmation token is spent whatever the outcome.
        setPreview(null);
        if (next.phase === 'ended') {
            const refusal = restoreRefusal(answer.kind === 'failed' ? answer.body : null);
            setFollow(null);
            setError(errorNotice(failure, 'The restore failed. Nothing was changed.'));
            setVerdict(refusal.verdict);
            setKeysSetAside(refusal.keysSetAside);
            setAcceptKeysSetAside(false);
            return;
        }
        setFollow(next);
    };

    const summary = preview ? manifestSummary(preview.manifest) : [];
    const notices = follow ? followNotices(follow, now) : [];
    const locked = previewing || !idle;

    return (
        <div ref={sectionRef} className="bg-raised border border-line rounded-lg p-6 space-y-4 scroll-mt-4">
            <h3 className="text-ink font-semibold">Restore from Backup</h3>
            <p className="text-ink-muted text-sm">
                Choose an archive from the list, or upload one first. The audit history is kept unless you choose to replace it.
            </p>

            <InlineNotice notice={{ severity: 'error', detail: RESTORE_WARNING }} />

            <UploadArchive disabled={locked} existing={backups.map((b) => b.fileName)} onUploaded={onUploaded} />

            {backups.length > 0 ? (
                <div className="space-y-3">
                    <div>
                        <label className="block text-xs text-ink-muted mb-1" htmlFor="restore-archive">Select backup to restore</label>
                        <select
                            id="restore-archive"
                            value={selectedFile}
                            disabled={locked}
                            onChange={(e) => choose(e.target.value)}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                        >
                            <option value="">-- Select a backup --</option>
                            {backups.map((b) => (
                                <option key={b.fileName} value={b.fileName} title={b.fileName}>
                                    {formatDate(b.createdUtc)} - {shortArchiveName(b.fileName)} ({formatSize(b.sizeBytes)}){b.uploaded ? ' - uploaded' : ''}
                                </option>
                            ))}
                        </select>
                    </div>

                    {selectedFile && idle && (
                        <div>
                            <label className="block text-xs text-ink-muted mb-1" htmlFor="restore-recovery-password">
                                Recovery password <span className="text-ink-muted">(optional)</span>
                            </label>
                            <input
                                id="restore-recovery-password"
                                type="password"
                                value={recoveryPassword}
                                onChange={(e) => setRecoveryPassword(e.target.value)}
                                placeholder="Leave blank unless the archive was made with a password and the stored key is missing"
                                autoComplete="off"
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                            />
                            <p className="mt-1 text-xs text-ink-muted">
                                Only needed for disaster recovery of an archive made in Password mode: give the backup password
                                when <code className="px-1 bg-sunken rounded">config/backup-password.key</code> is missing or holds
                                a different password. Ignored for Key file and legacy archives.
                            </p>
                        </div>
                    )}

                    {selectedFile && idle && (
                        <div>
                            <label className="flex items-start gap-2 text-sm text-ink">
                                <input
                                    type="checkbox"
                                    checked={restoreAudit}
                                    onChange={(e) => setRestoreAudit(e.target.checked)}
                                    className="mt-0.5"
                                />
                                <span>Also replace the audit history with the backup's</span>
                            </label>
                            <p className="mt-1 text-xs text-ink-muted">
                                Leave this off to keep this instance's audit history; the restore is recorded in it.
                                Turn it on only when rebuilding an instance whose own audit history is empty or lost.
                            </p>
                            {restoreAudit && (
                                <div className="mt-2 bg-warn-soft border border-warn/40 rounded p-2 text-xs text-warn">
                                    Every audit record made since this backup was taken will be lost.
                                </div>
                            )}
                        </div>
                    )}

                    {selectedFile && !preview && idle && (
                        <button
                            onClick={handlePreview}
                            disabled={previewing}
                            className="px-4 py-2 bg-crit hover:bg-crit-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                        >
                            {previewing ? 'Reading the archive...' : 'Restore from Selected Backup'}
                        </button>
                    )}

                    {preview && idle && (
                        <div className="bg-crit-soft border border-crit/40 rounded p-4 space-y-3">
                            <p className="text-crit text-sm font-semibold break-all">
                                Are you sure you want to restore from "{preview.fileName}"?
                            </p>
                            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs text-ink">
                                <dt className="text-ink-muted">Size</dt>
                                <dd>{formatSize(preview.sizeBytes)}{preview.encrypted ? ', encrypted' : ''}</dd>
                                {summary.map((line) => (
                                    <React.Fragment key={line.label}>
                                        <dt className="text-ink-muted">{line.label}</dt>
                                        <dd>{line.label === 'Taken' ? formatDate(line.value) : line.value}</dd>
                                    </React.Fragment>
                                ))}
                                {summary.length === 0 && preview.manifestNote && (
                                    <>
                                        <dt className="text-ink-muted">Contents</dt>
                                        <dd>{preview.manifestNote}</dd>
                                    </>
                                )}
                            </dl>
                            <p className="text-crit text-xs">
                                This will overwrite the application database, keystores, and configuration
                                {restoreAudit ? ", and replace the audit history with the backup's" : '; the audit history is kept'}.
                                Current data will be permanently replaced. The node restarts by itself afterward,
                                and everyone signs in again. The confirmation expires in five minutes.
                            </p>
                            <div className="flex gap-2">
                                <button
                                    onClick={handleRestore}
                                    className="px-4 py-2 bg-crit hover:bg-crit-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                                >
                                    Yes, Restore Now
                                </button>
                                <button
                                    onClick={resetChoice}
                                    className="px-4 py-2 bg-sunken hover:bg-hover text-ink text-sm font-medium rounded transition-colors"
                                >
                                    Cancel
                                </button>
                            </div>
                        </div>
                    )}
                </div>
            ) : (
                <div className="text-sm text-ink-muted">No backups available to restore from. Create a backup or upload one first.</div>
            )}

            {restoring && (
                <p className="text-xs text-ink-muted" aria-live="polite">
                    Running for {Math.max(0, Math.round((now - (follow?.startedAt ?? now)) / 1000))} s.
                </p>
            )}
            {notices.map((notice) => (
                <InlineNotice key={notice.title} notice={notice} />
            ))}
            {error && (
                <InlineNotice notice={error} />
            )}
            {error && verdict && (
                <p className="text-xs text-ink-muted font-mono break-words">{verdict}</p>
            )}
            {keysSetAside.length > 0 && idle && (
                <div className="bg-warn-soft border border-warn/40 rounded p-3 space-y-2 text-sm text-warn">
                    <p>{KEYS_SET_ASIDE_WARNING}</p>
                    <ul className="list-disc pl-5 text-xs">
                        {keysSetAside.map((entry) => <li key={entry}>{entry}</li>)}
                    </ul>
                    <label className="flex items-start gap-2 text-ink">
                        <input
                            id="restore-accept-keys-set-aside"
                            type="checkbox"
                            checked={acceptKeysSetAside}
                            onChange={(e) => setAcceptKeysSetAside(e.target.checked)}
                            className="mt-0.5"
                        />
                        <span>Set these keys aside, then choose Restore from Selected Backup again</span>
                    </label>
                </div>
            )}
        </div>
    );
};

/* ─── Backup Encryption Section ─── */
interface EncryptionStatus {
    mode: 'RandomKey' | 'StoredPassword';
    passwordSet: boolean;
    randomKeySet: boolean;
    passwordFilePath: string;
    randomKeyFilePath: string;
}

const BackupEncryptionSection: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const [status, setStatus] = useState<EncryptionStatus | null>(null);
    const [loading, setLoading] = useState(true);
    const [formOpen, setFormOpen] = useState(false);
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [actionError, setActionError] = useState<string | null>(null);
    const [actionSuccess, setActionSuccess] = useState<string | null>(null);
    const [submitting, setSubmitting] = useState(false);
    // Switching back to the key file was the last native confirm() in this console; ConfirmModal is
    // used everywhere else, and a native dialog cannot show the consequence with any emphasis.
    const [confirmRevert, setConfirmRevert] = useState(false);

    useEffect(() => {
        apiGet<EncryptionStatus>('/api/v1/admin/backup/encryption')
            .then(setStatus)
            .catch((err) => setActionError(err.message || 'Failed to load encryption status'))
            .finally(() => setLoading(false));
    }, []);

    const closeForm = () => {
        setFormOpen(false);
        setNewPassword('');
        setConfirmPassword('');
        setActionError(null);
    };

    const handleSetPassword = async () => {
        setActionError(null);
        setActionSuccess(null);
        if (newPassword.length < 16) {
            setActionError('Password must be at least 16 characters.');
            return;
        }
        if (new Set(newPassword).size < 8) {
            setActionError('Password must contain at least 8 different characters.');
            return;
        }
        if (newPassword !== confirmPassword) {
            setActionError('Passwords do not match.');
            return;
        }
        setSubmitting(true);
        try {
            await apiPostWithMfa(
                '/api/v1/admin/backup/encryption/set-password',
                { password: newPassword },
                requireStepUp,
                StepUpOps.SetBackupPassword,
                undefined,
            );
            setActionSuccess('New backups are encrypted with this password. Keep it off this host: it restores them if the key file is lost.');
            closeForm();
            const fresh = await apiGet<EncryptionStatus>('/api/v1/admin/backup/encryption');
            setStatus(fresh);
        } catch (err: any) {
            if (err.message === 'Step-up MFA cancelled') {
                setSubmitting(false);
                return;
            }
            setActionError(err.message || 'Failed to set backup password');
        } finally {
            setSubmitting(false);
        }
    };

    const handleRevertToRandomKey = async () => {
        setConfirmRevert(false);
        setActionError(null);
        setActionSuccess(null);
        setSubmitting(true);
        try {
            await apiPostWithMfa(
                '/api/v1/admin/backup/encryption/revert-to-random-key',
                {},
                requireStepUp,
                StepUpOps.ChangeBackupEncryptionMode,
                undefined,
            );
            setActionSuccess('New backups use the key file again. The stored password key was deleted.');
            const fresh = await apiGet<EncryptionStatus>('/api/v1/admin/backup/encryption');
            setStatus(fresh);
        } catch (err: any) {
            if (err.message === 'Step-up MFA cancelled') {
                setSubmitting(false);
                return;
            }
            setActionError(err.message || 'Failed to switch back to the key file');
        } finally {
            setSubmitting(false);
        }
    };

    const isStoredPassword = status?.mode === 'StoredPassword';
    const formInvalid = newPassword.length < 16 || newPassword !== confirmPassword;

    return (
        <div className="bg-raised border border-line rounded-lg p-6 space-y-4">
            <div>
                <h3 className="text-ink font-semibold">Backup Encryption</h3>
                <p className="text-ink-muted text-sm mt-1">
                    Archives are encrypted with a random key kept in a file on this host (Key file), or with a key
                    derived from a password you set (Password), so the password alone restores them if the key file
                    is lost. You can switch back to Key file at any time while the key file is still on this host.
                </p>
                <p className="text-ink-muted text-sm mt-1">{RESTORE_NEEDS_HELP}</p>
            </div>

            {loading && (
                <div className="p-4 text-sm text-ink-muted text-center">Loading encryption status...</div>
            )}

            {!loading && status && (
                <>
                    <div className="bg-ground border border-line rounded p-4 space-y-2">
                        <div className="flex items-center gap-2">
                            <span className="text-xs text-ink-muted">Current mode:</span>
                            <span className="inline-block px-2 py-0.5 rounded text-xs font-semibold bg-sunken border border-line text-ink">
                                {encryptionModeName(status.mode)}
                            </span>
                            <span className="text-[11px] text-ink-faint data-mono">{status.mode}</span>
                        </div>
                        <div className="text-xs text-ink-muted">
                            {isStoredPassword ? 'Stored password key: ' : 'Key file: '}
                            <span className="font-mono text-ink">
                                {isStoredPassword ? status.passwordFilePath : status.randomKeyFilePath}
                            </span>
                        </div>
                        {isStoredPassword && !status.passwordSet && (
                            <InlineNotice notice={{ severity: 'warning', detail: 'The stored password key is missing from this host, so a restore needs the password you set.' }} />
                        )}
                    </div>

                    {actionError && <InlineNotice notice={{ severity: 'error', detail: actionError }} />}
                    {actionSuccess && <InlineNotice notice={{ severity: 'success', detail: actionSuccess }} onDismiss={() => setActionSuccess(null)} />}

                    {!formOpen ? (
                        <div className="flex flex-wrap gap-2">
                            <button
                                onClick={() => { setFormOpen(true); setActionSuccess(null); }}
                                disabled={submitting}
                                className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                            >
                                {isStoredPassword ? 'Change password' : 'Use a password'}
                            </button>
                            {isStoredPassword && (
                                <button
                                    onClick={() => setConfirmRevert(true)}
                                    disabled={submitting || !status.randomKeySet}
                                    className="px-4 py-2 bg-sunken hover:bg-hover disabled:opacity-50 text-ink text-sm font-medium rounded transition-colors"
                                >
                                    Switch back to Key file
                                </button>
                            )}
                        </div>
                    ) : (
                        <div className="space-y-3 bg-ground border border-line rounded p-4">
                            <h4 className="text-sm font-semibold text-ink">
                                {isStoredPassword ? 'Change the backup password' : 'Encrypt backups with a password'}
                            </h4>
                            <div>
                                <label className="block text-xs text-ink-muted mb-1" htmlFor="backup-password">Password</label>
                                <input
                                    id="backup-password"
                                    type="password"
                                    value={newPassword}
                                    onChange={(e) => setNewPassword(e.target.value)}
                                    disabled={submitting}
                                    className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                    autoComplete="new-password"
                                />
                            </div>
                            <div>
                                <label className="block text-xs text-ink-muted mb-1" htmlFor="backup-password-confirm">Confirm password</label>
                                <input
                                    id="backup-password-confirm"
                                    type="password"
                                    value={confirmPassword}
                                    onChange={(e) => setConfirmPassword(e.target.value)}
                                    disabled={submitting}
                                    className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                    autoComplete="new-password"
                                />
                            </div>
                            <FieldHint>
                                Minimum 16 characters, at least 8 of them different, with a letter and a digit,
                                symbol or space; a passphrase of several words is easiest. Store this
                                password in a secure location: if lost, backups made with it cannot be restored
                                unless you also have the stored password key.
                            </FieldHint>
                            <div className="flex gap-2">
                                <button
                                    onClick={handleSetPassword}
                                    disabled={submitting || formInvalid}
                                    className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                                >
                                    {submitting ? 'Working...' : isStoredPassword ? 'Change password' : 'Set password'}
                                </button>
                                <button
                                    onClick={closeForm}
                                    disabled={submitting}
                                    className="px-4 py-2 bg-sunken hover:bg-hover text-ink text-sm font-medium rounded transition-colors"
                                >
                                    Cancel
                                </button>
                            </div>
                        </div>
                    )}

                    {isStoredPassword && !status.randomKeySet && (
                        <FieldHint tone="warn">
                            Switching back needs the key file ({status.randomKeyFilePath}), which is not on this host. Put it back, or create a new one with --bootstrap, first.
                        </FieldHint>
                    )}

                    <ConfirmModal
                        isOpen={confirmRevert}
                        title="Switch back to Key file?"
                        message={
                            <>
                                <p>New backups use the key file again, and the stored password key is deleted.</p>
                                <p className="mt-2">
                                    Archives already made with the password stay readable only with that password, or with a
                                    copy of the stored password key if you kept one. Without either, they are lost.
                                </p>
                            </>
                        }
                        confirmLabel="Switch back"
                        confirmClass="px-4 py-2 text-sm bg-warn text-on-accent rounded hover:bg-warn-hover transition-colors"
                        loading={submitting}
                        onConfirm={handleRevertToRandomKey}
                        onCancel={() => setConfirmRevert(false)}
                    />
                </>
            )}

            {!loading && !status && actionError && (
                <InlineNotice notice={{ severity: 'error', detail: actionError }} />
            )}
        </div>
    );
};

/* ─── Backup & Restore Page ─── */
const BackupRestore: React.FC = () => {
    const [backups, setBackups] = useState<BackupEntry[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [choice, setChoice] = useState<RestoreChoice | null>(null);

    const loadBackups = useCallback(() => {
        setLoading(true);
        setError(null);
        return apiGet<BackupEntry[]>('/api/v1/admin/backup')
            .then((data) => setBackups(Array.isArray(data) ? data : []))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    }, []);

    useEffect(() => { void loadBackups(); }, [loadBackups]);

    const chooseForRestore = (fileName: string) => setChoice((c) => ({ fileName, seq: (c?.seq ?? 0) + 1 }));
    const uploaded = (fileName: string) => { void loadBackups().then(() => chooseForRestore(fileName)); };

    const nodes: Record<string, React.ReactNode> = {
        create: <CreateBackupSection onBackupCreated={() => { void loadBackups(); }} />,
        history: (
            <BackupHistorySection backups={backups} loading={loading} error={error} onRefresh={() => { void loadBackups(); }} onRestore={chooseForRestore}
                onDeleted={() => { void loadBackups(); }} />
        ),
        encryption: <BackupEncryptionSection />,
        restore: <RestoreSection backups={backups} choice={choice} onUploaded={uploaded} />,
        settings: <BackupSettingsCard />,
        commandLine: (
            <details className="bg-raised border border-line rounded-lg p-6">
                <summary className="text-ink font-semibold cursor-pointer select-none hover:text-ink-muted">From the command line</summary>
                {/* The commands are a plain notice (the console's info style). Only the instruction
                    to stop the service is a warning, in its own amber box underneath. */}
                <div className="mt-4 bg-info-soft border border-info/40 rounded p-3 text-sm text-info">
                    On the host, a backup or a restore can also be run from the command line, as the service account.
                    <code className="block mt-1 bg-sunken p-2 rounded data-mono">
                        sudo -u modularca /opt/modularca/ModularCA.API --backup
                    </code>
                    <code className="block mt-1 bg-sunken p-2 rounded data-mono">
                        sudo -u modularca /opt/modularca/ModularCA.API --restore /opt/modularca/backups/&lt;archive&gt;.enc [--restore-audit]
                    </code>
                </div>
                <div className="mt-4 bg-warn-soft border border-warn/40 rounded p-3 text-sm text-warn space-y-1">
                    <p>{CLI_RESTORE_NOTE}</p>
                    <p className="data-mono text-xs">sudo systemctl stop modularca</p>
                </div>
            </details>
        ),
    };

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* Every card states the width it asks for (backupLayout.ts) and the Synergy layout places it; the last-backup line and its warning sit with the heading. */}
            <CardLayout header={(<>
                <h1 className="text-xl font-semibold text-ink">Backup & Restore</h1>
                <BackupStatusSection backups={backups} loading={loading} />
            </>)} cards={backupCards().map((c) => ({ ...c, content: nodes[c.id] }))} />
        </div>
    );
};

export default BackupRestore;
