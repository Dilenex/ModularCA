import React, { useState, useEffect, useCallback, useRef } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa, apiLogout, API_BASE } from '../api/client';
import { isApiError } from '@shared-auth/api/problem';
import { restoreGateToasts } from '@shared-auth/api/restoreGate';
import {
    KEYS_SET_ASIDE_WARNING, RESTORE_POLL_MS, classifyHealth, followNotices, manifestSummary, onHealth, onRestoreAnswer, quietsOtherNotices,
    restoreRefusal, shouldPoll, startFollow, type RestoreAnswer, type RestoreFollowState, type RestorePreview,
} from './restoreFollow';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { useStepUp } from '../components/StepUpMfaContext';
import { StepUpOps } from '@shared/generated';
import ConfirmModal from '../components/ConfirmModal';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function formatSize(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

interface BackupEntry {
    fileName: string;
    sizeBytes: number;
    createdUtc: string;
}

/* ─── Create Backup Section ─── */
const CreateBackupSection: React.FC<{ onBackupCreated: () => void }> = ({ onBackupCreated }) => {
    const { requireStepUp } = useStepUp();
    const [creating, setCreating] = useState(false);
    const [status, setStatus] = useState<string | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);

    const handleCreateBackup = async () => {
        setCreating(true);
        setStatus('Creating backup... This may take a moment.');
        setError(null);
        try {
            const result = await apiPostWithMfa<any>(
                '/api/v1/admin/backup',
                {},
                requireStepUp,
                StepUpOps.CreateBackup,
            );
            setStatus(`Backup created successfully: ${result.fileName}`);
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

            <div className="bg-ground border border-line rounded p-4 text-sm text-ink">
                <p className="font-medium text-ink mb-2">Backup includes:</p>
                <ul className="space-y-1 list-disc list-inside text-ink-muted">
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
                    <li>The database credentials (db.yaml) and the web certificate's key (api-tls.pfx)</li>
                </ul>
            </div>

            {status && (
                <div className="p-3 bg-info-soft border border-info/40 rounded text-info text-sm">
                    {status}
                </div>
            )}
            {error && (
                <InlineNotice notice={error} />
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
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [actionError, setActionError] = useState<string | null>(null);
    const [actionSuccess, setActionSuccess] = useState<string | null>(null);
    const [submitting, setSubmitting] = useState(false);
    // Reverting to RandomKey was the last native confirm() in this console; ConfirmModal is used
    // everywhere else, and a native dialog cannot show the consequence with any emphasis.
    const [confirmRevert, setConfirmRevert] = useState(false);

    useEffect(() => {
        apiGet<EncryptionStatus>('/api/v1/admin/backup/encryption')
            .then(setStatus)
            .catch((err) => setActionError(err.message || 'Failed to load encryption status'))
            .finally(() => setLoading(false));
    }, []);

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
            setActionSuccess('Backup encryption switched to StoredPassword mode. The derived KEK has been written to the password file. New backups will use the new password.');
            setNewPassword('');
            setConfirmPassword('');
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
            setActionSuccess('Reverted to RandomKey mode. Password file deleted.');
            const fresh = await apiGet<EncryptionStatus>('/api/v1/admin/backup/encryption');
            setStatus(fresh);
        } catch (err: any) {
            if (err.message === 'Step-up MFA cancelled') {
                setSubmitting(false);
                return;
            }
            setActionError(err.message || 'Failed to revert to RandomKey mode');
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
                    Choose how backup archives are encrypted. RandomKey uses a 32-byte random key file.
                    StoredPassword derives the key from an admin-supplied password via scrypt, enabling
                    password-only disaster recovery if the key file is lost.
                </p>
            </div>

            {loading && (
                <div className="p-4 text-sm text-ink-muted text-center">Loading encryption status...</div>
            )}

            {!loading && status && (
                <>
                    <div className="bg-ground border border-line rounded p-4 space-y-2">
                        <div className="flex items-center gap-2">
                            <span className="text-xs text-ink-muted">Current mode:</span>
                            <span
                                className={
                                    isStoredPassword
                                        ? 'inline-block px-2 py-0.5 rounded text-xs font-semibold bg-ok-soft border border-ok/40 text-ok'
                                        : 'inline-block px-2 py-0.5 rounded text-xs font-semibold bg-info-soft border border-info/40 text-info'
                                }
                            >
                                {status.mode}
                            </span>
                        </div>
                        <div className="text-xs text-ink-muted">
                            {isStoredPassword ? 'Password file: ' : 'Key file: '}
                            <span className="font-mono text-ink">
                                {isStoredPassword ? status.passwordFilePath : status.randomKeyFilePath}
                            </span>
                        </div>
                        {isStoredPassword && !status.passwordSet && (
                            <div className="p-2 bg-warn-soft border border-warn/40 rounded text-xs text-warn">
                                ⚠ Password file missing — restore will require the password you set previously.
                            </div>
                        )}
                    </div>

                    {actionError && (
                        <div className="p-3 bg-crit-soft border border-crit/40 rounded text-crit text-sm">
                            {actionError}
                        </div>
                    )}
                    {actionSuccess && (
                        <div className="p-3 bg-ok-soft border border-ok/40 rounded text-ok text-sm">
                            {actionSuccess}
                        </div>
                    )}

                    <div className="space-y-3">
                        <h4 className="text-sm font-semibold text-ink">
                            {isStoredPassword ? 'Rotate backup password' : 'Set backup password'}
                        </h4>
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">Password</label>
                            <input
                                type="password"
                                value={newPassword}
                                onChange={(e) => setNewPassword(e.target.value)}
                                disabled={submitting}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                autoComplete="new-password"
                            />
                        </div>
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">Confirm password</label>
                            <input
                                type="password"
                                value={confirmPassword}
                                onChange={(e) => setConfirmPassword(e.target.value)}
                                disabled={submitting}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                autoComplete="new-password"
                            />
                        </div>
                        <p className="text-xs text-ink-muted">
                            Minimum 16 characters, at least 8 of them different, with a letter and a digit,
                            symbol or space; a passphrase of several words is easiest. Store this
                            password in a secure location — if lost, any backups created in this mode become
                            unrecoverable unless you also have the password file.
                        </p>
                        <button
                            onClick={handleSetPassword}
                            disabled={submitting || formInvalid}
                            className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                        >
                            {submitting
                                ? 'Working...'
                                : isStoredPassword
                                    ? 'Rotate Password'
                                    : 'Set Password & Enable StoredPassword Mode'}
                        </button>
                    </div>

                    {isStoredPassword && (
                        <div className="pt-4 border-t border-line space-y-2">
                            <button
                                onClick={() => setConfirmRevert(true)}
                                disabled={submitting}
                                className="px-4 py-2 bg-sunken hover:bg-hover disabled:bg-ink-faint text-ink text-sm font-medium rounded transition-colors"
                            >
                                Revert to RandomKey mode
                            </button>
                            <p className="text-xs text-ink-muted">
                                Deletes the password file. Existing archives remain restorable via the password.
                            </p>
                            <ConfirmModal
                                isOpen={confirmRevert}
                                title="Revert to RandomKey mode?"
                                message={
                                    <>
                                        <p>This deletes the password-derived KEK file and switches future backups to the random-key file.</p>
                                        <p className="mt-2">
                                            Archives already created in StoredPassword mode stay decryptable only with the password
                                            (if you remember it) or with a copy of the password file (if you saved one). Without either,
                                            they are lost.
                                        </p>
                                    </>
                                }
                                confirmLabel="Revert"
                                confirmClass="px-4 py-2 text-sm bg-warn text-on-accent rounded hover:bg-warn-hover transition-colors"
                                loading={submitting}
                                onConfirm={handleRevertToRandomKey}
                                onCancel={() => setConfirmRevert(false)}
                            />
                        </div>
                    )}
                </>
            )}

            {!loading && !status && actionError && (
                <div className="p-3 bg-crit-soft border border-crit/40 rounded text-crit text-sm">
                    {actionError}
                </div>
            )}
        </div>
    );
};

/* ─── Backup History Section ─── */
const BackupHistorySection: React.FC<{ backups: BackupEntry[]; loading: boolean; error: NoticeInput | null; onRefresh: () => void }> = ({ backups, loading, error, onRefresh }) => {
    return (
        <div className="bg-raised border border-line rounded-lg overflow-hidden">
            <div className="px-4 py-3 border-b border-line flex items-center justify-between">
                <h3 className="text-sm font-semibold text-ink">Backup History</h3>
                <button
                    onClick={onRefresh}
                    className="px-3 py-1.5 bg-sunken hover:bg-hover text-ink text-xs font-medium rounded transition-colors"
                >
                    Refresh
                </button>
            </div>

            {loading && <div className="p-4 text-sm text-ink-muted text-center">Loading...</div>}
            {error && <InlineNotice notice={error} />}

            {!loading && !error && backups.length === 0 && (
                <div className="p-4 text-sm text-ink-muted text-center">No backups found. Create one to get started.</div>
            )}

            {!loading && !error && backups.length > 0 && (
                <div className="overflow-x-auto">
                    <DataTable<any>
                        tableId="backups"
                        title="Backups"
                        rows={backups}
                        rowKey={(b) => b.fileName}
                        empty="No backups yet"
                        sort={{ key: 'created', dir: 'desc' }}
                        columns={[
                            { key: 'fileName', header: 'Filename', defaultWidth: 320, sortable: true, exportValue: (b) => b.fileName, render: (b) => <span className="data-mono text-ink truncate">{b.fileName}</span> },
                            { key: 'created', header: 'Created (UTC)', defaultWidth: 180, sortable: true, sortValue: (b) => b.createdUtc ? new Date(b.createdUtc) : null, exportValue: (b) => formatDate(b.createdUtc), render: (b) => <span className="text-xs text-ink-muted">{formatDate(b.createdUtc)}</span> },
                            { key: 'size', header: 'Size', defaultWidth: 110, align: 'right', sortable: true, sortValue: (b) => b.sizeBytes ?? null, exportValue: (b) => b.sizeBytes ?? '', render: (b) => <span className="text-xs text-ink-muted tabular-nums">{formatSize(b.sizeBytes)}</span> },
                        ] as DataTableColumn<any>[]}
                    />
                </div>
            )}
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

const RestoreSection: React.FC<{ backups: BackupEntry[] }> = ({ backups }) => {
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
        <div className="bg-raised border border-line rounded-lg p-6 space-y-4">
            <h3 className="text-ink font-semibold">Restore from Backup</h3>
            <p className="text-ink-muted text-sm">
                Restores the CA from a backup archive. This will overwrite the application database,
                keystores, and configuration. The audit history is kept unless you choose to replace it.
            </p>

            <div className="bg-crit-soft border border-crit/40 rounded p-3 text-sm text-crit">
                <strong>WARNING:</strong> Restore is a destructive operation. All current data will be replaced
                with the backup contents. While it runs this node answers nothing else, and once it is done
                the node restarts by itself and everyone signs in again.
                This action requires step-up MFA verification.
            </div>

            {backups.length > 0 ? (
                <div className="space-y-3">
                    <div>
                        <label className="block text-xs text-ink-muted mb-1">Select backup to restore</label>
                        <select
                            value={selectedFile}
                            disabled={locked}
                            onChange={(e) => { setSelectedFile(e.target.value); resetChoice(); setVerdict(null); setKeysSetAside([]); setAcceptKeysSetAside(false); }}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                        >
                            <option value="">-- Select a backup --</option>
                            {backups.map((b) => (
                                <option key={b.fileName} value={b.fileName}>
                                    {b.fileName} ({formatSize(b.sizeBytes)}) - {formatDate(b.createdUtc)}
                                </option>
                            ))}
                        </select>
                    </div>

                    {selectedFile && idle && (
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">
                                Recovery password <span className="text-ink-muted">(optional)</span>
                            </label>
                            <input
                                type="password"
                                value={recoveryPassword}
                                onChange={(e) => setRecoveryPassword(e.target.value)}
                                placeholder="Leave blank unless restoring a StoredPassword archive without the key file"
                                autoComplete="off"
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                            />
                            <p className="mt-1 text-xs text-ink-muted">
                                Only needed for disaster recovery: supply the backup password that was set at creation time
                                when <code className="px-1 bg-sunken rounded">config/backup-password.key</code>
                                is missing or was rotated to a different password. Ignored for RandomKey and legacy archives.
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
                            <p className="text-crit text-sm font-semibold">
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
                <div className="text-sm text-ink-muted">No backups available to restore from. Create a backup first.</div>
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

/* ─── Backup & Restore Page ─── */
const BackupRestore: React.FC = () => {
    const [backups, setBackups] = useState<BackupEntry[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    const loadBackups = useCallback(() => {
        setLoading(true);
        setError(null);
        apiGet<BackupEntry[]>('/api/v1/admin/backup')
            .then((data) => setBackups(Array.isArray(data) ? data : []))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    }, []);

    useEffect(() => { loadBackups(); }, [loadBackups]);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <h1 className="text-xl font-semibold text-ink">Backup & Restore</h1>
            <CreateBackupSection onBackupCreated={loadBackups} />
            <BackupEncryptionSection />
            <BackupHistorySection backups={backups} loading={loading} error={error} onRefresh={loadBackups} />
            <RestoreSection backups={backups} />

            {/* System Info Card */}
            <div className="bg-raised border border-line rounded-lg p-6 space-y-4">
                <h3 className="text-ink font-semibold">System Information</h3>
                <div className="grid grid-cols-2 gap-4 text-sm">
                    <div>
                        <span className="text-ink-muted">API Endpoint</span>
                        <p className="text-ink data-mono">{API_BASE}</p>
                    </div>
                    <div>
                        <span className="text-ink-muted">Current Time (UTC)</span>
                        <p className="text-ink">{new Date().toUTCString()}</p>
                    </div>
                </div>
                {/* The commands are a plain notice (the console's info style). Only the instruction
                    to stop the service is a warning, in its own amber box underneath. */}
                <div className="bg-info-soft border border-info/40 rounded p-3 text-sm text-info">
                    <strong>CLI alternative:</strong> On the host, a backup or a restore can also be run from the command line,
                    as the service account.
                    <code className="block mt-1 bg-sunken p-2 rounded data-mono">
                        sudo -u modularca /opt/modularca/ModularCA.API --backup
                    </code>
                    <code className="block mt-1 bg-sunken p-2 rounded data-mono">
                        sudo -u modularca /opt/modularca/ModularCA.API --restore /opt/modularca/backups/&lt;archive&gt;.enc [--restore-audit]
                    </code>
                </div>
                <div className="bg-warn-soft border border-warn/40 rounded p-3 text-sm text-warn">
                    Stop the service before a restore, with <span className="data-mono">sudo systemctl stop modularca</span>,
                    and start it again afterward. A restore is refused while a node or the signer service is still
                    running on the database.
                </div>
            </div>
        </div>
    );
};

export default BackupRestore;
