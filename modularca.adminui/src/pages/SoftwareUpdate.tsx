import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { isApiError } from '@shared-auth/api/problem';
import { API_BASE, api, apiDeleteWithMfa, apiGet, apiPostWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { StepUpOps } from '@shared/generated';
import ConfirmModal from '../components/ConfirmModal';
import {
    UPDATE_POLL_MS, applyFollowNotice, availabilityNotice, formatBytes, groupFingerprint, hostCommands, onUpdateStatus, refusalNotice,
    shouldPollUpdate, startApplyFollow, type ApplyFollowState, type StagedUpdate, type UpdateStatus,
} from './softwareUpdateModel';

const STATUS_PATH = '/api/v1/admin/update';
/** The follow survives a reload of the page while the service restarts. */
const FOLLOW_KEY = 'modularca.softwareUpdate.follow';

function formatDate(d: string | null | undefined) {
    if (!d) return '-';
    const date = new Date(d);
    return Number.isNaN(date.getTime()) ? d : date.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function readFollow(): ApplyFollowState | null {
    try {
        const raw = sessionStorage.getItem(FOLLOW_KEY);
        return raw ? (JSON.parse(raw) as ApplyFollowState) : null;
    } catch {
        return null;
    }
}

function writeFollow(state: ApplyFollowState | null) {
    try {
        if (state && state.phase !== 'finished') sessionStorage.setItem(FOLLOW_KEY, JSON.stringify(state));
        else sessionStorage.removeItem(FOLLOW_KEY);
    } catch {
        // Storage refused: the follow then lasts as long as the page.
    }
}

/** Whether the node answers /health as serving; the status is asked for only then, so a restart never signs the tab out. */
async function nodeServes(): Promise<boolean> {
    try {
        const resp = await fetch(`${API_BASE}/health`, { cache: 'no-store', credentials: 'same-origin' });
        return resp.status === 200;
    } catch {
        return false;
    }
}

/** The refusal notice for an error from the update endpoints. */
function refusalFrom(err: unknown): NoticeInput | null {
    if (isApiError(err) && err.problem.code) return refusalNotice(err.problem.code, err.problem.detail);
    return errorNotice(err, 'The request failed.');
}

const Row: React.FC<{ label: string; children: React.ReactNode; mono?: boolean }> = ({ label, children, mono }) => (
    <>
        <dt className="text-ink-muted">{label}</dt>
        <dd className={mono ? 'data-mono break-all text-ink' : 'text-ink'}>{children}</dd>
    </>
);

const StagedDetails: React.FC<{ staged: StagedUpdate }> = ({ staged }) => (
    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <Row label="Version">{staged.version}</Row>
        <Row label="Package" mono>{staged.fileName}</Row>
        {staged.uploadedName && staged.uploadedName !== staged.fileName && <Row label="Uploaded as" mono>{staged.uploadedName}</Row>}
        <Row label="Size">{formatBytes(staged.sizeBytes)}</Row>
        <Row label="SHA-256" mono>{staged.sha256}</Row>
        <Row label="Signing key" mono>{groupFingerprint(staged.signingKeyFingerprint)}</Row>
        <Row label="Staged">{formatDate(staged.stagedAt)} by {staged.stagedBy}</Row>
    </dl>
);

/* ─── Software Update Page ─── */
const SoftwareUpdate: React.FC = () => {
    const { requireStepUp } = useStepUp();
    const [status, setStatus] = useState<UpdateStatus | null>(null);
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);
    const [file, setFile] = useState<File | null>(null);
    const [busy, setBusy] = useState<'upload' | 'discard' | 'apply' | null>(null);
    const [notice, setNotice] = useState<NoticeInput | null>(null);
    const [confirmApply, setConfirmApply] = useState(false);
    const [follow, setFollow] = useState<ApplyFollowState | null>(() => readFollow());
    const [now, setNow] = useState(Date.now());
    const fileInput = useRef<HTMLInputElement>(null);

    const load = useCallback(async () => {
        try {
            const data = await apiGet<UpdateStatus>(STATUS_PATH, { toast: false });
            setStatus(data);
            setLoadError(null);
            return data;
        } catch (err) {
            setLoadError(errorNotice(err, 'The update status could not be read.'));
            return null;
        }
    }, []);

    useEffect(() => { void load(); }, [load]);

    useEffect(() => { writeFollow(follow); }, [follow]);

    // While an update the page asked for is under way: ask /health, then the status, until the
    // helper's result for it is in or the new version runs.
    const polling = shouldPollUpdate(follow);
    const followedRequest = follow?.requestId;
    useEffect(() => {
        if (!polling) return;
        let stopped = false;
        const tick = async () => {
            const serving = await nodeServes();
            let seen: UpdateStatus | null = null;
            if (serving) {
                try {
                    seen = await apiGet<UpdateStatus>(STATUS_PATH, { toast: false });
                } catch {
                    seen = null;
                }
            }
            if (stopped) return;
            if (seen) setStatus(seen);
            setNow(Date.now());
            setFollow((current) => (current ? onUpdateStatus(current, seen) : current));
        };
        const timer = window.setInterval(() => { void tick(); }, UPDATE_POLL_MS);
        void tick();
        return () => { stopped = true; window.clearInterval(timer); };
    }, [polling, followedRequest]);

    const handleUpload = async () => {
        if (!file || !status) return;
        setNotice(null);
        if (file.size > status.maxPackageBytes) {
            setNotice(refusalNotice('package_too_large', `${file.name} is ${formatBytes(file.size)}; the largest package accepted is ${formatBytes(status.maxPackageBytes)}.`));
            return;
        }
        let token: string;
        try {
            token = await requireStepUp(StepUpOps.StageUpdate);
        } catch {
            return;
        }
        setBusy('upload');
        try {
            const form = new FormData();
            form.append('package', file, file.name);
            const staged = await api<StagedUpdate>(`${STATUS_PATH}/upload`, {
                method: 'POST', body: form, headers: { 'X-MFA-Token': token }, toast: false,
            });
            setNotice({
                severity: 'success',
                title: `Verified and staged ${staged.version}`,
                detail: `Signed by the ModularCA release key ${groupFingerprint(staged.signingKeyFingerprint)}. Nothing is installed until you choose Apply update.`,
            });
            setFile(null);
            if (fileInput.current) fileInput.current.value = '';
        } catch (err) {
            setNotice(refusalFrom(err));
        } finally {
            setBusy(null);
            void load();
        }
    };

    const handleDiscard = async () => {
        setNotice(null);
        setBusy('discard');
        try {
            await apiDeleteWithMfa(`${STATUS_PATH}/staged`, requireStepUp, StepUpOps.StageUpdate, undefined, { toast: false });
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setNotice(refusalFrom(err));
        } finally {
            setBusy(null);
            void load();
        }
    };

    const handleApply = async () => {
        if (!status?.staged) return;
        setNotice(null);
        setBusy('apply');
        try {
            const answer = await apiPostWithMfa<{ requestId: string; version: string }>(
                `${STATUS_PATH}/apply`, {}, requireStepUp, StepUpOps.ApplyUpdate, undefined, { toast: false });
            setConfirmApply(false);
            setFollow(startApplyFollow(answer.requestId, status.currentVersion, answer.version, Date.now()));
        } catch (err: any) {
            setConfirmApply(false);
            if (err?.message !== 'Step-up MFA cancelled') setNotice(refusalFrom(err));
        } finally {
            setBusy(null);
            void load();
        }
    };

    const following = follow !== null && follow.phase !== 'finished';
    const availability = status ? availabilityNotice(status) : null;
    const commands = status && !status.canApply ? hostCommands(status.reasonCode, status.staged?.version) : [];
    const result = status?.lastResult;
    const resultIsFollowed = follow?.phase === 'finished' && result?.requestId === follow.requestId;

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <h1 className="text-xl font-semibold text-ink">Software Update</h1>

            {loadError && <InlineNotice notice={loadError} />}

            {/* Current version */}
            <div className="bg-raised border border-line rounded-lg p-6 space-y-3">
                <h3 className="text-ink font-semibold">This Instance</h3>
                {status ? (
                    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
                        <Row label="Running version">{status.currentVersion || 'unknown'}</Row>
                        <Row label="Release key" mono>{groupFingerprint(status.releaseKeyFingerprint)}</Row>
                    </dl>
                ) : (
                    !loadError && <p className="text-sm text-ink-muted">Loading...</p>
                )}
                <p className="text-ink-muted text-sm">
                    Only a package signed with the ModularCA release key built into this version is accepted, and only a newer
                    version. The console stages the package; a helper on the host verifies it again and installs it.
                </p>
                {availability && <InlineNotice notice={availability} />}
                {commands.length > 0 && (
                    <div className="space-y-1">
                        {commands.map((command) => (
                            <code key={command} className="block bg-sunken p-2 rounded data-mono text-sm text-ink break-all">{command}</code>
                        ))}
                    </div>
                )}
            </div>

            {/* An update under way, or just finished */}
            {follow && (
                <div className="bg-raised border border-line rounded-lg p-6 space-y-3" aria-live="polite">
                    <h3 className="text-ink font-semibold">Update to {follow.toVersion}</h3>
                    <InlineNotice notice={applyFollowNotice(follow, now)} />
                    {following && (
                        <p className="text-xs text-ink-muted">Running for {Math.max(0, Math.round((now - follow.startedAt) / 1000))} s.</p>
                    )}
                    {follow.phase === 'finished' && (
                        <div className="flex gap-2">
                            {follow.runningVersion === follow.toVersion && (
                                <button
                                    onClick={() => window.location.reload()}
                                    className="px-4 py-2 bg-accent hover:bg-accent-hover text-on-accent text-sm font-medium rounded transition-colors"
                                >
                                    Reload Console
                                </button>
                            )}
                            <button
                                onClick={() => setFollow(null)}
                                className="px-4 py-2 bg-sunken hover:bg-hover text-ink text-sm font-medium rounded transition-colors"
                            >
                                Dismiss
                            </button>
                        </div>
                    )}
                </div>
            )}

            {/* Staged package */}
            {status?.staged && (
                <div className="bg-raised border border-line rounded-lg p-6 space-y-4">
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                        <h3 className="text-ink font-semibold">Staged Package</h3>
                        <div className="flex gap-2">
                            <button
                                onClick={() => setConfirmApply(true)}
                                disabled={!status.canApply || !!status.pendingRequest || busy !== null || following}
                                className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                            >
                                Apply Update
                            </button>
                            <button
                                onClick={handleDiscard}
                                disabled={!!status.pendingRequest || busy !== null || following}
                                className="px-4 py-2 bg-sunken hover:bg-hover disabled:opacity-50 text-ink text-sm font-medium rounded transition-colors"
                            >
                                {busy === 'discard' ? 'Discarding...' : 'Discard'}
                            </button>
                        </div>
                    </div>
                    <StagedDetails staged={status.staged} />
                    {status.pendingRequest && !following && (
                        <p className="text-sm text-ink-muted">
                            Requested by {status.pendingRequest.requestedBy} at {formatDate(status.pendingRequest.requestedAt)}; waiting for the host helper.
                        </p>
                    )}
                </div>
            )}

            {/* Upload */}
            <div className="bg-raised border border-line rounded-lg p-6 space-y-4">
                <h3 className="text-ink font-semibold">Upload a Package</h3>
                <p className="text-ink-muted text-sm">
                    Choose the release's <span className="data-mono">modularca-&lt;version&gt;-linux-x64.tar.gz</span>. It carries its own
                    signature; nothing else is needed. A new package replaces the staged one.
                </p>
                <div className="flex items-center gap-3 flex-wrap">
                    <input
                        ref={fileInput}
                        id="software-update-package"
                        type="file"
                        accept=".tar.gz,.tgz,application/gzip"
                        disabled={busy !== null || following || status?.canStage === false}
                        onChange={(e) => { setFile(e.target.files?.[0] ?? null); setNotice(null); }}
                        className="text-sm text-ink file:mr-3 file:px-3 file:py-1.5 file:rounded file:border-0 file:bg-sunken file:text-ink hover:file:bg-hover"
                    />
                    <button
                        onClick={handleUpload}
                        disabled={!file || busy !== null || following || !status || status.canStage === false}
                        className="px-4 py-2 bg-accent hover:bg-accent-hover disabled:bg-ink-faint text-on-accent text-sm font-medium rounded transition-colors"
                    >
                        {busy === 'upload' ? 'Uploading and verifying...' : 'Upload and Verify'}
                    </button>
                </div>
                {file && busy === 'upload' && (
                    <p className="text-xs text-ink-muted" aria-live="polite">Sending {formatBytes(file.size)}; a large package takes a while.</p>
                )}
                {notice && <InlineNotice notice={notice} />}
            </div>

            {/* The helper's last run, when it is not the one followed above */}
            {result && !resultIsFollowed && (
                <div className="bg-raised border border-line rounded-lg p-6 space-y-3">
                    <h3 className="text-ink font-semibold">Last Host Helper Run</h3>
                    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
                        <Row label="Outcome">{result.outcome}</Row>
                        <Row label="Versions">{result.fromVersion || 'unknown'} to {result.toVersion || 'unknown'}</Row>
                        <Row label="Reason">{result.reason}</Row>
                        <Row label="Finished">{formatDate(result.finishedAt)}</Row>
                        <Row label="Signature">{result.signatureVerified !== false ? 'verified' : result.outcome === 'applied' ? 'not verified (--no-verify-package on the host)' : 'not verified'}</Row>
                    </dl>
                    {result.log && (
                        <details className="text-sm">
                            <summary className="cursor-pointer text-ink-muted hover:text-ink">Installer output</summary>
                            <pre className="mt-2 bg-sunken p-2 rounded data-mono text-xs text-ink whitespace-pre-wrap break-all max-h-80 overflow-auto">{result.log}</pre>
                        </details>
                    )}
                </div>
            )}
            {resultIsFollowed && result?.log && (
                <details className="bg-raised border border-line rounded-lg p-6 text-sm">
                    <summary className="cursor-pointer text-ink-muted hover:text-ink">Installer output</summary>
                    <pre className="mt-2 bg-sunken p-2 rounded data-mono text-xs text-ink whitespace-pre-wrap break-all max-h-80 overflow-auto">{result.log}</pre>
                </details>
            )}

            <ConfirmModal
                isOpen={confirmApply}
                title={`Install ${status?.staged?.version ?? 'the staged package'}?`}
                message={
                    <>
                        <p>
                            The host helper verifies the package again, then runs its installer. The service restarts, and sessions on
                            this node drop for about a minute.
                        </p>
                        <p className="mt-2">
                            The installer rehearses the database migrations first. If they would fail, it changes nothing and the current
                            version keeps running.
                        </p>
                        <p className="mt-2">
                            A recent backup is recommended: <Link to="/backup" className="text-accent-ink hover:underline">Backup &amp; Restore</Link>.
                        </p>
                    </>
                }
                confirmLabel="Apply Update"
                tone="warn"
                loading={busy === 'apply'}
                onConfirm={handleApply}
                onCancel={() => setConfirmApply(false)}
            />
        </div>
    );
};

export default SoftwareUpdate;
