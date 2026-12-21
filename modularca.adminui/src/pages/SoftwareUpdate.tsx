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
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { useToast } from '@shared/context/ToastContext';
import {
    UPDATE_POLL_MS, applyFollowNotice, availabilityNotice, backupNotice, formatBytes, groupFingerprint, hostCommands, onUpdateStatus,
    outcomeBadge, refusalNotice, requestersFromAudit, resultWords, runByWords, runsFromAudit, shouldPollUpdate, signatureWords, startApplyFollow,
    type ApplyFollowState, type BackupArchive, type StagedUpdate, type UpdateRun, type UpdateStatus,
} from './softwareUpdateModel';
import { EARLIER_UPDATE_COLUMNS, SOFTWARE_UPDATE_CARD_CLASS, softwareUpdateCards } from './softwareUpdateLayout';
import { CardLayout } from '@shared/components/CardLayout';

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

type RunLike = Pick<UpdateRun, 'outcome'> & Partial<Pick<UpdateRun, 'requestId' | 'fromVersion' | 'toVersion' | 'reason' | 'finishedAt'>> & { signatureVerified?: boolean | null };

/**
 * One run's outcome, versions, who or what ran it, end and signature, as rows of a list; the
 * helper's sentence only when it says why a run was refused or failed.
 */
const RunRows: React.FC<{ run: RunLike; runBy: string | null }> = ({ run, runBy }) => {
    const badge = outcomeBadge(run.outcome);
    const signature = signatureWords(run);
    const result = resultWords({ outcome: run.outcome, reason: run.reason ?? null });
    return (
        <>
            <Row label="Outcome"><StatusBadge status={badge.tone} label={badge.label} /></Row>
            <Row label="Versions">{run.fromVersion || 'unknown'} to {run.toVersion || 'unknown'}</Row>
            {result && <Row label="Result">{result}</Row>}
            {runBy && <Row label="Run by">{runBy}</Row>}
            <Row label="Finished">{formatDate(run.finishedAt)}</Row>
            <Row label="Signature"><span className={signature.warn ? 'text-warn' : undefined}>{signature.text}</span></Row>
        </>
    );
};

/**
 * The audit records of the helper's past runs (the two actions the service records them under)
 * and of the console's requests, which name who asked for each.
 */
async function readRuns(): Promise<any[]> {
    const pages = await Promise.all([['UpdateApplied', 6], ['UpdateFailed', 6], ['UpdateRequested', 12]].map(([action, size]) =>
        apiGet<any>(`/api/v1/admin/audit?actionType=${action}&pageSize=${size}`, { toast: false }).then((d) => (Array.isArray(d?.items) ? d.items : []))));
    return pages.flat();
}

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
    const { showToast } = useToast();
    const [runRecords, setRunRecords] = useState<any[] | null>(null);
    // Undefined while the list is read, null when it could not be.
    const [backups, setBackups] = useState<BackupArchive[] | null | undefined>(undefined);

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

    // Past runs from the audit log, read again whenever the last result changes.
    const lastRequestId = status?.lastResult?.requestId ?? null;
    useEffect(() => {
        let gone = false;
        readRuns().then((records) => { if (!gone) setRunRecords(records); }).catch(() => { if (!gone) setRunRecords(null); });
        return () => { gone = true; };
    }, [lastRequestId]);

    // The archives Backup & Restore lists, read when the apply dialog opens.
    useEffect(() => {
        if (!confirmApply) return;
        let gone = false;
        setBackups(undefined);
        apiGet<BackupArchive[]>('/api/v1/admin/backup', { toast: false })
            .then((data) => { if (!gone) setBackups(Array.isArray(data) ? data : []); })
            .catch(() => { if (!gone) setBackups(null); });
        return () => { gone = true; };
    }, [confirmApply]);

    const copyFingerprint = async (fingerprint: string) => {
        try {
            await navigator.clipboard.writeText(fingerprint);
            showToast('success', 'Release key fingerprint copied.');
        } catch {
            showToast('error', 'The fingerprint could not be copied.');
        }
    };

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
    const runAudit = runRecords?.filter((r) => r?.actionType === 'UpdateApplied' || r?.actionType === 'UpdateFailed') ?? null;
    const requesters = requestersFromAudit(runRecords?.filter((r) => r?.actionType === 'UpdateRequested') ?? []);
    const earlierRuns = runAudit ? runsFromAudit(runAudit, result ?? null) : [];
    const runBy = (run: Pick<UpdateRun, 'requestId'>) => (runRecords ? runByWords({ requestId: run.requestId || null }, requesters) : null);
    const applyBackup = backupNotice(backups ?? null, Date.now());

    const nodes: Record<string, React.ReactNode> = {
        // Current version
        instance: (
            <div className={`${SOFTWARE_UPDATE_CARD_CLASS} space-y-3`}>
                <h3 className="text-ink font-semibold">This Instance</h3>
                {status ? (
                    <>
                        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
                            <Row label="Running version">{status.currentVersion || 'unknown'}</Row>
                            <Row label="Release key" mono>{groupFingerprint(status.releaseKeyFingerprint)}</Row>
                        </dl>
                        <button type="button" onClick={() => copyFingerprint(status.releaseKeyFingerprint)} className={actionButton}>Copy fingerprint</button>
                    </>
                ) : (
                    !loadError && <p className="text-sm text-ink-muted">Loading...</p>
                )}
                <p className="text-ink-muted text-sm">
                    The release key above is the SHA-256 fingerprint of the key built into this version; compare it with the one
                    the release page publishes. Only a newer package signed with that key is accepted: the console stages it, and
                    a helper on the host verifies it again and installs it.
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
        ),
        // An update under way, or just finished
        follow: follow && (
            <div className={`${SOFTWARE_UPDATE_CARD_CLASS} space-y-3`} aria-live="polite">
                <h3 className="text-ink font-semibold">Update to {follow.toVersion}</h3>
                <InlineNotice notice={applyFollowNotice(follow, now)} />
                {following && (
                    <p className="text-xs text-ink-muted">Running for {Math.max(0, Math.round((now - follow.startedAt) / 1000))} s.</p>
                )}
                {follow.phase === 'finished' && (
                    <div className="flex gap-2">
                        {follow.runningVersion === follow.toVersion && (
                            <button type="button" onClick={() => window.location.reload()} className={actionButtonPrimary}>
                                Reload Console
                            </button>
                        )}
                        <button type="button" onClick={() => setFollow(null)} className={actionButton}>
                            Dismiss
                        </button>
                    </div>
                )}
            </div>
        ),
        staged: status?.staged && (
            <div className={`${SOFTWARE_UPDATE_CARD_CLASS} space-y-4`}>
                <div className="flex items-center justify-between gap-2 flex-wrap">
                    <h3 className="text-ink font-semibold">Staged Package</h3>
                    <div className="flex gap-2">
                        <button
                            type="button"
                            onClick={() => setConfirmApply(true)}
                            disabled={!status.canApply || !!status.pendingRequest || busy !== null || following}
                            className={actionButtonPrimary}
                        >
                            Apply Update
                        </button>
                        <button
                            type="button"
                            onClick={handleDiscard}
                            disabled={!!status.pendingRequest || busy !== null || following}
                            className={actionButton}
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
        ),
        upload: (
            <div className={`${SOFTWARE_UPDATE_CARD_CLASS} space-y-4`}>
                <h3 className="text-ink font-semibold">Upload a Package</h3>
                <p className="text-ink-muted text-sm">
                    Choose the release's <span className="data-mono">modularca-&lt;version&gt;-linux-x64.tar.gz</span>. It carries its own
                    signature; nothing else is needed. A new package replaces the staged one.
                </p>
                <div className="flex items-center gap-3 flex-wrap">
                    <label htmlFor="software-update-package" className="sr-only">Package</label>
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
                        type="button"
                        onClick={handleUpload}
                        disabled={!file || busy !== null || following || !status || status.canStage === false}
                        className={actionButtonPrimary}
                    >
                        {busy === 'upload' ? 'Uploading and verifying...' : 'Upload and Verify'}
                    </button>
                </div>
                {file && busy === 'upload' && (
                    <p className="text-xs text-ink-muted" aria-live="polite">Sending {formatBytes(file.size)}; a large package takes a while.</p>
                )}
                {notice && <InlineNotice notice={notice} />}
            </div>
        ),
        // The helper's last run, when it is not the one followed above
        last: result && !resultIsFollowed && (
            <div className={`${SOFTWARE_UPDATE_CARD_CLASS} space-y-3`}>
                <h3 className="text-ink font-semibold">Last Update</h3>
                <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm items-center">
                    <RunRows run={result} runBy={runBy(result)} />
                </dl>
                {result.log && (
                    <details className="text-sm">
                        <summary className="cursor-pointer text-ink-muted hover:text-ink">Installer output</summary>
                        <pre className="mt-2 bg-sunken p-2 rounded data-mono text-xs text-ink whitespace-pre-wrap break-all max-h-80 overflow-auto">{result.log}</pre>
                    </details>
                )}
            </div>
        ),
        log: resultIsFollowed && result?.log && (
            <details className={`${SOFTWARE_UPDATE_CARD_CLASS} text-sm`}>
                <summary className="cursor-pointer text-ink-muted hover:text-ink">Installer output</summary>
                <pre className="mt-2 bg-sunken p-2 rounded data-mono text-xs text-ink whitespace-pre-wrap break-all max-h-80 overflow-auto">{result.log}</pre>
            </details>
        ),
        earlier: earlierRuns.length > 0 && (
            <div className={`${SOFTWARE_UPDATE_CARD_CLASS} space-y-3`}>
                <h3 className="text-ink font-semibold">Earlier Updates</h3>
                <p className="text-xs text-ink-muted">The latest {earlierRuns.length === 1 ? 'run' : `${earlierRuns.length} runs`} of the host helper before the last one, from the audit log.</p>
                <div className="overflow-x-auto">
                    <table className="w-full text-sm text-left">
                        <thead>
                            <tr className="text-xs text-ink-muted border-b border-line">
                                <th scope="col" className="py-1.5 pr-4 font-semibold" style={{ minWidth: EARLIER_UPDATE_COLUMNS.outcome }}>Outcome</th>
                                <th scope="col" className="py-1.5 pr-4 font-semibold" style={{ minWidth: EARLIER_UPDATE_COLUMNS.versions }}>Versions</th>
                                <th scope="col" className="py-1.5 pr-4 font-semibold" style={{ minWidth: EARLIER_UPDATE_COLUMNS.finished }}>Finished</th>
                                <th scope="col" className="py-1.5 pr-4 font-semibold" style={{ minWidth: EARLIER_UPDATE_COLUMNS.signature }}>Signature</th>
                                <th scope="col" className="py-1.5 pr-4 font-semibold" style={{ minWidth: EARLIER_UPDATE_COLUMNS.runBy }}>Run by</th>
                            </tr>
                        </thead>
                        <tbody>
                            {earlierRuns.map((run, i) => {
                                const badge = outcomeBadge(run.outcome);
                                const signature = signatureWords(run);
                                const why = resultWords(run);
                                return (
                                    <React.Fragment key={run.requestId ?? `${run.finishedAt}-${i}`}>
                                        <tr className={i > 0 ? 'align-top border-t border-line' : 'align-top'}>
                                            <td className="py-1.5 pr-4">
                                                <span className="whitespace-nowrap"><StatusBadge status={badge.tone} label={badge.label} /></span>
                                            </td>
                                            <td className="py-1.5 pr-4 whitespace-nowrap text-ink">{run.fromVersion || 'unknown'} to {run.toVersion || 'unknown'}</td>
                                            <td className="py-1.5 pr-4 whitespace-nowrap text-ink">{formatDate(run.finishedAt)}</td>
                                            <td className={`py-1.5 pr-4 ${signature.warn ? 'text-warn' : 'text-ink'}`}>{signature.text}</td>
                                            <td className="py-1.5 pr-4 text-ink">{runBy(run) ?? '-'}</td>
                                        </tr>
                                        {why && (
                                            <tr>
                                                <td colSpan={5} className="pb-1.5 pr-4 text-xs text-ink-muted"><span className="sr-only">Result: </span>{why}</td>
                                            </tr>
                                        )}
                                    </React.Fragment>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            </div>
        ),
    };
    const cards = softwareUpdateCards({
        follow: !!follow,
        staged: !!status?.staged,
        lastUpdate: !!result && !resultIsFollowed,
        followedLog: resultIsFollowed && !!result?.log,
        earlier: earlierRuns.length > 0,
    });

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* Every card states the width it asks for (softwareUpdateLayout.ts) and the Synergy layout places it; the heading moves with the cards. */}
            <CardLayout header={(<>
                <h1 className="text-xl font-semibold text-ink">Software Update</h1>
                {loadError && <InlineNotice notice={loadError} />}
            </>)} cards={cards.map((c) => ({ ...c, content: nodes[c.id] }))} mediumOrder="listed" />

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
                        {applyBackup ? (
                            <div className="mt-2"><InlineNotice notice={applyBackup} /></div>
                        ) : (
                            <p className="mt-2 text-ink-muted">{backups === undefined ? 'Reading the backups...' : 'The list of backups could not be read.'}</p>
                        )}
                        <p className="mt-2">
                            Backups are made on <Link to="/backup" className="text-accent-ink hover:underline">Backup &amp; Restore</Link>.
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
