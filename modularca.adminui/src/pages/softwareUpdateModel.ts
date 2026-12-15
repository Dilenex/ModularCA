/**
 * The pure logic of the Software Update page: the shapes `/api/v1/admin/update` answers with, the
 * notice that says why the console cannot install here and what to run on the host instead, the
 * notice for a refused package, and how the page follows an update it asked for through the
 * service's restart to the host helper's result. No React and no requests here, so it can be tested.
 */
import type { Notice } from '@shared/notifications/notice';

/** The package that is staged, as the service recorded it. */
export interface StagedUpdate {
    version: string;
    platform: string;
    fileName: string;
    uploadedName?: string | null;
    sizeBytes: number;
    sha256: string;
    archiveSha256: string;
    archiveLength: number;
    signingKeyFingerprint: string;
    stagedAt: string;
    stagedBy: string;
}

/** The request waiting for the host helper. */
export interface ApplyRequest {
    requestId: string;
    fileName: string;
    sha256: string;
    version: string;
    requestedBy: string;
    requestedAt: string;
}

/** The host helper's account of its last run. */
export interface UpdateResult {
    requestId: string;
    fromVersion: string;
    toVersion: string;
    outcome: 'applied' | 'refused' | 'failed' | string;
    reason: string;
    finishedAt: string;
    log: string;
    signatureVerified?: boolean | null;
}

/** GET /api/v1/admin/update. */
export interface UpdateStatus {
    currentVersion: string;
    canApply: boolean;
    reasonCode?: string | null;
    reason?: string | null;
    canStage: boolean;
    releaseKeyFingerprint: string;
    staged?: StagedUpdate | null;
    pendingRequest?: ApplyRequest | null;
    lastResult?: UpdateResult | null;
    maxPackageBytes: number;
}

/** How often the page asks for the status while it follows an update. */
export const UPDATE_POLL_MS = 3_000;

/** After this long with the request still waiting, the helper has not picked it up. */
export const HELPER_NOT_STARTED_MS = 60_000;

/** After this long without an outcome, the page says to look at the host. */
export const UPDATE_SLOW_MS = 20 * 60_000;

/** A size for people. */
export function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

/** The fingerprint in groups of eight, so two can be compared by eye. */
export function groupFingerprint(hex: string): string {
    return (hex.match(/.{1,8}/g) ?? []).join(' ');
}

/** The package's name as the release names it, for a command. */
export function packageName(version?: string | null): string {
    return `modularca-${version || '<version>'}-linux-x64.tar.gz`;
}

/**
 * What to run on the host when the console cannot install here, by the service's reason code.
 * Empty when there is nothing for a shell to do (the console can install).
 */
export function hostCommands(reasonCode: string | null | undefined, version?: string | null): string[] {
    const file = packageName(version);
    switch (reasonCode) {
        case null:
        case undefined:
        case '':
            return [];
        case 'helper_disabled':
            return ['sudo systemctl enable --now modularca-update.path'];
        case 'helper_missing':
            return [
                `/opt/modularca/ModularCA.API --verify-package ${file}`,
                `tar -xzf ${file} && cd modularca-${version || '<version>'}-linux-x64 && sudo ./install.sh`,
            ];
        case 'debian_package':
            return [`sudo apt install ./modularca_${version || '<version>'}_amd64.deb`];
        case 'container':
            return [];
        default:
            return [`sudo modularca-apply-update.sh ${file}`];
    }
}

/**
 * The cyan notice shown when the console can stage but not install: the service's reason, and
 * that a staged package can still be installed from the host.
 */
export function availabilityNotice(status: Pick<UpdateStatus, 'canApply' | 'canStage' | 'reason' | 'reasonCode'>): Notice | null {
    if (status.canApply) return null;
    if (!status.canStage) {
        return {
            severity: 'info',
            title: 'Updates cannot be staged here',
            detail: `${status.reason ?? 'The updates directory is missing or cannot be written.'} Upgrade on the host with the commands below.`,
        };
    }
    if (status.reasonCode === 'container') {
        return {
            severity: 'info',
            title: 'The console only checks packages here',
            detail: `${status.reason ?? ''} A package uploaded here is verified and staged, and nothing is installed.`.trim(),
        };
    }
    return {
        severity: 'info',
        title: 'The console only stages updates here',
        detail: `${status.reason ?? 'The host update helper is not available.'} Packages uploaded here are still verified and staged; the commands below finish the job on the host.`,
    };
}

/** Refusal codes that mean the package itself is not what the release key signed. */
const TAMPERED = new Set(['signature_invalid', 'hash_mismatch', 'wrong_key', 'length_mismatch', 'trailing_bytes', 'trailer_invalid']);

/**
 * The notice for a refused upload or apply: red only when the package is not what the release key
 * signed, amber otherwise. The server's sentence is the detail.
 */
export function refusalNotice(code: string | undefined, message: string | undefined): Notice {
    const tampered = code !== undefined && TAMPERED.has(code);
    const titles: Record<string, string> = {
        unsigned: 'The package is not signed',
        signature_invalid: 'The signature does not verify',
        hash_mismatch: 'The package was changed after it was signed',
        wrong_key: 'Signed with another key',
        same_version: 'This version already runs',
        downgrade: 'An older version',
        package_too_large: 'The package is too large',
        insufficient_space: 'Not enough free space',
        apply_pending: 'An update is already waiting',
        not_eligible: 'The console cannot install here',
        staged_invalid: 'The staged package no longer verifies',
    };
    return {
        severity: tampered ? 'error' : 'warning',
        title: (code && titles[code]) ?? 'The package was refused',
        detail: message,
        remediation: tampered ? 'Do not install it. Download the package again from the release page.' : undefined,
        code,
    };
}

export type ApplyPhase =
    /** The request waits for the host helper to take it. */
    | 'waiting'
    /** The helper took it; the service may stop at any moment. */
    | 'installing'
    /** The service does not answer: it is restarting. */
    | 'restarting'
    /** The helper's result for this request is in. */
    | 'finished';

export interface ApplyFollowState {
    phase: ApplyPhase;
    requestId: string;
    fromVersion: string;
    toVersion: string;
    startedAt: number;
    /** The result, once the phase is finished; null when only the version told. */
    result: UpdateResult | null;
    /** The version that runs once finished. */
    runningVersion: string | null;
}

/** The state right after the service accepted the apply request. */
export function startApplyFollow(requestId: string, fromVersion: string, toVersion: string, now: number): ApplyFollowState {
    return { phase: 'waiting', requestId, fromVersion, toVersion, startedAt: now, result: null, runningVersion: null };
}

/**
 * Takes in one look at the status, or null when the service did not answer. The helper's result
 * for this request ends the follow; so does the target version running, because the helper writes
 * its result only after the installer has started the new build.
 */
export function onUpdateStatus(state: ApplyFollowState, status: UpdateStatus | null): ApplyFollowState {
    if (state.phase === 'finished') return state;
    if (status === null) return { ...state, phase: 'restarting' };
    if (status.lastResult && status.lastResult.requestId === state.requestId) {
        return { ...state, phase: 'finished', result: status.lastResult, runningVersion: status.currentVersion };
    }
    if (status.currentVersion === state.toVersion) {
        return { ...state, phase: 'finished', runningVersion: status.currentVersion };
    }
    if (status.pendingRequest && status.pendingRequest.requestId === state.requestId) {
        return { ...state, phase: 'waiting' };
    }
    return { ...state, phase: state.phase === 'restarting' ? 'restarting' : 'installing' };
}

/** Whether the page should keep asking. */
export function shouldPollUpdate(state: ApplyFollowState | null): boolean {
    return state !== null && state.phase !== 'finished';
}

/** The notice that says where an update the page asked for stands. */
export function applyFollowNotice(state: ApplyFollowState, now: number): Notice {
    const elapsed = now - state.startedAt;
    if (state.phase === 'finished') {
        const result = state.result;
        if (result && result.outcome !== 'applied') {
            return {
                severity: 'warning',
                title: result.outcome === 'refused' ? 'The host helper refused the update' : 'The update did not install',
                detail: `${result.reason} ${state.runningVersion ?? state.fromVersion} still runs.`,
                remediation: 'The helper\'s log is below; journalctl -u modularca-update on the host has all of it.',
            };
        }
        if (result && result.signatureVerified === false) {
            return {
                severity: 'warning',
                title: `Installed ${state.toVersion} without a signature check`,
                detail: 'An operator ran the host helper with --no-verify-package, so this package\'s signature was not verified. The audit log records it.',
            };
        }
        return {
            severity: 'success',
            title: `ModularCA ${state.runningVersion ?? state.toVersion} is running`,
            detail: 'The update is installed. Reload the page to load the new console; you may need to sign in again.',
        };
    }
    if (elapsed > UPDATE_SLOW_MS) {
        return {
            severity: 'warning',
            title: 'The update is taking long',
            detail: 'No outcome after 20 minutes. Look at the host: systemctl status modularca-update modularca, and journalctl -u modularca-update.',
        };
    }
    if (state.phase === 'waiting') {
        return elapsed > HELPER_NOT_STARTED_MS
            ? {
                severity: 'warning',
                title: 'The host helper has not started',
                detail: 'The request is still waiting. On the host, check systemctl status modularca-update.path; it may be turned off.',
            }
            : { severity: 'info', title: 'Waiting for the host helper', detail: 'The request is written. The host helper verifies the package again before it installs anything.' };
    }
    if (state.phase === 'restarting') {
        return {
            severity: 'info',
            title: 'The service is restarting',
            detail: 'The installer stopped the service to replace it. This page keeps asking and shows the outcome when the service answers again.',
        };
    }
    return {
        severity: 'info',
        title: 'Installing',
        detail: 'The host helper verified the package and runs its installer, which rehearses the database migrations before it replaces anything.',
    };
}
