/**
 * How the Backup & Restore page follows a restore it started, from the click to the sign-in page
 * of the node that restarted on the restored data. Pure: the page feeds it the restore's answer
 * and what `/health` says, and renders what it returns.
 *
 * While the restore runs the node answers `/health` with `restore: "running"` and refuses nearly
 * everything else. After a restore that changed the instance the old process answers `/health`
 * with 503 `restore_restarting` until it ends; then the node does not answer at all for a while;
 * then the new process answers `/health` with 200 and no `restore` field. Only that last answer
 * sends the tab to sign-in, so it never signs in against the process that is about to end.
 */
import type { Notice } from '@shared/notifications/notice';

/** How often the page asks `/health` while it follows a restore. */
export const RESTORE_POLL_MS = 2_000;

/** After this long without the restarted node answering, the page says so. */
export const RESTORE_NOT_BACK_MS = 180_000;

export type RestoreFollowPhase =
    /** The restore request is in flight. */
    | 'restoring'
    /** The restore changed the instance; the node is restarting. */
    | 'restarting'
    /** The answer to the restore request was lost; `/health` will tell how it went. */
    | 'lost'
    /** The restore failed after it changed the instance; the node stops and is not restarted. */
    | 'stopping'
    /** The answer was lost and the node serves as before: whether the restore ran is not known here. */
    | 'unknown'
    /** The restarted node answers: time to sign in again. */
    | 'back'
    /** The restore changed nothing (refused or failed early): the page shows the error as before. */
    | 'ended';

export interface RestoreFollowState {
    phase: RestoreFollowPhase;
    /** When the restore request was sent. */
    startedAt: number;
    /** When the restart began, as far as this tab knows. */
    restartingSince: number | null;
    /** The restore's answer said the signer service must be restarted too. */
    signerRestartRequired: boolean;
}

/** What one look at `/health` found. */
export type HealthObservation = 'running' | 'restarting' | 'serving' | 'unreachable';

/** The restore request's outcome, as far as the page knows it. */
export type RestoreAnswer =
    | { kind: 'ok'; body: unknown }
    | { kind: 'failed'; status: number; body: unknown }
    | { kind: 'lost' };

function field(body: unknown, name: string): unknown {
    return typeof body === 'object' && body !== null ? (body as Record<string, unknown>)[name] : undefined;
}

/** What a refused or failed restore's answer says beyond its error: the restore's own last line, and the keys it would set aside. */
export interface RestoreRefusal {
    verdict: string | null;
    keysSetAside: string[];
}

/** Reads the verdict and the keys set aside from a restore answer's body; an answer without them gives none. */
export function restoreRefusal(body: unknown): RestoreRefusal {
    const verdict = field(body, 'verdict');
    const aside = field(body, 'keysSetAside');
    return {
        verdict: typeof verdict === 'string' && verdict.trim() !== '' ? verdict : null,
        keysSetAside: Array.isArray(aside) ? aside.filter((entry): entry is string => typeof entry === 'string') : [],
    };
}

/** Beside the list of keys a restore would set aside, above the checkbox that accepts it. */
export const KEYS_SET_ASIDE_WARNING =
    'This backup is older than these keys. Restoring sets them aside: certificates they issued can no longer be revoked or renewed here. '
    + 'The keys stay in the pre-restore snapshot and the keystore .bak files.';

/** Reads one answer of `/health`: its status (null when the request itself failed) and its JSON body. */
export function classifyHealth(status: number | null, body: unknown): HealthObservation {
    if (status === 200) return field(body, 'restore') === 'running' ? 'running' : 'serving';
    if (status === 503 && field(body, 'code') === 'restore_restarting') return 'restarting';
    return 'unreachable';
}

/** The state right after the restore request was sent. */
export function startFollow(now: number): RestoreFollowState {
    return { phase: 'restoring', startedAt: now, restartingSince: null, signerRestartRequired: false };
}

/** Takes in the restore request's outcome. */
export function onRestoreAnswer(state: RestoreFollowState, answer: RestoreAnswer, now: number): RestoreFollowState {
    if (state.phase !== 'restoring' && state.phase !== 'restarting') return state;
    const signer = answer.kind !== 'lost' && field(answer.body, 'signerRestartRequired') === true;
    if (answer.kind === 'ok') {
        // An answer without `restarting` is from a server before this one: treat it as a restart.
        return { ...state, phase: 'restarting', restartingSince: state.restartingSince ?? now, signerRestartRequired: signer };
    }
    if (answer.kind === 'failed') {
        if (field(answer.body, 'stopping') === true) return { ...state, phase: 'stopping', signerRestartRequired: signer };
        return state.phase === 'restarting' ? state : { ...state, phase: 'ended' };
    }
    return state.phase === 'restarting' ? state : { ...state, phase: 'lost' };
}

/** Takes in one look at `/health`. */
export function onHealth(state: RestoreFollowState, seen: HealthObservation, now: number): RestoreFollowState {
    switch (state.phase) {
        case 'restoring':
            // The answer is still on its way; a restart seen first is taken as one.
            return seen === 'restarting' ? { ...state, phase: 'restarting', restartingSince: now } : state;
        case 'lost':
            if (seen === 'running') return state;
            if (seen === 'serving') return { ...state, phase: 'unknown' };
            return { ...state, phase: 'restarting', restartingSince: now };
        case 'restarting':
            return seen === 'serving' ? { ...state, phase: 'back' } : state;
        default:
            return state;
    }
}

/** True while the page should keep asking `/health`. */
export function shouldPoll(state: RestoreFollowState): boolean {
    return state.phase === 'restoring' || state.phase === 'restarting' || state.phase === 'lost';
}

/** True while requests from this tab are expected to be refused, so they raise no notices of their own. */
export function quietsOtherNotices(state: RestoreFollowState): boolean {
    return state.phase !== 'ended' && state.phase !== 'unknown';
}

/** What `/preview-restore` answers: the token the restore spends, and what the archive holds. */
export interface RestorePreview {
    confirmationToken: string;
    expiresInSeconds: number;
    fileName: string;
    sizeBytes: number;
    createdUtc: string;
    encrypted: boolean;
    manifest?: unknown;
    /** Why there is no manifest to show: an encrypted archive's is read only when the restore decrypts it. */
    manifestNote?: string | null;
}

/**
 * The lines of an archive's manifest worth showing before the restore, in order, for those the
 * manifest holds. The manifest is written with .NET's default names (PascalCase); camelCase is
 * read too.
 */
export function manifestSummary(manifest: unknown): { label: string; value: string }[] {
    const read = (name: string): unknown => {
        const pascal = field(manifest, name);
        return pascal !== undefined ? pascal : field(manifest, name.charAt(0).toLowerCase() + name.slice(1));
    };
    const rows: [string, string][] = [
        ['Taken', 'Timestamp'],
        ['Product version', 'ProductVersion'],
        ['Taken on host', 'MachineName'],
        ['Certificate authorities', 'CaCount'],
        ['Certificates', 'CertCount'],
        ['Users', 'UserCount'],
    ];
    const lines: { label: string; value: string }[] = [];
    for (const [label, name] of rows) {
        const value = read(name);
        if (typeof value === 'string' && value.length > 0) lines.push({ label, value });
        else if (typeof value === 'number') lines.push({ label, value: String(value) });
    }
    return lines;
}

/** The notices to show for the state at `now`, most important first. */
export function followNotices(state: RestoreFollowState, now: number): Notice[] {
    const notices: Notice[] = [];
    switch (state.phase) {
        case 'restoring':
            notices.push({
                severity: 'info',
                title: 'Restore running',
                detail: 'The restore is running. This node answers nothing else until it ends, which can take several minutes for a large instance.',
                remediation: 'Keep this tab open: it follows the restore and the restart.',
            });
            break;
        case 'lost':
            notices.push({
                severity: 'info',
                title: 'Checking how the restore went',
                detail: 'The answer to the restore was lost on its way here, perhaps by a proxy that timed out.',
                remediation: 'This tab is asking the node how the restore ended.',
            });
            break;
        case 'restarting':
        case 'back':
            if (state.restartingSince !== null && now - state.restartingSince >= RESTORE_NOT_BACK_MS && state.phase === 'restarting') {
                notices.push({
                    severity: 'warning',
                    title: 'The node has not come back',
                    detail: 'The node has not answered for over three minutes since the restore.',
                    remediation: "Check the service on the host: its log says why it has not started. This tab keeps checking.",
                });
            }
            notices.push({
                severity: 'info',
                title: 'Restarting after the restore',
                detail: 'The restore is complete. The node is restarting to run on the restored data.',
                remediation: 'This tab opens the sign-in page once the node answers again. Sign in again there.',
            });
            break;
        case 'stopping':
            notices.push({
                severity: 'error',
                title: 'Restore failed part way',
                detail: 'The restore failed after it changed this instance, which is now part restored. The node stops and does not start again by itself.',
                remediation: "Follow the restore's verdict on the host before starting the node.",
            });
            break;
        case 'unknown':
            notices.push({
                severity: 'warning',
                title: 'Outcome not known',
                detail: 'The node serves as before, but this tab could not learn whether the restore ran.',
                remediation: 'Look for the restore in the audit log before you try again.',
            });
            break;
        default:
            break;
    }
    if (state.signerRestartRequired && (state.phase === 'restarting' || state.phase === 'back')) {
        notices.push({
            severity: 'warning',
            title: 'Restart the signer service',
            detail: 'This install runs its signer as a service of its own, and the restore replaced its keystores.',
            remediation: 'Restart the signer service on its host now, or the node cannot sign once it is back.',
        });
    }
    return notices;
}
