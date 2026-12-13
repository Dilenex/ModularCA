/**
 * The answers a node gives while a restore started from its console runs, or after that restore
 * changed the instance and the node restarts: 503 with the code `restore_running` or
 * `restore_restarting` (NodeRestoreGate on the server). Every request a page makes meanwhile gets
 * one, so the client turns them into at most one notice per tab in a while, and none in the tab
 * that follows the restore itself.
 */
import type { Notice } from '@shared/notifications/notice';

export const RESTORE_RUNNING_CODE = 'restore_running';
export const RESTORE_RESTARTING_CODE = 'restore_restarting';

export type RestoreGateCode = typeof RESTORE_RUNNING_CODE | typeof RESTORE_RESTARTING_CODE;

/** How long after one notice about the restore the next is held back, in this tab. */
export const RESTORE_NOTICE_WINDOW_MS = 60_000;

/** The restore code of a refused request, or null for any other failure. */
export function restoreGateCode(problem: { status: number; code?: string }): RestoreGateCode | null {
    if (problem.status !== 503) return null;
    return problem.code === RESTORE_RUNNING_CODE || problem.code === RESTORE_RESTARTING_CODE ? problem.code : null;
}

/** The notice for a refused request: what is happening and what to do, with no error tone. */
export function restoreGateNotice(code: RestoreGateCode): Notice {
    return code === RESTORE_RUNNING_CODE
        ? {
            severity: 'info',
            title: 'Restore running',
            detail: 'A restore of this instance is running on this node, which answers nothing else until it ends.',
            remediation: 'Try again in a few minutes, once the restore has ended.',
        }
        : {
            severity: 'info',
            title: 'Restarting after a restore',
            detail: 'A restore changed this instance, and the node is restarting to run on the restored data.',
            remediation: 'Sign in again once the node answers. Nothing was saved from this tab meanwhile.',
        };
}

/** What the client does with a failed request: its usual error toast, a restore notice, or nothing. */
export type RestoreGateDecision =
    | { kind: 'other' }
    | { kind: 'notice'; notice: Notice }
    | { kind: 'quiet' };

/** The per-tab state behind {@link RestoreGateDecision}. */
export interface RestoreGateToasts {
    /** Decides for one failed request at `nowMs`. */
    decide(problem: { status: number; code?: string }, nowMs: number): RestoreGateDecision;
    /** True while this tab follows a restore it started and shows its own progress: no notices for server failures then. */
    setFollowing(following: boolean): void;
}

/** Creates the per-tab state; the client uses the one {@link restoreGateToasts}. */
export function createRestoreGateToasts(windowMs: number = RESTORE_NOTICE_WINDOW_MS): RestoreGateToasts {
    let following = false;
    let lastShownAt: number | null = null;
    let lastCode: RestoreGateCode | null = null;
    return {
        decide(problem, nowMs) {
            // The tab following a restore shows its own progress, and a node that is restarting
            // or a proxy in front of it answers 502 or 503 without a restore code meanwhile.
            if (following && problem.status >= 500) return { kind: 'quiet' };
            const code = restoreGateCode(problem);
            if (!code) return { kind: 'other' };
            // A change from running to restarting is news; the same again within the window is not.
            if (lastShownAt !== null && code === lastCode && nowMs - lastShownAt < windowMs) return { kind: 'quiet' };
            lastShownAt = nowMs;
            lastCode = code;
            return { kind: 'notice', notice: restoreGateNotice(code) };
        },
        setFollowing(value) {
            following = value;
        },
    };
}

/** This tab's state, shared by every request the client makes. */
export const restoreGateToasts: RestoreGateToasts = createRestoreGateToasts();
