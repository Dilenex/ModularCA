import { describe, expect, it } from 'vitest';
import {
    KEYS_SET_ASIDE_WARNING, RESTORE_NOT_BACK_MS, classifyHealth, followNotices, manifestSummary, onHealth, onRestoreAnswer, quietsOtherNotices,
    restoreRefusal, shouldPoll, startFollow, type HealthObservation, type RestoreFollowState,
} from '@adminui/pages/restoreFollow';

/**
 * How the Backup & Restore page follows a restore it started: the restore's answer and what
 * `/health` says take it from "running" to "restarting" to the sign-in page of the restarted node,
 * and never to sign-in against the process that is about to end.
 */

const words = (text: string | undefined) => (text ?? '').split(/\s+/).filter(Boolean).length;

const run = (state: RestoreFollowState, seen: HealthObservation[], from = 1_000): RestoreFollowState =>
    seen.reduce((s, o, i) => onHealth(s, o, from + i * 2_000), state);

describe('reading /health', () => {
    it('tells the running restore, the ending process, the restarted node and no answer apart', () => {
        expect(classifyHealth(200, { status: 'healthy', restore: 'running' })).toBe('running');
        expect(classifyHealth(200, { status: 'healthy', roles: ['Control'] })).toBe('serving');
        expect(classifyHealth(503, { code: 'restore_restarting' })).toBe('restarting');
        // A proxy's 502 or 503, or no answer at all, while the process is gone.
        expect(classifyHealth(503, null)).toBe('unreachable');
        expect(classifyHealth(502, 'Bad Gateway')).toBe('unreachable');
        expect(classifyHealth(null, null)).toBe('unreachable');
    });
});

describe('following a restore', () => {
    it('goes from running to restarting to back, and only a fresh process sends it to sign-in', () => {
        let s = startFollow(0);
        expect(s.phase).toBe('restoring');
        expect(shouldPoll(s)).toBe(true);
        s = run(s, ['running', 'running']);
        expect(s.phase).toBe('restoring');

        s = onRestoreAnswer(s, { kind: 'ok', body: { restarting: true, signerRestartRequired: false } }, 10_000);
        expect(s.phase).toBe('restarting');
        expect(s.restartingSince).toBe(10_000);
        // The old process says it is restarting, then nothing answers: still waiting.
        s = run(s, ['restarting', 'unreachable', 'unreachable'], 12_000);
        expect(s.phase).toBe('restarting');
        s = onHealth(s, 'serving', 20_000);
        expect(s.phase).toBe('back');
        expect(shouldPoll(s)).toBe(false);
    });

    it('takes a restart seen before the answer arrived as one, and keeps it when the answer comes', () => {
        let s = run(startFollow(0), ['running', 'restarting']);
        expect(s.phase).toBe('restarting');
        s = onRestoreAnswer(s, { kind: 'ok', body: { restarting: true, signerRestartRequired: true } }, 9_000);
        expect(s.phase).toBe('restarting');
        expect(s.restartingSince).toBe(3_000);
        expect(s.signerRestartRequired).toBe(true);
    });

    it('ends without polling when the restore changed nothing, so the page shows the error', () => {
        const s = onRestoreAnswer(startFollow(0), { kind: 'failed', status: 409, body: { error: 'Restore refused' } }, 5_000);
        expect(s.phase).toBe('ended');
        expect(shouldPoll(s)).toBe(false);
        expect(quietsOtherNotices(s)).toBe(false);
        expect(followNotices(s, 5_000)).toEqual([]);
    });

    it('stops with a critical notice when the restore failed part way, and does not go to sign-in', () => {
        const s = onRestoreAnswer(startFollow(0), { kind: 'failed', status: 500, body: { stopping: true, signerRestartRequired: true } }, 5_000);
        expect(s.phase).toBe('stopping');
        expect(shouldPoll(s)).toBe(false);
        const notices = followNotices(s, 5_000);
        expect(notices).toHaveLength(1);
        expect(notices[0].severity).toBe('error');
    });

    it('asks /health how a restore whose answer was lost ended', () => {
        const lost = onRestoreAnswer(startFollow(0), { kind: 'lost' }, 5_000);
        expect(lost.phase).toBe('lost');
        expect(shouldPoll(lost)).toBe(true);
        expect(run(lost, ['running']).phase).toBe('lost');
        expect(run(lost, ['running', 'restarting']).phase).toBe('restarting');
        expect(run(lost, ['unreachable']).phase).toBe('restarting');
        expect(run(lost, ['unreachable', 'serving']).phase).toBe('back');
        // Serving with no restart seen: whether it ran is not known here.
        const unknown = run(lost, ['serving']);
        expect(unknown.phase).toBe('unknown');
        expect(shouldPoll(unknown)).toBe(false);
        expect(followNotices(unknown, 9_000)[0].severity).toBe('warning');
    });
});

describe('what the page says', () => {
    it('says the node has not come back after three minutes, in amber, and keeps waiting', () => {
        const s = onRestoreAnswer(startFollow(0), { kind: 'ok', body: { restarting: true } }, 10_000);
        expect(followNotices(s, 10_000 + RESTORE_NOT_BACK_MS - 1).map((n) => n.severity)).toEqual(['info']);
        const late = followNotices(s, 10_000 + RESTORE_NOT_BACK_MS);
        expect(late.map((n) => n.severity)).toEqual(['warning', 'info']);
        expect(late[0].title).toBe('The node has not come back');
        expect(shouldPoll(s)).toBe(true);
    });

    it('tells the operator of a split install to restart the signer service', () => {
        const s = onRestoreAnswer(startFollow(0), { kind: 'ok', body: { restarting: true, signerRestartRequired: true } }, 10_000);
        const notices = followNotices(s, 10_000);
        expect(notices.map((n) => n.title)).toEqual(['Restarting after the restore', 'Restart the signer service']);
        expect(notices[1].severity).toBe('warning');
        const single = onRestoreAnswer(startFollow(0), { kind: 'ok', body: { restarting: true, signerRestartRequired: false } }, 10_000);
        expect(followNotices(single, 10_000).map((n) => n.title)).toEqual(['Restarting after the restore']);
    });

    it('keeps every notice to 20-40 words and quiets other notices while it follows', () => {
        const states: RestoreFollowState[] = [
            startFollow(0),
            onRestoreAnswer(startFollow(0), { kind: 'lost' }, 1),
            onRestoreAnswer(startFollow(0), { kind: 'ok', body: { signerRestartRequired: true } }, 1),
            onRestoreAnswer(startFollow(0), { kind: 'failed', status: 500, body: { stopping: true } }, 1),
            run(onRestoreAnswer(startFollow(0), { kind: 'lost' }, 1), ['serving']),
        ];
        for (const s of states) {
            for (const notice of followNotices(s, 1 + RESTORE_NOT_BACK_MS)) {
                const count = words(notice.detail) + words(notice.remediation);
                expect(count, notice.title).toBeGreaterThanOrEqual(20);
                expect(count, notice.title).toBeLessThanOrEqual(40);
            }
        }
        expect(quietsOtherNotices(startFollow(0))).toBe(true);
        expect(quietsOtherNotices(states[2])).toBe(true);
    });
});

describe('the archive shown before the restore', () => {
    it('lists the manifest lines it holds, in either name case', () => {
        expect(manifestSummary({ Timestamp: '2026-12-01T02:00:00Z', ProductVersion: '0.4.7', CaCount: 3, CertCount: 120, UserCount: 0, Other: 'x' })).toEqual([
            { label: 'Taken', value: '2026-12-01T02:00:00Z' },
            { label: 'Product version', value: '0.4.7' },
            { label: 'Certificate authorities', value: '3' },
            { label: 'Certificates', value: '120' },
            { label: 'Users', value: '0' },
        ]);
        expect(manifestSummary({ productVersion: '0.4.6' })).toEqual([{ label: 'Product version', value: '0.4.6' }]);
        expect(manifestSummary(null)).toEqual([]);
        expect(manifestSummary('not a manifest')).toEqual([]);
    });
});

describe('restoreRefusal', () => {
    it('reads the verdict and the keys set aside', () => {
        expect(restoreRefusal({ verdict: 'RESTORE: REFUSED (x). Nothing was changed.', keysSetAside: ["CA 'Root': the archive does not have it.", 7] }))
            .toEqual({ verdict: 'RESTORE: REFUSED (x). Nothing was changed.', keysSetAside: ["CA 'Root': the archive does not have it."] });
    });

    it('gives none for an answer without them', () => {
        expect(restoreRefusal(null)).toEqual({ verdict: null, keysSetAside: [] });
        expect(restoreRefusal({ verdict: ' ', keysSetAside: 'no' })).toEqual({ verdict: null, keysSetAside: [] });
    });

    it('keeps the warning within the length of a notice', () => {
        const words = KEYS_SET_ASIDE_WARNING.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });
});
