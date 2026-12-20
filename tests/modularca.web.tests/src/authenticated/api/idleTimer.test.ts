import { afterEach, describe, expect, it, vi } from 'vitest';
import {
    IDLE_TIMEOUT_KEY,
    IDLE_WARNING_MS,
    MINIMUM_IDLE_MINUTES,
    createIdleTimer,
    effectiveIdleMinutes,
    idleState,
    nextBoundary,
    readIdleTimeoutMinutes,
    writeIdleTimeoutMinutes,
} from '@shared-auth/api/idleTimer';

/**
 * The idle timer's model: the deadline is the last input plus the timeout, the warning a minute
 * before, nothing at all without a session or with a timeout of 0, and one timer re-armed to the
 * next boundary from the clock and the shared state each time it is asked.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
}

const T0 = Date.parse('2026-12-19T12:00:00Z');
const MIN = 60_000;

describe('idle state', () => {
    it('counts the deadline from the last input', () => {
        expect(idleState(T0, T0 - 2 * MIN, 30, true, T0)).toEqual({ phase: 'active', deadline: T0 + 28 * MIN });
    });

    it('warns in the last minute and expires at the deadline', () => {
        const last = T0 - 30 * MIN;
        expect(idleState(last + 30 * MIN - IDLE_WARNING_MS - 1, last, 30, true, T0).phase).toBe('active');
        expect(idleState(last + 30 * MIN - IDLE_WARNING_MS, last, 30, true, T0).phase).toBe('warning');
        expect(idleState(last + 30 * MIN - 1, last, 30, true, T0).phase).toBe('warning');
        expect(idleState(last + 30 * MIN, last, 30, true, T0).phase).toBe('expired');
    });

    it('is off with no timeout, a timeout of 0, or no session', () => {
        expect(idleState(T0, T0 - 99 * MIN, null, true, T0)).toEqual({ phase: 'off', deadline: null });
        expect(idleState(T0, T0 - 99 * MIN, 0, true, T0)).toEqual({ phase: 'off', deadline: null });
        expect(idleState(T0, T0 - 99 * MIN, 5, false, T0)).toEqual({ phase: 'off', deadline: null });
    });

    it('counts from when the tab started when no input is known', () => {
        expect(idleState(T0 + MIN, null, 5, true, T0)).toEqual({ phase: 'active', deadline: T0 + 5 * MIN });
    });

    it('names the next boundary', () => {
        expect(nextBoundary({ phase: 'active', deadline: T0 + 5 * MIN }, T0)).toBe(4 * MIN);
        expect(nextBoundary({ phase: 'warning', deadline: T0 + 30_000 }, T0)).toBe(30_000);
        expect(nextBoundary({ phase: 'expired', deadline: T0 }, T0)).toBeNull();
        expect(nextBoundary({ phase: 'off', deadline: null }, T0)).toBeNull();
    });

    it('stores the timeout the server sent, and reads 0 or junk as none', () => {
        const storage = new MemoryStorage();
        writeIdleTimeoutMinutes(storage, 15);
        expect(readIdleTimeoutMinutes(storage)).toBe(15);
        writeIdleTimeoutMinutes(storage, 0);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('0');
        expect(readIdleTimeoutMinutes(storage)).toBeNull();
        storage.setItem(IDLE_TIMEOUT_KEY, 'soon');
        expect(readIdleTimeoutMinutes(storage)).toBeNull();
        writeIdleTimeoutMinutes(storage, null);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBeNull();
    });
});

describe('idle timer', () => {
    afterEach(() => { vi.useRealTimers(); });

    function setup(timeout: number | null = 5) {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
        vi.setSystemTime(T0);
        const shared = { last: T0 as number | null, timeout, session: true };
        const expired = vi.fn();
        const timer = createIdleTimer({
            now: Date.now,
            timeoutMinutes: () => shared.timeout,
            lastActivity: () => shared.last,
            hasSession: () => shared.session,
            onExpired: expired,
        });
        const phases: string[] = [];
        timer.subscribe((s) => phases.push(s.phase));
        return { shared, expired, timer, phases };
    }

    it('runs to the warning, then the deadline, with one timer', async () => {
        const { expired, timer, phases } = setup();
        timer.recompute();
        expect(vi.getTimerCount()).toBe(1);

        await vi.advanceTimersByTimeAsync(4 * MIN - 1);
        expect(timer.state().phase).toBe('active');
        await vi.advanceTimersByTimeAsync(1);
        expect(timer.state().phase).toBe('warning');
        expect(vi.getTimerCount()).toBe(1);
        expect(expired).not.toHaveBeenCalled();

        await vi.advanceTimersByTimeAsync(IDLE_WARNING_MS);
        expect(phases).toEqual(['active', 'warning', 'expired']);
        expect(expired).toHaveBeenCalledTimes(1);
        expect(vi.getTimerCount()).toBe(0);
    });

    it('input in another tab during the warning closes it, once recomputed', async () => {
        const { shared, timer } = setup();
        timer.recompute();
        await vi.advanceTimersByTimeAsync(4 * MIN + 10_000);
        expect(timer.state().phase).toBe('warning');

        shared.last = Date.now();
        timer.recompute();
        expect(timer.state()).toEqual({ phase: 'active', deadline: Date.now() + 5 * MIN });
    });

    it('a recompute after sleeping past the deadline expires at once', () => {
        const { expired, timer } = setup();
        timer.recompute();
        vi.setSystemTime(T0 + 6 * MIN);
        expect(timer.recompute().phase).toBe('expired');
        expect(expired).toHaveBeenCalledTimes(1);
    });

    it('arms nothing and never expires with a timeout of 0', async () => {
        const { expired, timer } = setup(null);
        timer.recompute();
        expect(vi.getTimerCount()).toBe(0);
        await vi.advanceTimersByTimeAsync(24 * 60 * MIN);
        expect(timer.recompute().phase).toBe('off');
        expect(expired).not.toHaveBeenCalled();
    });

    it('check computes without side effects', () => {
        const { expired, timer, phases } = setup();
        expect(timer.check(T0 + 10 * MIN).phase).toBe('expired');
        expect(expired).not.toHaveBeenCalled();
        expect(phases).toEqual([]);
        expect(vi.getTimerCount()).toBe(0);
    });

    it('a very long timeout waits no longer than a browser timer can', () => {
        const { timer } = setup(60 * 24 * 365);
        timer.recompute();
        expect(vi.getTimerCount()).toBe(1);
        vi.advanceTimersByTime(MIN);
        expect(timer.state().phase).toBe('active');
    });

    it('dispose stops the timer and the subscribers', async () => {
        const { expired, timer } = setup();
        timer.recompute();
        timer.dispose();
        await vi.advanceTimersByTimeAsync(10 * MIN);
        expect(expired).not.toHaveBeenCalled();
    });
});

describe('the timeout in force for a stored value', () => {
    it('follows the server: 0 or less is none, a value under the minimum runs as the minimum', () => {
        expect(MINIMUM_IDLE_MINUTES).toBe(5);
        expect(effectiveIdleMinutes(0)).toBe(0);
        expect(effectiveIdleMinutes(-3)).toBe(0);
        expect(effectiveIdleMinutes(1)).toBe(5);
        expect(effectiveIdleMinutes(5)).toBe(5);
        expect(effectiveIdleMinutes(30)).toBe(30);
    });

    it('is null for anything that is not a number', () => {
        expect(effectiveIdleMinutes(undefined)).toBeNull();
        expect(effectiveIdleMinutes(null)).toBeNull();
        expect(effectiveIdleMinutes('30')).toBeNull();
        expect(effectiveIdleMinutes(Number.NaN)).toBeNull();
    });
});
