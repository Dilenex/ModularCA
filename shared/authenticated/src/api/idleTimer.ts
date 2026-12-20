/**
 * The console's idle timer: the session ends at the user's last input plus the idle timeout, with
 * a warning one minute before. The server checks the same rule when the access token is renewed;
 * this timer is what makes the sign-out happen at the set time.
 *
 * Everything it reads is shared by the tabs of the origin: the last input (./activity), the
 * timeout the server last sent ({@link IDLE_TIMEOUT_KEY}) and the session tokens. So every tab
 * computes the same deadline, and input in one tab moves it in all of them. One timer per tab runs
 * to the next boundary (the warning, then the deadline) and the state is computed again from the
 * clock and storage when it fires, and whenever the caller says something may have changed (a
 * `storage` event, the tab becoming visible, the page shown again).
 */

/** localStorage key holding the idle timeout in force, in minutes (0 = none), as the server last sent it or the Settings page last saved it. */
export const IDLE_TIMEOUT_KEY = 'modularca.idleTimeoutMinutes';

/** The warning comes this long before the sign-out. */
export const IDLE_WARNING_MS = 60_000;

/** The longest a browser timer can wait; a longer wait fires at once. */
const MAX_TIMER_MS = 2_147_483_647;

export type IdlePhase = 'off' | 'active' | 'warning' | 'expired';

export interface IdleState {
    phase: IdlePhase;
    /** When the session ends without further input, in epoch milliseconds; null when off. */
    deadline: number | null;
}

type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/** The stored idle timeout in minutes, or null when there is none, it is 0, or it is not a positive number. */
export function readIdleTimeoutMinutes(storage: Store | null): number | null {
    try {
        const value = Number(storage?.getItem(IDLE_TIMEOUT_KEY));
        return Number.isFinite(value) && value > 0 ? value : null;
    } catch {
        return null;
    }
}

/** The shortest idle timeout other than 0 (SessionLifetime.MinimumIdleMinutes on the server). */
export const MINIMUM_IDLE_MINUTES = 5;

/**
 * The idle timeout in force for a stored value, by the server's rule (SessionIdle.Effective):
 * 0 (none) for 0 or less, otherwise at least {@link MINIMUM_IDLE_MINUTES}. Null when `stored` is
 * not a number.
 */
export function effectiveIdleMinutes(stored: unknown): number | null {
    const minutes = typeof stored === 'number' ? stored : Number.NaN;
    if (!Number.isFinite(minutes)) return null;
    return minutes <= 0 ? 0 : Math.max(Math.round(minutes), MINIMUM_IDLE_MINUTES);
}

/** Stores the idle timeout the server sent; null removes it. */
export function writeIdleTimeoutMinutes(storage: Store | null, minutes: number | null): void {
    try {
        if (minutes === null || !Number.isFinite(minutes)) storage?.removeItem(IDLE_TIMEOUT_KEY);
        else storage?.setItem(IDLE_TIMEOUT_KEY, String(Math.max(0, Math.round(minutes))));
    } catch { /* the server's check still applies */ }
}

/**
 * The idle state at `now`. Off without a session or a timeout. The deadline counts from the last
 * input, or from `baseline` (when this tab started) when no input is known.
 */
export function idleState(
    now: number,
    lastActivity: number | null,
    timeoutMinutes: number | null,
    hasSession: boolean,
    baseline: number,
): IdleState {
    if (!hasSession || !timeoutMinutes) return { phase: 'off', deadline: null };
    const deadline = (lastActivity ?? baseline) + timeoutMinutes * 60_000;
    if (now >= deadline) return { phase: 'expired', deadline };
    if (now >= deadline - IDLE_WARNING_MS) return { phase: 'warning', deadline };
    return { phase: 'active', deadline };
}

/** Milliseconds from `now` to the next change of phase, or null when none is coming. */
export function nextBoundary(state: IdleState, now: number): number | null {
    if (state.deadline === null) return null;
    if (state.phase === 'active') return state.deadline - IDLE_WARNING_MS - now;
    if (state.phase === 'warning') return state.deadline - now;
    return null;
}

export interface IdleTimerDeps {
    now(): number;
    timeoutMinutes(): number | null;
    lastActivity(): number | null;
    hasSession(): boolean;
    /** Called each time the state is computed as expired. */
    onExpired(): void;
    setTimer?(fn: () => void, ms: number): unknown;
    clearTimer?(handle: unknown): void;
}

/**
 * The timer. {@link check} computes the state without side effects; {@link recompute} computes it,
 * tells subscribers when it changed, re-arms the one timer, and calls `onExpired` when the deadline
 * has passed.
 */
export function createIdleTimer(deps: IdleTimerDeps) {
    const setTimer = deps.setTimer ?? ((fn: () => void, ms: number) => setTimeout(fn, ms));
    const clearTimer = deps.clearTimer ?? ((handle: unknown) => clearTimeout(handle as ReturnType<typeof setTimeout>));
    const baseline = deps.now();
    const listeners = new Set<(state: IdleState) => void>();
    let current: IdleState = { phase: 'off', deadline: null };
    let timer: unknown = null;

    function check(at: number = deps.now()): IdleState {
        return idleState(at, deps.lastActivity(), deps.timeoutMinutes(), deps.hasSession(), baseline);
    }

    function recompute(): IdleState {
        if (timer !== null) {
            clearTimer(timer);
            timer = null;
        }
        const now = deps.now();
        const next = check(now);
        const changed = next.phase !== current.phase || next.deadline !== current.deadline;
        current = next;
        if (changed) for (const listener of listeners) listener(next);
        if (next.phase === 'expired') {
            deps.onExpired();
            return next;
        }
        const wait = nextBoundary(next, now);
        if (wait !== null) timer = setTimer(() => { timer = null; recompute(); }, Math.min(Math.max(0, wait), MAX_TIMER_MS));
        return next;
    }

    /** The state as last computed. */
    function state(): IdleState {
        return current;
    }

    /** Calls `listener` whenever the computed state changes; returns the unsubscribe. */
    function subscribe(listener: (state: IdleState) => void): () => void {
        listeners.add(listener);
        return () => { listeners.delete(listener); };
    }

    function dispose(): void {
        if (timer !== null) clearTimer(timer);
        timer = null;
        listeners.clear();
    }

    return { check, recompute, state, subscribe, dispose };
}

export type IdleTimer = ReturnType<typeof createIdleTimer>;
