/**
 * The user's last real input, for the server's idle timeout.
 *
 * A console tab polls in the background, and every poll can rotate the refresh token, so the
 * server no longer counts a refresh as activity: the client reports how long ago the user last
 * did something, and only that keeps the session alive. Input means a press of the pointer, a
 * key, a touch, a turn of the wheel, a click (which is all a screen reader, voice control or
 * switch access may deliver) or text entered (dictation, some input methods, autofill), from the
 * user (`isTrusted`; `element.click()` from script is not). Mouse movement alone, `scroll` (also
 * fired by script and by layout changes), timers, polls and visibility changes are not input.
 *
 * The time lives in localStorage, so every tab of the origin reads and writes the same value:
 * input in one tab keeps the others alive, whichever tab does the refresh. It is read when a
 * refresh is sent, so no copy is kept in memory. Writes are throttled to one per
 * {@link ACTIVITY_WRITE_INTERVAL_MS} across all tabs; the tab's own last write is checked first,
 * so a stream of events does not read storage for each one.
 *
 * When the server ends a session for idleness, the tab that learns it leaves a marker
 * ({@link SIGNED_OUT_KEY}); the other tabs see it as a `storage` event and go to the sign-in
 * page too, which reads it to say why.
 */

/** localStorage key holding the last input, as epoch milliseconds. */
export const LAST_ACTIVITY_KEY = 'modularca.lastActivityAt';

/** localStorage key set when the server ended the session for idleness. */
export const SIGNED_OUT_KEY = 'modularca.signedOut';

/** At most one write of the activity time in this long. */
export const ACTIVITY_WRITE_INTERVAL_MS = 15_000;

/** A sign-out marker older than this is not shown: the next person at a shared workstation is not greeted with it. */
export const SIGNED_OUT_NOTICE_MAX_AGE_MS = 60 * 60 * 1000;

/** The DOM events that count as the user doing something. */
export const ACTIVITY_EVENTS: readonly string[] = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'click', 'input'];

/** The part of Storage this module uses. */
export type ActivityStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/** The part of an event the recorder looks at. */
export interface ActivityEventLike {
    type: string;
    isTrusted?: boolean;
}

/** Why the last session ended, as the sign-in page shows it. */
export interface SignedOutNotice {
    reason: 'idle';
    /** The idle timeout in minutes, or null when the server did not say. */
    minutes: number | null;
}

/** localStorage, or null where there is none (a test, a locked-down browser). */
export function browserStorage(): ActivityStorage | null {
    try {
        return typeof localStorage === 'undefined' ? null : localStorage;
    } catch {
        return null;
    }
}

/**
 * Records input into `storage()` and reads it back. `storage` is a function so the store is
 * looked up at each use; `now` is injectable for tests. `onWrite` runs after each write this
 * recorder makes, so at most once per {@link ACTIVITY_WRITE_INTERVAL_MS}.
 */
export function createActivityRecorder(
    storage: () => ActivityStorage | null = browserStorage,
    now: () => number = Date.now,
    onWrite?: () => void,
) {
    let lastWrite: number | null = null;

    function lastActivity(): number | null {
        try {
            const value = Number(storage()?.getItem(LAST_ACTIVITY_KEY));
            return Number.isFinite(value) && value > 0 ? value : null;
        } catch {
            return null;
        }
    }

    /** Notes input at `at`, unless this tab or another wrote in the last {@link ACTIVITY_WRITE_INTERVAL_MS}. */
    function record(at: number = now()): void {
        if (lastWrite !== null && Math.abs(at - lastWrite) < ACTIVITY_WRITE_INTERVAL_MS) return;
        const last = lastActivity();
        if (last !== null && Math.abs(at - last) < ACTIVITY_WRITE_INTERVAL_MS) return;
        try {
            storage()?.setItem(LAST_ACTIVITY_KEY, String(at));
        } catch {
            return; /* storage full or blocked: the session then ends at the idle timeout */
        }
        lastWrite = at;
        onWrite?.();
    }

    /** Records `event` when it is user input of one of the {@link ACTIVITY_EVENTS} types. */
    function onEvent(event: ActivityEventLike): void {
        if (event.isTrusted !== true || !ACTIVITY_EVENTS.includes(event.type)) return;
        record();
    }

    /** Listens for input on `target` (capturing, passive); returns the unsubscribe. */
    function attach(target: Pick<EventTarget, 'addEventListener' | 'removeEventListener'>): () => void {
        const handler = (e: Event) => onEvent(e);
        const options: AddEventListenerOptions = { capture: true, passive: true };
        for (const type of ACTIVITY_EVENTS) target.addEventListener(type, handler, options);
        return () => {
            for (const type of ACTIVITY_EVENTS) target.removeEventListener(type, handler, options);
        };
    }

    /**
     * Whole milliseconds since the last input, by this browser's clock, for the refresh request;
     * undefined when none is known. Never negative.
     */
    function idleMs(): number | undefined {
        const last = lastActivity();
        return last === null ? undefined : Math.max(0, Math.round(now() - last));
    }

    return { record, onEvent, attach, lastActivity, idleMs };
}

/** Leaves the marker that the session ended for idleness after `minutes` (null when unknown). */
export function markSignedOutIdle(storage: ActivityStorage | null, minutes: number | null, at: number = Date.now()): void {
    try {
        storage?.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'idle', minutes, at }));
    } catch { /* the sign-in page then shows no reason */ }
}

/**
 * The marker left by {@link markSignedOutIdle}, or null when there is none, it is malformed, or
 * it is older than {@link SIGNED_OUT_NOTICE_MAX_AGE_MS} at `now`.
 */
export function readSignedOut(storage: ActivityStorage | null = browserStorage(), now: number = Date.now()): SignedOutNotice | null {
    try {
        const raw = storage?.getItem(SIGNED_OUT_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw) as { reason?: unknown; minutes?: unknown; at?: unknown };
        if (parsed?.reason !== 'idle') return null;
        if (typeof parsed.at !== 'number' || now - parsed.at > SIGNED_OUT_NOTICE_MAX_AGE_MS) return null;
        const minutes = typeof parsed.minutes === 'number' && Number.isFinite(parsed.minutes) && parsed.minutes > 0
            ? Math.round(parsed.minutes)
            : null;
        return { reason: 'idle', minutes };
    } catch {
        return null;
    }
}

/** Removes the marker: a new session has begun. */
export function clearSignedOut(storage: ActivityStorage | null = browserStorage()): void {
    try {
        storage?.removeItem(SIGNED_OUT_KEY);
    } catch { /* nothing to clear */ }
}

/** The sign-in page's line for a session that ended for idleness. */
export function signedOutMessage(notice: SignedOutNotice): string {
    const span = notice.minutes === null
        ? 'a period'
        : `${notice.minutes} ${notice.minutes === 1 ? 'minute' : 'minutes'}`;
    return `Signed out after ${span} without activity. Sign in again to continue.`;
}

/** Whether a `storage` event says another tab's session just ended for idleness. */
export function isIdleSignOutEvent(key: string | null, newValue: string | null): boolean {
    return key === SIGNED_OUT_KEY && !!newValue;
}
