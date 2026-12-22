/**
 * The user's last real input, for the server's idle timeout.
 *
 * A console tab polls in the background, and every poll can rotate the refresh token, so the
 * server no longer counts a refresh as activity: the client reports how long ago the user last
 * did something, and only that keeps the session alive. Input means a press of the pointer, a
 * key, a touch, a turn of the wheel, a click (which is all a screen reader, voice control or
 * switch access may deliver) or text entered (dictation, some input methods, autofill), from the
 * user (`isTrusted`; `element.click()` from script is not). Mouse movement alone, `scroll` (also
 * fired by script and by layout changes), a held key repeating, timers, polls and visibility
 * changes are not input.
 *
 * The time lives in localStorage, so every tab of the origin reads and writes the same value:
 * input in one tab keeps the others alive, whichever tab does the refresh. It is read when a
 * refresh is sent, so no copy is kept in memory. Writes are throttled to one per
 * {@link ACTIVITY_WRITE_INTERVAL_MS} across all tabs; the tab's own last write is checked first,
 * so a stream of events does not read storage for each one.
 *
 * When the session ends for idleness, or the server ends every session of the account because a
 * renewal (refresh) token was presented twice, the tab that learns it leaves a marker
 * ({@link SIGNED_OUT_KEY}); the other tabs see it as a `storage` event and go to the sign-in
 * page too, which reads it to say why. Input on the idle warning itself
 * ({@link IDLE_WARNING_ATTRIBUTE}) is not recorded here: the warning's own buttons decide.
 */

/** localStorage key holding the last input, as epoch milliseconds. */
export const LAST_ACTIVITY_KEY = 'modularca.lastActivityAt';

/** localStorage key set when the server ended the session for idleness or for refresh-token reuse. */
export const SIGNED_OUT_KEY = 'modularca.signedOut';

/** At most one write of the activity time in this long. */
export const ACTIVITY_WRITE_INTERVAL_MS = 15_000;

/** A sign-out marker older than this is not shown: the next person at a shared workstation is not greeted with it. */
export const SIGNED_OUT_NOTICE_MAX_AGE_MS = 60 * 60 * 1000;

/** Input inside an element carrying this attribute (the idle warning) is not recorded. */
export const IDLE_WARNING_ATTRIBUTE = 'data-idle-warning';

/** The DOM events that count as the user doing something. */
export const ACTIVITY_EVENTS: readonly string[] = ['pointerdown', 'keydown', 'wheel', 'touchstart', 'click', 'input'];

/** The part of Storage this module uses. */
export type ActivityStorage = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>;

/** The part of an event the recorder looks at. */
export interface ActivityEventLike {
    type: string;
    isTrusted?: boolean;
    target?: unknown;
    /** Set on a keydown the keyboard repeats while the key is held. */
    repeat?: boolean;
}

/** Whether `target` is inside the idle warning. */
function insideIdleWarning(target: unknown): boolean {
    const closest = (target as { closest?: (selector: string) => unknown } | null | undefined)?.closest;
    return typeof closest === 'function' && closest.call(target, `[${IDLE_WARNING_ATTRIBUTE}]`) != null;
}

/**
 * Why the last session ended, as the sign-in page shows it: `idle`, with the idle timeout in
 * minutes (null when the server did not say), `reuse`, when the server refused a refresh
 * because its token had already been rotated and ended every session of the account, or
 * `factor_setup`, when a first authenticator set up from a session confined to factor setup
 * ended every session of the account.
 */
export type SignedOutNotice =
    | { reason: 'idle'; minutes: number | null }
    | { reason: 'reuse' }
    | { reason: 'factor_setup' };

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
 * recorder makes, so at most once per {@link ACTIVITY_WRITE_INTERVAL_MS}. `mayRecord`, asked
 * before a write, can refuse it: input that wakes a session already past its idle deadline is
 * not activity.
 */
export function createActivityRecorder(
    storage: () => ActivityStorage | null = browserStorage,
    now: () => number = Date.now,
    onWrite?: () => void,
    mayRecord?: (at: number) => boolean,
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

    function write(at: number): boolean {
        try {
            storage()?.setItem(LAST_ACTIVITY_KEY, String(at));
        } catch {
            return false; /* storage full or blocked: the session then ends at the idle timeout */
        }
        lastWrite = at;
        return true;
    }

    /**
     * Notes input at `at`, unless this tab or another wrote in the last
     * {@link ACTIVITY_WRITE_INTERVAL_MS}, or `mayRecord` refuses it.
     */
    function record(at: number = now()): void {
        if (lastWrite !== null && Math.abs(at - lastWrite) < ACTIVITY_WRITE_INTERVAL_MS) return;
        const last = lastActivity();
        if (last !== null && Math.abs(at - last) < ACTIVITY_WRITE_INTERVAL_MS) return;
        if (mayRecord && !mayRecord(at)) return;
        if (write(at)) onWrite?.();
    }

    /** Notes activity at `at` whatever was written before: a sign-in, or "Stay signed in". */
    function reset(at: number = now()): void {
        write(at);
    }

    /**
     * Records `event` when it is user input of one of the {@link ACTIVITY_EVENTS} types, outside the
     * idle warning, and not a key repeating while held.
     */
    function onEvent(event: ActivityEventLike): void {
        if (event.isTrusted !== true || !ACTIVITY_EVENTS.includes(event.type)) return;
        if (event.type === 'keydown' && event.repeat === true) return;
        if (insideIdleWarning(event.target)) return;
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

    return { record, reset, onEvent, attach, lastActivity, idleMs };
}

/** Leaves the marker that the session ended for idleness after `minutes` (null when unknown). */
export function markSignedOutIdle(storage: ActivityStorage | null, minutes: number | null, at: number = Date.now()): void {
    try {
        storage?.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'idle', minutes, at }));
    } catch { /* the sign-in page then shows no reason */ }
}

/** Leaves the marker that the server ended every session of the account for refresh-token reuse. */
export function markSignedOutReuse(storage: ActivityStorage | null, at: number = Date.now()): void {
    try {
        storage?.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'reuse', at }));
    } catch { /* the sign-in page then shows no reason */ }
}

/** Leaves the marker that setting up a first authenticator ended every session of the account. */
export function markSignedOutFactorSetup(storage: ActivityStorage | null, at: number = Date.now()): void {
    try {
        storage?.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'factor_setup', at }));
    } catch { /* the sign-in page then shows no reason */ }
}

/**
 * The marker left by {@link markSignedOutIdle}, {@link markSignedOutReuse} or
 * {@link markSignedOutFactorSetup}, or null when there
 * is none, it is malformed, or it is older than {@link SIGNED_OUT_NOTICE_MAX_AGE_MS} at `now`.
 */
export function readSignedOut(storage: ActivityStorage | null = browserStorage(), now: number = Date.now()): SignedOutNotice | null {
    try {
        const raw = storage?.getItem(SIGNED_OUT_KEY);
        if (!raw) return null;
        const parsed = JSON.parse(raw) as { reason?: unknown; minutes?: unknown; at?: unknown };
        if (parsed?.reason !== 'idle' && parsed?.reason !== 'reuse' && parsed?.reason !== 'factor_setup') return null;
        if (typeof parsed.at !== 'number' || now - parsed.at > SIGNED_OUT_NOTICE_MAX_AGE_MS) return null;
        if (parsed.reason === 'reuse') return { reason: 'reuse' };
        if (parsed.reason === 'factor_setup') return { reason: 'factor_setup' };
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

/** The sign-in page's warning for a session ended for refresh-token reuse (20 to 40 words). */
export const REUSE_SIGNED_OUT_MESSAGE =
    'Your session was ended on every device because its renewal token was presented twice. '
    + 'Signing in again is safe. If this keeps happening without reloading pages, change your password.';

/** The sign-in page's notice after a first authenticator was set up (20 to 40 words). */
export const FACTOR_SETUP_SIGNED_OUT_MESSAGE =
    'Your new authenticator is set up, and every earlier session of your account has ended. '
    + 'Sign in again with your new authenticator to continue.';

/** The sign-in page's line for why the last session ended. */
export function signedOutMessage(notice: SignedOutNotice): string {
    if (notice.reason === 'reuse') return REUSE_SIGNED_OUT_MESSAGE;
    if (notice.reason === 'factor_setup') return FACTOR_SETUP_SIGNED_OUT_MESSAGE;
    const span = notice.minutes === null
        ? 'a period'
        : `${notice.minutes} ${notice.minutes === 1 ? 'minute' : 'minutes'}`;
    return `Signed out after ${span} without activity. Sign in again to continue.`;
}

/** How the sign-in page shows the line: a warning for reuse, which may need acting on; a notice for idleness. */
export function signedOutSeverity(notice: SignedOutNotice): 'info' | 'warning' {
    return notice.reason === 'reuse' ? 'warning' : 'info';
}

/** Whether a sign-out marker's value says the session ended for refresh-token reuse. */
export function isReuseMarker(value: string | null): boolean {
    try {
        return !!value && (JSON.parse(value) as { reason?: unknown })?.reason === 'reuse';
    } catch {
        return false;
    }
}

/** Whether a `storage` event says another tab's session just ended (for idleness or for reuse). */
export function isIdleSignOutEvent(key: string | null, newValue: string | null): boolean {
    return key === SIGNED_OUT_KEY && !!newValue;
}
