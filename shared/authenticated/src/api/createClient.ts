/**
 * The authenticated API client, shared by the two SPAs that have a logged-in user.
 *
 * This exists because adminui and userui each had their own copy — 527 and 464 lines — and the
 * copies had drifted in exactly the way that matters. adminui gained a single-flight refresh
 * guard and DPoP proof-of-possession; userui got neither. Without the guard, a page that fires
 * several requests at once issues several concurrent /auth/refresh calls with the same refresh
 * token, and the backend's refresh-token-family compromise detection correctly reads that as
 * theft and hard-logs the user out. The admin UI was fixed; the user UI was left with the bug.
 *
 * Only ONE thing differs between the two apps: the route basename, '/admin' or '/user'. So this
 * is a factory rather than a module of free functions, and everything else — refresh handling,
 * CSRF, DPoP, step-up retry, blob downloads — is now written once.
 *
 * Two dependencies are injected rather than imported, because each app owns its own:
 *  - `toast`, so a failure surfaces in that app's notification system
 *  - nothing else; DPoP moved into this module, which is how userui gains it
 *
 * Module-level state in the original (the in-flight refresh promise) becomes closure state per
 * client instance. That is the correct scope: one client per app, one refresh in flight per
 * client.
 */
import { createDpopProof, createRequiredDpopProof } from './dpop';
import { rateLimitMessage } from './rateLimit';
import { problemNotice } from './notices';
import { ApiError, parseProblem, type ApiProblem } from './problem';
import { restoreGateToasts } from './restoreGate';
import { LAST_ACTIVITY_KEY, browserStorage, clearSignedOut, createActivityRecorder, isIdleSignOutEvent, isReuseMarker, markSignedOutIdle, markSignedOutReuse } from './activity';
import { IDLE_TIMEOUT_KEY, createIdleTimer, effectiveIdleMinutes, readIdleTimeoutMinutes, writeIdleTimeoutMinutes, type IdleState } from './idleTimer';
import type { NoticeInput, NoticeSeverity } from '@shared/notifications/notice';
import { noteReported } from '@shared/notifications/reported';
import { CSRF_STALE, fetchWithCsrfRetry, isCsrfRefusal, readCsrfCookie as readSharedCsrfCookie } from '@shared/csrf';

/**
 * A toast notifier supplied by the consuming app.
 *
 * `message` widened from `string` to {@link NoticeInput} so this client can hand over the problem
 * it already parsed instead of flattening it back into one sentence. Both apps satisfy this with
 * `globalToast`, which accepts either arm; a notifier that only accepts strings no longer
 * type-checks, which is the intended pressure.
 */
export type ToastFn = (type: NoticeSeverity, message: NoticeInput, duration?: number) => void;

/**
 * Per-request options: everything `fetch` accepts, plus this client's own.
 *
 * `toast` is not a `RequestInit` key and is ignored by `fetch`, so the whole object can still be
 * spread straight into the call rather than being split apart at every use.
 */
export interface ApiRequestOptions extends RequestInit {
    /**
     * Set false to suppress the automatic error toast for this request.
     *
     * For callers that report the failure themselves in a form this client cannot produce — a bulk
     * action that runs N requests and wants one sentence about the batch rather than N toasts. A
     * caller that simply re-reports the same failure does NOT need this: the duplicate is already
     * suppressed. See shared/common/src/notifications/reported.ts.
     */
    toast?: boolean;
}

export interface AuthClientConfig {
    /** Route basename for this SPA: '/admin' or '/user' (or '' on the site-root sign-in pages).
     *  Used for same-origin detection. */
    basename: string;
    /** Where a 401 sends the browser. Defaults to `${basename}/login`; the console passes the
     *  site-root `/login` its sign-in pages live at. A function is evaluated at redirect time. */
    loginPath?: string | (() => string);
    /** Where a "set up MFA first" response sends the browser. Defaults to `${basename}/mfa-setup`. */
    mfaSetupPath?: string;
    /** Surface errors in the host app's notification system. Optional: omit and errors are
     *  thrown but not toasted. */
    toast?: ToastFn;
}

/**
 * Builds an authenticated API client bound to one SPA's basename.
 */
export interface LoginResponse {
  token?: string;
  expiresAt?: string;
  refreshToken?: string;
  mfaSetupRequired?: boolean;
  /** Set with mfaSetupRequired when the account's only second factor is a client certificate a CA above it stopped. */
  certificateFactorStopped?: boolean;
  requiresMfa?: boolean;
  requirePasswordChange?: boolean;
  /** Set with requirePasswordChange when the reason is an expired password. */
  passwordExpired?: boolean;
  mfaToken?: string;
  method?: string;
  availableMethods?: string[];
  /** The idle timeout in force, in minutes (0 = none), sent with every sign-in and refresh. */
  idleTimeoutMinutes?: number;
  /** True when the session's refresh token is bound to this browser's DPoP key, so every renewal must carry a proof. */
  dpopBound?: boolean;
}

/** The code of the refresh refusal that says a rotated token was presented again and every session of the account ended. */
export const REFRESH_TOKEN_REUSE_CODE = 'REFRESH_TOKEN_REUSE';

/** The code of the refresh refusal for a missing or invalid proof of possession; the refresh token stays usable. */
export const REFRESH_POP_INVALID_CODE = 'REFRESH_POP_INVALID';

/** Where the client keeps whether the stored session is bound to this browser's DPoP key ('true' or 'false'). */
export const DPOP_BOUND_KEY = 'dpopBound';

/** The message of a renewal that could not be signed with this browser's key; nothing was sent and the session is kept. */
export const PROOF_UNAVAILABLE_MESSAGE = 'Your session could not be renewed just now. Try again in a moment.';

/** Web Locks name shared by every SPA on the origin that rotates the refresh token. */
export const REFRESH_LOCK_NAME = 'modularca-token-refresh';

/** A refresh still pending after this long is abandoned so the cross-tab lock is released. */
export const REFRESH_TIMEOUT_MS = 15_000;

/**
 * The access token is renewed once it has less than this left: an access token lasts 7 minutes
 * (SessionLifetime.AccessTokenMinutes on the server) and is renewed from minute 5.
 */
export const RENEW_BEFORE_EXPIRY_MS = 120_000;

/** After a renewal by the timer fails transiently, it is tried again after these delays, then left to the next request. */
export const RENEW_RETRY_DELAYS_MS: readonly number[] = [2_000, 15_000];

/** Without Web Locks, each tab's renewal timer is moved by up to this much, so tabs do not renew at the same moment. */
export const RENEW_JITTER_MS = 10_000;

/**
 * A step-up token is bound to the access token it was verified with, so it must not be verified
 * with one about to be renewed. An access token with at least this long left (6 of its 7 minutes)
 * carries a step-up verification as it is: the step-up token then has 4 minutes before the
 * renewal window opens. One with less is renewed first.
 */
export const STEP_UP_FRESH_MS = 360_000;

/** A token this client stored within this long counts as fresh for step-up whatever it has left (a session near its maximum lifetime gets shorter tokens). */
export const STEP_UP_RECENT_RENEWAL_MS = 60_000;

/**
 * After the factor is given, renewing is tried for at most this long in all before the
 * verification goes with the current access token: well inside the shortest security key
 * challenge lifetime (30 seconds) and the 15-second tolerance of an authenticator app code.
 */
export const STEP_UP_RENEW_PATIENCE_MS = 10_000;

/** The pauses between renewal attempts within {@link STEP_UP_RENEW_PATIENCE_MS}. */
export const STEP_UP_RENEW_RETRY_DELAYS_MS: readonly number[] = [1_000, 2_000];

/** The current access token carries a verification after failed renewals only while it has at least this long left. */
export const STEP_UP_MIN_LEFT_MS = 15_000;

/** The message when the session ended while a step-up was being prepared or verified. */
export const SESSION_ENDED_MESSAGE = 'Your session has ended. Sign in again.';

/**
 * A refresh that failed transiently (network, timeout, 429, 5xx, or a bound session whose proof
 * could not be made); the stored session is left intact.
 */
export class SessionRefreshError extends Error {
    readonly status?: number;
    /** True when nothing was sent because a bound session's proof could not be made. */
    readonly proofUnavailable: boolean;
    constructor(status?: number, message = 'Could not refresh your session. Check your connection and try again.', proofUnavailable = false) {
        super(message);
        this.name = 'SessionRefreshError';
        this.status = status;
        this.proofUnavailable = proofUnavailable;
        Object.setPrototypeOf(this, SessionRefreshError.prototype);
    }
}

/** Work done under the refresh lock by {@link withSessionRefreshToken} ran past REFRESH_TIMEOUT_MS; the session is left intact. */
export class SessionRequestTimeoutError extends Error {
    constructor() {
        super('The request timed out. Check your connection and try again.');
        this.name = 'SessionRequestTimeoutError';
        Object.setPrototypeOf(this, SessionRequestTimeoutError.prototype);
    }
}

/**
 * Builds an authenticated API client bound to one SPA's basename. Outside the sign-in pages it
 * also records the user's input for the idle timeout (./activity), never for a session already
 * past its idle deadline, and reports it with each refresh; input while the access
 * token is due for renewal refreshes at once, so a page that never polls reports it too. When the
 * session ends for idleness, every tab of the origin outside the sign-in pages goes to sign-in.
 * <p>
 * In a browser, outside the sign-in pages, it also runs one timer that renews the access token
 * from minute 5 ({@link RENEW_BEFORE_EXPIRY_MS}), and the idle timer (./idleTimer): a warning a
 * minute before the deadline, then the sign-out, which ends only this browser's session
 * (`POST /auth/session/end`). The warning is shown by components/IdleWarning through `idle`.
 */
export function createAuthClient(config: AuthClientConfig) {
    const basename = config.basename;
    const loginPathConfig = config.loginPath ?? `${basename}/login`;
    const loginPath = () => (typeof loginPathConfig === 'function' ? loginPathConfig() : loginPathConfig);

    /** Set once this client has sent the browser to sign-in: the first reason given decides where. */
    let signingIn = false;

    /**
     * Sends the browser to the sign-in page. A session that ended for idleness (by this tab's
     * timer, the server's refusal or another tab's marker) or by a refused renewal or a 401 keeps
     * the page as `returnUrl`, which the sign-in page validates. The user's own sign-out and an
     * end for refresh-token reuse, which signals a copied token, do not. Only the first call
     * counts: the request that failed after a refused renewal must not undo the renewal's choice.
     */
    function goToSignIn(keepPlace: boolean): void {
      if (signingIn) return;
      signingIn = true;
      const path = loginPath();
      const here = (window.location.pathname ?? '') + (window.location.search ?? '');
      window.location.href = !keepPlace || basename === '' || /[?&]returnUrl=/.test(path) || !here
        ? path
        : `${path}${path.includes('?') ? '&' : '?'}returnUrl=${encodeURIComponent(here)}`;
    }
    const mfaSetupPath = config.mfaSetupPath ?? `${basename}/mfa-setup`;
    const globalToast: ToastFn = config.toast ?? (() => { /* no notifier configured */ });

    const browser = typeof window !== 'undefined' && typeof window.addEventListener === 'function';
    // The sign-in pages (basename '') run no idle timer and stay where they are.
    const idleEnabled = browser && basename !== '';

    const activity = createActivityRecorder(browserStorage, Date.now, () => {
      if (idleEnabled) idle.recompute();
      if (inRefreshWindow()) refreshIfNeeded().catch(() => undefined);
    }, (at) => {
      // Whatever the page: input never revives a session already past its idle deadline.
      if (idle.check(at).phase !== 'expired') return true;
      if (idleEnabled) void endSession('idle');
      return false;
    });

    const idle = createIdleTimer({
      now: Date.now,
      timeoutMinutes: () => readIdleTimeoutMinutes(browserStorage()),
      lastActivity: () => activity.lastActivity(),
      hasSession: () => !!getToken() && !!getRefreshToken(),
      onExpired: () => { void endSession('idle'); },
    });

    /** Storage keys whose change in another tab can move the idle deadline or end the session. */
    const IDLE_KEYS: readonly (string | null)[] = [LAST_ACTIVITY_KEY, IDLE_TIMEOUT_KEY, 'authToken', 'refreshToken', null];

    // When served from the same origin (Staging/Release), use empty base (relative paths).
    // In dev mode, use the VITE_API_URL env variable. There is no longer a hardcoded
    // fallback — a missing VITE_API_URL in a non-same-origin build
    // will surface as obvious 404s during development instead of silently shipping the
    // wrong port to production.
    const isSameOrigin = window.location.pathname.startsWith(basename);
    const VITE_API_URL = (import.meta as any).env?.VITE_API_URL as string | undefined;
    const API_BASE = isSameOrigin ? '' : (VITE_API_URL || '');
    if (!isSameOrigin && !VITE_API_URL) {
      // Surface as a console warning during dev — production builds always run
      // same-origin so this branch never fires there.
      // eslint-disable-next-line no-console
      console.warn('[modularca-adminui] VITE_API_URL is not set; API calls will be sent to the current origin.');
    }

    /**
     * Single chokepoint for reading the access token. Today this
     * still reads from localStorage; flipping the SPA to HttpOnly cookie auth becomes a
     * one-line change here once the backend cookie scheme is enabled. ALL request paths
     * (api(), apiBlob(), and direct fetch in pages) MUST go through this helper instead
     * of touching localStorage directly.
     */
    function getToken(): string | null {
      return localStorage.getItem('authToken');
    }

    function getRefreshToken(): string | null {
      return localStorage.getItem('refreshToken');
    }

    function getExpiry(): number {
      const exp = localStorage.getItem('expiresAt');
      return exp ? new Date(exp).getTime() : 0;
    }

    /**
     * Whether the stored session is bound to this browser's DPoP key, as the server last said:
     * true, false, or null when no answer said (a session stored by an earlier version).
     */
    function readDpopBound(): boolean | null {
      const v = localStorage.getItem(DPOP_BOUND_KEY);
      return v === 'true' ? true : v === 'false' ? false : null;
    }

    /** Records whether the stored session is bound to this browser's key; null forgets it. */
    function writeDpopBound(bound: boolean | null) {
      if (bound === null) localStorage.removeItem(DPOP_BOUND_KEY);
      else localStorage.setItem(DPOP_BOUND_KEY, bound ? 'true' : 'false');
    }

    /**
     * Whether a renewal of the stored session must carry a proof: only when the server said the
     * session is bound. Otherwise (unbound, or no answer said) a proof is sent when one can be
     * made and the renewal goes without one when not; the server enforces the binding either way,
     * and its refusal for the proof marks the session bound.
     */
    function mustProve(): boolean {
      return readDpopBound() === true;
    }

    /** The binding an answer reports: its `dpopBound` when it is a boolean, otherwise `fallback`. */
    function boundIn(data: { dpopBound?: unknown } | null | undefined, fallback: boolean | null | undefined): boolean | null | undefined {
      return typeof data?.dpopBound === 'boolean' ? data.dpopBound : fallback;
    }

    /** When this client last stored an access token (sign-in, renewal, badge switch); 0 for none. */
    let storedAt = 0;

    /**
     * Stores a session's tokens, from a sign-in or a refresh, clears the idle sign-out marker and
     * re-arms the renewal and idle timers. `idleTimeoutMinutes` and `dpopBound` are stored when
     * given (null removes them); `signIn` counts the sign-in as the user's last input, so an
     * earlier session's input does not count against this one.
     */
    function setTokens(token: string, expiresAt: string, refreshToken: string,
        extra: { idleTimeoutMinutes?: number | null; signIn?: boolean; dpopBound?: boolean | null } = {}) {
      storedAt = Date.now();
      localStorage.setItem('authToken', token);
      localStorage.setItem('expiresAt', expiresAt);
      localStorage.setItem('refreshToken', refreshToken);
      if (extra.dpopBound !== undefined) writeDpopBound(extra.dpopBound);
      if (extra.idleTimeoutMinutes !== undefined) writeIdleTimeoutMinutes(browserStorage(), extra.idleTimeoutMinutes);
      if (extra.signIn) activity.reset();
      clearSignedOut(browserStorage());
      armRenewal();
      if (idleEnabled) idle.recompute();
    }

    /**
     * Stores the tokens of a sign-in that finished outside {@link apiLogin} (MFA, a certificate
     * redirect), with the idle timeout and the key binding (`dpopBound`) the server sent.
     */
    function storeSession(token: string, expiresAt: string, refreshToken: string, idleTimeoutMinutes?: number | null, dpopBound?: boolean | null) {
      setTokens(token, expiresAt, refreshToken, {
        idleTimeoutMinutes: typeof idleTimeoutMinutes === 'number' ? idleTimeoutMinutes : null,
        dpopBound: typeof dpopBound === 'boolean' ? dpopBound : null,
        signIn: true,
      });
    }

    /**
     * Clears all client-side auth state. Exported so the AuthContext and a future
     * cookie-mode logout can share the same teardown path.
     */
    function clearTokens() {
      storedAt = 0;
      localStorage.removeItem('authToken');
      localStorage.removeItem('expiresAt');
      localStorage.removeItem('refreshToken');
      localStorage.removeItem('mfaSetupRequired');
      writeDpopBound(null);
      writeIdleTimeoutMinutes(browserStorage(), null);
      armRenewal();
      if (idleEnabled) idle.recompute();
    }

    /**
     * In-flight Promise cache so concurrent callers share a single
     * refresh request. Without this, a dashboard with N parallel widget loads would fire
     * N /auth/refresh calls with the same refresh token; one would win and the others
     * would either land on a stale token or 401 if the backend one-shots refresh tokens.
     */
    let inflightRefresh: Promise<string | null> | null = null;

    /** The rotation actually executing in this tab; every rotate joins it, with or without Web Locks. */
    let inflightRotate: Promise<string | null> | null = null;

    function rotateOnce(intended: string, force = false): Promise<string | null> {
      if (!inflightRotate) {
        inflightRotate = rotate(intended, force).finally(() => { inflightRotate = null; });
      }
      return inflightRotate;
    }

    function inRefreshWindow(): boolean {
      const expiry = getExpiry();
      return !!getToken() && expiry > 0 && expiry - Date.now() <= RENEW_BEFORE_EXPIRY_MS;
    }

    function hasWebLocks(): boolean {
      return typeof navigator !== 'undefined' && !!navigator.locks?.request;
    }

    /**
     * Serialises refreshes across every tab of this origin. The server revokes the whole token
     * family when a rotated refresh token is replayed, so two tabs racing with the same token
     * would log out every tab. Without the Web Locks API this degrades to the in-tab guard only.
     */
    function withRefreshLock<T>(fn: () => Promise<T>): Promise<T> {
      return hasWebLocks() ? navigator.locks.request(REFRESH_LOCK_NAME, fn) : fn();
    }

    let renewTimer: ReturnType<typeof setTimeout> | null = null;
    /** The expiry the renewal timer last fired for, so a renewal that cannot move it is not repeated at once. */
    let renewedFor = 0;

    /**
     * Arms the one renewal timer of this tab for when the stored access token enters the renewal
     * window (plus up to {@link RENEW_JITTER_MS} without Web Locks), or for `retryInMs`. A request
     * made after a timer that did not fire still renews first ({@link refreshIfNeeded}).
     */
    function armRenewal(retryInMs?: number, attempt = 0) {
      if (renewTimer !== null) clearTimeout(renewTimer);
      renewTimer = null;
      if (!idleEnabled) return;
      const expiry = getExpiry();
      if (!getToken() || !getRefreshToken() || expiry <= 0 || (retryInMs === undefined && expiry === renewedFor)) return;
      const delay = retryInMs ?? Math.max(0, expiry - RENEW_BEFORE_EXPIRY_MS - Date.now())
        + (hasWebLocks() ? 0 : Math.random() * RENEW_JITTER_MS);
      renewTimer = setTimeout(() => { renewTimer = null; void renewOnTimer(expiry, attempt); }, delay);
    }

    async function renewOnTimer(expiry: number, attempt: number) {
      if (getExpiry() !== expiry || !inRefreshWindow()) { armRenewal(); return; }
      renewedFor = expiry;
      try {
        await rotateDue();
      } catch (e) {
        if (e instanceof SessionRefreshError && attempt < RENEW_RETRY_DELAYS_MS.length) {
          armRenewal(RENEW_RETRY_DELAYS_MS[attempt], attempt + 1);
        }
        return;
      }
      armRenewal();
    }

    /**
     * Rotates `intended` unless another tab already did (stored token changed or the access
     * token is fresh again; `force` skips the freshness check), reporting how long ago the user's
     * last input was as `idleMs`. A session bound to this browser's key never renews without a
     * proof: when none can be made, nothing is sent and {@link SessionRefreshError} is thrown. A
     * 401 `REFRESH_POP_INVALID`, which leaves the refresh token usable, is tried once more with a
     * fresh proof. Only 400/401/403 end the session; a 401 `SESSION_IDLE` first leaves the
     * idle sign-out marker for the sign-in page and the other tabs, and a 401 `REFRESH_TOKEN_REUSE`
     * (every session of the account ended) the reuse marker. Anything else throws
     * {@link SessionRefreshError} and leaves the shared tokens alone.
     */
    async function rotate(intended: string, force = false): Promise<string | null> {
      const stored = getRefreshToken();
      if (!stored || stored !== intended || (!force && !inRefreshWindow())) return getToken();

      const abort = new AbortController();
      let timedOut!: () => void;
      const deadline = new Promise<never>((_, reject) => {
        timedOut = () => reject(new SessionRefreshError());
      });
      deadline.catch(() => undefined);
      const timer = setTimeout(() => { abort.abort(); timedOut(); }, REFRESH_TIMEOUT_MS);
      const bounded = <T>(p: Promise<T>) => Promise.race([p, deadline]);

      /** Sends one renewal of `stored`, with a proof when one can be made and always when `prove`. */
      const post = async (prove: boolean): Promise<Response> => {
        try {
          const url = `${API_BASE}/auth/refresh`;
          const refreshHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
          const proof = await bounded(prove ? createRequiredDpopProof('POST', url) : createDpopProof('POST', url));
          if (proof) refreshHeaders['DPoP'] = proof;
          else if (prove) throw new SessionRefreshError(undefined, PROOF_UNAVAILABLE_MESSAGE, true);
          return await bounded(fetch(url, {
            method: 'POST',
            headers: refreshHeaders,
            credentials: 'same-origin',
            body: JSON.stringify({ refreshToken: stored, idleMs: activity.idleMs() }),
            signal: abort.signal,
          }));
        } catch (e) {
          throw e instanceof SessionRefreshError ? e : new SessionRefreshError();
        }
      };
      const refusalOf = (r: Response) => (r.status === 401 ? bounded(r.json()).catch(() => null) : Promise.resolve(null));

      try {
        let resp = await post(mustProve());
        let refusal = await refusalOf(resp);
        if (refusal?.code === REFRESH_POP_INVALID_CODE) {
          // The server says the session is bound; the token was not spent, so one retry with a fresh proof.
          if (getRefreshToken() !== stored) return getToken();
          writeDpopBound(true);
          resp = await post(true);
          refusal = await refusalOf(resp);
        }

        if (resp.ok) {
          const data = await bounded(resp.json()).catch(() => null);
          if (!data?.token || !data.expiresAt || !data.refreshToken) throw new SessionRefreshError(resp.status);
          setTokens(data.token, data.expiresAt, data.refreshToken, {
            idleTimeoutMinutes: typeof data.idleTimeoutMinutes === 'number' ? data.idleTimeoutMinutes : undefined,
            dpopBound: boundIn(data, undefined),
          });
          return data.token as string;
        }

        if (resp.status === 400 || resp.status === 401 || resp.status === 403) {
          let reuse = false;
          if (refusal?.code === 'SESSION_IDLE') {
            markSignedOutIdle(browserStorage(), typeof refusal.idleMinutes === 'number' ? refusal.idleMinutes : null);
          } else if (refusal?.code === REFRESH_TOKEN_REUSE_CODE) {
            markSignedOutReuse(browserStorage());
            reuse = true;
          }
          clearTokens();
          goToSignIn(!reuse);
          return null;
        }
        throw new SessionRefreshError(resp.status);
      } finally {
        clearTimeout(timer);
      }
    }

    /** Rotates the refresh token under the lock, joining a rotation already under way; throws as {@link rotate} does. */
    function rotateDue(): Promise<string | null> {
      if (!inflightRefresh) {
        const intended = getRefreshToken();
        if (!intended) return Promise.resolve(getToken());
        inflightRefresh = withRefreshLock(() => rotateOnce(intended))
          .finally(() => { inflightRefresh = null; });
      }
      return inflightRefresh;
    }

    async function refreshIfNeeded(): Promise<string | null> {
      const token = getToken();
      if (!inRefreshWindow()) return token;

      try {
        return await rotateDue();
      } catch (e) {
        const current = getToken();
        if (current && getExpiry() > Date.now()) return current;
        throw e;
      }
    }

    /**
     * Rotates the refresh token now, whatever the local expiry says: for a caller whose access token
     * the server rejected although this client thinks it valid (clock skew). Shares the lock and
     * single-flight of every other rotation, so a token another tab just rotated is not re-sent.
     * Resolves to the current access token, or null once the session has ended (tokens cleared and
     * the browser sent to login); throws {@link SessionRefreshError} on a transient failure.
     */
    async function forceRefresh(): Promise<string | null> {
      const intended = getRefreshToken();
      if (!intended) return null;
      if (inflightRefresh) await inflightRefresh.catch(() => undefined);
      return withRefreshLock(() => rotateOnce(intended, true));
    }

    /**
     * Runs `fn` holding the cross-tab refresh lock, after any due rotation, with the refresh token
     * current at that moment, so an endpoint that takes the refresh token in its body can never be
     * sent one another tab has already rotated. `request` is {@link api} minus the refresh step,
     * which would otherwise wait on the lock held here. `fn` is bounded by REFRESH_TIMEOUT_MS: on
     * expiry its requests are aborted, the lock is released and {@link SessionRequestTimeoutError}
     * is thrown with the tokens untouched.
     */
    async function withSessionRefreshToken<T>(
      fn: (refreshToken: string, request: <R = any>(path: string, options?: ApiRequestOptions) => Promise<R>) => Promise<T>,
    ): Promise<T> {
      if (inflightRefresh) await inflightRefresh.catch(() => undefined);
      return withRefreshLock(async () => {
        const intended = getRefreshToken();
        if (intended && inRefreshWindow()) {
          try {
            await rotateOnce(intended);
          } catch (e) {
            if (!getToken() || getExpiry() <= Date.now()) throw e;
          }
        }
        const refreshToken = getRefreshToken();
        if (!refreshToken) throw new Error('No session refresh token; sign in again.');

        const expired = new AbortController();
        let timedOut!: (e: Error) => void;
        const deadline = new Promise<never>((_, reject) => { timedOut = reject; });
        deadline.catch(() => undefined);
        const timer = setTimeout(() => { timedOut(new SessionRequestTimeoutError()); expired.abort(); }, REFRESH_TIMEOUT_MS);

        const request = <R = any>(path: string, options: ApiRequestOptions = {}): Promise<R> => {
          if (expired.signal.aborted) return Promise.reject(new SessionRequestTimeoutError());
          const ctl = new AbortController();
          const cancel = () => ctl.abort();
          const outer = options.signal;
          expired.signal.addEventListener('abort', cancel);
          outer?.addEventListener('abort', cancel);
          if (outer?.aborted) ctl.abort();
          return send<R>(path, { ...options, signal: ctl.signal }, getToken(), false).finally(() => {
            expired.signal.removeEventListener('abort', cancel);
            outer?.removeEventListener('abort', cancel);
          });
        };

        try {
          return await Promise.race([fn(refreshToken, request), deadline]);
        } finally {
          clearTimeout(timer);
        }
      });
    }

    /** Replaces the access token for the current session, keeping its refresh token. */
    function storeAccessToken(token: string, expiresAt: string) {
      const refreshToken = getRefreshToken();
      if (!refreshToken) throw new Error('No session refresh token; sign in again.');
      setTokens(token, expiresAt, refreshToken);
    }

    /**
     * Reads the CSRF double-submit cookie set by the backend (`__Host-CSRF-TOKEN` over HTTPS,
     * `CSRF-TOKEN` over plain HTTP). Centralized so every helper uses the same rules.
     */
    function readCsrfCookie(): string | null {
      return readSharedCsrfCookie();
    }

    function buildAuthHeaders(extra?: Record<string, string>): Record<string, string> {
      const headers: Record<string, string> = { ...(extra || {}) };
      const token = getToken();
      if (token) headers['Authorization'] = `Bearer ${token}`;
      const csrf = readCsrfCookie();
      if (csrf) headers['X-CSRF-Token'] = csrf;
      return headers;
    }

    /**
     * The toast for a failed request. A request refused because a restore runs on the node, or
     * because the node restarts after one, gets one calm notice per tab in a while (and none in
     * the tab following the restore) rather than an error toast per request: see restoreGate.ts.
     */
    function toastFailure(problem: ApiProblem): void {
      const decision = restoreGateToasts.decide(problem, Date.now());
      if (decision.kind === 'other') globalToast('error', problemNotice(problem));
      else if (decision.kind === 'notice') globalToast('info', decision.notice);
    }

    /** A step-up verification: the step-up token it returns is bound to the access token's jti. */
    function isStepUpVerification(path: string): boolean {
      return /\/verify-stepup\/(totp|webauthn|mtls)(\?|$)/.test(path);
    }

    /**
     * Whether the stored access token may carry a step-up verification as it is: it has at least
     * {@link STEP_UP_FRESH_MS} left, or this client stored it within
     * {@link STEP_UP_RECENT_RENEWAL_MS} and it has more than {@link STEP_UP_MIN_LEFT_MS} left.
     */
    function freshForStepUp(): boolean {
      if (!getToken()) return false;
      const now = Date.now();
      const left = getExpiry() - now;
      return left >= STEP_UP_FRESH_MS || (left > STEP_UP_MIN_LEFT_MS && now - storedAt < STEP_UP_RECENT_RENEWAL_MS);
    }

    /**
     * Readies the session for a step-up before the user is asked for a factor: renews the access
     * token now unless it is already fresh for step-up ({@link freshForStepUp}), so the security
     * key is not asked for, and touched, only to have the renewal fail afterwards. Throws
     * {@link SessionRefreshError} on a transient failure (the tokens kept) and an Error with
     * {@link SESSION_ENDED_MESSAGE} when the session has ended.
     */
    async function prepareStepUp(): Promise<void> {
      if (freshForStepUp()) return;
      if (!await forceRefresh()) throw new Error(SESSION_ENDED_MESSAGE);
    }

    /**
     * The access token for a step-up verification, which is sent after the user gave the factor:
     * the stored one when it is fresh for step-up ({@link prepareStepUp} usually made it so),
     * otherwise a renewed one. A renewal that fails transiently is tried again after
     * {@link STEP_UP_RENEW_RETRY_DELAYS_MS}, all within {@link STEP_UP_RENEW_PATIENCE_MS}, so a
     * signed security key challenge or a typed code is not thrown away. When every failure was a
     * network one, the current access token then carries the verification while it has more than
     * {@link STEP_UP_MIN_LEFT_MS} left (the step-up token lapses if that token is renewed before
     * the step-up token is used). Otherwise, and always when a bound session's proof could not be
     * made, the last failure is thrown, before anything is sent. An ended session throws at once.
     * Nothing here sends a renewal without the proof a bound session needs ({@link rotate}).
     */
    async function tokenForStepUp(): Promise<string> {
      const stored = getToken();
      if (stored && freshForStepUp()) return stored;
      const giveUpAt = Date.now() + STEP_UP_RENEW_PATIENCE_MS;
      let failure: unknown = new SessionRefreshError();
      let proofFailed = false;
      for (let attempt = 0; ; attempt++) {
        let timer: ReturnType<typeof setTimeout> | undefined;
        const outOfTime = new Promise<never>((_, reject) => {
          timer = setTimeout(() => reject(new SessionRefreshError()), Math.max(0, giveUpAt - Date.now()));
        });
        try {
          const token = await Promise.race([forceRefresh(), outOfTime]);
          if (!token) throw new Error(SESSION_ENDED_MESSAGE);
          return token;
        } catch (e) {
          if (!(e instanceof SessionRefreshError)) throw e;
          failure = e;
          if (e.proofUnavailable) proofFailed = true;
        } finally {
          clearTimeout(timer);
        }
        const pause = STEP_UP_RENEW_RETRY_DELAYS_MS[attempt];
        if (pause === undefined || Date.now() + pause >= giveUpAt) break;
        await new Promise((resolve) => setTimeout(resolve, pause));
      }
      const current = getToken();
      if (!proofFailed && current && getExpiry() - Date.now() > STEP_UP_MIN_LEFT_MS) return current;
      throw failure;
    }

    /**
     * The access token to send: for a step-up verification, {@link tokenForStepUp}, so the
     * step-up token is bound to an access token that will not be renewed while the step-up token
     * is in use (a renewal in the middle of a batch would make the rest of it fail); otherwise the
     * stored token, renewed first when due.
     */
    async function tokenFor(path: string): Promise<string | null> {
      return isStepUpVerification(path) ? tokenForStepUp() : refreshIfNeeded();
    }

    /**
     * The access token to retry with after the server refused `sent` with 401: the stored one when
     * another tab has replaced it meanwhile, otherwise a forced renewal. Null when the session has
     * ended; throws {@link SessionRefreshError} on a transient failure, the tokens kept.
     */
    async function tokenAfter401(sent: string | null): Promise<string | null> {
      const current = getToken();
      if (current && current !== sent) return current;
      return forceRefresh();
    }

    async function api<T = any>(path: string, options: ApiRequestOptions = {}): Promise<T> {
      return send<T>(path, options, await tokenFor(path), true);
    }

    /**
     * Sends one request. A 401 (outside step-up verification) is tried once more after renewing the
     * access token when `retry401` is set, since an access token can expire in flight; a second
     * 401, or one that cannot be retried, ends the session here.
     */
    async function send<T>(path: string, options: ApiRequestOptions, token: string | null, retry401: boolean, csrfRetried = false): Promise<T> {
      const headers: Record<string, string> = {
        ...(options.headers as Record<string, string> || {}),
      };

      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }

      // CSRF double-submit: always include the token from the cookie
      const csrf = readCsrfCookie();
      if (csrf) {
        headers['X-CSRF-Token'] = csrf;
      }

      // A FormData body sets its own multipart Content-Type, boundary included.
      if (options.body && !headers['Content-Type'] && !(options.body instanceof FormData)) {
        headers['Content-Type'] = 'application/json';
      }

      const resp = await fetch(`${API_BASE}${path}`, {
        ...options,
        credentials: 'same-origin',
        headers,
      });

      if (resp.status === 401) {
        // Don't redirect to login for step-up MFA verification failures — the modal
        // handles retries. The user's session is still valid; only the step-up code was wrong.
        const isStepUp = path.includes('/verify-stepup');
        if (!isStepUp && retry401) {
          const fresh = await tokenAfter401(token);
          if (fresh) return send<T>(path, options, fresh, false);
        }
        if (!isStepUp) {
          clearTokens();
          goToSignIn(true);
        }
        const errBody = await resp.json().catch(() => ({ error: 'Unauthorized' }));
        throw new Error(errBody.error || 'Unauthorized');
      }

      if (resp.status === 403) {
        const body = await resp.text();
        try {
          const parsed = JSON.parse(body);
          if (isCsrfRefusal(parsed)) {
            if (!csrfRetried) return send<T>(path, options, token, retry401, true);
            const stale = new Error(CSRF_STALE) as any;
            stale.csrfStale = true;
            throw stale;
          }
          if (parsed.mfaSetupRequired && !window.location.pathname.includes('/mfa-setup')) {
            localStorage.setItem('mfaSetupRequired', 'true');
            window.location.href = mfaSetupPath;
            throw new Error('MFA setup required');
          }
          if (parsed.requiresStepUp) {
            const err = new Error(parsed.error || 'MFA re-verification required') as any;
            err.requiresStepUp = true;
            throw err;
          }
        } catch (e) {
          if (e instanceof Error && (e.message === 'MFA setup required' || (e as any).requiresStepUp || (e as any).csrfStale)) throw e;
          // Not a JSON body or not MFA-related, fall through to normal error handling
        }
        // Deliberately not toasted: a 403 that is not an MFA sentinel is surfaced by the
        // caller, which usually has somewhere better to put it than a corner of the screen.
        throw new ApiError(parseProblem(resp.status, body, resp.headers));
      }

      if (!resp.ok) {
        const problem = parseProblem(resp.status, await resp.text(), resp.headers);
        // `toast: false` is for a caller that reports the failure itself in a form this cannot
        // produce — a bulk action summarising "3 of 12 failed" wants one sentence about the batch,
        // not one toast per request. Everything else keeps the safety net.
        if (options.toast !== false) {
          // The structure, not `problem.message`. The client is holding a parsed title, detail,
          // remediation, code and correlation id at this point, and composing them into one string
          // here only to have the toast render that string was the last place the structure was
          // being thrown away. `err.message` is unaffected: ApiError still carries the composed line
          // for the call sites that catch and toast it.
          toastFailure(problem);
          // ...and having toasted it, record the composed line so that the call site catching this
          // error and toasting `err.message` — which about a hundred of them do — does not put the
          // same failure on screen a second time in a strictly worse form.
          noteReported(problem.message);
        }
        throw new ApiError(problem);
      }

      const text = await resp.text();
      if (!text) return undefined as T;

      // Only attempt a JSON parse when the server said it sent JSON. Several endpoints return
      // application/x-pem-file, application/pkix-cert, CSV or text/plain, and inferring the shape
      // from whether JSON.parse happened to throw is guesswork: it silently maps a malformed JSON
      // body to a string rather than surfacing it.
      const contentType = resp.headers.get('content-type') ?? '';
      if (!/json/i.test(contentType)) {
        return text as unknown as T;
      }

      try {
        return JSON.parse(text) as T;
      } catch {
        return text as unknown as T;
      }
    }

    function apiGet<T = any>(path: string, options: ApiRequestOptions = {}): Promise<T> {
      return api<T>(path, { ...options, method: 'GET' });
    }

    function apiPost<T = any>(path: string, body?: object, options: ApiRequestOptions = {}): Promise<T> {
      return api<T>(path, {
        ...options,
        method: 'POST',
        body: body ? JSON.stringify(body) : undefined,
      });
    }

    function apiPut<T = any>(path: string, body?: object, options: ApiRequestOptions = {}): Promise<T> {
      return api<T>(path, {
        ...options,
        method: 'PUT',
        body: body ? JSON.stringify(body) : undefined,
      });
    }

    function apiDelete(path: string, options: ApiRequestOptions = {}): Promise<void> {
      return api<void>(path, { ...options, method: 'DELETE' });
    }

    /**
     * Blob-aware request helper for downloads (CSV, PFX, PEM, etc.)
     * and for endpoints that return non-JSON bodies. Handles auth + CSRF + refresh in
     * exactly the same way as <see cref="api"/>, exposes the raw Response for header
     * access (e.g. Content-Disposition), and forces same-origin credentials. Pages that
     * previously hand-rolled fetch() should call this instead.
     */
    async function apiBlob(
      path: string,
      options: ApiRequestOptions = {},
    ): Promise<Response> {
      await refreshIfNeeded();

      const fetchOnce = () => {
        const headers = buildAuthHeaders(options.headers as Record<string, string> | undefined);
        // A FormData body sets its own multipart Content-Type, boundary included.
        if (options.body && !headers['Content-Type'] && !(options.body instanceof FormData)) {
          headers['Content-Type'] = 'application/json';
        }
        return fetch(`${API_BASE}${path}`, {
          ...options,
          credentials: 'same-origin',
          headers,
        });
      };

      const sent = getToken();
      let resp = await fetchOnce();
      if (resp.status === 401 && await tokenAfter401(sent)) resp = await fetchOnce();

      if (resp.status === 401) {
        clearTokens();
        goToSignIn(true);
        throw new Error('Unauthorized');
      }

      if (!resp.ok) {
        let problem: ApiProblem;
        try {
          problem = parseProblem(resp.status, await resp.clone().text(), resp.headers);
        } catch {
          // Reading the body failed; report the status rather than losing the error entirely.
          problem = parseProblem(resp.status, '', resp.headers);
        }
        const err = new ApiError(problem);
        // Forward the step-up sentinel so apiBlobWithMfa can retry with X-MFA-Token.
        if ((problem.raw as { requiresStepUp?: unknown } | undefined)?.requiresStepUp === true) {
          err.requiresStepUp = true;
          throw err;
        }
        if (options.toast !== false) {
          toastFailure(problem);
          noteReported(problem.message);
        }
        throw err;
      }

      return resp;
    }

    /// Blob variant of apiWithMfa: retries the download with an X-MFA-Token header
    /// if the first attempt returns a 403 with requiresStepUp.
    async function apiBlobWithMfa(
      path: string,
      options: RequestInit,
      stepUpFn: (operation: string, targetId?: string) => Promise<string>,
      operation: string,
      targetId?: string,
    ): Promise<Response> {
      try {
        return await apiBlob(path, options);
      } catch (err: any) {
        if (isStepUpRequired(err)) {
          const mfaToken = await stepUpFn(operation, targetId);
          const headers = {
            ...(options.headers as Record<string, string> || {}),
            'X-MFA-Token': mfaToken,
          };
          return await apiBlob(path, { ...options, headers });
        }
        throw err;
      }
    }


    async function apiLogin(username: string, password: string, csrfRetried = false): Promise<LoginResponse> {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const csrf = readCsrfCookie();
      if (csrf) {
        headers['X-CSRF-Token'] = csrf;
      }
      // Bind the session to this device's PoP key when login completes without MFA.
      const loginProof = await createDpopProof('POST', `${API_BASE}/auth/login`);
      if (loginProof) headers['DPoP'] = loginProof;

      const resp = await fetch(`${API_BASE}/auth/login`, {
        method: 'POST',
        headers,
        credentials: 'same-origin',
        body: JSON.stringify({ username, password }),
      });

      // A password that must be replaced (forced change or expired) is not a fatal error: the
      // caller shows the change form, which posts to /auth/change-password.
      if (resp.status === 403) {
        const body = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
        if (isCsrfRefusal(body)) {
          if (!csrfRetried) return apiLogin(username, password, true);
          throw new Error(CSRF_STALE);
        }
        if (body.requirePasswordChange || body.passwordExpired) {
          return body.passwordExpired
            ? { requirePasswordChange: true, passwordExpired: true }
            : { requirePasswordChange: true };
        }
        throw new Error(body.error || body.message || `Login failed (${resp.status})`);
      }

      if (!resp.ok) {
        const err = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));
        // The rate limiter, or a proxy in front: say how long to wait rather than "HTTP 429".
        if (resp.status === 429) throw new Error(rateLimitMessage(err, resp.headers.get('Retry-After')));
        throw new Error(err.error || err.message || `Login failed (${resp.status})`);
      }

      const data: LoginResponse = await resp.json();

      // Only store tokens when a JWT is present
      if (data.token && data.expiresAt && data.refreshToken) {
        setTokens(data.token, data.expiresAt, data.refreshToken, {
          idleTimeoutMinutes: typeof data.idleTimeoutMinutes === 'number' ? data.idleTimeoutMinutes : null,
          dpopBound: boundIn(data, null),
          signIn: true,
        });
      }

      // Sync the MFA setup flag with the backend response
      if (data.mfaSetupRequired) {
        localStorage.setItem('mfaSetupRequired', 'true');
      } else {
        localStorage.removeItem('mfaSetupRequired');
      }

      return data;
    }

    /// Calls the pre-JWT password change endpoint for forced password resets.
    async function apiChangePassword(
      username: string,
      oldPassword: string,
      newPassword: string,
      confirmNewPassword: string,
    ): Promise<{ message: string }> {
      const resp = await fetchWithCsrfRetry(`${API_BASE}/auth/change-password`, () => {
        const cpHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
        const cpCsrf = readCsrfCookie();
        if (cpCsrf) {
          cpHeaders['X-CSRF-Token'] = cpCsrf;
        }
        return {
          method: 'POST',
          headers: cpHeaders,
          credentials: 'same-origin',
          body: JSON.stringify({ username, oldPassword, newPassword, confirmNewPassword }),
        };
      });

      const body = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));

      if (!resp.ok) {
        if (resp.status === 429) throw new Error(rateLimitMessage(body, resp.headers.get('Retry-After')));
        const message = body.details
          ? `${body.error}: ${body.details.join(', ')}`
          : body.error || body.message || `Password change failed (${resp.status})`;
        throw new Error(message);
      }

      return body;
    }

    /**
     * Claims an account with a one-time claim token (POST /auth/claim): sets its password without
     * a session or an old password. Resolves with the claimed account's username, so the caller can
     * sign in with the new password. Every refused token gets the same error from the server; a
     * password the policy turns down comes back with the policy's objections; a 429 from the rate
     * limiter says how long to wait.
     */
    async function apiClaimAccount(
      token: string,
      newPassword: string,
      confirmNewPassword: string,
    ): Promise<{ message: string; username: string }> {
      const headers: Record<string, string> = { 'Content-Type': 'application/json' };
      const csrf = readCsrfCookie();
      if (csrf) {
        headers['X-CSRF-Token'] = csrf;
      }

      const resp = await fetch(`${API_BASE}/auth/claim`, {
        method: 'POST',
        headers,
        credentials: 'same-origin',
        body: JSON.stringify({ token, newPassword, confirmNewPassword }),
      });

      const body = await resp.json().catch(() => ({ error: `HTTP ${resp.status}` }));

      if (!resp.ok) {
        if (resp.status === 429) throw new Error(rateLimitMessage(body, resp.headers.get('Retry-After')));
        const message = body.details
          ? `${body.error}: ${body.details.join(', ')}`
          : body.error || body.message || `Claim failed (${resp.status})`;
        throw new Error(message);
      }

      return body;
    }

    /**
     * Signs out: `POST /auth/logout`, which ends every session of the account, with the access
     * token while it is valid. When that cannot be sent or is refused (the access token has
     * expired or was revoked), this browser's session is ended through `POST /auth/session/end`
     * with the refresh token instead, so a sign-out always ends at least this session on the
     * server. Both run under the refresh lock, so no tab rotates the token meanwhile, and each is
     * bounded by {@link REFRESH_TIMEOUT_MS}. Whatever the network does, the tokens are cleared and
     * the browser goes to sign-in.
     */
    async function apiLogout() {
      try {
        await withRefreshLock(async () => {
          let ended = false;
          if (getToken() && getExpiry() > Date.now()) {
            const abort = new AbortController();
            const timer = setTimeout(() => abort.abort(), REFRESH_TIMEOUT_MS);
            try {
              const resp = await fetch(`${API_BASE}/auth/logout`, {
                method: 'POST',
                headers: buildAuthHeaders(),
                credentials: 'same-origin',
                signal: abort.signal,
              });
              ended = resp.ok;
            } catch {
              // Offline or timed out: the session end below is tried.
            } finally {
              clearTimeout(timer);
            }
          }
          const refreshToken = getRefreshToken();
          if (!ended && refreshToken) await postSessionEnd(refreshToken, 'user');
        });
      } catch {
        // Signed out client-side either way.
      }
      clearTokens();
      goToSignIn(false);
    }

    /**
     * Ends this browser's session on the server (`POST /auth/session/end`): every refresh token of
     * that session, and the access token sent with it while it is valid (any other access token of
     * the session runs until it expires, at most 7 minutes), with `reason` for the audit row. A
     * DPoP proof goes with it when one can be made, for the audit row only: the server ends the
     * session without one too. Bounded by {@link REFRESH_TIMEOUT_MS}; a failure (offline) is
     * ignored, since the session is cleared here either way and the server's own idle check ends it.
     */
    async function postSessionEnd(refreshToken: string, reason: 'idle' | 'user'): Promise<void> {
      const abort = new AbortController();
      const timer = setTimeout(() => abort.abort(), REFRESH_TIMEOUT_MS);
      try {
        const headers: Record<string, string> = { 'Content-Type': 'application/json' };
        const token = getToken();
        if (token && getExpiry() > Date.now()) headers['Authorization'] = `Bearer ${token}`;
        const proof = await createDpopProof('POST', `${API_BASE}/auth/session/end`);
        if (proof) headers['DPoP'] = proof;
        await fetch(`${API_BASE}/auth/session/end`, {
          method: 'POST',
          headers,
          credentials: 'same-origin',
          body: JSON.stringify({ refreshToken, reason }),
          signal: abort.signal,
        });
      } catch {
        // Offline: the tokens are cleared below regardless.
      } finally {
        clearTimeout(timer);
      }
    }

    let ending: Promise<void> | null = null;

    /**
     * Ends this browser's session, once at a time: under the refresh lock, so no tab rotates the
     * token meanwhile, and (for `idle`) only if the deadline has still passed when the lock is
     * held, since input in another tab may have moved it. Then the server is told, the idle
     * marker is left for the sign-in page and the other tabs (`idle` only), the tokens are cleared
     * and the browser goes to sign-in. Never the account's other sessions; the server audits the
     * end with `reason`.
     */
    function endSession(reason: 'idle' | 'user'): Promise<void> {
      ending ??= (async () => {
        let ended = false;
        try {
          ended = await withRefreshLock(async () => {
            if (reason === 'idle' && idle.check().phase !== 'expired') return false;
            const refreshToken = getRefreshToken();
            if (!refreshToken) return reason === 'user';
            const minutes = readIdleTimeoutMinutes(browserStorage());
            await postSessionEnd(refreshToken, reason);
            if (reason === 'idle') markSignedOutIdle(browserStorage(), minutes);
            clearTokens();
            return true;
          });
        } finally {
          ending = null;
        }
        if (ended) goToSignIn(reason === 'idle');
        else if (idleEnabled) idle.recompute();
      })();
      return ending;
    }

    /**
     * "Stay signed in" on the idle warning, or any trusted input while it shows. Accepted only from
     * a trusted event (script cannot keep a session alive) and only before the deadline: it
     * records the input and renews the access token. Returns whether it was accepted.
     */
    function staySignedIn(event: { isTrusted?: boolean } | null | undefined): boolean {
      if (event?.isTrusted !== true) return false;
      if (idle.check().phase === 'expired' || !getRefreshToken()) return false;
      activity.reset();
      idle.recompute();
      forceRefresh().catch(() => undefined);
      return true;
    }

    /**
     * Puts an idle timeout just saved on the Settings page into force in this browser at once,
     * rather than at the next renewal: `storedMinutes` is the value the server stored, run by the
     * server's rule ({@link effectiveIdleMinutes}). It is stored where every tab of the origin
     * reads it, so they all re-arm from the last input with the new limit. Nothing without a
     * session or a number.
     */
    function applyIdleTimeout(storedMinutes: unknown): void {
      const minutes = effectiveIdleMinutes(storedMinutes);
      if (minutes === null || !getRefreshToken()) return;
      writeIdleTimeoutMinutes(browserStorage(), minutes);
      if (idleEnabled) idle.recompute();
    }

    const detach: (() => void)[] = [];
    if (browser) {
      // The sign-in pages record no input: it would count toward a session nobody is using.
      if (basename !== '') detach.push(activity.attach(window));
      const onStorage = (e: StorageEvent) => {
        if (!idleEnabled) return;
        if (isIdleSignOutEvent(e.key, e.newValue)) {
          goToSignIn(!isReuseMarker(e.newValue));
          return;
        }
        if (IDLE_KEYS.includes(e.key)) idle.recompute();
        if (e.key === 'expiresAt') armRenewal();
      };
      window.addEventListener('storage', onStorage);
      detach.push(() => window.removeEventListener('storage', onStorage));
    }
    if (idleEnabled) {
      const onShown = () => { idle.recompute(); };
      window.addEventListener('pageshow', onShown);
      detach.push(() => window.removeEventListener('pageshow', onShown));
      if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
        document.addEventListener('visibilitychange', onShown);
        detach.push(() => document.removeEventListener('visibilitychange', onShown));
      }
      // Woken or reopened past the deadline: the session ends now.
      idle.recompute();
      armRenewal();
    }

    /** Stops this client's timers and listeners (tests, hot reload). */
    function dispose() {
      if (renewTimer !== null) clearTimeout(renewTimer);
      renewTimer = null;
      idle.dispose();
      for (const undo of detach.splice(0)) undo();
    }

    /// Checks whether an error indicates that step-up MFA is required.
    function isStepUpRequired(err: any): boolean {
      return err?.requiresStepUp === true;
    }

    /// Wraps an API call with automatic step-up MFA handling.
    /// If the initial request returns a 403 with requiresStepUp, it invokes
    /// stepUpFn to obtain an MFA token, then retries the request with the
    /// X-MFA-Token header.
    async function apiWithMfa<T = any>(
      path: string,
      options: ApiRequestOptions,
      stepUpFn: (operation: string, targetId?: string) => Promise<string>,
      operation: string,
      targetId?: string,
    ): Promise<T> {
      try {
        return await api<T>(path, options);
      } catch (err: any) {
        if (isStepUpRequired(err)) {
          const mfaToken = await stepUpFn(operation, targetId);
          const headers = {
            ...(options.headers as Record<string, string> || {}),
            'X-MFA-Token': mfaToken,
          };
          return api<T>(path, { ...options, headers });
        }
        throw err;
      }
    }

    /// Step-up-aware POST helper. `options` takes the same `toast: false` as apiPost.
    function apiPostWithMfa<T = any>(
      path: string,
      body: object | undefined,
      stepUpFn: (operation: string, targetId?: string) => Promise<string>,
      operation: string,
      targetId?: string,
      options: ApiRequestOptions = {},
    ): Promise<T> {
      return apiWithMfa<T>(
        path,
        { ...options, method: 'POST', body: body ? JSON.stringify(body) : undefined },
        stepUpFn,
        operation,
        targetId,
      );
    }

    /// Step-up-aware PUT helper. `options` takes the same `toast: false` as apiPut.
    function apiPutWithMfa<T = any>(
      path: string,
      body: object | undefined,
      stepUpFn: (operation: string, targetId?: string) => Promise<string>,
      operation: string,
      targetId?: string,
      options: ApiRequestOptions = {},
    ): Promise<T> {
      return apiWithMfa<T>(
        path,
        { ...options, method: 'PUT', body: body ? JSON.stringify(body) : undefined },
        stepUpFn,
        operation,
        targetId,
      );
    }

    /// Step-up-aware DELETE helper. `options` takes the same `toast: false` as apiDelete.
    function apiDeleteWithMfa(
      path: string,
      stepUpFn: (operation: string, targetId?: string) => Promise<string>,
      operation: string,
      targetId?: string,
      options: ApiRequestOptions = {},
    ): Promise<void> {
      return apiWithMfa<void>(path, { ...options, method: 'DELETE' }, stepUpFn, operation, targetId);
    }

    return {
        API_BASE,
        getToken,
        clearTokens,
        forceRefresh,
        prepareStepUp,
        withSessionRefreshToken,
        storeAccessToken,
        storeSession,
        readCsrfCookie,
        api,
        apiGet,
        apiPost,
        apiPut,
        apiDelete,
        apiBlob,
        apiBlobWithMfa,
        apiLogin,
        apiChangePassword,
        apiClaimAccount,
        apiLogout,
        isStepUpRequired,
        apiWithMfa,
        apiPostWithMfa,
        apiPutWithMfa,
        apiDeleteWithMfa,
        applyIdleTimeout,
        dispose,
        /** The idle timer, for the warning dialog (components/IdleWarning). */
        idle: {
            state: (): IdleState => idle.state(),
            subscribe: (listener: (state: IdleState) => void) => idle.subscribe(listener),
            staySignedIn,
            signOutNow: () => endSession('user'),
        },
    };
}
