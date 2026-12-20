/**
 * Which portal this page load belongs to.
 *
 * One console bundle serves three route prefixes. `/admin` is the management console, `/user`
 * is the self-service portal, and the sign-in pages (`/login`, `/banner`, `/mfa-*`) sit at the
 * site root, shared by both, since a person signs in once and is then sent to whichever portal
 * fits their account. The server hands the same `index.html` to all of them, and the bundle
 * decides what to be from the path it was loaded under. Everything that used to hard-code
 * `/admin` (the router basename, the login redirect, the post-MFA callback path) reads from here.
 *
 * Resolved once at module load. A page load never changes portal; crossing over is a full
 * navigation to the other prefix (see the switch link in the sidebar), which re-resolves this.
 */
import { canUseAdminConsole as canUseConsole, type EffectiveCapabilities } from './authz';
import { LOGIN_ERROR_MESSAGES } from './pages/loginErrors';

export type Portal = 'admin' | 'user' | 'auth';

const path = window.location.pathname;
export const PORTAL: Portal = path.startsWith('/admin') ? 'admin' : path.startsWith('/user') ? 'user' : 'auth';

/** Route basename for the router: `/admin`, `/user`, or `` for the root-level sign-in pages. */
export const BASENAME = PORTAL === 'auth' ? '' : `/${PORTAL}`;

/** The other portal's basename, for the cross-link in the sidebar. */
export const OTHER_BASENAME = PORTAL === 'admin' ? '/user' : '/admin';

/**
 * Short label shown under the wordmark and in the top bar. The console is the Management
 * Console for every viewer, administrator or not.
 */
export const PORTAL_LABEL = PORTAL === 'admin' ? 'Management Console' : 'Self-Service';

/** The sign-in pages. Site-root paths, identical from every portal. */
export const LOGIN_PATH = '/login';
export const MFA_SETUP_PATH = '/mfa-setup';

/** The minimal shape of `/api/v1/me` this module needs to pick a landing page. */
export interface PortalUser {
    capabilities?: EffectiveCapabilities | null;
}

/**
 * Whether a user has anything to do in the management console: any capability beyond the
 * self-service pair, at any scope (see authz.ts).
 */
export function canUseAdminConsole(user: PortalUser | null | undefined): boolean {
    return canUseConsole(user?.capabilities);
}

/** Where a freshly signed-in user lands when nothing asked for a specific page. */
export function homeFor(user: PortalUser | null | undefined): string {
    return canUseAdminConsole(user) ? '/admin/dashboard' : '/user/dashboard';
}

/** Resolves a returnUrl where the page has no origin of its own (a test). Never reached. */
const NO_ORIGIN = 'https://origin.invalid';

/**
 * Accepts a `returnUrl` only if it resolves, on this page's origin, to a path into one of the
 * portals, and returns that resolved path with its query (no fragment). The prefix is checked on
 * the resolved path, so dot segments (`/admin/../api`, `/admin/%2e%2e/auth`) cannot step out of
 * the portals, and anything that resolves elsewhere (another origin, `//host`, `/\host`,
 * `javascript:`, `data:`) is dropped: the sign-in page cannot be used as a redirect.
 */
export function safeReturnUrl(candidate: string | null | undefined): string | null {
    if (!candidate) return null;
    let origin = NO_ORIGIN;
    try {
        const own = window.location.origin;
        if (own && own !== 'null') origin = own;
    } catch { /* no page origin: the placeholder stands in */ }
    let url: URL;
    try {
        url = new URL(candidate, origin);
    } catch {
        return null;
    }
    if (url.origin !== origin) return null;
    if (!/^\/(admin|user|docs)(\/|$)/.test(url.pathname)) return null;
    return url.pathname + url.search;
}

const RETURN_KEY = 'modca:returnUrl';

/**
 * Keeps a validated returnUrl across the sign-in pages (login, MFA, callback). Called by the
 * sign-in page with the returnUrl of its address: a load without one forgets the value an
 * earlier visit kept, so on a shared workstation the next person is not taken to the previous
 * person's page. A returnUrl that is not accepted changes nothing.
 */
export function rememberReturnUrl(candidate: string | null | undefined): void {
    try {
        if (!candidate) {
            sessionStorage.removeItem(RETURN_KEY);
            return;
        }
        const safe = safeReturnUrl(candidate);
        if (safe) sessionStorage.setItem(RETURN_KEY, safe);
    } catch { /* storage unavailable: the user simply lands on their home page */ }
}

/**
 * What the sign-in page does with its own query on each load. A returnUrl is remembered as
 * {@link rememberReturnUrl} does. A load without one forgets the remembered value, except a load
 * the server sent back from a failed certificate sign-in: those routes redirect to
 * `/login?error=<code>` and never carry a returnUrl themselves, and it is still the same sign-in.
 * Only a code the sign-in page knows counts, so an arbitrary `?error=` forgets as before.
 */
export function rememberReturnUrlOnSignInLoad(search: string): void {
    const params = new URLSearchParams(search);
    const returnUrl = params.get('returnUrl');
    const code = params.get('error')?.trim();
    if (!returnUrl && code && Object.prototype.hasOwnProperty.call(LOGIN_ERROR_MESSAGES, code)) return;
    rememberReturnUrl(returnUrl);
}

/** The remembered returnUrl, left in place: for a sign-in page that sends the browser back to /login. */
function rememberedReturnUrl(): string | null {
    try {
        return safeReturnUrl(sessionStorage.getItem(RETURN_KEY));
    } catch {
        return null;
    }
}

/**
 * The path of a sign-in page (`/login`, `/banner`) with an optional sign-in error code and a
 * returnUrl, the latter only if {@link safeReturnUrl} accepts it.
 */
export function signInPath(path: string, error?: string | null, returnUrl?: string | null): string {
    const params = new URLSearchParams();
    const code = error?.trim();
    if (code) params.set('error', code);
    const back = safeReturnUrl(returnUrl);
    if (back) params.set('returnUrl', back);
    const query = params.toString();
    return query ? `${path}?${query}` : path;
}

/**
 * {@link signInPath} with the remembered returnUrl, for a page in the middle of a sign-in (the
 * second factor, the certificate callback) that sends the browser back to /login: the sign-in
 * page forgets the remembered value on a load without one, and this is still the same sign-in.
 */
export function signInPathKeepingReturn(path: string, error?: string | null): string {
    return signInPath(path, error, rememberedReturnUrl());
}

/** Reads and clears the remembered returnUrl. */
export function consumeReturnUrl(): string | null {
    try {
        const v = sessionStorage.getItem(RETURN_KEY);
        sessionStorage.removeItem(RETURN_KEY);
        return safeReturnUrl(v);
    } catch {
        return null;
    }
}

/**
 * Sends the browser to the sign-in page, remembering where it was so sign-in can bring it
 * back. A full navigation: the sign-in pages live outside every portal basename.
 */
export function goToLogin(): void {
    const here = window.location.pathname + window.location.search;
    window.location.replace(`${LOGIN_PATH}?returnUrl=${encodeURIComponent(here)}`);
}
