import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

/**
 * The returnUrl the sign-in page brings the browser back to: accepted only when it resolves, on
 * the page's own origin, to a path into one of the portals; forgotten when the sign-in page is
 * opened without one (a shared workstation); used once. And the round trip from a session ended
 * for idleness, through the sign-in page, back to the page it ended on.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
}

const ORIGIN = 'https://ca.example.com';
let session: MemoryStorage;
let win: any;

beforeEach(() => {
    session = new MemoryStorage();
    win = { location: { pathname: '/login', search: '', origin: ORIGIN, href: '/login' } };
    vi.stubGlobal('window', win);
    vi.stubGlobal('sessionStorage', session);
});

afterEach(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
});

const portal = () => import('@adminui/portal');

describe('safeReturnUrl', () => {
    it('accepts a page of either portal or the documentation, with its query, and drops the fragment', async () => {
        const { safeReturnUrl } = await portal();
        expect(safeReturnUrl('/admin/certificates?status=expired&page=2')).toBe('/admin/certificates?status=expired&page=2');
        expect(safeReturnUrl('/user/certificates')).toBe('/user/certificates');
        expect(safeReturnUrl('/docs/console-guide#sessions')).toBe('/docs/console-guide');
        expect(safeReturnUrl('/admin')).toBe('/admin');
        expect(safeReturnUrl('/admin?tab=x')).toBe('/admin?tab=x');
    });

    it('checks the path once resolved, so dot segments cannot step out of the portals', async () => {
        const { safeReturnUrl } = await portal();
        expect(safeReturnUrl('/admin/../api/v1/x')).toBeNull();
        expect(safeReturnUrl('/admin/%2e%2e/auth/logout')).toBeNull();
        expect(safeReturnUrl('/admin/..//evil.com')).toBeNull();
        expect(safeReturnUrl('/admin/x/../users')).toBe('/admin/users');
    });

    it('refuses anything that resolves to another origin or is no path at all', async () => {
        const { safeReturnUrl } = await portal();
        for (const bad of [
            'https://evil.example/admin/dashboard', '//evil.example/admin', '/\\evil.example/admin', '\\\\evil.example/admin',
            'javascript:alert(1)', 'data:text/html,<p>x</p>', '/api/v1/me', '/login', '/administrator', '', '/', null, undefined,
        ]) expect(safeReturnUrl(bad as string | null | undefined), String(bad)).toBeNull();
    });

    it('accepts an absolute address only on the page\'s own origin', async () => {
        const { safeReturnUrl } = await portal();
        expect(safeReturnUrl(`${ORIGIN}/admin/users?x=1`)).toBe('/admin/users?x=1');
    });

    it('works where the page has no origin (an empty basename, a test)', async () => {
        win.location = { pathname: '/', search: '' };
        const { safeReturnUrl } = await portal();
        expect(safeReturnUrl('/user/dashboard')).toBe('/user/dashboard');
        expect(safeReturnUrl('//evil.example/user')).toBeNull();
    });
});

describe('the remembered returnUrl', () => {
    it('a sign-in page opened without one forgets what an earlier visit kept', async () => {
        const { rememberReturnUrl, consumeReturnUrl } = await portal();
        rememberReturnUrl('/admin/users/7');
        rememberReturnUrl(null);
        expect(consumeReturnUrl()).toBeNull();
    });

    it('a sign-in page opened with one keeps it, and one that is refused changes nothing', async () => {
        const { rememberReturnUrl, consumeReturnUrl } = await portal();
        rememberReturnUrl('/admin/users/7');
        rememberReturnUrl('https://evil.example/');
        expect(consumeReturnUrl()).toBe('/admin/users/7');
    });

    it('is used once', async () => {
        const { rememberReturnUrl, consumeReturnUrl } = await portal();
        rememberReturnUrl('/admin/users/7');
        expect(consumeReturnUrl()).toBe('/admin/users/7');
        expect(consumeReturnUrl()).toBeNull();
    });

    it('a sign-in page that sends the browser back to /login mid-flow keeps it in the address', async () => {
        const { rememberReturnUrl, signInPath, signInPathKeepingReturn } = await portal();
        expect(signInPathKeepingReturn('/login')).toBe('/login');
        rememberReturnUrl('/admin/users?x=1');
        expect(signInPathKeepingReturn('/login', 'mfa_failed')).toBe('/login?error=mfa_failed&returnUrl=%2Fadmin%2Fusers%3Fx%3D1');
        expect(signInPath('/login', null, '//evil.example')).toBe('/login');
    });

    it('a failed certificate sign-in, sent back to /login with only an error code, keeps it', async () => {
        const { rememberReturnUrlOnSignInLoad, consumeReturnUrl } = await portal();
        // The console's page bounced to sign-in, then the certificate route redirected back with ?error= alone.
        rememberReturnUrlOnSignInLoad('?returnUrl=%2Fadmin%2Fusers%3Fx%3D1');
        rememberReturnUrlOnSignInLoad('?error=cert_revoked');
        expect(consumeReturnUrl()).toBe('/admin/users?x=1');
    });

    it('an error code the sign-in page does not know, or none, forgets it as before', async () => {
        const { rememberReturnUrlOnSignInLoad, consumeReturnUrl } = await portal();
        rememberReturnUrlOnSignInLoad('?returnUrl=%2Fadmin%2Fusers');
        rememberReturnUrlOnSignInLoad('?error=made_up');
        expect(consumeReturnUrl()).toBeNull();
        rememberReturnUrlOnSignInLoad('?returnUrl=%2Fadmin%2Fusers');
        rememberReturnUrlOnSignInLoad('');
        expect(consumeReturnUrl()).toBeNull();
    });

    it('a returnUrl in the same load still wins, and one that is refused is not stored', async () => {
        const { rememberReturnUrlOnSignInLoad, consumeReturnUrl } = await portal();
        rememberReturnUrlOnSignInLoad('?returnUrl=%2Fadmin%2Fusers');
        rememberReturnUrlOnSignInLoad('?error=no_certificate&returnUrl=%2Fuser%2Fcertificates');
        expect(consumeReturnUrl()).toBe('/user/certificates');
        rememberReturnUrlOnSignInLoad('?error=no_certificate&returnUrl=https%3A%2F%2Fevil.example%2Fadmin');
        expect(consumeReturnUrl()).toBeNull();
    });
});

describe('the round trip', () => {
    it('a session ended for idleness comes back to its page after signing in again', async () => {
        const storage = new MemoryStorage();
        const listeners: ((e: any) => void)[] = [];
        win.location = { pathname: '/admin/certificates', search: '?status=expired', origin: ORIGIN, href: '/admin/certificates?status=expired' };
        win.addEventListener = (type: string, l: (e: any) => void) => { if (type === 'storage') listeners.push(l); };
        win.removeEventListener = () => undefined;
        vi.stubGlobal('localStorage', storage);
        vi.stubGlobal('document', { cookie: '', addEventListener: () => undefined, removeEventListener: () => undefined });
        const { createAuthClient } = await import('@shared-auth/api/createClient');
        const client = createAuthClient({ basename: '/admin', loginPath: '/login' });
        for (const l of listeners) l({ key: 'modularca.signedOut', newValue: JSON.stringify({ reason: 'idle', minutes: 30, at: Date.now() }) });
        client.dispose();

        const href: string = win.location.href;
        expect(href).toBe('/login?returnUrl=%2Fadmin%2Fcertificates%3Fstatus%3Dexpired');
        const { rememberReturnUrl, consumeReturnUrl } = await portal();
        rememberReturnUrl(new URL(href, ORIGIN).searchParams.get('returnUrl'));
        expect(consumeReturnUrl()).toBe('/admin/certificates?status=expired');
    });
});
