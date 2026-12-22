import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
    ACTIVITY_WRITE_INTERVAL_MS,
    LAST_ACTIVITY_KEY,
    SIGNED_OUT_KEY,
    SIGNED_OUT_NOTICE_MAX_AGE_MS,
    createActivityRecorder,
    REUSE_SIGNED_OUT_MESSAGE,
    FACTOR_SETUP_SIGNED_OUT_MESSAGE,
    markSignedOutFactorSetup,
    markSignedOutIdle,
    markSignedOutReuse,
    readSignedOut,
    signedOutMessage,
    signedOutSeverity,
} from '@shared-auth/api/activity';
import { createAuthClient } from '@shared-auth/api/createClient';

/**
 * The idle timeout counts only the user's input: the recorder ignores anything else, writes at
 * most once per interval across tabs, the refresh request carries how long ago the input was,
 * input while the access token is due refreshes at once, and a refusal for idleness sends every
 * console tab to sign-in with the reason.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
    clear() { this.map.clear(); }
}

/** A store that counts reads, to show the recorder's own guard spares it. */
class CountingStorage extends MemoryStorage {
    reads = 0;
    override getItem(k: string) { this.reads++; return super.getItem(k); }
}

const T0 = Date.parse('2026-12-18T10:00:00Z');

describe('activity recorder', () => {
    let storage: MemoryStorage;
    let now: number;
    const recorder = (onWrite?: () => void) => createActivityRecorder(() => storage, () => now, onWrite);

    beforeEach(() => {
        storage = new MemoryStorage();
        now = T0;
    });

    it('records the user input events, a click and entered text included', () => {
        for (const type of ['pointerdown', 'keydown', 'wheel', 'touchstart', 'click', 'input']) {
            storage.clear();
            recorder().onEvent({ type, isTrusted: true });
            expect(storage.getItem(LAST_ACTIVITY_KEY), type).toBe(String(T0));
        }
    });

    it('ignores events that are not user input, and input that script made', () => {
        const r = recorder();
        for (const type of ['mousemove', 'scroll', 'visibilitychange', 'focus', 'storage', 'change']) {
            r.onEvent({ type, isTrusted: true });
        }
        r.onEvent({ type: 'keydown', isTrusted: false });
        r.onEvent({ type: 'click', isTrusted: false });
        r.onEvent({ type: 'input', isTrusted: false });
        r.onEvent({ type: 'pointerdown' });

        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBeNull();
        expect(r.idleMs()).toBeUndefined();
    });

    it('writes at most once per interval', () => {
        const writes = vi.fn();
        const r = recorder(writes);
        r.record();
        now = T0 + ACTIVITY_WRITE_INTERVAL_MS - 1;
        r.record();
        expect(r.lastActivity()).toBe(T0);
        expect(writes).toHaveBeenCalledTimes(1);

        now = T0 + ACTIVITY_WRITE_INTERVAL_MS;
        r.record();
        expect(r.lastActivity()).toBe(T0 + ACTIVITY_WRITE_INTERVAL_MS);
        expect(writes).toHaveBeenCalledTimes(2);
    });

    it('does not read storage for each event inside the interval', () => {
        const counting = new CountingStorage();
        const r = createActivityRecorder(() => counting, () => now);
        r.onEvent({ type: 'wheel', isTrusted: true });
        const after = counting.reads;
        for (let i = 0; i < 100; i++) {
            now = T0 + i * 10;
            r.onEvent({ type: 'wheel', isTrusted: true });
        }
        expect(counting.reads).toBe(after);
    });

    it('is shared by every tab of the origin, throttle included', () => {
        const tabA = recorder();
        const tabB = recorder();

        tabA.onEvent({ type: 'keydown', isTrusted: true });
        now = T0 + 5_000;
        tabB.onEvent({ type: 'pointerdown', isTrusted: true });
        expect(tabB.lastActivity()).toBe(T0);

        now = T0 + 60_000;
        tabB.onEvent({ type: 'wheel', isTrusted: true });
        expect(tabA.lastActivity()).toBe(T0 + 60_000);
        now = T0 + 65_000;
        expect(tabA.idleMs()).toBe(5_000);
    });

    it('reports no negative idle time', () => {
        const r = recorder();
        r.record();
        now = T0 - 1_000;
        expect(r.idleMs()).toBe(0);
    });

    it('listens on the target it is attached to until unsubscribed', () => {
        const listeners = new Map<string, (e: unknown) => void>();
        const target = {
            addEventListener: vi.fn((type: string, h: (e: unknown) => void) => { listeners.set(type, h); }),
            removeEventListener: vi.fn((type: string) => { listeners.delete(type); }),
        };
        const off = recorder().attach(target as unknown as EventTarget);

        expect([...listeners.keys()].sort()).toEqual(['click', 'input', 'keydown', 'pointerdown', 'touchstart', 'wheel']);
        listeners.get('input')!({ type: 'input', isTrusted: true });
        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBe(String(T0));

        off();
        expect(listeners.size).toBe(0);
    });
});

describe('the sign-out notice', () => {
    it('says how long the session sat idle', () => {
        expect(signedOutMessage({ reason: 'idle', minutes: 30 })).toBe('Signed out after 30 minutes without activity. Sign in again to continue.');
        expect(signedOutMessage({ reason: 'idle', minutes: 1 })).toBe('Signed out after 1 minute without activity. Sign in again to continue.');
        expect(signedOutMessage({ reason: 'idle', minutes: null })).toBe('Signed out after a period without activity. Sign in again to continue.');
    });

    it('reads nothing from a missing or malformed marker', () => {
        const storage = new MemoryStorage();
        expect(readSignedOut(storage, T0)).toBeNull();
        storage.setItem(SIGNED_OUT_KEY, 'not json');
        expect(readSignedOut(storage, T0)).toBeNull();
        storage.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'other', minutes: 5, at: T0 }));
        expect(readSignedOut(storage, T0)).toBeNull();
        storage.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'idle', minutes: 5 }));
        expect(readSignedOut(storage, T0)).toBeNull();
        storage.setItem(SIGNED_OUT_KEY, JSON.stringify({ reason: 'idle', minutes: 'x', at: T0 }));
        expect(readSignedOut(storage, T0)).toEqual({ reason: 'idle', minutes: null });
    });

    it('says why every session ended after refresh-token reuse, as a warning of 20 to 40 words', () => {
        const storage = new MemoryStorage();
        markSignedOutReuse(storage, T0);
        const notice = readSignedOut(storage, T0);

        expect(notice).toEqual({ reason: 'reuse' });
        expect(signedOutMessage(notice!)).toBe(REUSE_SIGNED_OUT_MESSAGE);
        expect(REUSE_SIGNED_OUT_MESSAGE).toBe('Your session was ended on every device because its renewal token was presented twice. '
            + 'Signing in again is safe. If this keeps happening without reloading pages, change your password.');
        const words = REUSE_SIGNED_OUT_MESSAGE.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(signedOutSeverity(notice!)).toBe('warning');
        expect(signedOutSeverity({ reason: 'idle', minutes: 5 })).toBe('info');
        expect(readSignedOut(storage, T0 + SIGNED_OUT_NOTICE_MAX_AGE_MS + 1)).toBeNull();
    });

    it('says to sign in again with the new authenticator after factor setup, as a notice of 20 to 40 words', () => {
        const storage = new MemoryStorage();
        markSignedOutFactorSetup(storage, T0);
        const notice = readSignedOut(storage, T0);

        expect(notice).toEqual({ reason: 'factor_setup' });
        expect(signedOutMessage(notice!)).toBe(FACTOR_SETUP_SIGNED_OUT_MESSAGE);
        expect(FACTOR_SETUP_SIGNED_OUT_MESSAGE).toContain('Sign in again with your new authenticator');
        const words = FACTOR_SETUP_SIGNED_OUT_MESSAGE.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(signedOutSeverity(notice!)).toBe('info');
    });

    it('is not shown once it is more than an hour old', () => {
        const storage = new MemoryStorage();
        markSignedOutIdle(storage, 30, T0);

        expect(readSignedOut(storage, T0 + SIGNED_OUT_NOTICE_MAX_AGE_MS)).toEqual({ reason: 'idle', minutes: 30 });
        expect(readSignedOut(storage, T0 + SIGNED_OUT_NOTICE_MAX_AGE_MS + 1)).toBeNull();
    });
});

describe('refresh and the idle timeout', () => {
    let storage: MemoryStorage;
    let storageListeners: Array<(e: { key: string | null; newValue: string | null }) => void>;
    let inputListeners: Map<string, (e: { type: string; isTrusted: boolean }) => void>;
    let win: {
        location: { pathname: string; origin: string; href: string };
        addEventListener: (type: string, h: (e: never) => void) => void;
        removeEventListener: () => void;
    };
    let fetchMock: ReturnType<typeof vi.fn>;

    const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
    const refreshBodies = () => fetchMock.mock.calls
        .filter(([url]) => String(url).endsWith('/auth/refresh'))
        .map(([, init]) => JSON.parse(String((init as RequestInit).body)));
    const rotated = () => json(200, { token: 'at-2', expiresAt: new Date(Date.now() + 3_600_000).toISOString(), refreshToken: 'rt-2' });

    function seedSession(expiresInMs = 60_000) {
        storage.setItem('authToken', 'at-1');
        storage.setItem('refreshToken', 'rt-1');
        storage.setItem('expiresAt', new Date(Date.now() + expiresInMs).toISOString());
    }

    beforeEach(() => {
        storage = new MemoryStorage();
        storageListeners = [];
        inputListeners = new Map();
        win = {
            location: { pathname: '/admin/dashboard', origin: 'https://ca.example.com', href: '/admin/dashboard' },
            addEventListener: (type: string, h: (e: never) => void) => {
                if (type === 'storage') storageListeners.push(h as never);
                else inputListeners.set(type, h as never);
            },
            removeEventListener: () => undefined,
        };
        fetchMock = vi.fn();
        vi.stubGlobal('localStorage', storage);
        vi.stubGlobal('window', win);
        vi.stubGlobal('document', { cookie: '' });
        vi.stubGlobal('fetch', fetchMock);
        vi.stubGlobal('navigator', {});
    });

    /** Each client built here, disposed after the test so no timer it armed outlives it. */
    let clients: ReturnType<typeof createAuthClient>[] = [];
    const newClient = (config: Parameters<typeof createAuthClient>[0]) => {
        const client = createAuthClient(config);
        clients.push(client);
        return client;
    };

    afterEach(() => {
        for (const client of clients) client.dispose();
        clients = [];
        vi.unstubAllGlobals();
    });

    it('sends how long ago the last input was, and nothing when there was none', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));

        seedSession();
        await newClient({ basename: '/admin', loginPath: '/login' }).apiGet('/api/v1/a');
        seedSession();
        storage.setItem(LAST_ACTIVITY_KEY, String(Date.now() - 42_000));
        await newClient({ basename: '/admin', loginPath: '/login' }).apiGet('/api/v1/b');

        const [first, second] = refreshBodies();
        expect(first).toEqual({ refreshToken: 'rt-1' });
        expect(Object.keys(second).sort()).toEqual(['idleMs', 'refreshToken']);
        expect(Number.isInteger(second.idleMs)).toBe(true);
        expect(second.idleMs).toBeGreaterThanOrEqual(42_000);
        expect(second.idleMs).toBeLessThan(50_000);
        expect(fetchMock.mock.calls.every(([url]) => !String(url).includes('idle'))).toBe(true);
    });

    it('input while the access token is due refreshes at once, reporting it', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        seedSession(60_000);
        newClient({ basename: '/user', loginPath: '/login' });

        inputListeners.get('click')!({ type: 'click', isTrusted: true });
        await vi.waitFor(() => expect(refreshBodies()).toHaveLength(1));

        expect(refreshBodies()[0].idleMs).toBeLessThan(5_000);
        expect(storage.getItem('refreshToken')).toBe('rt-2');
    });

    it('input while the access token is fresh sends nothing', async () => {
        fetchMock.mockImplementation(async () => json(200, {}));
        seedSession(10 * 60_000);
        newClient({ basename: '/user', loginPath: '/login' });

        inputListeners.get('keydown')!({ type: 'keydown', isTrusted: true });
        await Promise.resolve();

        expect(fetchMock).not.toHaveBeenCalled();
        expect(storage.getItem(LAST_ACTIVITY_KEY)).not.toBeNull();
    });

    it('a refusal for idleness leaves the reason, signs out, and stops refreshing', async () => {
        seedSession();
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh')
            ? json(401, { error: 'Session expired due to inactivity', code: 'SESSION_IDLE', idleMinutes: 30 })
            : json(401, { error: 'Unauthorized' }));
        const client = newClient({ basename: '/admin', loginPath: '/login' });

        await client.apiGet('/api/v1/a').catch(() => undefined);
        await client.apiGet('/api/v1/poll').catch(() => undefined);
        await client.apiGet('/api/v1/poll').catch(() => undefined);

        expect(refreshBodies()).toHaveLength(1);
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login?returnUrl=%2Fadmin%2Fdashboard');
        expect(readSignedOut(storage)).toEqual({ reason: 'idle', minutes: 30 });
    });

    it('another refusal leaves no idle reason', async () => {
        seedSession();
        fetchMock.mockImplementation(async () => json(401, { error: 'Session lifetime exceeded. Please log in again.' }));

        await newClient({ basename: '/admin', loginPath: '/login' }).apiGet('/api/v1/a').catch(() => undefined);

        expect(win.location.href).toBe('/login?returnUrl=%2Fadmin%2Fdashboard');
        expect(storage.getItem(SIGNED_OUT_KEY)).toBeNull();
    });

    it('a new session clears the reason, whether from a refresh or a sign-in stored directly', async () => {
        seedSession();
        markSignedOutIdle(storage, 30);
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        await newClient({ basename: '/admin', loginPath: '/login' }).apiGet('/api/v1/a');
        expect(storage.getItem(SIGNED_OUT_KEY)).toBeNull();

        markSignedOutIdle(storage, 30);
        newClient({ basename: '', loginPath: '/login' }).storeSession('at-9', new Date(Date.now() + 900_000).toISOString(), 'rt-9');
        expect(storage.getItem(SIGNED_OUT_KEY)).toBeNull();
        expect(storage.getItem('refreshToken')).toBe('rt-9');
    });

    it('every other console tab goes to sign-in when one is refused for idleness; the sign-in pages stay', () => {
        newClient({ basename: '/admin', loginPath: '/login' });
        newClient({ basename: '', loginPath: '/login' });
        expect(storageListeners).toHaveLength(2);
        const [consoleTab, signInPage] = storageListeners;

        signInPage({ key: SIGNED_OUT_KEY, newValue: '{"reason":"idle","minutes":30}' });
        expect(win.location.href).toBe('/admin/dashboard');

        consoleTab({ key: 'authToken', newValue: null });
        consoleTab({ key: SIGNED_OUT_KEY, newValue: null });
        expect(win.location.href).toBe('/admin/dashboard');

        consoleTab({ key: SIGNED_OUT_KEY, newValue: '{"reason":"idle","minutes":30}' });
        expect(win.location.href).toBe('/login?returnUrl=%2Fadmin%2Fdashboard');
    });
});
