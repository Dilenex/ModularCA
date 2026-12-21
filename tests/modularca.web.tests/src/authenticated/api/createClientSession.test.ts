import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
    createAuthClient, RENEW_BEFORE_EXPIRY_MS, RENEW_JITTER_MS, SESSION_ENDED_MESSAGE, SessionRefreshError,
    STEP_UP_FRESH_MS, STEP_UP_RECENT_RENEWAL_MS,
} from '@shared-auth/api/createClient';
import { LAST_ACTIVITY_KEY, IDLE_WARNING_ATTRIBUTE, SIGNED_OUT_KEY, readSignedOut } from '@shared-auth/api/activity';
import { IDLE_TIMEOUT_KEY } from '@shared-auth/api/idleTimer';
import { runWithOneStepUp } from '@shared-auth/api/stepUpBatch';

/**
 * The 7-minute access token and the idle timer, through the shared client in a browser-like
 * window: renewal opens at minute 5 and one timer per tab renews then; a transient failure is
 * tried again; a 401 is retried once after a renewal; a step-up verification renews first so a
 * batch never straddles a renewal; and the idle timer warns, signs out once at the deadline
 * through /auth/session/end, refuses the input that wakes an expired session, and accepts "Stay
 * signed in" only from a trusted event.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
}

function makeLocks() {
    const tails = new Map<string, Promise<unknown>>();
    return {
        request<T>(name: string, fn: () => Promise<T>): Promise<T> {
            const prev = tails.get(name) ?? Promise.resolve();
            const run = prev.then(() => fn());
            tails.set(name, run.catch(() => undefined));
            return run;
        },
    };
}

const MIN = 60_000;
/** The sign-in page, keeping the page the session ended on. */
const BACK_HERE = '/login?returnUrl=%2Fadmin%2Fdashboard';
const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

type Listener = (e: any) => void;

let storage: MemoryStorage;
let listeners: Map<string, Listener[]>;
let win: any;
let fetchMock: ReturnType<typeof vi.fn>;
let clients: ReturnType<typeof createAuthClient>[];
let issued: number;

function dispatch(type: string, event: any) {
    for (const l of listeners.get(type) ?? []) l({ type, ...event });
}

function newClient(basename = '/admin') {
    const client = createAuthClient({ basename, loginPath: '/login' });
    clients.push(client);
    return client;
}

function seed(expiresInMs: number, idleMinutes: number | null = null, lastInputAgoMs: number | null = 0) {
    storage.setItem('authToken', 'at-1');
    storage.setItem('refreshToken', 'rt-1');
    storage.setItem('expiresAt', new Date(Date.now() + expiresInMs).toISOString());
    if (idleMinutes !== null) storage.setItem(IDLE_TIMEOUT_KEY, String(idleMinutes));
    if (lastInputAgoMs !== null) storage.setItem(LAST_ACTIVITY_KEY, String(Date.now() - lastInputAgoMs));
}

/** A 7-minute access token, as the server mints them, numbered. */
const rotated = (idleTimeoutMinutes?: number) => {
    issued++;
    return json(200, {
        token: `at-${issued + 1}`, refreshToken: `rt-${issued + 1}`,
        expiresAt: new Date(Date.now() + 7 * MIN).toISOString(),
        ...(idleTimeoutMinutes === undefined ? {} : { idleTimeoutMinutes }),
    });
};

const calls = (suffix: string) => fetchMock.mock.calls.filter(([url]) => String(url).endsWith(suffix));
const bearerOf = (call: unknown[]) => ((call[1] as RequestInit).headers as Record<string, string>).Authorization;

beforeEach(() => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
    vi.setSystemTime(Date.parse('2026-12-19T12:00:00Z'));
    storage = new MemoryStorage();
    listeners = new Map();
    issued = 0;
    win = {
        location: { pathname: '/admin/dashboard', origin: 'https://ca.example.com', href: '/admin/dashboard' },
        addEventListener: (type: string, l: Listener) => listeners.set(type, [...(listeners.get(type) ?? []), l]),
        removeEventListener: (type: string, l: Listener) => listeners.set(type, (listeners.get(type) ?? []).filter((x) => x !== l)),
    };
    fetchMock = vi.fn();
    clients = [];
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', win);
    vi.stubGlobal('document', { cookie: '', addEventListener: () => undefined, removeEventListener: () => undefined });
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('navigator', { locks: makeLocks() });
});

afterEach(() => {
    for (const c of clients) c.dispose();
    vi.useRealTimers();
    vi.unstubAllGlobals();
});

describe('renewal from minute 5', () => {
    it('the window opens with two minutes left, not before', async () => {
        expect(RENEW_BEFORE_EXPIRY_MS).toBe(2 * MIN);
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        seed(2 * MIN + 1_000);
        const client = newClient();
        await client.apiGet('/api/v1/a');
        expect(calls('/auth/refresh')).toHaveLength(0);

        vi.setSystemTime(Date.now() + 2_000);
        await client.apiGet('/api/v1/b');
        expect(calls('/auth/refresh')).toHaveLength(1);
    });

    it('one timer per tab renews at minute 5 and again 5 minutes later, with no request made', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        seed(7 * MIN);
        newClient();

        await vi.advanceTimersByTimeAsync(5 * MIN - 1_000);
        expect(calls('/auth/refresh')).toHaveLength(0);
        await vi.advanceTimersByTimeAsync(1_000);
        expect(calls('/auth/refresh')).toHaveLength(1);
        expect(storage.getItem('refreshToken')).toBe('rt-2');

        await vi.advanceTimersByTimeAsync(5 * MIN);
        expect(calls('/auth/refresh')).toHaveLength(2);
        expect(storage.getItem('refreshToken')).toBe('rt-3');
    });

    it('two tabs with Web Locks renew once between them', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        seed(7 * MIN);
        newClient();
        newClient();

        await vi.advanceTimersByTimeAsync(5 * MIN);
        expect(calls('/auth/refresh')).toHaveLength(1);
    });

    it('without Web Locks the timer is moved by up to 10 seconds', async () => {
        vi.stubGlobal('navigator', {});
        vi.spyOn(Math, 'random').mockReturnValue(0.5);
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        seed(7 * MIN);
        newClient();

        await vi.advanceTimersByTimeAsync(5 * MIN + RENEW_JITTER_MS / 2 - 1);
        expect(calls('/auth/refresh')).toHaveLength(0);
        await vi.advanceTimersByTimeAsync(1);
        expect(calls('/auth/refresh')).toHaveLength(1);
    });

    it('an offline blip is tried again after 2 and then 15 seconds, the tokens kept meanwhile', async () => {
        let failures = 2;
        fetchMock.mockImplementation(async (url: string) => {
            if (!url.endsWith('/auth/refresh')) return json(200, {});
            if (failures-- > 0) throw new TypeError('Failed to fetch');
            return rotated();
        });
        seed(7 * MIN);
        newClient();

        await vi.advanceTimersByTimeAsync(5 * MIN);
        expect(calls('/auth/refresh')).toHaveLength(1);
        expect(storage.getItem('refreshToken')).toBe('rt-1');
        await vi.advanceTimersByTimeAsync(2_000);
        expect(calls('/auth/refresh')).toHaveLength(2);
        await vi.advanceTimersByTimeAsync(15_000);
        expect(calls('/auth/refresh')).toHaveLength(3);
        expect(storage.getItem('refreshToken')).toBe('rt-2');
    });

    it('the sign-in pages arm no timer', async () => {
        fetchMock.mockImplementation(async () => rotated());
        seed(7 * MIN);
        newClient('');
        await vi.advanceTimersByTimeAsync(10 * MIN);
        expect(fetchMock).not.toHaveBeenCalled();
    });

    it('the refresh answer carries the idle timeout, which is stored for every tab', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(15) : json(200, {}));
        seed(MIN, 30);
        await newClient().apiGet('/api/v1/a');
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('15');
    });
});

describe('a 401 in flight', () => {
    it('is retried once with a renewed access token', async () => {
        let first = true;
        fetchMock.mockImplementation(async (url: string) => {
            if (url.endsWith('/auth/refresh')) return rotated();
            if (first) { first = false; return json(401, { error: 'expired' }); }
            return json(200, { ok: true });
        });
        seed(5 * MIN);

        await expect(newClient().apiPost('/api/v1/thing', { a: 1 })).resolves.toEqual({ ok: true });

        const thing = calls('/api/v1/thing');
        expect(thing).toHaveLength(2);
        expect(bearerOf(thing[0])).toBe('Bearer at-1');
        expect(bearerOf(thing[1])).toBe('Bearer at-2');
        expect((thing[1][1] as RequestInit).body).toBe(JSON.stringify({ a: 1 }));
        expect(calls('/auth/refresh')).toHaveLength(1);
        expect(win.location.href).toBe('/admin/dashboard');
    });

    it('a second 401 ends the session', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(401, {}));
        seed(5 * MIN);

        await expect(newClient().apiGet('/api/v1/thing')).rejects.toThrow();

        expect(calls('/api/v1/thing')).toHaveLength(2);
        expect(storage.getItem('authToken')).toBeNull();
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('a download is retried once too', async () => {
        let first = true;
        fetchMock.mockImplementation(async (url: string) => {
            if (url.endsWith('/auth/refresh')) return rotated();
            if (first) { first = false; return new Response('', { status: 401 }); }
            return new Response('PEM', { status: 200 });
        });
        seed(5 * MIN);

        const resp = await newClient().apiBlob('/api/v1/cert.pem');

        expect(await resp.text()).toBe('PEM');
        expect(calls('/api/v1/cert.pem')).toHaveLength(2);
    });

    it('a failed step-up code is neither retried nor a sign-out', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(401, { error: 'Invalid code' }));
        seed(5 * MIN);

        await expect(newClient().apiPost('/auth/mfa/verify-stepup/totp', { code: '000000' })).rejects.toThrow('Invalid code');

        expect(calls('/verify-stepup/totp')).toHaveLength(1);
        expect(storage.getItem('authToken')).not.toBeNull();
    });

    it('a renewal that fails transiently keeps the tokens', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? json(503, {}) : json(401, {}));
        seed(5 * MIN);

        await expect(newClient().apiGet('/api/v1/thing')).rejects.toBeInstanceOf(SessionRefreshError);

        expect(storage.getItem('authToken')).toBe('at-1');
        expect(storage.getItem('refreshToken')).toBe('rt-1');
    });
});

describe('a reload while a renewal is in flight', () => {
    const refreshBodies = () => calls('/auth/refresh').map((c) => JSON.parse(String((c[1] as RequestInit).body)).refreshToken);

    /**
     * The first page sends rt-1 and is reloaded before the answer arrives: the server rotated it,
     * but the browser still holds rt-1, and the reloaded page (a new client, with the old page's
     * lock gone) presents it again.
     */
    async function reloadDuringRenewal(second: () => Response) {
        let refreshes = 0;
        fetchMock.mockImplementation((url: string) => {
            if (!url.endsWith('/auth/refresh')) return Promise.resolve(json(200, {}));
            refreshes++;
            return refreshes === 1 ? new Promise<Response>(() => undefined) : Promise.resolve(second());
        });
        seed(MIN);
        const before = newClient();
        void before.apiGet('/api/v1/a');
        await vi.advanceTimersByTimeAsync(0);
        expect(calls('/auth/refresh')).toHaveLength(1);

        before.dispose();
        vi.stubGlobal('navigator', { locks: makeLocks() });
        const after = newClient();
        await after.apiGet('/api/v1/b').catch(() => undefined);
        expect(refreshBodies()).toEqual(['rt-1', 'rt-1']);
    }

    it('the second chance answers again and the reloaded page carries on signed in', async () => {
        await reloadDuringRenewal(() => json(200, { token: 'at-2', refreshToken: 'rt-2', expiresAt: new Date(Date.now() + 7 * MIN).toISOString() }));

        expect(storage.getItem('refreshToken')).toBe('rt-2');
        expect(bearerOf(calls('/api/v1/b')[0])).toBe('Bearer at-2');
        expect(readSignedOut(storage)).toBeNull();
        expect(win.location.href).toBe('/admin/dashboard');
    });

    it('a reuse refusal ends the session, leaves the reason for the sign-in page and keeps no page to return to', async () => {
        await reloadDuringRenewal(() => json(401, { error: 'Token family compromised. Please log in again.', code: 'REFRESH_TOKEN_REUSE' }));

        expect(storage.getItem('refreshToken')).toBeNull();
        expect(readSignedOut(storage)).toEqual({ reason: 'reuse' });
        expect(win.location.href).toBe('/login');
    });

    it('a plain 401 ends the session with no reason given', async () => {
        await reloadDuringRenewal(() => json(401, { error: 'Invalid or expired refresh token' }));

        expect(storage.getItem('refreshToken')).toBeNull();
        expect(readSignedOut(storage)).toBeNull();
        expect(win.location.href).toBe(BACK_HERE);
    });
});

describe('step-up and renewal', () => {
    it('a step-up verification renews first, so a batch of calls keeps one access token across what would have been a renewal', async () => {
        fetchMock.mockImplementation(async (url: string) => {
            if (url.endsWith('/auth/refresh')) return rotated();
            if (url.includes('/verify-stepup/totp')) return json(200, { mfaToken: 'step-up' });
            return json(200, {});
        });
        // Two and a half minutes left: without the renewal first, the window would open mid-batch.
        seed(2.5 * MIN);
        const client = newClient();

        const result = await runWithOneStepUp(
            ['a', 'b', 'c'], (id) => id,
            async () => (await client.apiPost<{ mfaToken: string }>('/auth/mfa/verify-stepup/totp', { code: '123456' })).mfaToken,
            'revoke-certificate',
            async (id, headers) => {
                await client.apiPost(`/api/v1/items/${id}`, {}, { headers });
                vi.setSystemTime(Date.now() + 90_000);
            });

        expect(result.ok).toBe(3);
        const verify = calls('/verify-stepup/totp')[0];
        const batch = fetchMock.mock.calls.filter(([url]) => String(url).startsWith('/api/v1/items/'));
        expect(bearerOf(verify)).toBe('Bearer at-2');
        expect(batch.map(bearerOf)).toEqual(['Bearer at-2', 'Bearer at-2', 'Bearer at-2']);
        expect(calls('/auth/refresh')).toHaveLength(1);
    });

    it('readying the step-up renews a token with less than STEP_UP_FRESH_MS left, and the verification then goes without another renewal', async () => {
        fetchMock.mockImplementation(async (url: string) => {
            if (url.endsWith('/auth/refresh')) return rotated();
            return json(200, { mfaToken: 'step-up' });
        });
        seed(STEP_UP_FRESH_MS - 1_000);
        const client = newClient();

        await client.prepareStepUp();
        expect(calls('/auth/refresh')).toHaveLength(1);
        vi.setSystemTime(Date.now() + 40_000);
        await client.apiPost('/auth/mfa/verify-stepup/webauthn', {});

        expect(calls('/auth/refresh')).toHaveLength(1);
        expect(bearerOf(calls('/verify-stepup/webauthn')[0])).toBe('Bearer at-2');
    });

    it('readying the step-up sends nothing while the token is fresh', async () => {
        fetchMock.mockImplementation(async () => rotated());
        seed(STEP_UP_FRESH_MS + 1_000);

        await newClient().prepareStepUp();

        expect(fetchMock).not.toHaveBeenCalled();
    });

    it('a renewal that fails while readying the step-up is reported then, before any factor is asked for', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? json(503, {}) : json(200, {}));
        seed(3 * MIN);

        await expect(newClient().prepareStepUp()).rejects.toBeInstanceOf(SessionRefreshError);

        expect(calls('/auth/refresh')).toHaveLength(1);
        expect(storage.getItem('authToken')).toBe('at-1');
    });

    it('readying the step-up of a session that has ended says so', async () => {
        fetchMock.mockImplementation(async () => json(401, { error: 'Invalid or expired refresh token' }));
        seed(3 * MIN);

        await expect(newClient().prepareStepUp()).rejects.toThrow(SESSION_ENDED_MESSAGE);
        expect(storage.getItem('refreshToken')).toBeNull();
    });

    it('a verification long after the session was readied renews again first', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, { mfaToken: 'step-up' }));
        seed(3 * MIN);
        const client = newClient();

        await client.prepareStepUp();
        vi.setSystemTime(Date.now() + 7 * MIN - STEP_UP_FRESH_MS + STEP_UP_RECENT_RENEWAL_MS + 1_000);
        await client.apiPost('/auth/mfa/verify-stepup/totp', { code: '123456' });

        expect(calls('/auth/refresh')).toHaveLength(2);
        expect(bearerOf(calls('/verify-stepup/totp')[0])).toBe('Bearer at-3');
    });

    it('a short token stored a moment ago (a session near its maximum lifetime) is not renewed again for the verification', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh')
            ? json(200, { token: 'at-2', refreshToken: 'rt-2', expiresAt: new Date(Date.now() + 2 * MIN).toISOString() })
            : json(200, { mfaToken: 'step-up' }));
        seed(3 * MIN);
        const client = newClient();

        await client.prepareStepUp();
        await client.apiPost('/auth/mfa/verify-stepup/totp', { code: '123456' });

        expect(calls('/auth/refresh')).toHaveLength(1);
        expect(bearerOf(calls('/verify-stepup/totp')[0])).toBe('Bearer at-2');
    });

    it('the WebAuthn options request does not renew', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated() : json(200, {}));
        seed(5 * MIN);
        await newClient().apiPost('/auth/mfa/verify-stepup/webauthn-options', {});
        expect(calls('/auth/refresh')).toHaveLength(0);
    });
});

describe('the idle timer', () => {
    const sessionEnds = () => calls('/auth/session/end');

    it('warns a minute before the deadline and signs out once at it, ending only this session', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(5) : new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        const phases: string[] = [];
        client.idle.subscribe((s) => phases.push(s.phase));

        await vi.advanceTimersByTimeAsync(4 * MIN);
        expect(client.idle.state().phase).toBe('warning');
        expect(sessionEnds()).toHaveLength(0);

        await vi.advanceTimersByTimeAsync(MIN);
        expect(sessionEnds()).toHaveLength(1);
        expect(JSON.parse(String((sessionEnds()[0][1] as RequestInit).body))).toEqual({ refreshToken: 'rt-1', reason: 'idle' });
        expect(bearerOf(sessionEnds()[0])).toBe('Bearer at-1');
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBeNull();
        expect(readSignedOut(storage)).toEqual({ reason: 'idle', minutes: 5 });
        expect(win.location.href).toBe(BACK_HERE);
        expect(phases).toEqual(['warning', 'expired', 'off']);
        expect(fetchMock.mock.calls.some(([url]) => String(url).endsWith('/auth/logout'))).toBe(false);
    });

    it('two tabs at the same deadline sign out once', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        newClient();
        newClient();

        await vi.advanceTimersByTimeAsync(5 * MIN);
        expect(sessionEnds()).toHaveLength(1);
    });

    it('input in another tab during the warning closes it here', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        await vi.advanceTimersByTimeAsync(4 * MIN + 30_000);
        expect(client.idle.state().phase).toBe('warning');

        storage.setItem(LAST_ACTIVITY_KEY, String(Date.now()));
        dispatch('storage', { key: LAST_ACTIVITY_KEY, newValue: String(Date.now()) });

        expect(client.idle.state().phase).toBe('active');
        await vi.advanceTimersByTimeAsync(MIN);
        expect(sessionEnds()).toHaveLength(0);
    });

    it('reopened past the deadline, the session ends at once', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(-MIN, 5, 6 * MIN);
        newClient();
        await vi.advanceTimersByTimeAsync(0);

        expect(sessionEnds()).toHaveLength(1);
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('the keypress that wakes an expired session is not recorded, and signs out', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        client.idle.subscribe(() => undefined);
        // A laptop lid closed: no timer ran while the clock moved on.
        const before = storage.getItem(LAST_ACTIVITY_KEY);
        vi.setSystemTime(Date.now() + 6 * MIN);

        dispatch('keydown', { isTrusted: true });
        await vi.advanceTimersByTimeAsync(0);

        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBe(before);
        expect(sessionEnds()).toHaveLength(1);
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('trusted input before the deadline keeps the session, and moves it in every tab', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        await vi.advanceTimersByTimeAsync(4 * MIN + 30_000);

        dispatch('pointerdown', { isTrusted: true });

        expect(Number(storage.getItem(LAST_ACTIVITY_KEY))).toBe(Date.now());
        expect(client.idle.state().phase).toBe('active');
    });

    it('input on the warning itself is left to its buttons', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        await vi.advanceTimersByTimeAsync(4 * MIN + 30_000);
        const before = storage.getItem(LAST_ACTIVITY_KEY);
        const onWarning = { closest: (selector: string) => (selector === `[${IDLE_WARNING_ATTRIBUTE}]` ? {} : null) };

        dispatch('keydown', { isTrusted: true, target: onWarning });

        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBe(before);
        expect(client.idle.state().phase).toBe('warning');
    });

    it('"Stay signed in" from script is ignored; from the user it records input and renews', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(5) : new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        await vi.advanceTimersByTimeAsync(4 * MIN + 30_000);
        const before = storage.getItem(LAST_ACTIVITY_KEY);

        expect(client.idle.staySignedIn({ isTrusted: false })).toBe(false);
        expect(client.idle.staySignedIn(undefined)).toBe(false);
        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBe(before);
        expect(calls('/auth/refresh')).toHaveLength(0);
        expect(client.idle.state().phase).toBe('warning');

        expect(client.idle.staySignedIn({ isTrusted: true })).toBe(true);
        await vi.advanceTimersByTimeAsync(0);
        expect(Number(storage.getItem(LAST_ACTIVITY_KEY))).toBe(Date.now());
        expect(client.idle.state().phase).toBe('active');
        expect(calls('/auth/refresh')).toHaveLength(1);
    });

    it('"Stay signed in" after the deadline is refused', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();
        vi.setSystemTime(Date.now() + 5 * MIN);
        expect(client.idle.staySignedIn({ isTrusted: true })).toBe(false);
    });

    it('"Sign out now" ends this session without the idle notice', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const client = newClient();

        await client.idle.signOutNow();

        expect(sessionEnds()).toHaveLength(1);
        expect(readSignedOut(storage)).toBeNull();
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login');
    });

    it('a timeout of 0 means no timer, no warning and no sign-out', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(0) : json(200, {}));
        seed(60 * MIN, 0, 0);
        const client = newClient();
        await vi.advanceTimersByTimeAsync(55 * MIN);
        expect(client.idle.state().phase).toBe('off');
        expect(sessionEnds()).toHaveLength(0);
    });

    it('the sign-in pages record no input, so a click there cannot revive an idle-expired session', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 6 * MIN);
        const before = storage.getItem(LAST_ACTIVITY_KEY);
        newClient('');
        expect(listeners.get('pointerdown') ?? []).toHaveLength(0);
        dispatch('pointerdown', { isTrusted: true });
        dispatch('click', { isTrusted: true });
        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBe(before);

        newClient();
        await vi.advanceTimersByTimeAsync(0);
        expect(sessionEnds()).toHaveLength(1);
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('a key held down counts once, not on every repeat', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        newClient();
        await vi.advanceTimersByTimeAsync(4 * MIN + 30_000);
        const before = storage.getItem(LAST_ACTIVITY_KEY);

        dispatch('keydown', { isTrusted: true, repeat: true });
        expect(storage.getItem(LAST_ACTIVITY_KEY)).toBe(before);

        dispatch('keydown', { isTrusted: true, repeat: false });
        expect(Number(storage.getItem(LAST_ACTIVITY_KEY))).toBe(Date.now());
    });

    it('a sign-in stores the idle timeout and counts as input, whatever an earlier session left', () => {
        storage.setItem(LAST_ACTIVITY_KEY, String(Date.now() - 24 * 60 * MIN));
        newClient('').storeSession('at-9', new Date(Date.now() + 7 * MIN).toISOString(), 'rt-9', 15);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('15');
        expect(Number(storage.getItem(LAST_ACTIVITY_KEY))).toBe(Date.now());

        newClient('').storeSession('at-10', new Date(Date.now() + 7 * MIN).toISOString(), 'rt-10');
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBeNull();
    });

    it('the deadline set at the time of the sign-out is checked again under the lock', async () => {
        // Another tab holds the lock while it records input; this tab's sign-out must then stand down.
        let release!: () => void;
        const held = new Promise<void>((r) => { release = r; });
        const locks = makeLocks();
        vi.stubGlobal('navigator', { locks });
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        const holding = locks.request('modularca-token-refresh', () => held);
        newClient();

        await vi.advanceTimersByTimeAsync(5 * MIN);
        storage.setItem(LAST_ACTIVITY_KEY, String(Date.now()));
        release();
        await holding;
        await vi.advanceTimersByTimeAsync(0);

        expect(sessionEnds()).toHaveLength(0);
        expect(storage.getItem('refreshToken')).toBe('rt-1');
        expect(win.location.href).toBe('/admin/dashboard');
    });
});

describe('a changed idle timeout', () => {
    const sessionEnds = () => calls('/auth/session/end');

    it('a saved timeout is in force at once, in this tab and the others, and warns before the sign-out', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 30, 0);
        const client = newClient();
        await vi.advanceTimersByTimeAsync(MIN);

        client.applyIdleTimeout(5);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('5');
        expect(client.idle.state().phase).toBe('active');
        expect(client.idle.state().deadline).toBe(Number(storage.getItem(LAST_ACTIVITY_KEY)) + 5 * MIN);

        await vi.advanceTimersByTimeAsync(3 * MIN);
        expect(client.idle.state().phase).toBe('warning');
        expect(sessionEnds()).toHaveLength(0);
        await vi.advanceTimersByTimeAsync(MIN);
        expect(sessionEnds()).toHaveLength(1);
        expect(readSignedOut(storage)).toEqual({ reason: 'idle', minutes: 5 });
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('a saved value runs by the server\'s rule: below the minimum as the minimum, 0 as none', () => {
        seed(60 * MIN, 30, 0);
        const client = newClient();
        client.applyIdleTimeout(3);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('5');
        client.applyIdleTimeout(0);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('0');
        expect(client.idle.state().phase).toBe('off');
        client.applyIdleTimeout(undefined);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('0');
        client.applyIdleTimeout(15);
        expect(client.idle.state().phase).toBe('active');
    });

    it('without a session nothing is stored', () => {
        const client = newClient();
        client.applyIdleTimeout(5);
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBeNull();
    });

    it('a renewal that brings a lower timeout with less than a minute left warns for what remains', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(5) : new Response(null, { status: 204 }));
        seed(MIN, 30, 4.5 * MIN);
        const client = newClient();
        expect(client.idle.state().phase).toBe('active');

        await client.apiGet('/api/v1/a');
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBe('5');
        expect(client.idle.state().phase).toBe('warning');
        expect(client.idle.state().deadline).toBe(Date.now() + 30_000);
        expect(sessionEnds()).toHaveLength(0);

        await vi.advanceTimersByTimeAsync(30_000);
        expect(sessionEnds()).toHaveLength(1);
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('a renewal that brings a higher timeout during the warning closes it', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(30) : new Response(null, { status: 204 }));
        seed(MIN, 5, 4.5 * MIN);
        const client = newClient();
        expect(client.idle.state().phase).toBe('warning');

        await client.apiGet('/api/v1/a');
        expect(client.idle.state().phase).toBe('active');
        await vi.advanceTimersByTimeAsync(MIN);
        expect(sessionEnds()).toHaveLength(0);
    });

    it('a timeout switched on by a renewal counts from the last input', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh') ? rotated(5) : new Response(null, { status: 204 }));
        seed(MIN, 0, 2 * MIN);
        const client = newClient();
        expect(client.idle.state().phase).toBe('off');

        await client.apiGet('/api/v1/a');
        expect(client.idle.state().phase).toBe('active');
        expect(client.idle.state().deadline).toBe(Date.now() + 3 * MIN);
    });
});

describe('the server ends an idle session', () => {
    it('as the client\'s own idle sign-out does: the same notice and the page kept for after sign-in', async () => {
        fetchMock.mockImplementation(async (url: string) => url.endsWith('/auth/refresh')
            ? json(401, { error: 'Session expired due to inactivity', code: 'SESSION_IDLE', idleMinutes: 5 })
            : json(401, {}));
        seed(MIN, 30, 6 * MIN);
        const client = newClient();

        await client.apiGet('/api/v1/a').catch(() => undefined);

        expect(storage.getItem('refreshToken')).toBeNull();
        expect(storage.getItem(IDLE_TIMEOUT_KEY)).toBeNull();
        expect(readSignedOut(storage)).toEqual({ reason: 'idle', minutes: 5 });
        expect(win.location.href).toBe(BACK_HERE);
        expect(client.idle.state().phase).toBe('off');
    });

    it('the other tabs go to sign-in the same way', () => {
        seed(60 * MIN, 5, 0);
        newClient();
        const marker = JSON.stringify({ reason: 'idle', minutes: 5, at: Date.now() });
        storage.setItem(SIGNED_OUT_KEY, marker);
        dispatch('storage', { key: SIGNED_OUT_KEY, newValue: marker });
        expect(win.location.href).toBe(BACK_HERE);
    });

    it('a reuse marker sends the other tabs to plain sign-in, keeping no page', () => {
        seed(60 * MIN, 5, 0);
        newClient();
        const marker = JSON.stringify({ reason: 'reuse', at: Date.now() });
        storage.setItem(SIGNED_OUT_KEY, marker);
        dispatch('storage', { key: SIGNED_OUT_KEY, newValue: marker });
        expect(win.location.href).toBe('/login');
    });

    it('Logout goes to plain sign-in', async () => {
        fetchMock.mockImplementation(async () => new Response(null, { status: 204 }));
        seed(60 * MIN, 5, 0);
        await newClient().apiLogout();
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login');
    });

    it('a login path that already names a returnUrl (the documentation app\'s) is used as it is', () => {
        seed(60 * MIN, 5, 0);
        const docsLogin = '/login?returnUrl=%2Fdocs%2Fconsole-guide';
        clients.push(createAuthClient({ basename: '/docs', loginPath: () => docsLogin }));
        const marker = JSON.stringify({ reason: 'idle', minutes: 5, at: Date.now() });
        dispatch('storage', { key: SIGNED_OUT_KEY, newValue: marker });
        expect(win.location.href).toBe(docsLogin);
    });

    it('the page kept carries its query', async () => {
        win.location.search = '?tab=security';
        fetchMock.mockImplementation(async () => json(401, { code: 'SESSION_IDLE', idleMinutes: 5 }));
        seed(MIN, 5, 0);
        await newClient().apiGet('/api/v1/a').catch(() => undefined);
        expect(win.location.href).toBe('/login?returnUrl=%2Fadmin%2Fdashboard%3Ftab%3Dsecurity');
    });
});
