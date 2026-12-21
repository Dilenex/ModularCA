import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@shared-auth/api/dpop', () => ({ createDpopProof: vi.fn(async (method: string, url: string) => `proof:${method}:${url}`) }));

import { createDpopProof } from '@shared-auth/api/dpop';
import { createAuthClient } from '@shared-auth/api/createClient';

/**
 * Ending this browser's session (the idle sign-out, "Sign out now") goes to POST /auth/session/end
 * with the refresh token and the reason, and a DPoP proof when one can be made; without one it is
 * sent all the same, since the server ends the session on the refresh token alone. The Logout
 * button ends every session through POST /auth/logout and, when that cannot be sent or is refused,
 * ends this browser's session through /auth/session/end instead.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
}

let storage: MemoryStorage;
let win: { location: { pathname: string; origin: string; href: string }; addEventListener: () => void; removeEventListener: () => void };
let fetchMock: ReturnType<typeof vi.fn>;
let client: ReturnType<typeof createAuthClient>;

const callsTo = (suffix: string) => fetchMock.mock.calls.filter(([u]) => String(u).endsWith(suffix));
const headersOf = (call: unknown[]) => (call[1] as RequestInit).headers as Record<string, string>;
const bodyOf = (call: unknown[]) => JSON.parse(String((call[1] as RequestInit).body));

function seed(expiresInMs: number) {
    storage.setItem('authToken', 'at-1');
    storage.setItem('refreshToken', 'rt-1');
    storage.setItem('expiresAt', new Date(Date.now() + expiresInMs).toISOString());
}

beforeEach(() => {
    storage = new MemoryStorage();
    seed(60 * 60_000);
    fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
    win = {
        location: { pathname: '/admin/dashboard', origin: 'https://ca.example.com', href: '/admin/dashboard' },
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
    };
    vi.mocked(createDpopProof).mockClear();
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', win);
    vi.stubGlobal('document', { cookie: '' });
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('navigator', {});
    client = createAuthClient({ basename: '/admin', loginPath: '/login' });
});

afterEach(() => {
    client.dispose();
    vi.unstubAllGlobals();
});

describe('session end', () => {
    it('carries a DPoP proof for its own URL, the refresh token and the reason', async () => {
        await client.idle.signOutNow();

        const call = callsTo('/auth/session/end')[0];
        expect(headersOf(call).DPoP).toBe(`proof:POST:${call[0]}`);
        expect(bodyOf(call)).toEqual({ refreshToken: 'rt-1', reason: 'user' });
    });

    it('is sent without a proof when none can be made, and the session is still cleared', async () => {
        vi.mocked(createDpopProof).mockResolvedValueOnce(null);

        await client.idle.signOutNow();

        const call = callsTo('/auth/session/end')[0];
        expect(call).toBeDefined();
        expect(headersOf(call).DPoP).toBeUndefined();
        expect(headersOf(call).Authorization).toBe('Bearer at-1');
        expect(bodyOf(call)).toEqual({ refreshToken: 'rt-1', reason: 'user' });
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login');
    });
});

describe('Logout', () => {
    it('ends every session through /auth/logout and sends nothing more when that succeeds', async () => {
        await client.apiLogout();

        expect(headersOf(callsTo('/auth/logout')[0]).Authorization).toBe('Bearer at-1');
        expect(callsTo('/auth/session/end')).toHaveLength(0);
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login');
    });

    it('with an expired access token ends this session through /auth/session/end', async () => {
        seed(-60_000);

        await client.apiLogout();

        expect(callsTo('/auth/logout')).toHaveLength(0);
        const call = callsTo('/auth/session/end')[0];
        expect(headersOf(call).Authorization).toBeUndefined();
        expect(bodyOf(call)).toEqual({ refreshToken: 'rt-1', reason: 'user' });
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login');
    });

    it('refused by /auth/logout, ends this session through /auth/session/end', async () => {
        fetchMock.mockImplementation(async (url: string) => String(url).endsWith('/auth/logout')
            ? new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401 })
            : new Response(null, { status: 204 }));

        await client.apiLogout();

        expect(callsTo('/auth/logout')).toHaveLength(1);
        expect(bodyOf(callsTo('/auth/session/end')[0])).toEqual({ refreshToken: 'rt-1', reason: 'user' });
        expect(win.location.href).toBe('/login');
    });

    it('offline, still clears the session and goes to sign-in', async () => {
        fetchMock.mockImplementation(async () => { throw new TypeError('Failed to fetch'); });

        await client.apiLogout();

        expect(callsTo('/auth/logout')).toHaveLength(1);
        expect(callsTo('/auth/session/end')).toHaveLength(1);
        expect(storage.getItem('authToken')).toBeNull();
        expect(storage.getItem('refreshToken')).toBeNull();
        expect(win.location.href).toBe('/login');
    });
});
