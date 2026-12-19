import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('@shared-auth/api/dpop', () => ({ createDpopProof: vi.fn(async (method: string, url: string) => `proof:${method}:${url}`) }));

import { createAuthClient } from '@shared-auth/api/createClient';

/**
 * The idle sign-out and "Sign out now" send a DPoP proof with POST /auth/session/end, as the
 * refresh does: the server ends a session bound to this browser's key only with one.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
}

let fetchMock: ReturnType<typeof vi.fn>;
let client: ReturnType<typeof createAuthClient>;

beforeEach(() => {
    const storage = new MemoryStorage();
    storage.setItem('authToken', 'at-1');
    storage.setItem('refreshToken', 'rt-1');
    storage.setItem('expiresAt', new Date(Date.now() + 60 * 60_000).toISOString());
    fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', {
        location: { pathname: '/admin/dashboard', origin: 'https://ca.example.com', href: '/admin/dashboard' },
        addEventListener: () => undefined,
        removeEventListener: () => undefined,
    });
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
    it('carries a DPoP proof for its own URL', async () => {
        await client.idle.signOutNow();

        const [url, init] = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/auth/session/end'))!;
        const headers = (init as RequestInit).headers as Record<string, string>;
        expect(headers.DPoP).toBe(`proof:POST:${url}`);
        expect(JSON.parse(String((init as RequestInit).body))).toEqual({ refreshToken: 'rt-1' });
    });
});
