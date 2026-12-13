import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createAuthClient, type ToastFn } from '@shared-auth/api/createClient';
import {
    RESTORE_NOTICE_WINDOW_MS, createRestoreGateToasts, restoreGateCode, restoreGateNotice, restoreGateToasts,
} from '@shared-auth/api/restoreGate';

/**
 * While a restore started from a node's console runs, and while the node restarts after it, the
 * node refuses nearly every request with 503 and a restore code. A page makes many requests, and
 * every tab of the console makes its own: one calm notice per tab in a while, none in the tab that
 * follows the restore, and the usual error toast for everything else.
 */

const words = (text: string | undefined) => (text ?? '').split(/\s+/).filter(Boolean).length;

describe('the restore codes', () => {
    it('are read from a 503 only', () => {
        expect(restoreGateCode({ status: 503, code: 'restore_running' })).toBe('restore_running');
        expect(restoreGateCode({ status: 503, code: 'restore_restarting' })).toBe('restore_restarting');
        expect(restoreGateCode({ status: 503, code: 'mode_refused' })).toBeNull();
        expect(restoreGateCode({ status: 503 })).toBeNull();
        expect(restoreGateCode({ status: 409, code: 'restore_running' })).toBeNull();
    });

    it('get a notice, not an error, of 20 to 40 words', () => {
        for (const code of ['restore_running', 'restore_restarting'] as const) {
            const notice = restoreGateNotice(code);
            expect(notice.severity).toBe('info');
            const count = words(notice.detail) + words(notice.remediation);
            expect(count).toBeGreaterThanOrEqual(20);
            expect(count).toBeLessThanOrEqual(40);
        }
        expect(restoreGateNotice('restore_restarting').remediation).toContain('Sign in again');
    });
});

describe('the notices of one tab', () => {
    it('show one notice per window, and again when the node goes from running to restarting', () => {
        const toasts = createRestoreGateToasts(60_000);
        const running = { status: 503, code: 'restore_running' };
        expect(toasts.decide(running, 0).kind).toBe('notice');
        expect(toasts.decide(running, 1_000).kind).toBe('quiet');
        expect(toasts.decide(running, 59_999).kind).toBe('quiet');
        expect(toasts.decide(running, 60_000).kind).toBe('notice');
        const restarting = toasts.decide({ status: 503, code: 'restore_restarting' }, 61_000);
        expect(restarting.kind).toBe('notice');
        expect(restarting.kind === 'notice' && restarting.notice.title).toBe('Restarting after a restore');
        expect(toasts.decide({ status: 503, code: 'restore_restarting' }, 62_000).kind).toBe('quiet');
    });

    it('leave every other failure to the usual toast', () => {
        const toasts = createRestoreGateToasts();
        expect(toasts.decide({ status: 500 }, 0).kind).toBe('other');
        expect(toasts.decide({ status: 503, code: 'mode_refused' }, 0).kind).toBe('other');
        expect(toasts.decide({ status: 409 }, 0).kind).toBe('other');
    });

    it('stay quiet about server failures in the tab that follows the restore, and only while it does', () => {
        const toasts = createRestoreGateToasts();
        toasts.setFollowing(true);
        expect(toasts.decide({ status: 503, code: 'restore_running' }, 0).kind).toBe('quiet');
        // A proxy in front of a node that is restarting answers without a restore code.
        expect(toasts.decide({ status: 502 }, 0).kind).toBe('quiet');
        expect(toasts.decide({ status: 503 }, 0).kind).toBe('quiet');
        expect(toasts.decide({ status: 409 }, 0).kind).toBe('other');
        toasts.setFollowing(false);
        expect(toasts.decide({ status: 503, code: 'restore_running' }, 0).kind).toBe('notice');
        expect(toasts.decide({ status: 502 }, 0).kind).toBe('other');
    });
});

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
    clear() { this.map.clear(); }
}

const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/problem+json' } });

const refused = { type: 'about:blank', title: 'Restore running', status: 503, detail: 'A restore is running.', error: 'A restore is running.', code: 'restore_running', remediation: 'Try again in a few minutes.' };

let fetchMock: ReturnType<typeof vi.fn>;
const toast = vi.fn<ToastFn>();
const realStart = Date.now();
let clock = 0;

beforeEach(() => {
    const storage = new MemoryStorage();
    storage.setItem('authToken', 'at-1');
    storage.setItem('refreshToken', 'rt-1');
    storage.setItem('expiresAt', new Date(realStart + 3_600_000).toISOString());
    fetchMock = vi.fn();
    toast.mockClear();
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', { location: { pathname: '/admin/certificates', origin: 'https://ca.test', href: '/admin/certificates' } });
    vi.stubGlobal('document', { cookie: '' });
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('navigator', {});
    // Each test starts well past the last notice of the one before: the client's state is per tab.
    clock += 2 * RESTORE_NOTICE_WINDOW_MS;
    vi.spyOn(Date, 'now').mockImplementation(() => realStart + clock);
    restoreGateToasts.setFollowing(false);
});

afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
    restoreGateToasts.setFollowing(false);
});

describe('the client during a restore', () => {
    it('raises one info notice for a page of refused requests, and still throws each for its caller', async () => {
        fetchMock.mockImplementation(async () => json(503, refused));
        const client = createAuthClient({ basename: '/admin', loginPath: '/login', toast });
        const results = await Promise.all([1, 2, 3, 4, 5].map((n) => client.apiGet(`/api/v1/x/${n}`).catch((e) => e)));
        for (const err of results) expect(err.status).toBe(503);
        expect(toast).toHaveBeenCalledTimes(1);
        expect(toast.mock.calls[0][0]).toBe('info');
        expect(toast.mock.calls[0][1]).toMatchObject({ title: 'Restore running' });
    });

    it('raises none in the tab that follows the restore, downloads included', async () => {
        fetchMock.mockImplementation(async () => json(503, refused));
        const client = createAuthClient({ basename: '/admin', loginPath: '/login', toast });
        restoreGateToasts.setFollowing(true);
        await expect(client.apiGet('/api/v1/x')).rejects.toMatchObject({ status: 503 });
        await expect(client.apiBlob('/api/v1/x.csv')).rejects.toMatchObject({ status: 503 });
        expect(toast).not.toHaveBeenCalled();
    });

    it('keeps the error toast for any other failure', async () => {
        fetchMock.mockImplementation(async () => json(500, { error: 'Something broke.' }));
        const client = createAuthClient({ basename: '/admin', loginPath: '/login', toast });
        await expect(client.apiGet('/api/v1/x')).rejects.toMatchObject({ status: 500 });
        expect(toast).toHaveBeenCalledTimes(1);
        expect(toast.mock.calls[0][0]).toBe('error');
    });
});
