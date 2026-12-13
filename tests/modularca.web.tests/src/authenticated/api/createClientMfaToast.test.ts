import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createAuthClient, type ToastFn } from '@shared-auth/api/createClient';

/**
 * The step-up helpers take the same `toast: false` as the plain calls, so a caller that shows an
 * answer in the page (an advisory 409 to acknowledge) does not get a red toast for it as well.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
    clear() { this.map.clear(); }
}

const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const advisory = { error: 'Acknowledge the warnings.', requiresAcknowledgement: true, advisories: [{ reason: 'CaRekeyNoLinkCertificates', severity: 'warning', message: 'No link.' }] };

let fetchMock: ReturnType<typeof vi.fn>;
const toast = vi.fn<ToastFn>();
const stepUp = vi.fn(async () => 'mfa-token');

const newClient = () => createAuthClient({ basename: '/admin', loginPath: '/login', toast });

beforeEach(() => {
    const storage = new MemoryStorage();
    storage.setItem('authToken', 'at-1');
    storage.setItem('refreshToken', 'rt-1');
    storage.setItem('expiresAt', new Date(Date.now() + 3_600_000).toISOString());
    fetchMock = vi.fn();
    toast.mockClear();
    stepUp.mockClear();
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', { location: { pathname: '/admin/authorities', origin: 'https://ca.test', href: '/admin/authorities' } });
    vi.stubGlobal('document', { cookie: '' });
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('navigator', {});
});

afterEach(() => {
    vi.unstubAllGlobals();
});

describe('the step-up helpers and the error toast', () => {
    it('toast a failure by default, as before', async () => {
        fetchMock.mockImplementation(async () => json(409, advisory));
        await expect(newClient().apiPostWithMfa('/api/v1/x', {}, stepUp, 'op', 't')).rejects.toMatchObject({ status: 409 });
        expect(toast).toHaveBeenCalledTimes(1);
        expect(toast.mock.calls[0][0]).toBe('error');
    });

    it('do not toast with toast: false, and still throw the answer for the caller to read', async () => {
        fetchMock.mockImplementation(async () => json(409, advisory));
        const client = newClient();
        const err = await client.apiPostWithMfa('/api/v1/x', {}, stepUp, 'op', 't', { toast: false }).catch((e) => e);
        expect(err.status).toBe(409);
        expect(err.problem.raw.requiresAcknowledgement).toBe(true);
        await expect(client.apiPutWithMfa('/api/v1/x', {}, stepUp, 'op', 't', { toast: false })).rejects.toMatchObject({ status: 409 });
        await expect(client.apiDeleteWithMfa('/api/v1/x', stepUp, 'op', 't', { toast: false })).rejects.toMatchObject({ status: 409 });
        expect(toast).not.toHaveBeenCalled();
    });

    it('keep toast: false on the retry after the step-up, with the method and body they were given', async () => {
        fetchMock
            .mockImplementationOnce(async () => json(403, { requiresStepUp: true, error: 'Step-up required' }))
            .mockImplementationOnce(async () => json(409, advisory));
        await expect(newClient().apiPutWithMfa('/api/v1/x', { on: true }, stepUp, 'op', 't', { toast: false })).rejects.toMatchObject({ status: 409 });
        expect(stepUp).toHaveBeenCalledWith('op', 't');
        const [, retry] = fetchMock.mock.calls[1];
        expect(retry.method).toBe('PUT');
        expect(retry.body).toBe(JSON.stringify({ on: true }));
        expect((retry.headers as Record<string, string>)['X-MFA-Token']).toBe('mfa-token');
        expect(toast).not.toHaveBeenCalled();
    });
});
