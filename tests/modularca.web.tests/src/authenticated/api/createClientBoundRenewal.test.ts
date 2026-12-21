import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const dpop = vi.hoisted(() => ({
    supported: false,
    optional: null as string | null,
    required: [] as (string | null)[],
}));

vi.mock('@shared-auth/api/dpop', () => ({
    dpopSupported: vi.fn(() => dpop.supported),
    createDpopProof: vi.fn(async () => dpop.optional),
    createRequiredDpopProof: vi.fn(async () => (dpop.required.length ? dpop.required.shift()! : null)),
}));

import { createDpopProof, createRequiredDpopProof } from '@shared-auth/api/dpop';
import {
    createAuthClient, DPOP_BOUND_KEY, PROOF_UNAVAILABLE_MESSAGE, REFRESH_POP_INVALID_CODE, SessionRefreshError,
    STEP_UP_MIN_LEFT_MS, STEP_UP_RENEW_PATIENCE_MS, STEP_UP_RENEW_RETRY_DELAYS_MS,
} from '@shared-auth/api/createClient';

/**
 * A session the server said is bound to this browser's DPoP key never renews without a proof: when
 * none can be made the renewal fails as a transient failure, nothing is sent and the tokens are kept,
 * and a step-up verification is refused rather than sent with the current token.
 * A session not known to be bound sends a proof when it can and goes without one when not.
 * A refusal for the proof (401 REFRESH_POP_INVALID) is tried once more with a fresh proof; no
 * other refusal is. A session that is not bound renews without a proof as it always did.
 */

class MemoryStorage {
    private map = new Map<string, string>();
    getItem(k: string) { return this.map.has(k) ? this.map.get(k)! : null; }
    setItem(k: string, v: string) { this.map.set(k, String(v)); }
    removeItem(k: string) { this.map.delete(k); }
}

const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const rotated = (extra: Record<string, unknown> = {}) =>
    json(200, { token: 'at-2', expiresAt: new Date(Date.now() + 3_600_000).toISOString(), refreshToken: 'rt-2', ...extra });

const popRefusal = () => json(401, { error: 'Proof of possession required for this session', code: REFRESH_POP_INVALID_CODE });

let storage: MemoryStorage;
let win: { location: { pathname: string; origin: string; href: string } };
let fetchMock: ReturnType<typeof vi.fn>;

const refreshCalls = () => fetchMock.mock.calls.filter(([url]) => String(url).endsWith('/auth/refresh'));
const dpopHeaderOf = (call: unknown[]) => ((call[1] as RequestInit).headers as Record<string, string>).DPoP;

function seedSession(bound: boolean | null, expiresInMs = 3_600_000) {
    storage.setItem('authToken', 'at-1');
    storage.setItem('refreshToken', 'rt-1');
    storage.setItem('expiresAt', new Date(Date.now() + expiresInMs).toISOString());
    if (bound !== null) storage.setItem(DPOP_BOUND_KEY, String(bound));
}

const newClient = () => createAuthClient({ basename: '/admin', loginPath: '/login' });

function expectSessionKept() {
    expect(storage.getItem('authToken')).toBe('at-1');
    expect(storage.getItem('refreshToken')).toBe('rt-1');
    expect(win.location.href).toBe('/admin/dashboard');
}

beforeEach(() => {
    dpop.supported = true;
    dpop.optional = null;
    dpop.required = [];
    vi.mocked(createDpopProof).mockClear();
    vi.mocked(createRequiredDpopProof).mockClear();
    storage = new MemoryStorage();
    win = { location: { pathname: '/admin/dashboard', origin: 'https://ca.test', href: '/admin/dashboard' } };
    fetchMock = vi.fn();
    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', win);
    vi.stubGlobal('document', { cookie: '' });
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('navigator', {});
});

afterEach(() => {
    vi.unstubAllGlobals();
});

describe('a bound session', () => {
    it('sends nothing and keeps the tokens when no proof can be made', async () => {
        seedSession(true);

        const failure = await newClient().forceRefresh().catch((e) => e);

        expect(failure).toBeInstanceOf(SessionRefreshError);
        expect(failure.message).toBe(PROOF_UNAVAILABLE_MESSAGE);
        expect(createRequiredDpopProof).toHaveBeenCalledTimes(1);
        expect(refreshCalls()).toHaveLength(0);
        expectSessionKept();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
    });

    it('sends nothing even where an optional proof would be skipped (no WebCrypto now)', async () => {
        dpop.supported = false;
        seedSession(true);

        await expect(newClient().forceRefresh()).rejects.toBeInstanceOf(SessionRefreshError);
        expect(refreshCalls()).toHaveLength(0);
        expectSessionKept();
    });

    it('renews with the required proof and keeps the binding the answer reports', async () => {
        seedSession(true);
        dpop.required = ['proof-1'];
        fetchMock.mockImplementation(async () => rotated({ dpopBound: true }));

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(refreshCalls()).toHaveLength(1);
        expect(dpopHeaderOf(refreshCalls()[0])).toBe('proof-1');
        expect(createDpopProof).not.toHaveBeenCalled();
        expect(storage.getItem('refreshToken')).toBe('rt-2');
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
    });

    it('a request that renews first proceeds with the still-valid token when no proof can be made', async () => {
        seedSession(true, 60_000);
        fetchMock.mockImplementation(async () => json(200, { ok: true }));

        await newClient().apiGet('/api/v1/a');

        expect(refreshCalls()).toHaveLength(0);
        const [, init] = fetchMock.mock.calls.find(([u]) => u === '/api/v1/a')!;
        expect(((init as RequestInit).headers as Record<string, string>).Authorization).toBe('Bearer at-1');
        expectSessionKept();
    });

    it('a step-up verification with too little left fails with a message to try again, and the code is never sent', async () => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
        // Once the attempts are over (3 seconds in) less than STEP_UP_MIN_LEFT_MS is left.
        seedSession(true, STEP_UP_MIN_LEFT_MS + 1_000);
        fetchMock.mockImplementation(async () => json(200, { mfaToken: 'm' }));

        const outcome = newClient().apiPost('/api/v1/auth/mfa/verify-stepup/totp', { code: '123456' }).catch((e) => e);
        await vi.advanceTimersByTimeAsync(STEP_UP_RENEW_PATIENCE_MS);
        const failure = await outcome;
        vi.useRealTimers();

        expect(failure).toBeInstanceOf(SessionRefreshError);
        expect(failure.message).toBe(PROOF_UNAVAILABLE_MESSAGE);
        expect(createRequiredDpopProof).toHaveBeenCalledTimes(1 + STEP_UP_RENEW_RETRY_DELAYS_MS.length);
        expect(fetchMock).not.toHaveBeenCalled();
        expectSessionKept();
    });

    it('a step-up verification never falls back to the current token when the proof cannot be made, however much is left', async () => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
        seedSession(true, 3 * 60_000);
        fetchMock.mockImplementation(async () => json(200, { mfaToken: 'm' }));

        const outcome = newClient().apiPost('/api/v1/auth/mfa/verify-stepup/totp', { code: '123456' }).catch((e) => e);
        await vi.advanceTimersByTimeAsync(STEP_UP_RENEW_PATIENCE_MS);
        const failure = await outcome;
        vi.useRealTimers();

        expect(failure).toBeInstanceOf(SessionRefreshError);
        expect(failure.proofUnavailable).toBe(true);
        expect(failure.message).toBe(PROOF_UNAVAILABLE_MESSAGE);
        expect(fetchMock).not.toHaveBeenCalled();
        expectSessionKept();
    });

    it('a step-up verification goes with the still-valid token when renewing keeps failing on the network, so the code is not wasted', async () => {
        vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'Date'] });
        seedSession(true, 3 * 60_000);
        dpop.required = ['proof-1', 'proof-2', 'proof-3'];
        fetchMock.mockImplementation(async (url: unknown) => String(url).endsWith('/auth/refresh')
            ? json(503, { error: 'unavailable' })
            : json(200, { mfaToken: 'm' }));

        const outcome = newClient().apiPost<{ mfaToken: string }>('/api/v1/auth/mfa/verify-stepup/totp', { code: '123456' });
        await vi.advanceTimersByTimeAsync(STEP_UP_RENEW_PATIENCE_MS);
        const answer = await outcome;
        vi.useRealTimers();

        expect(answer.mfaToken).toBe('m');
        expect(refreshCalls().map(dpopHeaderOf)).toEqual(['proof-1', 'proof-2', 'proof-3']);
        const [, init] = fetchMock.mock.calls.find(([u]) => String(u).endsWith('/verify-stepup/totp'))!;
        expect(((init as RequestInit).headers as Record<string, string>).Authorization).toBe('Bearer at-1');
        expectSessionKept();
    });

    it('preparing a step-up reports a proof that cannot be made before the factor is asked for', async () => {
        seedSession(true, 3 * 60_000);

        const failure = await newClient().prepareStepUp().catch((e) => e);

        expect(failure).toBeInstanceOf(SessionRefreshError);
        expect(failure.proofUnavailable).toBe(true);
        expect(refreshCalls()).toHaveLength(0);
        expectSessionKept();
    });
});

describe('a refusal for the proof', () => {
    it('is tried once more with a fresh proof', async () => {
        seedSession(true);
        dpop.required = ['proof-1', 'proof-2'];
        fetchMock.mockImplementationOnce(async () => popRefusal()).mockImplementationOnce(async () => rotated({ dpopBound: true }));

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(refreshCalls().map(dpopHeaderOf)).toEqual(['proof-1', 'proof-2']);
        expect(refreshCalls().map(([, init]) => JSON.parse(String((init as RequestInit).body)).refreshToken)).toEqual(['rt-1', 'rt-1']);
        expect(storage.getItem('refreshToken')).toBe('rt-2');
    });

    it('ends the session when the retry is refused too, after exactly two requests', async () => {
        seedSession(true);
        dpop.required = ['proof-1', 'proof-2', 'proof-3'];
        fetchMock.mockImplementation(async () => popRefusal());

        await expect(newClient().forceRefresh()).resolves.toBeNull();

        expect(refreshCalls()).toHaveLength(2);
        expect(storage.getItem('authToken')).toBeNull();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBeNull();
        expect(win.location.href).toBe('/login?returnUrl=%2Fadmin%2Fdashboard');
    });

    it.each([[false], [null]])('of a session stored as %s is retried with a required proof, and kept when none can be made', async (bound) => {
        seedSession(bound);
        dpop.optional = null;
        fetchMock.mockImplementation(async () => popRefusal());

        await expect(newClient().forceRefresh()).rejects.toBeInstanceOf(SessionRefreshError);

        expect(refreshCalls()).toHaveLength(1);
        expect(dpopHeaderOf(refreshCalls()[0])).toBeUndefined();
        expect(createRequiredDpopProof).toHaveBeenCalledTimes(1);
        expectSessionKept();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
    });

    it('is not retried, and does not label the other session, when another tab replaced the token meanwhile', async () => {
        seedSession(null);
        dpop.optional = 'proof-1';
        fetchMock.mockImplementationOnce(async () => {
            storage.setItem('refreshToken', 'rt-other');
            storage.setItem('authToken', 'at-other');
            return popRefusal();
        });

        await expect(newClient().forceRefresh()).resolves.toBe('at-other');
        expect(refreshCalls()).toHaveLength(1);
        expect(storage.getItem(DPOP_BOUND_KEY)).toBeNull();
    });

    it.each([
        [401, { error: 'Invalid or expired refresh token' }],
        [401, { error: 'Session invalid: client fingerprint changed', code: 'REFRESH_FINGERPRINT_MISMATCH' }],
        [403, { error: 'Account is locked or disabled' }],
    ])('no other refusal is retried (%i %j)', async (status, body) => {
        seedSession(true);
        dpop.required = ['proof-1', 'proof-2'];
        fetchMock.mockImplementation(async () => json(status, body));

        await expect(newClient().forceRefresh()).resolves.toBeNull();

        expect(refreshCalls()).toHaveLength(1);
        expect(storage.getItem('authToken')).toBeNull();
    });
});

describe('a session that is not bound', () => {
    it('renews without a proof when none can be made, as before', async () => {
        seedSession(false);
        fetchMock.mockImplementation(async () => rotated({ dpopBound: false }));

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(refreshCalls()).toHaveLength(1);
        expect(dpopHeaderOf(refreshCalls()[0])).toBeUndefined();
        expect(createRequiredDpopProof).not.toHaveBeenCalled();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('false');
    });

    it('still sends a proof when one can be made, and learns the binding from the answer', async () => {
        seedSession(false);
        dpop.optional = 'proof-opt';
        fetchMock.mockImplementation(async () => rotated({ dpopBound: true }));

        await newClient().forceRefresh();

        expect(dpopHeaderOf(refreshCalls()[0])).toBe('proof-opt');
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
    });

    it('stored by an earlier version renews without a proof where this browser cannot make one', async () => {
        dpop.supported = false;
        seedSession(null);
        fetchMock.mockImplementation(async () => rotated());

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(dpopHeaderOf(refreshCalls()[0])).toBeUndefined();
        expect(createRequiredDpopProof).not.toHaveBeenCalled();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBeNull();
    });

    it('stored by an earlier version sends a proof when one can be made', async () => {
        seedSession(null);
        dpop.optional = 'proof-opt';
        fetchMock.mockImplementation(async () => rotated({ dpopBound: true }));

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(dpopHeaderOf(refreshCalls()[0])).toBe('proof-opt');
        expect(createRequiredDpopProof).not.toHaveBeenCalled();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
    });

    it('stored by an earlier version renews without a proof when none can be made, even where WebCrypto exists', async () => {
        seedSession(null);
        fetchMock.mockImplementation(async () => rotated({ dpopBound: false }));

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(refreshCalls()).toHaveLength(1);
        expect(dpopHeaderOf(refreshCalls()[0])).toBeUndefined();
        expect(createRequiredDpopProof).not.toHaveBeenCalled();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('false');
    });

    it('stored by an earlier version but bound takes the strict retry after the refusal for the proof', async () => {
        seedSession(null);
        dpop.required = ['proof-2'];
        fetchMock.mockImplementationOnce(async () => popRefusal()).mockImplementationOnce(async () => rotated({ dpopBound: true }));

        await expect(newClient().forceRefresh()).resolves.toBe('at-2');

        expect(refreshCalls().map(dpopHeaderOf)).toEqual([undefined, 'proof-2']);
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
    });
});

describe('the binding at sign-in', () => {
    it('is stored from the sign-in answer and cleared with the tokens', async () => {
        fetchMock.mockImplementation(async () => rotated({ dpopBound: true }));
        const client = newClient();

        await client.apiLogin('rita', 'pw');
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');

        client.clearTokens();
        expect(storage.getItem(DPOP_BOUND_KEY)).toBeNull();
    });

    it('is forgotten when a sign-in answer does not say', async () => {
        storage.setItem(DPOP_BOUND_KEY, 'true');
        fetchMock.mockImplementation(async () => rotated());

        await newClient().apiLogin('rita', 'pw');
        expect(storage.getItem(DPOP_BOUND_KEY)).toBeNull();
    });

    it('is stored by storeSession for the second-factor and certificate sign-ins', () => {
        const client = newClient();
        client.storeSession('at-9', new Date(Date.now() + 420_000).toISOString(), 'rt-9', 30, false);
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('false');
        client.storeSession('at-9', new Date(Date.now() + 420_000).toISOString(), 'rt-9', 30, true);
        expect(storage.getItem(DPOP_BOUND_KEY)).toBe('true');
        client.storeSession('at-9', new Date(Date.now() + 420_000).toISOString(), 'rt-9', 30);
        expect(storage.getItem(DPOP_BOUND_KEY)).toBeNull();
    });
});
