import { describe, expect, it, vi } from 'vitest';
import { readyAndUseSecurityKey, type StepUpKeyRun } from '@shared-auth/components/stepUpSecurityKey';

/**
 * The step-up prompt readies the session before the browser asks for the security key: a renewal
 * that fails is reported with the key never asked for, and the signed challenge is sent only after
 * the key answered. Readying alone (an authenticator app user) asks for no key.
 */

const b64url = (text: string) => btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const bytes = (text: string) => new TextEncoder().encode(text).buffer as ArrayBuffer;

function fakeCredential() {
    return {
        id: 'cred-1',
        rawId: bytes('raw'),
        type: 'public-key',
        response: { authenticatorData: bytes('ad'), clientDataJSON: bytes('cd'), signature: bytes('sig'), userHandle: null },
        getClientExtensionResults: () => ({}),
    } as unknown as Credential;
}

/** A run whose steps record their order in `order`. */
function newRun(order: string[], overrides: Partial<StepUpKeyRun> = {}): StepUpKeyRun {
    return {
        prepare: vi.fn(async () => { order.push('prepare'); }),
        useKey: true,
        apiPost: vi.fn(async (path: string) => {
            order.push(path);
            return path.endsWith('/webauthn-options')
                ? { challenge: b64url('challenge'), allowCredentials: [{ id: b64url('cred-1'), type: 'public-key' }] }
                : { mfaToken: 'step-up' };
        }) as StepUpKeyRun['apiPost'],
        getCredential: vi.fn(async () => { order.push('key'); return fakeCredential(); }),
        operation: 'revoke-cert',
        targetId: 'c-1',
        signal: new AbortController().signal,
        settled: () => false,
        ...overrides,
    };
}

describe('readyAndUseSecurityKey', () => {
    it('readies the session, then asks for the key, then sends the signed challenge', async () => {
        const order: string[] = [];
        const run = newRun(order);

        await expect(readyAndUseSecurityKey(run)).resolves.toBe('step-up');

        expect(order).toEqual(['prepare', '/auth/mfa/verify-stepup/webauthn-options', 'key', '/auth/mfa/verify-stepup/webauthn']);
        const [, body] = vi.mocked(run.apiPost).mock.calls[1];
        expect(body).toMatchObject({ operation: 'revoke-cert', targetId: 'c-1', assertionResponse: { id: 'cred-1', type: 'public-key' } });
    });

    it('a failure to ready the session is thrown before the key is asked for', async () => {
        const order: string[] = [];
        const run = newRun(order, { prepare: vi.fn(async () => { throw new Error('Your session could not be renewed just now.'); }) });

        await expect(readyAndUseSecurityKey(run)).rejects.toThrow('could not be renewed');

        expect(run.getCredential).not.toHaveBeenCalled();
        expect(run.apiPost).not.toHaveBeenCalled();
    });

    it('readying alone asks for no key', async () => {
        const order: string[] = [];
        const run = newRun(order, { useKey: false });

        await expect(readyAndUseSecurityKey(run)).resolves.toBeNull();

        expect(order).toEqual(['prepare']);
    });

    it('stops once the prompt was settled another way while the session was readied', async () => {
        const order: string[] = [];
        let settled = false;
        const run = newRun(order, {
            prepare: vi.fn(async () => { settled = true; }),
            settled: () => settled,
        });

        await expect(readyAndUseSecurityKey(run)).resolves.toBeNull();

        expect(run.getCredential).not.toHaveBeenCalled();
    });

    it('tells the host when the key is about to be asked for, after readying', async () => {
        const order: string[] = [];
        const run = newRun(order, { onReady: () => order.push('ready') });

        await readyAndUseSecurityKey(run);

        expect(order.slice(0, 3)).toEqual(['prepare', 'ready', '/auth/mfa/verify-stepup/webauthn-options']);
    });
});
