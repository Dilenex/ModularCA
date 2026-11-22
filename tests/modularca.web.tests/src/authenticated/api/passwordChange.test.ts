import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createAuthClient } from '@shared-auth/api/createClient';

/**
 * A 403 from /auth/login that asks for a new password. The server answers
 * `{ requirePasswordChange: true }` for a change an administrator required and
 * `{ passwordExpired: true }` for an expired password; both must reach the change form, which
 * the expired answer once did not, leaving the account locked out.
 */
const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('apiLogin when the password must be replaced', () => {
    let fetchMock: ReturnType<typeof vi.fn>;
    const client = () => createAuthClient({ basename: '/admin', loginPath: '/login' });

    beforeEach(() => {
        fetchMock = vi.fn();
        vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => { }, removeItem: () => { } });
        vi.stubGlobal('window', { location: { pathname: '/admin/login', origin: 'https://ca.test', href: '/admin/login' } });
        vi.stubGlobal('document', { cookie: '' });
        vi.stubGlobal('fetch', fetchMock);
        vi.stubGlobal('navigator', {});
    });

    afterEach(() => {
        vi.unstubAllGlobals();
    });

    it('asks for a change when an administrator required one', async () => {
        fetchMock.mockResolvedValue(json(403, { error: 'Password change required', requirePasswordChange: true }));
        await expect(client().apiLogin('admin', 'pw')).resolves.toEqual({ requirePasswordChange: true });
    });

    it('asks for a change when the password has expired', async () => {
        fetchMock.mockResolvedValue(json(403, { error: 'Password has expired', passwordExpired: true }));
        await expect(client().apiLogin('admin', 'pw')).resolves.toEqual({ requirePasswordChange: true, passwordExpired: true });
    });

    it('still refuses other 403s with the server\'s sentence', async () => {
        fetchMock.mockResolvedValue(json(403, { error: 'Account is disabled' }));
        await expect(client().apiLogin('admin', 'pw')).rejects.toThrow('Account is disabled');
    });
});
