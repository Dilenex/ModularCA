import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { createAuthClient } from '@shared-auth/api/createClient';
import { emptyRequestsText } from '@adminui/pages/requestListText';
import { CSRF_STALE, fetchWithCsrfRetry } from '@shared/csrf';

/**
 * The console findings of the 1.23 walk: a sign-in from a page whose CSRF cookie ran out, the
 * empty Certificate Requests tabs, and a refused reissue keeping what was typed.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const json = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const CSRF_REFUSED = { error: 'CSRF validation failed. Include the X-CSRF-Token header matching the __Host-CSRF-TOKEN cookie.', csrfFailed: true };

let fetchMock: ReturnType<typeof vi.fn>;
let cookies: { cookie: string };

beforeEach(() => {
    fetchMock = vi.fn();
    cookies = { cookie: '' };
    vi.stubGlobal('localStorage', { getItem: () => null, setItem: () => { }, removeItem: () => { } });
    vi.stubGlobal('window', { location: { pathname: '/login', origin: 'https://ca.test', href: '/login' } });
    vi.stubGlobal('document', cookies);
    vi.stubGlobal('fetch', fetchMock);
    vi.stubGlobal('navigator', {});
});

afterEach(() => {
    vi.unstubAllGlobals();
});

describe('a sign-in from a page whose CSRF cookie ran out', () => {
    const login = () => createAuthClient({ basename: '/admin', loginPath: '/login' }).apiLogin('someone', 'a password');

    it('is sent once more with the cookie the refusal brought, and succeeds', async () => {
        fetchMock.mockImplementationOnce(async () => {
            cookies.cookie = '__Host-CSRF-TOKEN=fresh';
            return json(403, CSRF_REFUSED);
        });
        fetchMock.mockResolvedValueOnce(json(200, { mfaRequired: true, mfaToken: 't' }));

        const result = await login();

        expect(result).toMatchObject({ mfaRequired: true });
        expect(fetchMock).toHaveBeenCalledTimes(2);
        expect(fetchMock.mock.calls[0][1].headers['X-CSRF-Token']).toBeUndefined();
        expect(fetchMock.mock.calls[1][1].headers['X-CSRF-Token']).toBe('fresh');
    });

    it('says in plain words to reload when the retry is refused too, and stops there', async () => {
        fetchMock.mockImplementation(async () => json(403, CSRF_REFUSED));

        await expect(login()).rejects.toThrow('This page was open too long to send that. Reload it and try again.');
        expect(fetchMock).toHaveBeenCalledTimes(2);
    });

    it('still reports a forced password change, which is another 403', async () => {
        fetchMock.mockResolvedValueOnce(json(403, { requirePasswordChange: true }));
        expect(await login()).toEqual({ requirePasswordChange: true });
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });
});

describe('the other CSRF-protected requests', () => {
    it('change-password is sent once more with the renewed cookie', async () => {
        fetchMock.mockImplementationOnce(async () => {
            cookies.cookie = '__Host-CSRF-TOKEN=fresh';
            return json(403, CSRF_REFUSED);
        });
        fetchMock.mockResolvedValueOnce(json(200, { message: 'Password changed.' }));
        const change = createAuthClient({ basename: '/admin', loginPath: '/login' }).apiChangePassword;

        expect(await change('someone', 'old', 'new password', 'new password')).toEqual({ message: 'Password changed.' });
        expect(fetchMock.mock.calls[1][1].headers['X-CSRF-Token']).toBe('fresh');
    });

    it('a second refusal reads as the plain sentence, and any other 403 is passed on untouched', async () => {
        fetchMock.mockImplementation(async () => json(403, CSRF_REFUSED));
        const stale = await fetchWithCsrfRetry('/api/v1/setup/initialize', () => ({ method: 'POST' }));
        expect(stale.status).toBe(403);
        expect((await stale.json()).error).toBe(CSRF_STALE);
        expect(fetchMock).toHaveBeenCalledTimes(2);

        fetchMock.mockReset();
        fetchMock.mockResolvedValueOnce(json(403, { error: 'Setup token is not valid.' }));
        const other = await fetchWithCsrfRetry('/api/v1/setup/initialize', () => ({ method: 'POST' }));
        expect((await other.json()).error).toBe('Setup token is not valid.');
        expect(fetchMock).toHaveBeenCalledTimes(1);
    });

    it('the setup wizard sends every protected request through the retry', () => {
        const pages = ['DatabaseConfig', 'Review'].map((n) => read(`modularca.setupui/src/pages/${n}.tsx`)).join('\n');
        expect(pages.match(/fetchWithCsrfRetry\('\/api\/v1\/setup\//g)).toHaveLength(4);
        expect(pages).not.toMatch(/fetch\('\/api\/v1\/setup\/[^']+', \{\s*method: 'POST'/);
    });
});

describe('the empty Certificate Requests tabs', () => {
    it('name approved requests that wait when Pending is empty', () => {
        expect(emptyRequestsText('Pending', 0)).toBe('Nothing is waiting to be approved or issued.');
        expect(emptyRequestsText('Pending', 1)).toBe('Nothing is pending. 1 approved request waits to be issued on the Approved tab.');
        expect(emptyRequestsText('Pending', 3)).toBe('Nothing is pending. 3 approved requests wait to be issued on the Approved tab.');
        expect(emptyRequestsText('Approved', 0)).toBe('No approved request is waiting to be issued.');
        expect(emptyRequestsText('Rejected', 2)).toBe('No request has this status.');
    });
});

describe('the reissue dialog', () => {
    const source = read('modularca.adminui/src/components/CertificateReissueModal.tsx');

    it('fills its form again only for another certificate, so a refusal keeps what was typed', () => {
        expect(source).toContain('}, [open, certSerial]);');
        expect(source).not.toContain('}, [open, cert]);');
    });

    it('refuses a country that is not two plain characters before the step-up prompt', () => {
        expect(source).toContain('if (validityInverted || sansInvalid || countryInvalid) return;');
        expect(source).toContain('disabled={submitting || validityInverted || sansInvalid || countryInvalid}');
    });
});
