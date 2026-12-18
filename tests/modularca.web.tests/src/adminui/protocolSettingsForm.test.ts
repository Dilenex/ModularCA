import { describe, expect, it } from 'vitest';
import {
    NO_REQUEST_PROFILE, challengeBoxes, challengeValue, cmpSignerNotice, emptyForm, formChanged, formFromConfig, formProblem,
    lacksRequestProfileInForm, missingAddressText, noRequestProfileNotice, requestBody, requestProfileChoices,
} from '@adminui/pages/protocolSettingsForm';

/**
 * One protocol's settings on one CA, as the Protocol Configuration page edits them: the form read
 * from a row, whether it changed, what a save sends, and the words of its notices.
 */

const words = (text: string): number => text.trim().split(/\s+/).length;

describe('the ACME challenge types', () => {
    it('are both ticked when the CA restricts none, as the server reads an empty value', () => {
        expect(challengeBoxes('')).toEqual(['http-01', 'dns-01']);
        expect(challengeBoxes(null)).toEqual(['http-01', 'dns-01']);
        expect(challengeBoxes('tls-alpn-01')).toEqual(['http-01', 'dns-01']);
        expect(emptyForm().acmeChallengeTypes).toEqual(['http-01', 'dns-01']);
        expect(challengeBoxes('dns-01')).toEqual(['dns-01']);
    });

    it('send no restriction for both, the one name for one, and cannot be saved with none', () => {
        expect(challengeValue(['dns-01', 'http-01'])).toBe('');
        expect(challengeValue(['dns-01'])).toBe('dns-01');
        expect(challengeValue([])).toBeNull();
        const form = { ...formFromConfig({ protocol: 'ACME', enabled: true }), acmeChallengeTypes: [] };
        expect(formProblem('ACME', form)).toContain('at least one challenge type');
        expect(requestBody('ACME', { ...form, acmeChallengeTypes: ['http-01'] }).acmeAllowedChallengeTypes).toBe('http-01');
    });
});

describe('the form', () => {
    const row = {
        protocol: 'EST', enabled: true, signingProfileId: 'sp', certProfileId: 'cp', requestProfileId: null,
        estRequireClientCert: true, estHttpAuthEnabled: false,
    };

    it('is read from the row, with none for a profile the row does not name', () => {
        const form = formFromConfig(row);
        expect(form).toMatchObject({ enabled: true, signingProfileId: 'sp', certProfileId: 'cp', requestProfileId: '', estRequireClientCert: true });
        expect(formFromConfig(null)).toEqual(emptyForm());
        expect(emptyForm().enabled).toBe(false);
    });

    it('has changed only when something its save sends differs', () => {
        const loaded = formFromConfig(row);
        expect(formChanged('EST', { ...loaded }, loaded)).toBe(false);
        expect(formChanged('EST', { ...loaded, requestProfileId: 'rp' }, loaded)).toBe(true);
        expect(formChanged('EST', { ...loaded, enabled: false }, loaded)).toBe(true);
        expect(formChanged('EST', { ...loaded, estHttpAuthEnabled: true }, loaded)).toBe(true);
        // A setting of another protocol is not sent, so it is no change.
        expect(formChanged('EST', { ...loaded, acmeRequireEab: true }, loaded)).toBe(false);
        expect(formChanged('OCSP', { ...loaded, certProfileId: 'other' }, loaded)).toBe(false);
        // The same challenge types ticked in another order are the same value.
        const acme = formFromConfig({ protocol: 'ACME', enabled: true });
        expect(formChanged('ACME', { ...acme, acmeChallengeTypes: ['dns-01', 'http-01'] }, acme)).toBe(false);
        expect(formChanged('ACME', { ...acme, acmeChallengeTypes: ['dns-01'] }, acme)).toBe(true);
    });

    it('sends the profiles, the request profile as the all-zero id for none, and the protocol\'s own settings', () => {
        const body = requestBody('EST', formFromConfig(row));
        expect(body).toEqual({
            enabled: true, signingProfileId: 'sp', certProfileId: 'cp', requestProfileId: NO_REQUEST_PROFILE,
            estRequireClientCert: true, estHttpAuthEnabled: false,
        });
        expect(NO_REQUEST_PROFILE).toBe('00000000-0000-0000-0000-000000000000');
        expect(requestBody('EST', { ...formFromConfig(row), requestProfileId: 'rp' }).requestProfileId).toBe('rp');
        expect(requestBody('OCSP', formFromConfig({ protocol: 'OCSP', enabled: true }))).toEqual({ enabled: true });
    });

    it('refuses MSAE with neither authentication method, as the server does', () => {
        const msae = formFromConfig({ protocol: 'MSAE', enabled: true, msaeAllowUsernameToken: false, msaeAllowKerberos: false });
        expect(formProblem('MSAE', msae)).toBe('At least one authentication method must stay enabled.');
        expect(formProblem('MSAE', { ...msae, msaeAllowKerberos: true })).toBeNull();
    });
});

describe('the request profiles offered', () => {
    it('are the unbound ones and the CA\'s own, by name', () => {
        const profiles = [
            { id: '1', name: 'servers' }, { id: '2', name: 'Own', certificateAuthorityId: 'a' },
            { id: '3', name: 'Other', certificateAuthorityId: 'b' }, { id: '4', name: 'Devices', certificateAuthorityId: null },
        ];
        expect(requestProfileChoices(profiles, 'a').map((p) => p.id)).toEqual(['4', '2', '1']);
        expect(profiles.map((p) => p.id)).toEqual(['1', '2', '3', '4']);
    });
});

describe('a protocol with no request profile', () => {
    it('gets an amber notice while it is on, for every protocol that issues, and none for OCSP', () => {
        const form = { ...emptyForm(), enabled: true };
        expect(lacksRequestProfileInForm('ACME', form)).toBe(true);
        expect(lacksRequestProfileInForm('ACME', { ...form, requestProfileId: 'rp' })).toBe(false);
        expect(lacksRequestProfileInForm('ACME', { ...form, enabled: false })).toBe(false);
        expect(lacksRequestProfileInForm('OCSP', form)).toBe(false);
        expect(noRequestProfileNotice('OCSP')).toBeNull();
    });

    it('says what each protocol then takes, truthfully, in 20 to 40 words with its title', () => {
        for (const protocol of ['ACME', 'EST', 'SCEP', 'CMP', 'MSAE']) {
            const notice = noRequestProfileNotice(protocol)!;
            expect(notice.title).toBe(`${protocol} has no request profile`);
            const count = words(`${notice.title} ${notice.detail}`);
            expect(count, protocol).toBeGreaterThanOrEqual(20);
            expect(count, protocol).toBeLessThanOrEqual(40);
            expect(notice.detail, protocol).toMatch(/approval/);
            expect(notice.detail).not.toMatch(/\b(enrolment|behaviour|licence)\b/i);
        }
        // ACME names are proven by challenge, EST names are bound to the client's identity.
        expect(noRequestProfileNotice('ACME')!.detail).toContain('any name a client proves it controls');
        expect(noRequestProfileNotice('EST')!.detail).toContain('match the identity it authenticated with');
        expect(noRequestProfileNotice('SCEP')!.detail).toContain('accepts any names');
        expect(noRequestProfileNotice('MSAE')!.detail).toContain('that template\'s request profile');
        expect(noRequestProfileNotice('CMP', 'a new CA')!.detail).toMatch(/^CMP on a new CA /);
    });
});

describe('the CMP signer', () => {
    it('is said nothing of while CMP is off or the CA has a signer', () => {
        expect(cmpSignerNotice({ enabled: false, signerConfigured: false, carriesDigitalSignature: false })).toBeNull();
        expect(cmpSignerNotice({ enabled: true, signerConfigured: true, carriesDigitalSignature: false })).toBeNull();
    });

    it('is a warning when the CA certificate lacks digitalSignature or cannot be read, and a plain line when it has it', () => {
        const warning = cmpSignerNotice({ enabled: true, signerConfigured: false, carriesDigitalSignature: false });
        expect(warning?.tone).toBe('warning');
        expect(cmpSignerNotice({ enabled: true, signerConfigured: false, carriesDigitalSignature: null })?.tone).toBe('warning');
        expect(cmpSignerNotice({ enabled: true, signerConfigured: false, carriesDigitalSignature: undefined })?.tone).toBe('warning');
        expect(cmpSignerNotice({ enabled: true, signerConfigured: false, carriesDigitalSignature: true })?.tone).toBe('muted');
        if (warning?.tone === 'warning') {
            expect(words(`${warning.title} ${warning.detail}`)).toBeLessThanOrEqual(40);
            expect(warning.detail).toContain('OpenSSL-based clients reject');
        }
    });
});

describe('a missing client address', () => {
    it('says why: not saved yet, no public base URL for OCSP, or no public name', () => {
        expect(missingAddressText('ACME', false)).toBe('Shown once the configuration is saved.');
        expect(missingAddressText('OCSP', true)).toContain('no public base URL');
        expect(missingAddressText('ACME', true)).toContain('public domain');
    });
});
