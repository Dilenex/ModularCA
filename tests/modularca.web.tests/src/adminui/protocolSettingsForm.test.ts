import { describe, expect, it } from 'vitest';
import {
    NO_REQUEST_PROFILE, approvalNotCollectableNotice, certProfilesFor, challengeBoxes, challengeValue, cmpSignerNotice, configRunState, designatedRequestProfileHint, designatedRequestProfiles, emptyForm,
    formChanged, formFromConfig, formProblem, groupRequestProfiles, lacksRequestProfileInForm, leadCertProfile, missingAddressText,
    noRequestProfileNotice, pairNoticeWords, pairStateOf, requestBody, requestProfileChoices, requestProfileLeads, requestProfilePairNotice,
} from '@adminui/pages/protocolSettingsForm';
import { requestProfileOptionLabel } from '@adminui/pages/requestProfileLabel';
import { advisoryCode } from '@adminui/pages/protocolAdvisories';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const page = readFileSync(fileURLToPath(new URL('../../../../modularca.adminui/src/pages/ProtocolConfig.tsx', import.meta.url)), 'utf8');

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

describe('the request profile leads the certificate profile', () => {
    const certs = [{ id: 'main', name: 'Main Certificate Profile' }, { id: 'tls', name: 'TLS Server' }, { id: 'dev', name: 'Device Client' }];
    const servers = { id: 'rp', name: 'Enterprise Server (EST)', effectiveDefaultCertProfileId: 'tls', designatedCertProfileIds: ['tls'] };
    const open = { id: 'any', name: 'Anything', effectiveDefaultCertProfileId: null, designatedCertProfileIds: [] };

    it('for ACME, EST, SCEP and CMP, not MSAE or OCSP', () => {
        expect(['acme', 'EST', 'SCEP', 'CMP'].every(requestProfileLeads)).toBe(true);
        expect(requestProfileLeads('MSAE')).toBe(false);
        expect(requestProfileLeads('OCSP')).toBe(false);
    });

    it('limits the certificate profiles offered to those it allows, all of them when it allows any', () => {
        expect(certProfilesFor('EST', certs, servers).map((p) => p.id)).toEqual(['tls']);
        expect(certProfilesFor('EST', certs, open).map((p) => p.id)).toEqual(['main', 'tls', 'dev']);
        expect(certProfilesFor('EST', certs, null).map((p) => p.id)).toEqual(['main', 'tls', 'dev']);
        expect(certProfilesFor('MSAE', certs, servers).map((p) => p.id)).toEqual(['main', 'tls', 'dev']);
    });

    it('preselects its default, else the first it allows that is offered, else keeps the current one', () => {
        expect(leadCertProfile('EST', 'main', servers, certProfilesFor('EST', certs, servers))).toBe('tls');
        expect(leadCertProfile('EST', 'main', { ...servers, effectiveDefaultCertProfileId: 'gone', designatedCertProfileIds: ['gone', 'dev'] }, certs)).toBe('dev');
        expect(leadCertProfile('EST', 'main', open, certs)).toBe('main');
        expect(leadCertProfile('EST', 'main', null, certs)).toBe('main');
        expect(leadCertProfile('MSAE', 'main', servers, certs)).toBe('main');
    });

    it('warns in amber, stating the problem and naming the profile to choose, for a pair it does not allow, in 20 to 40 words', () => {
        const notice = requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: servers, certProfiles: certs })!;
        expect(notice.title).toBe('EST is set to a profile its request profile does not allow');
        expect(notice.detail).toContain('"Main Certificate Profile"');
        expect(notice.detail).toContain('"Enterprise Server (EST)" does not allow');
        expect(notice.detail).toContain('Choose "TLS Server"');
        // Every enrollment under such a pair is refused, so the notice never says one issues.
        expect(notice.detail).toContain('Every enrollment is refused until the certificate profile is changed.');
        for (const state of ['issues', 'cannotRun', 'off', 'default', 'unsaved'] as const) {
            const n = requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: servers, certProfiles: certs, state, where: state === 'default' ? 'a new CA' : 'this CA' })!;
            expect(words(n.detail)).toBeGreaterThanOrEqual(20);
            expect(words(n.detail)).toBeLessThanOrEqual(40);
        }
        expect(requestProfilePairNotice({ protocol: 'EST', certProfileId: 'tls', requestProfile: servers, certProfiles: certs })).toBeNull();
        expect(requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: open, certProfiles: certs })).toBeNull();
        expect(requestProfilePairNotice({ protocol: 'MSAE', certProfileId: 'main', requestProfile: servers, certProfiles: certs })).toBeNull();
        expect(requestProfilePairNotice({ protocol: 'EST', certProfileId: '', requestProfile: servers, certProfiles: certs })).toBeNull();
    });

    it('says an unsaved pair cannot be saved, since every enrollment under it would be refused', () => {
        const unsaved = requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: servers, certProfiles: certs, state: 'unsaved' })!;
        expect(unsaved.detail).toBe('EST on this CA would be set to "Main Certificate Profile", which "Enterprise Server (EST)" does not allow. '
            + 'It cannot be saved, since every enrollment under it would be refused. Choose "TLS Server" under Certificate Profile, then save.');
        // A caller that still passes the name it used to show is not echoed.
        expect(pairNoticeWords({ protocol: 'EST', where: 'this CA', current: 'Main Certificate Profile', requestProfileName: 'Enterprise Server (EST)', lead: 'TLS Server'}).detail)
            .not.toMatch(/issue under|still issue/);
    });

    it('words the stored pair from the stored row when the request profile list is not known, never echoing the refusal sentence', () => {
        const refusal = "The request profile 'Enterprise Server (EST)' does not permit this request: the certificate profile is not one it allows. Allowed: TLS Server.";
        const stored = { requestProfileName: 'Enterprise Server (EST)', certProfileName: 'Main Certificate Profile', allowedCertProfileNames: ['TLS Server'] };
        const notice = requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: null, certProfiles: certs, storedRefusal: refusal, stored })!;
        expect(notice).toEqual(requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: servers, certProfiles: certs }));
        expect(notice.detail).not.toContain('does not permit this request');
        expect(requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: null, certProfiles: certs })).toBeNull();
        const blocked = requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: null, certProfiles: certs, storedRefusal: refusal, stored, state: 'cannotRun' })!;
        expect(blocked.detail).not.toMatch(/still issue/);
    });

    it('never says requests issue under such a pair: one truthful set of sentences per state', () => {
        const say = (state: 'issues' | 'cannotRun' | 'off' | 'default' | 'unsaved') =>
            requestProfilePairNotice({ protocol: 'EST', certProfileId: 'main', requestProfile: servers, certProfiles: certs, state })!;
        expect(say('cannotRun').title).toBe('EST is set to a profile its request profile does not allow');
        expect(say('cannotRun').detail).toContain('Every enrollment is refused until the certificate profile is changed.');
        expect(say('off').detail).toContain('EST is off; once switched on, every enrollment would be refused.');
        expect(say('default').title).toBe('EST defaults to a profile its request profile does not allow');
        expect(say('default').detail).toContain('New CAs get this pair, and refuse every enrollment under it, until it is changed.');
        for (const state of ['issues', 'cannotRun', 'off', 'default', 'unsaved'] as const) {
            expect(say(state).detail).not.toMatch(/still issue|\bissues under\b/);
            expect(say(state).title).not.toMatch(/\bissues under\b/);
        }
        // The title states the problem; it no longer names the profiles.
        expect(say('issues').title).not.toContain('points at');
    });

    it('reads the run state from the stored row, as the table cell does', () => {
        const blocker = { reason: 'EstNoAuthentication', message: 'x' };
        expect(configRunState(null)).toBe('off');
        expect(configRunState({ enabled: false, advisories: [blocker] })).toBe('off');
        expect(configRunState({ enabled: true, advisories: [blocker] })).toBe('cannotRun');
        expect(configRunState({ enabled: true, advisories: [{ reason: 'PqcOnlyMsaeClassicalKeys', message: 'x' }] })).toBe('on');
        expect(configRunState({ enabled: true })).toBe('on');
        expect(pairStateOf('on')).toBe('issues');
        expect(pairStateOf('cannotRun')).toBe('cannotRun');
        expect(pairStateOf('off')).toBe('off');
    });

    it('shows Cannot run in the panel header when the protocol is on but blocked, and passes that state to the pair notice', () => {
        expect(page).toContain("label={runState === 'cannotRun' ? heldWords(advisoriesOf(config)) : runState === 'on' ? 'Enabled' : 'Disabled'}");
        expect(page).toContain("state: storedPair ? pairStateOf(runState) : 'unsaved'");
        expect(page).not.toContain('issuesUnderCertProfileName');
        // The stored pair's own notice names the profiles, so the top list leaves out its advisory.
        expect(page).toContain('advisories.filter((a) => a.reason !== CERT_PROFILE_NOT_ALLOWED_ADVISORY)');
    });
});

describe('the request profile picker', () => {
    const rps = [{ id: 'acme', name: 'Web TLS' }, { id: 'est', name: 'Enterprise Server (EST)' }, { id: 'code', name: 'Code Signing' }];

    it('lists the profile designated for the protocol first and keeps every other one the server accepts', () => {
        expect(groupRequestProfiles(rps, ['est'])).toEqual({ designated: [rps[1]], others: [rps[0], rps[2]] });
        expect(groupRequestProfiles(rps, [])).toEqual({ designated: [], others: rps });
        expect(groupRequestProfiles(rps, ['gone'])).toEqual({ designated: [], others: rps });
        expect(page).toContain('<optgroup label="Other request profiles">');
        expect(page).toContain('<optgroup label={`Designated for ${protocol}`}>');
    });

    it('takes the designated profile of each protocol from the scope\'s protocol defaults', () => {
        expect(designatedRequestProfiles({ protocols: [
            { protocol: 'EST', requestProfileId: 'est' }, { protocol: 'acme', requestProfileId: 'acme' }, { protocol: 'OCSP', requestProfileId: null },
        ] })).toEqual({ EST: 'est', ACME: 'acme' });
        expect(designatedRequestProfiles(null)).toEqual({});
    });

    it('says under the picker what "Designated for" means, only while that group is shown', () => {
        expect(designatedRequestProfileHint('EST')).toBe(
            "Designated for EST is the request profile Defaults for New CAs sets for EST in this CA's space, else the instance's. Any listed profile may be chosen.");
        expect(page).toContain('{requestGroups.designated.length > 0 && <FieldHint>{designatedRequestProfileHint(protocol)}</FieldHint>}');
        const guide = readFileSync(fileURLToPath(new URL('../../../../modularca.docsui/src/pages/AdminUiGuide.tsx', import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
        expect(guide).toContain('A request profile is <strong>designated</strong> for a protocol when Defaults for New CAs, on Protocol Config, names it for that protocol');
        expect(guide).toContain('The picker lists first, under Designated for and the');
    });

    it('marks an approval-gated profile as the other pickers do', () => {
        expect(requestProfileOptionLabel({ name: 'Code Signing', requireApproval: true })).toBe('Code Signing (approval)');
        expect(requestProfileOptionLabel({ name: 'Code Signing', requireApproval: true }, { thisCa: true })).toBe('Code Signing (approval, this CA)');
        expect(requestProfileOptionLabel({ name: 'Device', requireApproval: false }, { thisCa: true })).toBe('Device (this CA)');
        expect(requestProfileOptionLabel({ name: 'Device' })).toBe('Device');
        expect(page).toContain('requestProfileOptionLabel(p, { thisCa: !!p.certificateAuthorityId })');
    });
});

describe('the code a protocol notice shows', () => {
    it('is a catalog code or none, never an internal identifier', () => {
        expect(advisoryCode('EstNoAuthentication')).toBeUndefined();
        expect(advisoryCode('ScepWithoutChallenge')).toBeUndefined();
        expect(advisoryCode('PqcOnlyScepUnavailable')).toBe('MCA-POL-004');
        expect(advisoryCode('CaDisabled')).toBe('MCA-CFG-015');
        expect(advisoryCode('MCA-CFG-022')).toBe('MCA-CFG-022');
        expect(advisoryCode(null)).toBeUndefined();
        expect(page).not.toMatch(/code: (a|open|systemProfile)\.reason/);
    });
});

describe('a request profile that requires approval', () => {
    const coded = { name: 'Code Signing', requireApproval: true };

    it('is warned of on ACME, CMP and EST, whose clients cannot collect a certificate approved later, in 20 to 40 words', () => {
        for (const protocol of ['ACME', 'CMP', 'EST']) {
            const notice = approvalNotCollectableNotice(protocol, coded)!;
            expect(notice.title).toBe(`${protocol} cannot wait for approval`);
            const count = words(`${notice.title} ${notice.detail}`);
            expect(count, protocol).toBeGreaterThanOrEqual(20);
            expect(count, protocol).toBeLessThanOrEqual(40);
            expect(notice.detail).toContain('Code Signing requires approval');
        }
        expect(approvalNotCollectableNotice('ACME', coded)!.detail).toContain('refuses every request');
        expect(approvalNotCollectableNotice('EST', coded)!.detail).toContain('never collects an approved one');
    });

    it('is not warned of on SCEP and MSAE, which poll, nor for a profile that requires none', () => {
        expect(approvalNotCollectableNotice('SCEP', coded)).toBeNull();
        expect(approvalNotCollectableNotice('MSAE', coded)).toBeNull();
        expect(approvalNotCollectableNotice('ACME', { name: 'Web TLS', requireApproval: false })).toBeNull();
        expect(approvalNotCollectableNotice('ACME', null)).toBeNull();
        expect(page).toContain('{approvalNotCollectable && <InlineNotice className="mt-2" severity="warning" notice={approvalNotCollectable} />}');
    });
});
