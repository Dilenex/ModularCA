import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    builtInChoiceLabel, defaultableProfiles, defaultableRequestProfiles, defaultsBody, defaultsFormChanged, defaultsFormOf,
    issuableCertProfiles, removeLabel, setAsideNotice, setAsideRequestNotice, sourceLine,
    type ProtocolDefault,
} from '@adminui/pages/protocolDefaultsModel';
import { systemProfileFindings, systemProfileNotice } from '@adminui/pages/protocolAdvisories';

/**
 * The defaults a protocol starts with on a new CA: the pure model, and what the component's and
 * the page's source can say. This project has no browser, so nothing here shows the card drawn.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const words = (text: string): number => text.trim().split(/\s+/).length;

const item = (over: Partial<ProtocolDefault> = {}): ProtocolDefault => ({
    protocol: 'EST', enabled: true, certProfileId: 'main', certProfileName: 'Main Certificate Profile',
    storedCertProfileId: null, source: 'builtIn', takesProfile: true, ...over,
});

describe('the request profile of a default', () => {
    it('is chosen from the unbound request profiles, by name', () => {
        const profiles = [{ id: '1', name: 'servers' }, { id: '2', name: 'Bound', certificateAuthorityId: 'ca' }, { id: '3', name: 'Devices', certificateAuthorityId: null }];
        expect(defaultableRequestProfiles(profiles).map((p) => p.id)).toEqual(['3', '1']);
    });

    it('is read into the form, sent as the all-zero id for none, and left out for OCSP', () => {
        const stored = item({ storedCertProfileId: 'cp', requestProfileId: 'rp' });
        expect(defaultsFormOf(stored)).toEqual({ enabled: true, certProfileId: 'cp', requestProfileId: 'rp' });
        expect(defaultsFormOf(item())).toEqual({ enabled: true, certProfileId: '', requestProfileId: '' });
        expect(defaultsBody('s1', { enabled: true, certProfileId: '', requestProfileId: '' }, true))
            .toEqual({ spaceId: 's1', enabled: true, certProfileId: null, requestProfileId: '00000000-0000-0000-0000-000000000000' });
        expect(defaultsBody(null, { enabled: false, certProfileId: 'cp', requestProfileId: 'rp' }, false)).toEqual({ spaceId: null, enabled: false });
    });

    it('makes Save available only after a change', () => {
        const loaded = { enabled: true, certProfileId: '', requestProfileId: '' };
        expect(defaultsFormChanged({ ...loaded }, loaded)).toBe(false);
        expect(defaultsFormChanged({ ...loaded, requestProfileId: 'rp' }, loaded)).toBe(true);
        expect(defaultsFormChanged({ ...loaded, enabled: false }, loaded)).toBe(true);
        expect(read('modularca.adminui/src/pages/ProtocolDefaults.tsx')).toContain('disabled={busy || !changed} className={actionButtonPrimary}');
    });

    it('gets an amber notice of 20 to 40 words when the stored one is bound to a CA now', () => {
        const notice = setAsideRequestNotice({ protocol: 'EST', setAsideRequestProfileName: 'Rebound' });
        expect(notice?.title).toBe('The stored EST request profile is not used');
        expect(notice!.detail).toContain('"Rebound"');
        expect(words(notice!.detail)).toBeGreaterThanOrEqual(20);
        expect(words(notice!.detail)).toBeLessThanOrEqual(40);
        expect(setAsideRequestNotice({ protocol: 'EST' })).toBeNull();
    });
});

describe('the profiles offered as a default', () => {
    const profiles = [
        { id: '1', name: 'Web Server' },
        { id: '2', name: 'Staging Devices', spaceId: 's1' },
        { id: '3', name: 'Other Devices', spaceId: 's2' },
        { id: '4', name: 'Bound', spaceId: 's1', certificateAuthorityId: 'ca' },
        { id: '5', name: 'A CA profile', isCaProfile: true },
        // Marked by the server, by role or kind: a system one, a CA's custom responder, one listing time stamping.
        { id: '6', name: 'CMP Signer Certificate Profile', isInfrastructure: true },
        { id: '7', name: 'Custom responder', isInfrastructure: true },
        { id: '8', name: 'Staging TSA', spaceId: 's1', isInfrastructure: true },
    ];

    it('are instance-wide leaf profiles for the instance', () => {
        expect(defaultableProfiles(profiles, null).map((p) => p.name)).toEqual(['Web Server']);
    });

    it('add the space\'s own for a space, and never another space\'s, a CA\'s, a CA profile or an infrastructure one', () => {
        expect(defaultableProfiles(profiles, 's1').map((p) => p.name)).toEqual(['Staging Devices', 'Web Server']);
    });

    it('leave out an infrastructure profile by the server\'s mark, never by its name', () => {
        expect(defaultableProfiles([{ id: 'x', name: 'TSA Certificate Profile' }], null).map((p) => p.id)).toEqual(['x']);
        const model = read('modularca.adminui/src/pages/protocolDefaultsModel.ts');
        expect(model).not.toMatch(/Certificate Profile'/);
        expect(model).not.toContain('SYSTEM_PROFILE_NAMES');
    });

    it('a CA\'s protocol card offers every profile but an infrastructure one, in the order given, narrowed by the request profile', () => {
        expect(issuableCertProfiles(profiles).map((p) => p.id)).toEqual(['1', '2', '3', '4', '5']);
        const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
        expect(page).toContain('const issuable = issuableCertProfiles(certProfiles);');
        expect(page).toContain('const offeredCerts = certProfilesFor(protocol, issuable, chosenRequest);');
        expect(page).toContain('{offeredCerts.map((p: any) => <option key={p.id} value={p.id}>{p.name}</option>)}');
        expect(page).toContain("'kept for the system' : 'not allowed by the request profile'}; choose another)");
    });

    it('are listed by name, ignoring case, and leave the list given in its own order', () => {
        const given = [{ id: 'b', name: 'beta' }, { id: 'c', name: 'Gamma' }, { id: 'a', name: 'Alpha' }];
        const before = given.map((p) => p.name);
        expect(defaultableProfiles(given, null).map((p) => p.name)).toEqual(['Alpha', 'beta', 'Gamma']);
        expect(given.map((p) => p.name)).toEqual(before);
    });

    it('the server refuses, with its own code, by role and kind', () => {
        const server = read('ModularCA.API/Controllers/v1/Admin/AdminProtocolDefaultsController.cs');
        expect(server).toContain('ProtocolDefaults.WhyNotDefaultAsync(db, profile, spaceId');
        expect(server).toContain('ErrorCodes.InfrastructureProfileAsDefault');
    });
});

describe('a stored default that can no longer be one', () => {
    it('gets an amber notice of 20 to 40 words naming the profile set aside', () => {
        const notice = setAsideNotice({ protocol: 'EST', setAsideCertProfileName: 'Custom responder' });
        expect(notice?.title).toBe('The stored EST default is not used');
        expect(notice!.detail).toContain('"Custom responder"');
        expect(words(notice!.detail)).toBeGreaterThanOrEqual(20);
        expect(words(notice!.detail)).toBeLessThanOrEqual(40);
        expect(setAsideNotice({ protocol: 'EST', setAsideCertProfileName: null })).toBeNull();
        expect(setAsideNotice({ protocol: 'EST' })).toBeNull();
        const card = read('modularca.adminui/src/pages/ProtocolDefaults.tsx');
        expect(card).toContain('<InlineNotice severity="warning" notice={setAside} />');
    });
});

describe('a protocol that issues under a system profile', () => {
    it('gets a notice of 20 to 40 words that names the profile, keyed on the server\'s mark, and OCSP gets none', () => {
        const notice = systemProfileNotice({ protocol: 'est', certProfileName: 'Custom responder', certProfileInfrastructure: true });
        expect(notice?.reason).toBe('ProtocolIssuesUnderSystemProfile');
        expect(notice!.message).toContain('EST on this CA issues under "Custom responder"');
        expect(words(notice!.message)).toBeGreaterThanOrEqual(20);
        expect(words(notice!.message)).toBeLessThanOrEqual(40);
        expect(systemProfileNotice({ protocol: 'OCSP', certProfileName: 'Custom responder', certProfileInfrastructure: true })).toBeNull();
        // A name alone says nothing: only the server's mark does.
        expect(systemProfileNotice({ protocol: 'EST', certProfileName: 'CMP Signer Certificate Profile' })).toBeNull();
        expect(systemProfileNotice({ protocol: 'EST', certProfileName: 'Main Certificate Profile', certProfileInfrastructure: false })).toBeNull();
        expect(systemProfileNotice({ protocol: 'EST' })).toBeNull();
        expect(systemProfileNotice(null)).toBeNull();
    });

    it('is listed on System Health for every enabled protocol of every CA, children included', () => {
        const row = (protocol: string, enabled: boolean, certProfileName: string, certProfileInfrastructure = true) =>
            ({ protocol, enabled, certProfileName, certProfileInfrastructure });
        const hierarchy = [
            { id: 'b', name: 'Beta', protocolConfigs: [row('EST', true, 'CMP Signer Certificate Profile'), row('ACME', false, 'CMP Signer Certificate Profile'), row('OCSP', true, 'CMP Signer Certificate Profile')],
                children: [{ id: 'a', name: 'Alpha', protocolConfigs: [row('cmp', true, 'TSA Certificate Profile'), row('EST', true, 'Main Certificate Profile', false)] }] },
        ];
        expect(systemProfileFindings(hierarchy)).toEqual([
            { caId: 'a', caName: 'Alpha', protocol: 'CMP', profileName: 'TSA Certificate Profile' },
            { caId: 'b', caName: 'Beta', protocol: 'EST', profileName: 'CMP Signer Certificate Profile' },
        ]);
        expect(systemProfileFindings([])).toEqual([]);
        const health = read('modularca.adminui/src/pages/SystemHealth.tsx');
        expect(health).toContain('const systemProfiles = hierarchy?.ok ? systemProfileFindings(hierarchy.value) : [];');
        // An amber badge; the protocols that cannot run at all are in Needs attention, not on this card.
        expect(health).toContain('<StatusBadge status="held" label="System profile" />');
        expect(health).not.toContain('label="Cannot run"');
        const text = health.match(/<p className="text-xs text-warn max-w-3xl">\s*(These protocols issue under [^<]*)</);
        expect(text).not.toBeNull();
        expect(words(text![1] + ' Protocol Configuration.')).toBeLessThanOrEqual(40);
    });

    it('is shown in the settings, following the profile picked', () => {
        const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
        expect(page).toContain('const chosenCert = certProfiles.find((p: any) => p.id === form.certProfileId);');
        expect(page).toContain('title: `${protocol} issues under a system profile`');
    });
});

describe('the words', () => {
    it('say where the default comes from', () => {
        expect(sourceLine('space', 'Staging')).toBe('Set for Staging.');
        expect(sourceLine('instance', 'Staging')).toBe("Staging has none of its own: the instance's default applies.");
        expect(sourceLine('instance', null)).toBe('Set for the instance.');
        expect(sourceLine('builtIn', null)).toBe('Nothing is set: the built-in rule applies.');
    });

    it('name the profile the built-in rule picks, while no profile is stored', () => {
        expect(builtInChoiceLabel(item())).toBe('Built-in choice (Main Certificate Profile)');
        expect(builtInChoiceLabel(item({ storedCertProfileId: 'x', certProfileName: 'Web Server' }))).toBe('Built-in choice');
    });

    it('say when the built-in choice is the request profile\'s default', () => {
        expect(builtInChoiceLabel(item({ certProfileName: 'TLS Server', certProfileFromRequestProfile: true })))
            .toBe("Built-in choice (TLS Server, the request profile's default)");
        expect(builtInChoiceLabel(item(), 'Device Client')).toBe("Built-in choice (Device Client, the request profile's default)");
        expect(builtInChoiceLabel(item(), null)).toBe('Built-in choice');
    });

    it('offer to remove only a row of the scope\'s own', () => {
        expect(removeLabel('space', 's1')).toBe("Use the instance's default");
        expect(removeLabel('instance', 's1')).toBeNull();
        expect(removeLabel('builtIn', 's1')).toBeNull();
        expect(removeLabel('instance', null)).toBe('Use the built-in rule');
        expect(removeLabel('builtIn', null)).toBeNull();
    });
});

describe('the defaults card', () => {
    const card = read('modularca.adminui/src/pages/ProtocolDefaults.tsx');
    const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');

    it('opens from its own button, for the scope the top bar names', () => {
        expect(page).toContain('{showDefaults && mayEditDefaults && (');
        expect(page).toContain('const defaults = defaultsSpace({ caId: scopeCaId, spaceId: scopeSpaceId }, tableCas);');
        expect(page).toContain('spaceId={defaults.spaceId}');
        expect(card).toContain('<button type="button" onClick={onClose} className={actionButton}>Close</button>');
    });

    it('saves and removes with a second-factor check asked for the scope', () => {
        expect(card).toContain("const target = spaceId ?? 'instance';");
        expect(card).toContain('requireStepUp, StepUpOps.UpdateProtocolConfig, target);');
        expect(card).toContain('apiPutWithMfa<any>(`/api/v1/admin/protocol-defaults/${protocol}`,');
        expect(card).toContain('defaultsBody(spaceId, form, item.takesProfile),');
        expect(card).toContain('apiDeleteWithMfa(`/api/v1/admin/protocol-defaults/${protocol}${query}`, requireStepUp, StepUpOps.UpdateProtocolConfig, target);');
    });

    it('says that existing CAs are not changed, in a notice of 20 to 40 words', () => {
        const detail = card.match(/detail: `(A new CA starts [^`]*)`/);
        expect(detail).not.toBeNull();
        expect(words(`Only CAs created from now on ${detail![1]}`)).toBeGreaterThanOrEqual(20);
        expect(words(`Only CAs created from now on ${detail![1]}`)).toBeLessThanOrEqual(40);
        expect(detail![1]).toContain('CAs that already exist keep their own');
        expect(card).toMatch(/<InlineNotice\s+severity="info"/);
    });

    it('fills its card of the card layout with its notices inside, labels its fields, gives every button a type, and keeps American spelling', () => {
        for (const id of ['protocol-default-protocol', 'protocol-default-profile', 'protocol-default-request-profile']) {
            expect(card).toContain(`<label htmlFor="${id}"`);
            expect(card).toContain(`id="${id}"`);
        }
        expect(card).toContain('<ToggleField label="Enabled on a new CA"');
        expect(card).toContain('<section aria-labelledby="protocol-defaults-heading" className="bg-raised border border-line rounded-lg overflow-hidden">');
        // Every notice sits in the card, so none is wider than the form.
        expect(card).not.toContain('<div className="lg:w-1/2 space-y-4">');
        expect(card.split('<button').length - 1).toBe(card.split('<button type="button"').length - 1);
        expect(card).not.toMatch(/Modular CA|\b(enrolment|behaviour|licence|colour|centre)/i);
    });

    it('warns when a new CA would take any names, and says SCEP starts off on a CA whose key is not RSA', () => {
        expect(card).toContain("noRequestProfileNotice(protocol, 'a new CA')");
        expect(card).toContain("{protocol === 'SCEP' && (");
        expect(card).toContain('A new CA whose key is not RSA starts with SCEP off, whatever is set here.');
    });
});
