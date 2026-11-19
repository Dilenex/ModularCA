import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    SYSTEM_PROFILE_NAMES, builtInChoiceLabel, defaultableProfiles, defaultsScope, removeLabel, sourceLine,
    type ProtocolDefault,
} from '@adminui/pages/protocolDefaultsModel';
import { NO_SPACE } from '@adminui/pages/protocolMapModel';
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

describe('the scope of the defaults', () => {
    it('is the instance for "All spaces" and for "No space", and the space otherwise', () => {
        expect(defaultsScope('')).toBeNull();
        expect(defaultsScope(NO_SPACE)).toBeNull();
        expect(defaultsScope('s1')).toBe('s1');
    });
});

describe('the profiles offered as a default', () => {
    const profiles = [
        { id: '1', name: 'Web Server' },
        { id: '2', name: 'Staging Devices', spaceId: 's1' },
        { id: '3', name: 'Other Devices', spaceId: 's2' },
        { id: '4', name: 'Bound', spaceId: 's1', certificateAuthorityId: 'ca' },
        { id: '5', name: 'A CA profile', isCaProfile: true },
        ...SYSTEM_PROFILE_NAMES.map((name, i) => ({ id: `sys${i}`, name })),
    ];

    it('are instance-wide leaf profiles for the instance', () => {
        expect(defaultableProfiles(profiles, null).map((p) => p.name)).toEqual(['Web Server']);
    });

    it('add the space\'s own for a space, and never another space\'s, a CA\'s, a CA profile or a system one', () => {
        expect(defaultableProfiles(profiles, 's1').map((p) => p.name)).toEqual(['Staging Devices', 'Web Server']);
    });

    it('are listed by name, ignoring case, and leave the list given in its own order', () => {
        const given = [{ id: 'b', name: 'beta' }, { id: 'c', name: 'Gamma' }, { id: 'a', name: 'Alpha' }];
        const before = given.map((p) => p.name);
        expect(defaultableProfiles(given, null).map((p) => p.name)).toEqual(['Alpha', 'beta', 'Gamma']);
        expect(given.map((p) => p.name)).toEqual(before);
    });

    it('name the same system profiles the server refuses', () => {
        const server = read('ModularCA.Shared/Utils/SystemCertProfiles.cs');
        const names = [...server.matchAll(/public const string \w+ = "([^"]+)";/g)].map((m) => m[1]);
        expect([...SYSTEM_PROFILE_NAMES].sort()).toEqual(names.sort());
    });
});

describe('a protocol that issues under a system profile', () => {
    it('gets a notice of 20 to 40 words that names the profile, and OCSP gets none', () => {
        const notice = systemProfileNotice({ protocol: 'est', certProfileName: 'CMP Signer Certificate Profile' });
        expect(notice?.reason).toBe('ProtocolIssuesUnderSystemProfile');
        expect(notice!.message).toContain('EST on this CA issues under "CMP Signer Certificate Profile"');
        expect(words(notice!.message)).toBeGreaterThanOrEqual(20);
        expect(words(notice!.message)).toBeLessThanOrEqual(40);
        expect(systemProfileNotice({ protocol: 'OCSP', certProfileName: 'CMP Signer Certificate Profile' })).toBeNull();
        expect(systemProfileNotice({ protocol: 'EST', certProfileName: 'Main Certificate Profile' })).toBeNull();
        expect(systemProfileNotice({ protocol: 'EST' })).toBeNull();
        expect(systemProfileNotice(null)).toBeNull();
    });

    it('is listed on System Health for every enabled protocol of every CA, children included', () => {
        const row = (protocol: string, enabled: boolean, certProfileName: string) => ({ protocol, enabled, certProfileName });
        const hierarchy = [
            { id: 'b', name: 'Beta', protocolConfigs: [row('EST', true, 'CMP Signer Certificate Profile'), row('ACME', false, 'CMP Signer Certificate Profile'), row('OCSP', true, 'CMP Signer Certificate Profile')],
                children: [{ id: 'a', name: 'Alpha', protocolConfigs: [row('cmp', true, 'TSA Certificate Profile'), row('EST', true, 'Main Certificate Profile')] }] },
        ];
        expect(systemProfileFindings(hierarchy)).toEqual([
            { caId: 'a', caName: 'Alpha', protocol: 'CMP', profileName: 'TSA Certificate Profile' },
            { caId: 'b', caName: 'Beta', protocol: 'EST', profileName: 'CMP Signer Certificate Profile' },
        ]);
        expect(systemProfileFindings([])).toEqual([]);
        const health = read('modularca.adminui/src/pages/SystemHealth.tsx');
        expect(health).toContain('const systemProfiles = hierarchy?.ok ? systemProfileFindings(hierarchy.value) : [];');
        // An amber badge, and the list of protocols that cannot run at all comes first.
        expect(health).toContain('<StatusBadge status="held" label="System profile" />');
        expect(health.indexOf('label="Cannot run"')).toBeLessThan(health.indexOf('label="System profile"'));
        const text = health.match(/<p className="text-xs text-warn max-w-3xl">\s*(These protocols issue under [^<]*)</);
        expect(text).not.toBeNull();
        expect(words(text![1] + ' Protocol Configuration.')).toBeLessThanOrEqual(40);
    });

    it('is shown on the card\u2019s heading and inside it, following the profile picked', () => {
        const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
        expect(page).toContain('<span className="text-xs font-medium text-warn whitespace-nowrap">System profile</span>');
        expect(page).toContain('const chosen = certProfiles.find((p: any) => p.id === form.certProfileId);');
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

    it('opens for a protocol selected with no CA, for the scope the Space dropdown names', () => {
        expect(page).toContain('{!selectedCaId && expandedProtocol && !loading && !error && (');
        expect(page).toContain('const defaultsSpaceId = defaultsScope(spaceFilter);');
        expect(page).toContain('spaceId={defaultsSpaceId}');
    });

    it('is followed by a small line, not a panel, that says where the CA settings are', () => {
        expect(page).toContain('<p className="text-xs text-ink-muted">{`Select a CA to see its ${expandedProtocol} settings.`}</p>');
        // And not at all when no CA is listed to select.
        expect(page).toContain('listedCas.length > 0 && <p className="text-xs text-ink-muted">{`Select a CA to see its ${expandedProtocol} settings.`}</p>');
    });

    it('saves and removes with a second-factor check asked for the scope', () => {
        expect(card).toContain("const target = spaceId ?? 'instance';");
        expect(card).toContain('requireStepUp, StepUpOps.UpdateProtocolConfig, target);');
        expect(card).toContain('apiPutWithMfa<any>(`/api/v1/admin/protocol-defaults/${protocol}`,');
        expect(card).toContain('apiDeleteWithMfa(`/api/v1/admin/protocol-defaults/${protocol}${query}`, requireStepUp, StepUpOps.UpdateProtocolConfig, target);');
    });

    it('says that existing CAs are not changed, in a notice of 20 to 40 words', () => {
        const detail = card.match(/detail: `(A new CA starts [^`]*)`/);
        expect(detail).not.toBeNull();
        expect(words(detail![1])).toBeGreaterThanOrEqual(20);
        expect(words(detail![1])).toBeLessThanOrEqual(40);
        expect(detail![1]).toContain('CAs that already exist keep their own');
        expect(card).toMatch(/<InlineNotice\s+severity="info"/);
    });

    it('labels its two controls, gives every button a type, and keeps American spelling', () => {
        for (const id of ['protocol-default-enabled', 'protocol-default-profile']) {
            expect(card).toContain(`<label htmlFor="${id}"`);
            expect(card).toContain(`id="${id}"`);
        }
        expect(card.split('<button').length - 1).toBe(card.split('<button type="button"').length - 1);
        expect(card).not.toMatch(/Modular CA|\b(enrolment|behaviour|licence|colour|centre)/i);
    });

    it('says SCEP starts off on a CA whose key is not RSA', () => {
        expect(card).toContain("{protocol === 'SCEP' && (");
        expect(card).toContain('A new CA whose key is not RSA starts with SCEP off, whatever is set here.');
    });
});
