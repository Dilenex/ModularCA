import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { ProfileUsageModel } from '@shared/generated';
import {
    UNUSED_TITLE, countedLines, deleteDisabledReason, hasLiveUsers, historyLine, listedUnused, usagePath, userLink, userText,
} from '@adminui/pages/profiles/profileUsage';
import { hoursText } from '@adminui/pages/profiles/sshLifetime';
import { CUSTOM_PERIOD, formatPeriod, parsePeriod, withUnit } from '@adminui/pages/profiles/periodUnits';
import { INHERIT_NONE, INHERIT_ON_NO_PARENT, inheritChoice, inheritChoiceValue, inheritOffValue } from '@adminui/pages/profiles/inheritChoice';
import {
    PQC_ONLY_REFUSED, anyRowHas, certProfileUnderPqcOnly, keyFamiliesText, keyFamiliesUnderPqcOnly, keyFamiliesUnderPqcOnlyText, requestCertProfileText, usagesText,
} from '@adminui/pages/profiles/profileColumns';
import type { PqcOnlyState } from '@shared/generated';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

const empty: ProfileUsageModel = {
    users: [], hiddenUsers: 0, openRequests: 0, enrollmentTokens: 0, bulkReissueRuns: 0, pastRequests: 0, issuedCertificates: 0,
    systemPurpose: null, deleteBlockedReason: null,
};

/**
 * The Used by list and the disabled Delete read the server's answer (GET .../usage); nothing here
 * judges "in use" on its own. Also the Profiles page's small text helpers: SSH lifetimes in
 * words, periods as number and unit with a custom fallback, the one parent control, and the
 * list columns.
 */
describe('profile usage', () => {
    it('asks each kind of profile at its own endpoint', () => {
        expect(usagePath('cert', 'a')).toBe('/api/v1/admin/cert-profiles/a/usage');
        expect(usagePath('signing', 'a')).toBe('/api/v1/admin/signing-profiles/a/usage');
        expect(usagePath('request', 'a')).toBe('/api/v1/admin/request-profiles/a/usage');
        expect(usagePath('ssh-signing', 'a')).toBe('/api/v1/admin/ssh/profiles/signing/a/usage');
        expect(usagePath('ssh-cert', 'a')).toBe('/api/v1/admin/ssh/profiles/cert/a/usage');
        expect(usagePath('ssh-request', 'a')).toBe('/api/v1/admin/ssh/profiles/request/a/usage');
    });

    it('says what each user is and links the ones with a page', () => {
        expect(userText({ kind: 'Protocol', id: 'ca', name: 'Issuing CA', detail: 'ACME', off: false })).toBe('ACME on Issuing CA');
        expect(userText({ kind: 'RequestProfile', id: 'r', name: 'Web', detail: 'default', off: false })).toBe('Web (default)');
        expect(userLink({ kind: 'Protocol', id: 'ca', name: 'Issuing CA', detail: 'ACME', off: false })).toBe('/authorities/manage/ca');
        expect(userLink({ kind: 'ChildCertProfile', id: 'c', name: 'Child', off: false })).toBe('/profiles/cert/c');
        expect(userLink({ kind: 'Template', id: 't', name: 'Web Server', off: false })).toBeNull();
        expect(userLink({ kind: 'ProtocolDefault', name: 'the instance', detail: 'EST', off: false })).toBeNull();
    });

    it('marks a protocol that is off, for its CA or instance-wide, rather than calling it live use', () => {
        expect(userText({ kind: 'Protocol', id: 'ca', name: 'Root', detail: 'MSAE', off: true })).toBe('MSAE on Root (off)');
        expect(userText({ kind: 'ProtocolDefault', name: 'the instance', detail: 'SCEP', off: true })).toBe('SCEP for new CAs of the instance (off)');
        expect(userText({ kind: 'Protocol', id: 'ca', name: 'Root', detail: 'EST', off: false })).toBe('EST on Root');
    });

    it('marks only the unused rows, from the list\'s own answer, on every profile tab', () => {
        expect(listedUnused({ inUse: false })).toBe(true);
        expect(listedUnused({ inUse: true })).toBe(false);
        expect(listedUnused({})).toBe(false);
        expect(listedUnused(null)).toBe(false);
        expect(UNUSED_TITLE).toContain('Used by');
        const page = source('pages/ProfileManagement.tsx');
        expect(page.match(/<UnusedTag profile=\{p\} \/>/g)).toHaveLength(2);
        expect(page).not.toContain('InUseTag');
        expect(page).not.toContain('{certProfileInUse(p) && <span');
        expect(source('pages/RequestProfiles.tsx')).toContain('<UnusedTag profile={p} />');
        expect(source('pages/profiles/ProfileUsedBy.tsx')).toContain('<Tag label="Unused" />');
    });

    it('counts what it may not name, and keeps history apart', () => {
        const u = { ...empty, hiddenUsers: 2, openRequests: 1, enrollmentTokens: 3, pastRequests: 1, issuedCertificates: 0 };
        expect(countedLines(u)).toEqual([
            '2 in spaces you cannot see', '1 request waiting for approval or issuance', '3 enrollment credentials that can still be used',
        ]);
        expect(historyLine(u)).toBe('History: 1 past request names it, so it is kept.');
        expect(historyLine(empty)).toBeNull();
    });

    it('disables Delete only when the server would refuse it, with a short reason', () => {
        expect(deleteDisabledReason(null)).toBeNull();
        expect(deleteDisabledReason(empty)).toBeNull();
        const used = { ...empty, users: [{ kind: 'Template', id: 't', name: 'Web', off: false }], deleteBlockedReason: 'x' };
        expect(hasLiveUsers(used)).toBe(true);
        expect(deleteDisabledReason(used)).toBe('Cannot be deleted while it is used. See Used by.');
        expect(deleteDisabledReason({ ...empty, issuedCertificates: 4, deleteBlockedReason: 'x' })).toBe('Cannot be deleted: past requests or certificates name it.');
        expect(deleteDisabledReason({ ...empty, systemPurpose: 'the console uses it', deleteBlockedReason: 'x' })).toBe('Cannot be deleted: the console uses it.');
    });
});

describe('SSH lifetimes in words', () => {
    it.each([
        [8760, '1 year'], [17520, '2 years'], [720, '30 days'], [168, '1 week'], [24, '1 day'], [36, '36 hours'], [1, '1 hour'], [0, '0 hours'],
    ])('%i hours reads %s', (hours, words) => {
        expect(hoursText(hours)).toBe(words);
    });

    it('is empty for no value', () => {
        expect(hoursText(null)).toBe('');
        expect(hoursText('')).toBe('');
        expect(hoursText('720')).toBe('30 days');
    });
});

describe('a period as number and unit', () => {
    it('reads one whole unit as number and unit, and anything else as custom', () => {
        expect(parsePeriod('P90D')).toEqual({ kind: 'simple', n: '90', unit: 'D' });
        expect(parsePeriod('PT12H')).toEqual({ kind: 'simple', n: '12', unit: 'H' });
        expect(parsePeriod('P1Y')).toEqual({ kind: 'simple', n: '1', unit: 'Y' });
        expect(parsePeriod('P1Y6M')).toEqual({ kind: 'custom' });
        expect(parsePeriod('PT1H30M')).toEqual({ kind: 'custom' });
        expect(parsePeriod('')).toEqual({ kind: 'empty' });
        expect(CUSTOM_PERIOD).toBe('custom');
    });

    it('writes ISO 8601 back, and a custom value is changed only by choosing a unit', () => {
        expect(formatPeriod('397', 'D')).toBe('P397D');
        expect(formatPeriod('12', 'H')).toBe('PT12H');
        expect(formatPeriod('', 'Y')).toBe('');
        expect(withUnit('P90D', 'W')).toBe('P90W');
        expect(withUnit('P1Y6M', 'D')).toBe('');
        expect(withUnit('', 'D')).toBe('');
    });
});

describe('the one parent control', () => {
    it('keeps a parent named with inheritance off as it is', () => {
        const value = inheritChoiceValue('parent-1', false);
        expect(value).toBe(inheritOffValue('parent-1'));
        expect(inheritChoice(value)).toEqual({ inheritsFromId: 'parent-1', inheritanceEnabled: false });
    });

    it('turns inheritance on with a parent and off with None', () => {
        expect(inheritChoice('parent-1')).toEqual({ inheritsFromId: 'parent-1', inheritanceEnabled: true });
        expect(inheritChoice(INHERIT_NONE)).toEqual({ inheritsFromId: '', inheritanceEnabled: false });
        expect(inheritChoiceValue('parent-1', true)).toBe('parent-1');
        expect(inheritChoiceValue('', false)).toBe(INHERIT_NONE);
        // A stored "on, no parent" is shown as it is, so None can clear it.
        expect(inheritChoiceValue('', true)).toBe(INHERIT_ON_NO_PARENT);
        expect(inheritChoice(INHERIT_ON_NO_PARENT)).toEqual({ inheritsFromId: '', inheritanceEnabled: true });
    });
});

describe('the list columns', () => {
    it('names the key families once each, and Any for no list', () => {
        expect(keyFamiliesText('["RSA","ECDSA","ML-DSA-44","ML-DSA-65","SLH-DSA-SHA2-128F"]')).toBe('RSA, ECDSA, ML-DSA, SLH-DSA');
        expect(keyFamiliesText('[]')).toBe('Any');
    });

    it('joins usages, and leaves out a column no row fills', () => {
        expect(usagesText(['Digital Signature'], ['Server Authentication'])).toBe('Digital Signature, Server Authentication');
        expect(usagesText([], [])).toBe('-');
        expect(anyRowHas([{ ctEnabled: false }], (r) => r.ctEnabled)).toBe(false);
        expect(anyRowHas([{ ctEnabled: false }, { ctEnabled: true }], (r) => r.ctEnabled)).toBe(true);
    });

    it('splits the key families PQC Only admits from the classical ones it refuses', () => {
        expect(keyFamiliesUnderPqcOnly('["RSA","ECDSA","ML-DSA-65","SLH-DSA-SHA2-128F"]')).toEqual({ any: false, usable: ['ML-DSA', 'SLH-DSA'], refused: ['RSA', 'ECDSA'] });
        expect(keyFamiliesUnderPqcOnlyText('["RSA","ECDSA"]')).toBe(`No post-quantum key; RSA, ECDSA ${PQC_ONLY_REFUSED}`);
        expect(keyFamiliesUnderPqcOnlyText('[]')).toBe('Any post-quantum');
        expect(keyFamiliesUnderPqcOnlyText('["ML-DSA-44"]')).toBe('ML-DSA');
        expect(PQC_ONLY_REFUSED).toBe('refused by PQC Only');
    });

    it('applies PQC Only to a profile where its own scope or, for an instance-wide one, the viewer\'s space is in the mode', () => {
        const off: PqcOnlyState = { spaces: [{ spaceId: 's1', name: 'One' }], canChange: false, canTurnOffDirectly: false };
        const instance: PqcOnlyState = { ...off, instanceSince: '2026-12-01T00:00:00Z' };
        const space: PqcOnlyState = { ...off, spaces: [{ spaceId: 's1', name: 'One', ownSince: '2026-12-01T00:00:00Z' }, { spaceId: 's2', name: 'Two' }] };
        const cas = [{ id: 'ca1', spaceId: 's1' }, { id: 'ca2', spaceId: 's2' }, { id: 'root', spaceId: null }];
        const wide = { certificateAuthorityId: null, spaceId: null };
        expect(certProfileUnderPqcOnly(null, cas, wide, {})).toBe(false);
        expect(certProfileUnderPqcOnly(off, cas, wide, {})).toBe(false);
        expect(certProfileUnderPqcOnly(instance, cas, wide, {})).toBe(true);
        expect(certProfileUnderPqcOnly(space, cas, { certificateAuthorityId: 'ca1' }, {})).toBe(true);
        expect(certProfileUnderPqcOnly(space, cas, { certificateAuthorityId: 'ca2' }, { spaceId: 's1' })).toBe(false);
        expect(certProfileUnderPqcOnly(space, cas, wide, {})).toBe(false);
        expect(certProfileUnderPqcOnly(space, cas, wide, { spaceId: 's1' })).toBe(true);
        expect(certProfileUnderPqcOnly(space, cas, wide, { caId: 'ca1' })).toBe(true);
        expect(certProfileUnderPqcOnly(space, cas, wide, { caId: 'root' })).toBe(false);
    });

    it('lets Usages and Keys wrap at a wide default, and keeps the profile tabs under the kind tabs', () => {
        const page = source('pages/ProfileManagement.tsx');
        expect(page).toContain("key: 'usages', header: 'Usages', ...CERT_PROFILE_COLUMN_SIZES.usages, truncate: false");
        expect(page).toContain("key: 'keys', header: 'Keys', ...CERT_PROFILE_COLUMN_SIZES.keys, truncate: false");
        const layout = source('pages/profilesLayout.ts');
        expect(layout).toContain('usages: { defaultWidth: 360, minWidth: 200 }');
        expect(layout).toContain('keys: { defaultWidth: 240, minWidth: 140 }');
        expect(page).toMatch(/data-tour="profiles-tabs" role="tablist"[^>]*className="tab-strip ml-4"/);
        expect(page).toContain('px-3 py-1.5 text-xs font-medium');
    });

    it('shows a request profile\'s default certificate profile and how many more it allows', () => {
        expect(requestCertProfileText('TLS Server', 3, true)).toBe('TLS Server + 2 more');
        expect(requestCertProfileText('TLS Server', 0, false)).toBe('TLS Server');
        expect(requestCertProfileText(null, 2, false)).toBe('2 allowed');
        expect(requestCertProfileText(null, 0, false)).toBe('Any');
    });
});
