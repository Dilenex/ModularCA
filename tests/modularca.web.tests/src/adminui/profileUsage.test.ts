import { describe, expect, it } from 'vitest';
import type { ProfileUsageModel } from '@shared/generated';
import {
    countedLines, deleteDisabledReason, hasLiveUsers, historyLine, usagePath, userLink, userText,
} from '@adminui/pages/profiles/profileUsage';
import { hoursText } from '@adminui/pages/profiles/sshLifetime';
import { CUSTOM_PERIOD, formatPeriod, parsePeriod, withUnit } from '@adminui/pages/profiles/periodUnits';
import { INHERIT_NONE, INHERIT_ON_NO_PARENT, inheritChoice, inheritChoiceValue, inheritOffValue } from '@adminui/pages/profiles/inheritChoice';
import { anyRowHas, keyFamiliesText, requestCertProfileText, usagesText } from '@adminui/pages/profiles/profileColumns';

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
        expect(userText({ kind: 'Protocol', id: 'ca', name: 'Issuing CA', detail: 'ACME' })).toBe('ACME on Issuing CA');
        expect(userText({ kind: 'RequestProfile', id: 'r', name: 'Web', detail: 'default' })).toBe('Web (default)');
        expect(userLink({ kind: 'Protocol', id: 'ca', name: 'Issuing CA', detail: 'ACME' })).toBe('/authorities/manage/ca');
        expect(userLink({ kind: 'ChildCertProfile', id: 'c', name: 'Child' })).toBe('/profiles/cert/c');
        expect(userLink({ kind: 'Template', id: 't', name: 'Web Server' })).toBeNull();
        expect(userLink({ kind: 'ProtocolDefault', name: 'the instance', detail: 'EST' })).toBeNull();
    });

    it('counts what it may not name, and keeps history apart', () => {
        const u = { ...empty, hiddenUsers: 2, openRequests: 1, enrollmentTokens: 3, pastRequests: 1, issuedCertificates: 0 };
        expect(countedLines(u)).toEqual([
            '2 in spaces you cannot see', '1 request waiting for approval or issuance', '3 enrollment tokens that can still be used',
        ]);
        expect(historyLine(u)).toBe('History: 1 past request names it, so it is kept.');
        expect(historyLine(empty)).toBeNull();
    });

    it('disables Delete only when the server would refuse it, with a short reason', () => {
        expect(deleteDisabledReason(null)).toBeNull();
        expect(deleteDisabledReason(empty)).toBeNull();
        const used = { ...empty, users: [{ kind: 'Template', id: 't', name: 'Web' }], deleteBlockedReason: 'x' };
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

    it('shows a request profile\'s default certificate profile and how many more it allows', () => {
        expect(requestCertProfileText('TLS Server', 3, true)).toBe('TLS Server + 2 more');
        expect(requestCertProfileText('TLS Server', 0, false)).toBe('TLS Server');
        expect(requestCertProfileText(null, 2, false)).toBe('2 allowed');
        expect(requestCertProfileText(null, 0, false)).toBe('Any');
    });
});
