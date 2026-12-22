import { describe, expect, it } from 'vitest';
import type { ProfilePairConstraints, ServerKeyOption } from '@shared/generated';
import {
    certificateGroup, extendedKeyUsageWords, infrastructureGroup, issuerGroup, keyUsageWords, keyUsagesForKey, keysGroup, namesGroup,
    unusableKeyUsages, type RequestProfileRules,
} from '@adminui/pages/profileConstraints';

/** The panel beside the profile pickers: what the chosen profiles impose, in words. */

const value = (group: { lines: { label: string; value: string }[] }, label: string) =>
    group.lines.filter((l) => l.label === label).map((l) => l.value);

const profile = (over: Partial<RequestProfileRules> = {}): RequestProfileRules => ({
    name: 'Web TLS',
    subjectDnRules: [
        { field: 'CN', requirement: 'Required', regex: '^[a-z.]+$' },
        { field: 'O', requirement: 'Forbidden' },
        { field: 'OU', requirement: 'forbidden' },
        { field: 'C', requirement: 'Optional', fixedValue: 'US' },
        { field: 'L', requirement: 'Required', defaultValue: 'Reno' },
    ],
    sanRules: { allowedTypes: ['DNS', 'IP'], required: true, rules: { dns: { regex: null, maxCount: 100 }, IP: { regex: '^10\\.', maxCount: 10 } } },
    requireApproval: false,
    ...over,
});

const constraints = (over: Partial<ProfilePairConstraints> = {}): ProfilePairConstraints => ({
    issuingCaName: 'Staging CA R1',
    nameConstraintsPermitted: [],
    nameConstraintsExcluded: [],
    keyUsages: ['digitalSignature', 'Key Encipherment'],
    extendedKeyUsages: [{ value: '1.3.6.1.5.5.7.3.1', name: 'serverAuth' }],
    validityPeriodMin: 'P1D',
    validityPeriodMax: 'P397D',
    allowWildcard: false,
    ...over,
});

describe('the names a request profile allows', () => {
    it('lists what is required, forbidden, set and filled in, with patterns and SAN rules', () => {
        const group = namesGroup(profile());
        expect(group.title).toBe('Names');
        expect(group.from).toBe('Web TLS');
        expect(value(group, 'Required')).toEqual(['CN, L']);
        expect(value(group, 'Not allowed')).toEqual(['O, OU']);
        expect(value(group, 'Set by the profile')).toEqual(['C = US']);
        expect(value(group, 'Filled in if left out')).toEqual(['L = Reno']);
        // A pattern in words, the pattern itself on hover.
        expect(value(group, 'Must be')).toEqual(['CN: the pattern the request profile sets', 'IP: the pattern the request profile sets']);
        expect(group.lines.filter((l) => l.label === 'Must be').map((l) => l.title)).toEqual(['^[a-z.]+$', '^10\\.']);
        expect(value(group, 'SANs')).toEqual(['DNS (up to 100), IP (up to 10); at least one']);
        expect(value(group, 'Approval')).toEqual(['An operator issues it; no separate approval applies.']);
    });

    it('says so when the profile allows no SAN, has no subject rule, or needs approval', () => {
        const group = namesGroup(profile({
            subjectDnRules: [],
            sanRules: { allowedTypes: [], required: false, rules: {} },
            requireApproval: true,
            requiredApprovalCount: 2,
        }));
        expect(value(group, 'Subject')).toEqual(['No rule']);
        expect(value(group, 'SANs')).toEqual(['None allowed']);
        expect(value(group, 'Approval')).toEqual(['Required, 2 approvals']);
        expect(value(namesGroup(profile({ requireApproval: true })), 'Approval')).toEqual(['Required']);
        // A profile EST, SCEP or CMP uses needs an approver for a request made by hand only.
        expect(value(namesGroup(profile({ requiresApprovalByHand: true })), 'Approval'))
            .toEqual(['Needed for a request made by hand: an approver other than the requester. Its protocol issues without one.']);
        expect(value(namesGroup(profile({ requireApproval: true, requiresApprovalByHand: true })), 'Approval')).toEqual(['Required']);
    });
});

describe('the issuing CA and the certificate', () => {
    it('names the CA and its name constraints', () => {
        const group = issuerGroup('Staging CA R1 Signing Profile', constraints({ nameConstraintsPermitted: ['DNS:.corp.example'], nameConstraintsExcluded: ['DNS:.lab.corp.example'] }));
        expect(group.from).toBe('Staging CA R1 Signing Profile');
        expect(value(group, 'Issued by')).toEqual(['Staging CA R1']);
        expect(value(group, 'Names limited to')).toEqual(['DNS:.corp.example']);
        expect(value(group, 'Names excluded')).toEqual(['DNS:.lab.corp.example']);

        const unbound = issuerGroup('Loose', constraints({ issuingCaName: null }));
        expect(unbound.lines).toEqual([{ label: 'Issued by', value: 'No CA: this signing profile names none', tone: 'warn' }]);
    });

    it('puts usages, validity and wildcards in words', () => {
        const group = certificateGroup('TLS Server', constraints());
        expect(value(group, 'Key usage')).toEqual(['Digital Signature, Key Encipherment']);
        expect(value(group, 'Extended key usage')).toEqual(['Server Auth']);
        expect(value(group, 'Validity')).toEqual(['1 day to 397 days']);
        expect(value(group, 'Wildcard names')).toEqual(['Not allowed']);
    });

    it('names a pattern it knows by its meaning', () => {
        const hostname = '^[a-z0-9]([a-z0-9\\-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9\\-]*[a-z0-9])?)*$';
        const group = namesGroup(profile({ subjectDnRules: [{ field: 'CN', requirement: 'Required', regex: hostname }] }));
        expect(value(group, 'Must be')[0]).toBe('CN: a host name in lower case, such as www.example.com');
    });

    // SubjectKeyUsageRules.ForSubjectKey leaves out of the certificate what its key cannot do.
    it('shows the usages the chosen key can perform, and names those left out', () => {
        const signatureOnly = certificateGroup('TLS Server', constraints(), 'ML-DSA-65');
        expect(value(signatureOnly, 'Key usage')).toEqual(['Digital Signature']);
        expect(value(signatureOnly, 'Left out for this key')).toEqual(['Key Encipherment']);
        expect(signatureOnly.lines.find((l) => l.label === 'Left out for this key')?.tone).toBe('muted');

        const rsa = certificateGroup('TLS Server', constraints(), 'RSA');
        expect(value(rsa, 'Key usage')).toEqual(['Digital Signature, Key Encipherment']);
        expect(value(rsa, 'Left out for this key')).toEqual([]);

        const noKeyYet = certificateGroup('TLS Server', constraints(), null);
        expect(value(noKeyYet, 'Key usage')).toEqual(['Digital Signature, Key Encipherment']);

        const nothingLeft = certificateGroup('Encipher only', constraints({ keyUsages: ['keyEncipherment'] }), 'ECDSA');
        expect(nothingLeft.lines[0]).toEqual({ label: 'Key usage', value: 'None this key can perform, so the request would be refused', tone: 'warn' });
    });

    it('rules out per key what the server rules out', () => {
        const all = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement'];
        expect(keyUsagesForKey(all, 'RSA').leftOut).toEqual([]);
        expect(keyUsagesForKey(all, 'ECDSA').leftOut).toEqual(['keyEncipherment', 'dataEncipherment']);
        for (const alg of ['Ed25519', 'Ed448', 'ML-DSA-44', 'ml-dsa-87', 'SLH-DSA-SHA2-128F', 'MLDSA65-ECDSA-P384-SHA512']) {
            expect(keyUsagesForKey(all, alg).kept).toEqual(['digitalSignature', 'nonRepudiation']);
        }
        expect(keyUsagesForKey([...all, 'Key Cert Sign'], 'ML-KEM-768').kept).toEqual(['keyEncipherment']);
        expect(unusableKeyUsages('DSA')).toBeNull();
        expect(unusableKeyUsages('')).toBeNull();
        expect(keyUsagesForKey(all, 'DSA').kept).toEqual(all);
    });

    it('warns about a profile that lists no key usage', () => {
        const group = certificateGroup('Main Certificate Profile', constraints({ keyUsages: [], extendedKeyUsages: [], validityPeriodMin: null, validityPeriodMax: null, allowWildcard: true }));
        expect(group.lines[0]).toEqual({ label: 'Key usage', value: 'None: the profile lists no key usage', tone: 'warn' });
        expect(value(group, 'Extended key usage')).toEqual(['None']);
        expect(value(group, 'Validity')).toEqual(['No limit in the profile']);
        expect(value(group, 'Wildcard names')).toEqual(['Allowed']);
    });

    it('names the default validity when the profile has one, and says nothing of it otherwise', () => {
        expect(value(certificateGroup('TLS Server', constraints({ validityPeriodDefault: 'P365D' })), 'Default validity')).toEqual(['365 days']);
        expect(value(certificateGroup('TLS Server', constraints()), 'Default validity')).toEqual([]);
    });

    it('labels a usage it knows and keeps the catalog name of one it does not', () => {
        expect(keyUsageWords('keyCertSign')).toBe('Key Cert Sign');
        expect(keyUsageWords('CRL Sign')).toBe('CRL Sign');
        expect(keyUsageWords('somethingElse')).toBe('somethingElse');
        expect(extendedKeyUsageWords({ value: 'codeSigning', name: 'codeSigning' })).toBe('Code Signing');
        expect(extendedKeyUsageWords({ value: '1.2.3.4', name: 'Custom Usage' })).toBe('Custom Usage');
    });
});

describe('the keys a pair accepts', () => {
    const option = (algorithm: string, keySize: string | null): ServerKeyOption => ({ algorithm, keySize, signatureAlgorithm: 'x' });

    it('are listed an algorithm to a line, sizes together', () => {
        const group = keysGroup([option('RSA', '3072'), option('RSA', '4096'), option('ECDSA', 'P-384'), option('Ed25519', null), option('ML-DSA-65', null)], 9);
        expect(group.lines).toEqual([
            { label: 'Accepted', value: 'RSA 3072, 4096' },
            { label: '', value: 'ECDSA P-384' },
            { label: '', value: 'Ed25519, ML-DSA-65' },
            { label: 'Not accepted', value: '9 other keys' },
        ]);
        expect(keysGroup([option('Ed25519', null)], 1).lines.at(-1)).toEqual({ label: 'Not accepted', value: '1 other key' });
        expect(keysGroup([option('Ed25519', null)], 0).lines).toEqual([{ label: 'Accepted', value: 'Ed25519' }]);
    });

    it('say so when nothing is accepted', () => {
        expect(keysGroup([], 14).lines).toEqual([
            { label: 'Accepted', value: 'None: these two profiles accept no key the CA can generate', tone: 'warn' },
        ]);
    });
});

describe("one of a CA's own certificates", () => {
    it('shows what its profile gives it, and the problem of that profile', () => {
        const facts = { name: 'TSA Certificate Profile', keyUsages: ['digitalSignature'], extendedKeyUsages: [{ value: '1.3.6.1.5.5.7.3.8', name: 'timeStamping' }], validityPeriodMin: 'P1D', validityPeriodMax: 'P10Y' };
        const group = infrastructureGroup('TSA signer', facts, null);
        expect(group.title).toBe('TSA signer');
        expect(group.from).toBe('TSA Certificate Profile');
        expect(group.lines).toEqual([
            { label: 'Key usage', value: 'Digital Signature' },
            { label: 'Extended key usage', value: 'Time Stamping' },
            { label: 'Profile validity', value: '1 day to 10 years' },
        ]);
        expect(infrastructureGroup('TSA signer', facts, 'does not list time stamping').lines.at(-1))
            .toEqual({ label: 'Problem', value: 'does not list time stamping', tone: 'warn' });
    });

    it('says the profile is missing when there is none', () => {
        expect(infrastructureGroup('CMP signer', undefined, 'It is created the first time this certificate is issued.').lines)
            .toEqual([{ label: 'Profile', value: 'It is created the first time this certificate is issued.', tone: 'warn' }]);
        expect(infrastructureGroup('CMP signer', undefined, null).lines[0].value).toBe('Not found');
    });
});
