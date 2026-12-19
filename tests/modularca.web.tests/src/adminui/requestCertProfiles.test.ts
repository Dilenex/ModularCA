import { describe, expect, it } from 'vitest';
import {
    PROTOCOL_PROFILES_GROUP, designatedCertProfileIds, groupLast, offeredCertProfiles, protocolRequestProfileIds, settleCertProfile, type CertProfileOption,
} from '@adminui/pages/requestCertProfiles';

/** The certificate profile picker of the request form, held to what the request profile designates. */

const all: CertProfileOption[] = [
    { id: 'main', name: 'Main Certificate Profile' },
    { id: 'tls', name: 'TLS Server' },
    { id: 'user', name: 'User Authentication and Email' },
];

describe('the profiles a request profile designates', () => {
    it('are its default first, then its allowed list, none twice', () => {
        expect(designatedCertProfileIds('tls', ['user', 'tls'])).toEqual(['tls', 'user']);
        expect(designatedCertProfileIds(null, ['user'])).toEqual(['user']);
        expect(designatedCertProfileIds('tls', null)).toEqual(['tls']);
        expect(designatedCertProfileIds(undefined, undefined)).toEqual([]);
        expect(designatedCertProfileIds('', [''])).toEqual([]);
    });
});

describe("an operator's picker", () => {
    it('offers every profile when the request profile designates none', () => {
        expect(offeredCertProfiles(all, [])).toEqual(all);
    });

    it('offers only the designated ones, in their order, when it designates any', () => {
        expect(offeredCertProfiles(all, ['user', 'tls']).map((p) => p.id)).toEqual(['user', 'tls']);
        expect(offeredCertProfiles(all, ['gone', 'tls']).map((p) => p.id)).toEqual(['tls']);
        expect(offeredCertProfiles(all, ['gone'])).toEqual([]);
    });
});

describe('the profile the picker holds', () => {
    it('is the first designated one that is offered', () => {
        expect(settleCertProfile('main', all, ['tls', 'user'], false)).toBe('tls');
        expect(settleCertProfile('', all, ['gone', 'user'], false)).toBe('user');
    });

    it('stays as chosen while still offered and nothing is designated', () => {
        expect(settleCertProfile('user', all, [], true)).toBe('user');
    });

    it('is cleared where every profile is offered and the choice is gone', () => {
        expect(settleCertProfile('gone', all, [], true)).toBe('');
        expect(settleCertProfile('', all, [], true)).toBe('');
    });

    it('is the first offered where the list is the designated one', () => {
        expect(settleCertProfile('gone', [all[1]], [], false)).toBe('tls');
        expect(settleCertProfile('gone', [], [], false)).toBe('');
    });
});

describe('the groups the request form lists last', () => {
    it('keeps the order within each group and puts the marked ones after the rest', () => {
        const options = [{ id: 'tsa', infra: true }, { id: 'tls', infra: false }, { id: 'ocsp', infra: true }, { id: 'user', infra: false }];
        const { first, last } = groupLast(options, (o) => o.infra);
        expect(first.map((o) => o.id)).toEqual(['tls', 'user']);
        expect(last.map((o) => o.id)).toEqual(['tsa', 'ocsp']);
        expect(groupLast([], () => true)).toEqual({ first: [], last: [] });
    });

    it('keeps the extra fields of what it offers, so the picker can group by them', () => {
        const withFlag = [{ id: 'tsa', name: 'TSA Certificate Profile', isInfrastructure: true }, { id: 'tls', name: 'TLS Server', isInfrastructure: false }];
        expect(offeredCertProfiles(withFlag, []).map((p) => p.isInfrastructure)).toEqual([true, false]);
        expect(offeredCertProfiles(withFlag, ['tsa'])[0].isInfrastructure).toBe(true);
    });

    it('reads the request profiles a protocol uses off the CA hierarchy, children included', () => {
        const hierarchy = [
            { id: 'root', protocolConfigs: [{ protocol: 'ACME', requestProfileId: 'rp-acme' }, { protocol: 'OCSP', requestProfileId: null }], children: [
                { id: 'sub', protocolConfigs: [{ protocol: 'EST', requestProfileId: 'rp-est' }, { protocol: 'CMP', requestProfileId: 'rp-acme' }], children: [] },
            ] },
            { id: 'other' },
        ];
        expect([...protocolRequestProfileIds(hierarchy)].sort()).toEqual(['rp-acme', 'rp-est']);
        expect(protocolRequestProfileIds({ items: hierarchy }).size).toBe(2);
        expect(protocolRequestProfileIds(null).size).toBe(0);
        expect(protocolRequestProfileIds('nonsense').size).toBe(0);
    });

    it('labels the protocol group', () => {
        expect(PROTOCOL_PROFILES_GROUP).toBe('Protocol profiles');
    });
});
