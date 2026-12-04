import { describe, expect, it } from 'vitest';
import {
    OCSP_RESPONDER_UNUSABLE, SCEP_CLASSICAL_ONLY, advisoriesOf, classicalOnlyNotice, openEnrollmentNotice, protocolFindings, SCEP_WITHOUT_CHALLENGE,
} from '@adminui/pages/protocolAdvisories';

describe('the classical-only notice', () => {
    it('is on SCEP, in any letter case, and on no other protocol', () => {
        expect(classicalOnlyNotice('SCEP')).toBe(SCEP_CLASSICAL_ONLY);
        expect(classicalOnlyNotice('scep')).toBe(SCEP_CLASSICAL_ONLY);
        for (const protocol of ['EST', 'CMP', 'ACME', 'OCSP', 'MSAE', '', null, undefined]) expect(classicalOnlyNotice(protocol)).toBeNull();
    });

    it('says RSA only, no post-quantum path, and where to move, within the length a console notice may have', () => {
        expect(SCEP_CLASSICAL_ONLY.detail).toContain('only with an RSA CA key');
        expect(SCEP_CLASSICAL_ONLY.detail).toContain('no post-quantum path');
        expect(SCEP_CLASSICAL_ONLY.detail).toContain('EST or CMP');
        const words = `${SCEP_CLASSICAL_ONLY.title} ${SCEP_CLASSICAL_ONLY.detail}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });
});

const scepOnEc = { reason: 'ScepRequiresRsaKey', message: 'SCEP cannot run on this CA: its key is ECDSA.' };

describe('which protocol configurations System Health lists', () => {
    const hierarchy = [
        {
            id: 'root', name: 'Root', protocolConfigs: [{ protocol: 'EST', enabled: true, advisories: [] }],
            children: [
                { id: 'ec', name: 'EC Issuing', protocolConfigs: [
                    { protocol: 'SCEP', enabled: true, advisories: [scepOnEc] },
                    { protocol: 'EST', enabled: true, advisories: [] },
                ], children: [] },
                { id: 'ec-off', name: 'EC Off', protocolConfigs: [{ protocol: 'SCEP', enabled: false, advisories: [scepOnEc] }] },
            ],
        },
        { id: 'old', name: 'Old', protocolConfigs: [{ protocol: 'SCEP', enabled: true }] },
    ];

    it('lists an enabled configuration that carries an advisory, children included', () => {
        expect(protocolFindings(hierarchy)).toEqual([
            { caId: 'ec', caName: 'EC Issuing', protocol: 'SCEP', advisory: scepOnEc },
        ]);
    });

    it('leaves out a disabled one, one with nothing wrong, and one from a feed without advisories', () => {
        const ids = protocolFindings(hierarchy).map((f) => f.caId);
        expect(ids).not.toContain('ec-off');
        expect(ids).not.toContain('root');
        expect(ids).not.toContain('old');
    });

    it('lists every reason the server gives, and leaves an OCSP responder that cannot sign to the OCSP card', () => {
        const noProfile = { reason: 'ProtocolProfilesNotAssigned', message: 'ACME on this CA has no certificate profile assigned.' };
        const responder = { reason: OCSP_RESPONDER_UNUSABLE, message: 'Every OCSP request for this CA is answered "unauthorized".' };
        const feed = [{ id: 'x', name: 'X', protocolConfigs: [
            { protocol: 'ACME', enabled: true, advisories: [noProfile] },
            { protocol: 'OCSP', enabled: true, advisories: [responder] },
        ] }];
        expect(protocolFindings(feed)).toEqual([{ caId: 'x', caName: 'X', protocol: 'ACME', advisory: noProfile }]);
    });

    it('is empty for an empty or missing feed', () => {
        expect(protocolFindings([])).toEqual([]);
        expect(protocolFindings(undefined as any)).toEqual([]);
    });
});

describe('the notice for SCEP open to requests without a challenge password', () => {
    it('is shown when the challenge password is off', () => {
        expect(openEnrollmentNotice({ protocol: 'SCEP', enabled: true, scepChallengeRequired: false })).toBe(SCEP_WITHOUT_CHALLENGE);
        expect(openEnrollmentNotice({ protocol: 'scep', enabled: false, scepChallengeRequired: false })).toBe(SCEP_WITHOUT_CHALLENGE);
        expect(SCEP_WITHOUT_CHALLENGE.message).toContain('without a challenge password');
    });

    it('is not shown when it is on, unknown, or for another protocol', () => {
        expect(openEnrollmentNotice({ protocol: 'SCEP', enabled: true, scepChallengeRequired: true })).toBeNull();
        expect(openEnrollmentNotice({ protocol: 'SCEP', enabled: true })).toBeNull();
        expect(openEnrollmentNotice({ protocol: 'EST', enabled: true, scepChallengeRequired: false })).toBeNull();
        expect(openEnrollmentNotice(null)).toBeNull();
    });

    it('leaves out a disabled configuration where asked to', () => {
        expect(openEnrollmentNotice({ protocol: 'SCEP', enabled: false, scepChallengeRequired: false }, true)).toBeNull();
        expect(openEnrollmentNotice({ protocol: 'SCEP', enabled: true, scepChallengeRequired: false }, true)).toBe(SCEP_WITHOUT_CHALLENGE);
    });
});

describe('the advisories of one configuration', () => {
    it('reads the array the server sent, and nothing else', () => {
        expect(advisoriesOf({ advisories: [scepOnEc] })).toEqual([scepOnEc]);
        expect(advisoriesOf({})).toEqual([]);
        expect(advisoriesOf(null)).toEqual([]);
    });
});
