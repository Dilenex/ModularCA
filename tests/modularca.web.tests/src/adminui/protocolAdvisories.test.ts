import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    CERT_PROFILE_NOT_ALLOWED_ADVISORY, PROTOCOL_CANNOT_RUN, PROTOCOL_MISCONFIGURED, advisoryCode, heldWords, OCSP_RESPONDER_UNUSABLE, SCEP_CLASSICAL_ONLY, advisoriesOf, classicalOnlyNotice, cmpSignerFindings,
    openEnrollmentNotice, profileNotAllowedFindings, protocolFindings, savedAdvisoryNotes, SCEP_WITHOUT_CHALLENGE,
} from '@adminui/pages/protocolAdvisories';

describe('the advisories a protocol configuration save answers', () => {
    it('are the messages of reason-and-message objects, as the list gives them', () => {
        const pqc = { reason: 'PqcOnlyMsaeClassicalKeys', message: 'PQC Only is on for the instance, so Windows clients asking with RSA or ECDSA keys are refused.' };
        expect(savedAdvisoryNotes({ advisories: [pqc] })).toEqual([pqc.message]);
    });

    it('keep a plain sentence from an older server and drop anything else', () => {
        expect(savedAdvisoryNotes({ advisories: ['A sentence.', 42, null, { reason: 'X' }] })).toEqual(['A sentence.']);
        expect(savedAdvisoryNotes({})).toEqual([]);
        expect(savedAdvisoryNotes(null)).toEqual([]);
    });
});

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

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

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

describe('the one severity of a protocol that is on but cannot run', () => {
    it('is a warning, amber, in every form a page reads', () => {
        expect(PROTOCOL_CANNOT_RUN).toEqual({ tone: 'warn', severity: 'warning', badge: 'held', textClass: 'text-warn' });
    });

    it('is read by every page that says so, and none of them picks its own', () => {
        expect(source('pages/systemHealthModel.ts')).toContain('tone: PROTOCOL_CANNOT_RUN.tone');
        expect(source('pages/ProtocolConfig.tsx')).toContain('cannotRun: PROTOCOL_CANNOT_RUN.badge');
        expect(source('pages/ProtocolConfig.tsx')).toContain('severity={PROTOCOL_CANNOT_RUN.severity}');
        expect(source('pages/acmePage.ts')).toContain('cannotRun: PROTOCOL_CANNOT_RUN.badge');
        const ca = source('pages/CaDetail.tsx');
        expect(ca).toContain('severity: PROTOCOL_CANNOT_RUN.severity');
        expect(source('pages/caDetailTabs.ts')).toContain('status: PROTOCOL_CANNOT_RUN.badge');
    });
});

describe('protocols that run but are not set up as intended', () => {
    const ca = (id: string, over: object = {}, configs: object[] = [{ protocol: 'CMP', enabled: true }]) => ({
        id, name: id.toUpperCase(), isEnabled: true, cmpSigningCertificateId: null, certificate: { carriesDigitalSignature: false }, protocolConfigs: configs, children: [], ...over,
    });

    it('share one amber severity', () => {
        expect(PROTOCOL_MISCONFIGURED).toEqual({ tone: 'warn', severity: 'warning' });
    });

    it('find CMP switched on with no CMP signer, on the same terms as the CMP settings', () => {
        const tree = [
            ca('a'),
            ca('b', { cmpSigningCertificateId: 'cert' }),
            ca('c', { certificate: { carriesDigitalSignature: true } }),
            ca('d', { isEnabled: false }),
            ca('e', {}, [{ protocol: 'CMP', enabled: false }]),
            ca('f', { certificate: null, children: [ca('g')] }),
        ];
        expect(cmpSignerFindings(tree).map((f) => f.caId)).toEqual(['a', 'f', 'g']);
        expect(cmpSignerFindings([])).toEqual([]);
    });

    it('find an enabled protocol whose request profile does not allow its certificate profile', () => {
        const tree = [ca('a', {}, [
            { protocol: 'est', enabled: true, certProfileNotAllowed: 'Allowed: TLS Server.' },
            { protocol: 'ACME', enabled: true, certProfileNotAllowed: null },
            { protocol: 'SCEP', enabled: false, certProfileNotAllowed: 'Allowed: Devices.' },
        ])];
        expect(profileNotAllowedFindings(tree)).toEqual([{ caId: 'a', caName: 'A', protocol: 'EST', message: 'Allowed: TLS Server.', config: tree[0].protocolConfigs[0] }]);
    });

    it('is a protocol that cannot run, listed once: by its names for one who can fix it, by its advisory for anyone else', () => {
        const refused = { reason: CERT_PROFILE_NOT_ALLOWED_ADVISORY, message: 'EST on this CA is set to a certificate profile its request profile does not allow, so every enrollment is refused.' };
        const named = [{ id: 'a', name: 'A', protocolConfigs: [{ protocol: 'EST', enabled: true, advisories: [refused], certProfileNotAllowed: 'Allowed: TLS Server.' }] }];
        const unnamed = [{ id: 'a', name: 'A', protocolConfigs: [{ protocol: 'EST', enabled: true, advisories: [refused], certProfileNotAllowed: null }] }];
        expect(protocolFindings(named)).toEqual([]);
        expect(profileNotAllowedFindings(named)).toHaveLength(1);
        expect(protocolFindings(unnamed).map((f) => f.advisory.reason)).toEqual([CERT_PROFILE_NOT_ALLOWED_ADVISORY]);
        expect(heldWords([refused])).toBe('Cannot run');
        expect(advisoryCode(CERT_PROFILE_NOT_ALLOWED_ADVISORY)).toBe('MCA-CFG-022');
    });
});
