import { describe, expect, it } from 'vitest';
import type { ServerKeyOption, ServerKeyRefusal } from '@shared/generated';
import {
    COMPOSITE_SUBJECT_KEY_WARNING, algorithmOptionLabel, chooseAlgorithm, findOption, groupRefusals, keyChoiceHints, keyLabel,
    offeredAlgorithms, offeredSizes, requestKeySize, settleKeyChoice,
} from '@adminui/pages/keyOptions';

/** The key pickers of the certificate request form, fed by the server's `key-options` answer. */

const option = (algorithm: string, keySize: string | null, signatureAlgorithm = 'sig'): ServerKeyOption =>
    ({ algorithm, keySize, signatureAlgorithm });

const offered: ServerKeyOption[] = [
    option('RSA', '3072', 'SHA256withRSAandMGF1'),
    option('RSA', '4096', 'SHA256withRSAandMGF1'),
    option('ECDSA', 'P-384', 'SHA384withECDSA'),
    option('Ed25519', null, 'Ed25519'),
];

describe('the pickers', () => {
    it('list each offered algorithm once, in the order the server gave', () => {
        expect(offeredAlgorithms(offered)).toEqual(['RSA', 'ECDSA', 'Ed25519']);
        expect(offeredAlgorithms([])).toEqual([]);
    });

    it('list only the sizes offered for the algorithm', () => {
        expect(offeredSizes(offered, 'RSA')).toEqual(['3072', '4096']);
        expect(offeredSizes(offered, 'ECDSA')).toEqual(['P-384']);
    });

    it('show no size picker for an algorithm without sizes', () => {
        expect(offeredSizes(offered, 'Ed25519')).toEqual([]);
        expect(offeredSizes(offered, 'ML-DSA-65')).toEqual([]);
    });

    it('move to the first offered key of a newly picked algorithm', () => {
        expect(chooseAlgorithm(offered, 'ECDSA')).toEqual({ algorithm: 'ECDSA', keySize: 'P-384' });
        expect(chooseAlgorithm(offered, 'Ed25519')).toEqual({ algorithm: 'Ed25519', keySize: null });
        expect(chooseAlgorithm(offered, 'Ed448')).toBeNull();
    });
});

describe('the choice when the offered keys change', () => {
    it('is kept while it is still offered', () => {
        expect(settleKeyChoice(offered, { algorithm: 'RSA', keySize: '4096' })).toEqual({ algorithm: 'RSA', keySize: '4096' });
        expect(settleKeyChoice(offered, { algorithm: 'Ed25519', keySize: null })).toEqual({ algorithm: 'Ed25519', keySize: null });
    });

    it('moves to the first offered size of the same algorithm when its size is gone', () => {
        expect(settleKeyChoice(offered, { algorithm: 'RSA', keySize: '2048' })).toEqual({ algorithm: 'RSA', keySize: '3072' });
    });

    it('moves to the first offered key when its algorithm is gone, or nothing was chosen', () => {
        expect(settleKeyChoice(offered, { algorithm: 'Ed448', keySize: null })).toEqual({ algorithm: 'RSA', keySize: '3072' });
        expect(settleKeyChoice(offered, null)).toEqual({ algorithm: 'RSA', keySize: '3072' });
    });

    it('is nothing when no key is offered', () => {
        expect(settleKeyChoice([], { algorithm: 'RSA', keySize: '2048' })).toBeNull();
    });

    it('reads a missing size from the server as no size', () => {
        const fromServer = [{ algorithm: 'Ed448', signatureAlgorithm: 'Ed448' }] as ServerKeyOption[];
        expect(settleKeyChoice(fromServer, null)).toEqual({ algorithm: 'Ed448', keySize: null });
        expect(findOption(fromServer, { algorithm: 'Ed448', keySize: null })).toBe(fromServer[0]);
    });
});

describe('the chosen key', () => {
    it('is found only when it is offered', () => {
        expect(findOption(offered, { algorithm: 'ECDSA', keySize: 'P-384' })?.signatureAlgorithm).toBe('SHA384withECDSA');
        expect(findOption(offered, { algorithm: 'ECDSA', keySize: 'P-256' })).toBeUndefined();
        expect(findOption(offered, null)).toBeUndefined();
    });

    it('is sent with the algorithm name as the size where there is none', () => {
        expect(requestKeySize({ algorithm: 'RSA', keySize: '4096' })).toBe('4096');
        expect(requestKeySize({ algorithm: 'ML-DSA-65', keySize: null })).toBe('ML-DSA-65');
    });

    it('is named by algorithm and size', () => {
        expect(keyLabel({ algorithm: 'ECDSA', keySize: 'P-256' })).toBe('ECDSA P-256');
        expect(keyLabel({ algorithm: 'Ed25519', keySize: null })).toBe('Ed25519');
    });
});

describe('the keys not offered', () => {
    it('are grouped under the reason, in the order the reasons first appear', () => {
        const refused: ServerKeyRefusal[] = [
            { algorithm: 'RSA', keySize: '2048', reason: 'Key size "2048" is not permitted.' },
            { algorithm: 'Ed448', keySize: null, reason: 'Key algorithm "Ed448" is not permitted.' },
            { algorithm: 'RSA', keySize: '8192', reason: 'Key size "2048" is not permitted.' },
        ];
        expect(groupRefusals(refused)).toEqual([
            { reason: 'Key size "2048" is not permitted.', keys: ['RSA 2048', 'RSA 8192'] },
            { reason: 'Key algorithm "Ed448" is not permitted.', keys: ['Ed448'] },
        ]);
        expect(groupRefusals([])).toEqual([]);
    });
});

/**
 * A Composite ML-DSA key the certificate profile lists arrives in the server's answer as one
 * algorithm with no size (ServerKeyOptionsResolver.CompositesListedBy).
 */
describe('a composite key the profile lists', () => {
    const P384 = 'MLDSA65-ECDSA-P384-SHA512';
    const RSA = 'MLDSA65-RSA3072-PSS-SHA512';
    const withComposite: ServerKeyOption[] = [...offered, option(P384, null, P384), option(RSA, null, RSA)];

    it('is offered after the other algorithms, with no size picker', () => {
        expect(offeredAlgorithms(withComposite)).toEqual(['RSA', 'ECDSA', 'Ed25519', P384, RSA]);
        expect(offeredSizes(withComposite, P384)).toEqual([]);
        expect(chooseAlgorithm(withComposite, P384)).toEqual({ algorithm: P384, keySize: null });
        expect(findOption(withComposite, { algorithm: P384, keySize: null })?.signatureAlgorithm).toBe(P384);
    });

    it('is sent with its own name as the key size, as every algorithm without one is', () => {
        expect(requestKeySize({ algorithm: P384, keySize: null })).toBe(P384);
        expect(requestKeySize({ algorithm: 'ML-DSA-65', keySize: null })).toBe('ML-DSA-65');
    });

    it('is not offered when the answer does not carry it, and the choice falls back', () => {
        expect(settleKeyChoice(offered, { algorithm: P384, keySize: null })).toEqual({ algorithm: 'RSA', keySize: '3072' });
    });

    it('reads in the picker by what it is made of', () => {
        expect(algorithmOptionLabel(P384)).toBe('ML-DSA-65 with ECDSA P-384');
        expect(algorithmOptionLabel(RSA)).toBe('ML-DSA-65 with RSA 3072 PSS (high compute)');
        expect(algorithmOptionLabel('ML-DSA-65')).toBe('ML-DSA-65');
        expect(algorithmOptionLabel('RSA')).toBe('RSA');
        expect(keyLabel({ algorithm: 'MLDSA87-Ed448-SHAKE256', keySize: null })).toBe('ML-DSA-87 with Ed448');
    });

    it('carries its name, both halves and the warning under the picker, and the high compute notice with an RSA half', () => {
        const hints = keyChoiceHints({ algorithm: P384, keySize: null });
        expect(hints.map((h) => h.tone)).toEqual(['muted', 'warn']);
        expect(hints[0].text).toBe('MLDSA65-ECDSA-P384-SHA512: ML-DSA-65 with ECDSA P-384, SHA-512 pre-hash. One key and one signature: both halves must verify.');
        expect(hints[1].text).toBe(COMPOSITE_SUBJECT_KEY_WARNING);

        const slow = keyChoiceHints({ algorithm: RSA, keySize: null });
        expect(slow.map((h) => h.tone)).toEqual(['muted', 'warn', 'warn']);
        expect(slow[2].text).toContain('high compute');
    });

    it('adds nothing under the picker for any other key', () => {
        for (const choice of [null, { algorithm: 'RSA', keySize: '4096' }, { algorithm: 'ML-DSA-65', keySize: null }, { algorithm: 'SLH-DSA-SHA2-128F', keySize: null }])
            expect(keyChoiceHints(choice)).toEqual([]);
    });

    it('keeps the warning within the length a console notice may have', () => {
        const words = COMPOSITE_SUBJECT_KEY_WARNING.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('is named by what it is made of among the keys not offered', () => {
        const refused: ServerKeyRefusal[] = [{ algorithm: RSA, keySize: null, reason: 'Key size of the RSA half is not permitted.' }];
        expect(groupRefusals(refused)).toEqual([{ reason: 'Key size of the RSA half is not permitted.', keys: ['ML-DSA-65 with RSA 3072 PSS'] }]);
    });
});
