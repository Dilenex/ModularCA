import { describe, expect, it } from 'vitest';
import {
    CLASSICAL_KEY_HINT, POST_QUANTUM_KEY_WARNING, hasKeySize, isPostQuantumKey, keyAlgorithmHints, requestedKeySize,
} from '@adminui/pages/caKeyChoice';
import { COMPOSITE_CA_WARNING, COMPOSITE_HIGH_COMPUTE_NOTICE, CONSOLE_COMPOSITE_ALGORITHMS } from '@shared/compositeMlDsa';
import { SLH_DSA_HIGH_COMPUTE_NOTICE, SLH_DSA_SHA2_SETS } from '@shared/slhDsa';

/** What the Create CA panel derives from the key algorithm: the size control, the size sent, and the lines under the selector. */

const CLASSICAL = ['RSA', 'ECDSA', 'Ed25519'];
const ML_DSA = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

describe('the key size control', () => {
    it('is shown for RSA and ECDSA and for nothing else', () => {
        expect(['RSA', 'ECDSA'].every(hasKeySize)).toBe(true);
        for (const algorithm of ['Ed25519', 'Ed448', ...ML_DSA, ...SLH_DSA_SHA2_SETS, ...CONSOLE_COMPOSITE_ALGORITHMS])
            expect(hasKeySize(algorithm), algorithm).toBe(false);
    });

    it('sends the chosen size, and 0 for a composite whatever size an earlier choice left behind', () => {
        expect(requestedKeySize('RSA', '4096')).toBe(4096);
        expect(requestedKeySize('ECDSA', '384')).toBe(384);
        // Unchanged for the algorithms the form already offered: the server ignores the number.
        expect(requestedKeySize('ML-DSA-65', '384')).toBe(384);
        for (const algorithm of CONSOLE_COMPOSITE_ALGORITHMS) {
            expect(requestedKeySize(algorithm, '384')).toBe(0);
            expect(requestedKeySize(algorithm, '4096')).toBe(0);
            expect(requestedKeySize(algorithm, '')).toBe(0);
        }
    });
});

describe('what counts as post-quantum', () => {
    it('is ML-DSA, SLH-DSA and Composite ML-DSA', () => {
        for (const algorithm of [...ML_DSA, ...SLH_DSA_SHA2_SETS, ...CONSOLE_COMPOSITE_ALGORITHMS, 'MLDSA87-Ed448-SHAKE256'])
            expect(isPostQuantumKey(algorithm), algorithm).toBe(true);
        for (const algorithm of [...CLASSICAL, 'Ed448', '']) expect(isPostQuantumKey(algorithm), algorithm).toBe(false);
    });
});

describe('the lines under the selector', () => {
    it('are one muted line for a classical key, which names composite among what is not validated yet', () => {
        for (const algorithm of CLASSICAL) expect(keyAlgorithmHints(algorithm)).toEqual([{ tone: 'muted', text: CLASSICAL_KEY_HINT }]);
        expect(CLASSICAL_KEY_HINT).toContain('Composite ML-DSA');
    });

    it('are the post-quantum warning for ML-DSA and SLH-DSA, with the high compute notice on an S set', () => {
        expect(keyAlgorithmHints('ML-DSA-65')).toEqual([{ tone: 'warn', text: POST_QUANTUM_KEY_WARNING }]);
        expect(keyAlgorithmHints('SLH-DSA-SHA2-128F')).toEqual([{ tone: 'warn', text: POST_QUANTUM_KEY_WARNING }]);
        expect(keyAlgorithmHints('SLH-DSA-SHA2-192S')).toEqual([
            { tone: 'warn', text: POST_QUANTUM_KEY_WARNING }, { tone: 'warn', text: SLH_DSA_HIGH_COMPUTE_NOTICE },
        ]);
    });

    it('name a composite by both halves and the pre-hash, then warn in amber', () => {
        expect(keyAlgorithmHints('MLDSA65-ECDSA-P384-SHA512')).toEqual([
            { tone: 'muted', text: 'MLDSA65-ECDSA-P384-SHA512: ML-DSA-65 with ECDSA P-384, SHA-512 pre-hash. One key and one signature: both halves must verify.' },
            { tone: 'warn', text: COMPOSITE_CA_WARNING },
        ]);
    });

    it('add the high compute notice for the composites with an RSA half, and only for those', () => {
        const slow = CONSOLE_COMPOSITE_ALGORITHMS.filter((a) => keyAlgorithmHints(a).some((h) => h.text === COMPOSITE_HIGH_COMPUTE_NOTICE));
        expect(slow).toEqual(['MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512']);
        expect(keyAlgorithmHints('MLDSA65-RSA4096-PSS-SHA512').map((h) => h.tone)).toEqual(['muted', 'warn', 'warn']);
    });

    it('give every line a text of its own, since the form keys them by text', () => {
        for (const algorithm of [...CLASSICAL, ...ML_DSA, ...SLH_DSA_SHA2_SETS, ...CONSOLE_COMPOSITE_ALGORITHMS]) {
            const texts = keyAlgorithmHints(algorithm).map((h) => h.text);
            expect(new Set(texts).size).toBe(texts.length);
        }
    });
});
