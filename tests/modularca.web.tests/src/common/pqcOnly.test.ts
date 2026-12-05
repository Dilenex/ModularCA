import { describe, expect, it } from 'vitest';
import {
    PQC_ONLY_ADMITS_COMPOSITE, PQC_ONLY_ALGORITHMS, isPqcOnlyAlgorithm, isPqcOnlyCaKey, pqcOnlyClassical, pqcOnlyNarrow,
} from '@shared/pqcOnly';
import { CONSOLE_COMPOSITE_ALGORITHMS } from '@shared/compositeMlDsa';
import { ML_KEM_ALGORITHMS } from '@shared/mlKem';
import { SLH_DSA_SETS } from '@shared/slhDsa';

/**
 * The console's PQC Only predicate. PqcOnlyConsoleListTests in the .NET suite holds its list and its
 * composite switch equal to the server's PqcOnlyPolicy; this holds what the module answers.
 */

describe('the PQC Only predicate', () => {
    it('lists the three ML-DSA sets, the twelve SLH-DSA sets, the three ML-KEM sets and the family names', () => {
        expect(PQC_ONLY_ALGORITHMS.slice(0, 3)).toEqual(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
        for (const name of [...SLH_DSA_SETS, ...ML_KEM_ALGORITHMS]) expect(PQC_ONLY_ALGORITHMS).toContain(name);
        expect(PQC_ONLY_ALGORITHMS).toHaveLength(3 + SLH_DSA_SETS.length + ML_KEM_ALGORITHMS.length + 4);
    });

    it('admits every listed name in any case, and every composite while composites count', () => {
        expect(PQC_ONLY_ADMITS_COMPOSITE).toBe(true);
        for (const name of PQC_ONLY_ALGORITHMS) {
            expect(isPqcOnlyAlgorithm(name), name).toBe(true);
            expect(isPqcOnlyAlgorithm(` ${name.toLowerCase()} `), name).toBe(true);
        }
        for (const name of CONSOLE_COMPOSITE_ALGORITHMS) expect(isPqcOnlyAlgorithm(name), name).toBe(true);
        expect(isPqcOnlyAlgorithm('id-MLDSA87-Ed448-SHAKE256')).toBe(true);
    });

    it('fails closed on classical, unknown, symmetric and blank names', () => {
        for (const name of ['RSA', 'ECDSA', 'Ed25519', 'Ed448', 'DSA', 'SHA256withRSA', 'SHA384withECDSA', 'ML-DSA-99', 'ML-KEM',
            'HMAC-SHA256', 'AES-256', 'Kyber768', 'Composite ML-DSA', '', '   ', null, undefined]) {
            expect(isPqcOnlyAlgorithm(name), String(name)).toBe(false);
        }
    });

    it('never takes ML-KEM as a CA key', () => {
        for (const name of ML_KEM_ALGORITHMS) {
            expect(isPqcOnlyAlgorithm(name)).toBe(true);
            expect(isPqcOnlyCaKey(name)).toBe(false);
        }
        expect(isPqcOnlyCaKey('ML-DSA-65')).toBe(true);
        expect(isPqcOnlyCaKey('MLDSA65-ECDSA-P384-SHA512')).toBe(true);
        expect(isPqcOnlyCaKey('ECDSA')).toBe(false);
    });

    it('narrows an allow-list to its post-quantum entries, in order, and names the rest', () => {
        const list = ['RSA', 'ML-DSA-65', 'HMAC-SHA256', 'MLDSA65-ECDSA-P384-SHA512', 'ECDSA', 'ML-KEM-768', 'SLH-DSA-SHA2-128F', 'ML-DSA-99'];
        expect(pqcOnlyNarrow(list)).toEqual(['ML-DSA-65', 'MLDSA65-ECDSA-P384-SHA512', 'ML-KEM-768', 'SLH-DSA-SHA2-128F']);
        expect(pqcOnlyClassical(list)).toEqual(['RSA', 'HMAC-SHA256', 'ECDSA', 'ML-DSA-99']);
        expect(pqcOnlyNarrow(null)).toEqual([]);
        expect(pqcOnlyClassical(undefined)).toEqual([]);
    });
});
