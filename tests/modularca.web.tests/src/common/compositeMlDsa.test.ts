import { describe, expect, it } from 'vitest';
import {
    COMPOSITE_CA_WARNING, COMPOSITE_FAMILY, COMPOSITE_FAMILY_LABEL, COMPOSITE_HIGH_COMPUTE_NOTICE, CONSOLE_COMPOSITE_ALGORITHMS, DEFAULT_COMPOSITE_ALGORITHM,
    algorithmDisplay, compositeDescription, compositeDetail, compositeOptionLabel, isCompositeMlDsa, isHighComputeComposite, parseComposite,
} from '@shared/compositeMlDsa';

/**
 * One list of Composite ML-DSA algorithms and one description of a composite name, for the
 * console's CA form, the profile editor, the detail views and the setup wizard. The server's copy
 * of the list (KeyAlgorithmPolicy.ConsoleCompositeAlgorithms) is held equal to it by
 * CompositeConsoleListTests in the .NET suite.
 */
describe('the shared composite list', () => {
    it('is the six a CA is offered, in the order the forms list them', () => {
        expect([...CONSOLE_COMPOSITE_ALGORITHMS]).toEqual([
            'MLDSA65-ECDSA-P256-SHA512', 'MLDSA65-ECDSA-P384-SHA512', 'MLDSA87-ECDSA-P384-SHA512',
            'MLDSA65-Ed25519-SHA512', 'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512',
        ]);
    });

    it('pre-selects ML-DSA-65 with ECDSA P-384, which is on the list', () => {
        expect(DEFAULT_COMPOSITE_ALGORITHM).toBe('MLDSA65-ECDSA-P384-SHA512');
        expect(CONSOLE_COMPOSITE_ALGORITHMS).toContain(DEFAULT_COMPOSITE_ALGORITHM);
    });

    it('offers no composite whose RSA half is under the 3072 bits a CA key needs', () => {
        for (const name of CONSOLE_COMPOSITE_ALGORITHMS) {
            const bits = parseComposite(name)!.rsaBits;
            expect(bits === null || bits >= 3072).toBe(true);
        }
    });

    it('labels the family experimental', () => {
        expect(COMPOSITE_FAMILY).toBe('Composite ML-DSA');
        expect(COMPOSITE_FAMILY_LABEL).toBe('Composite ML-DSA (experimental)');
    });
});

describe('what a composite name is made of', () => {
    it('describes each offered algorithm by its two halves', () => {
        expect(CONSOLE_COMPOSITE_ALGORITHMS.map(compositeDescription)).toEqual([
            'ML-DSA-65 with ECDSA P-256', 'ML-DSA-65 with ECDSA P-384', 'ML-DSA-87 with ECDSA P-384',
            'ML-DSA-65 with Ed25519', 'ML-DSA-65 with RSA 3072 PSS', 'ML-DSA-65 with RSA 4096 PSS',
        ]);
    });

    it('adds the pre-hash where there is room', () => {
        expect(compositeDetail('MLDSA65-ECDSA-P384-SHA512')).toBe('ML-DSA-65 with ECDSA P-384, SHA-512 pre-hash');
        expect(compositeDetail('MLDSA44-RSA2048-PKCS15-SHA256')).toBe('ML-DSA-44 with RSA 2048 PKCS#1 v1.5, SHA-256 pre-hash');
        expect(compositeDetail('MLDSA87-Ed448-SHAKE256')).toBe('ML-DSA-87 with Ed448, SHAKE256 pre-hash');
    });

    it('reads every algorithm of the RFC, not only the offered ones', () => {
        const all = [
            'MLDSA44-RSA2048-PSS-SHA256', 'MLDSA44-RSA2048-PKCS15-SHA256', 'MLDSA44-Ed25519-SHA512', 'MLDSA44-ECDSA-P256-SHA256',
            'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA3072-PKCS15-SHA512', 'MLDSA65-RSA4096-PSS-SHA512', 'MLDSA65-RSA4096-PKCS15-SHA512',
            'MLDSA65-ECDSA-P256-SHA512', 'MLDSA65-ECDSA-P384-SHA512', 'MLDSA65-ECDSA-brainpoolP256r1-SHA512', 'MLDSA65-Ed25519-SHA512',
            'MLDSA87-ECDSA-P384-SHA512', 'MLDSA87-ECDSA-brainpoolP384r1-SHA512', 'MLDSA87-Ed448-SHAKE256',
            'MLDSA87-RSA3072-PSS-SHA512', 'MLDSA87-RSA4096-PSS-SHA512', 'MLDSA87-ECDSA-P521-SHA512',
        ];
        for (const name of all) expect(isCompositeMlDsa(name), name).toBe(true);
        expect(compositeDescription('MLDSA65-ECDSA-brainpoolP256r1-SHA512')).toBe('ML-DSA-65 with ECDSA brainpoolP256r1');
        expect(compositeDescription('MLDSA87-ECDSA-P521-SHA512')).toBe('ML-DSA-87 with ECDSA P-521');
        expect(parseComposite('MLDSA87-RSA4096-PSS-SHA512')).toEqual({ mlDsa: 'ML-DSA-87', classical: 'RSA 4096 PSS', preHash: 'SHA-512', rsaBits: 4096 });
    });

    it('takes the RFC name with id- and any letter case', () => {
        expect(compositeDescription('id-MLDSA65-ECDSA-P384-SHA512')).toBe('ML-DSA-65 with ECDSA P-384');
        expect(compositeDescription('mldsa65-ed25519-sha512')).toBe('ML-DSA-65 with Ed25519');
    });

    it('shows a name of any other shape as it is', () => {
        for (const other of ['RSA', 'ECDSA', 'Ed25519', 'ML-DSA-65', 'SLH-DSA-SHA2-128F', 'MLDSA65-ECDSA-P384', 'MLDSA65-X25519-SHA512', 'MLDSA99-Ed25519-SHA512', '']) {
            expect(isCompositeMlDsa(other), other).toBe(false);
            expect(compositeDescription(other)).toBe(other);
            expect(compositeDetail(other)).toBe(other);
            expect(compositeOptionLabel(other)).toBe(other);
        }
        expect(isCompositeMlDsa(null)).toBe(false);
        expect(isCompositeMlDsa(undefined)).toBe(false);
    });

    it('labels an option with what it is made of, and marks the ones with an RSA half as high compute', () => {
        expect(CONSOLE_COMPOSITE_ALGORITHMS.map(compositeOptionLabel)).toEqual([
            'ML-DSA-65 with ECDSA P-256', 'ML-DSA-65 with ECDSA P-384', 'ML-DSA-87 with ECDSA P-384',
            'ML-DSA-65 with Ed25519', 'ML-DSA-65 with RSA 3072 PSS (high compute)', 'ML-DSA-65 with RSA 4096 PSS (high compute)',
        ]);
        expect(CONSOLE_COMPOSITE_ALGORITHMS.filter(isHighComputeComposite)).toEqual(['MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512']);
        for (const other of ['RSA', 'ML-DSA-65', 'SLH-DSA-SHA2-128S', '', null, undefined]) expect(isHighComputeComposite(other)).toBe(false);
    });
});

describe('an algorithm in a detail view', () => {
    it('shows a composite by its name and both halves, and never a size', () => {
        expect(algorithmDisplay('MLDSA65-ECDSA-P384-SHA512')).toBe('MLDSA65-ECDSA-P384-SHA512 (ML-DSA-65 with ECDSA P-384, SHA-512 pre-hash)');
        expect(algorithmDisplay('MLDSA65-RSA3072-PSS-SHA512', '0')).toBe('MLDSA65-RSA3072-PSS-SHA512 (ML-DSA-65 with RSA 3072 PSS, SHA-512 pre-hash)');
        expect(algorithmDisplay('MLDSA87-Ed448-SHAKE256', 384)).toBe('MLDSA87-Ed448-SHAKE256 (ML-DSA-87 with Ed448, SHAKE256 pre-hash)');
    });

    it('shows every other algorithm as before: its name, and its size when it has one', () => {
        expect(algorithmDisplay('RSA', '4096')).toBe('RSA 4096');
        expect(algorithmDisplay('ECDSA', 384)).toBe('ECDSA 384');
        expect(algorithmDisplay('Ed25519', '')).toBe('Ed25519');
        expect(algorithmDisplay('ML-DSA-65', null)).toBe('ML-DSA-65');
        expect(algorithmDisplay('ML-DSA-65', 0)).toBe('ML-DSA-65');
        expect(algorithmDisplay('SHA384withECDSA')).toBe('SHA384withECDSA');
        expect(algorithmDisplay(null)).toBe('');
        expect(algorithmDisplay('')).toBe('');
    });
});

describe('the warning beside a selected composite', () => {
    it('is within the length a console notice may have', () => {
        const words = COMPOSITE_CA_WARNING.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('keeps the high compute notice within that length too', () => {
        const words = COMPOSITE_HIGH_COMPUTE_NOTICE.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('says it is experimental and that no browser has been tested with it', () => {
        expect(COMPOSITE_CA_WARNING).toContain('experimental');
        expect(COMPOSITE_CA_WARNING).toContain('It has not been tested in any browser');
        expect(COMPOSITE_CA_WARNING).not.toContain('No browser');
    });
});
