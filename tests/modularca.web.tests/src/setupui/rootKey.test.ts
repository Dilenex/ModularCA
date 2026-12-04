import { describe, expect, it } from 'vitest';
import {
    ROOT_KEY_VARIANTS, defaultRootKeyVariant, isPostQuantumRoot, qualifyPqcAlgorithm, rootKeyRequest, rootKeySummary,
    rootKeyVariantLabel, rootKeyVariantOptionLabel, type KeyAlgorithm,
} from '@setupui/pages/rootKey';
import { CONSOLE_COMPOSITE_ALGORITHMS } from '@shared/compositeMlDsa';

/**
 * The root CA key of the setup wizard: a family and a variant held in the key size field, and
 * what the wizard sends for them. The server reads the two fields with SetupKeySizeParser; a
 * Composite ML-DSA root goes as its product name with no size (CompositeBootstrapTests).
 */

const COMPOSITE = 'Composite ML-DSA';
const FAMILIES = Object.keys(ROOT_KEY_VARIANTS) as KeyAlgorithm[];

describe('the families and their variants', () => {
    it('are the five the wizard had, then Composite ML-DSA with the six a CA is offered', () => {
        expect(FAMILIES).toEqual(['ECDSA', 'RSA', 'Ed25519', 'ML-DSA', 'SLH-DSA', COMPOSITE]);
        expect(ROOT_KEY_VARIANTS[COMPOSITE]).toEqual([...CONSOLE_COMPOSITE_ALGORITHMS]);
        expect(ROOT_KEY_VARIANTS.RSA).toEqual(['3072', '4096', '7680', '8192']);
        expect(ROOT_KEY_VARIANTS.Ed25519).toEqual([]);
    });

    it('select a variant the family offers when the family is chosen, ML-DSA-65 with ECDSA P-384 for a composite', () => {
        expect(defaultRootKeyVariant(COMPOSITE)).toBe('MLDSA65-ECDSA-P384-SHA512');
        expect(defaultRootKeyVariant('ECDSA')).toBe('384');
        expect(defaultRootKeyVariant('RSA')).toBe('4096');
        expect(defaultRootKeyVariant('ML-DSA')).toBe('65');
        expect(defaultRootKeyVariant('SLH-DSA')).toBe('128f');
        expect(defaultRootKeyVariant('Ed25519')).toBe('');
        for (const family of FAMILIES.filter((f) => ROOT_KEY_VARIANTS[f].length > 0))
            expect(ROOT_KEY_VARIANTS[family], family).toContain(defaultRootKeyVariant(family));
    });

    it('label the second control Algorithm for a composite and Key Size for every other family', () => {
        expect(rootKeyVariantLabel(COMPOSITE)).toBe('Algorithm');
        for (const family of FAMILIES.filter((f) => f !== COMPOSITE)) expect(rootKeyVariantLabel(family)).toBe('Key Size');
    });

    it('read a composite option by what it is made of, and keep the high compute marks', () => {
        expect(ROOT_KEY_VARIANTS[COMPOSITE].map((v) => rootKeyVariantOptionLabel(COMPOSITE, v))).toEqual([
            'ML-DSA-65 with ECDSA P-256', 'ML-DSA-65 with ECDSA P-384', 'ML-DSA-87 with ECDSA P-384',
            'ML-DSA-65 with Ed25519', 'ML-DSA-65 with RSA 3072 PSS (high compute)', 'ML-DSA-65 with RSA 4096 PSS (high compute)',
        ]);
        expect(rootKeyVariantOptionLabel('RSA', '4096')).toBe('4096');
        expect(rootKeyVariantOptionLabel('RSA', '8192')).toBe('8192 (high compute)');
        // An SLH-DSA variant names its hash since the SHAKE sets joined the SHA2 ones.
        expect(rootKeyVariantOptionLabel('SLH-DSA', '192s')).toBe('SHA2-192S (high compute)');
        expect(rootKeyVariantOptionLabel('SLH-DSA', '192f')).toBe('SHA2-192F');
        expect(rootKeyVariantOptionLabel('SLH-DSA', 'shake-256s')).toBe('SHAKE-256S (high compute)');
        expect(rootKeyVariantOptionLabel('SLH-DSA', 'shake-256f')).toBe('SHAKE-256F');
        expect(rootKeyVariantOptionLabel('ECDSA', '384')).toBe('384');
    });

    it('offer all twelve SLH-DSA sets and all three ML-DSA sets, and send each by its whole name', () => {
        expect(ROOT_KEY_VARIANTS['ML-DSA']).toEqual(['44', '65', '87']);
        expect(ROOT_KEY_VARIANTS['SLH-DSA']).toEqual([
            '128f', '128s', '192f', '192s', '256f', '256s',
            'shake-128f', 'shake-128s', 'shake-192f', 'shake-192s', 'shake-256f', 'shake-256s',
        ]);
        expect(ROOT_KEY_VARIANTS['SLH-DSA'].map((v) => rootKeyRequest('SLH-DSA', v).keyAlgorithm)).toEqual([
            'SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-128S', 'SLH-DSA-SHA2-192F', 'SLH-DSA-SHA2-192S', 'SLH-DSA-SHA2-256F', 'SLH-DSA-SHA2-256S',
            'SLH-DSA-SHAKE-128F', 'SLH-DSA-SHAKE-128S', 'SLH-DSA-SHAKE-192F', 'SLH-DSA-SHAKE-192S', 'SLH-DSA-SHAKE-256F', 'SLH-DSA-SHAKE-256S',
        ]);
        expect(rootKeySummary('SLH-DSA', 'shake-192s').algorithm).toBe('SLH-DSA-SHAKE-192S');
    });

    it('count ML-DSA, SLH-DSA and Composite ML-DSA as post-quantum roots', () => {
        expect(FAMILIES.filter(isPostQuantumRoot)).toEqual(['ML-DSA', 'SLH-DSA', COMPOSITE]);
    });
});

describe('what the wizard sends for the root key', () => {
    it('is the composite product name with no size, for each of the six', () => {
        for (const name of CONSOLE_COMPOSITE_ALGORITHMS)
            expect(rootKeyRequest(COMPOSITE, name)).toEqual({ keyAlgorithm: name, keySize: null });
    });

    it('never sends the family label as an algorithm: a variant that is no composite falls back to the default', () => {
        for (const stale of ['', '384', '4096', '128f', 'not-an-algorithm'])
            expect(rootKeyRequest(COMPOSITE, stale)).toEqual({ keyAlgorithm: 'MLDSA65-ECDSA-P384-SHA512', keySize: null });
    });

    it('is unchanged for every other family', () => {
        expect(rootKeyRequest('ECDSA', '384')).toEqual({ keyAlgorithm: 'ECDSA', keySize: '384' });
        expect(rootKeyRequest('RSA', '4096')).toEqual({ keyAlgorithm: 'RSA', keySize: '4096' });
        expect(rootKeyRequest('Ed25519', '')).toEqual({ keyAlgorithm: 'Ed25519', keySize: null });
        expect(rootKeyRequest('ML-DSA', '87')).toEqual({ keyAlgorithm: 'ML-DSA-87', keySize: '87' });
        expect(rootKeyRequest('SLH-DSA', '256s')).toEqual({ keyAlgorithm: 'SLH-DSA-SHA2-256S', keySize: '256s' });
    });

    it('qualifies the Web TLS key as before, which has no composite choice', () => {
        expect(qualifyPqcAlgorithm('ML-DSA', '65')).toBe('ML-DSA-65');
        expect(qualifyPqcAlgorithm('SLH-DSA', '128f')).toBe('SLH-DSA-SHA2-128F');
        expect(qualifyPqcAlgorithm('ECDSA', '256')).toBe('ECDSA');
        expect(qualifyPqcAlgorithm('ML-DSA', '')).toBe('ML-DSA');
    });
});

describe('the root key on the review page', () => {
    it('shows a composite by its name and both halves, marked experimental, with no key size row', () => {
        expect(rootKeySummary(COMPOSITE, 'MLDSA65-ECDSA-P384-SHA512')).toEqual({
            algorithm: 'MLDSA65-ECDSA-P384-SHA512 (ML-DSA-65 with ECDSA P-384, SHA-512 pre-hash)', keySize: null, experimental: true,
        });
    });

    it('shows every other family as before', () => {
        expect(rootKeySummary('ECDSA', '384')).toEqual({ algorithm: 'ECDSA', keySize: '384', experimental: false });
        expect(rootKeySummary('ML-DSA', '87')).toEqual({ algorithm: 'ML-DSA-87', keySize: '87', experimental: false });
        expect(rootKeySummary('SLH-DSA', '192s')).toEqual({ algorithm: 'SLH-DSA-SHA2-192S', keySize: '192s', experimental: false });
        expect(rootKeySummary('Ed25519', '')).toEqual({ algorithm: 'Ed25519', keySize: null, experimental: false });
    });
});
