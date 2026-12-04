import { describe, expect, it } from 'vitest';
import {
    SLH_DSA_HIGH_COMPUTE_NOTICE, SLH_DSA_SETS, SLH_DSA_SHA2_SETS, SLH_DSA_SHA2_VARIANTS, SLH_DSA_SHAKE_SETS, SLH_DSA_VARIANTS,
    isHighComputeSlhDsa, isSlhDsa, slhDsaSetLabel, slhDsaSetOfVariant, slhDsaShortLabel, slhDsaVariant, slhDsaVariantName,
} from '@shared/slhDsa';
import { KEY_FAMILIES, familyById, highComputeNotice, variantLabel } from '@adminui/pages/profiles/keyPolicy';

/**
 * One list of SLH-DSA sets for the console's CA form, the profile editor's catalog and the setup
 * wizard. The server's copy (KeyAlgorithmPolicy.SeededSlhDsaSets) is held equal to it by
 * SlhDsaSetListTests in the .NET suite.
 */
describe('the shared SLH-DSA list', () => {
    it('is the six SHA2 sets, in the order the forms list them', () => {
        expect([...SLH_DSA_SHA2_SETS]).toEqual([
            'SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-128S',
            'SLH-DSA-SHA2-192F', 'SLH-DSA-SHA2-192S',
            'SLH-DSA-SHA2-256F', 'SLH-DSA-SHA2-256S',
        ]);
    });

    it('is followed by the six SHAKE sets: twelve in all, every set of FIPS 205', () => {
        expect([...SLH_DSA_SHAKE_SETS]).toEqual([
            'SLH-DSA-SHAKE-128F', 'SLH-DSA-SHAKE-128S',
            'SLH-DSA-SHAKE-192F', 'SLH-DSA-SHAKE-192S',
            'SLH-DSA-SHAKE-256F', 'SLH-DSA-SHAKE-256S',
        ]);
        expect([...SLH_DSA_SETS]).toEqual([...SLH_DSA_SHA2_SETS, ...SLH_DSA_SHAKE_SETS]);
        expect(new Set(SLH_DSA_SETS).size).toBe(12);
        expect(SLH_DSA_SETS.every(isSlhDsa)).toBe(true);
    });

    it('gives the wizard its variants and turns them back into set names', () => {
        expect(SLH_DSA_SHA2_VARIANTS).toEqual(['128f', '128s', '192f', '192s', '256f', '256s']);
        expect(SLH_DSA_VARIANTS).toEqual([
            '128f', '128s', '192f', '192s', '256f', '256s',
            'shake-128f', 'shake-128s', 'shake-192f', 'shake-192s', 'shake-256f', 'shake-256s',
        ]);
        for (const set of SLH_DSA_SETS) expect(slhDsaSetOfVariant(slhDsaVariant(set))).toBe(set);
        expect(slhDsaVariantName('192s')).toBe('SHA2-192S');
        expect(slhDsaVariantName('shake-192s')).toBe('SHAKE-192S');
    });

    it('marks the SHAKE S sets as high compute too, with the same label', () => {
        expect(SLH_DSA_SHAKE_SETS.filter(isHighComputeSlhDsa)).toEqual(['SLH-DSA-SHAKE-128S', 'SLH-DSA-SHAKE-192S', 'SLH-DSA-SHAKE-256S']);
        expect(SLH_DSA_VARIANTS.filter(isHighComputeSlhDsa)).toEqual(['128s', '192s', '256s', 'shake-128s', 'shake-192s', 'shake-256s']);
        expect(slhDsaSetLabel('SLH-DSA-SHAKE-256S')).toBe('SLH-DSA-SHAKE-256S (high compute)');
        expect(slhDsaSetLabel('SLH-DSA-SHAKE-256F')).toBe('SLH-DSA-SHAKE-256F');
        expect(slhDsaShortLabel('SLH-DSA-SHAKE-128S')).toBe('SHAKE-128S (high compute)');
    });

    it('marks the three S sets, and only those, as high compute', () => {
        expect(SLH_DSA_SHA2_SETS.filter(isHighComputeSlhDsa)).toEqual(['SLH-DSA-SHA2-128S', 'SLH-DSA-SHA2-192S', 'SLH-DSA-SHA2-256S']);
        expect(SLH_DSA_SHA2_VARIANTS.filter(isHighComputeSlhDsa)).toEqual(['128s', '192s', '256s']);
        expect(slhDsaSetLabel('SLH-DSA-SHA2-192S')).toBe('SLH-DSA-SHA2-192S (high compute)');
        expect(slhDsaSetLabel('SLH-DSA-SHA2-192F')).toBe('SLH-DSA-SHA2-192F');
        expect(slhDsaShortLabel('SLH-DSA-SHA2-256S')).toBe('SHA2-256S (high compute)');
        for (const other of ['RSA', 'ECDSA', 'Ed25519', 'ML-DSA-65', '8192', '']) expect(isHighComputeSlhDsa(other)).toBe(false);
    });

    it('knows an SLH-DSA name from any other', () => {
        expect(isSlhDsa('SLH-DSA-SHA2-128F')).toBe(true);
        expect(isSlhDsa('SLH-DSA')).toBe(true);
        expect(isSlhDsa('ML-DSA-65')).toBe(false);
    });

    it('keeps the notice within the length a console notice may have', () => {
        const words = SLH_DSA_HIGH_COMPUTE_NOTICE.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });
});

describe('the profile editor catalog', () => {
    it('offers the shared list as the SLH-DSA family', () => {
        const fam = familyById('SLH-DSA');
        expect([...fam.algorithms]).toEqual([...SLH_DSA_SETS]);
        expect([...fam.signatures]).toEqual([...SLH_DSA_SETS]);
        expect(variantLabel(fam, 'SLH-DSA-SHAKE-192F')).toBe('SHAKE-192F');
        expect(variantLabel(fam, 'SLH-DSA-SHAKE-192S')).toBe('SHAKE-192S (high compute)');
        expect(variantLabel(fam, 'SLH-DSA-SHA2-128F')).toBe('SHA2-128F');
        expect(variantLabel(fam, 'SLH-DSA-SHA2-128S')).toBe('SHA2-128S (high compute)');
    });

    it('lists no SLH-DSA set anywhere else', () => {
        const elsewhere = KEY_FAMILIES.filter((f) => f.id !== 'SLH-DSA').flatMap((f) => f.algorithms);
        expect(elsewhere.filter(isSlhDsa)).toEqual([]);
    });

    it('shows the amber notice only while an S set is ticked', () => {
        expect(highComputeNotice(['RSA', 'SLH-DSA-SHA2-128F'])).toBeNull();
        expect(highComputeNotice(['SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-256S'])).toBe(SLH_DSA_HIGH_COMPUTE_NOTICE);
    });
});
