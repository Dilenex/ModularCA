import { describe, expect, it } from 'vitest';
import {
    DEFAULT_KEY_FAMILIES, DEFAULT_KEY_FAMILY_HINT, DEFAULT_TO_POST_QUANTUM_LABEL, POST_QUANTUM_DEFAULT_ALGORITHM, POST_QUANTUM_ROOT_CONSOLE_WARNING,
    defaultKeyFamilyOf, familyOptionLabel, isClassicalAlgorithm, isPostQuantumAlgorithm, orderByFamily,
} from '@shared/keyFamily';
import { COMPOSITE_CA_WARNING, CONSOLE_COMPOSITE_ALGORITHMS } from '@shared/compositeMlDsa';
import { SLH_DSA_SETS } from '@shared/slhDsa';

/**
 * The instance's default key family (CertPolicy.DefaultKeyFamily): classical unless it is set to
 * PostQuantum. It decides a pre-selection, the order of a list and a label; it removes nothing.
 */
const words = (text: string): number => text.trim().split(/\s+/).length;

describe('the default key family', () => {
    it('is one of two values, and classical for anything else the server might send', () => {
        expect([...DEFAULT_KEY_FAMILIES]).toEqual(['Classical', 'PostQuantum']);
        expect(defaultKeyFamilyOf('PostQuantum')).toBe('PostQuantum');
        for (const other of ['Classical', 'postquantum', 'POSTQUANTUM', '', null, undefined, 1, true, {}]) expect(defaultKeyFamilyOf(other)).toBe('Classical');
        expect(POST_QUANTUM_DEFAULT_ALGORITHM).toBe('ML-DSA-65');
    });

    it('sorts every algorithm a form offers into post-quantum or classical', () => {
        for (const a of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'ML-DSA', 'SLH-DSA', 'Composite ML-DSA', ...SLH_DSA_SETS, ...CONSOLE_COMPOSITE_ALGORITHMS]) {
            expect(isPostQuantumAlgorithm(a), a).toBe(true);
            expect(isClassicalAlgorithm(a), a).toBe(false);
        }
        for (const a of ['RSA', 'ECDSA', 'Ed25519', 'Ed448']) {
            expect(isClassicalAlgorithm(a), a).toBe(true);
            expect(isPostQuantumAlgorithm(a), a).toBe(false);
        }
    });

    it('leaves a list and its labels as they are while the default is classical', () => {
        const list = ['RSA', 'ECDSA', 'ML-DSA-65', 'Ed25519', 'SLH-DSA-SHA2-128F'];
        expect(orderByFamily(list, (a) => a, 'Classical')).toEqual(list);
        for (const a of list) expect(familyOptionLabel(a, a, 'Classical')).toBe(a);
        expect(familyOptionLabel('ECDSA', 'ECDSA (recommended)', 'Classical')).toBe('ECDSA (recommended)');
    });

    it('puts the post-quantum algorithms first and marks each classical one, once the default is post-quantum', () => {
        const list = ['RSA', 'ECDSA', 'ML-DSA-65', 'Ed25519', 'SLH-DSA-SHA2-128F', 'MLDSA65-ECDSA-P384-SHA512'];
        expect(orderByFamily(list, (a) => a, 'PostQuantum')).toEqual(['ML-DSA-65', 'SLH-DSA-SHA2-128F', 'MLDSA65-ECDSA-P384-SHA512', 'RSA', 'ECDSA', 'Ed25519']);
        // Nothing is dropped and nothing is added.
        expect([...orderByFamily(list, (a) => a, 'PostQuantum')].sort()).toEqual([...list].sort());

        expect(familyOptionLabel('RSA', 'RSA', 'PostQuantum')).toBe('RSA (classical)');
        expect(familyOptionLabel('Ed448', 'Ed448', 'PostQuantum')).toBe('Ed448 (classical)');
        expect(familyOptionLabel('Ed25519', 'Ed25519 (not trusted by browsers as a root)', 'PostQuantum'))
            .toBe('Ed25519 (classical, not trusted by browsers as a root)');
        expect(familyOptionLabel('ML-DSA-65', 'ML-DSA-65', 'PostQuantum')).toBe('ML-DSA-65');
        expect(familyOptionLabel('SLH-DSA-SHAKE-128S', 'SLH-DSA-SHAKE-128S (high compute)', 'PostQuantum')).toBe('SLH-DSA-SHAKE-128S (high compute)');
    });
});

describe('what is said about the default', () => {
    it('warns, in the length a console notice may have, that few browsers open the console under such a root, as measured', () => {
        expect(words(POST_QUANTUM_ROOT_CONSOLE_WARNING)).toBeGreaterThanOrEqual(20);
        expect(words(POST_QUANTUM_ROOT_CONSOLE_WARNING)).toBeLessThanOrEqual(40);
        expect(POST_QUANTUM_ROOT_CONSOLE_WARNING).toBe(
            'With a post-quantum root, few browsers can open the console: Edge on Windows 11 did under an ML-DSA root, Firefox did not, '
            + 'and SLH-DSA and composite roots are untested. On Windows, certificate sign-in and mutual TLS do not complete.');
        // It claims nothing beyond the field report of December 2026.
        for (const untested of ['Chrome', 'Safari', 'every browser', 'no browser'])
            expect(POST_QUANTUM_ROOT_CONSOLE_WARNING).not.toContain(untested);
        // What issues that certificate is an open decision (roadmap Q1.6): the text names no source.
        for (const source of ['ACME', "Let's Encrypt", 'classical CA', 'operator-supplied', 'upload', 'import'])
            expect(POST_QUANTUM_ROOT_CONSOLE_WARNING.toLowerCase()).not.toContain(source.toLowerCase());
        // It does not restate the composite warning, which is about the algorithm and not about the console's certificate.
        expect(POST_QUANTUM_ROOT_CONSOLE_WARNING).not.toBe(COMPOSITE_CA_WARNING);
    });

    it('says what the default changes and what it leaves alone, within the same length', () => {
        expect(words(DEFAULT_KEY_FAMILY_HINT)).toBeGreaterThanOrEqual(20);
        expect(words(DEFAULT_KEY_FAMILY_HINT)).toBeLessThanOrEqual(40);
        for (const named of ['ML-DSA-65', 'profile', 'Classical algorithms stay selectable', 'Web TLS', 'SSH', 'existing CAs'])
            expect(DEFAULT_KEY_FAMILY_HINT).toContain(named);
        expect(DEFAULT_TO_POST_QUANTUM_LABEL).toBe('Default to post-quantum keys');
    });
});
