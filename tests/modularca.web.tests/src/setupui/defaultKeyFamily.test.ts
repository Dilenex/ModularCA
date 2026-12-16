import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    defaultKeyFamilySummary, defaultRootKey, rootKeyFamilyOptions, rootKeyRequest, showsConsoleCertificateWarning, withDefaultKeyFamily,
    type KeyAlgorithm,
} from '@setupui/pages/rootKey';

/**
 * "Default to post-quantum keys" on the wizard's root CA step: ticking it pre-selects ML-DSA-65
 * for the root, reorders the algorithm list, and is sent as rootCa.defaultKeyFamily, which setup
 * writes to CertPolicy.DefaultKeyFamily. It is off unless ticked.
 */
const COMPOSITE = 'Composite ML-DSA';
const root = (keyAlgorithm: KeyAlgorithm, keySize: string) => ({ commonName: 'Example Root CA', keyAlgorithm, keySize, validityYears: 25 });

describe('the root key the wizard pre-selects', () => {
    it('is ECDSA P-384 until the box is ticked, and ML-DSA-65 once it is', () => {
        expect(defaultRootKey('Classical')).toEqual({ keyAlgorithm: 'ECDSA', keySize: '384' });
        expect(defaultRootKey('PostQuantum')).toEqual({ keyAlgorithm: 'ML-DSA', keySize: '65' });
        expect(rootKeyRequest('ML-DSA', '65')).toEqual({ keyAlgorithm: 'ML-DSA-65', keySize: '65' });
    });

    it('ticking selects ML-DSA-65 whatever was selected, and keeps the rest of the step', () => {
        for (const [keyAlgorithm, keySize] of [['ECDSA', '384'], ['RSA', '4096'], ['SLH-DSA', '192s'], [COMPOSITE, 'MLDSA65-ECDSA-P384-SHA512']] as [KeyAlgorithm, string][]) {
            expect(withDefaultKeyFamily(root(keyAlgorithm, keySize), 'PostQuantum')).toEqual({
                commonName: 'Example Root CA', keyAlgorithm: 'ML-DSA', keySize: '65', validityYears: 25, defaultKeyFamily: 'PostQuantum',
            });
        }
    });

    it('clearing puts back ECDSA P-384 only while the root is still the ML-DSA-65 the tick selected', () => {
        expect(withDefaultKeyFamily(root('ML-DSA', '65'), 'Classical')).toMatchObject({ keyAlgorithm: 'ECDSA', keySize: '384', defaultKeyFamily: 'Classical' });
        // A root the operator chose after ticking is theirs: ML-DSA-87, an SLH-DSA set, a composite, or a classical key.
        for (const [keyAlgorithm, keySize] of [['ML-DSA', '87'], ['SLH-DSA', 'shake-128f'], [COMPOSITE, 'MLDSA65-ECDSA-P256-SHA512'], ['RSA', '4096']] as [KeyAlgorithm, string][])
            expect(withDefaultKeyFamily(root(keyAlgorithm, keySize), 'Classical')).toMatchObject({ keyAlgorithm, keySize, defaultKeyFamily: 'Classical' });
    });
});

describe('the key algorithm selector', () => {
    it('lists the six families as it always did while the default is classical', () => {
        expect(rootKeyFamilyOptions('Classical')).toEqual([
            { value: 'ECDSA', label: 'ECDSA (recommended)' },
            { value: 'RSA', label: 'RSA' },
            { value: 'Ed25519', label: 'Ed25519 (not trusted by browsers as a root)' },
            { value: 'ML-DSA', label: 'ML-DSA (FIPS 204 — Post-Quantum, few browsers)' },
            { value: 'SLH-DSA', label: 'SLH-DSA (FIPS 205 — Post-Quantum, untested in browsers)' },
            { value: COMPOSITE, label: 'Composite ML-DSA (experimental)' },
        ]);
    });

    it('lists the post-quantum families first and marks the classical ones, once the default is post-quantum', () => {
        expect(rootKeyFamilyOptions('PostQuantum')).toEqual([
            { value: 'ML-DSA', label: 'ML-DSA (FIPS 204 — Post-Quantum, few browsers)' },
            { value: 'SLH-DSA', label: 'SLH-DSA (FIPS 205 — Post-Quantum, untested in browsers)' },
            { value: COMPOSITE, label: 'Composite ML-DSA (experimental)' },
            { value: 'ECDSA', label: 'ECDSA (classical)' },
            { value: 'RSA', label: 'RSA (classical)' },
            { value: 'Ed25519', label: 'Ed25519 (classical, not trusted by browsers as a root)' },
        ]);
        // The same six either way: the default removes no choice.
        expect(rootKeyFamilyOptions('PostQuantum').map((o) => o.value).sort()).toEqual(rootKeyFamilyOptions('Classical').map((o) => o.value).sort());
    });
});

describe('the warning about the console\'s own certificate', () => {
    it('is shown for a post-quantum root and whenever the default is post-quantum', () => {
        for (const family of ['ML-DSA', 'SLH-DSA', COMPOSITE]) expect(showsConsoleCertificateWarning(family, 'Classical'), family).toBe(true);
        for (const family of ['ECDSA', 'RSA', 'Ed25519']) {
            expect(showsConsoleCertificateWarning(family, 'Classical'), family).toBe(false);
            expect(showsConsoleCertificateWarning(family, undefined), family).toBe(false);
            expect(showsConsoleCertificateWarning(family, 'PostQuantum'), family).toBe(true);
        }
    });

    it('names the default on the review page', () => {
        expect(defaultKeyFamilySummary('PostQuantum')).toBe('Post-quantum (ML-DSA-65)');
        expect(defaultKeyFamilySummary('Classical')).toBe('Classical');
        expect(defaultKeyFamilySummary(undefined)).toBe('Classical');
    });
});

/*
 * The pages themselves are not rendered here. These read their source for the wiring the model
 * cannot show: one warning text in both places, the default off at the start, and the request
 * carrying it.
 */
describe('the wizard pages', () => {
    const page = (name: string) => readFileSync(resolve(__dirname, `../../../../modularca.setupui/src/${name}`), 'utf8');
    const rootStep = page('pages/RootCaConfig.tsx');
    const review = page('pages/Review.tsx');

    it('show the one shared warning on the root step and on the review, under the same condition', () => {
        // The review's Issuing CA card repeats it for a post-quantum Issuing CA only while the root card shows none.
        expect(review).toContain('{isPostQuantumRoot(issuingCa.keyAlgorithm) && !showsConsoleCertificateWarning(rootCa.keyAlgorithm, rootCa.defaultKeyFamily) && (');
        for (const source of [rootStep, review]) {
            expect(source).toContain("from '@shared/keyFamily'");
            expect(source.match(/\{POST_QUANTUM_ROOT_CONSOLE_WARNING\}/g)?.length).toBe(source === review ? 2 : 1);
            expect(source).toMatch(/showsConsoleCertificateWarning\([^)]*\) && \(\s*<p id="\w+ConsoleCertificateWarning" role="note" className="text-xs text-warn/);
            expect(source).not.toContain('no browser can validate');
        }
    });

    it('start with the default off and send it with the root CA', () => {
        expect(page('App.tsx')).toMatch(/keyAlgorithm: 'ECDSA',\s+keySize: '384',\s+validityYears: 25,\s+defaultKeyFamily: 'Classical',/);
        expect(review).toContain('defaultKeyFamily: defaultKeyFamilyOf(rootCa.defaultKeyFamily),');
        expect(rootStep).toContain("checked={defaultFamily === 'PostQuantum'}");
        expect(rootStep).toContain("onChange(withDefaultKeyFamily(data, e.target.checked ? 'PostQuantum' : 'Classical'))");
        expect(rootStep).toContain('{DEFAULT_TO_POST_QUANTUM_LABEL}');
        // The options come from rootKeyFamilyOptions, narrowed to the post-quantum families only under PQC Only.
        expect(rootStep).toContain('rootKeyFamilyChoices(defaultFamily, data.pqcOnly).map(');
    });
});
