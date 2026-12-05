import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { ServerKeyOption } from '@shared/generated';
import { SLH_DSA_HIGH_COMPUTE_NOTICE, SLH_DSA_SETS } from '@shared/slhDsa';
import { CONSOLE_COMPOSITE_ALGORITHMS } from '@shared/compositeMlDsa';
import { caKeyAlgorithmGroups, hasKeySize, keyAlgorithmHints, newCaKeyDefault, requestedKeySize } from '@adminui/pages/caKeyChoice';
import { algorithmOptionLabel, keyChoiceHints, offeredAlgorithms, settleKeyChoice } from '@adminui/pages/keyOptions';

/**
 * The instance's default key family in the console: what the Create CA panel pre-selects and how
 * it orders its selector, and the same for the key a certificate request form generates. While
 * the default is classical, which it is unless set, both are as they were.
 */
const flat = (family: 'Classical' | 'PostQuantum') => caKeyAlgorithmGroups(family).flatMap((g) => g.options);

describe('the Create CA panel', () => {
    it('pre-selects ECDSA P-384 until the instance default is post-quantum, and ML-DSA-65 after', () => {
        expect(newCaKeyDefault({ defaultKeyFamily: 'Classical', keyAlgorithm: 'ECDSA', keySize: 384 })).toEqual({ family: 'Classical', algorithm: 'ECDSA', keySize: '384' });
        expect(newCaKeyDefault({ defaultKeyFamily: 'PostQuantum', keyAlgorithm: 'ML-DSA-65', keySize: 0 })).toEqual({ family: 'PostQuantum', algorithm: 'ML-DSA-65', keySize: '0' });
        // An answer that did not arrive or is not understood is the classical default.
        for (const answer of [null, undefined, {}, { defaultKeyFamily: 'Quantum' }, 'PostQuantum'])
            expect(newCaKeyDefault(answer)).toEqual({ family: 'Classical', algorithm: 'ECDSA', keySize: '384' });
        // ML-DSA-65 has no size to ask for, and sends 0.
        expect(hasKeySize('ML-DSA-65')).toBe(false);
        expect(requestedKeySize('ML-DSA-65', '0')).toBe(0);
    });

    it('lists the algorithms as it always did while the default is classical, now with all twelve SLH-DSA sets', () => {
        const groups = caKeyAlgorithmGroups('Classical');
        expect(groups.map((g) => g.label)).toEqual([undefined, 'Composite ML-DSA (experimental)']);
        expect(groups[0].options.map((o) => o.value)).toEqual(['RSA', 'ECDSA', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...SLH_DSA_SETS]);
        expect(groups[1].options.map((o) => o.value)).toEqual([...CONSOLE_COMPOSITE_ALGORITHMS]);
        expect(groups[0].options.slice(0, 6).map((o) => o.label)).toEqual(['RSA', 'ECDSA', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']);
    });

    it('lists the post-quantum algorithms first and marks the classical ones, once the default is post-quantum', () => {
        const groups = caKeyAlgorithmGroups('PostQuantum');
        expect(groups.map((g) => g.label)).toEqual([undefined, 'Composite ML-DSA (experimental)', undefined]);
        expect(groups[0].options.map((o) => o.value)).toEqual(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...SLH_DSA_SETS]);
        expect(groups[2].options).toEqual([
            { value: 'RSA', label: 'RSA (classical)' }, { value: 'ECDSA', label: 'ECDSA (classical)' }, { value: 'Ed25519', label: 'Ed25519 (classical)' },
        ]);
        // The same choices either way, each sent by the same name.
        expect(flat('PostQuantum').map((o) => o.value).sort()).toEqual(flat('Classical').map((o) => o.value).sort());
    });

    it('offers ML-DSA at its three levels and SLH-DSA at all twelve sets, the slow ones marked', () => {
        const values = flat('Classical').map((o) => o.value);
        for (const set of ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...SLH_DSA_SETS]) expect(values).toContain(set);
        expect(flat('Classical').filter((o) => o.label.endsWith('(high compute)')).map((o) => o.value)).toEqual([
            'SLH-DSA-SHA2-128S', 'SLH-DSA-SHA2-192S', 'SLH-DSA-SHA2-256S', 'SLH-DSA-SHAKE-128S', 'SLH-DSA-SHAKE-192S', 'SLH-DSA-SHAKE-256S',
            'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512',
        ]);
        expect(keyAlgorithmHints('SLH-DSA-SHAKE-256S').map((h) => h.text)).toContain(SLH_DSA_HIGH_COMPUTE_NOTICE);
        expect(keyAlgorithmHints('SLH-DSA-SHAKE-256F').map((h) => h.text)).not.toContain(SLH_DSA_HIGH_COMPUTE_NOTICE);
    });

    it('takes its selector and its pre-selection from the model, and stops following the default once a key is chosen', () => {
        const source = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/CaManagement.tsx'), 'utf8');
        // Asked for the chosen scope: a scope in PQC Only answers with a post-quantum default and narrows the selector.
        expect(source).toContain('apiGet<any>(`/api/v1/admin/authorities/key-defaults${query}`)');
        expect(source).toContain('caKeyAlgorithmGroups(keyFamily, scopeInPqcOnly).map(');
        expect(source).toMatch(/if \(!keyChosen\.current \|\| \(answer\?\.pqcOnly === true && !isPqcOnlyCaKey\(formKeyAlg\)\)\) \{\s+setFormKeyAlg\(preselected\.algorithm\);\s+setFormKeySize\(preselected\.keySize\);/);
        expect(source).toContain('keyChosen.current = true;');
        expect(source).not.toMatch(/<option value="(RSA|ECDSA|Ed25519|ML-DSA-\d\d)">/);
    });
});

describe('the key a request form generates', () => {
    const option = (algorithm: string, keySize: string | null = null): ServerKeyOption => ({ algorithm, keySize, signatureAlgorithm: algorithm });
    const seeded = [
        option('RSA', '2048'), option('RSA', '3072'), option('ECDSA', 'P-256'), option('ECDSA', 'P-384'), option('Ed25519'),
        option('ML-DSA-44'), option('ML-DSA-65'), option('ML-DSA-87'), option('SLH-DSA-SHA2-128F'),
    ];
    const classicalOnly = [option('ECDSA', 'P-256'), option('Ed25519')];

    it('starts on the first key offered, as before, when the server prefers none', () => {
        expect(settleKeyChoice(seeded, null)).toEqual({ algorithm: 'RSA', keySize: '2048' });
        expect(settleKeyChoice(seeded, null, null)).toEqual({ algorithm: 'RSA', keySize: '2048' });
        expect(settleKeyChoice(seeded, null, seeded[0])).toEqual({ algorithm: 'RSA', keySize: '2048' });
    });

    it('starts on the key the server prefers: ML-DSA-65 under the post-quantum default where the profiles accept it', () => {
        expect(settleKeyChoice(seeded, null, option('ML-DSA-65'))).toEqual({ algorithm: 'ML-DSA-65', keySize: null });
        // The server names the profile's own first key when ML-DSA-65 is not accepted, and that is what is held.
        expect(settleKeyChoice(classicalOnly, null, classicalOnly[0])).toEqual({ algorithm: 'ECDSA', keySize: 'P-256' });
        // A preferred key that is not offered is never selected.
        expect(settleKeyChoice(classicalOnly, null, option('ML-DSA-65'))).toEqual({ algorithm: 'ECDSA', keySize: 'P-256' });
        expect(settleKeyChoice([], null, option('ML-DSA-65'))).toBeNull();
    });

    it('keeps a key already chosen, whatever the server prefers', () => {
        expect(settleKeyChoice(seeded, { algorithm: 'ECDSA', keySize: 'P-384' }, option('ML-DSA-65'))).toEqual({ algorithm: 'ECDSA', keySize: 'P-384' });
        // The same algorithm at another size is kept before the preference is asked.
        expect(settleKeyChoice(seeded, { algorithm: 'RSA', keySize: '8192' }, option('ML-DSA-65'))).toEqual({ algorithm: 'RSA', keySize: '2048' });
        // A choice the new profiles do not offer at all gives way to the preference.
        expect(settleKeyChoice(seeded, { algorithm: 'Ed448', keySize: null }, option('ML-DSA-65'))).toEqual({ algorithm: 'ML-DSA-65', keySize: null });
    });

    it('lists the algorithms in the server\'s order while the default is classical, and post-quantum first after', () => {
        expect(offeredAlgorithms(seeded)).toEqual(['RSA', 'ECDSA', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128F']);
        expect(offeredAlgorithms(seeded, 'Classical')).toEqual(offeredAlgorithms(seeded));
        expect(offeredAlgorithms(seeded, 'PostQuantum')).toEqual(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128F', 'RSA', 'ECDSA', 'Ed25519']);
        expect(offeredAlgorithms(classicalOnly, 'PostQuantum')).toEqual(['ECDSA', 'Ed25519']);
    });

    it('marks each classical algorithm once the default is post-quantum, and an SLH-DSA S set as high compute either way', () => {
        expect(algorithmOptionLabel('RSA')).toBe('RSA');
        expect(algorithmOptionLabel('RSA', 'Classical')).toBe('RSA');
        expect(algorithmOptionLabel('RSA', 'PostQuantum')).toBe('RSA (classical)');
        expect(algorithmOptionLabel('Ed448', 'PostQuantum')).toBe('Ed448 (classical)');
        expect(algorithmOptionLabel('ML-DSA-65', 'PostQuantum')).toBe('ML-DSA-65');
        expect(algorithmOptionLabel('MLDSA65-RSA3072-PSS-SHA512', 'PostQuantum')).toBe('ML-DSA-65 with RSA 3072 PSS (high compute)');
        for (const family of ['Classical', 'PostQuantum'] as const) {
            expect(algorithmOptionLabel('SLH-DSA-SHAKE-192S', family)).toBe('SLH-DSA-SHAKE-192S (high compute)');
            expect(algorithmOptionLabel('SLH-DSA-SHAKE-192F', family)).toBe('SLH-DSA-SHAKE-192F');
        }
        expect(keyChoiceHints({ algorithm: 'SLH-DSA-SHA2-256S', keySize: null })).toEqual([{ tone: 'warn', text: SLH_DSA_HIGH_COMPUTE_NOTICE }]);
        expect(keyChoiceHints({ algorithm: 'SLH-DSA-SHA2-128F', keySize: null })).toEqual([]);
        expect(keyChoiceHints({ algorithm: 'ML-DSA-65', keySize: null })).toEqual([]);
    });

    it('is wired to the server\'s preference and default in the form', () => {
        const source = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/components/CertificateRequestForm.tsx'), 'utf8');
        expect(source).toContain('settleKeyChoice(data.options, current, data.preferred)');
        expect(source).toContain('offeredAlgorithms(offeredKeys, defaultKeyFamilyOf(keyOptions.defaultKeyFamily))');
        expect(source).toContain('algorithmOptionLabel(a, defaultKeyFamilyOf(keyOptions.defaultKeyFamily))');
    });
});
