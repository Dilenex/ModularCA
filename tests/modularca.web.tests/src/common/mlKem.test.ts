import { describe, expect, it } from 'vitest';
import type { ServerKeyOption } from '@shared/generated';
import { ML_KEM_ALGORITHMS, ML_KEM_FAMILY, ML_KEM_PURPOSE, ML_KEM_SUBJECT_KEY_HINT, isMlKem, mlKemVariant } from '@shared/mlKem';
import { familyOptionLabel, isPostQuantumAlgorithm, orderByFamily } from '@shared/keyFamily';
import {
    choiceSignsNoRequest, chooseAlgorithm, keyChoiceHints, keyLabel, requestKeySize, settleKeyChoice,
} from '@adminui/pages/keyOptions';
import {
    KEY_FAMILIES, UNRESTRICTED_ALGORITHMS, blockingProblems, describePolicy, familyById, familyNote, fromEditorState, problems,
    setFamily, signaturesFor, sizesFor, toEditorState,
} from '@adminui/pages/profiles/keyPolicy';

/**
 * ML-KEM in the console: one list of the three sets (MlKemConsoleListTests holds it to the
 * server's MlKem.Names), a profile editor family with no signature and no size that an empty list
 * does not stand for, and a request form that never picks an ML-KEM key on its own.
 */

const option = (algorithm: string, keySize: string | null = null, signatureAlgorithm = ''): ServerKeyOption =>
    ({ algorithm, keySize, signatureAlgorithm });

describe('the shared ML-KEM list', () => {
    it('is the three sets of FIPS 203, as the server spells them', () => {
        expect([...ML_KEM_ALGORITHMS]).toEqual(['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']);
        expect(ML_KEM_FAMILY).toBe('ML-KEM');
        expect(ML_KEM_ALGORITHMS.map(mlKemVariant)).toEqual(['512', '768', '1024']);
    });

    it('knows a set in any case, and nothing else', () => {
        expect(isMlKem('ml-kem-768')).toBe(true);
        expect(isMlKem(' ML-KEM-1024 ')).toBe(true);
        expect(isMlKem('ML-KEM')).toBe(false);
        expect(isMlKem('ML-DSA-65')).toBe(false);
        expect(isMlKem(null)).toBe(false);
    });

    it('counts as post-quantum, so the post-quantum default never labels it classical', () => {
        expect(ML_KEM_ALGORITHMS.every(isPostQuantumAlgorithm)).toBe(true);
        expect(isPostQuantumAlgorithm('ML-KEM')).toBe(true);
        expect(familyOptionLabel('ML-KEM-768', 'ML-KEM-768', 'PostQuantum')).toBe('ML-KEM-768');
        expect(orderByFamily(['RSA', 'ML-KEM-768', 'ML-DSA-65'], (a) => a, 'PostQuantum')).toEqual(['ML-KEM-768', 'ML-DSA-65', 'RSA']);
    });

    it('says what the key is for in one line each', () => {
        expect(ML_KEM_PURPOSE).toBe('For encryption certificates only. An ML-KEM key cannot sign, so it cannot be used for TLS, sign-in or signing.');
        expect(ML_KEM_PURPOSE.split(/\s+/)).toHaveLength(19);
        expect(ML_KEM_SUBJECT_KEY_HINT.split(/\s+/).length).toBeLessThanOrEqual(30);
    });
});

describe('the request form and an ML-KEM key', () => {
    const mixed = [option('RSA', '3072', 'SHA256withRSAandMGF1'), option('ML-DSA-65', null, 'ML-DSA-65'), option('ML-KEM-768')];
    const kemOnly = [option('ML-KEM-512'), option('ML-KEM-768'), option('ML-KEM-1024')];

    it('never pre-selects an ML-KEM key', () => {
        expect(settleKeyChoice(kemOnly, null, null)).toBeNull();
        // The server never names one as preferred; if it did, it is not taken.
        expect(settleKeyChoice(kemOnly, null, { algorithm: 'ML-KEM-768' })).toBeNull();
        expect(settleKeyChoice([option('ML-KEM-768'), ...mixed.slice(0, 2)], null, null)).toEqual({ algorithm: 'RSA', keySize: '3072' });
    });

    it('keeps an ML-KEM key the requester chose', () => {
        const chosen = chooseAlgorithm(kemOnly, 'ML-KEM-1024');
        expect(chosen).toEqual({ algorithm: 'ML-KEM-1024', keySize: null });
        expect(settleKeyChoice(kemOnly, chosen, null)).toEqual(chosen);
        expect(requestKeySize(chosen!)).toBe('ML-KEM-1024');
        expect(keyLabel(kemOnly[0])).toBe('ML-KEM-512');
    });

    it('says no CSR is made and what the key is for, and nothing of a signature', () => {
        expect(choiceSignsNoRequest({ algorithm: 'ML-KEM-768', keySize: null })).toBe(true);
        expect(choiceSignsNoRequest({ algorithm: 'ML-DSA-65', keySize: null })).toBe(false);
        expect(choiceSignsNoRequest(null)).toBe(false);
        expect(keyChoiceHints({ algorithm: 'ML-KEM-768', keySize: null })).toEqual([{ tone: 'muted', text: ML_KEM_SUBJECT_KEY_HINT }]);
    });
});

describe('the profile editor and ML-KEM', () => {
    it('has an ML-KEM family: post-quantum, encryption only, no signature and no size', () => {
        const fam = familyById('ML-KEM');
        expect(fam.algorithms).toEqual([...ML_KEM_ALGORITHMS]);
        expect(fam.signatures).toEqual([]);
        expect(fam.sizes).toEqual([]);
        expect(fam.keyEstablishment).toBe(true);
        expect(familyNote(fam)).toBe('post-quantum, encryption only');
        expect(KEY_FAMILIES.at(-1)!.id).toBe('ML-KEM');
        for (const a of ML_KEM_ALGORITHMS) {
            expect(signaturesFor(a)).toEqual([]);
            expect(sizesFor(a)).toEqual([]);
        }
    });

    it('does not read an empty list as allowing ML-KEM, as the server does not', () => {
        expect(UNRESTRICTED_ALGORITHMS.some(isMlKem)).toBe(false);
        const s = toEditorState({ algorithms: [], sizes: ['2048'], signatures: [] });
        expect(s.algorithms.some(isMlKem)).toBe(false);
        expect(fromEditorState(s).algorithms).toEqual([]);
        // Ticking ML-KEM there makes the list explicit, so it is saved by name.
        const ticked = fromEditorState(setFamily(s, 'ML-KEM', true));
        expect(ticked.algorithms).toEqual([...UNRESTRICTED_ALGORITHMS, ...ML_KEM_ALGORITHMS]);
    });

    it('ticks the family by name with no signature to add and no problem to report', () => {
        let s = toEditorState({ algorithms: ['ECDSA'], sizes: ['P-256'], signatures: ['SHA256withECDSA'] });
        s = setFamily(s, 'ML-KEM', true);
        expect(fromEditorState(s)).toEqual({ algorithms: ['ECDSA', ...ML_KEM_ALGORITHMS], sizes: ['P-256'], signatures: ['SHA256withECDSA'] });
        expect(problems(s)).toEqual([]);
        expect(blockingProblems(s)).toEqual([]);
        // A profile of ML-KEM alone: nothing to sign with, and nothing wrong.
        const alone = toEditorState({ algorithms: ['ML-KEM-768'], sizes: [], signatures: [] });
        expect(alone.algorithms).toEqual(['ML-KEM-768']);
        expect(problems(alone)).toEqual([]);
        expect(fromEditorState(alone)).toEqual({ algorithms: ['ML-KEM-768'], sizes: [], signatures: [] });
    });

    it('describes the family in the read-only view by its sets, with no size or signature row', () => {
        const d = describePolicy({ algorithms: ['RSA', 'ML-KEM-768'], sizes: ['3072'], signatures: ['SHA256withRSAandMGF1'] });
        expect(d.families.at(-1)).toEqual({
            family: 'ML-KEM', postQuantum: true, experimental: false, keyEstablishment: true,
            variants: ['ML-KEM-768'], sizes: null, signatures: null,
        });
        expect(d.extras).toEqual([]);
        expect(describePolicy({ algorithms: ['ML-KEM-512'] }, 'algorithms').families.map((f) => f.family)).toEqual(['ML-KEM']);
    });
});
