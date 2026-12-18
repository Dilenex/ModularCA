import { describe, expect, it } from 'vitest';
import {
    ALL_ALGORITHMS, ALL_SIGNATURES, ALL_SIZES, KEY_FAMILIES, PRESETS, UNRESTRICTED_ALGORITHMS,
    type KeyPolicyLists, type KeyPolicyState,
    applyPreset, blockingProblems, fromEditorState, parentAllows, problems, removeExtra, setAlgorithms, setFamily,
    setMode, setSignature, setSize, toEditorState, describePolicy,
    COMPOSITE_PROFILE_WARNING, familyById, familyNote, highComputeNotice, signaturesFor, sizesFor, storedValueLabel, variantLabel,
} from '@adminui/pages/profiles/keyPolicy';
import { emptyForm, formFromProfile, formToUpdateBody, validate, KEY_POLICY_REASON } from '@adminui/pages/profiles/certProfile';

/**
 * The "Keys and signatures" editor replaces three independent toggle lists. These pin that every
 * list the server can hold comes back out unchanged (or with only dead entries dropped), that the
 * presets are coherent, and that each coherence rule fires.
 */

const lists = (algorithms: string[], sizes: string[], signatures: string[]): KeyPolicyLists => ({ algorithms, sizes, signatures });
const roundTrip = (l: KeyPolicyLists) => fromEditorState(toEditorState(l));
const codes = (s: KeyPolicyState, parent?: KeyPolicyLists) => problems(s, { parent }).map((p) => p.code);

// BootstrapProfileSeeder.SeedInfrastructureCertProfiles, BootstrapModularCA, BootstrapService and
// SetupController's defaults all store exactly these.
// The six SLH-DSA SHA2 sets, spelled out here so this pins the shared list, not itself.
const SLH = ['SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-128S', 'SLH-DSA-SHA2-192F', 'SLH-DSA-SHA2-192S', 'SLH-DSA-SHA2-256F', 'SLH-DSA-SHA2-256S'];
// The six Composite ML-DSA algorithms a CA's own profiles are seeded with from 0.4.7, spelled out for the same reason.
const COMPOSITE = [
    'MLDSA65-ECDSA-P256-SHA512', 'MLDSA65-ECDSA-P384-SHA512', 'MLDSA87-ECDSA-P384-SHA512',
    'MLDSA65-Ed25519-SHA512', 'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512',
];
// The six SLH-DSA SHAKE sets, seeded beside the SHA2 sets from 0.4.7.
const SHAKE = ['SLH-DSA-SHAKE-128F', 'SLH-DSA-SHAKE-128S', 'SLH-DSA-SHAKE-192F', 'SLH-DSA-SHAKE-192S', 'SLH-DSA-SHAKE-256F', 'SLH-DSA-SHAKE-256S'];
// What a CA profile made by 0.4.6 was seeded with: no SHAKE set and no composite.
const SEED_046_ALGORITHMS = ['RSA', 'ECDSA', 'Ed25519', 'Ed448', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...SLH];
const SEED_ALGORITHMS = [...SEED_046_ALGORITHMS, ...SHAKE, ...COMPOSITE];
// What an end-entity profile is seeded with: one SLH-DSA set and no composite. Also what every profile made before 0.4.6 holds.
const OLD_SEED_ALGORITHMS = ['RSA', 'ECDSA', 'Ed25519', 'Ed448', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128F'];
const SEED_SIZES = ['2048', '3072', '4096', '7680', '8192', 'P-256', 'P-384', 'P-521'];
const SEED_046_SIGNATURES = [
    'SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA', 'SHA256withRSAandMGF1', 'SHA384withRSAandMGF1', 'SHA512withRSAandMGF1',
    'SHA256withECDSA', 'SHA384withECDSA', 'SHA512withECDSA', 'Ed25519', 'Ed448', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', ...SLH,
];
const SEED_SIGNATURES = [...SEED_046_SIGNATURES, ...SHAKE, ...COMPOSITE];
const OLD_SEED_SIGNATURES = SEED_046_SIGNATURES.filter((g) => !g.startsWith('SLH-DSA') || g === 'SLH-DSA-SHA2-128F');

describe('key policy catalog', () => {
    it('matches the server seed lists name for name and in order', () => {
        // ML-KEM is offered after the seeded algorithms and seeded nowhere (MlKem.Names on the server).
        expect(ALL_ALGORITHMS).toEqual([...SEED_ALGORITHMS, 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024']);
        expect(UNRESTRICTED_ALGORITHMS).toEqual(SEED_ALGORITHMS);
        expect(ALL_SIZES).toEqual(SEED_SIZES);
        expect(ALL_SIGNATURES).toEqual(SEED_SIGNATURES);
    });

    it('offers exactly the signatures of its families', () => {
        expect(KEY_FAMILIES.flatMap((f) => f.signatures)).toEqual([...ALL_SIGNATURES]);
    });

    it('gives sizes only to the families the server checks them for', () => {
        expect(KEY_FAMILIES.filter((f) => f.sizes.length > 0).map((f) => f.id)).toEqual(['RSA', 'ECDSA']);
    });
});

describe('key policy: round trips', () => {
    const fixtures: [string, KeyPolicyLists][] = [
        ['all three empty (Any)', lists([], [], [])],
        ['the seeded full lists', lists(SEED_ALGORITHMS, SEED_SIZES, SEED_SIGNATURES)],
        ['the lists a profile made before 0.4.6 was seeded with', lists(OLD_SEED_ALGORITHMS, SEED_SIZES, OLD_SEED_SIGNATURES)],
        ['the lists a CA profile made by 0.4.6 was seeded with, before any composite', lists(SEED_046_ALGORITHMS, SEED_SIZES, SEED_046_SIGNATURES)],
        ['a composite the editor offers beside classical keys', lists(['ECDSA', 'MLDSA65-ECDSA-P384-SHA512'], ['P-384'], ['SHA384withECDSA', 'MLDSA65-ECDSA-P384-SHA512'])],
        ['a composite the editor does not offer', lists(['ECDSA', 'MLDSA87-Ed448-SHAKE256'], ['P-384'], ['SHA384withECDSA', 'MLDSA87-Ed448-SHAKE256'])],
        ['CaCreationService signing AllowedAlgorithms as a cert ceiling', lists(SEED_ALGORITHMS, [], [])],
        ['restricted algorithms with unrestricted sizes and signatures', lists(['RSA', 'ECDSA'], [], [])],
        ['a mixed RSA and ECDSA size list', lists(['RSA', 'ECDSA'], ['2048', 'P-256'], ['SHA256withRSA', 'SHA256withRSAandMGF1', 'SHA256withECDSA'])],
        ['lists in click order, not catalog order', lists(['ECDSA', 'RSA'], ['P-384', '3072'], ['SHA384withECDSA', 'SHA256withRSAandMGF1'])],
        ['unrestricted algorithms with restricted sizes', lists([], ['2048', '3072'], [])],
        ['unrestricted algorithms with restricted signatures', lists([], [], ['SHA256withECDSA', 'Ed25519'])],
        ['EdDSA and PQC only, sizes ignored', lists(['Ed25519', 'ML-DSA-65'], [], ['Ed25519', 'ML-DSA-65'])],
        ['values this catalog does not know', lists(['RSA', 'DSA'], ['1024', '2048'], ['SHA1withRSA', 'SHA256withRSA'])],
        ['lower-case spellings', lists(['rsa'], ['2048'], ['sha256withrsa'])],
    ];
    for (const [name, l] of fixtures) {
        it(`returns ${name} unchanged`, () => {
            expect(roundTrip(l)).toEqual(l);
        });
    }

    it('reads all three empty as Any and anything else as Only these', () => {
        expect(toEditorState(lists([], [], [])).mode).toBe('any');
        expect(toEditorState(lists([], ['2048'], [])).mode).toBe('only');
    });

    it('ticks every family for an empty algorithm list and every option for an empty dimension', () => {
        const s = toEditorState(lists([], [], ['SHA256withRSA']));
        expect(s.algorithms).toEqual(SEED_ALGORITHMS);
        expect(s.sizes).toEqual(SEED_SIZES);
        expect(s.signatures).toEqual(['SHA256withRSA']);
    });

    it('drops sizes and signatures of unticked families, and says so', () => {
        const s = toEditorState(lists(['RSA'], ['2048', 'P-256'], ['SHA256withRSA', 'SHA256withECDSA']));
        expect(fromEditorState(s)).toEqual(lists(['RSA'], ['2048'], ['SHA256withRSA']));
        const dropped = problems(s).find((p) => p.code === 'dropped');
        expect(dropped?.message).toContain('P-256');
        expect(dropped?.message).toContain('SHA256withECDSA');
        expect(dropped?.blocking).toBe(false);
        expect(dropped?.tone).toBe('info');
    });

    it('drops signatures when no ticked family can carry them', () => {
        const s = toEditorState(lists(['Ed25519'], ['4096'], ['Ed25519', 'SHA512withRSA']));
        expect(fromEditorState(s)).toEqual(lists(['Ed25519'], [], ['Ed25519']));
    });

    it('is stable once the dead entries are gone', () => {
        const once = roundTrip(lists(['RSA'], ['2048', 'P-256'], ['SHA256withRSA', 'SHA256withECDSA']));
        expect(roundTrip(once)).toEqual(once);
        expect(codes(toEditorState(once))).not.toContain('dropped');
    });

    it('keeps the cert profile body byte-compatible for a seeded profile', () => {
        const stored = {
            name: 'TSA Certificate Profile',
            allowedKeyAlgorithms: JSON.stringify(SEED_ALGORITHMS),
            allowedKeySizes: JSON.stringify(SEED_SIZES),
            allowedSignatureAlgorithms: JSON.stringify(SEED_SIGNATURES),
        };
        const body = formToUpdateBody(formFromProfile(stored));
        expect(body.allowedKeyAlgorithms).toBe(stored.allowedKeyAlgorithms);
        expect(body.allowedKeySizes).toBe(stored.allowedKeySizes);
        expect(body.allowedSignatureAlgorithms).toBe(stored.allowedSignatureAlgorithms);
    });
});

describe('key policy: edits', () => {
    it('ticking one family from Any restricts only the algorithm list', () => {
        let s = setMode(toEditorState({}), 'only');
        s = setFamily(s, 'RSA', true);
        expect(fromEditorState(s)).toEqual(lists(['RSA'], [], []));
    });

    it('unticking one size emits the explicit union of the ticked families', () => {
        let s = toEditorState(lists(['RSA', 'ECDSA'], [], []));
        s = setSize(s, 'P-521', false);
        expect(fromEditorState(s).sizes).toEqual(['2048', '3072', '4096', '7680', '8192', 'P-256', 'P-384']);
        s = setSize(s, 'P-521', true);
        expect(fromEditorState(s).sizes).toEqual([]);
    });

    it('never widens an explicit list to empty', () => {
        const s = toEditorState(lists(['RSA'], ['2048', '3072', '4096', '7680', '8192'], []));
        expect(fromEditorState(s).sizes).toEqual(['2048', '3072', '4096', '7680', '8192']);
    });

    it('unticking a family removes its sizes and signatures; ticking it again restores them all', () => {
        let s = toEditorState(lists(['RSA', 'ECDSA'], ['2048', 'P-256'], ['SHA256withRSA', 'SHA256withECDSA']));
        s = setFamily(s, 'ECDSA', false);
        expect(fromEditorState(s)).toEqual(lists(['RSA'], ['2048'], ['SHA256withRSA']));
        s = setFamily(s, 'ECDSA', true);
        expect(fromEditorState(s)).toEqual(lists(['RSA', 'ECDSA'], ['2048', 'P-256', 'P-384', 'P-521'],
            ['SHA256withRSA', 'SHA256withECDSA', 'SHA384withECDSA', 'SHA512withECDSA']));
    });

    it('ticks a fixed-signature variant together with its signature', () => {
        let s = toEditorState(lists(['RSA'], [], ['SHA256withRSAandMGF1']));
        s = setAlgorithms(s, ['Ed448'], true);
        expect(fromEditorState(s)).toEqual(lists(['RSA', 'Ed448'], [], ['SHA256withRSAandMGF1', 'Ed448']));
    });

    it('Any saves empty lists but remembers the ticks for Only these', () => {
        const restricted = toEditorState(lists(['RSA'], ['4096'], []));
        const any = setMode(restricted, 'any');
        expect(fromEditorState(any)).toEqual(lists([], [], []));
        expect(fromEditorState(setMode(any, 'only'))).toEqual(lists(['RSA'], ['4096'], []));
    });

    it('removes an unknown stored value on request', () => {
        const s = removeExtra(toEditorState(lists(['RSA', 'DSA'], [], [])), 'algorithms', 'DSA');
        expect(fromEditorState(s).algorithms).toEqual(['RSA']);
    });

    it('edits signatures without disturbing sizes', () => {
        const s = setSignature(toEditorState(lists(['RSA'], ['3072'], [])), 'SHA256withRSA', false);
        expect(fromEditorState(s)).toEqual(lists(['RSA'], ['3072'], ['SHA384withRSA', 'SHA512withRSA', 'SHA256withRSAandMGF1', 'SHA384withRSAandMGF1', 'SHA512withRSAandMGF1']));
    });
});

describe('key policy: presets', () => {
    for (const preset of PRESETS) {
        it(`${preset.label} names only catalog values and is coherent`, () => {
            for (const a of preset.lists.algorithms) expect(ALL_ALGORITHMS).toContain(a);
            for (const v of preset.lists.sizes) expect(ALL_SIZES).toContain(v);
            for (const g of preset.lists.signatures) expect(ALL_SIGNATURES).toContain(g);
            const s = applyPreset(setMode(toEditorState({}), 'only'), preset);
            expect(fromEditorState(s)).toEqual(preset.lists);
            expect(problems(s)).toEqual([]);
            expect(roundTrip(preset.lists)).toEqual(preset.lists);
        });
    }

    it('Modern, Broad compatibility and Post-quantum pilot hold what the owner asked for', () => {
        const [modern, broad, pq] = PRESETS;
        expect(modern.lists).toEqual(lists(
            ['RSA', 'ECDSA', 'Ed25519'], ['3072', '4096', 'P-256', 'P-384'],
            ['SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA', 'SHA256withRSAandMGF1', 'SHA384withRSAandMGF1', 'SHA512withRSAandMGF1', 'SHA256withECDSA', 'SHA384withECDSA', 'Ed25519'],
        ));
        expect(broad.lists.algorithms).toEqual(['RSA', 'ECDSA', 'Ed25519', 'Ed448']);
        expect(broad.lists.sizes).toEqual(['2048', '3072', '4096', 'P-256', 'P-384', 'P-521']);
        expect(broad.lists.signatures).toEqual(expect.arrayContaining(['SHA512withECDSA', 'Ed448']));
        expect(pq.lists.algorithms).toEqual(['RSA', 'ECDSA', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128F']);
        expect(pq.lists.signatures).toEqual(expect.arrayContaining(['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87', 'SLH-DSA-SHA2-128F']));
    });

    it('keeps a preset inside the parent ceiling', () => {
        const parent = lists(['RSA', 'ECDSA'], ['3072', 'P-256'], []);
        const s = applyPreset(setMode(toEditorState({}), 'only'), PRESETS[0], parent);
        expect(fromEditorState(s).algorithms).toEqual(['RSA', 'ECDSA']);
        expect(fromEditorState(s).sizes).toEqual(['3072', 'P-256']);
    });
});

describe('key policy: problems', () => {
    it('blocks Only these with nothing ticked', () => {
        const s = setMode(toEditorState({}), 'only');
        expect(codes(s)).toEqual(['nothing-ticked']);
        expect(blockingProblems(s)).toHaveLength(1);
        expect(fromEditorState(s)).toEqual(lists([], [], []));
    });

    it('warns about a ticked family with no size when other sizes remain', () => {
        const s = toEditorState(lists(['RSA', 'ECDSA'], ['2048'], []));
        const p = problems(s).find((x) => x.code === 'family-no-size');
        expect(p).toMatchObject({ family: 'ECDSA', tone: 'warn', blocking: false });
    });

    it('blocks a ticked family with no size when that would save as any size', () => {
        let s = toEditorState(lists(['RSA'], ['2048'], []));
        s = setSize(s, '2048', false);
        expect(fromEditorState(s).sizes).toEqual([]);
        expect(problems(s).find((x) => x.code === 'family-no-size')).toMatchObject({ tone: 'crit', blocking: true });
    });

    it('warns about a ticked family that would accept no signature', () => {
        const s = toEditorState(lists(['RSA', 'ECDSA'], [], ['SHA256withRSAandMGF1']));
        expect(problems(s).find((x) => x.code === 'family-no-signature')).toMatchObject({ family: 'ECDSA', tone: 'warn', blocking: false });
    });

    it('blocks when no ticked family keeps a signature', () => {
        let s = toEditorState(lists(['ECDSA'], [], ['SHA256withECDSA']));
        s = setSignature(s, 'SHA256withECDSA', false);
        expect(problems(s).find((x) => x.code === 'family-no-signature')).toMatchObject({ tone: 'crit', blocking: true });
    });

    it('names a fixed-signature variant whose signature is missing', () => {
        const s = toEditorState(lists(['Ed25519', 'Ed448'], [], ['Ed25519']));
        expect(problems(s).find((x) => x.code === 'family-no-signature')?.message).toContain('Ed448');
    });

    it('warns when RSA lacks the server-default SHA-256 PSS signature', () => {
        const s = toEditorState(lists(['RSA'], [], ['SHA256withRSA']));
        expect(problems(s).find((x) => x.code === 'server-signature')).toMatchObject({ family: 'RSA', tone: 'warn' });
    });

    it('warns when a ticked curve lacks the hash the server pairs with it', () => {
        const s = toEditorState(lists(['ECDSA'], ['P-256', 'P-384'], ['SHA256withECDSA']));
        expect(problems(s).find((x) => x.code === 'server-signature')?.message).toContain('P-384');
    });

    it('reports unknown stored values as kept', () => {
        const s = toEditorState(lists(['RSA', 'DSA'], [], []));
        expect(problems(s).find((x) => x.code === 'extras')).toMatchObject({ tone: 'info', blocking: false });
    });

    it('flags explicit values the parent does not allow', () => {
        const s = toEditorState(lists(['RSA', 'ECDSA'], [], []));
        expect(codes(s, lists(['RSA'], [], []))).toContain('parent-disallowed');
        expect(codes(s, lists([], [], []))).not.toContain('parent-disallowed');
    });

    it('reports nothing for Any', () => {
        expect(problems(toEditorState({}))).toEqual([]);
    });

    it('blocks the cert profile form on a blocking problem only', () => {
        const named = { ...emptyForm(), name: 'P' };
        expect(validate({ ...named, keyPolicy: setMode(named.keyPolicy, 'only') }, 'create')).toEqual([KEY_POLICY_REASON]);
        expect(validate({ ...named, keyPolicy: toEditorState(lists(['RSA', 'ECDSA'], ['2048'], [])) }, 'edit')).toEqual([]);
    });
});

describe('key policy: parent ceiling', () => {
    it('treats an empty parent list as allowing everything, and compares case-insensitively', () => {
        expect(parentAllows(null, 'algorithms', 'RSA')).toBe(true);
        expect(parentAllows(lists([], [], []), 'sizes', '2048')).toBe(true);
        expect(parentAllows(lists(['rsa'], [], []), 'algorithms', 'RSA')).toBe(true);
        expect(parentAllows(lists(['RSA'], [], []), 'algorithms', 'ECDSA')).toBe(false);
    });

    it('does not tick a family the parent refuses', () => {
        const s = setFamily(setMode(toEditorState({}), 'only'), 'ECDSA', true, lists(['RSA'], [], []));
        expect(s.algorithms).toEqual([]);
    });

    it('keeps an untouched inherited dimension empty, and narrows it to the parent on the first edit', () => {
        const parent = lists([], ['3072', '4096'], []);
        const s = toEditorState(lists(['RSA'], [], []));
        expect(fromEditorState(s).sizes).toEqual([]);
        const edited = setSize(s, '4096', false, parent);
        expect(fromEditorState(edited).sizes).toEqual(['3072']);
    });
});

describe('key policy: read-only description', () => {
    it('lists each family with its own rows and one value per entry', () => {
        const d = describePolicy(lists(['RSA', 'ECDSA', 'Ed25519'], ['3072', '4096', 'P-256', 'P-384'],
            ['SHA256withRSA', 'SHA256withRSAandMGF1', 'SHA384withRSAandMGF1', 'SHA256withECDSA', 'SHA384withECDSA', 'Ed25519']));
        expect(d.families).toEqual([
            { family: 'RSA', postQuantum: false, experimental: false, keyEstablishment: false, variants: [], sizes: { noun: 'Sizes', values: ['3072', '4096'] }, signatures: ['SHA-256 (PSS, PKCS#1)', 'SHA-384 (PSS)'] },
            { family: 'ECDSA', postQuantum: false, experimental: false, keyEstablishment: false, variants: [], sizes: { noun: 'Curves', values: ['P-256', 'P-384'] }, signatures: ['SHA-256', 'SHA-384'] },
            { family: 'EdDSA', postQuantum: false, experimental: false, keyEstablishment: false, variants: ['Ed25519'], sizes: null, signatures: null },
        ]);
    });

    it('says any for a dimension left empty, and names post-quantum variants in full', () => {
        const d = describePolicy(lists(['RSA', 'ML-DSA-65'], [], []));
        expect(d.families[0].sizes).toEqual({ noun: 'Sizes', values: 'any' });
        expect(d.families[0].signatures).toBe('any');
        expect(d.families[1]).toMatchObject({ family: 'ML-DSA', postQuantum: true, variants: ['ML-DSA-65'], sizes: null, signatures: null });
    });

    it('lists families only for a signing profile', () => {
        const d = describePolicy({ algorithms: ['RSA', 'Ed448'] }, 'algorithms');
        expect(d.families.map((f) => [f.family, f.variants, f.sizes, f.signatures])).toEqual([['RSA', [], null, null], ['EdDSA', ['Ed448'], null, null]]);
        expect(describePolicy({ algorithms: [] }, 'algorithms').any).toBe(true);
    });
});

/**
 * Composite ML-DSA (RFC 10073) as a key family: the six a CA is offered, each one algorithm with
 * no size that signs under its own name. A stored composite outside the six is kept and shown.
 */
describe('key policy: Composite ML-DSA', () => {
    const OTHER = 'MLDSA87-Ed448-SHAKE256';
    const fam = familyById('Composite ML-DSA');

    it('is a family of the six, with a fixed signature, no sizes, post-quantum and experimental', () => {
        expect([...fam.algorithms]).toEqual(COMPOSITE);
        expect([...fam.signatures]).toEqual(COMPOSITE);
        expect(fam).toMatchObject({ label: 'Composite ML-DSA', fixedSignature: true, sizes: [], postQuantum: true, experimental: true });
        expect(KEY_FAMILIES.filter((f) => f.experimental).map((f) => f.id)).toEqual(['Composite ML-DSA']);
        expect(familyNote(fam)).toBe('post-quantum, experimental');
        expect(familyNote(familyById('ML-DSA'))).toBe('post-quantum');
        expect(familyNote(familyById('RSA'))).toBe('');
    });

    it('labels each algorithm by what it is made of', () => {
        expect(COMPOSITE.map((a) => variantLabel(fam, a))).toEqual([
            'ML-DSA-65 with ECDSA P-256', 'ML-DSA-65 with ECDSA P-384', 'ML-DSA-87 with ECDSA P-384',
            'ML-DSA-65 with Ed25519', 'ML-DSA-65 with RSA 3072 PSS (high compute)', 'ML-DSA-65 with RSA 4096 PSS (high compute)',
        ]);
    });

    it('signs with its own name and is checked against no size', () => {
        for (const a of COMPOSITE) {
            expect(signaturesFor(a)).toEqual([a]);
            expect(sizesFor(a)).toEqual([]);
        }
    });

    it('ticks the six with their signatures and asks for no size', () => {
        let s = toEditorState(lists(['ECDSA'], ['P-384'], ['SHA384withECDSA']));
        s = setFamily(s, 'Composite ML-DSA', true);
        expect(fromEditorState(s)).toEqual(lists(['ECDSA', ...COMPOSITE], ['P-384'], ['SHA384withECDSA', ...COMPOSITE]));
        expect(blockingProblems(s)).toEqual([]);
        expect(codes(s)).toEqual([]);
        s = setAlgorithms(s, ['MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512'], false);
        expect(fromEditorState(s).algorithms).toEqual(['ECDSA', ...COMPOSITE.slice(0, 4)]);
        expect(fromEditorState(s).signatures).toEqual(['SHA384withECDSA', ...COMPOSITE.slice(0, 4)]);
    });

    it('reads a stored name in any letter case as the algorithm it is', () => {
        const s = toEditorState(lists(['mldsa65-ecdsa-p384-sha512'], [], ['MLDSA65-ECDSA-P384-SHA512']));
        expect(s.algorithms).toEqual(['MLDSA65-ECDSA-P384-SHA512']);
        expect(s.extras.algorithms).toEqual([]);
        expect(fromEditorState(s).algorithms).toEqual(['mldsa65-ecdsa-p384-sha512']);
    });

    it('keeps a stored composite it does not offer through an edit, and names it once with what it is made of', () => {
        const stored = lists(['ECDSA', OTHER], ['P-256'], ['SHA256withECDSA', OTHER]);
        let s = toEditorState(stored);
        expect(s.extras.algorithms).toEqual([OTHER]);
        expect(s.extras.signatures).toEqual([OTHER]);

        const kept = problems(s).filter((p) => p.code === 'extras');
        expect(kept).toHaveLength(1);
        expect(kept[0].blocking).toBe(false);
        expect(kept[0].message).toBe('Also stored, and kept as is because this editor does not offer it: MLDSA87-Ed448-SHAKE256 (ML-DSA-87 with Ed448).');

        // Edits around it: another family ticked, a curve added, the composite family ticked and unticked.
        s = setFamily(s, 'RSA', true);
        s = setSize(s, 'P-384', true);
        s = setSignature(s, 'SHA384withECDSA', true);
        s = setFamily(s, 'Composite ML-DSA', true);
        s = setFamily(s, 'Composite ML-DSA', false);
        s = setFamily(s, 'RSA', false);
        const saved = fromEditorState(s);
        expect(saved.algorithms).toEqual(['ECDSA', OTHER]);
        expect(saved.sizes).toEqual(['P-256', 'P-384']);
        expect(saved.signatures).toEqual(['SHA256withECDSA', OTHER, 'SHA384withECDSA']);
        expect(blockingProblems(s)).toEqual([]);
    });

    it('keeps it for a signing profile, which has an algorithm list alone', () => {
        const s = toEditorState({ algorithms: ['RSA', OTHER] });
        expect(fromEditorState(setFamily(s, 'ECDSA', true)).algorithms).toEqual(['RSA', OTHER, 'ECDSA']);
        expect(problems(s, { scope: 'algorithms' }).find((p) => p.code === 'extras')?.message).toContain('MLDSA87-Ed448-SHAKE256 (ML-DSA-87 with Ed448)');
    });

    it('shows a stored composite it does not offer under the family in the read-only view, and not as an unknown value', () => {
        const d = describePolicy(lists(['ECDSA', 'MLDSA65-ECDSA-P384-SHA512', OTHER, 'DSA'], ['P-256'], ['SHA256withECDSA', 'MLDSA65-ECDSA-P384-SHA512', OTHER]));
        expect(d.families.map((f) => f.family)).toEqual(['ECDSA', 'Composite ML-DSA']);
        expect(d.families[1]).toEqual({
            family: 'Composite ML-DSA', postQuantum: true, experimental: true, keyEstablishment: false,
            variants: ['ML-DSA-65 with ECDSA P-384', 'ML-DSA-87 with Ed448'], sizes: null, signatures: null,
        });
        expect(d.extras).toEqual(['DSA']);

        const only = describePolicy({ algorithms: [OTHER] }, 'algorithms');
        expect(only.families).toEqual([{ family: 'Composite ML-DSA', postQuantum: true, experimental: true, keyEstablishment: false, variants: ['ML-DSA-87 with Ed448'], sizes: null, signatures: null }]);
        expect(only.extras).toEqual([]);
    });

    it('labels a stored composite signature with no key beside it', () => {
        expect(storedValueLabel(OTHER)).toBe('MLDSA87-Ed448-SHAKE256 (ML-DSA-87 with Ed448)');
        expect(storedValueLabel('DSA')).toBe('DSA');
        expect(describePolicy(lists(['ECDSA'], [], ['SHA256withECDSA', OTHER])).extras).toEqual(['MLDSA87-Ed448-SHAKE256 (ML-DSA-87 with Ed448)']);
    });

    it('is in no preset', () => {
        for (const preset of PRESETS) {
            expect(preset.lists.algorithms.filter((a) => COMPOSITE.includes(a) || a.startsWith('MLDSA'))).toEqual([]);
            expect(preset.lists.signatures.filter((a) => a.startsWith('MLDSA'))).toEqual([]);
        }
    });

    it('shows the amber notice while one with an RSA half is ticked, and the SLH-DSA one first when both apply', () => {
        expect(highComputeNotice(['MLDSA65-ECDSA-P384-SHA512', 'MLDSA65-Ed25519-SHA512'])).toBeNull();
        expect(highComputeNotice(['MLDSA65-RSA3072-PSS-SHA512'])).toContain('A composite with an RSA half is high compute');
        expect(highComputeNotice(['SLH-DSA-SHA2-128S', 'MLDSA65-RSA3072-PSS-SHA512'])).toContain('SLH-DSA');
    });

    it('keeps its warning within the length a console notice may have', () => {
        const words = COMPOSITE_PROFILE_WARNING.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(COMPOSITE_PROFILE_WARNING).toContain('experimental');
    });

    it('drops the composite signatures a seeded end-entity profile carries without a composite key, as it does the SLH-DSA ones', () => {
        const s = toEditorState(lists(OLD_SEED_ALGORITHMS, SEED_SIZES, SEED_SIGNATURES));
        expect(s.dropped.signatures).toEqual([...SLH.filter((g) => g !== 'SLH-DSA-SHA2-128F'), ...SHAKE, ...COMPOSITE]);
        expect(fromEditorState(s).signatures).toEqual(OLD_SEED_SIGNATURES);
        // One gray line that says why they do nothing, naming three and counting the rest.
        const line = problems(s).find((p) => p.code === 'dropped');
        expect(line?.tone).toBe('info');
        expect(line?.message).toContain('for keys not ticked here');
        expect(line?.message).toMatch(/and \d+ more\.$/);
        expect(line?.message).not.toContain('family is not ticked');
        // Ticking a composite afterwards puts its signature back.
        expect(fromEditorState(setAlgorithms(s, ['MLDSA65-ECDSA-P384-SHA512'], true)).signatures).toEqual([...OLD_SEED_SIGNATURES, 'MLDSA65-ECDSA-P384-SHA512']);
    });
});
