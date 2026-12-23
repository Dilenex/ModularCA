import { describe, expect, it } from 'vitest';
import type { PqcOnlyImpact, PqcOnlyState } from '@shared/generated';
import {
    PQC_ONLY_CANNOT_ADD, PQC_ONLY_HELD, PQC_ONLY_N1, PQC_ONLY_N10, PQC_ONLY_N11, PQC_ONLY_N15, PQC_ONLY_N8, PQC_ONLY_NEW_PROFILE_NEEDS_KEYS,
    PQC_ONLY_PREVIEW_CHANGED, PQC_ONLY_Q1, PQC_ONLY_R1, PQC_ONLY_REASON_LABELS, PQC_ONLY_SCEP_DISABLED, PQC_ONLY_W12,
    acknowledgedAfterStale, allAcknowledged, certProfileOwner, certProfilePqcView, combineCeilings, isInPqcOnly, keepHeld, missingAcknowledgments, pqcChainVerdict,
    pqcOnlyC4, pqcOnlyCanPreview, pqcOnlyCeiling, pqcOnlyColumnText, pqcOnlyHolds, pqcOnlyN3, pqcOnlySetBy, pqcOnlyN5, pqcOnlyN9, pqcOnlyPath, pqcOnlyPreviewPath, pqcOnlySince,
    pqcOnlyW2, pqcOnlyW6, pqcOnlyW7, pqcOptionState, requestProfileInPqcOnly, signingProfilePqcView, spacesInPqcOnly, stalePreviewOf,
} from '@adminui/pages/pqcOnly';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { applyPreset, fromEditorState, parentAllows, PRESETS, setAlgorithms, toEditorState } from '@adminui/pages/profiles/keyPolicy';
import { algorithmsUnderPqcOnly } from '@adminui/pages/profiles/profileColumns';
import { presetsForPqcOnly } from '@adminui/pages/policyPresets';
import { caKeyAlgorithmGroups, newCaKeyDefault } from '@adminui/pages/caKeyChoice';
import { isBlockingAdvisory, PQC_ONLY_MSAE_ADVISORY } from '@adminui/pages/protocolAdvisories';
import { isPqcOnlyCaKey } from '@shared/pqcOnly';

const words = (text: string): number => text.trim().split(/\s+/).length;

const state = (over: Partial<PqcOnlyState> = {}): PqcOnlyState => ({
    instanceSince: null,
    instanceTurnOffCeremonyId: null,
    spaces: [
        { spaceId: 'a', name: 'Alpha', ownSince: '2026-12-01T12:00:00Z', since: '2026-12-01T12:00:00Z', source: 'space', turnOffCeremonyId: null },
        { spaceId: 'b', name: 'Beta', ownSince: null, since: null, source: null, turnOffCeremonyId: null },
    ],
    canChange: true,
    canTurnOffDirectly: false,
    ...over,
});

const impact = { classicalCaCount: 2, classicalChainCaCount: 1, profileCount: 4, protocolCount: 5 };

describe('the PQC Only texts', () => {
    const texts = [
        PQC_ONLY_N1, pqcOnlyW2(impact, false), pqcOnlyW2(impact, true), pqcOnlyN3('Dec 4, 2026'),
        pqcOnlyC4(false, false), pqcOnlyC4(true, false), pqcOnlyC4(false, true), pqcOnlyC4(true, true),
        pqcOnlyN5(false), pqcOnlyN5(true), pqcOnlyW6('Issuing CA'), pqcOnlyW7(false), pqcOnlyW7(true),
        PQC_ONLY_N8, pqcOnlyN9(['Alpha', 'Beta']), PQC_ONLY_N10, PQC_ONLY_N11, PQC_ONLY_W12, PQC_ONLY_N15, PQC_ONLY_R1, PQC_ONLY_Q1,
    ];

    it('are each 20 to 40 words', () => {
        for (const text of texts) {
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
        }
    });

    it('are the design texts, with their placeholders filled in', () => {
        expect(PQC_ONLY_N1).toBe('PQC Only makes this space issue only post-quantum certificates from post-quantum CAs. Certificates issued before it stay valid. TLS key exchange, ACME account keys and passkeys are outside it.');
        expect(pqcOnlyW2(impact, false)).toBe('Turning on PQC Only stops 3 classical CAs in this space from issuing, leaves 4 profiles with no usable key and makes 5 enabled protocols refuse classical requests. Certificates already issued stay valid until they expire.');
        expect(pqcOnlyW2(impact, true)).toContain('stops 3 classical CAs on this instance from issuing');
        expect(pqcOnlyC4(false, false)).toBe("Turning PQC Only off ends the guarantee for this space: its CAs may then issue classical certificates. The change needs a ceremony, is recorded, and the readiness report restarts the 'since' date when it is turned on again.");
        expect(pqcOnlyC4(true, true)).toBe("Turning PQC Only off ends the guarantee for the instance: CAs outside PQC Only spaces may issue classical certificates. The change applies at once, is recorded, and the readiness report restarts the 'since' date when it is turned on again.");
        expect(pqcOnlyN5(true).startsWith('The instance is PQC Only.')).toBe(true);
        expect(pqcOnlyW6('Root X')).toContain("The parent 'Root X' or a CA above it has a classical key");
        expect(pqcOnlyW7(true).startsWith('This CA sits under a CA with a classical key')).toBe(true);
        expect(pqcOnlyN9(['Alpha'])).toContain('Spaces in PQC Only (Alpha) read this profile');
    });

    it('keeps the shorter lines of the forms short and names every reason code', () => {
        for (const text of [PQC_ONLY_CANNOT_ADD, PQC_ONLY_SCEP_DISABLED, PQC_ONLY_NEW_PROFILE_NEEDS_KEYS]) expect(words(text)).toBeLessThanOrEqual(40);
        expect(Object.keys(PQC_ONLY_REASON_LABELS).sort()).toEqual(
            ['AutoRenewals', 'CaCeremonies', 'ClassicalCas', 'ClassicalChainCas', 'PendingRequests', 'ProfilesWithoutKey', 'ProtocolsRefuseClassical', 'SshCas']);
    });
});

describe('where PQC Only applies', () => {
    it('reads a space by its own start, and the instance by its own', () => {
        const s = state();
        expect(isInPqcOnly(s, 'a')).toBe(true);
        expect(isInPqcOnly(s, 'b')).toBe(false);
        expect(isInPqcOnly(s, null)).toBe(false);
        expect(isInPqcOnly(null, 'a')).toBe(false);
        expect(isInPqcOnly(s, 'unknown')).toBe(false);
        expect(spacesInPqcOnly(s)).toEqual(['Alpha']);
    });

    it('puts every space in the mode with the instance, from the earlier start', () => {
        const s = state({ instanceSince: '2026-11-01T12:00:00Z' });
        expect(isInPqcOnly(s, 'b')).toBe(true);
        expect(isInPqcOnly(s, null)).toBe(true);
        expect(pqcOnlySince(s, 'b')).toBe('2026-11-01T12:00:00Z');
        expect(pqcOnlySince(s, 'a')).toBe('2026-11-01T12:00:00Z');
        expect(pqcOnlySince(state({ instanceSince: '2026-12-31T12:00:00Z' }), 'a')).toBe('2026-12-01T12:00:00Z');
        expect(spacesInPqcOnly(s)).toEqual(['Alpha', 'Beta']);
    });

    it('fills the spaces list column', () => {
        expect(pqcOnlyColumnText(state(), 'a')).toBe('Dec 1, 2026');
        expect(pqcOnlyColumnText(state(), 'b')).toBe('Off');
        const byInstance = state({ instanceSince: '2026-11-01T12:00:00Z' });
        byInstance.spaces[1] = { ...byInstance.spaces[1], since: '2026-11-01T12:00:00Z', source: 'instance' };
        expect(pqcOnlyColumnText(byInstance, 'b')).toBe('Nov 1, 2026 (instance)');
    });

    it('addresses the instance and a space', () => {
        expect(pqcOnlyPath(null)).toBe('/api/v1/admin/pqc-only');
        expect(pqcOnlyPreviewPath('a')).toBe('/api/v1/admin/pqc-only/spaces/a/preview');
    });
});

describe('a CA chain under PQC Only', () => {
    const cas = [
        { id: 'pqRoot', name: 'PQ Root', keyAlgorithm: 'ML-DSA-65', parentCaId: null },
        { id: 'pqIssuing', name: 'PQ Issuing', keyAlgorithm: 'SLH-DSA-SHA2-128F', parentCaId: 'pqRoot' },
        { id: 'ecRoot', name: 'EC Root', keyAlgorithm: 'ECDSA', parentCaId: null },
        { id: 'pqUnderEc', name: 'PQ under EC', keyAlgorithm: 'MLDSA65-ECDSA-P256-SHA512', parentCaId: 'ecRoot' },
        { id: 'orphan', name: 'Orphan', keyAlgorithm: 'ML-DSA-44', parentCaId: 'missing' },
        { id: 'hidden', name: 'Hidden parent', keyAlgorithm: 'ML-DSA-44', parentCaId: null, parentHidden: true },
    ];

    it('is post-quantum only when every key up to the root is', () => {
        expect(pqcChainVerdict(cas, 'pqIssuing')).toEqual({ kind: 'postQuantum' });
        expect(pqcChainVerdict(cas, 'ecRoot')).toEqual({ kind: 'ownKey' });
        expect(pqcChainVerdict(cas, 'pqUnderEc')).toEqual({ kind: 'chain', at: 'EC Root' });
    });

    it('says nothing it cannot read', () => {
        expect(pqcChainVerdict(cas, 'orphan')).toEqual({ kind: 'unknown' });
        expect(pqcChainVerdict(cas, 'hidden')).toEqual({ kind: 'unknown' });
        expect(pqcChainVerdict(cas, 'nope')).toEqual({ kind: 'unknown' });
        expect(pqcChainVerdict([{ id: 'x', parentCaId: 'x', keyAlgorithm: 'ML-DSA-65' }], 'x')).toEqual({ kind: 'unknown' });
    });

    it('never admits ML-KEM as a CA key', () => {
        expect(pqcChainVerdict([{ id: 'k', keyAlgorithm: 'ML-KEM-768' }], 'k')).toEqual({ kind: 'ownKey' });
    });

    it('offers only post-quantum CA keys in the CA form, and pre-selects one', () => {
        const offered = caKeyAlgorithmGroups('Classical', true).flatMap((g) => g.options.map((o) => o.value));
        expect(offered.length).toBeGreaterThan(0);
        for (const value of offered) expect(isPqcOnlyCaKey(value), value).toBe(true);
        expect(caKeyAlgorithmGroups('Classical').flatMap((g) => g.options.map((o) => o.value))).toContain('RSA');
        expect(newCaKeyDefault({ defaultKeyFamily: 'Classical', pqcOnly: true }).algorithm).toBe('ML-DSA-65');
        expect(newCaKeyDefault({ defaultKeyFamily: 'Classical', pqcOnly: false }).algorithm).toBe('ECDSA');
    });
});

describe('turning PQC Only on', () => {
    it('needs every reason code of the preview acknowledged, in any case', () => {
        const preview = { reasons: ['ClassicalCas', 'ProtocolsRefuseClassical'] };
        expect(missingAcknowledgments(preview, [])).toEqual(['ClassicalCas', 'ProtocolsRefuseClassical']);
        expect(missingAcknowledgments(preview, ['classicalcas'])).toEqual(['ProtocolsRefuseClassical']);
        expect(allAcknowledged(preview, ['ClassicalCas'])).toBe(false);
        expect(allAcknowledged(preview, ['ClassicalCas', 'ProtocolsRefuseClassical', 'SshCas'])).toBe(true);
        expect(allAcknowledged({ reasons: [] }, [])).toBe(true);
        expect(allAcknowledged(null, [])).toBe(false);
    });
});

describe('a profile in a PQC Only scope', () => {
    it('cannot gain a classical algorithm, keeps the ones it has as not used, and takes any post-quantum one', () => {
        expect(pqcOptionState(true, [], 'RSA')).toBe('blocked');
        expect(pqcOptionState(true, ['rsa'], 'RSA')).toBe('unused');
        expect(pqcOptionState(true, [], 'ML-DSA-65')).toBe('allowed');
        expect(pqcOptionState(false, [], 'RSA')).toBe('allowed');
    });

    it('puts a ceiling on the editor that admits post-quantum and stored values only', () => {
        const ceiling = pqcOnlyCeiling({ algorithms: ['ECDSA'], sizes: [], signatures: ['SHA256withECDSA'] });
        expect(parentAllows(ceiling, 'algorithms', 'ECDSA')).toBe(true);
        expect(parentAllows(ceiling, 'algorithms', 'RSA')).toBe(false);
        expect(parentAllows(ceiling, 'algorithms', 'ML-DSA-87')).toBe(true);
        expect(parentAllows(ceiling, 'signatures', 'SHA256withECDSA')).toBe(true);
        expect(parentAllows(ceiling, 'signatures', 'SHA384withECDSA')).toBe(false);
        expect(parentAllows(ceiling, 'sizes', '2048')).toBe(true);
    });

    it('combines with a parent profile, and an empty intersection never reads as unrestricted', () => {
        const ceiling = pqcOnlyCeiling({ algorithms: [], sizes: [], signatures: [] });
        const both = combineCeilings({ algorithms: ['RSA', 'ML-DSA-65'], sizes: [], signatures: [] }, ceiling)!;
        expect(parentAllows(both, 'algorithms', 'ML-DSA-65')).toBe(true);
        expect(parentAllows(both, 'algorithms', 'RSA')).toBe(false);
        const none = combineCeilings({ algorithms: ['RSA'], sizes: [], signatures: [] }, ceiling)!;
        expect(parentAllows(none, 'algorithms', 'RSA')).toBe(false);
        expect(parentAllows(none, 'algorithms', 'ML-DSA-65')).toBe(false);
        expect(combineCeilings(null, ceiling)).toBe(ceiling);
    });

    const seeded = {
        algorithms: ['RSA', 'ECDSA', 'ML-DSA-65'], sizes: ['2048', '3072', 'P-256'],
        signatures: ['SHA256withRSAandMGF1', 'SHA256withECDSA', 'ML-DSA-65'],
    };

    it('holds classical algorithms, their signatures and every size, and nothing post-quantum', () => {
        for (const a of ['RSA', 'ECDSA', 'Ed25519', 'Ed448']) expect(pqcOnlyHolds('algorithms', a), a).toBe(true);
        expect(pqcOnlyHolds('signatures', 'SHA256withECDSA')).toBe(true);
        expect(pqcOnlyHolds('sizes', 'P-256')).toBe(true);
        for (const a of ['ML-DSA-65', 'SLH-DSA-SHA2-128F', 'MLDSA65-ECDSA-P256-SHA512']) expect(pqcOnlyHolds('algorithms', a), a).toBe(false);
        expect(PQC_ONLY_HELD).toContain('returns when the mode is turned off');
        expect(PQC_ONLY_N8).toContain('grayed out and cannot be used, added or changed');
    });

    it('saves the held entries as stored when the post-quantum ones change', () => {
        const ceiling = pqcOnlyCeiling(seeded);
        const saved = fromEditorState(setAlgorithms(toEditorState(seeded), ['ML-DSA-87'], true, ceiling));
        expect(saved.algorithms).toEqual([...seeded.algorithms, 'ML-DSA-87']);
        expect(saved.sizes).toEqual(seeded.sizes);
        expect(saved.signatures).toEqual([...seeded.signatures, 'ML-DSA-87']);
    });

    it('keeps the held entries through a preset, and drops them for a profile moving into the scope', () => {
        const pilot = PRESETS.find((p) => p.id === 'pq-pilot')!;
        const before = toEditorState(seeded);
        const fill = (ceiling: ReturnType<typeof pqcOnlyCeiling>) => fromEditorState(keepHeld(before, applyPreset(before, pilot, ceiling), ceiling));
        const kept = fill(pqcOnlyCeiling(seeded));
        expect(kept.algorithms).toEqual(['RSA', 'ECDSA', 'ML-DSA-65', 'ML-DSA-44', 'ML-DSA-87', 'SLH-DSA-SHA2-128F']);
        expect(kept.sizes).toEqual(seeded.sizes);
        expect(kept.signatures.filter((g) => !g.includes('DSA-'))).toEqual(['SHA256withRSAandMGF1', 'SHA256withECDSA']);
        const moved = fill(pqcOnlyCeiling({ algorithms: [], sizes: [], signatures: [] }));
        expect(moved.algorithms).toEqual(['ML-DSA-65', 'ML-DSA-44', 'ML-DSA-87', 'SLH-DSA-SHA2-128F']);
        expect(moved.sizes).toEqual([]);
    });

    it('disables every held option in the editor, and marks them where the lists are shown', () => {
        const source = (name: string) => readFileSync(resolve(__dirname, `../../../../modularca.adminui/src/pages/${name}`), 'utf8');
        const editor = source('profiles/KeyPolicyEditor.tsx');
        expect(editor).not.toMatch(/disabled: !allowed\(|disabled=\{!allowed\(/);
        expect(editor).toContain('allowed(dim, v) && !(pqcOnly && pqcOnlyHolds(dim, v))');
        for (const page of ['CertProfileDetail.tsx', 'SigningProfileDetail.tsx']) expect(source(page)).toContain('pqcOnly={pqcViewStored?.inScope}');
        for (const form of ['profiles/CertProfileForm.tsx', 'profiles/SigningProfileForm.tsx'])
            expect(source(form)).toContain('{pqc?.inScope && <InlineNotice notice={PQC_ONLY_N8} severity="info" />}');
    });

    it('splits a signing profile\'s algorithms into the usable and the held', () => {
        expect(algorithmsUnderPqcOnly('["ML-DSA-65","RSA","ECDSA"]')).toEqual({ usable: 'ML-DSA-65', refused: 'RSA, ECDSA refused by PQC Only' });
        expect(algorithmsUnderPqcOnly('[]')).toEqual({ usable: 'Any post-quantum', refused: '' });
        expect(algorithmsUnderPqcOnly('["RSA"]').usable).toBe('No post-quantum key');
    });

    it('keeps only the presets with a post-quantum algorithm', () => {
        expect(presetsForPqcOnly(PRESETS, false)).toHaveLength(PRESETS.length);
        expect(presetsForPqcOnly(PRESETS, true).map((p) => p.id)).toEqual(['pq-pilot']);
    });

    it('belongs to its bound CA\'s space, else its own, and is new to a scope it moves into', () => {
        const cas = [{ id: 'caA', spaceId: 'a' }, { id: 'caB', spaceId: 'b' }, { id: 'caI', spaceId: null }];
        expect(certProfileOwner({ certificateAuthorityId: 'caA', spaceId: null }, cas)).toBe('a');
        expect(certProfileOwner({ certificateAuthorityId: 'caI' }, cas)).toBeNull();
        expect(certProfileOwner({ certificateAuthorityId: 'gone' }, cas)).toBeUndefined();
        expect(certProfileOwner({ spaceId: 'b' }, cas)).toBe('b');

        const stored = { certificateAuthorityId: 'caA', spaceId: 'a', lists: { algorithms: ['RSA'], sizes: [], signatures: [] } };
        const stays = certProfilePqcView(state(), cas, { certificateAuthorityId: 'caA', spaceId: 'a' }, stored);
        expect(stays.inScope).toBe(true);
        expect(stays.stored.algorithms).toEqual(['RSA']);

        const moved = certProfilePqcView(state(), cas, { certificateAuthorityId: 'caA', spaceId: 'b' },
            { certificateAuthorityId: 'caB', spaceId: 'b', lists: { algorithms: ['RSA'], sizes: [], signatures: [] } });
        expect(moved.inScope).toBe(true);
        expect(moved.stored.algorithms).toEqual([]);

        const outside = certProfilePqcView(state(), cas, { certificateAuthorityId: 'caB', spaceId: 'b' }, null);
        expect(outside.inScope).toBe(false);
    });

    it('names the spaces in the mode on an instance-wide profile, and only there', () => {
        const view = certProfilePqcView(state(), [], { certificateAuthorityId: null, spaceId: null }, null);
        expect(view.inScope).toBe(false);
        expect(view.spacesReadingThroughMode).toEqual(['Alpha']);
        const instanceOn = certProfilePqcView(state({ instanceSince: '2026-11-01T12:00:00Z' }), [], { certificateAuthorityId: null, spaceId: null }, null);
        expect(instanceOn.inScope).toBe(true);
        expect(instanceOn.spacesReadingThroughMode).toEqual([]);
    });

    it('judges a signing profile by the CA it issues from', () => {
        const cas = [{ certificateId: 'certA', spaceId: 'a' }, { certificateId: 'certB', spaceId: 'b' }];
        const view = signingProfilePqcView(state(), cas, 'certA', { issuerId: 'certA', algorithms: ['ECDSA'] });
        expect(view.inScope).toBe(true);
        expect(view.stored.algorithms).toEqual(['ECDSA']);
        expect(signingProfilePqcView(state(), cas, 'certA', { issuerId: 'certB', algorithms: ['ECDSA'] }).stored.algorithms).toEqual([]);
        expect(signingProfilePqcView(state(), cas, 'certB', null).inScope).toBe(false);
        expect(signingProfilePqcView(state(), cas, 'unknown', null).inScope).toBe(false);
    });

    it('says R1 on a request profile bound to a CA in the mode, and never on an unbound one', () => {
        const cas = [{ id: 'caA', spaceId: 'a' }, { id: 'caB', spaceId: 'b' }];
        expect(requestProfileInPqcOnly(state(), cas, 'caA')).toBe(true);
        expect(requestProfileInPqcOnly(state(), cas, 'caB')).toBe(false);
        expect(requestProfileInPqcOnly(state({ instanceSince: '2026-11-01T12:00:00Z' }), cas, '')).toBe(false);
    });
});

describe('the MSAE advisory under PQC Only', () => {
    it('is a note, not a reason the protocol cannot run', () => {
        expect(isBlockingAdvisory({ reason: PQC_ONLY_MSAE_ADVISORY, message: 'm' } as any)).toBe(false);
        expect(isBlockingAdvisory({ reason: 'PqcOnlyCaStopped', message: 'm' } as any)).toBe(true);
    });
});

describe('turning PQC Only on after the preview went stale', () => {
    const impact = { reasons: ['ClassicalCas', 'Profiles', 'PendingRequests'] } as unknown as PqcOnlyImpact;
    const conflict = (raw: unknown) => ({ status: 409, problem: { raw } });

    it('takes the current preview and the codes left to acknowledge from the 409', () => {
        expect(stalePreviewOf(conflict({ error: 'x', code: 'MCA-CFG-027', missing: ['PendingRequests'], impact }))).toEqual({ impact, missing: ['PendingRequests'] });
        for (const other of [conflict({ error: 'x' }), conflict({ missing: ['A'] }), conflict({ impact }), { status: 400, problem: { raw: { missing: [], impact } } }, null, new Error('x')])
            expect(stalePreviewOf(other)).toBeNull();
    });

    it('keeps ticked only the codes the new preview lists and the server did not name as missing', () => {
        expect(acknowledgedAfterStale(impact, ['PendingRequests'], ['ClassicalCas', 'Profiles', 'Gone'])).toEqual(['ClassicalCas', 'Profiles']);
        expect(acknowledgedAfterStale(impact, ['Profiles'], ['ClassicalCas', 'profiles'])).toEqual(['ClassicalCas']);
    });

    it('says so in the length a console notice may have', () => {
        const n = PQC_ONLY_PREVIEW_CHANGED.trim().split(/\s+/).length;
        expect(n).toBeGreaterThanOrEqual(20);
        expect(n).toBeLessThanOrEqual(40);
    });
});

describe('the PQC Only card of a space the instance already puts in the mode', () => {
    const inherited = state({ instanceSince: '2026-11-01T00:00:00Z' });

    it('offers no preview of turning on, to anyone', () => {
        expect(pqcOnlyCanPreview(inherited, 'b')).toBe(false);
        expect(pqcOnlyCanPreview(inherited, 'a')).toBe(false);
        expect(pqcOnlyCanPreview(inherited, null)).toBe(false);
    });

    it('says the mode is inherited', () => {
        expect(pqcOnlySetBy(inherited, 'b')).toBe('Inherited from the instance');
        expect(pqcOnlySetBy(inherited, 'a')).toBe('This space, and inherited from the instance');
        expect(pqcOnlySetBy(inherited, null)).toBe('This instance');
    });

    it('still offers the preview where the space and the instance are off, to who may change it', () => {
        expect(pqcOnlyCanPreview(state(), 'b')).toBe(true);
        expect(pqcOnlyCanPreview(state(), 'a')).toBe(false);
        expect(pqcOnlyCanPreview(state(), null)).toBe(true);
        expect(pqcOnlyCanPreview(state({ canChange: false }), 'b')).toBe(false);
        expect(pqcOnlyCanPreview(state(), 'unknown')).toBe(false);
        expect(pqcOnlyCanPreview(null, 'b')).toBe(false);
        expect(pqcOnlySetBy(state(), 'a')).toBe('This space');
        expect(pqcOnlySetBy(state(), 'b')).toBeNull();
    });
});
