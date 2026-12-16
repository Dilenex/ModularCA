import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import {
    DEFAULT_KEY_FAMILY_OPTIONS, POLICY_PRESETS, POLICY_PRESET_HINT, type PresetPreviewCounts,
    PRESET_ENFORCED_BY_PQC_ONLY, applyPolicyPreset, findServerPreset, otherServerPresets, presetBlockedReason, presetEnforcedReason, presetPreviewCounts,
    presetRemovalNote, presetRemovals, presetWarning, profileKeyAlgorithms,
} from '@adminui/pages/policyPresets';
import { sunsetRuleError } from '@adminui/pages/sunsetRules';
import {
    FORBIDDEN_ALGORITHMS_HINT, POLICY_RULE_SCOPES, scopedAlgorithm, splitScopedAlgorithm, validateForbiddenAlgorithm,
} from '@adminui/pages/settingsLists';

/**
 * Settings › Certificate Policy: the two post-quantum presets, what the editor says a preset
 * would stop, and the scope a forbidden algorithm may carry. The server works out a fill
 * (AlgorithmPolicyPresets, covered in the .NET suite); this is what the console says and counts.
 */
const words = (text: string): number => text.trim().split(/\s+/).length;

describe('the presets', () => {
    it('are the two the server knows, in its order, each named and described', () => {
        expect(POLICY_PRESETS.map((p) => [p.id, p.label, p.needsDate])).toEqual([
            ['post-quantum-only', 'Post-quantum only', false],
            ['post-quantum-cas', 'Post-quantum CAs, classical leaves until a date', true],
        ]);
        expect(POLICY_PRESETS[0].description).toBe(
            'Forbids every classical key and signature algorithm for new certificates: RSA, ECDSA, Ed25519 and Ed448. ML-DSA, '
            + 'SLH-DSA and Composite ML-DSA stay allowed; a composite counts as post-quantum although one half is classical.');
        expect(POLICY_PRESETS[1].description).toBe(
            'Forbids classical algorithms for new CA certificates now, and for end-entity certificates from the date you enter. '
            + 'Until then classical leaves are issued as before. A composite counts as post-quantum although one half is classical.');
        for (const preset of POLICY_PRESETS) {
            expect(words(preset.description), preset.id).toBeGreaterThanOrEqual(20);
            expect(words(preset.description), preset.id).toBeLessThanOrEqual(40);
            // A composite is post-quantum for a preset, and each says so.
            expect(preset.description.toLowerCase()).toContain('a composite counts as post-quantum although one half is classical');
        }
        expect(POLICY_PRESET_HINT).toContain('Nothing changes until you save');
    });

    // What GET certificate-policy/presets answers, cut down to three names: the server derives the real lists from its own.
    const served = {
        classicalAlgorithms: ['RSA', 'RSA-2048', 'SHA256withRSA'],
        presets: [
            { id: 'post-quantum-only', forbiddenAlgorithms: ['RSA', 'RSA-2048', 'SHA256withRSA'], sunsetAlgorithms: [] },
            { id: 'post-quantum-cas', forbiddenAlgorithms: ['CA:RSA', 'CA:RSA-2048', 'CA:SHA256withRSA'], sunsetAlgorithms: ['EndEntity:RSA', 'EndEntity:RSA-2048', 'EndEntity:SHA256withRSA'] },
        ],
    };

    it('are found in the server\'s answer by id, and not at all in an answer that does not hold them', () => {
        expect(findServerPreset(served, 'post-quantum-only')).toEqual(served.presets[0]);
        expect(findServerPreset(served, 'post-quantum-cas')).toEqual(served.presets[1]);
        for (const answer of [null, undefined, {}, { presets: 'none' }, { presets: [{ id: 'post-quantum-only' }] }, { presets: [{ id: 'other', forbiddenAlgorithms: [], sunsetAlgorithms: [] }] }])
            expect(findServerPreset(answer, 'post-quantum-only')).toBeNull();
    });

    it('add to Forbidden Algorithms what it does not hold yet, and keep what it holds', () => {
        const policy = { forbiddenAlgorithms: ['SHA1WithRSA', 'MD5WithRSA', 'rsa'], algorithmSunsetRules: ['RSA-2048:2029-01-01'] };
        const only = applyPolicyPreset(policy, findServerPreset(served, 'post-quantum-only')!, '');
        expect(only.forbiddenAlgorithms).toEqual(['SHA1WithRSA', 'MD5WithRSA', 'rsa', 'RSA-2048', 'SHA256withRSA']);
        expect(only.algorithmSunsetRules).toEqual(['RSA-2048:2029-01-01']);
        // Filling it in twice changes nothing.
        expect(applyPolicyPreset(only, findServerPreset(served, 'post-quantum-only')!, '')).toEqual(only);
        // The lists passed in are not changed: the editor's state is replaced, not edited.
        expect(policy.forbiddenAlgorithms).toEqual(['SHA1WithRSA', 'MD5WithRSA', 'rsa']);
        expect(applyPolicyPreset(null, findServerPreset(served, 'post-quantum-only')!, '')).toEqual({ forbiddenAlgorithms: ['RSA', 'RSA-2048', 'SHA256withRSA'], algorithmSunsetRules: [] });
    });

    it('write the dated rules for end-entity certificates, and move them when a new date is filled in', () => {
        const cas = findServerPreset(served, 'post-quantum-cas')!;
        const own = ['RSA-2048:2029-01-01', 'CA:Ed25519:2028-01-01'];
        const first = applyPolicyPreset({ forbiddenAlgorithms: ['SHA1WithRSA'], algorithmSunsetRules: own }, cas, ' 2031-01-01 ');
        expect(first.forbiddenAlgorithms).toEqual(['SHA1WithRSA', 'CA:RSA', 'CA:RSA-2048', 'CA:SHA256withRSA']);
        expect(first.algorithmSunsetRules).toEqual([...own, 'EndEntity:RSA:2031-01-01', 'EndEntity:RSA-2048:2031-01-01', 'EndEntity:SHA256withRSA:2031-01-01']);
        for (const rule of first.algorithmSunsetRules) expect(sunsetRuleError(rule), rule).toBeNull();
        for (const entry of first.forbiddenAlgorithms) expect(validateForbiddenAlgorithm(entry), entry).toBeNull();

        // A later date replaces the preset's own rules, however they were spelled, and leaves the operator's.
        const respelled = [...own, 'endentity : RSA : 2031-01-01', 'EndEntity:RSA-2048:2031-01-01', 'EndEntity:SHA256withRSA:2031-01-01'];
        const moved = applyPolicyPreset({ ...first, algorithmSunsetRules: respelled }, cas, '2032-06-30');
        expect(moved.algorithmSunsetRules).toEqual([...own, 'EndEntity:RSA:2032-06-30', 'EndEntity:RSA-2048:2032-06-30', 'EndEntity:SHA256withRSA:2032-06-30']);
        expect(moved.forbiddenAlgorithms).toEqual(first.forbiddenAlgorithms);
    });

    it('take out what the other preset wrote, so the lists say what the last one filled in says', () => {
        const only = findServerPreset(served, 'post-quantum-only')!;
        const cas = findServerPreset(served, 'post-quantum-cas')!;
        expect(otherServerPresets(served, 'post-quantum-only')).toEqual([cas]);
        expect(otherServerPresets(served, 'post-quantum-cas')).toEqual([only]);
        expect(otherServerPresets({}, 'post-quantum-cas')).toEqual([]);

        const typed = { forbiddenAlgorithms: ['SHA1WithRSA'], algorithmSunsetRules: ['CA:Ed25519:2028-01-01'] };
        const first = applyPolicyPreset(typed, only, '', otherServerPresets(served, 'post-quantum-only'));
        expect(first.forbiddenAlgorithms).toEqual(['SHA1WithRSA', 'RSA', 'RSA-2048', 'SHA256withRSA']);

        // Post-quantum only, then the dated one: classical leaves are no longer forbidden outright.
        expect(presetRemovals(first, cas, otherServerPresets(served, 'post-quantum-cas'))).toBe(3);
        const second = applyPolicyPreset(first, cas, '2031-01-01', otherServerPresets(served, 'post-quantum-cas'));
        expect(second.forbiddenAlgorithms).toEqual(['SHA1WithRSA', 'CA:RSA', 'CA:RSA-2048', 'CA:SHA256withRSA']);
        expect(second.algorithmSunsetRules).toEqual(['CA:Ed25519:2028-01-01', 'EndEntity:RSA:2031-01-01', 'EndEntity:RSA-2048:2031-01-01', 'EndEntity:SHA256withRSA:2031-01-01']);

        // And back: the dated rules and the CA-only entries go, however they were spelled.
        const respelled = { ...second, forbiddenAlgorithms: [...second.forbiddenAlgorithms.slice(0, 2), 'ca : RSA-2048', 'CA:SHA256withRSA'], algorithmSunsetRules: [...second.algorithmSunsetRules, 'endentity : RSA : 2032-01-01'] };
        expect(presetRemovals(respelled, only, [cas])).toBe(7);
        expect(applyPolicyPreset(respelled, only, '', [cas])).toEqual({ forbiddenAlgorithms: ['SHA1WithRSA', 'RSA', 'RSA-2048', 'SHA256withRSA'], algorithmSunsetRules: ['CA:Ed25519:2028-01-01'] });
    });

    it('say in the confirmation when a fill took entries out, as a typed entry spelled the same goes too', () => {
        expect(presetRemovalNote(0)).toBeNull();
        expect(presetRemovalNote(1)).toContain('took out 1 entry the other preset writes');
        const note = presetRemovalNote(12)!;
        expect(note).toContain('took out 12 entries');
        expect(note).toContain('typed yourself');
        expect(words(note)).toBeGreaterThanOrEqual(20);
        expect(words(note)).toBeLessThanOrEqual(40);
        expect(POLICY_PRESET_HINT).toContain('takes out what the other preset wrote');
    });

    it('wait for a real date before the dated one can be filled in', () => {
        const [only, cas] = POLICY_PRESETS;
        expect(presetBlockedReason(only, '')).toBeNull();
        expect(presetBlockedReason(cas, '2031-01-01')).toBeNull();
        expect(presetBlockedReason(cas, ' 2028-02-29 ')).toBeNull();
        expect(presetBlockedReason(cas, '')).toMatch(/Enter the date/);
        expect(presetBlockedReason(cas, '01/01/2031')).toMatch(/Enter the date/);
        expect(presetBlockedReason(cas, '2031-02-30')).toMatch(/not a real date/);
        expect(presetBlockedReason(cas, '2031-13-01')).toMatch(/not a real date/);
    });
});

describe('what a preset would leave unable to issue', () => {
    const readiness = {
        cas: {
            items: [
                { name: 'Root', enabled: true, isSystemSigning: false, family: 'classical' },
                { name: 'Issuing', enabled: true, isSystemSigning: false, family: 'classical' },
                { name: 'PQ Issuing', enabled: true, isSystemSigning: false, family: 'postQuantum' },
                { name: 'Composite Issuing', enabled: true, isSystemSigning: false, family: 'composite' },
                { name: 'Retired', enabled: false, isSystemSigning: false, family: 'classical' },
                { name: 'System Signing CA', enabled: true, isSystemSigning: true, family: 'classical' },
                { name: 'Unread', enabled: true, isSystemSigning: false, family: 'unknown' },
            ],
        },
    };
    const profiles = [
        { name: 'Seeded', allowedKeyAlgorithms: '["RSA","ECDSA","Ed25519","Ed448","ML-DSA-44","ML-DSA-65","ML-DSA-87","SLH-DSA-SHA2-128F"]' },
        { name: 'Classical only', allowedKeyAlgorithms: '["RSA","ECDSA"]' },
        { name: 'Classical only, old row', allowedKeyAlgorithms: 'RSA, ECDSA' },
        { name: 'Composite', allowedKeyAlgorithms: ['ECDSA', 'MLDSA65-ECDSA-P384-SHA512'] },
        { name: 'Any key', allowedKeyAlgorithms: '[]' },
        { name: 'Nothing stored', allowedKeyAlgorithms: null },
    ];

    it('counts the enabled CAs that issue, the classical ones among them, and the profiles with no post-quantum key', () => {
        expect(presetPreviewCounts(readiness, profiles)).toEqual({ enabledCas: 5, enabledClassicalCas: 2, profilesWithoutPostQuantum: 2 });
        expect(presetPreviewCounts(readiness, { items: profiles })).toEqual({ enabledCas: 5, enabledClassicalCas: 2, profilesWithoutPostQuantum: 2 });
        // The profile list could not be read: no profile is counted, and the CAs still are.
        expect(presetPreviewCounts(readiness, null)).toEqual({ enabledCas: 5, enabledClassicalCas: 2, profilesWithoutPostQuantum: 0 });
    });

    it('gives no numbers when the readiness report could not be read', () => {
        for (const unread of [null, undefined, {}, { cas: {} }, { cas: { items: 'none' } }]) expect(presetPreviewCounts(unread, profiles)).toBeNull();
    });

    it('reads a profile list as the endpoints send it', () => {
        expect(profileKeyAlgorithms('["RSA"," ML-DSA-65 "]')).toEqual(['RSA', 'ML-DSA-65']);
        expect(profileKeyAlgorithms(['RSA', 'ML-DSA-65'])).toEqual(['RSA', 'ML-DSA-65']);
        expect(profileKeyAlgorithms('RSA, ECDSA')).toEqual(['RSA', 'ECDSA']);
        expect(profileKeyAlgorithms('[not json')).toEqual([]);
        expect(profileKeyAlgorithms(null)).toEqual([]);
    });

    const counts: PresetPreviewCounts[] = [
        { enabledCas: 0, enabledClassicalCas: 0, profilesWithoutPostQuantum: 0 },
        { enabledCas: 5, enabledClassicalCas: 2, profilesWithoutPostQuantum: 2 },
        { enabledCas: 1200, enabledClassicalCas: 1187, profilesWithoutPostQuantum: 340 },
    ];

    it('warns in the length a console notice may have, with or without the counts', () => {
        for (const id of ['post-quantum-only', 'post-quantum-cas'] as const)
            for (const c of [...counts, null]) {
                const text = presetWarning(id, c, '2031-01-01');
                expect(words(text), text).toBeGreaterThanOrEqual(20);
                expect(words(text), text).toBeLessThanOrEqual(40);
            }
    });

    it('says which certificates the policy would refuse beyond ordinary requests', () => {
        const only = presetWarning('post-quantum-only', counts[1], '');
        expect(only).toBe(
            'Saving this refuses every classical request. 2 of 5 enabled CAs have classical keys: their OCSP and timestamp certificates '
            + "could not be renewed, nor could the console's Web TLS certificate. 2 certificate profiles would allow no key at all.");

        const cas = presetWarning('post-quantum-cas', counts[1], ' 2031-01-01 ');
        expect(cas).toBe(
            "New CA certificates must be post-quantum from now. From 2031-01-01, every classical end-entity request is refused, the console's "
            + 'Web TLS certificate and the OCSP and timestamp certificates of 2 classical CAs included. 2 profiles would then allow no key.');

        for (const id of ['post-quantum-only', 'post-quantum-cas'] as const) {
            const unread = presetWarning(id, null, '2031-01-01');
            expect(unread).toContain('Web TLS certificate');
            expect(unread).toContain('OCSP and timestamp certificates');
            expect(unread).toContain('counts could not be read');
        }
    });
});

describe('a scope on a forbidden algorithm', () => {
    it('is CA or EndEntity before a colon, read without regard to case', () => {
        expect(POLICY_RULE_SCOPES.map((s) => s.value)).toEqual(['CA', 'EndEntity']);
        expect(splitScopedAlgorithm('SHA1withRSA')).toEqual({ scope: '', algorithm: 'SHA1withRSA' });
        expect(splitScopedAlgorithm('CA:RSA')).toEqual({ scope: 'CA', algorithm: 'RSA' });
        expect(splitScopedAlgorithm(' ca : RSA-2048 ')).toEqual({ scope: 'CA', algorithm: 'RSA-2048' });
        expect(splitScopedAlgorithm('ENDENTITY:ECDSA-P-256')).toEqual({ scope: 'EndEntity', algorithm: 'ECDSA-P-256' });
        for (const bad of ['', '  ', 'Leaf:RSA', 'CA:', ':RSA', 'CA:EndEntity:RSA', 'RSA:2048']) expect(splitScopedAlgorithm(bad), bad).toBeNull();
        expect(scopedAlgorithm('CA', ' RSA ')).toBe('CA:RSA');
        expect(scopedAlgorithm('', ' RSA ')).toBe('RSA');
    });

    it('is the only use of a colon the chip list accepts, as the server refuses any other', () => {
        for (const ok of ['SHA1withRSA', 'MD5WithRSA', 'RSA', 'RSA-2048', '1.2.840.113549.1.1.4', 'CA:RSA', 'EndEntity:SHA256withRSA', 'ca:Ed25519'])
            expect(validateForbiddenAlgorithm(ok), ok).toBeNull();
        for (const bad of ['Leaf:RSA', 'CA:', 'RSA:2048', 'CA:EndEntity:RSA']) expect(validateForbiddenAlgorithm(bad), bad).toMatch(/colon may only follow a scope/);
    });

    it('is explained under the list, with what an entry is compared with', () => {
        for (const named of ['signature algorithm or key', 'SHA1withRSA', 'RSA-2048', 'ECDSA-P-256', 'CA: or EndEntity:', '1.2.840.113549.1.1.4'])
            expect(FORBIDDEN_ALGORITHMS_HINT).toContain(named);
    });
});

/* The Settings page is not rendered here; this reads its source for what the model cannot show. */
describe('the Certificate Policy card', () => {
    const source = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Settings.tsx'), 'utf8');

    it('offers the default key family as the two values, saved on its own, with the shared warning when post-quantum', () => {
        expect(DEFAULT_KEY_FAMILY_OPTIONS).toEqual(['Classical', 'PostQuantum']);
        expect(source).toContain('<ConfigSelect label="Default Key Family" value={defaultKeyFamilyOf(config.certPolicy?.defaultKeyFamily)} options={DEFAULT_KEY_FAMILY_OPTIONS}');
        expect(source).toContain('path="certPolicy.defaultKeyFamily"');
        expect(source).toContain("saveSection('default-key-family', { defaultKeyFamily: defaultKeyFamilyOf(config.certPolicy?.defaultKeyFamily) }, 'defaultKeyFamily')");
        expect(source).toContain("defaultKeyFamilyOf(config.certPolicy?.defaultKeyFamily) === 'PostQuantum' && <FieldHint tone=\"warn\">{POST_QUANTUM_ROOT_CONSOLE_WARNING}</FieldHint>");
        expect(source).not.toContain('no browser can validate');
    });

    it('shows a filled preset\'s warning in amber and asks for confirmation before that save', () => {
        expect(source).toContain('{presetFilled && <FieldHint tone="warn">{presetWarning(presetFilled.id, presetCounts, presetFilled.date)}</FieldHint>}');
        expect(source).toContain("onClick={() => (presetFilled ? setConfirmPolicySave(true) : saveSection('certificate-policy', config.certPolicy, 'certPolicy'))}");
        expect(source).toMatch(/<ConfirmModal\s+isOpen=\{confirmPolicySave\}[\s\S]{0,400}tone="warn"/);
        // The names a preset writes come from the server, and the fill is the model's.
        expect(source).toContain("const answer = await apiGet<any>('/api/v1/admin/config/certificate-policy/presets');");
        expect(source).toContain('const served = findServerPreset(answer, preset.id);');
        expect(source).toContain('const others = otherServerPresets(answer, preset.id);');
        expect(source).toContain('applyPolicyPreset(current.certPolicy, served, presetDate, others)');
        expect(source).toContain('{presetRemovalNote(presetFilled.removed) && <p>{presetRemovalNote(presetFilled.removed)}</p>}');
        // A save that failed or whose step-up was cancelled keeps the confirmation for the next try.
        expect(source).toContain('const saveSection = async (endpoint: string, data: any, sectionKey: string): Promise<boolean> => {');
        expect(source).toContain("const saved = await saveSection('certificate-policy', config.certPolicy, 'certPolicy');");
        expect(source).toContain('if (saved) setPresetFilled(null);');
        expect(source).not.toMatch(/await saveSection\('certificate-policy'[^;]*;\s*setConfirmPolicySave\(false\);\s*setPresetFilled\(null\);/);
        // The counts come from reads that already exist.
        expect(source).toContain("apiGet<any>('/api/v1/admin/post-quantum/readiness')");
        expect(source).toContain("apiGet<any>('/api/v1/admin/cert-profiles')");
    });
});

describe('the Post-quantum only preset while PQC Only is on for the instance', () => {
    it('is marked as already enforced, and the dated preset is still offered', () => {
        const only = POLICY_PRESETS.find((p) => p.id === 'post-quantum-only')!;
        const dated = POLICY_PRESETS.find((p) => p.id === 'post-quantum-cas')!;
        expect(presetEnforcedReason(only, true)).toBe(PRESET_ENFORCED_BY_PQC_ONLY);
        expect(presetEnforcedReason(only, false)).toBeNull();
        expect(presetEnforcedReason(dated, true)).toBeNull();
        expect(PRESET_ENFORCED_BY_PQC_ONLY).toContain('PQC Only is on for the instance');
    });

    it('is disabled on the card with that hint beside it', () => {
        const source = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Settings.tsx'), 'utf8');
        expect(source).toContain('const enforced = presetEnforcedReason(preset, pqcOnly);');
        expect(source).toContain('disabled={presetFilling !== null || !!blocked || !!enforced}');
        expect(source).toContain('{enforced && <FieldHint>{enforced}</FieldHint>}');
    });
});
