import { describe, expect, it } from 'vitest';
import {
    editorMarksUsage, fittedKeyUsages, fittedKeyUsagesText, keyUsageKeyNote, usageCarriage, usagesKeyCannotCarry,
} from '@adminui/pages/profiles/keyUsageFit';
import { KEY_USAGE_LABELS } from '@adminui/pages/profiles/usageLabels';

const keyUsageLabel = (v: string): string => KEY_USAGE_LABELS[v] ?? v;

const seeded = ['digitalSignature', 'keyEncipherment'];

/**
 * A key usage only some keys can carry is left out of a certificate whose key cannot
 * (SubjectKeyUsageRules on the server). The Profiles page says so instead of listing it as if
 * every certificate carried it: hidden where no allowed key carries it, marked where some do.
 */
describe('key usages a profile\'s keys can carry', () => {
    it('mirrors the server rule for each kind of key', () => {
        expect(usagesKeyCannotCarry('RSA')).toEqual([]);
        expect(usagesKeyCannotCarry('ECDSA')).toEqual(['keyEncipherment', 'dataEncipherment']);
        expect(usagesKeyCannotCarry('ML-DSA-65')).toEqual(['keyEncipherment', 'dataEncipherment', 'keyAgreement']);
        expect(usagesKeyCannotCarry('SLH-DSA-SHA2-128F')).toEqual(['keyEncipherment', 'dataEncipherment', 'keyAgreement']);
        expect(usagesKeyCannotCarry('Ed25519')).toEqual(['keyEncipherment', 'dataEncipherment', 'keyAgreement']);
        expect(usagesKeyCannotCarry('MLDSA65-ECDSA-P384-SHA512')).toEqual(['keyEncipherment', 'dataEncipherment', 'keyAgreement']);
        expect(usagesKeyCannotCarry('ML-KEM-768')).not.toContain('keyEncipherment');
        expect(usagesKeyCannotCarry('ML-KEM-768')).toContain('digitalSignature');
        expect(usagesKeyCannotCarry('Something')).toBeNull();
    });

    it('hides Key Encipherment in the row of an ML-DSA and SLH-DSA only profile', () => {
        const keys = '["ML-DSA-44","ML-DSA-65","SLH-DSA-SHA2-128F"]';
        expect(usageCarriage('keyEncipherment', keys, false)).toBe('none');
        const fitted = fittedKeyUsages(seeded, keys, false, keyUsageLabel);
        expect(fittedKeyUsagesText(fitted)).toBe('Digital Signature');
    });

    it('shows Key Encipherment unmarked on an ML-KEM profile, whose every key carries it', () => {
        const fitted = fittedKeyUsages(['keyEncipherment'], '["ML-KEM-768","ML-KEM-1024"]', false, keyUsageLabel);
        expect(fitted).toEqual([{ value: 'keyEncipherment', label: 'Key Encipherment', marked: false }]);
    });

    it('marks Key Encipherment with an asterisk and its note on a mixed profile, and on an unrestricted one', () => {
        const fitted = fittedKeyUsages(seeded, '["RSA","ECDSA","ML-DSA-65"]', false, keyUsageLabel);
        expect(fittedKeyUsagesText(fitted)).toBe('Digital Signature, Key Encipherment*');
        expect(fitted[1].note).toBe(keyUsageKeyNote('keyEncipherment'));
        expect(fitted[1].note).toContain('left out of a certificate automatically');
        expect(usageCarriage('keyEncipherment', '[]', false)).toBe('some');
    });

    it('leaves a CA profile as it is, since the rule is for end-entity certificates', () => {
        expect(fittedKeyUsagesText(fittedKeyUsages(['keyCertSign', 'keyEncipherment'], '["ML-DSA-65"]', true, keyUsageLabel))).toBe('Key Cert Sign, Key Encipherment');
        expect(editorMarksUsage('keyEncipherment', '["ML-DSA-65"]', true)).toBe(false);
    });

    it('marks the checkbox in the editor whatever the keys, so a change of keys does not hide it', () => {
        expect(editorMarksUsage('keyEncipherment', ['RSA'], false)).toBe(true);
        expect(editorMarksUsage('keyAgreement', ['RSA'], false)).toBe(true);
        expect(editorMarksUsage('digitalSignature', ['RSA'], false)).toBe(false);
        expect(editorMarksUsage('digitalSignature', ['RSA', 'ML-KEM-768'], false)).toBe(true);
    });

    it('keeps every note to two short sentences', () => {
        for (const u of ['keyEncipherment', 'dataEncipherment', 'keyAgreement', 'digitalSignature']) {
            const note = keyUsageKeyNote(u);
            expect(note.split('. ').length).toBeLessThanOrEqual(2);
            expect(note.split(/\s+/).length).toBeLessThanOrEqual(25);
        }
    });
});
