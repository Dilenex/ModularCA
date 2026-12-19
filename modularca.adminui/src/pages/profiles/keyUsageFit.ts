import { isCompositeMlDsa } from '@shared/compositeMlDsa';
import { isMlKem } from '@shared/mlKem';
import { UNRESTRICTED_ALGORITHMS } from './keyPolicy';
import { parseListField } from './profileFormCore';

/**
 * Which key usages a certificate profile's allowed keys can carry, as the server decides it when
 * it builds an end-entity certificate (SubjectKeyUsageRules.UnusableMaskForAlgorithm and
 * ForSubjectKey): a usage the certificate's key cannot use is left out of the certificate, so the
 * profile's list says more than some certificates carry. Display only. No React here, so
 * tests/modularca.web.tests covers it.
 */

const ENCIPHERMENT = ['keyEncipherment', 'dataEncipherment'];
const ALL_USAGES = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'crlSign', 'encipherOnly', 'decipherOnly'];

/**
 * The usages a key of `algorithm` cannot carry, by their canonical names: none for RSA, the two
 * encipherments for ECDSA, those and key agreement for a key that only signs (EdDSA, ML-DSA,
 * SLH-DSA, Composite ML-DSA), everything but key encipherment for ML-KEM. Null for a name the
 * server does not judge.
 */
export function usagesKeyCannotCarry(algorithm: string): readonly string[] | null {
    const name = algorithm.trim().toUpperCase();
    if (isMlKem(name)) return ALL_USAGES.filter((u) => u !== 'keyEncipherment');
    if (isCompositeMlDsa(name)) return [...ENCIPHERMENT, 'keyAgreement'];
    if (name === 'RSA') return [];
    if (name === 'ECDSA' || name === 'EC') return ENCIPHERMENT;
    if (['ED25519', 'ED448', 'ML-DSA', 'SLH-DSA', 'DILITHIUM'].includes(name) || name.startsWith('ML-DSA-') || name.startsWith('SLH-DSA-'))
        return [...ENCIPHERMENT, 'keyAgreement'];
    return null;
}

/** How many of the allowed keys carry a usage: every one, some, or none. */
export type UsageCarriage = 'all' | 'some' | 'none';

/**
 * Whether a profile's allowed keys carry `usage` (a canonical key usage name). An empty list is
 * every algorithm but ML-KEM, as the server reads it. A CA profile carries every usage it lists:
 * the rule is for end-entity certificates only. A key the server does not judge counts as
 * carrying it.
 */
export function usageCarriage(usage: string, allowedKeyAlgorithms: unknown, isCaProfile: boolean): UsageCarriage {
    if (isCaProfile) return 'all';
    const listed = parseListField(allowedKeyAlgorithms);
    const keys = listed.length > 0 ? listed : UNRESTRICTED_ALGORITHMS;
    let carry = 0;
    for (const k of keys) if (!(usagesKeyCannotCarry(k) ?? []).includes(usage)) carry++;
    return carry === keys.length ? 'all' : carry === 0 ? 'none' : 'some';
}

/** Why a usage carries an asterisk: the keys it applies to, and that it is left out for the rest. One or two short sentences. */
export const KEY_USAGE_KEY_NOTES: Readonly<Record<string, string>> = {
    keyEncipherment: 'Applies only to RSA and ML-KEM keys. It is left out of a certificate automatically when the key cannot encrypt.',
    dataEncipherment: 'Applies only to RSA keys. It is left out of a certificate automatically when the key cannot encrypt.',
    keyAgreement: 'Applies only to RSA and ECDSA keys. It is left out of a certificate automatically when the key cannot agree a key.',
};

/** The note of any other usage: only an ML-KEM key cannot carry it. */
export const ML_KEM_ONLY_NOTE = 'Does not apply to ML-KEM keys, which only encrypt keys. It is left out of a certificate for such a key automatically.';

/** A usage's asterisk note. */
export const keyUsageKeyNote = (usage: string): string => KEY_USAGE_KEY_NOTES[usage] ?? ML_KEM_ONLY_NOTE;

/** One listed usage as the Profiles page shows it: its label, and whether it is marked with an asterisk and why. */
export interface FittedKeyUsage {
    value: string;
    label: string;
    marked: boolean;
    note?: string;
}

/**
 * A profile's key usages as the list, the side panel and the profile's page show them: a usage
 * none of the allowed keys can carry is left out, one only some can carry is marked, the rest
 * are shown as they are.
 */
export function fittedKeyUsages(
    usages: readonly string[], allowedKeyAlgorithms: unknown, isCaProfile: boolean, label: (v: string) => string,
): FittedKeyUsage[] {
    const out: FittedKeyUsage[] = [];
    for (const u of usages) {
        const carriage = usageCarriage(u, allowedKeyAlgorithms, isCaProfile);
        if (carriage === 'none') continue;
        out.push(carriage === 'some' ? { value: u, label: label(u), marked: true, note: keyUsageKeyNote(u) } : { value: u, label: label(u), marked: false });
    }
    return out;
}

/** The text of fitted usages, an asterisk after each marked one: "Digital Signature, Key Encipherment*". */
export const fittedKeyUsagesText = (usages: readonly FittedKeyUsage[]): string =>
    usages.map((u) => (u.marked ? `${u.label}*` : u.label)).join(', ');

/**
 * Whether the editor marks a usage's checkbox: it depends on the key for some key (the three
 * encipherment and agreement usages always), or the form's allowed keys leave it out for some.
 * The editor keeps every checkbox, since the allowed keys can change.
 */
export const editorMarksUsage = (usage: string, allowedKeyAlgorithms: unknown, isCaProfile: boolean): boolean =>
    !isCaProfile && (usage in KEY_USAGE_KEY_NOTES || usageCarriage(usage, allowedKeyAlgorithms, false) !== 'all');
