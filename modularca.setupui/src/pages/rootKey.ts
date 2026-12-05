/*
 * The root CA key the wizard holds, and what it sends. The wizard keeps a family and, beside it,
 * a variant in its key size field: a size for RSA, a curve size for ECDSA, a parameter set for
 * ML-DSA ("65") and SLH-DSA ("192s"), and for Composite ML-DSA the algorithm's own name. No React
 * here, so tests/modularca.web.tests covers it.
 *
 * KeyGenerationUtil on the server picks the parameter set from the ALGORITHM NAME, not from the
 * key size, and falls back to the weakest set for a name it does not know: the wizard once sent
 * the bare family and the variant apart, so SLH-DSA-256s made a 128f key and ML-DSA-87 an
 * ML-DSA-65 key. The name sent is therefore always the whole one.
 */
import { SLH_DSA_VARIANTS, isHighComputeSlhDsa, slhDsaSetOfVariant, slhDsaVariantName } from '@shared/slhDsa';
import {
    COMPOSITE_FAMILY, COMPOSITE_FAMILY_LABEL, CONSOLE_COMPOSITE_ALGORITHMS, DEFAULT_COMPOSITE_ALGORITHM,
    algorithmDisplay, compositeOptionLabel, isCompositeMlDsa,
} from '@shared/compositeMlDsa';
import { type DefaultKeyFamilyName, defaultKeyFamilyOf, familyOptionLabel, orderByFamily } from '@shared/keyFamily';

export type KeyAlgorithm = 'ECDSA' | 'RSA' | 'Ed25519' | 'ML-DSA' | 'SLH-DSA' | typeof COMPOSITE_FAMILY;

/** The variants each family offers, in the order the form lists them; none for Ed25519. */
export const ROOT_KEY_VARIANTS: Record<KeyAlgorithm, string[]> = {
    ECDSA: ['256', '384', '521'],
    // No 2048: a new CA's RSA key is at least 3072 bits (the server refuses a smaller one).
    RSA: ['3072', '4096', '7680', '8192'],
    Ed25519: [],
    'ML-DSA': ['44', '65', '87'],
    // The twelve sets, from the list the console shares; kept here as variants ("192s", "shake-192s").
    'SLH-DSA': [...SLH_DSA_VARIANTS],
    // The six composites the console offers for a CA, by name.
    [COMPOSITE_FAMILY]: [...CONSOLE_COMPOSITE_ALGORITHMS],
};

/** The families as the selector lists them while the default is classical, with the label each has always had. */
const ROOT_KEY_FAMILIES: readonly { value: KeyAlgorithm; label: string }[] = [
    { value: 'ECDSA', label: 'ECDSA (recommended)' },
    { value: 'RSA', label: 'RSA' },
    { value: 'Ed25519', label: 'Ed25519 (not trusted by browsers as a root)' },
    { value: 'ML-DSA', label: 'ML-DSA (FIPS 204 — Post-Quantum, few browsers)' },
    { value: 'SLH-DSA', label: 'SLH-DSA (FIPS 205 — Post-Quantum, untested in browsers)' },
    { value: COMPOSITE_FAMILY, label: COMPOSITE_FAMILY_LABEL },
];

/**
 * The key algorithm selector's options. While the default is classical they are the six, as
 * they always were. With the post-quantum default the three post-quantum families come first
 * and each classical one says "(classical)"; ECDSA is no longer called recommended.
 */
export function rootKeyFamilyOptions(defaultFamily: DefaultKeyFamilyName): { value: KeyAlgorithm; label: string }[] {
    if (defaultFamily !== 'PostQuantum') return [...ROOT_KEY_FAMILIES];
    return orderByFamily(ROOT_KEY_FAMILIES, (o) => o.value, defaultFamily)
        .map((o) => ({ value: o.value, label: familyOptionLabel(o.value, o.value === 'ECDSA' ? 'ECDSA' : o.label, defaultFamily) }));
}

/** The root key the wizard pre-selects under each default: ECDSA P-384, or ML-DSA-65. */
export function defaultRootKey(defaultFamily: DefaultKeyFamilyName): { keyAlgorithm: KeyAlgorithm; keySize: string } {
    return defaultFamily === 'PostQuantum' ? { keyAlgorithm: 'ML-DSA', keySize: '65' } : { keyAlgorithm: 'ECDSA', keySize: '384' };
}

/**
 * The root step's data after "Default to post-quantum keys" is ticked or cleared. Ticking
 * pre-selects ML-DSA-65 for the root. Clearing puts the root back to ECDSA P-384 only while it
 * is still the ML-DSA-65 the tick selected: a root the operator chose since is left alone.
 */
export function withDefaultKeyFamily<T extends { keyAlgorithm: KeyAlgorithm; keySize: string }>(
    root: T, defaultFamily: DefaultKeyFamilyName): T & { defaultKeyFamily: DefaultKeyFamilyName } {
    const preselected = defaultRootKey('PostQuantum');
    const untouched = root.keyAlgorithm === preselected.keyAlgorithm && root.keySize === preselected.keySize;
    const key = defaultFamily === 'PostQuantum' ? preselected : untouched ? defaultRootKey('Classical') : {};
    return { ...root, ...key, defaultKeyFamily: defaultFamily };
}

/**
 * Whether the root step and the review show the warning about the console's own certificate:
 * the root is post-quantum, or the instance is to default to post-quantum keys.
 */
export const showsConsoleCertificateWarning = (family: string, defaultFamily: unknown): boolean =>
    isPostQuantumRoot(family) || defaultKeyFamilyOf(defaultFamily) === 'PostQuantum';

/** The default key family as the review page names it. */
export const defaultKeyFamilySummary = (defaultFamily: unknown): string =>
    (defaultKeyFamilyOf(defaultFamily) === 'PostQuantum' ? 'Post-quantum (ML-DSA-65)' : 'Classical');

/** The variant selected when a family is chosen; empty for a family that has none. */
export function defaultRootKeyVariant(family: KeyAlgorithm): string {
    switch (family) {
        case 'ECDSA': return '384';
        case 'RSA': return '4096';
        case 'ML-DSA': return '65';
        case 'SLH-DSA': return '128f';
        case COMPOSITE_FAMILY: return DEFAULT_COMPOSITE_ALGORITHM;
        default: return '';
    }
}

/** Whether the family is a post-quantum one, which few browsers accept as a root (ML-DSA) or none has been tested with (SLH-DSA, composite). */
export const isPostQuantumRoot = (family: string): boolean =>
    family === 'ML-DSA' || family === 'SLH-DSA' || family === COMPOSITE_FAMILY;

/** The label of the control beside the family: a composite has an algorithm to choose, not a size. */
export const rootKeyVariantLabel = (family: string): string => (family === COMPOSITE_FAMILY ? 'Algorithm' : 'Key Size');

/**
 * One variant as an option reads, with "(high compute)" on the slow ones. An SLH-DSA variant
 * reads as its hash and set, "SHA2-192S" or "SHAKE-192S", since the twelve differ in both.
 */
export function rootKeyVariantOptionLabel(family: string, variant: string): string {
    if (family === COMPOSITE_FAMILY) return compositeOptionLabel(variant);
    const slow = variant === '7680' || variant === '8192' || (family === 'SLH-DSA' && isHighComputeSlhDsa(variant));
    const name = family === 'SLH-DSA' ? slhDsaVariantName(variant) : variant;
    return slow ? `${name} (high compute)` : name;
}

/**
 * The fully qualified algorithm name for a family and its variant: `ML-DSA-87`,
 * `SLH-DSA-SHA2-256S`, or the composite's own name. RSA, ECDSA and Ed25519 are their own names.
 */
export function qualifyPqcAlgorithm(algorithm: string, keySize: string): string {
    const variant = (keySize || '').trim();
    if (algorithm === COMPOSITE_FAMILY) return isCompositeMlDsa(variant) ? variant : DEFAULT_COMPOSITE_ALGORITHM;
    if (!variant) return algorithm;
    if (algorithm === 'ML-DSA') return `ML-DSA-${variant}`;
    if (algorithm === 'SLH-DSA') return slhDsaSetOfVariant(variant);
    return algorithm;
}

/**
 * The two fields of the setup request that carry the root key. A composite goes as its product
 * name with no size; every other family keeps what it sent before, the raw variant string, which
 * the server parses (SetupKeySizeParser), and null where there is none (Ed25519).
 */
export function rootKeyRequest(family: string, keySize: string): { keyAlgorithm: string; keySize: string | null } {
    const keyAlgorithm = qualifyPqcAlgorithm(family, keySize || '');
    return { keyAlgorithm, keySize: family === COMPOSITE_FAMILY ? null : (keySize || null) };
}

/**
 * The root key on the review page: the algorithm, a composite with what it is made of, and the
 * size on its own row where the family has a size and not a parameter set carried in the name.
 */
export function rootKeySummary(family: string, keySize: string): { algorithm: string; keySize: string | null; experimental: boolean } {
    const name = qualifyPqcAlgorithm(family, keySize || '');
    if (family === COMPOSITE_FAMILY) return { algorithm: algorithmDisplay(name), keySize: null, experimental: true };
    return { algorithm: name, keySize: keySize || null, experimental: false };
}
