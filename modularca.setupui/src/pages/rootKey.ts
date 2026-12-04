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
import { SLH_DSA_SHA2_VARIANTS, isHighComputeSlhDsa, slhDsaSetOfVariant } from '@shared/slhDsa';
import {
    COMPOSITE_FAMILY, CONSOLE_COMPOSITE_ALGORITHMS, DEFAULT_COMPOSITE_ALGORITHM,
    algorithmDisplay, compositeOptionLabel, isCompositeMlDsa,
} from '@shared/compositeMlDsa';

export type KeyAlgorithm = 'ECDSA' | 'RSA' | 'Ed25519' | 'ML-DSA' | 'SLH-DSA' | typeof COMPOSITE_FAMILY;

/** The variants each family offers, in the order the form lists them; none for Ed25519. */
export const ROOT_KEY_VARIANTS: Record<KeyAlgorithm, string[]> = {
    ECDSA: ['256', '384', '521'],
    // No 2048: a new CA's RSA key is at least 3072 bits (the server refuses a smaller one).
    RSA: ['3072', '4096', '7680', '8192'],
    Ed25519: [],
    'ML-DSA': ['44', '65', '87'],
    // The six SHA2 sets, from the list the console shares; kept here as variants ("192s").
    'SLH-DSA': [...SLH_DSA_SHA2_VARIANTS],
    // The six composites the console offers for a CA, by name.
    [COMPOSITE_FAMILY]: [...CONSOLE_COMPOSITE_ALGORITHMS],
};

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

/** Whether the family is a post-quantum one, which no browser accepts as a root. */
export const isPostQuantumRoot = (family: string): boolean =>
    family === 'ML-DSA' || family === 'SLH-DSA' || family === COMPOSITE_FAMILY;

/** The label of the control beside the family: a composite has an algorithm to choose, not a size. */
export const rootKeyVariantLabel = (family: string): string => (family === COMPOSITE_FAMILY ? 'Algorithm' : 'Key Size');

/** One variant as an option reads, with "(high compute)" on the slow ones. */
export function rootKeyVariantOptionLabel(family: string, variant: string): string {
    if (family === COMPOSITE_FAMILY) return compositeOptionLabel(variant);
    const slow = variant === '7680' || variant === '8192' || (family === 'SLH-DSA' && isHighComputeSlhDsa(variant));
    return slow ? `${variant} (high compute)` : variant;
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
