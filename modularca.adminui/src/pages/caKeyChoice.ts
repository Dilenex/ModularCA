/**
 * What the Create CA panel derives from the key algorithm it holds: whether a size is asked for,
 * what is sent as the size, and what is said under the selector. Free of React so the web tests
 * cover it.
 *
 * The selector's values are the names the API takes: `RSA` and `ECDSA` with a size, and every
 * other algorithm whole (`Ed25519`, `ML-DSA-65`, an SLH-DSA set, a Composite ML-DSA product name).
 */
import { SLH_DSA_HIGH_COMPUTE_NOTICE, SLH_DSA_SETS, isHighComputeSlhDsa, isSlhDsa, slhDsaSetLabel } from '@shared/slhDsa';
import {
    COMPOSITE_CA_WARNING, COMPOSITE_FAMILY_LABEL, COMPOSITE_HIGH_COMPUTE_NOTICE, COMPOSITE_WHAT_IT_IS, CONSOLE_COMPOSITE_ALGORITHMS,
    compositeDetail, compositeOptionLabel, isCompositeMlDsa, isHighComputeComposite,
} from '@shared/compositeMlDsa';
import { type DefaultKeyFamilyName, POST_QUANTUM_DEFAULT_ALGORITHM, defaultKeyFamilyOf, familyOptionLabel } from '@shared/keyFamily';

export interface CaKeyOption {
    /** The name the API takes. */
    value: string;
    label: string;
}

/** A run of options in the selector; one with a label is shown as a group under it. */
export interface CaKeyOptionGroup {
    label?: string;
    options: CaKeyOption[];
}

const CLASSICAL_CA_KEYS = ['RSA', 'ECDSA', 'Ed25519'] as const;
const ML_DSA_SETS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'] as const;

/**
 * The key algorithm selector of the Create CA panel. While the instance's default is classical:
 * RSA, ECDSA and Ed25519, then ML-DSA, the twelve SLH-DSA sets and the composites, as the panel
 * always listed them. With the post-quantum default: ML-DSA, SLH-DSA and the composites first,
 * then the three classical algorithms, each saying "(classical)". In a scope in PQC Only mode
 * (`pqcOnly`), the classical algorithms are not offered.
 */
export function caKeyAlgorithmGroups(defaultFamily: DefaultKeyFamilyName, pqcOnly = false): CaKeyOptionGroup[] {
    const classical: CaKeyOption[] = CLASSICAL_CA_KEYS.map((value) => ({ value, label: familyOptionLabel(value, value, defaultFamily) }));
    const postQuantum: CaKeyOption[] = [
        ...ML_DSA_SETS.map((value) => ({ value, label: value })),
        ...SLH_DSA_SETS.map((value) => ({ value, label: slhDsaSetLabel(value) })),
    ];
    const composite: CaKeyOptionGroup = {
        label: COMPOSITE_FAMILY_LABEL,
        options: CONSOLE_COMPOSITE_ALGORITHMS.map((value) => ({ value, label: compositeOptionLabel(value) })),
    };
    if (pqcOnly) return [{ options: postQuantum }, composite];
    return defaultFamily === 'PostQuantum'
        ? [{ options: postQuantum }, composite, { options: classical }]
        : [{ options: [...classical, ...postQuantum] }, composite];
}

/**
 * The key the Create CA panel pre-selects, from `GET /api/v1/admin/authorities/key-defaults`:
 * ECDSA P-384, or ML-DSA-65 once the instance's default is post-quantum or the answer says the
 * scope asked about is in PQC Only mode. An answer that is missing or not understood is the
 * classical one, which is the server's when unset.
 */
export function newCaKeyDefault(answer: unknown): { family: DefaultKeyFamilyName; algorithm: string; keySize: string } {
    const family = (answer as { pqcOnly?: unknown } | null | undefined)?.pqcOnly === true
        ? 'PostQuantum'
        : defaultKeyFamilyOf((answer as { defaultKeyFamily?: unknown } | null | undefined)?.defaultKeyFamily);
    return family === 'PostQuantum'
        ? { family, algorithm: POST_QUANTUM_DEFAULT_ALGORITHM, keySize: '0' }
        : { family, algorithm: 'ECDSA', keySize: '384' };
}

/** ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and Composite ML-DSA (RFC 10073). */
export const isPostQuantumKey = (algorithm: string): boolean =>
    algorithm.toUpperCase().startsWith('ML-DSA') || isSlhDsa(algorithm) || isCompositeMlDsa(algorithm);

/** Whether the algorithm takes a size or a curve: RSA and ECDSA do, and nothing else. */
export const hasKeySize = (algorithm: string): boolean => algorithm === 'RSA' || algorithm === 'ECDSA';

/**
 * `keySize` as the create request carries it. A composite has none and sends 0; the server
 * ignores the number for every algorithm but RSA and ECDSA.
 */
export const requestedKeySize = (algorithm: string, keySize: string): number =>
    isCompositeMlDsa(algorithm) ? 0 : parseInt(keySize, 10);

/** Under the selector while RSA, ECDSA or Ed25519 is chosen. */
export const CLASSICAL_KEY_HINT =
    'RSA and ECDSA are validated everywhere; Ed25519 by most current software. ML-DSA, SLH-DSA and Composite ML-DSA are post-quantum and almost nothing validates them yet.';

/** Under the selector while ML-DSA or SLH-DSA is chosen. */
export const POST_QUANTUM_KEY_WARNING =
    'ML-DSA and SLH-DSA are post-quantum. Few browsers accept an ML-DSA chain, none has been tested with SLH-DSA, and much PKI tooling cannot parse certificates this CA signs. Use them for a lab or a dedicated PQ hierarchy.';

export interface KeyAlgorithmHint {
    tone: 'muted' | 'warn';
    text: string;
}

/**
 * The lines under the key algorithm selector, in order. A composite is named by what it is made
 * of, then carries its own warning; one that is slow to generate carries the high compute notice.
 */
export function keyAlgorithmHints(algorithm: string): KeyAlgorithmHint[] {
    if (isCompositeMlDsa(algorithm)) {
        const hints: KeyAlgorithmHint[] = [
            { tone: 'muted', text: `${algorithm}: ${compositeDetail(algorithm)}. ${COMPOSITE_WHAT_IT_IS}` },
            { tone: 'warn', text: COMPOSITE_CA_WARNING },
        ];
        if (isHighComputeComposite(algorithm)) hints.push({ tone: 'warn', text: COMPOSITE_HIGH_COMPUTE_NOTICE });
        return hints;
    }
    if (isPostQuantumKey(algorithm)) {
        const hints: KeyAlgorithmHint[] = [{ tone: 'warn', text: POST_QUANTUM_KEY_WARNING }];
        if (isHighComputeSlhDsa(algorithm)) hints.push({ tone: 'warn', text: SLH_DSA_HIGH_COMPUTE_NOTICE });
        return hints;
    }
    return [{ tone: 'muted', text: CLASSICAL_KEY_HINT }];
}
