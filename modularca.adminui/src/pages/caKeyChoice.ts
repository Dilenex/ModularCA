/**
 * What the Create CA panel derives from the key algorithm it holds: whether a size is asked for,
 * what is sent as the size, and what is said under the selector. Free of React so the web tests
 * cover it.
 *
 * The selector's values are the names the API takes: `RSA` and `ECDSA` with a size, and every
 * other algorithm whole (`Ed25519`, `ML-DSA-65`, an SLH-DSA set, a Composite ML-DSA product name).
 */
import { SLH_DSA_HIGH_COMPUTE_NOTICE, isHighComputeSlhDsa, isSlhDsa } from '@shared/slhDsa';
import {
    COMPOSITE_CA_WARNING, COMPOSITE_HIGH_COMPUTE_NOTICE, COMPOSITE_WHAT_IT_IS,
    compositeDetail, isCompositeMlDsa, isHighComputeComposite,
} from '@shared/compositeMlDsa';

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
    'ML-DSA and SLH-DSA are post-quantum signature schemes. Almost nothing validates them yet: browsers, operating-system trust stores, TLS stacks and most PKI tooling will reject or fail to parse certificates this CA signs. Use them for a lab or a dedicated PQ hierarchy, not for a CA anything in production has to trust.';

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
