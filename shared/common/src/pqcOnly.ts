/*
 * PQC Only mode: what counts as post-quantum where a space or the whole instance is in the mode.
 * The server's predicate is PqcOnlyPolicy (ModularCA.Shared/Utils/PqcOnlyPolicy.cs);
 * PqcOnlyConsoleListTests holds this list and the composite switch equal to it.
 *
 * Admitted: the pure post-quantum names below and every Composite ML-DSA algorithm. Anything else,
 * an unknown or symmetric name included, is not: the rule fails closed. An ML-KEM key is a subject
 * key only and never a CA key.
 */
import { isCompositeMlDsa } from './compositeMlDsa';
import { isMlKem } from './mlKem';

/** Whether a Composite ML-DSA algorithm counts as post-quantum (PqcOnlyPolicy.AdmitsComposite). */
export const PQC_ONLY_ADMITS_COMPOSITE = true;

/**
 * The pure post-quantum names the server admits, as it spells them: the three ML-DSA sets, the
 * twelve SLH-DSA sets, the three ML-KEM sets and the family names the key policy takes.
 */
export const PQC_ONLY_ALGORITHMS = [
    'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
    'SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-128S', 'SLH-DSA-SHA2-192F', 'SLH-DSA-SHA2-192S', 'SLH-DSA-SHA2-256F', 'SLH-DSA-SHA2-256S',
    'SLH-DSA-SHAKE-128F', 'SLH-DSA-SHAKE-128S', 'SLH-DSA-SHAKE-192F', 'SLH-DSA-SHAKE-192S', 'SLH-DSA-SHAKE-256F', 'SLH-DSA-SHAKE-256S',
    'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024',
    'ML-DSA', 'DILITHIUM', 'SLH-DSA', 'SPHINCSPLUS',
] as const;

const ADMITTED = new Set<string>(PQC_ONLY_ALGORITHMS.map((name) => name.toUpperCase()));

/** Whether a key or signature algorithm, by name in any case, is post-quantum for PQC Only. */
export function isPqcOnlyAlgorithm(algorithm: string | null | undefined): boolean {
    const name = (algorithm ?? '').trim();
    if (name === '') return false;
    if (isCompositeMlDsa(name)) return PQC_ONLY_ADMITS_COMPOSITE;
    return ADMITTED.has(name.toUpperCase());
}

/** Whether a CA in a PQC Only scope may have this key: post-quantum and able to sign, so never ML-KEM. */
export const isPqcOnlyCaKey = (algorithm: string | null | undefined): boolean =>
    isPqcOnlyAlgorithm(algorithm) && !isMlKem(algorithm);

/** The entries of an allow-list that are post-quantum, in their order (PqcOnlyPolicy.Narrow). */
export const pqcOnlyNarrow = (allowList: readonly string[] | null | undefined): string[] =>
    (allowList ?? []).filter(isPqcOnlyAlgorithm);

/** The entries pqcOnlyNarrow drops, in their order (PqcOnlyPolicy.Classical). */
export const pqcOnlyClassical = (allowList: readonly string[] | null | undefined): string[] =>
    (allowList ?? []).filter((name) => !isPqcOnlyAlgorithm(name));
