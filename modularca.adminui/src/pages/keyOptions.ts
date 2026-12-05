import type { ServerKeyOption, ServerKeyRefusal } from '@shared/generated';
import {
    COMPOSITE_HIGH_COMPUTE_NOTICE, COMPOSITE_WHAT_IT_IS,
    compositeDescription, compositeDetail, compositeOptionLabel, isCompositeMlDsa, isHighComputeComposite,
} from '@shared/compositeMlDsa';
import { SLH_DSA_HIGH_COMPUTE_NOTICE, isHighComputeSlhDsa, isSlhDsa } from '@shared/slhDsa';
import { type DefaultKeyFamilyName, familyOptionLabel, orderByFamily } from '@shared/keyFamily';
import { ML_KEM_SUBJECT_KEY_HINT, isMlKem } from '@shared/mlKem';

/**
 * The key choice of the certificate request form's "Generate key pair" path. The server says
 * which keys the chosen signing profile and certificate profile accept (`key-options`); this
 * turns that list into the two pickers and keeps the choice inside it. No React here, so it is
 * covered by tests/modularca.web.tests.
 */

export interface KeyChoice {
    algorithm: string;
    /** The RSA size or ECDSA curve; null for an algorithm that has neither. */
    keySize: string | null;
}

type KeyLike = { algorithm: string; keySize?: string | null };

/**
 * The algorithms offered, each once: in the server's order while the instance's default key
 * family is classical, and the post-quantum ones first once it is post-quantum.
 */
export function offeredAlgorithms(options: readonly ServerKeyOption[], family: DefaultKeyFamilyName = 'Classical'): string[] {
    return orderByFamily([...new Set(options.map((o) => o.algorithm))], (a) => a, family);
}

/** The sizes or curves offered for an algorithm; empty for one that has none. */
export function offeredSizes(options: readonly ServerKeyOption[], algorithm: string): string[] {
    return options.filter((o) => o.algorithm === algorithm && o.keySize != null).map((o) => o.keySize as string);
}

/** The offered key a choice names, if it is offered. */
export function findOption(options: readonly ServerKeyOption[], choice: KeyChoice | null): ServerKeyOption | undefined {
    if (!choice) return undefined;
    return options.find((o) => o.algorithm === choice.algorithm && (o.keySize ?? null) === choice.keySize);
}

/**
 * The choice to hold once the offered keys are known: the current one while it is offered,
 * else the first size of the same algorithm, else the key the server prefers (`preferred` of
 * `key-options`: ML-DSA-65 under the post-quantum default where the profiles accept it), else the
 * first key offered that is not ML-KEM. An ML-KEM key is held only once the requester chose it:
 * it is never pre-selected, so a pair that offers only ML-KEM keys starts with none. Null when
 * nothing is held.
 */
export function settleKeyChoice(options: readonly ServerKeyOption[], current: KeyChoice | null, preferred?: KeyLike | null): KeyChoice | null {
    const kept = findOption(options, current)
        ?? (current ? options.find((o) => o.algorithm === current.algorithm) : undefined)
        ?? (preferred && !isMlKem(preferred.algorithm) ? findOption(options, { algorithm: preferred.algorithm, keySize: preferred.keySize ?? null }) : undefined)
        ?? options.find((o) => !isMlKem(o.algorithm));
    return kept ? { algorithm: kept.algorithm, keySize: kept.keySize ?? null } : null;
}

/** Whether the chosen key is one that cannot sign, so the server makes no CSR for it. */
export const choiceSignsNoRequest = (choice: KeyChoice | null): boolean => !!choice && isMlKem(choice.algorithm);

/** The choice after the algorithm picker changes: that algorithm's first offered key. */
export function chooseAlgorithm(options: readonly ServerKeyOption[], algorithm: string): KeyChoice | null {
    const first = options.find((o) => o.algorithm === algorithm);
    return first ? { algorithm, keySize: first.keySize ?? null } : null;
}

/**
 * `keySize` as the request handlers read it: the algorithm's own name where there is no size,
 * which is every algorithm but RSA and ECDSA, a Composite ML-DSA one included.
 */
export function requestKeySize(choice: KeyChoice): string {
    return choice.keySize ?? choice.algorithm;
}

/** "RSA 2048", "ECDSA P-256", "Ed25519"; a Composite ML-DSA key by what it is made of. */
export function keyLabel(key: KeyLike): string {
    if (isCompositeMlDsa(key.algorithm)) return compositeDescription(key.algorithm);
    return key.keySize ? `${key.algorithm} ${key.keySize}` : key.algorithm;
}

/**
 * An algorithm as the picker's option reads: a composite by what it is made of, an SLH-DSA "S"
 * set with "(high compute)", any other by its name; and a classical one with "(classical)" once
 * the instance's default key family is post-quantum.
 */
export function algorithmOptionLabel(algorithm: string, family: DefaultKeyFamilyName = 'Classical'): string {
    const label = isSlhDsa(algorithm) && isHighComputeSlhDsa(algorithm) ? `${algorithm} (high compute)` : compositeOptionLabel(algorithm);
    return familyOptionLabel(algorithm, label, family);
}

/** The amber warning under the picker while a composite key is chosen for a certificate. */
export const COMPOSITE_SUBJECT_KEY_WARNING =
    'Composite ML-DSA is experimental. Only software that knows the algorithm can use or check a certificate with this key, '
    + 'and it has not been tested in any browser. Choose it only for clients you have tested.';

/**
 * The lines under the algorithm picker for the chosen key: nothing for a classical, ML-DSA or
 * SLH-DSA "F" key; the high compute notice for an SLH-DSA "S" set; for an ML-KEM key, what such a
 * key is for; for a composite, its name with what it is made of, the warning, and the high compute
 * notice when its RSA half makes it slow to generate.
 */
export function keyChoiceHints(choice: KeyChoice | null): { tone: 'muted' | 'warn'; text: string }[] {
    if (choice && isSlhDsa(choice.algorithm) && isHighComputeSlhDsa(choice.algorithm)) return [{ tone: 'warn', text: SLH_DSA_HIGH_COMPUTE_NOTICE }];
    if (choice && isMlKem(choice.algorithm)) return [{ tone: 'muted', text: ML_KEM_SUBJECT_KEY_HINT }];
    if (!choice || !isCompositeMlDsa(choice.algorithm)) return [];
    const hints: { tone: 'muted' | 'warn'; text: string }[] = [
        { tone: 'muted', text: `${choice.algorithm}: ${compositeDetail(choice.algorithm)}. ${COMPOSITE_WHAT_IT_IS}` },
        { tone: 'warn', text: COMPOSITE_SUBJECT_KEY_WARNING },
    ];
    if (isHighComputeComposite(choice.algorithm)) hints.push({ tone: 'warn', text: COMPOSITE_HIGH_COMPUTE_NOTICE });
    return hints;
}

/** The refused keys under the reason each was refused for, reasons in first-seen order. */
export function groupRefusals(refused: readonly ServerKeyRefusal[]): { reason: string; keys: string[] }[] {
    const groups = new Map<string, string[]>();
    for (const r of refused) {
        const keys = groups.get(r.reason) ?? [];
        keys.push(keyLabel(r));
        groups.set(r.reason, keys);
    }
    return [...groups].map(([reason, keys]) => ({ reason, keys }));
}
