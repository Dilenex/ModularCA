/*
 * The instance's default key family (CertPolicy.DefaultKeyFamily on the server): which key a form
 * pre-selects when none is chosen. One place for the setup wizard, the console's CA form, the
 * certificate request form and the Settings page. It decides a default and the order of a list;
 * it never removes an option.
 */
import { isCompositeMlDsa } from './compositeMlDsa';
import { isSlhDsa } from './slhDsa';

/** The two values, as the server spells them. Unset is Classical. */
export type DefaultKeyFamilyName = 'Classical' | 'PostQuantum';

export const DEFAULT_KEY_FAMILIES: readonly DefaultKeyFamilyName[] = ['Classical', 'PostQuantum'];

/** The post-quantum default: ML-DSA-65 (KeyFamilyDefaults.PostQuantumAlgorithm on the server). */
export const POST_QUANTUM_DEFAULT_ALGORITHM = 'ML-DSA-65';

/** Anything that is not PostQuantum, spelled so, reads as Classical: the server's value when unset. */
export const defaultKeyFamilyOf = (value: unknown): DefaultKeyFamilyName => (value === 'PostQuantum' ? 'PostQuantum' : 'Classical');

/** ML-DSA (FIPS 204), SLH-DSA (FIPS 205) and Composite ML-DSA (RFC 10073), by name or by family name. */
export const isPostQuantumAlgorithm = (algorithm: string): boolean =>
    algorithm.toUpperCase().startsWith('ML-DSA') || isSlhDsa(algorithm) || isCompositeMlDsa(algorithm)
    || algorithm.toLowerCase() === 'composite ml-dsa';

/** RSA, ECDSA, Ed25519, Ed448: every algorithm a form offers that is not post-quantum. */
export const isClassicalAlgorithm = (algorithm: string): boolean => !isPostQuantumAlgorithm(algorithm);

/**
 * An option's label under a default: unchanged while the default is classical, and with
 * "(classical)" after a classical algorithm once it is post-quantum. A label that already ends in
 * a parenthesis takes the word inside it: "Ed25519 (classical, not trusted by browsers as a root)".
 */
export function familyOptionLabel(algorithm: string, label: string, family: DefaultKeyFamilyName): string {
    if (family !== 'PostQuantum' || !isClassicalAlgorithm(algorithm)) return label;
    const open = label.lastIndexOf(' (');
    return open > 0 && label.endsWith(')')
        ? `${label.slice(0, open)} (classical, ${label.slice(open + 2)}`
        : `${label} (classical)`;
}

/**
 * A list in the order a form shows it: as given while the default is classical, and the
 * post-quantum algorithms first, then the classical ones, once it is post-quantum. The order
 * inside each half is kept.
 */
export function orderByFamily<T>(items: readonly T[], algorithmOf: (item: T) => string, family: DefaultKeyFamilyName): T[] {
    if (family !== 'PostQuantum') return [...items];
    return [...items.filter((i) => isPostQuantumAlgorithm(algorithmOf(i))), ...items.filter((i) => isClassicalAlgorithm(algorithmOf(i)))];
}

/** The label of the wizard's control and the name of the Settings field. */
export const DEFAULT_TO_POST_QUANTUM_LABEL = 'Default to post-quantum keys';

/** Under the control, in both places: what the default changes and what it leaves alone. */
export const DEFAULT_KEY_FAMILY_HINT =
    'Pre-selects ML-DSA-65 for a new CA, and for a generated certificate key where its profile allows it. '
    + 'Classical algorithms stay selectable. Profiles, existing CAs, the Web TLS certificate and SSH are not changed.';

/**
 * The amber warning wherever a post-quantum root or the post-quantum default is chosen: the setup
 * wizard's root CA step and review, and the Settings control. What issues the console's
 * certificate under such a root is not decided here, and the text does not say.
 */
export const POST_QUANTUM_ROOT_CONSOLE_WARNING =
    "With a post-quantum root, no browser can validate the console's own certificate, and on Windows certificate sign-in "
    + 'and mutual TLS do not complete. A classical certificate for the console has to come from somewhere else.';
