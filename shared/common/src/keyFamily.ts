/*
 * The instance's default key family (CertPolicy.DefaultKeyFamily on the server): which key a form
 * pre-selects when none is chosen. One place for the setup wizard, the console's CA form, the
 * certificate request form and the Settings page. It decides a default and the order of a list;
 * it never removes an option.
 */
import { isCompositeMlDsa } from './compositeMlDsa';
import { ML_KEM_FAMILY, isMlKem } from './mlKem';
import { isSlhDsa } from './slhDsa';

/** The two values, as the server spells them. Unset is Classical. */
export type DefaultKeyFamilyName = 'Classical' | 'PostQuantum';

export const DEFAULT_KEY_FAMILIES: readonly DefaultKeyFamilyName[] = ['Classical', 'PostQuantum'];

/** The post-quantum default: ML-DSA-65 (KeyFamilyDefaults.PostQuantumAlgorithm on the server). */
export const POST_QUANTUM_DEFAULT_ALGORITHM = 'ML-DSA-65';

/** Anything that is not PostQuantum, spelled so, reads as Classical: the server's value when unset. */
export const defaultKeyFamilyOf = (value: unknown): DefaultKeyFamilyName => (value === 'PostQuantum' ? 'PostQuantum' : 'Classical');

/**
 * ML-DSA (FIPS 204), SLH-DSA (FIPS 205), Composite ML-DSA (RFC 10073) and ML-KEM (FIPS 203), by
 * name or by family name. The default never pre-selects ML-KEM (the server's key options never
 * name it as preferred); this only labels and orders it.
 */
export const isPostQuantumAlgorithm = (algorithm: string): boolean =>
    algorithm.toUpperCase().startsWith('ML-DSA') || isSlhDsa(algorithm) || isCompositeMlDsa(algorithm)
    || algorithm.toLowerCase() === 'composite ml-dsa' || isMlKem(algorithm) || algorithm.trim().toUpperCase() === ML_KEM_FAMILY;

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
 * wizard's root CA step and review, and the Settings control. It says what was seen (December
 * 2026; the versions are in the documentation's overview) and names no other source for the
 * console's certificate.
 */
export const POST_QUANTUM_ROOT_CONSOLE_WARNING =
    'With a post-quantum root, few browsers can open the console: Edge on Windows 11 did under an ML-DSA root, Firefox did not, '
    + 'and SLH-DSA and composite roots are untested. On Windows, certificate sign-in and mutual TLS do not complete.';

/**
 * The amber warning in the setup wizard where a post-quantum root, or a post-quantum key for the
 * console's own certificate, is chosen: what it does to devices that enroll. The protocols it
 * names are the ones the server answers only over HTTPS (HttpSchemeEnforcementMiddleware).
 */
export const POST_QUANTUM_ENROLLMENT_WARNING =
    "SCEP, EST, ACME, CMP and Windows autoenrollment run only over HTTPS. While the console's certificate has a post-quantum key or chain, "
    + 'devices without post-quantum TLS cannot connect or enroll, until an all-classical certificate replaces it.';

/**
 * The amber warning wherever an ML-DSA key is chosen for the console's own (Web TLS) certificate:
 * the setup wizard's Web TLS step and the console's reissue form. The way back it names is the
 * replacement at start, which issues an ECDSA certificate when the file is missing.
 */
export const ML_DSA_CONSOLE_KEY_WARNING =
    'Only some browsers can open the console over an ML-DSA certificate: Chrome and Edge on Windows 11 were seen to, Firefox was not. '
    + 'If locked out, move config/api-tls.pfx aside on the host and restart for an ECDSA certificate.';

/**
 * The amber warning in the setup wizard's Web TLS step while SLH-DSA is chosen. The step offers
 * it; the console's reissue form does not.
 */
export const SLH_DSA_CONSOLE_KEY_WARNING =
    'SLH-DSA has not been tested in any browser. This server puts an SLH-DSA console certificate in service only if it can '
    + 'present it in a test handshake; otherwise the console stays on its temporary certificate.';
