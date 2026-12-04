/*
 * Composite ML-DSA (RFC 10073): one key and one signature made of an ML-DSA half and a classical
 * half, both of which must verify. One list and one description for the console's CA form, the
 * profile editor's catalog, the detail views and the setup wizard's root CA step.
 *
 * The list is the one a seeded CA profile names (KeyAlgorithmPolicy.ConsoleCompositeAlgorithms on
 * the server); CompositeConsoleListTests holds the two equal. The API accepts every algorithm of
 * the RFC the server supports, so a stored value outside this list is still described here.
 */

/** The composites the forms offer for a CA, as the server spells them, in the order the forms list them. */
export const CONSOLE_COMPOSITE_ALGORITHMS = [
    'MLDSA65-ECDSA-P256-SHA512', 'MLDSA65-ECDSA-P384-SHA512', 'MLDSA87-ECDSA-P384-SHA512',
    'MLDSA65-Ed25519-SHA512', 'MLDSA65-RSA3072-PSS-SHA512', 'MLDSA65-RSA4096-PSS-SHA512',
] as const;

export type ConsoleCompositeAlgorithm = typeof CONSOLE_COMPOSITE_ALGORITHMS[number];

/** The composite a form selects when the family is chosen. */
export const DEFAULT_COMPOSITE_ALGORITHM: ConsoleCompositeAlgorithm = 'MLDSA65-ECDSA-P384-SHA512';

/** The family's name, and what the certificate list's key algorithm filter sends for it. */
export const COMPOSITE_FAMILY = 'Composite ML-DSA';

/** The family as a form labels it. */
export const COMPOSITE_FAMILY_LABEL = `${COMPOSITE_FAMILY} (experimental)`;

/** What a composite name is made of. */
export interface CompositeParts {
    /** "ML-DSA-65". */
    mlDsa: string;
    /** "ECDSA P-384", "Ed25519", "RSA 3072 PSS", "RSA 2048 PKCS#1 v1.5". */
    classical: string;
    /** "SHA-512", "SHA-256" or "SHAKE256". */
    preHash: string;
    /** The modulus length of the RSA half, or null when the classical half is not RSA. */
    rsaBits: number | null;
}

const SHAPE = /^(?:id-)?MLDSA(44|65|87)-(?:RSA(2048|3072|4096)-(PSS|PKCS15)|ECDSA-(P256|P384|P521|brainpoolP256r1|brainpoolP384r1)|(Ed25519|Ed448))-(SHA256|SHA512|SHAKE256)$/i;

const CURVES: Readonly<Record<string, string>> = {
    p256: 'P-256', p384: 'P-384', p521: 'P-521', brainpoolp256r1: 'brainpoolP256r1', brainpoolp384r1: 'brainpoolP384r1',
};
const PRE_HASHES: Readonly<Record<string, string>> = { sha256: 'SHA-256', sha512: 'SHA-512', shake256: 'SHAKE256' };

/** The parts of a composite name, with or without "id-"; null for any other name. */
export function parseComposite(name: string | null | undefined): CompositeParts | null {
    const m = SHAPE.exec((name ?? '').trim());
    if (!m) return null;
    const [, level, rsaBits, rsaPadding, curve, edwards, preHash] = m;
    const classical = rsaBits
        ? `RSA ${rsaBits} ${rsaPadding.toUpperCase() === 'PSS' ? 'PSS' : 'PKCS#1 v1.5'}`
        : curve
            ? `ECDSA ${CURVES[curve.toLowerCase()]}`
            : edwards.toLowerCase() === 'ed448' ? 'Ed448' : 'Ed25519';
    return {
        mlDsa: `ML-DSA-${level}`,
        classical,
        preHash: PRE_HASHES[preHash.toLowerCase()],
        rsaBits: rsaBits ? Number(rsaBits) : null,
    };
}

/** Whether a name is a Composite ML-DSA algorithm. */
export const isCompositeMlDsa = (name: string | null | undefined): boolean => parseComposite(name) !== null;

/** "ML-DSA-65 with ECDSA P-384". A name of any other shape is returned as it is. */
export function compositeDescription(name: string): string {
    const parts = parseComposite(name);
    return parts ? `${parts.mlDsa} with ${parts.classical}` : name;
}

/** "ML-DSA-65 with ECDSA P-384, SHA-512 pre-hash", for a view with room. Any other name as it is. */
export function compositeDetail(name: string): string {
    const parts = parseComposite(name);
    return parts ? `${parts.mlDsa} with ${parts.classical}, ${parts.preHash} pre-hash` : name;
}

/**
 * Whether a composite takes seconds to generate: one with an RSA half does, as an RSA key of that
 * size does; one with ECDSA or an Edwards curve generates in milliseconds.
 */
export const isHighComputeComposite = (name: string | null | undefined): boolean => parseComposite(name)?.rsaBits != null;

/** A composite as an option reads: what it is made of, with "(high compute)" on the slow ones. Any other name as it is. */
export function compositeOptionLabel(name: string): string {
    if (!isCompositeMlDsa(name)) return name;
    return isHighComputeComposite(name) ? `${compositeDescription(name)} (high compute)` : compositeDescription(name);
}

/** The amber notice shown beside a selected composite with an RSA half. */
export const COMPOSITE_HIGH_COMPUTE_NOTICE =
    'A composite with an RSA half is high compute: its key takes several seconds to generate, as an RSA key of that '
    + 'size does. The ECDSA and Ed25519 composites generate in milliseconds.';

/**
 * A key or signature algorithm as a detail view shows it: a composite by its name and what it is
 * made of; any other algorithm by its name and, when it has one, its size.
 */
export function algorithmDisplay(algorithm: string | null | undefined, keySize?: string | number | null): string {
    const name = (algorithm ?? '').trim();
    if (!name) return '';
    if (isCompositeMlDsa(name)) return `${name} (${compositeDetail(name)})`;
    return [name, keySize].filter((v) => v !== null && v !== undefined && v !== '' && v !== 0 && v !== '0').join(' ');
}

/** The label a view puts beside a CA whose key is a composite. */
export const COMPOSITE_EXPERIMENTAL_LABEL = 'Experimental';

/** What a composite is, in one line, for the hint under a selected one. */
export const COMPOSITE_WHAT_IT_IS = 'One key and one signature: both halves must verify.';

/** The amber warning shown while a composite is selected for a CA. */
export const COMPOSITE_CA_WARNING =
    'Composite ML-DSA is experimental. No browser or mainstream TLS stack validates it, and a client that does not '
    + 'know the algorithm cannot check the certificate at all. On Windows, mutual TLS and certificate sign-in under this CA fail.';
