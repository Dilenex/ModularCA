/*
 * The SLH-DSA (FIPS 205) parameter sets the consoles and the setup wizard offer: one list for the
 * console's CA form, the profile editor's catalog and the wizard's root CA step.
 *
 * These are the twelve sets a profile is seeded with (KeyAlgorithmPolicy.SeededSlhDsaSets on the
 * server), the six SHA2 sets and then the six SHAKE sets; SlhDsaSetListTests holds the two lists
 * equal.
 */

/** The six SHA2 sets, as the server spells them, in the order the forms list them. */
export const SLH_DSA_SHA2_SETS = [
    'SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-128S',
    'SLH-DSA-SHA2-192F', 'SLH-DSA-SHA2-192S',
    'SLH-DSA-SHA2-256F', 'SLH-DSA-SHA2-256S',
] as const;

/** The six SHAKE sets, as the server spells them, in the order the forms list them. */
export const SLH_DSA_SHAKE_SETS = [
    'SLH-DSA-SHAKE-128F', 'SLH-DSA-SHAKE-128S',
    'SLH-DSA-SHAKE-192F', 'SLH-DSA-SHAKE-192S',
    'SLH-DSA-SHAKE-256F', 'SLH-DSA-SHAKE-256S',
] as const;

/** All twelve sets, SHA2 first: what every form offers. */
export const SLH_DSA_SETS = [...SLH_DSA_SHA2_SETS, ...SLH_DSA_SHAKE_SETS] as const;

export type SlhDsaSha2Set = typeof SLH_DSA_SHA2_SETS[number];
export type SlhDsaSet = typeof SLH_DSA_SETS[number];

const PREFIX = 'SLH-DSA-';
const SHA2_PREFIX = 'SLH-DSA-SHA2-';

/** Whether a name is an SLH-DSA parameter set (or the bare family name). */
export const isSlhDsa = (algorithm: string): boolean => algorithm.toUpperCase().startsWith('SLH-DSA');

/**
 * Whether a set is one of the "S" (small signature) sets, which take seconds per key and per
 * signature. Accepts a full name ("SLH-DSA-SHA2-192S") or a bare variant ("192s", "shake-192s").
 */
export const isHighComputeSlhDsa = (setOrVariant: string): boolean => /\d{3}S$/i.test(setOrVariant.trim());

/**
 * The variant the setup wizard keeps in its key size field: "SLH-DSA-SHA2-192S" → "192s", as it
 * always was, and "SLH-DSA-SHAKE-192S" → "shake-192s".
 */
export const slhDsaVariant = (set: string): string =>
    (set.toUpperCase().startsWith(SHA2_PREFIX) ? set.slice(SHA2_PREFIX.length) : set.slice(PREFIX.length)).toLowerCase();

/** "192s" → "SLH-DSA-SHA2-192S"; "shake-192s" → "SLH-DSA-SHAKE-192S". */
export const slhDsaSetOfVariant = (variant: string): string => {
    const v = variant.trim().toUpperCase();
    return v.startsWith('SHAKE-') ? `${PREFIX}${v}` : `${SHA2_PREFIX}${v}`;
};

/** The wizard's SHA2 variants, in list order: 128f, 128s, 192f, 192s, 256f, 256s. */
export const SLH_DSA_SHA2_VARIANTS: readonly string[] = SLH_DSA_SHA2_SETS.map(slhDsaVariant);

/** The wizard's variants for all twelve sets, in list order: 128f … 256s, then shake-128f … shake-256s. */
export const SLH_DSA_VARIANTS: readonly string[] = SLH_DSA_SETS.map(slhDsaVariant);

/** A wizard variant as an option reads: "SHA2-192S", "SHAKE-192S". */
export const slhDsaVariantName = (variant: string): string => slhDsaSetOfVariant(variant).slice(PREFIX.length);

/** The set as an option reads: its name, with "(high compute)" on the slow ones. */
export const slhDsaSetLabel = (set: string): string => (isHighComputeSlhDsa(set) ? `${set} (high compute)` : set);

/** The short label the profile editor shows inside the SLH-DSA family: "SHA2-192S (high compute)". */
export const slhDsaShortLabel = (set: string): string => slhDsaSetLabel(set.slice(PREFIX.length));

/** The amber notice shown beside a selected "S" set. */
export const SLH_DSA_HIGH_COMPUTE_NOTICE =
    'The SLH-DSA "S" sets are high compute: a key takes several seconds to generate, and so does every '
    + 'signature made with it. The "F" sets sign faster and make larger signatures.';
