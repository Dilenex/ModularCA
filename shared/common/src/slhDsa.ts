/*
 * The SLH-DSA (FIPS 205) parameter sets the consoles and the setup wizard offer: one list for the
 * console's CA form, the profile editor's catalog and the wizard's root CA step.
 *
 * These are the sets a profile is seeded with (KeyAlgorithmPolicy.SeededSlhDsaSets on the server);
 * SlhDsaSetListTests holds the two lists equal. The API also accepts the six SHAKE sets, which no
 * profile is seeded with and no form offers.
 */

/** The six SHA2 sets, as the server spells them, in the order the forms list them. */
export const SLH_DSA_SHA2_SETS = [
    'SLH-DSA-SHA2-128F', 'SLH-DSA-SHA2-128S',
    'SLH-DSA-SHA2-192F', 'SLH-DSA-SHA2-192S',
    'SLH-DSA-SHA2-256F', 'SLH-DSA-SHA2-256S',
] as const;

export type SlhDsaSha2Set = typeof SLH_DSA_SHA2_SETS[number];

const PREFIX = 'SLH-DSA-';
const SHA2_PREFIX = 'SLH-DSA-SHA2-';

/** Whether a name is an SLH-DSA parameter set (or the bare family name). */
export const isSlhDsa = (algorithm: string): boolean => algorithm.toUpperCase().startsWith('SLH-DSA');

/**
 * Whether a set is one of the "S" (small signature) sets, which take seconds per key and per
 * signature. Accepts a full name ("SLH-DSA-SHA2-192S") or a bare variant ("192s").
 */
export const isHighComputeSlhDsa = (setOrVariant: string): boolean => /\d{3}S$/i.test(setOrVariant.trim());

/** "SLH-DSA-SHA2-192S" → "192s": the variant the setup wizard keeps in its key size field. */
export const slhDsaVariant = (set: string): string => set.slice(SHA2_PREFIX.length).toLowerCase();

/** "192s" → "SLH-DSA-SHA2-192S". */
export const slhDsaSetOfVariant = (variant: string): string => `${SHA2_PREFIX}${variant.trim().toUpperCase()}`;

/** The wizard's variants, in list order: 128f, 128s, 192f, 192s, 256f, 256s. */
export const SLH_DSA_SHA2_VARIANTS: readonly string[] = SLH_DSA_SHA2_SETS.map(slhDsaVariant);

/** The set as an option reads: its name, with "(high compute)" on the slow ones. */
export const slhDsaSetLabel = (set: string): string => (isHighComputeSlhDsa(set) ? `${set} (high compute)` : set);

/** The short label the profile editor shows inside the SLH-DSA family: "SHA2-192S (high compute)". */
export const slhDsaShortLabel = (set: string): string => slhDsaSetLabel(set.slice(PREFIX.length));

/** The amber notice shown beside a selected "S" set. */
export const SLH_DSA_HIGH_COMPUTE_NOTICE =
    'The SLH-DSA "S" sets are high compute: a key takes several seconds to generate, and so does every '
    + 'signature made with it. The "F" sets sign faster and make larger signatures.';
