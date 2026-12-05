/*
 * ML-KEM (FIPS 203): a key that establishes a shared secret and does nothing else. It cannot sign,
 * so a certificate for it is an encryption certificate: keyEncipherment is its only key usage, and
 * it cannot be used for TLS, sign-in or signing. One list and one set of words for the profile
 * editor's catalog and the certificate request form.
 *
 * The list is the server's (MlKem.Names); MlKemConsoleListTests holds the two equal. Nothing seeds
 * these names: a profile offers one only where an administrator has ticked it.
 */

/** The three parameter sets, as the server spells them, in the order the forms list them. */
export const ML_KEM_ALGORITHMS = ['ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024'] as const;

export type MlKemAlgorithm = typeof ML_KEM_ALGORITHMS[number];

/** The family's name in the profile editor. */
export const ML_KEM_FAMILY = 'ML-KEM';

/** Whether a name is one of the three parameter sets, in any case. */
export const isMlKem = (algorithm: string | null | undefined): boolean =>
    ML_KEM_ALGORITHMS.some((name) => name.toLowerCase() === (algorithm ?? '').trim().toLowerCase());

/** The set as the profile editor's variant reads it: "ML-KEM-768" → "768". */
export const mlKemVariant = (algorithm: string): string => algorithm.trim().slice(ML_KEM_FAMILY.length + 1);

/** The one line under the family in the profile editor. */
export const ML_KEM_PURPOSE =
    'For encryption certificates only. An ML-KEM key cannot sign, so it cannot be used for TLS, sign-in or signing.';

/** The muted line under the request form's key picker while an ML-KEM key is chosen. */
export const ML_KEM_SUBJECT_KEY_HINT =
    'An ML-KEM key only encrypts keys, so no CSR is made. The certificate carries keyEncipherment alone and cannot be used for TLS, sign-in or signing.';
