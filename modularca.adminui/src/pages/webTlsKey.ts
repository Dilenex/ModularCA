/**
 * The key choices of the Web TLS reissue form. The console's own server certificate may have an
 * RSA, ECDSA or ML-DSA key; the server refuses any other with a 400 (WebTlsKeyPolicy).
 */

/** Why the key list is short, under the Key Algorithm select. */
export const WEB_TLS_KEY_HINT =
    "RSA, ECDSA and ML-DSA are offered. This is the console's own server certificate: SLH-DSA and Composite ML-DSA "
    + 'have not been tested in any browser, and an Ed25519 key would lock every administrator out.';

/**
 * Under the key select while PQC Only is on anywhere on the instance: the console's own
 * certificate is the mode's one exception (server: PqcOnlyPolicy.IsClassicalWebTlsKey).
 */
export const WEB_TLS_PQC_ONLY_EXEMPT =
    "Under PQC Only, the console's own TLS certificate is the one exception: it may keep an RSA or ECDSA key, "
    + 'for browsers that cannot open a post-quantum certificate.';

/** The ML-DSA levels the form offers, as the Key Size select holds them. */
export const ML_DSA_LEVELS = ['44', '65', '87'] as const;

/**
 * Maps a stored key-size string onto the vocabulary of the Key Size select.
 *
 * CSR records store ECDSA sizes as curve names — KeyAlgorithmPolicy.FormatKeySizeForProfile
 * turns 384 into "P-384" — but the select's options are the bare numbers. Loading a P-384
 * certificate therefore left the select with no matching option, and submit computed
 * parseInt("P-384") = NaN, fell through `|| 256`, and silently reissued the site's TLS
 * certificate with a WEAKER key than the one it replaced.
 */
export function normalizeKeySize(stored: string | null | undefined): string {
    if (!stored) return '';
    const curve = stored.match(/^P-(\d+)$/i);
    return curve ? curve[1] : stored;
}

/**
 * The form's algorithm and size for the certificate in service, from its request row: an ML-DSA
 * parameter set ("ML-DSA-65") is the ML-DSA family with its level as the size, RSA and ECDSA
 * keep the stored size (or their default when there is none), and any other key starts the form
 * on ECDSA P-256.
 */
export function formKeyOf(keyAlgorithm: string | null | undefined, keySize: string | null | undefined): { keyAlgorithm: string; keySize: string } {
    const mlDsa = (keyAlgorithm ?? '').trim().toUpperCase().match(/^ML-DSA-(44|65|87)$/);
    if (mlDsa) return { keyAlgorithm: 'ML-DSA', keySize: mlDsa[1] };
    if (keyAlgorithm === 'RSA') return { keyAlgorithm, keySize: normalizeKeySize(keySize) || '2048' };
    if (keyAlgorithm === 'ECDSA') return { keyAlgorithm, keySize: normalizeKeySize(keySize) || '256' };
    return { keyAlgorithm: 'ECDSA', keySize: '256' };
}

/** The Key Size the form selects when the Key Algorithm changes. */
export function defaultKeySizeOf(keyAlgorithm: string): string {
    if (keyAlgorithm === 'RSA') return '2048';
    if (keyAlgorithm === 'ML-DSA') return '65';
    return '256';
}

/** What the reissue request names as its key algorithm: an ML-DSA level goes as its parameter set ("ML-DSA-65"). */
export function requestKeyAlgorithm(keyAlgorithm: string, keySize: string): string {
    return keyAlgorithm === 'ML-DSA' ? `ML-DSA-${keySize}` : keyAlgorithm;
}
