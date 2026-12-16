/**
 * The root CA certificate's SHA-256 fingerprint from the setup answer: 32 uppercase hex pairs
 * joined by colons, as `openssl x509 -noout -fingerprint -sha256` prints it and the console's
 * Trusted CAs page shows it. Null when the answer lacks it or it is not of that form, so the
 * success view never shows a value that could not be a fingerprint.
 */
export function rootFingerprintFrom(value: unknown): string | null {
    if (typeof value !== 'string') return null;
    const upper = value.trim().toUpperCase();
    return /^[0-9A-F]{2}(:[0-9A-F]{2}){31}$/.test(upper) ? upper : null;
}

/** The sentence under the root's fingerprint on the success view. */
export const ROOT_FINGERPRINT_NOTE = 'Compare it with the fingerprint of the certificate you download before you install that certificate.';
