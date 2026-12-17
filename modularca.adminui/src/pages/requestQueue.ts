/**
 * Pending Requests, kept out of React so it can be tested: the certificate an issued request
 * led to and what that certificate is now.
 */

/** What an issued request's certificate is now, as the certificate list reads it. */
export type IssuedCertificateStatus = 'active' | 'revoked' | 'expired';

/** The request fields these helpers read. */
export interface IssuedRequestFields {
    issuedCertificateId?: string | null;
    issuedCertificateSerial?: string | null;
    issuedCertificateStatus?: string | null;
}

/**
 * The current status of the certificate a request was issued as, or null when it has none or
 * the server could not say ("Issued" on the request stays true after the certificate is revoked).
 */
export function issuedCertificateStatus(csr: IssuedRequestFields): IssuedCertificateStatus | null {
    const s = (csr.issuedCertificateStatus ?? '').toLowerCase();
    return s === 'active' || s === 'revoked' || s === 'expired' ? s : null;
}

/** The page of the certificate a request was issued as, or null when its serial is not known. */
export function issuedCertificatePath(csr: IssuedRequestFields): string | null {
    const serial = (csr.issuedCertificateSerial ?? '').trim();
    return serial ? `/certificates/${encodeURIComponent(serial)}` : null;
}
