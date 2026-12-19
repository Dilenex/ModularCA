import { Capabilities } from '@shared/generated';
import { can, type EffectiveCapabilities } from '../authz';

/**
 * Certificate Requests, kept out of React so it can be tested: the certificate an issued request
 * led to and what that certificate is now, and which actions the caller is offered on a request.
 */

/** Whether the request waits for approval: pending, pending approval, or partly approved. */
export function awaitsApproval(csr: { status?: string | null }): boolean {
    const s = (csr.status || '').toLowerCase();
    return s === 'pending' || s === 'pendingapproval' || s === 'partiallyapproved';
}

/**
 * Whether the caller may approve or deny the request now: it waits for approval, and they hold
 * cert.approve on its CA (at system scope for a request whose CA is not known), as the server asks.
 */
export function mayDecide(caps: EffectiveCapabilities | null | undefined, csr: { status?: string | null; certificateAuthorityId?: string | null }): boolean {
    return awaitsApproval(csr) && can(caps, Capabilities.CertApprove, csr.certificateAuthorityId);
}

/** Whether the caller may issue or cancel the request: cert.revoke on its CA, as the server asks. */
export function mayIssueOrCancel(caps: EffectiveCapabilities | null | undefined, csr: { certificateAuthorityId?: string | null }): boolean {
    return can(caps, Capabilities.CertRevoke, csr.certificateAuthorityId);
}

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
