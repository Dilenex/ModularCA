import { Capabilities } from '@shared/generated';
import { can, type EffectiveCapabilities } from '../authz';

/**
 * Certificate Requests, kept out of React so it can be tested: the certificate an issued request
 * led to and what that certificate is now, and which actions the caller is offered on a request.
 */

/** The request fields that say where a request stands. */
export interface RequestStanding {
    status?: string | null;
    /** The server's word on whether an open request needs approval; absent from an older server. */
    requiresApproval?: boolean | null;
    issuedCertificateId?: string | null;
}

/**
 * Whether the request waits for approval: pending approval or partly approved, or pending under a
 * request profile that requires approval. A pending request under a profile that requires none
 * waits only to be issued (`awaitsIssue`). Without the server's word, every pending request.
 */
export function awaitsApproval(csr: RequestStanding): boolean {
    if (csr.issuedCertificateId) return false;
    const s = (csr.status || '').toLowerCase();
    if (s === 'pendingapproval' || s === 'partiallyapproved') return true;
    return s === 'pending' && csr.requiresApproval !== false;
}

/**
 * Whether the request waits only to be issued: approved, or pending under a request profile that
 * requires no approval, and no certificate yet.
 */
export function awaitsIssue(csr: RequestStanding): boolean {
    if (csr.issuedCertificateId) return false;
    const s = (csr.status || '').toLowerCase();
    return s === 'approved' || (s === 'pending' && csr.requiresApproval === false);
}

/** The status label of a pending request whose profile requires no approval. */
export const WAITING_TO_BE_ISSUED = 'Waiting to Be Issued';

/** The notice on a request's page while it waits only to be issued. */
export const NO_APPROVAL_DETAIL_NOTICE = 'Its request profile needs no separate approval, so an operator of its CA issues it as it stands.';

/**
 * Whether the caller may approve or deny the request now: it waits for approval, and they hold
 * cert.approve on its CA (at system scope for a request whose CA is not known), as the server asks.
 */
export function mayDecide(caps: EffectiveCapabilities | null | undefined, csr: RequestStanding & { certificateAuthorityId?: string | null }): boolean {
    return awaitsApproval(csr) && can(caps, Capabilities.CertApprove, csr.certificateAuthorityId);
}

/**
 * Whether the caller may issue the request now: it waits only to be issued, and they hold
 * cert.revoke on its CA, as the issue route asks. A requester holds no cert.revoke, so is never offered it.
 */
export function mayIssue(caps: EffectiveCapabilities | null | undefined, csr: RequestStanding & { certificateAuthorityId?: string | null }): boolean {
    return awaitsIssue(csr) && mayIssueOrCancel(caps, csr);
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
