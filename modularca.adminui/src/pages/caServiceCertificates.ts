/**
 * The table of a CA's own service certificates on its Services tab: the OCSP responder, the TSA
 * signer and the CMP signer, each with its certificate, profile, expiry, state and Reissue. The
 * data is `GET /api/v1/admin/authorities/{caId}/infrastructure-profiles`; the reissue is
 * `POST /api/v1/admin/authorities/{caId}/reissue-infrastructure`, one row at a time. No JSX, so
 * the web tests cover it.
 */
import type { InfrastructureRole } from './infrastructureProfiles';

/** The certificate a CA points at for a role, as the profiles answer carries it. */
export interface ServiceCertificate {
    serialNumber: string;
    notAfter: string;
    revoked: boolean;
    revocationReason?: string | null;
}

/** A role row of the profiles answer, with the certificate the CA points at for it (null when none). */
export type ServiceRole = InfrastructureRole & { certificate?: ServiceCertificate | null };

/** What the State column shows for a row, and whether the row needs its Reissue. */
export interface ServiceState {
    status: 'active' | 'revoked' | 'expired' | 'disabled';
    label: string;
    /** The CA cannot use the certificate as it stands: reissuing it is the repair. */
    broken: boolean;
}

/**
 * A row's state. `ocspProblem` is the server's reason OCSP refuses this CA, which only the
 * OCSP responder row carries. A CA without a CMP signer signs CMP responses itself, so its
 * absence is not a fault; nor is a CA without a TSA.
 */
export function serviceState(role: ServiceRole, ocspProblem: string | null | undefined, now: Date = new Date()): ServiceState {
    const cert = role.certificate;
    if (!cert) {
        const broken = role.key === 'ocspResponder' && !!ocspProblem;
        return { status: broken ? 'revoked' : 'disabled', label: 'Not issued', broken };
    }
    if (cert.revoked) return { status: 'revoked', label: 'Revoked', broken: true };
    if (new Date(cert.notAfter).getTime() < now.getTime()) return { status: 'expired', label: 'Expired', broken: true };
    if (role.key === 'ocspResponder' && ocspProblem) return { status: 'revoked', label: 'Refused', broken: true };
    return { status: 'active', label: 'Valid', broken: false };
}

/** The body of a reissue of one row. */
export function reissueBody(roleKey: string, revokeReplaced: boolean): Record<string, boolean> {
    return {
        reissueOcspResponder: roleKey === 'ocspResponder',
        reissueTsa: roleKey === 'tsa',
        reissueCmpSigner: roleKey === 'cmpSigner',
        revokeSuperseded: revokeReplaced,
    };
}

/** Whether the confirm step offers to revoke the certificate a reissue replaces: only one that is still valid. */
export function offersRevokeReplaced(role: ServiceRole, now: Date = new Date()): boolean {
    const cert = role.certificate;
    return !!cert && !cert.revoked && new Date(cert.notAfter).getTime() >= now.getTime();
}

/** The label of a row's action: Issue for a certificate the CA has never had, Reissue otherwise. */
export function reissueLabel(role: ServiceRole): string {
    return role.certificate ? 'Reissue' : 'Issue';
}

/**
 * Why a row's Reissue is off while the CA is not issuing (disabled, in a disabled space or beneath
 * a disabled CA), or null when it may be reissued. Such a CA keeps only its OCSP responder
 * certificate reissuable, so it keeps answering OCSP, and only while OCSP is on for it: the server
 * refuses the timestamp and CMP signer certificates, and the responder while OCSP is off.
 */
export function reissueRefusal(
    role: Pick<ServiceRole, 'key'>,
    ca: { isEnabled?: boolean | null; issuing?: boolean | null; protocolConfigs?: { protocol?: string; enabled?: boolean }[] | null },
): string | null {
    const notIssuing = ca.isEnabled === false || ca.issuing === false;
    if (!notIssuing) return null;
    if (role.key !== 'ocspResponder') return 'This CA is not issuing: only its OCSP responder certificate can be reissued';
    const ocspOff = (ca.protocolConfigs ?? []).some((pc) => (pc.protocol ?? '').toUpperCase() === 'OCSP' && pc.enabled === false);
    return ocspOff ? 'This CA is not issuing and OCSP is off for it, so its responder cannot be reissued' : null;
}

/** Whether CMP is enabled on the CA, from its protocol configurations. */
export const cmpEnabledOn = (ca: { protocolConfigs?: { protocol?: string; enabled?: boolean }[] | null }): boolean =>
    (ca.protocolConfigs ?? []).some((pc) => (pc.protocol ?? '').toUpperCase() === 'CMP' && !!pc.enabled);

/**
 * The amber notice above the service certificates when CMP is enabled on the CA and it has no CMP
 * signer, saying what signs CMP's responses instead; null when it has one or CMP is not enabled,
 * where the missing signer changes nothing.
 */
export function cmpSignerNotice(ca: {
    cmpSigningCertificateId?: string | null;
    certificate?: { carriesDigitalSignature?: boolean | null } | null;
    protocolConfigs?: { protocol?: string; enabled?: boolean }[] | null;
}): { title: string; detail: string } | null {
    if (ca.cmpSigningCertificateId || !cmpEnabledOn(ca)) return null;
    return ca.certificate?.carriesDigitalSignature === true
        ? {
            title: 'CMP is enabled and has no signing certificate',
            detail: "Its signature-protected responses are signed with the CA's own key. Issue the CMP signer below to give CMP a certificate that can be replaced without touching the CA.",
        }
        : {
            title: 'CMP is enabled and has no signing certificate',
            detail: 'Its responses are signed with the CA certificate, which OpenSSL-based clients reject. Shared-secret clients are unaffected. Issue the CMP signer below.',
        };
}
