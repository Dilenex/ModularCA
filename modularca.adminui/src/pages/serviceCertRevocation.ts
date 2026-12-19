/**
 * What the console says, and offers, before it revokes a certificate a CA uses as its OCSP
 * responder, TSA signer or CMP signer (the `caServiceUse` the certificate list and detail reads
 * carry). The revocation itself is never blocked: a stolen key must be revocable at once. For one
 * certificate of a CA's current key, the console can first issue a replacement through
 * `POST /api/v1/admin/authorities/{caId}/reissue-infrastructure` (old one not revoked there), then
 * revoke the old one with the reason chosen. No JSX, so the web tests cover it.
 */
import { caDetailHref, caServiceRoleLabel, type CaServiceUse } from './caDetailTabs';
import { reissueBody } from './caServiceCertificates';

/** A notice's words: a title and one or two sentences. */
export interface NoticeText {
    title: string;
    detail: string;
}

/** The revocation reason that only holds a certificate; it can be lifted again. */
export const HOLD_REASON = 'CertificateHold';

/**
 * What revoking (or holding) a CA's current service certificate does to the CA, as the server
 * behaves: the OCSP resolver refuses a revoked responder and does not fall back to signing
 * with the CA; the TSA keeps signing with the certificate it is pointed at; CMP signs with the
 * CA certificate when its signer is revoked.
 */
function currentKeyConsequence(use: CaServiceUse, hold: boolean): string {
    const verb = hold ? 'Putting it on hold' : 'Revoking it';
    const until = hold ? 'until the hold is lifted' : 'until a new one is issued on the CA\'s page';
    switch (use.role) {
        case 'ocspResponder':
            return `${verb} makes ${use.caName} refuse every OCSP status check for the certificates it issued, ${until}.`;
        case 'tsa':
            return `${verb} does not stop ${use.caName} signing timestamps with it, and verifiers that check revocation reject every new timestamp ${until}.`;
        default:
            return `${verb} makes ${use.caName} sign its signature-protected CMP answers with the CA certificate instead, which OpenSSL-based clients reject when that certificate lacks digitalSignature.`;
    }
}

/**
 * The warning shown before a service certificate is revoked or put on hold: the CA, the role and
 * the consequence. A certificate only an older key of the CA uses cannot be replaced on its own.
 */
export function serviceRevocationNotice(use: CaServiceUse, hold: boolean): NoticeText {
    const role = caServiceRoleLabel(use.role);
    if (use.currentKey) {
        return { title: `This is the ${role} certificate of ${use.caName}`, detail: currentKeyConsequence(use, hold) };
    }
    const verb = hold ? 'Putting it on hold' : 'Revoking it';
    return {
        title: `Key generation ${use.generation ?? '?'} of ${use.caName} still uses this ${role} certificate`,
        detail: (use.role === 'ocspResponder'
            ? `${verb} refuses every OCSP status check for the certificates that key issued.`
            : `${verb} leaves that key with a ${hold ? 'held' : 'revoked'} ${role} certificate.`)
            + ' It cannot be replaced on its own: it ends with that key.',
    };
}

/** Where a service certificate is replaced, or its key seen: the CA page's Services tab, or Keys & Renewal for an older key. */
/**
 * Whether the reader may revoke, hold or release a certificate: always for a leaf, and only with
 * ca.manage (`managesCas`) for a CA certificate or a service certificate a CA uses, as the server asks.
 */
export function mayChangeRevocation(cert: { isCA?: boolean | null; caServiceUse?: unknown }, managesCas: boolean): boolean {
    return managesCas || (!cert.isCA && !cert.caServiceUse);
}

export function caServicePageHref(use: CaServiceUse): string {
    return caDetailHref(use.caId, use.currentKey ? 'services' : 'keys');
}

/**
 * Whether "Issue a replacement first" is offered: for a certificate the CA's current key uses,
 * when the reason is not a hold and the caller may reissue there (`managesCa`: ca.manage at system
 * scope and on the CA, as the reissue endpoint asks). Never for a hold, which is lifted rather than replaced.
 */
export function offersReplacement(use: CaServiceUse | null | undefined, reason: string, managesCa: boolean): boolean {
    return !!use && use.currentKey && reason !== HOLD_REASON && managesCa;
}

/** The label of the option, and what it does, saying that two confirmations follow. */
export const REPLACE_FIRST_LABEL = 'Issue a replacement first';
export function replaceFirstHint(use: CaServiceUse): string {
    return `Issues a new ${caServiceRoleLabel(use.role)} certificate and points ${use.caName} at it, then revokes this one with the reason above. Two confirmations follow, one for each step.`;
}

/** The request that issues the replacement: that one role, the old certificate not revoked there. */
export function replacementRequest(use: CaServiceUse): { path: string; body: Record<string, boolean> } {
    return {
        path: `/api/v1/admin/authorities/${encodeURIComponent(use.caId)}/reissue-infrastructure`,
        body: reissueBody(use.role, false),
    };
}

/** The serial of the replacement, from the reissue answer; null when it names none. */
export function replacementSerial(answer: unknown): string | null {
    const a = (answer && typeof answer === 'object' ? answer : {}) as Record<string, unknown>;
    for (const key of ['newOcspResponderSerial', 'newTsaSerial', 'newCmpSignerSerial']) {
        const value = a[key];
        if (typeof value === 'string' && value.trim() !== '') return value;
    }
    return null;
}

/** Shown once the replacement is in use and the revocation has not happened (failed, or its confirmation was cancelled). */
export function replacementPendingNotice(use: CaServiceUse, newSerial: string): NoticeText {
    return {
        title: 'The replacement is in use. This certificate is NOT revoked yet',
        detail: `${use.caName} now uses the new ${caServiceRoleLabel(use.role)} certificate${newSerial ? ` ${newSerial}` : ''}. Revoke runs only the revocation of this one; nothing more is issued.`,
    };
}

/** The message of a replacement that failed: nothing was revoked. */
export const REPLACEMENT_FAILED = 'The replacement was not issued, so nothing was revoked';

/** The success message after both steps. */
export function replacedAndRevokedText(newSerial: string): string {
    return `Replacement ${newSerial || 'issued'} is in use, and the old certificate is revoked.`;
}

/** A row of a list as the bulk and quick revocation see it. */
export interface ServiceRow {
    serialNumber: string;
    subjectDN?: string | null;
    caServiceUse?: CaServiceUse | null;
}

/** The rows among `rows` that a CA uses as a service certificate, in their order. */
export function serviceRowsAmong(rows: ReadonlyArray<ServiceRow | null | undefined>): Array<ServiceRow & { caServiceUse: CaServiceUse }> {
    return rows.filter((r): r is ServiceRow & { caServiceUse: CaServiceUse } => !!r && !!r.caServiceUse);
}

/** The warning above the bulk revocation when service certificates are among the selected ones. */
export function bulkServiceRevocationNotice(rows: ReadonlyArray<ServiceRow & { caServiceUse: CaServiceUse }>, hold: boolean): NoticeText {
    const n = rows.length;
    const cas = new Set(rows.map((r) => r.caServiceUse.caId)).size;
    return {
        title: n === 1 ? 'One selected certificate is a CA service certificate' : `${n} selected certificates are CA service certificates`,
        detail: `${hold ? 'Holding' : 'Revoking'} ${n === 1 ? 'it' : 'them'} breaks OCSP, timestamps or CMP for the ${cas === 1 ? 'CA' : `${cas} CAs`} below. `
            + 'To keep them working, replace each on its CA page first, or revoke it on its own page.',
    };
}

/** One line of the bulk warning's list: the role and the CA. */
export function serviceRowLabel(use: CaServiceUse): string {
    return use.currentKey
        ? `${caServiceRoleLabel(use.role)} of ${use.caName}`
        : `${caServiceRoleLabel(use.role)} of ${use.caName}, key generation ${use.generation ?? '?'}`;
}
