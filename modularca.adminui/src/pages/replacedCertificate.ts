import { displaySerial } from '@shared/serial';
import { mergeNotices, noticeText, worstSeverity, type Notice, type NoticeSeverity } from '@shared/notifications/notice';
import { diagnosticNotices } from '@shared-auth/api/notices';
import { readDiagnostics } from '@shared-auth/api/problem';

/** The part of a certificate request that names the certificate it replaces when issued. */
export interface ReplacingRequest {
    supersedesCertificateId?: string | null;
    supersedesCertificateSerial?: string | null;
    supersedesCertificateSubject?: string | null;
}

/** The label of the Issue dialog's checkbox for a request that replaces a certificate. */
export const REVOKE_REPLACED_LABEL = 'Revoke the certificate it replaces';

/** Whether issuing the request replaces a certificate: a reissue under new names that waited for approval. */
export function replacesCertificate(request: ReplacingRequest | null | undefined): boolean {
    return !!request?.supersedesCertificateId;
}

/** The line naming the certificate a request replaces, by subject and serial. */
export function replacedCertificateLine(request: ReplacingRequest): string {
    const subject = request.supersedesCertificateSubject || 'a certificate';
    const serial = request.supersedesCertificateSerial ? displaySerial(request.supersedesCertificateSerial) : request.supersedesCertificateId ?? '';
    return `Replaces ${subject}, serial ${serial}.`;
}

/**
 * The body of the issue call. `revokeReplaced` is sent only for a request that replaces a
 * certificate; the server ignores it for any other.
 */
export function issueBody(csrId: string, notAfter: string | null | undefined, request: ReplacingRequest | null | undefined, revokeReplaced: boolean) {
    return {
        csrId,
        ...(notAfter ? { notAfter } : {}),
        ...(replacesCertificate(request) ? { revokeReplaced } : {}),
    };
}

/** The diagnostic of an issued certificate whose replaced certificate could not be revoked. */
const REPLACED_NOT_REVOKED = 'MCA-RES-009';

/** What an issue reports: a notice, its severity, and 0 as its toast time when it stays until dismissed. */
export interface IssueReport {
    severity: NoticeSeverity;
    notice: Notice;
    duration?: 0;
}

/**
 * The report of one issued request: the subject issued and what the server's answer warns of. It
 * stays until dismissed when the certificate the request replaces was not revoked, since that one
 * has to be revoked by hand.
 */
export function issueReport(subject: string, result: unknown): IssueReport {
    const advisories = diagnosticNotices(readDiagnostics(result));
    return {
        severity: worstSeverity(advisories, 'success'),
        notice: mergeNotices(`Certificate issued for ${subject}`, advisories),
        ...(advisories.some((a) => a.code === REPLACED_NOT_REVOKED) ? { duration: 0 as const } : {}),
    };
}

/** The warnings among the reports of a bulk issue as one report, one entry per request; null when there is none. */
export function issueWarnings(reports: readonly IssueReport[]): IssueReport | null {
    const warned = reports.filter((r) => r.severity === 'warning' || r.severity === 'error');
    if (warned.length <= 1) return warned[0] ?? null;
    return {
        severity: warned.some((r) => r.severity === 'error') ? 'error' : 'warning',
        notice: { title: `${warned.length} issued with a warning`, items: warned.map((r) => noticeText(r.notice)) },
        ...(warned.some((r) => r.duration === 0) ? { duration: 0 as const } : {}),
    };
}
