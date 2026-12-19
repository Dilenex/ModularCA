import type { CertificateLifecycleSummaryModel } from '@shared/generated';
import type { CertListStatus } from './certListQuery';

/**
 * The count at the top of a CA page's Issued Certificates tab: the end-entity certificates the CA
 * issued, by state, each a link to Leaf Certificates filtered to the CA and that state. The counts
 * come from the lifecycle summary (`GET /api/v1/admin/certificates/lifecycle-summary?caId=`), the
 * read the Dashboard makes, fenced and scoped as the certificate list is. No React here.
 */

/** The lifecycle summary of one CA. */
export const issuedSummaryPath = (caId: string): string =>
    `/api/v1/admin/certificates/lifecycle-summary?caId=${encodeURIComponent(caId)}`;

/** Leaf Certificates filtered to one CA and one status. */
export const issuedListPath = (caId: string, status: CertListStatus = 'all'): string =>
    `/certificates?status=${status}&caId=${encodeURIComponent(caId)}`;

/** One state of the count. */
export interface IssuedCount {
    key: 'active' | 'expiring' | 'expired' | 'revoked';
    label: string;
    count: number;
    to: string;
}

/**
 * The four states, in the order the tab shows them. Expiring is the active certificates in their
 * expiry warning, so it is counted within Active, as Leaf Certificates filters it.
 */
export function issuedCounts(summary: Pick<CertificateLifecycleSummaryModel, 'active' | 'inExpiryWarning' | 'expired' | 'revoked'>, caId: string): IssuedCount[] {
    return [
        { key: 'active', label: 'Active', count: summary.active ?? 0, to: issuedListPath(caId, 'active') },
        { key: 'expiring', label: 'Expiring', count: summary.inExpiryWarning ?? 0, to: issuedListPath(caId, 'expiring') },
        { key: 'expired', label: 'Expired', count: summary.expired ?? 0, to: issuedListPath(caId, 'expired') },
        { key: 'revoked', label: 'Revoked', count: summary.revoked ?? 0, to: issuedListPath(caId, 'revoked') },
    ];
}

/** The line above the count. */
export function issuedTotalText(total: number | null | undefined): string {
    const n = total ?? 0;
    if (n === 0) return 'This CA has issued no end-entity certificate.';
    return `This CA has issued ${n.toLocaleString('en-US')} end-entity ${n === 1 ? 'certificate' : 'certificates'}.`;
}
