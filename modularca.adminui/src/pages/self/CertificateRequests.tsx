import React, { useState, useEffect } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet } from '../../api/client';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { Link, useNavigate } from 'react-router-dom';
import { HeldKeyDownload } from '../../components/HeldKeyDownload';
import { RequesterOnly } from '../../components/RequesterOnly';
import { NewButton } from '@shared/components/NewButton';
import { TablePage } from '@shared/components/TablePage';
import { myRequestStatusLabel } from '../requestOutcome';
import { MY_REQUEST_COLUMN_SIZES, SELF_TABLE_ASK } from './selfServiceLayout';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

function statusType(status: string): 'active' | 'pending' | 'disabled' | 'enabled' {
    switch (status?.toLowerCase()) {
        case 'approved': return 'active';
        case 'pending': return 'pending';
        case 'rejected': return 'disabled';
        case 'issued': return 'enabled';
        default: return 'pending';
    }
}

interface CertRequest {
    id: string;
    subjectDN: string;
    status: string;
    submittedAt: string;
    certProfileId: string | null;
    signingProfileId: string | null;
    issuedCertificateSerial: string | null;
    /** The CA still holds the key it generated for this request. */
    keyHeld: boolean;
    /** When that key was delivered as a .pfx, if it was. */
    heldKeyDeliveredAt: string | null;
    /** Whether the request profile requires approval: false for one an operator issues as it stands. */
    requiresApproval?: boolean;
}

function subjectCn(subjectDN: string | null): string {
    const m = /(?:^|,)\s*CN=([^,]+)/i.exec(subjectDN || '');
    return (m?.[1] || subjectDN || 'certificate').trim();
}

/**
 * The self-service My Requests page: the reader's certificate requests with their status in
 * plain words (approval named only where the request profile requires it), the issued serial and
 * a held key's one-time download, as one table card on the Synergy layout with "+ New" in its header.
 */
const CertificateRequests: React.FC = () => {
    const navigate = useNavigate();
    const [requests, setRequests] = useState<CertRequest[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    const [refresh, setRefresh] = useState(0);
    useEffect(() => {
        apiGet<CertRequest[]>('/api/v1/user/requests')
            .then((data) => setRequests(Array.isArray(data) ? data : []))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    }, [refresh]);

    const columns: DataTableColumn<CertRequest>[] = [
        {
            key: 'status', header: 'Status', card: 'status', ...MY_REQUEST_COLUMN_SIZES.status, truncate: false,
            exportValue: (r) => myRequestStatusLabel(r.status, r.requiresApproval),
            render: (r) => <StatusBadge status={statusType(r.status)} label={myRequestStatusLabel(r.status, r.requiresApproval)} />,
        },
        {
            key: 'subject', header: 'Subject', card: 'title', ...MY_REQUEST_COLUMN_SIZES.subject,
            exportValue: (r) => r.subjectDN || '(no subject)',
            render: (r) => <span className="text-sm text-ink truncate">{r.subjectDN || '(no subject)'}</span>,
        },
        {
            key: 'issued', header: 'Issued Serial', card: 'fact', ...MY_REQUEST_COLUMN_SIZES.issued,
            exportValue: (r) => r.issuedCertificateSerial || '',
            render: (r) => r.issuedCertificateSerial
                ? <span className="data-mono text-ok truncate">{displaySerial(r.issuedCertificateSerial)}</span>
                : <span className="text-xs text-ink-muted">-</span>,
        },
        {
            key: 'key', header: 'Private Key', ...MY_REQUEST_COLUMN_SIZES.key, truncate: false,
            exportValue: (r) => r.heldKeyDeliveredAt ? 'Delivered' : r.keyHeld ? (r.issuedCertificateSerial ? 'Ready to download' : 'Held by the CA') : '',
            render: (r) => r.heldKeyDeliveredAt
                ? <span className="text-xs text-ink-muted">Delivered</span>
                : r.keyHeld
                    ? (r.issuedCertificateSerial
                        ? <span className="text-xs font-medium text-ok">Ready to download</span>
                        : <span className="text-xs text-warn">Held by the CA</span>)
                    : <span className="text-xs text-ink-muted">-</span>,
        },
        {
            key: 'submitted', header: 'Submitted', card: 'fact', ...MY_REQUEST_COLUMN_SIZES.submitted, truncate: false,
            exportValue: (r) => formatDate(r.submittedAt),
            render: (r) => <span className="text-xs text-ink-muted whitespace-nowrap">{formatDate(r.submittedAt)}</span>,
        },
    ];

    const renderExpanded = (req: CertRequest) => (
        <div className="space-y-2">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-sm">
                <div>
                    <span className="text-xs text-ink-muted">Request ID</span>
                    <p className="data-mono text-ink break-all">{req.id}</p>
                </div>
                <div>
                    <span className="text-xs text-ink-muted">Subject</span>
                    <p className="text-xs text-ink break-all">{req.subjectDN || '-'}</p>
                </div>
                <div>
                    <span className="text-xs text-ink-muted">Status</span>
                    <p className="text-xs text-ink">{myRequestStatusLabel(req.status, req.requiresApproval)}</p>
                </div>
                <div>
                    <span className="text-xs text-ink-muted">Submitted</span>
                    <p className="text-xs text-ink">{formatDate(req.submittedAt)}</p>
                </div>
            </div>
            {req.issuedCertificateSerial && (
                <div className="pt-2 border-t border-line">
                    <span className="text-xs text-ink-muted">Issued Certificate</span>
                    <p className="data-mono text-ok break-all">{displaySerial(req.issuedCertificateSerial)}</p>
                    <Link to="/certificates" className="text-xs text-accent-ink hover:underline mt-1 inline-block">
                        View in My Certificates
                    </Link>
                </div>
            )}
            {(req.keyHeld || req.heldKeyDeliveredAt) && (
                <div className="pt-2 border-t border-line space-y-1">
                    <span className="text-xs text-ink-muted">Private Key</span>
                    {req.keyHeld && !req.issuedCertificateSerial && (
                        <p className="text-xs text-warn">
                            Your private key is held by the CA until the certificate is issued. The .pfx download appears here once it is.
                        </p>
                    )}
                    <HeldKeyDownload
                        endpoint={`/api/v1/user/requests/${encodeURIComponent(req.id)}/pkcs12`}
                        cmsEndpoint={`/api/v1/user/requests/${encodeURIComponent(req.id)}/key-cms`}
                        recipientsEndpoint="/api/v1/user/requests/kem-recipients"
                        requestId={req.id}
                        fileName={subjectCn(req.subjectDN)}
                        keyHeld={req.keyHeld}
                        deliveredAt={req.heldKeyDeliveredAt}
                        issued={!!req.issuedCertificateSerial}
                        onDelivered={() => setRefresh((n) => n + 1)}
                    />
                </div>
            )}
            {req.status?.toLowerCase() === 'rejected' && (
                <div className="pt-2 border-t border-line">
                    <span className="text-xs text-crit">This request was rejected by an administrator.</span>
                </div>
            )}
        </div>
    );

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <TablePage ask={SELF_TABLE_ASK} header={<h1 className="text-xl font-semibold text-ink">My Requests</h1>}>
            <DataTable<CertRequest>
                width="full"
                toolbarAction={<NewButton what="certificate request" onClick={() => navigate('/request')} />}
                tableId="my-requests"
                title="Requests"
                rows={requests}
                rowKey={(r) => r.id}
                loading={loading}
                error={error}
                empty="No certificate requests found."
                columns={columns}
                exportFileName="my-requests"
                renderExpanded={renderExpanded}
            />
            </TablePage>
        </div>
    );
};

/** The page, for an account that holds a requester role anywhere; any other account reads a notice (RequesterOnly). */
const CertificateRequestsPage: React.FC = () => <RequesterOnly title="My Requests"><CertificateRequests /></RequesterOnly>;

export default CertificateRequestsPage;
