import React, { useEffect, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useParams, useNavigate } from 'react-router-dom';
import { apiGet } from '../api/client';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { DetailPage, DetailSection, detailCards } from '../components/DetailPage';
import { auditLogCards } from './detailPageLayout';
import { MsaeWhyNotice, Timestamp } from './AuditLogs';
import { AuditFields } from '../components/AuditFields';
import { actionPlainName } from './auditActionNames';

const TYPES = new Set(['general', 'est', 'scep', 'cmp', 'acme', 'msae', 'network']);
// Keys rendered with their own formatting / not in the generic dump.
const TIMESTAMP_KEYS: ReadonlySet<string> = new Set(['timestamp']);

function auditTitle(type: string, log: any): string {
    if (type === 'network') return `${log.httpMethod || ''} ${log.requestPath || ''}`.trim() || 'Request';
    if (type === 'general') return log.actionType ? `${actionPlainName(log.actionType)} (${log.actionType})` : 'Audit entry';
    return log.operation || log.messageType || `${type.toUpperCase()} event`;
}

function auditStatus(type: string, log: any): React.ReactNode {
    if (type === 'network') {
        if (log.blocked) return <StatusBadge status="revoked" label="Blocked" />;
        if (log.statusCode >= 400) return <StatusBadge status="expired" label={`${log.statusCode}`} />;
        return <StatusBadge status="active" label={`${log.statusCode ?? 'OK'}`} />;
    }
    return <StatusBadge status={log.success ? 'active' : 'revoked'} label={log.success ? 'OK' : 'Failed'} />;
}

/// <summary>
/// Read-only detail page for a single audit log entry. The audit table family is keyed by type
/// (general / est / scep / cmp / acme / msae / network), carried in the route, so the page hits the matching
/// by-id endpoint. Audit entries are immutable, so the page is View-only (Edit disabled). An MSAE
/// refusal is explained above the raw fields (see msaeRefusals.ts) so the operator reads the fix first.
/// </summary>
const AuditLogDetail: React.FC = () => {
    const { type = 'general', id } = useParams<{ type: string; id: string }>();
    const navigate = useNavigate();

    const [log, setLog] = useState<any | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    useEffect(() => {
        if (!TYPES.has(type)) { setError(`Unknown audit type "${type}".`); setLoading(false); return; }
        let cancelled = false;
        setLoading(true);
        setError(null);
        const path = type === 'general' ? `/api/v1/admin/audit/${id}` : `/api/v1/admin/audit/${type}/${id}`;
        apiGet<any>(path)
            .then((data) => { if (!cancelled) { setLog(data); setLoading(false); } })
            .catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load audit entry')); setLoading(false); } });
        return () => { cancelled = true; };
    }, [type, id]);

    if (loading) return <div className="p-6 text-sm text-ink-muted">Loading…</div>;
    if (error) return (
        <div className="p-6 space-y-3">
            <InlineNotice notice={error} variant="line" />
            <button onClick={() => navigate('/audit')} className="px-3 py-1.5 text-sm bg-sunken rounded">Back to Audit Logs</button>
        </div>
    );
    if (!log) return (
        <div className="p-6 space-y-3">
            <p className="text-sm text-ink-muted">Audit entry not found.</p>
            <button onClick={() => navigate('/audit')} className="px-3 py-1.5 text-sm bg-sunken rounded">Back to Audit Logs</button>
        </div>
    );

    const typeLabel = type === 'general' ? 'General' : type === 'network' ? 'Request audit' : type.toUpperCase();

    return (
        <DetailPage
            breadcrumbs={[{ label: 'Audit Logs', to: '/audit' }, { label: typeLabel }, { label: auditTitle(type, log) }]}
            title={auditTitle(type, log)}
            status={auditStatus(type, log)}
            subtitle={<><Tag label={typeLabel} /> <Timestamp value={log.timestamp} className="ml-2" /></>}
            backTo="/audit"
        >
            {() => ({
                cards: detailCards(auditLogCards(), {
                    entry: (
                        <DetailSection title="Audit Entry">
                            {type === 'msae' && <MsaeWhyNotice log={log} className="mb-4" />}
                            <div className="grid grid-cols-1 @[48rem]:grid-cols-2 gap-x-8">
                                <DetailField label="Timestamp" value={<Timestamp value={log.timestamp} />} />
                                <AuditFields log={log} omit={TIMESTAMP_KEYS} wideClassName="@[48rem]:col-span-2" />
                            </div>
                        </DetailSection>
                    ),
                }),
            })}
        </DetailPage>
    );
};

export default AuditLogDetail;
