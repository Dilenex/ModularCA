import React, { useCallback, useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet } from '../api/client';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { MSAE_TEMPLATES_PATH, msaeNewTemplatePath, msaeTemplatePath } from './msaeScope';
import { oidReadableByWindows, templateKind, templateVersion, type TemplateRow } from './windowsAutoenrollment';

const INVISIBLE_TITLE = 'An OID arc above 2^63-1; Windows drops this template silently. Set a readable OID.';
const UNOFFERED_TITLE = 'Made before 0.4.7 without an OID. Only a request naming it gets it; saving it once offers it to every Windows client.';
const APPROVAL_TITLE = 'Every enrollment waits in the approval queue; the client polls until it is issued.';

/**
 * The Templates tab of Windows Autoenrollment: the templates of one CA. Every enabled template is
 * offered to Windows clients through the policy service, and a client names one in its request.
 * A row opens the template's own page; "+ New" opens an empty one for this CA.
 */
export const WindowsTemplates: React.FC<{ caId: string; caName: string }> = ({ caId, caName }) => {
    const navigate = useNavigate();
    const [templates, setTemplates] = useState<TemplateRow[]>([]);
    const [approval, setApproval] = useState<Set<string>>(new Set());
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    const loads = useLatestRequest();
    const load = useCallback(() => {
        const current = loads.begin();
        if (!caId) { setTemplates([]); setLoading(false); return; }
        setLoading(true);
        setError(null);
        apiGet<TemplateRow[]>(`/api/v1/admin/templates?caId=${encodeURIComponent(caId)}`)
            .then((data) => { if (current()) setTemplates(Array.isArray(data) ? data : []); })
            .catch((err) => { if (current()) setError(errorNotice(err, 'Could not load the templates')); })
            .finally(() => { if (current()) setLoading(false); });
    }, [caId, loads]);

    useEffect(() => { load(); }, [load]);

    // The template DTO does not carry the approval flag; it is read off the request profiles.
    useEffect(() => {
        apiGet<any>('/api/v1/admin/request-profiles')
            .then((data) => {
                const list: any[] = Array.isArray(data) ? data : (data?.items || []);
                setApproval(new Set(list.filter((p) => p.requireApproval === true).map((p) => p.id)));
            })
            .catch(() => setApproval(new Set()));
    }, []);

    const columns: DataTableColumn<TemplateRow>[] = [
        { key: 'name', header: 'Name', defaultWidth: 240, sortable: true, exportValue: (t) => t.name, render: (t) => (
            <span className="min-w-0">
                <span className="text-ink font-medium truncate block">{t.name}</span>
                {t.description && <span className="block text-xs text-ink-muted truncate">{t.description}</span>}
            </span>
        ) },
        { key: 'kind', header: 'For', defaultWidth: 110, sortable: true, sortValue: (t) => templateKind(t.msaeMachineType), exportValue: (t) => templateKind(t.msaeMachineType),
            render: (t) => <span className="text-xs text-ink">{templateKind(t.msaeMachineType)}</span> },
        { key: 'certProfile', header: 'Certificate Profile', defaultWidth: 180, sortable: true, exportValue: (t) => t.certProfileName || t.certProfileId,
            render: (t) => <span className="text-ink text-xs truncate">{t.certProfileName || t.certProfileId}</span> },
        { key: 'signingProfile', header: 'Signing Profile', defaultWidth: 180, sortable: true, exportValue: (t) => t.signingProfileName || t.signingProfileId,
            render: (t) => <span className="text-ink text-xs truncate">{t.signingProfileName || t.signingProfileId}</span> },
        // What a Windows client sees: whether the template survives its OID parser, the version it
        // is advertised at, and whether issuance waits for approval.
        { key: 'windows', header: 'Windows', headerTitle: 'Listed when Windows can read the OID, Invisible when it cannot, Not offered without one; then the advertised version.', defaultWidth: 220, truncate: false, sortable: true,
            sortValue: (t) => (t.isEnabled ? (oidReadableByWindows(t.msaeTemplateOid) ? 2 : 1) : 0),
            exportValue: (t) => (!t.isEnabled ? '' : !t.msaeTemplateOid ? 'Not offered' : `${oidReadableByWindows(t.msaeTemplateOid) ? 'Listed' : 'Invisible'} v${templateVersion(t)}`),
            render: (t) => {
                if (!t.isEnabled) return <span className="text-ink-muted">-</span>;
                if (!t.msaeTemplateOid) return <span title={UNOFFERED_TITLE}><StatusBadge status="disabled" label="Not offered" /></span>;
                const listed = oidReadableByWindows(t.msaeTemplateOid);
                return (
                    <span className="inline-flex items-center gap-1.5 flex-wrap">
                        <span title={listed ? 'The OID parses on Windows; the template appears in the policy list.' : INVISIBLE_TITLE}>
                            <StatusBadge status={listed ? 'active' : 'revoked'} label={listed ? 'Listed' : 'Invisible'} />
                        </span>
                        <span className="data-mono text-ink-muted">v{templateVersion(t)}</span>
                        {t.requestProfileId && approval.has(t.requestProfileId) && (
                            <span title={APPROVAL_TITLE} className="inline-block px-2 py-0.5 text-xs rounded border bg-warn-soft text-warn border-warn/40">Approval</span>
                        )}
                    </span>
                );
            } },
        { key: 'enabled', header: 'Enabled', defaultWidth: 110, truncate: false, sortable: true, sortValue: (t) => !!t.isEnabled, exportValue: (t) => (t.isEnabled ? 'Enabled' : 'Disabled'),
            render: (t) => <StatusBadge status={t.isEnabled ? 'enabled' : 'disabled'} label={t.isEnabled ? 'Enabled' : 'Disabled'} /> },
    ];

    return (
        <div className="space-y-3">
            <p className="text-sm text-ink-muted max-w-3xl">
                Every enabled template of {caName || 'this CA'} is offered to Windows clients through the policy service, and a client names one in its request. ACME, EST, SCEP and CMP use the CA&apos;s protocol settings instead.
            </p>
            <DataTable<TemplateRow>
                tableId="windows-templates"
                title="Templates"
                columns={columns}
                rows={templates}
                rowKey={(t) => t.id}
                loading={loading}
                error={error}
                empty={`${caName || 'This CA'} has no templates yet.`}
                sort={{ key: 'name', dir: 'asc' }}
                detailPath={(t) => msaeTemplatePath(t.id)}
                onRefresh={load}
                toolbarAction={caId ? <NewButton what="template" onClick={() => navigate(msaeNewTemplatePath(caId))} /> : undefined}
            />
        </div>
    );
};

/** `/templates`, the page's place before 0.4.7: the Templates tab, keeping the scope in the query string. */
export const TemplatesRedirect: React.FC = () => {
    const { search } = useLocation();
    return <Navigate to={{ pathname: MSAE_TEMPLATES_PATH, search }} replace />;
};

export default WindowsTemplates;
