import React, { useState, useEffect } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiDeleteWithMfa } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { DrawerUsedBy, UnusedTag, ProfileDeleteModal } from './profiles/ProfileUsedBy';
import { requestCertProfileText } from './profiles/profileColumns';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { Capabilities, StepUpOps } from '@shared/generated';
import { useAuth } from '../context/AuthContext';
import { isUnboundRequestProfile, mayChangeProfile } from './profiles/instanceWide';
import { NewProfileButton } from './profiles/NewProfileButton';
import { sanRequirementLabel } from '../components/requestProfileRules';
import { CaScopeName } from '../components/CaScopeName';
import { useScope } from '../context/ScopeContext';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { parentsOutside, rowsInScope } from './scopedRows';
import { scopeKey } from '../scope';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import { REQUEST_PROFILE_COLUMN_SIZES, profilesBlockSets } from './profilesLayout';

/** The Profiles page's block, kept on this tab as on the others. */
const REQUEST_PROFILES_BLOCK_SETS = profilesBlockSets();

/* read-only drawer for a request profile row */
const RequestProfileDrawer: React.FC<{ profile: any; parentName: (id?: string | null) => string | undefined; certProfiles: string }> = ({ profile: p, parentName, certProfiles }) => (
    <div className="text-sm">
        <DetailField label="Name" value={p.name} />
        <DetailField label="Description" value={p.description} />
        <DetailField label="Certificate Profile" value={certProfiles} />
        <DetailField label="Require Approval" value={p.requireApproval ? 'Yes' : 'No'} />
        <DetailField label="Subject DN Rules" value={`${p.subjectDnRules?.length || 0} rule(s)`} />
        <DetailField label="SANs" value={sanRequirementLabel(p.sanRules)} />
        {p.inheritsFromId && <DetailField label="Inherits From" value={`${parentName(p.inheritsFromId)}${p.inheritanceEnabled ? '' : ' (inheritance off)'}`} />}
        <DetailField label="CA Scope" value={<CaScopeName caId={p.certificateAuthorityId} fallback="System-wide" />} />
        <DrawerUsedBy type="request" id={p.id} />
        <p className="text-[11px] text-ink-muted pt-3">Open the full page to view rules or edit.</p>
    </div>
);

/// <summary>
/// Request Profiles tab: a DataTable of enrollment request profiles, narrowed to the console's scope
/// (the scope's CAs' profiles and the system-wide ones). Creating one and row detail and editing
/// live on /profiles/request/new and /profiles/request/:id. `header` is the Profiles page's heading
/// and tabs, laid out with the table card so they move with it.
/// </summary>
const RequestProfiles: React.FC<{ header?: React.ReactNode }> = ({ header }) => {
    const { requireStepUp } = useStepUp();
    const { showToast } = useToast();
    const { can } = useAuth();
    const systemCaManage = can(Capabilities.CaManage);
    const [profiles, setProfiles] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [confirmDelete, setConfirmDelete] = useState<any | null>(null);
    const [deleting, setDeleting] = useState(false);
    // A request profile belongs to the CA it is bound to; a CA or space scope keeps the ones bound
    // to a CA it covers and the unbound, system-wide ones, as Signing Profiles does. The server
    // narrows the list to the scope by that rule (caId or spaceId), and the list is still filtered
    // here: the server judges a space by the CAs the database holds in it, this by the CAs of it
    // the caller administers, and what is shown stays the narrower of the two.
    const { inScope, cas, caQuery, scope } = useScope();
    const currentScope = scopeKey(scope);
    const visibleProfiles = rowsInScope(profiles, (p) => p.certificateAuthorityId, cas, inScope, { keepUnbound: true });
    // Profiles outside the scope, loaded only when a listed profile inherits from one, to name it.
    const [parents, setParents] = useState<any[]>([]);
    // Certificate profile names, for the Certificate Profile column.
    const [certProfiles, setCertProfiles] = useState<any[]>([]);
    useEffect(() => {
        apiGet<any>('/api/v1/admin/cert-profiles')
            .then((data) => setCertProfiles(Array.isArray(data) ? data : (data.items || data.profiles || [])))
            .catch(() => {});
    }, []);
    const certProfileName = (id: string | null | undefined) => (id ? (certProfiles.find((c) => (c.id || c.certProfileId) === id)?.name ?? 'a profile you cannot see') : null);
    const certProfileText = (p: any) => {
        const allowed: string[] = Array.isArray(p.allowedCertProfileIds) ? p.allowedCertProfileIds : [];
        return requestCertProfileText(certProfileName(p.defaultCertProfileId), allowed.length, !!p.defaultCertProfileId && allowed.includes(p.defaultCertProfileId));
    };

    // Only the newest load writes, so a reload after a delete, or for a scope already left,
    // cannot be overtaken by an older one.
    const loads = useLatestRequest();
    const load = () => {
        const current = loads.begin();
        setLoading(true);
        setError(null);
        const scoped = caQuery();
        apiGet<any>(`/api/v1/admin/request-profiles${scoped}`)
            .then((data) => {
                if (!current()) return;
                const rows: any[] = Array.isArray(data) ? data : (data.items || data.profiles || []);
                setProfiles(rows);
                // A profile may inherit from one bound to another CA, which a narrowed list leaves out.
                if (scoped && parentsOutside(rows).length > 0)
                    apiGet<any>('/api/v1/admin/request-profiles')
                        .then((all) => { if (current()) setParents(Array.isArray(all) ? all : (all.items || all.profiles || [])); })
                        .catch(() => {});
            })
            .catch((err) => { if (current()) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (current()) setLoading(false); });
    };

    // Reload on every scope switch, including between two spaces; the previous scope's rows go at once.
    useEffect(() => {
        setProfiles([]);
        load();
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    const resolveParentName = (id: string | undefined | null) => {
        if (!id) return undefined;
        const p = profiles.find((pr) => pr.id === id) ?? parents.find((pr) => pr.id === id);
        return p ? p.name : id;
    };

    const performDelete = async () => {
        if (!confirmDelete) return;
        setDeleting(true);
        try {
            await apiDeleteWithMfa(`/api/v1/admin/request-profiles/${confirmDelete.id}`, requireStepUp, StepUpOps.DeleteRequestProfile, confirmDelete.id);
            showToast('success', 'Request profile deleted');
            load();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to delete request profile');
        } finally {
            setDeleting(false);
            setConfirmDelete(null);
        }
    };

    const columns: DataTableColumn<any>[] = [
        {
            key: 'name', header: 'Name', ...REQUEST_PROFILE_COLUMN_SIZES.name, truncate: false, exportValue: (p) => p.name,
            render: (p) => (
                <span className="flex items-center gap-2 min-w-0">
                    <span className="text-ink font-medium truncate">{p.name}</span>
                    {p.inheritanceEnabled && p.inheritsFromId && (
                        <span className="px-2 py-0.5 text-[10px] rounded bg-accent-soft text-accent-ink border border-accent/40 shrink-0">Inherits: {resolveParentName(p.inheritsFromId)}</span>
                    )}
                    <UnusedTag profile={p} />
                </span>
            ),
        },
        { key: 'approval', header: 'Approval', ...REQUEST_PROFILE_COLUMN_SIZES.approval, truncate: false, exportValue: (p) => (p.requireApproval ? 'Required' : 'Auto'), render: (p) => <Tag label={p.requireApproval ? 'Required' : 'Auto'} /> },
        { key: 'dnRules', header: 'DN Rules', ...REQUEST_PROFILE_COLUMN_SIZES.dnRules, exportValue: (p) => (p.subjectDnRules?.length || 0), render: (p) => { const n = p.subjectDnRules?.length || 0; return <span className="text-xs text-ink">{n} {n === 1 ? 'rule' : 'rules'}</span>; } },
        { key: 'san', header: 'SAN', ...REQUEST_PROFILE_COLUMN_SIZES.san, truncate: false, exportValue: (p) => sanRequirementLabel(p.sanRules), render: (p) => <Tag label={sanRequirementLabel(p.sanRules)} /> },
        { key: 'certProfile', header: 'Certificate Profile', ...REQUEST_PROFILE_COLUMN_SIZES.certProfile, exportValue: certProfileText, render: (p) => { const t = certProfileText(p); return <span className="text-xs text-ink-muted truncate" title={t}>{t}</span>; } },
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Delete', single: true, variant: 'danger', onClick: (rows) => setConfirmDelete(rows[0]), enabledFor: (p) => mayChangeProfile(isUnboundRequestProfile(p), systemCaManage) },
    ];

    return (
        <div className="space-y-4 sm:space-y-6">
            <TablePage header={header} blockSets={REQUEST_PROFILES_BLOCK_SETS} ask={tableAskWidth(columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                toolbarAction={<NewProfileButton type="request" />}
                tableId="request-profiles"
                title="Request Profiles"
                findable
                rows={visibleProfiles}
                rowKey={(p) => p.id}
                loading={loading}
                error={error}
                empty="No request profiles found"
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="request-profiles"
                renderDrawer={(p) => <RequestProfileDrawer profile={p} parentName={resolveParentName} certProfiles={certProfileText(p)} />}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/profiles/request/${p.id}`}
            />
            </TablePage>

            <ProfileDeleteModal
                type="request"
                profile={confirmDelete ? { id: confirmDelete.id, name: confirmDelete.name } : null}
                deleting={deleting}
                onConfirm={performDelete}
                onCancel={() => setConfirmDelete(null)}
            />
        </div>
    );
};

export default RequestProfiles;
