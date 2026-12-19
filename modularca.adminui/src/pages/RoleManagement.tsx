import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice, STEP_UP_CANCELLED } from '@shared-auth/api/notices';
import { apiGet, apiPostWithMfa, apiDeleteWithMfa } from '../api/client';
import { useToast } from '@shared/context/ToastContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { Tag } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { InlineNotice } from '@shared/components/InlineNotice';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { StepUpOps } from '@shared/generated';
import { catalogByArea, roleSummary, type CapabilityCatalog } from './accessText';
import { deleteRolesText, holdersText } from './roleModel';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import { ROLE_COLUMN_SIZES } from './listPageLayout';

/** A role as the list returns it. */
export interface RoleSummary {
    id: string;
    name: string;
    description: string;
    isBuiltIn: boolean;
    spaceId: string | null;
    capabilityCount: number;
    capabilityNames?: string[];
    groupCount?: number;
    userCount?: number;
    createdAt: string;
}

/** What a role is, against a group's base role: shown above the list. */
const ROLES_EXPLAINED = {
    title: 'Roles reach people through groups',
    detail: 'A role is a named set of capabilities. Each group has a base role, its template, and may be given extra roles on its page; members hold them where the group applies.',
};

/* ── read-only drawer: what the role gives and who holds it ──────────────────── */
const RoleDrawer: React.FC<{ role: RoleSummary; catalog: CapabilityCatalog | null }> = ({ role, catalog }) => {
    const held = new Set(role.capabilityNames ?? []);
    return (
        <div className="text-sm space-y-3">
            <div>
                <DetailField label="Description" value={role.description || '-'} />
                <DetailField label="Kind" value={role.isBuiltIn ? 'Built-in: the same on every instance' : 'Custom'} />
                <DetailField label="Held by" value={holdersText(role.groupCount ?? 0, role.userCount ?? 0)} />
            </div>
            <div className="space-y-2">
                {catalogByArea(catalog).map((s) => {
                    const inArea = s.entries.filter((e) => held.has(e.capability));
                    if (inArea.length === 0) return null;
                    return (
                        <div key={s.area}>
                            <div className="label-caps text-ink-muted">{s.area}</div>
                            <ul className="text-sm text-ink space-y-1">{inArea.map((e) => <li key={e.capability}>{e.label}</li>)}</ul>
                        </div>
                    );
                })}
                {held.size === 0 && <p className="text-ink-muted">No capabilities.</p>}
            </div>
        </div>
    );
};

/**
 * Roles: every role with a short summary of what it gives, who holds it and whether it is
 * built-in. A system administrator creates custom roles here and gives them to groups on the
 * group's page; built-in roles are the same on every instance and cannot be changed.
 */
const RoleManagement: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [roles, setRoles] = useState<RoleSummary[]>([]);
    const [catalog, setCatalog] = useState<CapabilityCatalog | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [refreshTrigger, setRefreshTrigger] = useState(0);

    const [showCreate, setShowCreate] = useState(false);
    const [createForm, setCreateForm] = useState({ name: '', description: '' });
    const [creating, setCreating] = useState(false);
    const [createError, setCreateError] = useState<NoticeInput | null>(null);

    const [confirmBulk, setConfirmBulk] = useState<RoleSummary[] | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);
    const [deleteProblems, setDeleteProblems] = useState<string[]>([]);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        Promise.all([
            apiGet<any>('/api/v1/admin/roles'),
            apiGet<CapabilityCatalog>('/api/v1/admin/roles/capability-catalog', { toast: false }).catch(() => null),
        ]).then(([data, cat]) => {
            if (cancelled) return;
            setRoles(Array.isArray(data) ? data : (data.items || data.roles || []));
            setCatalog(cat);
            setLoading(false);
        }).catch((err) => { if (!cancelled) { setError(errorNotice(err, 'Failed to load roles')); setLoading(false); } });
        return () => { cancelled = true; };
    }, [refreshTrigger]);

    const openCreate = () => { setShowCreate((v) => !v); setCreateForm({ name: '', description: '' }); setCreateError(null); };

    const handleCreate = async (e: React.FormEvent) => {
        e.preventDefault();
        setCreating(true);
        setCreateError(null);
        try {
            const name = createForm.name.trim();
            await apiPostWithMfa('/api/v1/admin/roles', { name, description: createForm.description }, requireStepUp, StepUpOps.CreateRole);
            setShowCreate(false);
            setCreateForm({ name: '', description: '' });
            showToast('success', `Role ${name} created. Choose its capabilities on its page.`);
            setRefreshTrigger((t) => t + 1);
        } catch (err: any) {
            if (err.message !== STEP_UP_CANCELLED) setCreateError(errorNotice(err, 'The role was not created'));
        } finally {
            setCreating(false);
        }
    };

    const performBulkDelete = async () => {
        if (!confirmBulk) return;
        setConfirmLoading(true);
        const problems: string[] = [];
        let ok = 0;
        try {
            for (const r of confirmBulk) {
                if (r.isBuiltIn) continue;
                try { await apiDeleteWithMfa(`/api/v1/admin/roles/${r.id}`, requireStepUp, StepUpOps.DeleteRole, r.id); ok++; }
                catch (err: any) {
                    if (err.message === STEP_UP_CANCELLED) break;
                    problems.push(`${r.name}: ${err.message || 'refused'}`);
                }
            }
            if (ok) showToast('success', `Deleted ${ok} role${ok !== 1 ? 's' : ''}.`);
            setDeleteProblems(problems);
            setRefreshTrigger((t) => t + 1);
        } finally {
            setConfirmLoading(false);
            setConfirmBulk(null);
        }
    };

    const columns: DataTableColumn<RoleSummary>[] = [
        { key: 'name', header: 'Name', ...ROLE_COLUMN_SIZES.name, truncate: false, exportValue: (r) => r.name, render: (r) => <span className="text-ink font-medium truncate">{r.name}</span> },
        { key: 'gives', header: 'Gives', ...ROLE_COLUMN_SIZES.gives, truncate: false, exportValue: (r) => roleSummary(r.capabilityNames ?? [], catalog?.capabilities ?? []),
            render: (r) => <span className="text-xs text-ink whitespace-normal">{roleSummary(r.capabilityNames ?? [], catalog?.capabilities ?? [])}</span> },
        { key: 'held', header: 'Held by', ...ROLE_COLUMN_SIZES.held, exportValue: (r) => holdersText(r.groupCount ?? 0, r.userCount ?? 0),
            render: (r) => <Link to={`/roles/${r.id}#held-by`} className="text-xs text-accent-ink hover:underline">{holdersText(r.groupCount ?? 0, r.userCount ?? 0)}</Link> },
        { key: 'kind', header: 'Kind', ...ROLE_COLUMN_SIZES.kind, truncate: false, exportValue: (r) => (r.isBuiltIn ? 'Built-in' : 'Custom'),
            render: (r) => (r.isBuiltIn ? <Tag label="Built-in" /> : <span className="text-xs text-ink-muted">Custom</span>) },
        { key: 'description', header: 'Description', ...ROLE_COLUMN_SIZES.description, exportValue: (r) => r.description || '', render: (r) => <span className="text-xs text-ink-muted truncate">{r.description || '-'}</span> },
    ];

    const bulkActions: DataTableBulkAction<RoleSummary>[] = [
        { label: 'Delete', variant: 'danger', enabledFor: (r) => !r.isBuiltIn, onClick: (rows) => setConfirmBulk(rows) },
    ];

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* One table card, centered with the heading, the notice and the form above it (TablePage). */}
            <TablePage ask={tableAskWidth(columns, { open: true, tick: true })} header={(<>
            <h1 className="text-xl font-semibold text-ink">Roles</h1>
            <InlineNotice severity="info" notice={ROLES_EXPLAINED} />

            {showCreate && (
                <form onSubmit={handleCreate} className="bg-raised border border-line rounded-lg p-4 space-y-3 max-w-3xl">
                    <h3 className="text-sm font-semibold text-ink">New role</h3>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                            <label htmlFor="role-name" className={labelClass}>Name</label>
                            <input id="role-name" type="text" required maxLength={100} value={createForm.name}
                                onChange={(e) => setCreateForm({ ...createForm, name: e.target.value })} className={inputClass} />
                        </div>
                        <div>
                            <label htmlFor="role-description" className={labelClass}>Description (optional)</label>
                            <input id="role-description" type="text" maxLength={500} value={createForm.description}
                                onChange={(e) => setCreateForm({ ...createForm, description: e.target.value })} className={inputClass} />
                        </div>
                    </div>
                    <FieldHint>A new role holds nothing. Choose its capabilities on its page, then give it to a group.</FieldHint>
                    {createError && <InlineNotice notice={createError} />}
                    <div className="flex gap-2">
                        <button type="submit" disabled={creating || !createForm.name.trim()} className={actionButtonPrimary}>{creating ? 'Creating…' : 'Create role'}</button>
                        <button type="button" onClick={openCreate} className={actionButton}>Cancel</button>
                    </div>
                </form>
            )}

            {deleteProblems.length > 0 && (
                <InlineNotice severity="warning" onDismiss={() => setDeleteProblems([])} notice={{ title: 'Some roles were not deleted', items: deleteProblems }} />
            )}
            </>)}>
            <DataTable<RoleSummary>
                width="full"
                tableId="roles"
                toolbarAction={<NewButton what="role" open={showCreate} onClick={openCreate} />}
                title="Roles"
                rows={roles}
                rowKey={(r) => r.id}
                loading={loading}
                error={error}
                findable
                empty="No roles."
                columns={columns}
                selectable
                rowSelectable={(r) => !r.isBuiltIn}
                bulkActions={bulkActions}
                exportFileName="roles"
                renderDrawer={(r) => <RoleDrawer role={r} catalog={catalog} />}
                drawerTitle={(r) => r.name}
                detailPath={(r) => `/roles/${r.id}`}
            />
            </TablePage>

            <ConfirmModal
                isOpen={!!confirmBulk}
                title="Delete roles"
                message={confirmBulk ? deleteRolesText(confirmBulk) : ''}
                confirmLabel="Delete"
                loading={confirmLoading}
                onConfirm={performBulkDelete}
                onCancel={() => setConfirmBulk(null)}
            />
        </div>
    );
};

export default RoleManagement;
