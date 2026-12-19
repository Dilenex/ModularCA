import React, { useState, useEffect } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPost, apiPostWithMfa } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useToast } from '@shared/context/ToastContext';
import { useStepUp } from '../components/StepUpMfaContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { StepUpOps } from '@shared/generated';
import { FieldHint, ToggleField, inputClass, labelClass } from '@shared/components/forms';
import { actionButton } from '@shared/components/actionButtons';
import { listDate } from './listDisplay';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import type { CardSpec } from '@shared/cardLayout';
import { LDAP_COLUMN_SIZES } from './distributionLayout';

interface LdapPublisher {
    id: string;
    caId: string;
    caName: string;
    name: string;
    host: string;
    port: number;
    useSsl: boolean;
    username: string;
    baseDn: string;
    userDnTemplate: string;
    updateInterval: string;
    enabled: boolean;
    publishCACert: boolean;
    publishCRL: boolean;
    publishDelta: boolean;
    publishUserCerts: boolean;
    lastUpdatedUtc: string | null;
    nextUpdateUtc: string | null;
}

/** LDAPS and plain LDAP's ports: the form moves between them as encryption is turned on or off. */
const LDAPS_PORT = '636';
const LDAP_PORT = '389';

/** A new publisher's starting values: encrypted, on the LDAPS port. Stored publishers keep theirs. */
const defaultForm = {
    caId: '',
    name: '',
    host: '',
    port: LDAPS_PORT,
    useSsl: true,
    username: '',
    password: '',
    baseDn: '',
    userDnTemplate: '',
    updateInterval: '',
    enabled: true,
    publishCACert: true,
    publishCRL: true,
    publishDelta: false,
    publishUserCerts: false,
};

function publishFlags(p: LdapPublisher): string {
    const flags: string[] = [];
    if (p.publishCACert) flags.push('CA Cert');
    if (p.publishCRL) flags.push('CRL');
    if (p.publishDelta) flags.push('Delta');
    if (p.publishUserCerts) flags.push('User Certs');
    return flags.length > 0 ? flags.join(', ') : 'None';
}

/* ─── read-only drawer for a publisher ─── */
const LdapPublisherDrawer: React.FC<{ publisher: LdapPublisher }> = ({ publisher: p }) => (
    <div className="text-sm">
        <DetailField label="Name" value={p.name} />
        <DetailField label="CA" value={p.caName} />
        <DetailField label="Host" value={`${p.host}:${p.port}`} mono />
        <DetailField label="Status" value={p.enabled ? 'Enabled' : 'Disabled'} />
        <DetailField label="Use SSL" value={p.useSsl ? 'Yes' : 'No'} />
        <DetailField label="Bind DN" value={p.username || '-'} mono />
        <DetailField label="Base DN" value={p.baseDn} mono />
        <DetailField label="User DN Template" value={p.userDnTemplate || '-'} mono />
        <DetailField label="Update Interval" value={p.updateInterval || '-'} mono />
        <DetailField label="Publish" value={publishFlags(p)} />
        <DetailField label="Last Published" value={listDate(p.lastUpdatedUtc)} />
        <DetailField label="Next Run" value={listDate(p.nextUpdateUtc)} />
        <p className="text-[11px] text-ink-muted pt-3">Open the full page to edit settings.</p>
    </div>
);

/// <summary>
/// The LDAP publishers of every CA in scope, in one table with a CA column. `initialCaId` (a
/// deep link from a CA's page) narrows the table to that CA until the reader picks All CAs. New
/// asks for the CA; delete, test and the detail page go to each publisher's own CA. `header` is
/// the CA Distribution page's heading and tabs, laid out with the table card so they move with it.
/// </summary>
export const LdapPublisherManager: React.FC<{ initialCaId?: string; header?: React.ReactNode; blockSets?: readonly CardSpec[][] }> = ({ initialCaId, header, blockSets }) => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { inScope } = useScope();
    const [cas, setCas] = useState<{ id: string; name: string }[]>([]);
    const [caFilter, setCaFilter] = useState<string>(initialCaId || '');

    const [publishers, setPublishers] = useState<LdapPublisher[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    // Create form
    const [showCreate, setShowCreate] = useState(false);
    const [creating, setCreating] = useState(false);
    const [form, setForm] = useState({ ...defaultForm });

    // Test connection state
    const [testingId, setTestingId] = useState<string | null>(null);

    // Bulk delete confirm
    const [confirmBulk, setConfirmBulk] = useState<LdapPublisher[] | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    const pathOf = (caId: string) => `/api/v1/admin/authorities/${caId}/ldap-publishers`;

    const load = () => {
        setLoading(true);
        setError(null);
        apiGet<LdapPublisher[]>('/api/v1/admin/ldap-publishers')
            .then((data) => setPublishers(Array.isArray(data) ? data : []))
            .catch((err) => setError(errorNotice(err, 'The LDAP publishers could not be loaded.')))
            .finally(() => setLoading(false));
    };

    useEffect(() => {
        load();
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => {
                const list: any[] = Array.isArray(data) ? data : (data.items || data.authorities || []);
                setCas(list.filter((ca) => !ca.isSshCa && inScope(ca.id || ca.caId)).map((ca) => ({ id: ca.id || ca.caId, name: ca.name || ca.subjectDN })));
            })
            .catch(() => setCas([]));
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const inScopeCount = publishers.filter((p) => inScope(p.caId)).length;
    const visible = publishers.filter((p) => inScope(p.caId) && (!caFilter || p.caId === caFilter));

    const openCreate = () => {
        setForm({ ...defaultForm, caId: caFilter || (cas.length === 1 ? cas[0].id : '') });
        setShowCreate(!showCreate);
    };

    const handleCreate = async () => {
        if (!form.caId || !form.name.trim() || !form.host.trim() || !form.baseDn.trim()) {
            showToast('error', 'CA, Name, Host and Base DN are required');
            return;
        }
        setCreating(true);
        try {
            await apiPostWithMfa(pathOf(form.caId), {
                name: form.name,
                host: form.host,
                port: parseInt(form.port, 10) || (form.useSsl ? 636 : 389),
                useSsl: form.useSsl,
                username: form.username || undefined,
                password: form.password || undefined,
                baseDn: form.baseDn,
                userDnTemplate: form.userDnTemplate || undefined,
                updateInterval: form.updateInterval || undefined,
                enabled: form.enabled,
                publishCACert: form.publishCACert,
                publishCRL: form.publishCRL,
                publishDelta: form.publishDelta,
                publishUserCerts: form.publishUserCerts,
            }, requireStepUp, StepUpOps.CreateLdapPublisher, form.caId);
            showToast('success', 'LDAP publisher created');
            setShowCreate(false);
            setForm({ ...defaultForm });
            load();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to create publisher');
        } finally {
            setCreating(false);
        }
    };

    const handleTest = async (p: LdapPublisher) => {
        setTestingId(p.id);
        try {
            const result = await apiPost<any>(`${pathOf(p.caId)}/${p.id}/test`, {});
            if (result?.success) {
                showToast('success', result.message || 'Connection successful');
            } else {
                showToast('error', result?.message || 'Connection test failed');
            }
        } catch (err: any) {
            showToast('error', err.message || 'Connection test failed');
        } finally {
            setTestingId(null);
        }
    };

    const performBulkDelete = async () => {
        if (!confirmBulk) return;
        setConfirmLoading(true);
        // A step-up token is bound to one CA, so a selection across CAs asks once per CA.
        const byCa = new Map<string, LdapPublisher[]>();
        for (const p of confirmBulk) byCa.set(p.caId, [...(byCa.get(p.caId) ?? []), p]);
        let okCount = 0, skipped = 0, failed = 0;
        try {
            for (const [caId, group] of byCa) {
                const res: any = await apiPostWithMfa(`${pathOf(caId)}/bulk`, { actions: group.map((p) => ({ id: p.id, action: 'delete' })) },
                    requireStepUp, StepUpOps.BulkLdapPublisher, caId);
                okCount += res?.ok ?? 0; skipped += res?.skipped ?? 0; failed += res?.failed ?? 0;
            }
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Bulk delete failed.');
        } finally {
            if (okCount) showToast('success', `Deleted ${okCount} publisher${okCount !== 1 ? 's' : ''}.`);
            if (skipped) showToast('warning', `${skipped} skipped (not found).`);
            if (failed) showToast('error', `${failed} failed to delete.`);
            load();
            setConfirmLoading(false);
            setConfirmBulk(null);
        }
    };


    /// <summary>
    /// Renders the create/edit form fields for an LDAP publisher using the provided state and setter.
    /// </summary>
    const renderFormFields = (f: typeof defaultForm, setF: (v: typeof defaultForm) => void, isEdit: boolean) => (
        <div className="space-y-3">
            {!isEdit && (
                <div className="md:w-1/2">
                    <label className={labelClass}>Certificate Authority *</label>
                    <select value={f.caId} onChange={(e) => setF({ ...f, caId: e.target.value })} className={inputClass}>
                        <option value="">Choose a CA...</option>
                        {cas.map((ca) => <option key={ca.id} value={ca.id}>{ca.name}</option>)}
                    </select>
                </div>
            )}
            <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                <div>
                    <label className={labelClass}>Name *</label>
                    <input type="text" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })}
                        placeholder="Production LDAP" className={inputClass} />
                </div>
                <div>
                    <label className={labelClass}>Host *</label>
                    <input type="text" value={f.host} onChange={(e) => setF({ ...f, host: e.target.value })}
                        placeholder="ldap.example.com" className={inputClass} />
                </div>
                <div>
                    <label className={labelClass}>Port</label>
                    <input type="text" inputMode="numeric" value={f.port}
                        onChange={(e) => setF({ ...f, port: e.target.value.replace(/\D/g, '') })}
                        placeholder="389" className={inputClass} />
                </div>
                <div>
                    <label className={labelClass}>Bind DN</label>
                    <input type="text" value={f.username} onChange={(e) => setF({ ...f, username: e.target.value })}
                        placeholder="cn=admin,dc=example,dc=com" className={`${inputClass} font-mono`} />
                    <FieldHint>The distinguished name the publisher binds as (sent to the server as its username). Leave blank for an anonymous bind.</FieldHint>
                </div>
                <div>
                    <label className={labelClass}>Password</label>
                    <input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })}
                        placeholder={isEdit ? '(unchanged)' : ''} className={inputClass} autoComplete="new-password" />
                    {!f.useSsl && (
                        <FieldHint tone="warn">
                            Without SSL the bind password is sent to {f.host || 'the directory'} in cleartext. Enable it and use the LDAPS port (usually 636). Many directories, Active Directory included, reject unencrypted simple binds outright.
                        </FieldHint>
                    )}
                </div>
                <div>
                    <label className={labelClass}>Base DN *</label>
                    <input type="text" value={f.baseDn} onChange={(e) => setF({ ...f, baseDn: e.target.value })}
                        placeholder="dc=example,dc=com" className={inputClass} />
                </div>
                <div className="md:col-span-2">
                    <label className={labelClass}>User DN Template</label>
                    <input type="text" value={f.userDnTemplate} onChange={(e) => setF({ ...f, userDnTemplate: e.target.value })}
                        placeholder="uid={email},ou=People,{baseDn}" className={inputClass} />
                </div>
                <div>
                    <label className={labelClass}>Update Interval (cron)</label>
                    <input type="text" value={f.updateInterval} onChange={(e) => setF({ ...f, updateInterval: e.target.value })}
                        placeholder="0 */6 * * *" className={`${inputClass} font-mono`} />
                </div>
            </div>
            <div className="flex flex-wrap gap-4 pt-2">
                <ToggleField label="Use SSL" checked={f.useSsl} onChange={(v) => setF({
                    ...f, useSsl: v,
                    port: v && f.port === LDAP_PORT ? LDAPS_PORT : !v && f.port === LDAPS_PORT ? LDAP_PORT : f.port,
                })} />
                <ToggleField label="Enabled" checked={f.enabled} onChange={(v) => setF({ ...f, enabled: v })} />
            </div>
            <div className="pt-2">
                <span className={`${labelClass} mb-2`}>Publish Options</span>
                <div className="flex flex-wrap gap-4">
                    <label className="flex items-center gap-1.5 text-sm text-ink cursor-pointer">
                        <input type="checkbox" checked={f.publishCACert} onChange={(e) => setF({ ...f, publishCACert: e.target.checked })}
                            className="rounded border-line-strong text-accent-ink focus:ring-accent" />
                        CA Certificate
                    </label>
                    <label className="flex items-center gap-1.5 text-sm text-ink cursor-pointer">
                        <input type="checkbox" checked={f.publishCRL} onChange={(e) => setF({ ...f, publishCRL: e.target.checked })}
                            className="rounded border-line-strong text-accent-ink focus:ring-accent" />
                        CRL
                    </label>
                    <label className="flex items-center gap-1.5 text-sm text-ink cursor-pointer">
                        <input type="checkbox" checked={f.publishDelta} onChange={(e) => setF({ ...f, publishDelta: e.target.checked })}
                            className="rounded border-line-strong text-accent-ink focus:ring-accent" />
                        Delta CRL
                    </label>
                    <label className="flex items-center gap-1.5 text-sm text-ink cursor-pointer">
                        <input type="checkbox" checked={f.publishUserCerts} onChange={(e) => setF({ ...f, publishUserCerts: e.target.checked })}
                            className="rounded border-line-strong text-accent-ink focus:ring-accent" />
                        User Certificates
                    </label>
                </div>
            </div>
        </div>
    );

    const columns: DataTableColumn<LdapPublisher>[] = [
        { key: 'name', header: 'Name', ...LDAP_COLUMN_SIZES.name, truncate: false, card: 'title', exportValue: (p) => p.name, render: (p) => <span className="text-ink truncate">{p.name}</span> },
        { key: 'ca', header: 'CA', ...LDAP_COLUMN_SIZES.ca, card: 'fact', exportValue: (p) => p.caName, sortable: true, render: (p) => <span className="text-ink truncate">{p.caName}</span> },
        { key: 'status', header: 'Status', ...LDAP_COLUMN_SIZES.status, truncate: false, exportValue: (p) => (p.enabled ? 'enabled' : 'disabled'), render: (p) => <StatusBadge status={p.enabled ? 'enabled' : 'disabled'} /> },
        { key: 'host', header: 'Host', ...LDAP_COLUMN_SIZES.host, exportValue: (p) => `${p.host}:${p.port}`, render: (p) => <span className="data-mono text-ink truncate">{p.host}:{p.port}</span> },
        { key: 'publishes', header: 'Publishes', ...LDAP_COLUMN_SIZES.publishes, exportValue: (p) => publishFlags(p), render: (p) => <span className="text-xs text-ink truncate">{publishFlags(p)}</span> },
        { key: 'update', header: 'Update', ...LDAP_COLUMN_SIZES.update, exportValue: (p) => p.updateInterval || '', render: (p) => <span className="data-mono text-ink">{p.updateInterval || '-'}</span> },
        { key: 'lastUpdated', header: 'Last Published', ...LDAP_COLUMN_SIZES.lastUpdated, exportValue: (p) => p.lastUpdatedUtc ?? '', render: (p) => <span className="text-xs text-ink">{listDate(p.lastUpdatedUtc)}</span> },
    ];

    const bulkActions: DataTableBulkAction<LdapPublisher>[] = [
        { label: 'Test Connection', single: true, enabledFor: (p) => testingId !== p.id, onClick: (rows) => handleTest(rows[0]) },
        { label: 'Delete', variant: 'danger', onClick: (rows) => setConfirmBulk(rows) },
    ];

    return (
        <div className="space-y-4">
            {/* One table card, centered with the heading, the tabs and the form above it (TablePage). */}
            <TablePage headerClassName="space-y-6" ask={tableAskWidth(columns, { open: true, tick: true })} blockSets={blockSets} header={(<>
            {header}
            {showCreate && (
                <div className="bg-raised border border-line rounded-lg p-4 space-y-3">
                    <h4 className="text-sm font-semibold text-ink">New LDAP Publisher</h4>
                    {renderFormFields(form, setForm, false)}
                    <div className="flex gap-2">
                        <button onClick={handleCreate} disabled={creating || !form.caId || !form.name.trim() || !form.host.trim() || !form.baseDn.trim()}
                            className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                            {creating ? 'Creating...' : 'Create'}
                        </button>
                        <button onClick={() => setShowCreate(false)} className={actionButton}>Cancel</button>
                    </div>
                </div>
            )}
            </>)}>
            <DataTable<LdapPublisher>
                width="full"
                above={cas.length > 1 ? (
                    <div className="flex items-center gap-3 flex-wrap">
                        <label className="text-sm text-ink" htmlFor="ldap-ca-filter">CA</label>
                        <select id="ldap-ca-filter" value={caFilter} onChange={(e) => setCaFilter(e.target.value)}
                            className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent min-w-[240px]">
                            <option value="">All CAs</option>
                            {cas.map((ca) => <option key={ca.id} value={ca.id}>{ca.name}</option>)}
                        </select>
                    </div>
                ) : undefined}
                tableId="distribution-ldap-publishers"
                toolbarAction={<NewButton what="LDAP publisher" open={showCreate} onClick={openCreate} />}
                title="Publishers"
                rows={visible}
                unfilteredCount={inScopeCount}
                rowKey={(p) => p.id}
                loading={loading}
                error={error}
                empty={caFilter ? 'No LDAP publishers for this CA.' : 'No LDAP publishers.'}
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="ldap-publishers"
                renderDrawer={(p) => <LdapPublisherDrawer publisher={p} />}
                drawerTitle={(p) => p.name}
                detailPath={(p) => `/distribution/ldap/${p.id}?caId=${p.caId}`}
            />
            </TablePage>

            <ConfirmModal
                isOpen={!!confirmBulk}
                title="Delete LDAP Publishers"
                message={confirmBulk ? `Delete ${confirmBulk.length} publisher${confirmBulk.length !== 1 ? 's' : ''}? This cannot be undone.` : ''}
                confirmLabel="Delete"
                loading={confirmLoading}
                onConfirm={performBulkDelete}
                onCancel={() => setConfirmBulk(null)}
            />
        </div>
    );
};

export default LdapPublisherManager;
