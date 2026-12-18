import React, { useState, useEffect } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { apiGet, apiPostWithMfa, apiPutWithMfa, API_BASE } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { scopeKey, scopeLabel } from '../scope';
import { FieldHint, inputClass, labelClass } from '@shared/components/forms';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { useAuth } from '../context/AuthContext';
import { Capabilities } from '@shared/generated';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { actionButton } from '@shared/components/actionButtons';
import { LdapPublisherManager } from './LdapPublishers';
import { StepUpOps } from '@shared/generated';
import { listDate } from './listDisplay';
import { type CaCrlRow, crlFindings, crlRowName, disableMessage, toTimeSpan } from './crlStatus';
import { CrlIntervalField, CrlOverlapField } from './crlScheduleFields';
import { CronText } from './schedulerUi';
import { publicBaseUrlProblem, publicBaseUrlWarning } from './serviceUrlRules';

const rowKey = (r: CaCrlRow): string => r.caCertificateId;

/** The schedule's state as a badge: on, off, or none. */
const ScheduleBadge: React.FC<{ row: CaCrlRow }> = ({ row }) =>
    row.scheduleId == null
        ? <span className="text-xs text-ink-muted">None</span>
        : <StatusBadge status={row.scheduleEnabled ? 'enabled' : 'disabled'} label={row.scheduleEnabled ? 'On' : 'Off'} />;

/** The current CRL's expiry, in red once it has passed. */
const ValidUntil: React.FC<{ row: CaCrlRow; now: Date }> = ({ row, now }) => {
    if (!row.nextUpdate) return <span className="text-xs text-ink-muted">-</span>;
    const past = new Date(row.nextUpdate).getTime() <= now.getTime();
    return <span className={`text-xs ${past ? 'text-crit' : 'text-ink'}`} title={past ? 'Expired: relying parties that check revocation refuse this CA\'s certificates' : undefined}>{listDate(row.nextUpdate, now)}</span>;
};

/** The CRL downloads a row has: the full CRL once one is published, the delta when one is configured. */
const Downloads: React.FC<{ row: CaCrlRow }> = ({ row }) => {
    const serial = row.caCertificateSerial;
    if (!serial || row.crlNumber == null) return <span className="text-xs text-ink-muted">-</span>;
    const link = 'text-xs text-accent-ink hover:underline';
    return (
        <span className="flex gap-3" onClick={(e) => e.stopPropagation()}>
            <a href={`${API_BASE}/crl/${serial}`} target="_blank" rel="noopener noreferrer" className={link}>Full</a>
            {row.hasDelta && <a href={`${API_BASE}/crl/${serial}/delta`} target="_blank" rel="noopener noreferrer" className={link}>Delta</a>}
        </span>
    );
};

/* ─── CRL tab: one row per CA, its current CRL and its schedule ─── */
const CrlTab: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const navigate = useNavigate();
    const { scope, inScope } = useScope();
    const [rows, setRows] = useState<CaCrlRow[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [confirmDisable, setConfirmDisable] = useState<CaCrlRow[] | null>(null);
    const [disabling, setDisabling] = useState(false);
    const [showCreate, setShowCreate] = useState(false);
    const [creating, setCreating] = useState(false);
    const emptyForm = { caCertificateId: '', name: '', interval: '0 */6 * * *', overlap: '1h' };
    const [form, setForm] = useState(emptyForm);
    const now = new Date();

    const load = () => {
        setLoading(true);
        setError(null);
        apiGet<CaCrlRow[]>('/api/v1/admin/crl-schedules/current')
            .then((data) => setRows(Array.isArray(data) ? data : []))
            .catch((err) => setError(errorNotice(err, 'The CRLs of the CAs could not be loaded.')))
            .finally(() => setLoading(false));
    };
    useEffect(load, []);

    const visible = rows.filter((r) => inScope(r.caId));
    const unscheduled = visible.filter((r) => r.scheduleId == null && r.keyGeneration == null);
    const duplicates = visible.filter((r) => r.fullScheduleCount > 1);

    const openCreate = (row?: CaCrlRow) => {
        setForm({ ...emptyForm, caCertificateId: row?.caCertificateId ?? '', name: row ? `${row.caName} CRL` : '' });
        setShowCreate(true);
    };

    const handleCreate = async () => {
        const overlapPeriod = toTimeSpan(form.overlap);
        if (overlapPeriod === null) {
            showToast('error', "Overlap must look like '1h', '30m', '1h30m', or 'hh:mm:ss'.");
            return;
        }
        setCreating(true);
        try {
            await apiPostWithMfa('/api/v1/admin/crl-schedules', {
                name: form.name.trim(),
                updateInterval: form.interval.trim(),
                caCertificateId: form.caCertificateId,
                overlapPeriod,
            }, requireStepUp, StepUpOps.CreateCrlSchedule);
            showToast('success', 'CRL schedule created');
            setShowCreate(false);
            load();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'The schedule could not be created.');
        } finally {
            setCreating(false);
        }
    };

    // Enable and disable go through the bulk endpoint, so a selection asks for one step-up.
    const setEnabled = async (targets: CaCrlRow[], enabled: boolean) => {
        const actions = targets
            .filter((r) => r.scheduleId && !!r.scheduleEnabled !== enabled)
            .map((r) => ({ id: r.scheduleId!, action: enabled ? 'enable' : 'disable' }));
        if (actions.length === 0) { showToast('info', `Every selected schedule is already ${enabled ? 'on' : 'off'}.`); return; }
        try {
            const res: any = await apiPostWithMfa('/api/v1/admin/crl-schedules/bulk', { actions }, requireStepUp, StepUpOps.BulkCrlSchedule);
            const okCount = res?.ok ?? 0, skipped = res?.skipped ?? 0, failed = res?.failed ?? 0;
            if (okCount) showToast('success', `${enabled ? 'Turned on' : 'Turned off'} ${okCount} schedule${okCount !== 1 ? 's' : ''}.`);
            if (skipped) showToast('warning', `${skipped} skipped (not found or not permitted).`);
            if (failed) showToast('error', `${failed} failed.`);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'The change failed.');
        } finally {
            load();
        }
    };

    const performDisable = async () => {
        if (!confirmDisable) return;
        setDisabling(true);
        await setEnabled(confirmDisable, false);
        setDisabling(false);
        setConfirmDisable(null);
    };

    const columns: DataTableColumn<CaCrlRow>[] = [
        { key: 'ca', header: 'CA', defaultWidth: 220, minWidth: 140, card: 'title', exportValue: (r) => crlRowName(r), sortable: true, render: (r) => <span className="text-ink truncate">{crlRowName(r)}</span> },
        { key: 'schedule', header: 'Schedule', defaultWidth: 90, truncate: false, card: 'status', exportValue: (r) => (r.scheduleId == null ? 'none' : r.scheduleEnabled ? 'on' : 'off'), render: (r) => <ScheduleBadge row={r} /> },
        { key: 'number', header: 'CRL Number', defaultWidth: 100, align: 'right', exportValue: (r) => r.crlNumber ?? '', sortValue: (r) => r.crlNumber ?? -1, render: (r) => <span className="data-mono text-ink">{r.crlNumber ?? '-'}</span> },
        { key: 'entries', header: 'Entries', defaultWidth: 80, align: 'right', exportValue: (r) => r.entryCount ?? '', render: (r) => <span className="data-mono text-ink">{r.entryCount != null ? r.entryCount.toLocaleString('en-US') : '-'}</span> },
        { key: 'published', header: 'Published', defaultWidth: 170, exportValue: (r) => r.thisUpdate ?? '', render: (r) => <span className="text-xs text-ink">{listDate(r.thisUpdate, now)}</span> },
        { key: 'validUntil', header: 'Valid Until', defaultWidth: 170, card: 'fact', exportValue: (r) => r.nextUpdate ?? '', render: (r) => <ValidUntil row={r} now={now} /> },
        { key: 'nextRun', header: 'Next Run', defaultWidth: 200, headerTitle: 'In your time zone. Hover for the schedule in UTC and its cron expression.', exportValue: (r) => r.nextRunUtc ?? '', render: (r) => (r.scheduleEnabled ? <CronText expression={r.updateInterval} at={r.nextRunUtc} hour12 className="truncate" /> : <span className="text-xs text-ink-muted">-</span>) },
        { key: 'download', header: 'Download', defaultWidth: 110, truncate: false, hideable: false, exportValue: () => '', render: (r) => <Downloads row={r} /> },
    ];

    const bulkActions: DataTableBulkAction<CaCrlRow>[] = [
        { label: 'Turn On', enabledFor: (r) => r.scheduleId != null, onClick: (sel) => setEnabled(sel, true) },
        { label: 'Turn Off', enabledFor: (r) => r.scheduleId != null, onClick: (sel) => setConfirmDisable(sel.filter((r) => r.scheduleEnabled)) },
    ];

    const findings = crlFindings(visible, now);

    return (
        <div className="space-y-4">
            {showCreate && (
                <div className="bg-raised border border-line rounded-lg p-4 space-y-3 lg:w-1/2">
                    <h4 className="text-sm font-semibold text-ink">New CRL Schedule</h4>
                    <div>
                        <label className={labelClass}>Certificate Authority</label>
                        <select value={form.caCertificateId} onChange={(e) => {
                            const row = unscheduled.find((r) => r.caCertificateId === e.target.value);
                            setForm({ ...form, caCertificateId: e.target.value, name: form.name || (row ? `${row.caName} CRL` : '') });
                        }} className={inputClass}>
                            <option value="">Choose a CA...</option>
                            {unscheduled.map((r) => <option key={r.caCertificateId} value={r.caCertificateId}>{r.caName}</option>)}
                        </select>
                        <FieldHint>Only CAs without a CRL schedule are listed: a CA has one.</FieldHint>
                    </div>
                    <div>
                        <label className={labelClass}>Name</label>
                        <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} className={inputClass} />
                    </div>
                    <CrlIntervalField value={form.interval} onChange={(interval) => setForm({ ...form, interval })} />
                    <CrlOverlapField value={form.overlap} onChange={(overlap) => setForm({ ...form, overlap })} />
                    <div className="flex gap-2">
                        <button onClick={handleCreate} disabled={creating || !form.name.trim() || !form.interval.trim() || !form.caCertificateId}
                            className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                            {creating ? 'Creating...' : 'Create'}
                        </button>
                        <button onClick={() => setShowCreate(false)} className={actionButton}>Cancel</button>
                    </div>
                </div>
            )}

            {findings.length > 0 && (
                <ul className="space-y-1 text-xs" role="status">
                    {findings.map((f) => <li key={f.key} className={f.tone === 'crit' ? 'text-crit' : 'text-warn'}>{f.text}.</li>)}
                </ul>
            )}
            {duplicates.map((r) => (
                <InlineNotice key={`dup-${r.caCertificateId}`} severity="warning" notice={
                    `${crlRowName(r)} has ${r.fullScheduleCount} full CRL schedules, from before a second was refused. CRLs are signed under ${r.scheduleName ?? 'one'}: an enabled one first, then the highest CRL number.`} />
            ))}

            <DataTable<CaCrlRow>
                tableId="distribution-crls"
                title="CRLs"
                toolbarAction={unscheduled.length > 0 ? <NewButton what="CRL schedule" open={showCreate} onClick={() => (showCreate ? setShowCreate(false) : openCreate())} /> : undefined}
                rows={visible}
                rowKey={rowKey}
                loading={loading}
                error={error}
                empty={scope.kind !== 'all' ? `No CAs in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No certificate authorities.'}
                columns={columns}
                selectable
                rowSelectable={(r) => r.scheduleId != null}
                bulkActions={bulkActions}
                exportFileName="crls"
                onRowClick={(r) => (r.scheduleId ? navigate(`/distribution/crl/${r.scheduleId}`) : openCreate(r))}
            />

            <ConfirmModal
                isOpen={!!confirmDisable}
                title="Turn Off CRL Schedule"
                tone="warn"
                message={confirmDisable && confirmDisable.length > 0 ? (
                    <div className="space-y-2">
                        {confirmDisable.map((r) => <p key={r.caCertificateId}>{disableMessage(crlRowName(r), r.nextUpdate, now)}</p>)}
                    </div>
                ) : 'None of the selected schedules is on.'}
                confirmLabel="Turn Off"
                confirmDisabled={!confirmDisable || confirmDisable.length === 0}
                loading={disabling}
                onConfirm={performDisable}
                onCancel={() => setConfirmDisable(null)}
            />
        </div>
    );
};

/* ─── LDAP tab: every publisher of the CAs in scope, with its CA ─── */
/** Remounted on every scope switch (see `Distribution`). */
const LdapTab: React.FC<{ initialCaId?: string }> = ({ initialCaId }) => <LdapPublisherManager initialCaId={initialCaId} />;

/* ─── Service URLs tab: each CA's public base URL, and the addresses it gives ─── */
interface ServiceUrlRow { caCertId: string; name: string; label: string; publicBaseUrl: string }

const ServiceUrlsTab: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { inScope, scope } = useScope();
    const [rows, setRows] = useState<ServiceUrlRow[]>([]);
    const [loading, setLoading] = useState(true);
    // Each source is tracked separately: without the hierarchy there are no rows to show, and
    // without the saved URLs every row would present as "unset" and invite a save that clobbers a
    // real value.
    const [hierarchyError, setHierarchyError] = useState<string | null>(null);
    const [urlsError, setUrlsError] = useState<string | null>(null);
    const [editing, setEditing] = useState<ServiceUrlRow | null>(null);
    const [draft, setDraft] = useState('');
    const [saving, setSaving] = useState(false);
    const [reload, setReload] = useState(0);

    const flatten = (list: any[]): any[] => {
        const out: any[] = [];
        for (const ca of list) { out.push(ca); if (ca.children?.length) out.push(...flatten(ca.children)); }
        return out;
    };

    // Reloads on every scope switch. The previous scope's rows go at once, and an answer for a
    // scope already left is dropped.
    const currentScope = scopeKey(scope);
    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setRows([]);
        setHierarchyError(null);
        setUrlsError(null);
        Promise.all([
            apiGet<any>('/api/v1/admin/authorities/hierarchy').catch((err) => { if (!cancelled) setHierarchyError(err.message || 'request failed'); return []; }),
            apiGet<any>('/api/v1/admin/ca-service-urls').catch((err) => { if (!cancelled) setUrlsError(err.message || 'request failed'); return []; }),
        ]).then(([h, su]) => {
            if (cancelled) return;
            const flat = flatten(Array.isArray(h) ? h : (h.items || h.authorities || []))
                .filter((ca: any) => !ca.isSshCa && inScope(ca.id || ca.caId));
            const list = Array.isArray(su) ? su : (su.items || []);
            const byKey: Record<string, string> = {};
            for (const s of list) { const k = s.caCertificateId || s.caId; if (k) byKey[k] = s.publicBaseUrl || ''; }
            setRows(flat
                .map((ca: any): ServiceUrlRow | null => {
                    const caCertId = ca.certificateId || ca.certificate?.certificateId;
                    if (!caCertId) return null;
                    return {
                        caCertId,
                        name: ca.name || ca.subjectDN || caCertId,
                        label: ca.label || ca.serialNumber || ca.certificate?.serialNumber || '',
                        publicBaseUrl: byKey[caCertId] ?? (ca.serviceUrls?.publicBaseUrl || ''),
                    };
                })
                .filter((r): r is ServiceUrlRow => r !== null));
        }).finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [currentScope, reload]); // eslint-disable-line react-hooks/exhaustive-deps

    const startEdit = (row: ServiceUrlRow) => { setEditing(row); setDraft(row.publicBaseUrl); };

    const save = async () => {
        if (!editing) return;
        setSaving(true);
        try {
            // Step-up gated (update-ca-service-url): the base URL redirects CDP, AIA and OCSP lookups.
            await apiPutWithMfa(`/api/v1/admin/ca-service-urls/${editing.caCertId}`, { publicBaseUrl: draft.trim() || null }, requireStepUp, StepUpOps.UpdateCaServiceUrl, editing.caCertId);
            showToast('success', 'Public base URL saved');
            setEditing(null);
            setReload((n) => n + 1);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'The public base URL could not be saved.');
        } finally {
            setSaving(false);
        }
    };

    const problem = publicBaseUrlProblem(draft);
    const warning = problem ? null : publicBaseUrlWarning(draft);
    const base = (url: string) => url.trim().replace(/\/+$/, '');

    const columns: DataTableColumn<ServiceUrlRow>[] = [
        { key: 'ca', header: 'CA', defaultWidth: 220, minWidth: 140, card: 'title', exportValue: (r) => r.name, render: (r) => <span className="text-ink truncate">{r.name}</span> },
        {
            key: 'base', header: 'Public Base URL', defaultWidth: 280, card: 'fact', exportValue: (r) => r.publicBaseUrl,
            render: (r) => {
                const bad = publicBaseUrlProblem(r.publicBaseUrl) ?? publicBaseUrlWarning(r.publicBaseUrl);
                return r.publicBaseUrl
                    ? <span className={`data-mono truncate ${bad ? 'text-warn' : 'text-ink'}`} title={bad ?? undefined}>{r.publicBaseUrl}</span>
                    : <span className="text-xs text-warn" title={publicBaseUrlWarning('') ?? undefined}>None</span>;
            },
        },
        { key: 'cdp', header: 'CRL Address', defaultWidth: 300, exportValue: (r) => (r.publicBaseUrl ? `${base(r.publicBaseUrl)}/crl/${r.label}` : ''), render: (r) => <span className="data-mono text-xs text-ink-muted truncate">{r.publicBaseUrl ? `${base(r.publicBaseUrl)}/crl/${r.label}` : '-'}</span> },
        { key: 'edit', header: '', defaultWidth: 80, truncate: false, hideable: false, resizable: false, exportValue: () => '', render: (r) => <button onClick={(e) => { e.stopPropagation(); startEdit(r); }} className="text-xs text-accent-ink hover:underline">Edit</button> },
    ];

    return (
        <div className="space-y-4">
            <p className="text-xs text-ink-muted">
                Each CA writes its CRL, OCSP and CA certificate addresses into the certificates it issues, from its public base URL:
                <code className="mono"> /crl/{'{label}'}</code>, <code className="mono">/ocsp</code> and <code className="mono">/ca/{'{label}'}</code> are added to it.
            </p>
            {hierarchyError && (
                <div className="text-sm text-crit" role="status">Unavailable: could not load the CA hierarchy ({hierarchyError}). Nothing is listed because of that, not because there are no CAs.</div>
            )}
            {urlsError && (
                <div className="text-sm text-crit" role="status">Unavailable: could not load the saved public base URLs ({urlsError}). A URL may show as None where one is set; saving now would overwrite it. Reload before editing.</div>
            )}
            {editing && (
                <div className="bg-raised border border-line rounded-lg p-4 space-y-3 lg:w-1/2">
                    <h4 className="text-sm font-semibold text-ink">Public Base URL of {editing.name}</h4>
                    <div>
                        <label className={labelClass}>Public Base URL</label>
                        <input type="text" value={draft} onChange={(e) => setDraft(e.target.value)} placeholder="http://pki.example.com" className={`${inputClass} data-mono`} />
                        {problem && <FieldHint tone="warn">{problem}</FieldHint>}
                        {warning && <FieldHint tone="warn">{warning}</FieldHint>}
                        {!problem && draft.trim() && (
                            <div className="text-xs text-ink-muted space-y-0.5 mt-2">
                                <div>CRL: <span className="font-mono">{base(draft)}/crl/{editing.label}</span></div>
                                <div>OCSP: <span className="font-mono">{base(draft)}/ocsp</span></div>
                                <div>CA certificate: <span className="font-mono">{base(draft)}/ca/{editing.label}</span></div>
                            </div>
                        )}
                        <FieldHint>Only certificates issued after the save carry the new addresses.</FieldHint>
                    </div>
                    <div className="flex gap-2">
                        <button onClick={save} disabled={saving || !!problem || draft.trim() === editing.publicBaseUrl}
                            className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                            {saving ? 'Saving...' : 'Save'}
                        </button>
                        <button onClick={() => setEditing(null)} className={actionButton}>Cancel</button>
                    </div>
                </div>
            )}
            <DataTable<ServiceUrlRow>
                tableId="distribution-service-urls"
                title="Service URLs"
                rows={hierarchyError ? [] : rows}
                rowKey={(r) => r.caCertId}
                loading={loading}
                empty={scope.kind !== 'all' ? `No certificate authorities in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No certificate authorities.'}
                columns={columns}
                exportFileName="service-urls"
                onRowClick={startEdit}
            />
        </div>
    );
};

/* ─── CA Distribution Page ─── */
const Distribution: React.FC = () => {
    const { can } = useAuth();
    const isAdmin = can(Capabilities.SystemManage);
    const [searchParams, setSearchParams] = useSearchParams();
    const { caId: scopeCaId, scope } = useScope();
    const caIdParam = searchParams.get('caId') || scopeCaId || undefined;
    type Tab = 'crl' | 'ldap' | 'serviceurls';
    const requestedTab = searchParams.get('tab');
    const [tab, setTab] = useState<Tab>(
        (requestedTab === 'ldap' || requestedTab === 'serviceurls') && isAdmin ? requestedTab : 'crl');

    const selectTab = (t: Tab) => {
        setTab(t);
        const next = new URLSearchParams(searchParams);
        next.set('tab', t);
        setSearchParams(next, { replace: true });
    };

    const tabs: { key: Tab; label: string }[] = [
        { key: 'crl', label: 'CRL' },
        ...(isAdmin ? [{ key: 'ldap' as const, label: 'LDAP' }, { key: 'serviceurls' as const, label: 'Service URLs' }] : []),
    ];

    return (
        <div className="p-3 sm:p-6 space-y-6">
            <h1 className="text-xl font-semibold text-ink">CA Distribution</h1>

            <div className="tab-strip">
                {tabs.map((t) => (
                    <button key={t.key} onClick={() => selectTab(t.key)}
                        className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${tab === t.key
                            ? 'text-accent-ink border-accent'
                            : 'text-ink-muted border-transparent hover:text-ink'}`}>
                        {t.label}
                    </button>
                ))}
            </div>

            {tab === 'crl' && <CrlTab />}
            {tab === 'ldap' && isAdmin && <LdapTab key={`${scopeKey(scope)}:${caIdParam ?? ''}`} initialCaId={caIdParam} />}
            {tab === 'serviceurls' && isAdmin && <ServiceUrlsTab />}
        </div>
    );
};

export default Distribution;
