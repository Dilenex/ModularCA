import React, { useState, useEffect } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { useSearchParams } from 'react-router-dom';
import { apiGet, apiPost, apiPostWithMfa, apiPutWithMfa, API_BASE } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { scopeKey, scopeLabel } from '../scope';
import { rowsInScope } from './scopedRows';
import { FieldHint } from '@shared/components/forms';
import { useStepUp } from '../components/StepUpMfaContext';
import { useToast } from '@shared/context/ToastContext';
import { useAuth } from '../context/AuthContext';
import { Capabilities } from '@shared/generated';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import ConfirmModal from '../components/ConfirmModal';
import { DataTable, DataTableColumn, DataTableBulkAction } from '@shared/components/DataTable';
import { NewButton } from '@shared/components/NewButton';
import { LdapPublisherManager } from './LdapPublishers';
import { StepUpOps } from '@shared/generated';
import { type CrlScheduleRow, crlAvailability } from './crlAvailability';
import { CronText } from './schedulerUi';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

const crlId = (s: any): string => s.id || s.scheduleId || s.name;

/* ─── read-only drawer for a CRL schedule ─── */
const CrlScheduleDrawer: React.FC<{ schedule: any }> = ({ schedule: s }) => (
    <div className="text-sm">
        <DetailField label="Name" value={s.name} />
        <DetailField label="CA" value={s.caName || s.caId || '-'} />
        <DetailField label="Status" value={s.enabled ? 'Enabled' : 'Disabled'} />
        <DetailField label="Update Schedule" value={<CronText expression={s.updateInterval || s.cronExpression} at={s.nextUpdateUtc || s.nextUpdate} hour12 />} />
        <DetailField label="Delta Schedule" value={s.deltaInterval ? <CronText expression={s.deltaInterval} hour12 /> : '-'} />
        <DetailField label="Overlap Period" value={s.overlapPeriod ? String(s.overlapPeriod) : '-'} />
        <DetailField label="Description" value={s.description || '-'} />
        <DetailField label="Last Generated" value={formatDate(s.lastGenerated || s.lastRun)} />
        <DetailField label="Next Update" value={formatDate(s.nextUpdateUtc || s.nextUpdate)} />
        <p className="text-[11px] text-ink-muted pt-3">Open the full page to edit intervals.</p>
    </div>
);

/* ─── CRL Schedules Section ─── */
const CrlSchedulesSection: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [schedules, setSchedules] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [showCreate, setShowCreate] = useState(false);
    const [creating, setCreating] = useState(false);
    const [cas, setCas] = useState<any[]>([]);
    // The CA list is what the scope filter and the CA selector are built from; when it cannot be
    // loaded the page must say so rather than showing an empty selector and an empty table.
    const [casError, setCasError] = useState<string | null>(null);
    const [casLoaded, setCasLoaded] = useState(false);
    // Bulk delete confirm
    const [confirmBulk, setConfirmBulk] = useState<any[] | null>(null);
    const [confirmLoading, setConfirmLoading] = useState(false);

    const [form, setForm] = useState({
        name: '',
        cronExpression: '',
        caId: '',
        overlapPeriod: '',
    });

    // CRL schedules key on the CA's certificate; under a CA or space scope keep the schedules of
    // the CAs it covers. Filtered here, so the table follows a scope switch without a reload; a
    // narrowed table waits for the CA list it is narrowed by rather than saying "none".
    const { scope, inScope } = useScope();
    const narrowed = scope.kind !== 'all';
    const visibleSchedules = rowsInScope(schedules, (sch) => sch.caCertificateId || sch.caId, cas, inScope);
    const tableLoading = loading || (narrowed && !casLoaded && !casError);

    const load = () => {
        setLoading(true);
        setError(null);
        apiGet<any>('/api/v1/admin/crl-schedules')
            .then((data) => setSchedules(Array.isArray(data) ? data : (data.items || data.schedules || [])))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
    };

    useEffect(() => {
        load();
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => { setCas(Array.isArray(data) ? data : (data.items || data.authorities || [])); setCasError(null); setCasLoaded(true); })
            .catch((err) => setCasError(err.message || 'request failed'));
    }, []);

    const handleCreate = async () => {
        // The form's field names are not the API's. CreateCrlConfigurationRequest declares
        // Name / UpdateInterval / OverlapPeriod / CaCertificateId, so posting the form object
        // verbatim sent `cronExpression` and `caId` to fields that do not exist: UpdateInterval
        // arrived empty (and is [Required]) and CaCertificateId arrived as Guid.Empty. The form
        // could never succeed, whatever was typed into it.
        const overlapPeriod = toTimeSpan(form.overlapPeriod);
        if (overlapPeriod === null) {
            showToast('error', "Overlap period must look like '1h', '30m', '1h30m', or 'hh:mm:ss'.");
            return;
        }
        setCreating(true);
        try {
            await apiPostWithMfa('/api/v1/admin/crl-schedules', {
                name: form.name,
                updateInterval: form.cronExpression,
                caCertificateId: form.caId,
                overlapPeriod,
            }, requireStepUp, StepUpOps.CreateCrlSchedule);
            setShowCreate(false);
            setForm({ name: '', cronExpression: '', caId: '', overlapPeriod: '' });
            load();
        } catch (err: any) {
            showToast('error', err.message || 'Failed to create schedule');
        } finally {
            setCreating(false);
        }
    };

    // Enable/disable/delete go through the bulk endpoint so the whole multi-row selection
    // is authorized by ONE step-up prompt (batch-scoped 'bulk-crl-schedule' token) instead
    // of one prompt per row.
    const bulkSetEnabled = async (rows: any[], enabled: boolean) => {
        const actions = rows
            .filter((s) => !!s.enabled !== enabled)
            .map((s) => ({ id: crlId(s), action: enabled ? 'enable' : 'disable' }));
        if (actions.length === 0) { showToast('info', `All selected schedules already ${enabled ? 'enabled' : 'disabled'}.`); return; }
        try {
            const res: any = await apiPostWithMfa('/api/v1/admin/crl-schedules/bulk', { actions }, requireStepUp, StepUpOps.BulkCrlSchedule);
            const okCount = res?.ok ?? 0, skipped = res?.skipped ?? 0, failed = res?.failed ?? 0;
            if (okCount) showToast('success', `${enabled ? 'Enabled' : 'Disabled'} ${okCount} schedule${okCount !== 1 ? 's' : ''}.`);
            if (skipped) showToast('warning', `${skipped} skipped (not found or not permitted).`);
            if (failed) showToast('error', `${failed} failed.`);
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Bulk update failed.');
        } finally {
            load();
        }
    };

    const performBulkDelete = async () => {
        if (!confirmBulk) return;
        setConfirmLoading(true);
        const actions = confirmBulk.map((s) => ({ id: crlId(s), action: 'delete' }));
        try {
            const res: any = await apiPostWithMfa('/api/v1/admin/crl-schedules/bulk', { actions }, requireStepUp, StepUpOps.BulkCrlSchedule);
            const okCount = res?.ok ?? 0, skipped = res?.skipped ?? 0, failed = res?.failed ?? 0;
            if (okCount) showToast('success', `Deleted ${okCount} schedule${okCount !== 1 ? 's' : ''}.`);
            if (skipped) showToast('warning', `${skipped} skipped (not found or not permitted).`);
            if (failed) showToast('error', `${failed} failed to delete.`);
            load();
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Bulk delete failed.');
        } finally {
            setConfirmLoading(false);
            setConfirmBulk(null);
        }
    };

    const columns: DataTableColumn<any>[] = [
        { key: 'name', header: 'Name', defaultWidth: 240, minWidth: 140, truncate: false, exportValue: (s) => s.name, render: (s) => <span className="text-ink truncate">{s.name}</span> },
        { key: 'status', header: 'Status', defaultWidth: 100, truncate: false, exportValue: (s) => (s.enabled ? 'enabled' : 'disabled'), render: (s) => <StatusBadge status={s.enabled ? 'enabled' : 'disabled'} /> },
        { key: 'cron', header: 'Schedule', defaultWidth: 220, headerTitle: 'In your time zone. Hover for the schedule in UTC and its cron expression.', exportValue: (s) => s.cronExpression || s.updateInterval, render: (s) => <CronText expression={s.cronExpression || s.updateInterval} at={s.nextUpdateUtc || s.nextUpdate} hour12 className="truncate" /> },
        { key: 'ca', header: 'CA', defaultWidth: 160, exportValue: (s) => s.caName || s.caId || '', render: (s) => <span className="text-ink truncate">{s.caName || s.caId || '-'}</span> },
        { key: 'last', header: 'Last Generated', defaultWidth: 160, exportValue: (s) => formatDate(s.lastGenerated || s.lastRun), render: (s) => <span className="text-xs text-ink">{formatDate(s.lastGenerated || s.lastRun)}</span> },
        { key: 'next', header: 'Next Update', defaultWidth: 160, exportValue: (s) => formatDate(s.nextUpdateUtc || s.nextUpdate), render: (s) => <span className="text-xs text-ink">{formatDate(s.nextUpdateUtc || s.nextUpdate)}</span> },
    ];

    const bulkActions: DataTableBulkAction<any>[] = [
        { label: 'Enable', onClick: (rows) => bulkSetEnabled(rows, true) },
        { label: 'Disable', onClick: (rows) => bulkSetEnabled(rows, false) },
        { label: 'Delete', variant: 'danger', onClick: (rows) => setConfirmBulk(rows) },
    ];

    return (
        <div className="space-y-4">
            {showCreate && (
                <div className="bg-raised border border-line rounded-lg p-4 space-y-3">
                    <h4 className="text-sm font-semibold text-ink">New CRL Schedule</h4>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">Name</label>
                            <input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent" />
                        </div>
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">Update interval (cron)</label>
                            <input type="text" placeholder="e.g. 0 */6 * * *" value={form.cronExpression} onChange={(e) => setForm({ ...form, cronExpression: e.target.value })}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent" />
                            <FieldHint>A five-field cron expression saying when a fresh CRL is signed and published.</FieldHint>
                        </div>
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">Certificate Authority</label>
                            <select value={form.caId} onChange={(e) => setForm({ ...form, caId: e.target.value })}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent">
                                <option value="">Select CA...</option>
                                {/* value is the CA's CERTIFICATE id — CrlConfiguration keys on
                                    CaCertificateId, not on the authority's own id. A CA that has
                                    not issued its certificate yet cannot carry a CRL schedule. */}
                                {cas.filter((ca) => ca.certificateId).map((ca) => (
                                    <option key={ca.certificateId} value={ca.certificateId}>{ca.name || ca.subjectDN}</option>
                                ))}
                            </select>
                            {casError && <FieldHint tone="warn">Unavailable: could not load the CA list ({casError}). Reload the page to try again.</FieldHint>}
                        </div>
                        <div>
                            <label className="block text-xs text-ink-muted mb-1">Overlap Period</label>
                            <input type="text" placeholder="e.g. 1h, 30m, 1h30m" value={form.overlapPeriod} onChange={(e) => setForm({ ...form, overlapPeriod: e.target.value })}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent" />
                            <FieldHint>{OVERLAP_HINT}</FieldHint>
                        </div>
                    </div>
                    <button onClick={handleCreate} disabled={creating || !form.name || !form.cronExpression || !form.caId}
                        className="px-4 py-2 text-sm bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors">
                        {creating ? 'Creating...' : 'Create'}
                    </button>
                </div>
            )}

            {narrowed && casError && (
                <div className="text-xs text-crit" role="status">
                    Unavailable: could not load the CA list ({casError}), so the schedules for {scopeLabel(scope)} cannot be picked out. The table below is not a statement that there are none.
                </div>
            )}

            <DataTable<any>
                tableId="distribution-crl-schedules"
                toolbarAction={<NewButton what="CRL schedule" open={showCreate} onClick={() => setShowCreate(!showCreate)} />}
                title="CRL Schedules"
                rows={visibleSchedules}
                rowKey={crlId}
                loading={tableLoading}
                error={error}
                empty={narrowed ? `No CRL schedules in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No CRL schedules configured'}
                columns={columns}
                selectable
                bulkActions={bulkActions}
                exportFileName="crl-schedules"
                renderDrawer={(s) => <CrlScheduleDrawer schedule={s} />}
                drawerTitle={(s) => s.name}
                detailPath={(s) => `/distribution/crl/${crlId(s)}`}
            />

            <ConfirmModal
                isOpen={!!confirmBulk}
                title="Delete CRL Schedules"
                message={confirmBulk ? `Delete ${confirmBulk.length} schedule${confirmBulk.length !== 1 ? 's' : ''}? This cannot be undone.` : ''}
                confirmLabel="Delete"
                loading={confirmLoading}
                onConfirm={performBulkDelete}
                onCancel={() => setConfirmBulk(null)}
            />
        </div>
    );
};

/* ─── Current CRLs Section ─── */
const CurrentCrlsSection: React.FC = () => {
    const [cas, setCas] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    // The CAs the scope covers; filtered here, so the cards follow a scope switch without a reload.
    const { scope, inScope } = useScope();
    const visibleCas = cas.filter((ca) => inScope(ca.id || ca.caId));

    // Null until loaded, and when the lookup fails: every download is then offered.
    const [schedules, setSchedules] = useState<CrlScheduleRow[] | null>(null);

    useEffect(() => {
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => setCas(Array.isArray(data) ? data : (data.items || data.authorities || [])))
            .catch((err) => setError(errorNotice(err, 'The request failed.')))
            .finally(() => setLoading(false));
        apiGet<any>('/api/v1/admin/crl-schedules')
            .then((data) => setSchedules(Array.isArray(data) ? data : (data.items || data.schedules || [])))
            .catch(() => setSchedules(null));
    }, []);

    const linkClass = 'px-3 py-1 text-xs bg-accent-soft text-accent-ink border border-accent/40 rounded hover:bg-accent/15 transition-colors inline-block';
    const absentClass = 'px-3 py-1 text-xs text-ink-muted border border-line rounded inline-block';

    return (
        <div className="space-y-4">
            <h2 className="text-lg font-semibold text-ink">Current CRLs</h2>

            {loading && <div className="p-4 text-sm text-ink-muted">Loading...</div>}
            {error && <InlineNotice notice={error} />}
            {!loading && !error && visibleCas.length === 0 && (
                <div className="p-4 text-sm text-ink-muted">
                    {scope.kind !== 'all' ? `No certificate authorities in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No certificate authorities found'}
                </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                {!loading && !error && visibleCas.map((ca) => {
                    const caId = ca.id || ca.caId;
                    const serial = ca.certificateSerial || ca.serialNumber || ca.certificate?.serialNumber || caId;
                    const published = crlAvailability(ca, schedules);
                    return (
                        <div key={caId} className="bg-raised border border-line rounded-lg p-4">
                            <h3 className="text-sm font-semibold text-ink mb-2">{ca.name || ca.subjectDN}</h3>
                            <DetailField label="Serial" value={displaySerial(serial)} mono />
                            {ca.crlNumber != null && <DetailField label="CRL Number" value={String(ca.crlNumber)} />}
                            {ca.lastCrlGenerated && <DetailField label="Last Generated" value={formatDate(ca.lastCrlGenerated)} />}
                            {ca.crlEntryCount != null && <DetailField label="Entry Count" value={String(ca.crlEntryCount)} />}
                            <div className="flex gap-2 mt-3">
                                {published.full ? (
                                    <a href={`${API_BASE}/crl/${serial}`} target="_blank" rel="noopener noreferrer" className={linkClass}>
                                        Download Full CRL
                                    </a>
                                ) : (
                                    <span className={absentClass}>No CRL schedule</span>
                                )}
                                {published.delta ? (
                                    <a href={`${API_BASE}/crl/${serial}/delta`} target="_blank" rel="noopener noreferrer" className={linkClass}>
                                        Download Delta CRL
                                    </a>
                                ) : (
                                    <span className={absentClass}>No delta CRL</span>
                                )}
                            </div>
                        </div>
                    );
                })}
            </div>
        </div>
    );
};

/* ─── LDAP Tab — CA selector + per-CA publisher manager (admin only) ─── */
/** Remounted on every scope switch (see `Distribution`), so its CA list is the current scope's. */
const LdapTab: React.FC<{ initialCaId?: string }> = ({ initialCaId }) => {
    const { inScope } = useScope();
    const [cas, setCas] = useState<any[]>([]);
    const [casError, setCasError] = useState<string | null>(null);
    const [selectedCa, setSelectedCa] = useState<string>(initialCaId || '');

    useEffect(() => {
        let cancelled = false;
        apiGet<any>('/api/v1/admin/authorities')
            .then((data) => {
                if (cancelled) return;
                // The CAs the scope covers (all of them under "all CAs").
                const list = (Array.isArray(data) ? data : (data.items || data.authorities || []))
                    .filter((ca: any) => inScope(ca.id || ca.caId));
                setCas(list);
                setCasError(null);
                // Default to the deep-linked CA, else the first CA so the manager has a target.
                setSelectedCa((cur) => cur || (list[0] ? (list[0].id || list[0].caId) : ''));
            })
            .catch((err) => { if (!cancelled) setCasError(err.message || 'request failed'); });
        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    return (
        <div className="space-y-4">
            <div className="flex items-center gap-3 flex-wrap">
                <label className="text-sm text-ink">Certificate Authority</label>
                <select value={selectedCa} onChange={(e) => setSelectedCa(e.target.value)}
                    className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent min-w-[240px]">
                    <option value="">Select CA...</option>
                    {cas.map((ca) => (
                        <option key={ca.id || ca.caId} value={ca.id || ca.caId}>{ca.name || ca.subjectDN}</option>
                    ))}
                </select>
            </div>
            {casError && (
                <div className="text-sm text-crit" role="status">Unavailable: could not load the CA list ({casError}). The selector above is empty because of that, not because there are no CAs.</div>
            )}
            {selectedCa
                ? <LdapPublisherManager caId={selectedCa} />
                : !casError && <div className="text-sm text-ink-muted">Select a CA to manage its LDAP publishers.</div>}
        </div>
    );
};

/* ─── Service URLs Tab — per-CA public base URL → CDP/OCSP/AIA (admin only) ─── */
interface ServiceUrlRow { caCertId: string; name: string; label: string; publicBaseUrl: string }

const ServiceUrlsTab: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const { inScope, scope } = useScope();
    const [rows, setRows] = useState<ServiceUrlRow[]>([]);
    const [loading, setLoading] = useState(true);
    // Each source is tracked separately: without the hierarchy there are no rows to show, and
    // without the saved URLs every row would silently present as "unset" and invite a save that
    // clobbers a real value.
    const [hierarchyError, setHierarchyError] = useState<string | null>(null);
    const [urlsError, setUrlsError] = useState<string | null>(null);
    const [saving, setSaving] = useState<string | null>(null);

    const flatten = (list: any[]): any[] => {
        const out: any[] = [];
        for (const ca of list) { out.push(ca); if (ca.children?.length) out.push(...flatten(ca.children)); }
        return out;
    };

    // Reloads on every scope switch, including between two spaces. The previous scope's rows go
    // at once, and an answer for a scope already left is dropped.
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
                .filter((ca: any) => inScope(ca.id || ca.caId));
            const list = Array.isArray(su) ? su : (su.items || []);
            const byKey: Record<string, string> = {};
            for (const s of list) { const k = s.caCertificateId || s.caId; if (k) byKey[k] = s.publicBaseUrl || ''; }
            const next = flat
                .map((ca: any): ServiceUrlRow | null => {
                    const caCertId = ca.certificateId || ca.certificate?.certificateId;
                    if (!caCertId) return null;
                    return {
                        caCertId,
                        name: ca.label || ca.name || ca.subjectDN || caCertId,
                        label: ca.label || ca.serialNumber || ca.certificate?.serialNumber || '',
                        publicBaseUrl: byKey[caCertId] ?? (ca.serviceUrls?.publicBaseUrl || ''),
                    };
                })
                .filter((r): r is ServiceUrlRow => r !== null);
            setRows(next);
        }).finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [currentScope]); // eslint-disable-line react-hooks/exhaustive-deps

    const update = (caCertId: string, value: string) =>
        setRows((prev) => prev.map((r) => (r.caCertId === caCertId ? { ...r, publicBaseUrl: value } : r)));

    const save = async (row: ServiceUrlRow) => {
        setSaving(row.caCertId);
        try {
            // Mutating a CA's public base URL is step-up-gated (update-ca-service-url) — it can
            // silently redirect CDP/AIA/OCSP lookups, so the write requires MFA re-verification.
            await apiPutWithMfa(`/api/v1/admin/ca-service-urls/${row.caCertId}`, { publicBaseUrl: row.publicBaseUrl || null }, requireStepUp, StepUpOps.UpdateCaServiceUrl, row.caCertId);
            showToast('success', 'Public base URL saved');
        } catch (err: any) {
            if (err.message !== 'Step-up MFA cancelled') showToast('error', err.message || 'Failed to save public base URL');
        } finally {
            setSaving(null);
        }
    };

    return (
        <div className="space-y-4">
            <div className="bg-info-soft border border-info/40 rounded-lg p-3 text-xs text-info">
                The public base URL drives the <strong>CDP, OCSP, and AIA</strong> endpoints embedded in every certificate a CA
                issues — the program appends <code className="mono">/crl/{'{label}'}</code>, <code className="mono">/ocsp</code>,
                and <code className="mono">/ca/{'{label}'}</code> at issue time. Use plain <strong>HTTP</strong> so relying parties
                can fetch CRLs/OCSP without a TLS chicken-and-egg. Leave empty to issue without CDP/AIA extensions.
            </div>
            {loading && <div className="text-sm text-ink-muted">Loading...</div>}
            {hierarchyError && (
                <div className="text-sm text-crit" role="status">Unavailable: could not load the CA hierarchy ({hierarchyError}). Nothing is listed because of that, not because there are no CAs.</div>
            )}
            {urlsError && (
                <div className="text-sm text-crit" role="status">Unavailable: could not load the saved public base URLs ({urlsError}). The fields below may show as empty even where a URL is set; saving now would overwrite it. Reload before editing.</div>
            )}
            {!loading && !hierarchyError && rows.length === 0 && (
                <div className="text-sm text-ink-muted">
                    {scope.kind !== 'all' ? `No certificate authorities in ${scopeLabel(scope)}. Change the scope in the top bar to see others.` : 'No certificate authorities found.'}
                </div>
            )}
            {rows.map((row) => (
                <div key={row.caCertId} className="bg-raised border border-line rounded-lg p-4 space-y-3">
                    <h3 className="text-sm font-semibold text-ink">{row.name}</h3>
                    <div>
                        <label className="block text-xs text-ink-muted mb-1">Public Base URL</label>
                        <input type="text" value={row.publicBaseUrl} onChange={(e) => update(row.caCertId, e.target.value)}
                            placeholder="http://path2.ca.example.com"
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:border-accent data-mono" />
                    </div>
                    {row.publicBaseUrl && (
                        <div className="text-xs text-ink-muted space-y-0.5">
                            <div>CDP: <span className="font-mono">{row.publicBaseUrl}/crl/{row.label}</span></div>
                            <div>OCSP: <span className="font-mono">{row.publicBaseUrl}/ocsp</span></div>
                            <div>CA Issuer: <span className="font-mono">{row.publicBaseUrl}/ca/{row.label}</span></div>
                        </div>
                    )}
                    <button onClick={() => save(row)} disabled={saving === row.caCertId}
                        className="px-4 py-1.5 text-xs font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 transition-colors">
                        {saving === row.caCertId ? 'Saving...' : 'Save'}
                    </button>
                </div>
            ))}
        </div>
    );
};

/**
 * What the overlap period is for, worded once and shown on both the create form here and the
 * edit form on `CrlScheduleDetail`, so the two never drift apart again.
 */
export const OVERLAP_HINT =
    "How long the outgoing CRL stays valid after its replacement is published: the CRL's nextUpdate is set to the update interval plus this period. " +
    'Relying parties keep using a cached CRL until its nextUpdate, so the overlap covers publication delay and clock skew. ' +
    'Too short and a client whose cached CRL has expired before the new one reached it has no valid CRL at all, and validation fails. ' +
    "Accepts 1h, 30m, 1h30m, 90s, a bare number of minutes, or hh:mm:ss.";

/**
 * Converts a friendly overlap duration into the `hh:mm:ss` form System.Text.Json binds to a
 * TimeSpan. Accepts `90s`, `30m`, `1h`, `1h30m`, a bare number (minutes), or an already
 * well-formed `hh:mm:ss` (with an optional `d.` day prefix, which is how a TimeSpan of a day or
 * more comes back from the server). Empty means no overlap. Returns null when the text is
 * unparseable, so the caller can say so instead of posting something the API rejects with a 400.
 *
 * Exported so the edit form on `CrlScheduleDetail` normalises exactly what the create form does.
 */
export function toTimeSpan(text: string): string | null {
    const trimmed = text.trim();
    if (trimmed === '') return '00:00:00';
    if (/^(?:\d+\.)?\d{1,3}:[0-5]?\d:[0-5]?\d$/.test(trimmed)) return trimmed;

    let seconds: number;
    if (/^\d+$/.test(trimmed)) {
        seconds = parseInt(trimmed, 10) * 60;
    } else {
        const parts = trimmed.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/i);
        if (!parts || (!parts[1] && !parts[2] && !parts[3])) return null;
        seconds = Number(parts[1] ?? 0) * 3600 + Number(parts[2] ?? 0) * 60 + Number(parts[3] ?? 0);
    }

    const pad = (n: number) => String(n).padStart(2, '0');
    return `${pad(Math.floor(seconds / 3600))}:${pad(Math.floor((seconds % 3600) / 60))}:${pad(seconds % 60)}`;
}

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

            {tab === 'crl' && (
                <div className="space-y-8">
                    <CrlSchedulesSection />
                    <CurrentCrlsSection />
                </div>
            )}
            {tab === 'ldap' && isAdmin && <LdapTab key={`${scopeKey(scope)}:${caIdParam ?? ''}`} initialCaId={caIdParam} />}
            {tab === 'serviceurls' && isAdmin && <ServiceUrlsTab />}
        </div>
    );
};

export default Distribution;
