import React, { useCallback, useEffect, useMemo, useState } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { algorithmDisplay } from '@shared/compositeMlDsa';
import { StepUpOps, type BulkReissueProfileTotals, type BulkReissueView } from '@shared/generated';
import { apiBlob, apiGet, apiPost, apiPostWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import { useAuth } from '../context/AuthContext';
import ConfirmModal from './ConfirmModal';
import {
    KEY_FAMILY_LABELS, POLL_MS, TEXT, bulkReissueUnavailable, canCancel, canRun, cancelLabel, cannotRunBecause, emptyForm, filtersText, formProblem,
    isHeavyRun, isInProgress, mayBulkReissue, outcomeRows, planRequest, progress, reasonRows, runLabel, stateBadge, targetCaChoices,
    type BulkReissueForm, type ReasonRow,
} from '../pages/bulkReissue';

function when(value: string | null | undefined): string {
    if (!value) return '-';
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? '-' : parsed.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

const countCell = (n: number) => <span className="data-mono text-ink">{n}</span>;

/// <summary>
/// The bulk reissue of a CA's certificates on the CA's page: the list of its plans and runs, the
/// form that asks for a plan, the plan with its totals by profile and by reason, the run behind
/// step-up MFA with its progress, and the report. All wording and every decision about what is
/// offered is in ../pages/bulkReissue.
/// </summary>
const BulkReissuePanel: React.FC<{ ca: any; allCas: any[] }> = ({ ca, allCas }) => {
    const { requireStepUp } = useStepUp();
    const { capabilities } = useAuth();
    const base = `/api/v1/admin/authorities/${ca.id}/reissue-plans`;

    const [runs, setRuns] = useState<BulkReissueView[] | null>(null);
    const [current, setCurrent] = useState<BulkReissueView | null>(null);
    const [open, setOpen] = useState(false);
    const [form, setForm] = useState<BulkReissueForm>(emptyForm());
    const [certProfiles, setCertProfiles] = useState<{ id: string; name: string }[]>([]);
    const [signingProfiles, setSigningProfiles] = useState<{ id: string; name: string }[]>([]);
    const [busy, setBusy] = useState(false);
    const [confirming, setConfirming] = useState<'run' | 'cancel' | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);

    const allowed = mayBulkReissue(capabilities, ca.id);
    const unavailable = bulkReissueUnavailable(ca);
    const targets = useMemo(() => targetCaChoices(capabilities, ca.id), [capabilities, ca.id]);

    const loadList = useCallback(() => {
        apiGet<{ items: BulkReissueView[] }>(base, { toast: false })
            .then((data) => setRuns(Array.isArray(data?.items) ? data.items : []))
            .catch((err) => setError(errorNotice(err, 'Failed to load the bulk reissues of this CA')));
    }, [base]);

    const loadOne = useCallback((id: string) =>
        apiGet<BulkReissueView>(`${base}/${id}`, { toast: false })
            .then((view) => { setCurrent(view); return view; })
            .catch((err) => { setError(errorNotice(err, 'Failed to load the bulk reissue')); return null; }), [base]);

    useEffect(() => { if (allowed && !unavailable) loadList(); }, [allowed, unavailable, loadList]);

    // While a plan is computed or a run is under way, ask again every few seconds.
    useEffect(() => {
        if (!current || !isInProgress(current)) return;
        const timer = setInterval(() => {
            loadOne(current.id).then((view) => { if (view && !isInProgress(view)) loadList(); });
        }, POLL_MS);
        return () => clearInterval(timer);
    }, [current, loadOne, loadList]);

    // The certificate profiles the filter offers, read when the form opens.
    useEffect(() => {
        if (!open) return;
        apiGet<any>('/api/v1/admin/cert-profiles', { toast: false })
            .then((data) => {
                const items = Array.isArray(data) ? data : (data?.items ?? []);
                setCertProfiles(items.filter((p: any) => !p.isCaProfile).map((p: any) => ({ id: p.id, name: p.name })));
            })
            .catch(() => setCertProfiles([]));
    }, [open]);

    // The signing profiles of the chosen target, so one can be named where it has several.
    useEffect(() => {
        if (!form.targetCaId) { setSigningProfiles([]); return; }
        apiGet<any>(`/api/v1/admin/signing-profiles?caId=${encodeURIComponent(form.targetCaId)}`, { toast: false })
            .then((data) => {
                const items = Array.isArray(data) ? data : (data?.items ?? []);
                setSigningProfiles(items.map((p: any) => ({ id: p.id, name: p.name })));
            })
            .catch(() => setSigningProfiles([]));
    }, [form.targetCaId]);

    if (unavailable) return <p className="text-xs text-ink-muted max-w-3xl">{unavailable}</p>;
    if (!allowed) return <p className="text-xs text-ink-muted max-w-3xl">{TEXT.noRight}</p>;

    const problem = formProblem(form, signingProfiles.length);
    const set = (patch: Partial<BulkReissueForm>) => setForm((f) => ({ ...f, ...patch }));
    const targetAlgorithm = current ? allCas.find((c) => c.id === current.targetCaId)?.keyAlgorithm ?? null : null;
    const profileName = (id: string) => certProfiles.find((p) => p.id === id)?.name ?? id;

    const makePlan = async () => {
        setBusy(true);
        setError(null);
        try {
            const view = await apiPost<BulkReissueView>(base, planRequest(form));
            setCurrent(view);
            setOpen(false);
            loadList();
        } catch (err: any) {
            setError(errorNotice(err, 'The plan was not made'));
        } finally {
            setBusy(false);
        }
    };

    const run = async () => {
        if (!current) return;
        setConfirming(null);
        setBusy(true);
        setError(null);
        try {
            setCurrent(await apiPostWithMfa<BulkReissueView>(`${base}/${current.id}/run`, undefined, requireStepUp, StepUpOps.BulkReissue, current.id));
            loadList();
        } catch (err: any) {
            // Dismissing the step-up prompt is a choice, not a failure to report.
            if (err?.message !== 'Step-up MFA cancelled') setError(errorNotice(err, 'The run was not started'));
        } finally {
            setBusy(false);
        }
    };

    const cancel = async () => {
        if (!current) return;
        setConfirming(null);
        setBusy(true);
        setError(null);
        try {
            setCurrent(await apiPost<BulkReissueView>(`${base}/${current.id}/cancel`, undefined));
            loadList();
        } catch (err: any) {
            setError(errorNotice(err, 'The bulk reissue was not canceled'));
        } finally {
            setBusy(false);
        }
    };

    const download = async (view: BulkReissueView) => {
        try {
            const resp = await apiBlob(`${base}/${view.id}/report.csv`);
            const url = URL.createObjectURL(await resp.blob());
            const a = document.createElement('a');
            a.href = url;
            a.download = `bulk-reissue-${String(ca.label || ca.name || 'ca').toLowerCase().replace(/[^a-z0-9-]+/g, '-')}-${view.createdAt.slice(0, 10)}.csv`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (err: any) {
            setError(errorNotice(err, 'The report was not downloaded'));
        }
    };

    const listColumns: DataTableColumn<BulkReissueView>[] = [
        { key: 'created', header: 'Made', defaultWidth: 170, grow: false, sortable: true, sortValue: (r) => r.createdAt, exportValue: (r) => r.createdAt, render: (r) => <span className="text-ink">{when(r.createdAt)}</span> },
        { key: 'by', header: 'By', defaultWidth: 130, grow: false, exportValue: (r) => r.createdBy ?? '', render: (r) => <span className="text-ink-muted">{r.createdBy ?? '-'}</span> },
        { key: 'target', header: 'Target CA', defaultWidth: 200, grow: false, exportValue: (r) => r.targetCaName ?? '', render: (r) => <span className="text-ink">{r.targetCaId === r.sourceCaId ? TEXT.targetSame : (r.targetCaName ?? '-')}</span> },
        { key: 'state', header: 'State', defaultWidth: 110, grow: false, truncate: false, exportValue: (r) => stateBadge(r.state).label, render: (r) => { const b = stateBadge(r.state); return <StatusBadge status={b.status} label={b.label} />; } },
        { key: 'would', header: 'Would reissue', defaultWidth: 120, grow: false, exportValue: (r) => r.wouldReissue, render: (r) => countCell(r.wouldReissue) },
        { key: 'reissued', header: 'Reissued', defaultWidth: 100, grow: false, exportValue: (r) => r.reissued, render: (r) => (r.startedAt ? countCell(r.reissued) : <span className="text-ink-muted">-</span>) },
        { key: 'open', header: '', defaultWidth: 90, grow: false, truncate: false, hideable: false, exportValue: () => '', render: (r) => <button type="button" className={actionButton} onClick={() => { setError(null); setCurrent(r); loadOne(r.id); }}>{TEXT.view}</button> },
    ];

    const profileColumns: DataTableColumn<BulkReissueProfileTotals>[] = [
        { key: 'profile', header: 'Certificate profile', defaultWidth: 260, grow: false, exportValue: (r) => r.name ?? '', render: (r) => <span className="text-ink">{r.name ?? (r.certProfileId ? r.certProfileId : 'No profile recorded')}</span> },
        { key: 'selected', header: 'Selected', defaultWidth: 100, grow: false, exportValue: (r) => r.selected, render: (r) => countCell(r.selected) },
        { key: 'would', header: 'Would reissue', defaultWidth: 120, grow: false, exportValue: (r) => r.wouldReissue, render: (r) => countCell(r.wouldReissue) },
        { key: 'refused', header: 'Refused', defaultWidth: 100, grow: false, exportValue: (r) => r.refused, render: (r) => countCell(r.refused) },
        { key: 'left', header: 'Left to the client', defaultWidth: 140, grow: false, exportValue: (r) => r.leftToClient, render: (r) => countCell(r.leftToClient) },
        ...(current?.startedAt ? [
            { key: 'reissued', header: 'Reissued', defaultWidth: 100, grow: false, exportValue: (r: BulkReissueProfileTotals) => r.reissued, render: (r: BulkReissueProfileTotals) => countCell(r.reissued) },
            { key: 'not', header: 'Not reissued', defaultWidth: 120, grow: false, exportValue: (r: BulkReissueProfileTotals) => r.notReissued, render: (r: BulkReissueProfileTotals) => countCell(r.notReissued) },
        ] : []),
    ];

    const reasonColumns: DataTableColumn<ReasonRow>[] = [
        { key: 'reason', header: 'Reason', defaultWidth: 250, grow: false, exportValue: (r) => r.label, render: (r) => <span className="text-ink">{r.label}</span> },
        { key: 'count', header: 'Certificates', defaultWidth: 110, grow: false, exportValue: (r) => r.count, render: (r) => countCell(r.count) },
        { key: 'group', header: 'Group', defaultWidth: 150, grow: false, exportValue: (r) => (r.leftToClient ? 'Left to the client' : 'Not reissued'), render: (r) => <span className="text-ink-muted">{r.leftToClient ? 'Left to the client' : 'Not reissued'}</span> },
        { key: 'meaning', header: 'What it means', defaultWidth: 520, minWidth: 240, grow: false, truncate: false, exportValue: (r) => r.meaning, render: (r) => <span className="text-ink-muted whitespace-normal">{r.meaning}</span> },
    ];

    const planReasons = current ? reasonRows(current.planTotals) : [];
    const runReasons = current ? reasonRows(current.runTotals) : [];
    const profiles = current ? (current.runTotals ?? current.planTotals)?.byProfile ?? [] : [];
    const done = current ? progress(current) : null;
    const notRunnable = current ? cannotRunBecause(current) : null;

    return (
        <div className="space-y-3">
            <p className="text-xs text-ink-muted max-w-3xl">{TEXT.intro}</p>
            {error && <InlineNotice notice={error} onDismiss={() => setError(null)} />}

            {!open && (
                <button type="button" className={actionButton} onClick={() => { setForm(emptyForm()); setOpen(true); setError(null); }}>{TEXT.open}</button>
            )}

            {open && (
                <div className="space-y-3 max-w-3xl">
                    <InlineNotice severity="info" notice={TEXT.planNotice} />
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                            <label className={labelClass} htmlFor="bulk-reissue-target">{TEXT.targetLabel}</label>
                            <select id="bulk-reissue-target" className={inputClass} value={form.targetCaId}
                                onChange={(e) => set({ targetCaId: e.target.value, targetSigningProfileId: '' })}>
                                <option value="">{TEXT.targetSame}: {ca.name}</option>
                                {targets.map((t) => {
                                    const algorithm = allCas.find((c) => c.id === t.id)?.keyAlgorithm;
                                    return <option key={t.id} value={t.id}>{t.name}{algorithm ? ` (${algorithmDisplay(algorithm)})` : ''}</option>;
                                })}
                            </select>
                            <FieldHint>{TEXT.targetHint}</FieldHint>
                        </div>
                        {form.targetCaId && signingProfiles.length > 1 && (
                            <div>
                                <label className={labelClass} htmlFor="bulk-reissue-signing">{TEXT.signingProfileLabel}</label>
                                <select id="bulk-reissue-signing" className={inputClass} value={form.targetSigningProfileId}
                                    onChange={(e) => set({ targetSigningProfileId: e.target.value })}>
                                    <option value="">Choose…</option>
                                    {signingProfiles.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                                </select>
                            </div>
                        )}
                    </div>

                    <div>
                        <div className={labelClass}>{TEXT.profilesLabel}</div>
                        <div className="flex flex-wrap gap-x-4 gap-y-1">
                            {certProfiles.map((p) => (
                                <label key={p.id} className="flex items-center gap-2 text-sm text-ink cursor-pointer">
                                    <input type="checkbox" checked={form.certProfileIds.includes(p.id)}
                                        onChange={(e) => set({ certProfileIds: e.target.checked ? [...form.certProfileIds, p.id] : form.certProfileIds.filter((id) => id !== p.id) })} />
                                    {p.name}
                                </label>
                            ))}
                        </div>
                        <FieldHint>{TEXT.profilesHint}</FieldHint>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div>
                            <label className={labelClass} htmlFor="bulk-reissue-after">{TEXT.expiresAfterLabel}</label>
                            <input id="bulk-reissue-after" type="date" className={inputClass} value={form.expiresAfter} onChange={(e) => set({ expiresAfter: e.target.value })} />
                        </div>
                        <div>
                            <label className={labelClass} htmlFor="bulk-reissue-before">{TEXT.expiresBeforeLabel}</label>
                            <input id="bulk-reissue-before" type="date" className={inputClass} value={form.expiresBefore} onChange={(e) => set({ expiresBefore: e.target.value })} />
                        </div>
                        <div>
                            <label className={labelClass} htmlFor="bulk-reissue-family">{TEXT.keyFamilyLabel}</label>
                            <select id="bulk-reissue-family" className={inputClass} value={form.keyFamily}
                                onChange={(e) => set({ keyFamily: e.target.value as BulkReissueForm['keyFamily'] })}>
                                <option value="">{TEXT.keyFamilyAny}</option>
                                {Object.entries(KEY_FAMILY_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
                            </select>
                        </div>
                        <div>
                            <label className={labelClass} htmlFor="bulk-reissue-algorithm">{TEXT.keyAlgorithmLabel}</label>
                            <input id="bulk-reissue-algorithm" type="text" autoComplete="off" className={inputClass} value={form.keyAlgorithm} onChange={(e) => set({ keyAlgorithm: e.target.value })} />
                            <FieldHint>{TEXT.keyAlgorithmHint}</FieldHint>
                        </div>
                    </div>

                    <div className="space-y-2">
                        <label className="flex items-start gap-2 text-sm text-ink cursor-pointer">
                            <input type="checkbox" className="mt-0.5" checked={form.revokeSuperseded} onChange={(e) => set({ revokeSuperseded: e.target.checked })} />
                            <span>{TEXT.revokeLabel}<span className="block text-xs text-ink-muted">{TEXT.revokeHint}</span></span>
                        </label>
                        <label className="flex items-start gap-2 text-sm text-ink cursor-pointer">
                            <input type="checkbox" className="mt-0.5" checked={form.notifyHolders} onChange={(e) => set({ notifyHolders: e.target.checked })} />
                            <span>{TEXT.notifyLabel}<span className="block text-xs text-ink-muted">{TEXT.notifyHint}</span></span>
                        </label>
                    </div>

                    <div className="max-w-xs">
                        <label className={labelClass} htmlFor="bulk-reissue-pace">{TEXT.paceLabel}</label>
                        <input id="bulk-reissue-pace" type="text" inputMode="numeric" className={inputClass} value={form.certificatesPerMinute}
                            onChange={(e) => { const v = e.target.value.replace(/\D/g, ''); set({ certificatesPerMinute: v === '' ? '' : parseInt(v, 10) }); }} />
                        <FieldHint>{TEXT.paceHint}</FieldHint>
                    </div>

                    {problem && <FieldHint tone="warn">{problem}</FieldHint>}
                    <div className="flex items-center gap-2">
                        <button type="button" className={actionButtonPrimary} disabled={busy || !!problem} onClick={makePlan}>{busy ? TEXT.makingPlan : TEXT.makePlan}</button>
                        <button type="button" className={actionButton} disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
                    </div>
                </div>
            )}

            {current && (
                <div className="space-y-3 border-t border-line pt-3">
                    <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={stateBadge(current.state).status} label={stateBadge(current.state).label} />
                        <span className="text-sm text-ink">{current.sourceCaName} → {current.targetCaId === current.sourceCaId ? 'the same CA' : current.targetCaName}</span>
                        <span className="text-xs text-ink-muted">made {when(current.createdAt)} by {current.createdBy ?? '-'}</span>
                    </div>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-x-8 max-w-3xl">
                        <DetailField label="Selection" value={filtersText(current.filters, profileName)} />
                        {current.targetSigningProfileName && <DetailField label="Signing profile" value={current.targetSigningProfileName} />}
                        <DetailField label="Replaced certificates" value={current.revokeSuperseded ? 'Revoked as Superseded' : 'Left valid until they expire'} />
                        <DetailField label="Holders" value={current.notifyHolders ? 'One e-mail each' : 'Not notified'} />
                        <DetailField label="Pace" value={`${current.certificatesPerMinute} certificates a minute`} />
                    </div>

                    {current.state === 'Planning' && <InlineNotice severity="info" notice={TEXT.planning(current.selected)} />}
                    {current.state === 'Failed' && <InlineNotice severity="error" notice={{ title: TEXT.failed, detail: current.error ?? '' }} />}

                    {current.state !== 'Planning' && current.state !== 'Failed' && (
                        <>
                            <div className="grid grid-cols-2 md:grid-cols-4 gap-x-8 max-w-3xl">
                                <DetailField label="Selected" value={countCell(current.selected)} />
                                <DetailField label="Would reissue" value={countCell(current.wouldReissue)} />
                                <DetailField label="Refused" value={countCell(current.refused)} />
                                <DetailField label="Left to the client" value={countCell(current.leftToClient)} />
                            </div>
                            {current.leftToClient > 0 && <p className="text-xs text-ink-muted max-w-3xl">{TEXT.leftToClient}</p>}
                        </>
                    )}

                    {current.startedAt && done && (
                        <>
                            <div className="grid grid-cols-2 md:grid-cols-5 gap-x-8 max-w-4xl">
                                <DetailField label="Reissued" value={countCell(current.reissued)} />
                                <DetailField label="Refused by the run" value={countCell(current.runRefused)} />
                                <DetailField label="Skipped" value={countCell(current.skipped)} />
                                <DetailField label="Failed" value={countCell(current.failed)} />
                                <DetailField label="Remaining" value={countCell(current.remaining)} />
                            </div>
                            <p className="text-xs text-ink-muted">
                                {done.done} of {done.total} ({done.percent}%). Started {when(current.startedAt)} by {current.startedBy ?? '-'}
                                {current.finishedAt ? `; ended ${when(current.finishedAt)}` : `; last progress ${when(current.heartbeatAt)}`}
                                {current.cancelRequestedBy ? `; cancel asked by ${current.cancelRequestedBy}` : ''}.
                            </p>
                            {current.state === 'Running' && <InlineNotice severity="info" notice={TEXT.running} />}
                            {current.state === 'Canceling' && <InlineNotice severity="warning" notice={TEXT.canceling} />}
                        </>
                    )}

                    {current.runTotals && (
                        <>
                            <p className="text-xs text-ink-muted max-w-3xl">{TEXT.reportIntro}</p>
                            <div className="flex flex-wrap gap-x-6 gap-y-1 text-sm text-ink">
                                {outcomeRows(current.runTotals).map((row) => <span key={row.outcome}>{row.label}: {countCell(row.count)}</span>)}
                            </div>
                            {runReasons.length > 0 && (
                                <DataTable<ReasonRow> tableId="bulk-reissue-run-reasons" width="full" rows={runReasons} rowKey={(r) => r.reason} empty="Nothing" disableExport columns={reasonColumns} />
                            )}
                        </>
                    )}

                    {profiles.length > 0 && (
                        <DataTable<BulkReissueProfileTotals> tableId="bulk-reissue-profiles" width="full" rows={profiles} rowKey={(r) => r.certProfileId ?? 'none'} empty="No certificate" disableExport columns={profileColumns} />
                    )}
                    {planReasons.length > 0 && (
                        <DataTable<ReasonRow> tableId="bulk-reissue-plan-reasons" width="full" rows={planReasons} rowKey={(r) => r.reason} empty="Nothing" disableExport columns={reasonColumns} />
                    )}

                    {canRun(current) && current.revokeSuperseded && <InlineNotice severity="warning" notice={TEXT.revokeWarning} />}
                    {canRun(current) && isHeavyRun(current, targetAlgorithm) && (
                        <InlineNotice severity="warning" notice={TEXT.heavyWarning(current.wouldReissue, current.certificatesPerMinute)} />
                    )}
                    {notRunnable && <p className="text-xs text-ink-muted max-w-3xl">{notRunnable}</p>}

                    <div className="flex flex-wrap items-center gap-2">
                        {canRun(current) && (
                            <button type="button" className={actionButtonPrimary} disabled={busy} onClick={() => setConfirming('run')}>{runLabel(current, targetAlgorithm)}</button>
                        )}
                        {current.state !== 'Planning' && current.state !== 'Failed' && (
                            <button type="button" className={actionButton} onClick={() => download(current)}>{current.startedAt ? TEXT.downloadReport : TEXT.downloadPlan}</button>
                        )}
                        {canCancel(current) && (
                            <button type="button" className={current.state === 'Running' ? actionButtonDanger : actionButton} disabled={busy} onClick={() => setConfirming('cancel')}>{cancelLabel(current)}</button>
                        )}
                        <button type="button" className={actionButton} onClick={() => setCurrent(null)}>{TEXT.close}</button>
                    </div>
                </div>
            )}

            {runs && runs.length > 0 && (
                <div className="space-y-1">
                    <div className="text-xs font-semibold text-ink">{TEXT.listTitle}</div>
                    <DataTable<BulkReissueView> tableId="bulk-reissue-runs" width="full" rows={runs} rowKey={(r) => r.id} empty={TEXT.listEmpty} disableExport columns={listColumns} />
                </div>
            )}

            <ConfirmModal
                isOpen={confirming === 'run' && !!current}
                title={TEXT.confirmTitle}
                tone="warn"
                confirmLabel={current ? runLabel(current, targetAlgorithm) : 'Run'}
                loading={busy}
                message={current && (
                    <>
                        <p>{TEXT.confirmRun(current)}</p>
                        <p className="mt-2">{TEXT.confirmRunDetail(current)}</p>
                    </>
                )}
                onConfirm={run}
                onCancel={() => setConfirming(null)}
            />
            <ConfirmModal
                isOpen={confirming === 'cancel' && !!current}
                title={TEXT.confirmCancelTitle}
                tone={current?.state === 'Running' ? 'crit' : 'warn'}
                confirmLabel={current ? cancelLabel(current) : 'Cancel'}
                loading={busy}
                message={<p>{current?.state === 'Running' ? TEXT.confirmCancelRun : TEXT.confirmDiscard}</p>}
                onConfirm={cancel}
                onCancel={() => setConfirming(null)}
            />
        </div>
    );
};

export default BulkReissuePanel;
