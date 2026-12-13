import React, { useCallback, useEffect, useState } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { actionButton, actionButtonDanger, actionButtonPrimary } from '@shared/components/actionButtons';
import { inputClass, labelClass, FieldHint } from '@shared/components/forms';
import { Capabilities, StepUpOps } from '@shared/generated';
import { apiGet, apiPostWithMfa, apiPutWithMfa } from '../api/client';
import { useStepUp } from './StepUpMfaContext';
import { useAuth } from '../context/AuthContext';
import ConfirmModal from './ConfirmModal';
import CaKeyOutcomeNotice from './CaKeyOutcomeNotice';
import { advisoryBox } from '../pages/caLifecycle';
import {
    CROSS_CERTIFICATES_NOTICE, CROSS_CERTIFY_WARNING, CROSS_IN_CHAINS_HINT, CROSS_NEEDS_SYSTEM_ADMIN, advisoriesToAcknowledge, caKeyOutcome, canSetCrossInChains,
    crossBadge, crossFileName, crossPathLengthProblem, crossRoleLabel, crossYearsProblem,
    type CaCrossCertificateRow, type CaKeyOutcome, type CrossCertifyCandidate, type RekeyAdvisory,
} from '../pages/caKeys';

function day(value: string | null | undefined): string {
    if (!value) return '-';
    const parsed = new Date(value);
    return Number.isNaN(parsed.getTime()) ? '-' : parsed.toISOString().slice(0, 10);
}

function downloadPem(pem: string, filename: string) {
    const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

const digits = (value: string): number | '' => { const v = value.replace(/\D/g, ''); return v === '' ? '' : parseInt(v, 10); };

/// <summary>
/// The cross-certificates a root takes part in (as the root certified or the root signing), with
/// their downloads, whether chains carry one as the root's bridge, and withdrawal; and, for a
/// system administrator, the form that cross-certifies this root with another root of the
/// instance (both directions by default), acknowledging the warnings the server answers 409 with
/// and opening a CrossCertifyCa ceremony where either scope requires one. Every change is behind
/// step-up. A manager of the CA who is not a system administrator is told why nothing here is
/// offered. What an action answered stays shown while the page reloads around the panel.
/// </summary>
const CaCrossCertificatesPanel: React.FC<{ ca: any; onChanged: () => void }> = ({ ca, onChanged }) => {
    const { requireStepUp } = useStepUp();
    const { can } = useAuth();
    const isSystemAdmin = can(Capabilities.SystemManage);
    const managesCa = can(Capabilities.CaManage, ca.id);

    const [rows, setRows] = useState<CaCrossCertificateRow[] | null>(null);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [outcome, setOutcome] = useState<CaKeyOutcome | null>(null);
    const [busy, setBusy] = useState(false);
    const [withdrawing, setWithdrawing] = useState<CaCrossCertificateRow | null>(null);

    const [open, setOpen] = useState(false);
    const [candidates, setCandidates] = useState<CrossCertifyCandidate[]>([]);
    const [issuerCaId, setIssuerCaId] = useState('');
    const [reverse, setReverse] = useState(true);
    const [years, setYears] = useState<number | ''>(3);
    const [pathLength, setPathLength] = useState<number | ''>('');
    const [reversePathLength, setReversePathLength] = useState<number | ''>('');
    const [advisories, setAdvisories] = useState<RekeyAdvisory[]>([]);
    const [acknowledged, setAcknowledged] = useState<string[]>([]);

    const load = useCallback(() => {
        apiGet<CaCrossCertificateRow[]>(`/api/v1/admin/authorities/${ca.id}/cross-certificates`, { toast: false })
            .then((data) => setRows(Array.isArray(data) ? data : []))
            .catch(() => setRows([]));
    }, [ca.id]);

    useEffect(() => { load(); }, [load]);

    // Errors are shown in the panel, so the client does not toast them as well.
    const quiet = { toast: false } as const;

    const done = (res: any) => {
        const answer = caKeyOutcome(res);
        setOutcome(answer);
        load();
        if (answer?.tone !== 'ceremony') onChanged();
    };

    const openForm = async () => {
        setError(null);
        setOutcome(null);
        setAdvisories([]);
        setAcknowledged([]);
        try {
            const list = await apiGet<CrossCertifyCandidate[]>(`/api/v1/admin/authorities/${ca.id}/cross-certify/candidates`, { toast: false });
            setCandidates(Array.isArray(list) ? list : []);
            setIssuerCaId(Array.isArray(list) && list.length > 0 ? list[0].caId : '');
            setOpen(true);
        } catch (err) {
            setError(errorNotice(err, 'The other roots could not be listed'));
        }
    };

    const crossCertify = async () => {
        setBusy(true);
        setError(null);
        setOutcome(null);
        try {
            const res = await apiPostWithMfa<any>(`/api/v1/admin/authorities/${ca.id}/cross-certify`, {
                issuerCaId,
                reverse,
                validityYears: years,
                pathLength: pathLength === '' ? null : pathLength,
                reversePathLength: reverse && reversePathLength !== '' ? reversePathLength : null,
                acknowledge: acknowledged,
            }, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet);
            setAdvisories([]);
            setOpen(false);
            done(res);
        } catch (err: any) {
            const toAcknowledge = advisoriesToAcknowledge(err);
            if (toAcknowledge.length > 0) setAdvisories(toAcknowledge);
            else if (err?.message !== 'Step-up MFA cancelled') setError(errorNotice(err, 'The roots were not cross-certified'));
        } finally {
            setBusy(false);
        }
    };

    const run = async (what: string, call: () => Promise<any>) => {
        setBusy(true);
        setError(null);
        setOutcome(null);
        try {
            done(await call());
        } catch (err: any) {
            if (err?.message !== 'Step-up MFA cancelled') setError(errorNotice(err, what));
        } finally {
            setBusy(false);
        }
    };

    const withdraw = async () => {
        const row = withdrawing;
        setWithdrawing(null);
        if (!row) return;
        await run('The cross-certificate was not withdrawn', () =>
            apiPostWithMfa(`/api/v1/admin/authorities/${ca.id}/cross-certificates/${row.certificateId}/withdraw`, undefined, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));
    };

    const setInChains = (row: CaCrossCertificateRow, value: boolean) =>
        run('The setting was not saved', () =>
            apiPutWithMfa(`/api/v1/admin/authorities/${ca.id}/cross-certificates/${row.certificateId}/in-chains`, { inChains: value }, requireStepUp, StepUpOps.RekeyCa, ca.id, quiet));

    const columns: DataTableColumn<CaCrossCertificateRow>[] = [
        { key: 'role', header: 'Cross-certificate', exportValue: (r) => crossRoleLabel(r), render: (r) => <span className="text-ink" title={crossRoleLabel(r)}>{crossRoleLabel(r)}</span> },
        { key: 'status', header: 'Status', truncate: false, exportValue: (r) => crossBadge(r).label, render: (r) => { const b = crossBadge(r); return <StatusBadge status={b.status} label={b.label} />; } },
        { key: 'serial', header: 'Serial', exportValue: (r) => displaySerial(r.serialNumber), render: (r) => <span className="data-mono text-ink">{displaySerial(r.serialNumber)}</span> },
        { key: 'notAfter', header: 'Valid until', exportValue: (r) => day(r.notAfter), render: (r) => <span className="text-ink">{day(r.notAfter)}</span> },
        {
            key: 'inChains', header: 'In chains', truncate: false, exportValue: (r) => (r.inChains ? 'Yes' : 'No'), render: (r) => isSystemAdmin && canSetCrossInChains(r)
                ? <input type="checkbox" aria-label="Enrollment chains carry this cross-certificate" checked={r.inChains} disabled={busy} title={CROSS_IN_CHAINS_HINT}
                    onChange={(e) => setInChains(r, e.target.checked)} />
                : <span className="text-ink-muted">{r.inChains ? 'Yes' : 'No'}</span>,
        },
        {
            key: 'actions', header: 'Certificate', truncate: false, exportValue: () => '', render: (r) => (
                <span className="flex flex-nowrap items-center gap-2 whitespace-nowrap">
                    <button type="button" className={actionButton} onClick={() => downloadPem(r.pem, crossFileName(ca, r))}>Download PEM</button>
                    {isSystemAdmin && !r.withdrawnAt && <button type="button" className={actionButtonDanger} disabled={busy} onClick={() => setWithdrawing(r)}>Withdraw</button>}
                </span>
            ),
        },
    ];

    const formProblem = !issuerCaId ? 'Choose the other root.' : crossYearsProblem(years) ?? crossPathLengthProblem(pathLength) ?? (reverse ? crossPathLengthProblem(reversePathLength) : null);
    const unacknowledged = advisories.filter((a) => a.severity !== 'notice' && !acknowledged.includes(a.reason));
    const chosen = candidates.find((c) => c.caId === issuerCaId);

    if (rows === null) return null;
    if (rows.length === 0 && !isSystemAdmin) return null;

    return (
        <div className="space-y-2">
            <span className="text-xs font-semibold text-ink-muted">Cross-certificates</span>
            <p className={`rounded border p-3 text-xs max-w-3xl ${advisoryBox('notice').box} ${advisoryBox('notice').text}`}>{CROSS_CERTIFICATES_NOTICE}</p>
            {rows.length > 0 && (
                <DataTable<CaCrossCertificateRow>
                    tableId="ca-cross-certificates"
                    rows={rows}
                    rowKey={(r) => r.certificateId}
                    empty="No cross-certificate"
                    disableExport
                    columns={columns}
                />
            )}
            {rows.some((r) => canSetCrossInChains(r)) && isSystemAdmin && <p className="text-xs text-ink-muted max-w-3xl">{CROSS_IN_CHAINS_HINT}</p>}
            <CaKeyOutcomeNotice outcome={outcome} />
            {error && <InlineNotice notice={error} />}
            {!isSystemAdmin && managesCa && <p className="text-xs text-ink-muted max-w-3xl">{CROSS_NEEDS_SYSTEM_ADMIN}</p>}

            {isSystemAdmin && !open && (
                <button type="button" className={actionButton} disabled={busy} onClick={openForm}>Cross-certify with another root</button>
            )}

            {isSystemAdmin && open && (
                <div className="space-y-3 max-w-3xl">
                    <div className="rounded border border-warn/40 bg-warn-soft p-3"><p className="text-xs text-warn">{CROSS_CERTIFY_WARNING}</p></div>
                    {candidates.length === 0 ? (
                        <p className="text-xs text-ink-muted">This instance has no other enabled root to cross-certify with.</p>
                    ) : (
                        <>
                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                                <div>
                                    <label className={labelClass} htmlFor="ca-cross-issuer">Root that certifies this one</label>
                                    <select id="ca-cross-issuer" className={inputClass} value={issuerCaId} onChange={(e) => { setIssuerCaId(e.target.value); setAdvisories([]); setAcknowledged([]); }}>
                                        {candidates.map((c) => <option key={c.caId} value={c.caId}>{c.name} ({c.keyAlgorithm})</option>)}
                                    </select>
                                    {chosen && <FieldHint>Its certificate is valid until {day(chosen.notAfter)}; a cross-certificate ends no later.</FieldHint>}
                                </div>
                                <div>
                                    <label className={labelClass} htmlFor="ca-cross-years">Validity (years from today)</label>
                                    <input id="ca-cross-years" type="text" inputMode="numeric" className={inputClass} value={years} onChange={(e) => setYears(digits(e.target.value))} />
                                    <FieldHint>From 1 to 10, shortened to both root certificates.</FieldHint>
                                </div>
                                <div>
                                    <label className={labelClass} htmlFor="ca-cross-path">Path length over this root's key</label>
                                    <input id="ca-cross-path" type="text" inputMode="numeric" className={inputClass} value={pathLength} placeholder="Depth of this root's hierarchy"
                                        onChange={(e) => setPathLength(digits(e.target.value))} />
                                </div>
                                {reverse && (
                                    <div>
                                        <label className={labelClass} htmlFor="ca-cross-reverse-path">Path length over the other root's key</label>
                                        <input id="ca-cross-reverse-path" type="text" inputMode="numeric" className={inputClass} value={reversePathLength} placeholder="Depth of its hierarchy"
                                            onChange={(e) => setReversePathLength(digits(e.target.value))} />
                                    </div>
                                )}
                            </div>
                            <label className="flex items-start gap-2 text-xs text-ink cursor-pointer">
                                <input type="checkbox" className="mt-0.5" checked={reverse} onChange={(e) => setReverse(e.target.checked)} />
                                Also certify the other root's key, so clients that trust this root accept what the other issues
                            </label>
                        </>
                    )}
                    {formProblem && candidates.length > 0 && <FieldHint tone="warn">{formProblem}</FieldHint>}
                    {advisories.map((a) => a.severity === 'notice' ? (
                        <p key={a.reason} className={`rounded border p-3 text-xs ${advisoryBox('notice').box} ${advisoryBox('notice').text}`}>{a.message}</p>
                    ) : (
                        <div key={a.reason} className="rounded border border-warn/40 bg-warn-soft p-3 space-y-2">
                            <p className="text-xs text-warn">{a.message}</p>
                            <label className="flex items-start gap-2 text-xs text-ink cursor-pointer">
                                <input type="checkbox" className="mt-0.5" checked={acknowledged.includes(a.reason)}
                                    onChange={(e) => setAcknowledged(e.target.checked ? [...acknowledged, a.reason] : acknowledged.filter((r) => r !== a.reason))} />
                                I have read this and want to go ahead.
                            </label>
                        </div>
                    ))}
                    <div className="flex items-center gap-2">
                        {candidates.length > 0 && (
                            <button type="button" className={actionButtonPrimary} disabled={busy || !!formProblem || unacknowledged.length > 0} onClick={crossCertify}>
                                {busy ? 'Cross-certifying…' : 'Cross-certify'}
                            </button>
                        )}
                        <button type="button" className={actionButton} disabled={busy} onClick={() => setOpen(false)}>Cancel</button>
                    </div>
                </div>
            )}

            <ConfirmModal
                isOpen={!!withdrawing}
                title="Withdraw the cross-certificate"
                tone="crit"
                confirmLabel="Withdraw"
                loading={busy}
                message={<p>The cross-certificate is revoked, listed on the signing root's CRL, and no longer served. Clients that reached the other root through it stop doing so. Nothing else is revoked.</p>}
                onConfirm={withdraw}
                onCancel={() => setWithdrawing(null)}
            />
        </div>
    );
};

export default CaCrossCertificatesPanel;
