import React, { useState, useEffect } from 'react';
import { Link } from 'react-router-dom';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPost } from '../api/client';
import { RecordDrawer, recordTableProps } from '../components/RecordDrawer';
import type { RecordDescriptor } from '@shared/records';
import { useScope } from '../context/ScopeContext';
import { useLatestRequest } from '@shared/hooks/useLatestRequest';
import { useToast } from '@shared/context/ToastContext';
import { StatusBadge } from '@shared/components/cards/StatusBadge';
import { DetailField } from '@shared/components/cards/DetailField';
import { algorithmDisplay, compositeDescription } from '@shared/compositeMlDsa';
import { DataTable, DataTableColumn } from '@shared/components/DataTable';
import { StepUpOps } from '@shared/generated';
import { runWithOneStepUp } from '@shared-auth/api/stepUpBatch';
import { useAuth } from '../context/AuthContext';
import { useStepUp } from '../components/StepUpMfaContext';
import type { ValidityCeilingPreflight } from '@shared/generated';
import { describeValidUntilLimit, toDateInputValue, validityCeilingUrl, validUntilLimit, validUntilNotAfter } from './validUntil';
import { dnDisplayName } from './listDisplay';
import { NamesToIssue } from '../components/NamesToIssue';
import { RevokeReplacedChoice } from '../components/RevokeReplacedChoice';
import { issueBody, issueReport, issueWarnings, type IssueReport } from './replacedCertificate';
import { changedNamesSummary, sansToIssueText, showsNamesToIssue, subjectToIssue } from './requestNames';
import { WAITING_TO_BE_ISSUED, awaitsApproval, awaitsIssue, issuedCertificatePath, issuedCertificateStatus, mayDecide, mayIssue } from './requestQueue';
import { TablePage } from '@shared/components/TablePage';
import { tableAskWidth } from '@shared/tableTracks';
import { emptyRequestsText } from './requestListText';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

export const csrId = (csr: any): string => csr.id || csr.requestId;

export function csrStatus(csr: any): 'pending' | 'active' | 'revoked' | 'held' | 'expired' {
    if (csr.issuedCertificateId) return 'active';
    const s = (csr.status || '').toLowerCase();
    if (s === 'issued' || s === 'completed') return 'active';
    if (s === 'rejected' || s === 'failed' || s === 'cancelled') return 'revoked';
    if (s === 'approved') return 'active';
    if (s === 'partiallyapproved') return 'held';
    return 'pending';
}

export function csrStatusLabel(csr: any): string {
    if (csr.issuedCertificateId) return 'Issued';
    const s = (csr.status || '').toLowerCase();
    if (s === 'pendingapproval') return 'Pending Approval';
    if (s === 'partiallyapproved') {
        const count = csr.approvalCount ?? 0;
        const required = csr.requiredCount ?? '?';
        return `Partially Approved (${count}/${required})`;
    }
    if (s === 'pending' && csr.requiresApproval === false) return WAITING_TO_BE_ISSUED;
    return csr.status || 'Pending';
}

export function decisionBadgeStatus(decision: string): 'active' | 'revoked' {
    return decision?.toLowerCase() === 'approved' ? 'active' : 'revoked';
}

export function parseJsonSafe(val: string | null | undefined): string {
    if (!val) return '';
    try { const parsed = JSON.parse(val); if (Array.isArray(parsed)) return parsed.join(', '); return String(parsed); }
    catch { return val; }
}

/** Returns true if the CSR is in a state that allows approval. */
export function canApprove(csr: any): boolean {
    return awaitsApproval(csr);
}
/** Returns true if the CSR waits only to be issued: approved, or pending under a profile that requires no approval. */
export function canIssue(csr: any): boolean {
    return awaitsIssue(csr);
}
/** Returns true if the CSR can be cancelled (pending or approved, not yet issued). */
export function canCancel(csr: any): boolean {
    const s = (csr.status || '').toLowerCase();
    return (s === 'approved' || s === 'pending' || s === 'pendingapproval') && !csr.issuedCertificateId;
}


export interface ApprovalRecord {
    id: string;
    approverId?: string;
    approverUsername: string;
    decision: string;
    comment: string;
    timestamp: string;
}

/** What the bulk issue dialog says: which requests it issues, and what a blank date gives. */
export const ISSUE_DIALOG_TEXT = 'This issues a certificate for each selected request that waits to be issued. A blank date gives the validity the request asked for, or else the certificate profile\u2019s default validity; optionally set an earlier valid-until per certificate below.';

/** The hint beside the dialog's dates. */
export const ISSUE_BLANK_HINT = 'blank = the request\u2019s or the default validity';

const STATUS_FILTERS = ['All', 'Pending', 'Approved', 'Issued', 'Rejected', 'Cancelled'] as const;
const filterLabel = (f: string) => (f === 'Cancelled' ? 'Canceled' : f);

/**
 * Certificate Requests: the certificate requests in the console's scope, one tab per status and
 * Pending first, with approve, deny and issue for the ticked rows, and approve and deny in a
 * request's side panel too, through the same dialogs and step-up. The server sends the whole
 * list, so the find box searches all of it.
 */
const CertificateRequests: React.FC = () => {
    const { showToast } = useToast();
    const { requireStepUp } = useStepUp();
    const [requests, setRequests] = useState<any[]>([]);
    const [statusFilter, setStatusFilter] = useState<string>('Pending');
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);

    // Bulk approve/deny/issue — approve & deny carry one shared message; issue takes an optional
    // per-certificate "valid until" (within the ceiling the server reports for each request).
    const [bulk, setBulk] = useState<{ type: 'approve' | 'deny' | 'issue'; rows: any[] } | null>(null);
    const [bulkMessage, setBulkMessage] = useState('');
    const [bulkBusy, setBulkBusy] = useState(false);
    const [issueValidity, setIssueValidity] = useState<Record<string, string>>({}); // csrId → local yyyy-MM-dd
    // The selected requests whose replaced certificate is kept valid when they are issued.
    const [keepReplaced, setKeepReplaced] = useState<Record<string, boolean>>({});
    // The server's validity pre-flight for each request in the bulk issue dialog, by pre-flight URL
    // (requests under the same profiles and start share one). Missing or null means unknown: that
    // row's picker is unbounded and the server decides.
    const [issueCeilings, setIssueCeilings] = useState<Record<string, ValidityCeilingPreflight | null>>({});

    const { caId: scopeCaId, spaceId: scopeSpaceId, caQuery } = useScope();
    const { capabilities } = useAuth();
    const decidable = (c: any) => mayDecide(capabilities, c);
    const issuable = (c: any) => mayIssue(capabilities, c);

    // Only the newest load writes: a slow answer for a scope already left is dropped.
    const requestLoads = useLatestRequest();
    const loadRequests = () => {
        const current = requestLoads.begin();
        setLoading(true);
        setError(null);
        apiGet<any[]>(`/api/v1/admin/requests${caQuery()}`)
            .then((data) => { if (current()) { setRequests(Array.isArray(data) ? data : []); setLoading(false); } })
            .catch((err) => { if (current()) { setError(errorNotice(err, 'Failed to load requests')); setLoading(false); } });
    };

    useEffect(() => {
        loadRequests();
    }, [scopeCaId, scopeSpaceId]); // eslint-disable-line react-hooks/exhaustive-deps

    // Ask the pre-flight once per distinct (signing profile, cert profile, start) when the bulk issue
    // dialog opens, so each row's picker stops at the ceiling issuance will apply to it.
    const issueRows = bulk?.type === 'issue' ? bulk.rows : null;
    useEffect(() => {
        setIssueCeilings({});
        if (!issueRows) return;
        const urls = Array.from(new Set(issueRows.map(validityCeilingUrl).filter((u): u is string => !!u)));
        let cancelled = false;
        Promise.all(urls.map((u) => apiGet<ValidityCeilingPreflight>(u, { toast: false })
            .then((p) => [u, p] as const)
            .catch(() => [u, null] as const)))
            .then((pairs) => { if (!cancelled) setIssueCeilings(Object.fromEntries(pairs)); });
        return () => { cancelled = true; };
    }, [issueRows]);
    const ceilingFor = (c: any): ValidityCeilingPreflight | null => {
        const u = validityCeilingUrl(c);
        return u ? issueCeilings[u] ?? null : null;
    };

    const today = toDateInputValue(new Date());

    // Bucket each request into a filter tab. "Pending" must include the approval-workflow states
    // (PendingApproval / PartiallyApproved / null) — not just exact "Pending" — otherwise requests
    // awaiting approval are hidden under the default filter while the dashboard still counts them.
    const matchesFilter = (csr: any, filter: string): boolean => {
        if (filter === 'All') return true;
        const s = (csr.status || '').toLowerCase();
        const issued = !!csr.issuedCertificateId || s === 'issued' || s === 'completed';
        switch (filter) {
            case 'Issued': return issued;
            case 'Approved': return !issued && s === 'approved';
            case 'Pending': return !issued && (s === '' || s === 'pending' || s === 'pendingapproval' || s === 'partiallyapproved');
            case 'Rejected': return s === 'rejected' || s === 'failed';
            case 'Cancelled': return s === 'cancelled';
            default: return false;
        }
    };
    const filtered = requests.filter((csr) => matchesFilter(csr, statusFilter));

    const openBulk = (type: 'approve' | 'deny' | 'issue', rows: any[]) => { setBulkMessage(''); setIssueValidity({}); setKeepReplaced({}); setBulk({ type, rows }); };

    // Approve and deny ask for step-up: one prompt names every selected request, and each is then
    // decided with that token. Issue asks for none. Approve/deny share one
    // message, issue takes an optional per-cert validity. Never abort on a single failure — collect each failure's reason
    // (e.g. "You cannot approve your own request") and surface them in the summary toast.
    //
    // Every call passes `toast: false`. The client's own error toast is per-request and correct for
    // a single action, but here it fires once per failed row and then the summary below says the
    // same thing again in aggregate — approving twelve requests of which eight fail would raise
    // nine toasts for one click. The summary is the better report because it counts and
    // deduplicates, so it is the one that survives.
    const runBulk = async () => {
        if (!bulk) return;
        const { type, rows } = bulk;
        const msg = bulkMessage.trim();
        if (type === 'deny' && !msg) return; // reason required to deny
        setBulkBusy(true);
        let ok = 0;
        const failReasons: string[] = [];
        const issued: IssueReport[] = [];
        if (type !== 'issue') {
            try {
                const result = await runWithOneStepUp(rows, csrId, requireStepUp,
                    type === 'approve' ? StepUpOps.ApproveRequest : StepUpOps.RejectRequest,
                    (c, headers) => type === 'approve'
                        ? apiPost(`/api/v1/admin/requests/${csrId(c)}/approve`, { comment: msg }, { toast: false, headers })
                        : apiPost(`/api/v1/admin/requests/${csrId(c)}/reject`, { reason: msg }, { toast: false, headers }));
                if (result.cancelled && result.ok === 0) { setBulkBusy(false); return; }
                ok = result.ok;
                failReasons.push(...result.failures);
            } catch (err: any) {
                failReasons.push(err?.message || 'Failed');
            }
        }
        else for (const c of rows) {
            const cid = csrId(c);
            try {
                // Optional per-cert "valid until": the end of the chosen local day, or the ceiling
                // when that falls earlier on it. Blank → omit so the backend coalesces validity
                // from the effective cert profile (clamped to the issuing CA).
                const notAfter = validUntilNotAfter(issueValidity[cid] || '', ceilingFor(c));
                const result = await apiPost('/api/v1/admin/certificates/issue', issueBody(cid, notAfter, c, !keepReplaced[cid]), { toast: false });
                issued.push(issueReport(subjectToIssue(c), result));
                ok++;
            } catch (err: any) {
                failReasons.push(err?.message || 'Failed');
            }
        }
        setBulkBusy(false);
        setBulk(null);
        setBulkMessage('');
        // Two stacked toasts: a success for what went through, then a warning per distinct failure
        // reason — so "Approved 5" sits above "1 failed — You cannot approve your own request".
        const noun = type === 'issue' ? 'certificate' : 'request';
        const verb = type === 'approve' ? 'Approved' : type === 'deny' ? 'Denied' : 'Issued';
        if (ok > 0) showToast('success', `${verb} ${ok} ${noun}${ok === 1 ? '' : 's'}`);
        const warnings = issueWarnings(issued);
        if (warnings) showToast(warnings.severity, warnings.notice, warnings.duration);
        if (failReasons.length > 0) {
            const distinct = Array.from(new Set(failReasons));
            showToast('warning', `${failReasons.length} failed — ${distinct.join('; ')}`);
        }
        if (ok === 0 && failReasons.length === 0) showToast('info', 'No changes made');
        loadRequests();
    };

    const record: RecordDescriptor<any> = {
        kind: 'certificate-request',
        key: csrId,
        title: (c) => dnDisplayName(subjectToIssue(c)) || 'Certificate Request',
        status: (c) => { const st = csrStatus(c); return { label: csrStatusLabel(c), tone: st === 'active' ? 'ok' : st === 'revoked' ? 'bad' : st === 'pending' ? 'warn' : 'neutral' }; },
        columns: [
            { key: 'status', header: 'Status', card: 'status', defaultWidth: 180, minWidth: 120, truncate: false, exportValue: (c) => csrStatusLabel(c), render: (c) => <StatusBadge status={csrStatus(c)} label={csrStatusLabel(c)} /> },
            // The subject it will be issued under, overrides applied (a reissue under new names shows its new subject).
            { key: 'subject', header: 'Subject', defaultWidth: 240, minWidth: 160, sortable: true, card: 'title', exportValue: (c) => subjectToIssue(c), sortValue: (c) => dnDisplayName(subjectToIssue(c)), render: (c) => <span className="text-sm text-ink truncate" title={subjectToIssue(c) || undefined}>{dnDisplayName(subjectToIssue(c))}</span> },
            { key: 'requestedBy', header: 'Requested By', defaultWidth: 150, sortable: true, exportValue: (c) => c.requestorUsername || '', render: (c) => <span className="text-xs text-ink-muted truncate">{c.requestorUsername || '-'}</span> },
            { key: 'ca', header: 'CA', defaultWidth: 170, sortable: true, exportValue: (c) => c.certificateAuthorityName || '', render: (c) => <span className="text-xs text-ink-muted truncate">{c.certificateAuthorityName || '-'}</span> },
            { key: 'algorithm', header: 'Algorithm', card: 'fact', defaultWidth: 110, sortable: true, exportValue: (c) => c.keyAlgorithm || '', render: (c) => <span className="text-xs text-ink-muted" title={c.keyAlgorithm || undefined}>{compositeDescription(c.keyAlgorithm || '')}</span> },
            { key: 'size', header: 'Size', defaultWidth: 80, defaultHidden: true, exportValue: (c) => (c.keySize ?? ''), render: (c) => <span className="text-xs text-ink-muted" title={c.keySize ? undefined : 'The algorithm fixes the key size'}>{c.keySize || '-'}</span> },
            { key: 'submitted', header: 'Submitted', dateTime: true, card: 'fact', defaultWidth: 160, sortable: true, sortValue: (c) => c.submittedAt ? new Date(c.submittedAt) : null, exportValue: (c) => formatDate(c.submittedAt), render: (c) => <span className="text-xs text-ink-muted">{formatDate(c.submittedAt)}</span> },
        ],
        sections: [
            { fields: [
                { label: 'Subject', value: (c) => showsNamesToIssue(c) ? null : subjectToIssue(c) },
                { label: 'SANs', value: (c) => showsNamesToIssue(c) ? null : sansToIssueText(c) },
                { label: 'Names', value: (c) => showsNamesToIssue(c) ? <NamesToIssue request={c} /> : null },
                { label: 'Submitted', value: (c) => formatDate(c.submittedAt) },
                { label: 'Requested By', value: (c) => c.requestorUsername },
                { label: 'Certificate', value: (c) => {
                    const path = issuedCertificatePath(c);
                    if (!path) return null;
                    const status = issuedCertificateStatus(c);
                    return (
                        <span className="inline-flex items-center gap-2 flex-wrap">
                            <Link to={path} className="data-mono text-accent-ink hover:underline">{displaySerial(c.issuedCertificateSerial)}</Link>
                            {status && <StatusBadge status={status} />}
                        </span>
                    );
                } },
            ] },
            { title: 'Issuance', fields: [
                { label: 'Certificate Authority', value: (c) => c.certificateAuthorityName },
                { label: 'Request Profile', value: (c) => c.requestProfileName },
                { label: 'Certificate Profile', value: (c) => c.certificateProfileName },
            ] },
            { title: 'Key', fields: [
                { label: 'Key Algorithm', value: (c) => algorithmDisplay(c.keyAlgorithm) },
                { label: 'Key Size', value: (c) => c.keySize },
                { label: 'Signature Algorithm', value: (c) => c.signatureAlgorithm },
            ] },
            { fields: [{ label: 'Next', value: (c) => awaitsApproval(c)
                ? (decidable(c) ? 'Approve or deny it above. Open the full page to cancel it.' : 'It waits for an approver of its CA.')
                : awaitsIssue(c)
                    ? (issuable(c) ? 'Issue it above. Open the full page to cancel it.' : 'It waits for an operator of its CA to issue it.')
                    : null }] },
        ],
        // The row actions' dialogs and step-up, for the one request in the panel. Approve only
        // where the request profile requires approval; Issue where it waits only to be issued.
        actions: [
            { label: 'Approve', tone: 'primary', enabled: decidable, run: (c) => openBulk('approve', [c]) },
            { label: 'Deny', tone: 'danger', enabled: decidable, run: (c) => openBulk('deny', [c]) },
            { label: 'Issue', tone: 'primary', enabled: issuable, run: (c) => openBulk('issue', [c]) },
        ],
        audit: { tab: 'General', target: (c) => ({ type: 'CertificateRequest', id: csrId(c) }) },
        page: { path: (c) => `/certificates/requests/${csrId(c)}` },
    };

    // Every selected request that changes names, above the comparisons, so none is reachable only by scrolling.
    const bulkNames = bulk ? changedNamesSummary(bulk.rows) : null;

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* One table card, centered with the heading (TablePage). One tab per status, directly above the table; the strip scrolls within itself on a phone. */}
            <TablePage header={<h1 className="text-xl font-semibold text-ink">Certificate Requests</h1>} ask={tableAskWidth(record.columns, { open: true, tick: true })}>
            <DataTable<any>
                width="full"
                above={(
                    <div className="tab-strip" role="tablist" aria-label="Request status">
                        {STATUS_FILTERS.map((f) => (
                            <button key={f} type="button" role="tab" aria-selected={statusFilter === f} onClick={() => setStatusFilter(f)}
                                className={`px-4 py-2 text-sm font-medium transition-colors border-b-2 ${statusFilter === f
                                    ? 'text-accent-ink border-accent'
                                    : 'text-ink-muted border-transparent hover:text-ink'}`}>
                                {filterLabel(f)}
                            </button>
                        ))}
                    </div>
                )}
                tableId="certificate-requests"
                title={`${filterLabel(statusFilter)} requests`}
                rows={filtered}
                loading={loading}
                error={error}
                onRefresh={loadRequests}
                empty={emptyRequestsText(statusFilter, requests.filter((csr) => matchesFilter(csr, 'Approved')).length)}
                {...recordTableProps(record)}
                // The panel follows the list as it reloads, so an approval made from it shows there.
                renderDrawer={(row: any) => <RecordDrawer descriptor={record} row={requests.find((r) => csrId(r) === csrId(row)) ?? row} />}
                findable
                selectable
                bulkActions={[
                    { label: 'Approve', variant: 'primary', enabledFor: decidable, onClick: (rows) => openBulk('approve', rows) },
                    { label: 'Deny', variant: 'danger', enabledFor: decidable, onClick: (rows) => openBulk('deny', rows) },
                    { label: 'Issue', variant: 'primary', enabledFor: issuable, onClick: (rows) => openBulk('issue', rows) },
                ]}
                exportFileName="certificate-requests"
            />
            </TablePage>

            {/* Bulk approve / deny — one message for the whole batch */}
            {bulk && (
                <div className="fixed inset-0 bg-scrim flex items-center justify-center z-[60]" onClick={() => !bulkBusy && setBulk(null)}>
                    <div className="dialog-panel bg-raised border border-line rounded-lg shadow-2xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                        <div className="px-5 py-4 border-b border-line">
                            <h3 className="text-sm font-semibold text-ink">
                                {bulk.type === 'approve' ? 'Approve' : bulk.type === 'deny' ? 'Deny' : 'Issue'} {bulk.rows.length} {bulk.type === 'issue' ? 'certificate' : 'request'}{bulk.rows.length === 1 ? '' : 's'}
                            </h3>
                        </div>
                        <div className="px-5 py-4 space-y-3">
                            <p className="text-xs text-ink-muted">
                                {bulk.type === 'approve'
                                    ? 'This records your approval on each selected request. Requests needing more approvers stay pending.'
                                    : bulk.type === 'deny'
                                        ? 'This rejects every selected request. This cannot be undone.'
                                        : ISSUE_DIALOG_TEXT}
                            </p>
                            {bulk.type !== 'deny' && bulkNames && (
                                <div className="text-xs" data-changed-names-summary>
                                    <p className="font-semibold text-ink">{bulkNames.line}</p>
                                    <ul className="list-disc list-inside text-ink break-all">
                                        {bulkNames.entries.map((entry, i) => <li key={i}>{entry}</li>)}
                                    </ul>
                                </div>
                            )}
                            {bulk.type !== 'deny' && bulk.rows.some(showsNamesToIssue) && (
                                <div className="max-h-60 overflow-y-auto space-y-3">
                                    {bulk.rows.filter(showsNamesToIssue).map((c) => (
                                        <div key={csrId(c)} className="border border-line rounded px-3 py-2">
                                            <NamesToIssue request={c} />
                                        </div>
                                    ))}
                                </div>
                            )}
                            {bulk.type !== 'issue' && (
                                <div>
                                    <label className="block text-xs font-semibold text-ink-muted mb-1">
                                        {bulk.type === 'approve' ? 'Approval comment (optional)' : 'Rejection reason *'}
                                    </label>
                                    <textarea value={bulkMessage} onChange={(e) => setBulkMessage(e.target.value)} rows={3}
                                        placeholder={bulk.type === 'approve' ? 'Applied to every approval…' : 'Applied to every rejection…'}
                                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink placeholder-ink-faint resize-none focus:outline-none focus:border-accent" />
                                </div>
                            )}
                            {bulk.type === 'issue' && (
                                <div className="space-y-1.5">
                                    <div className="flex items-center justify-between px-1">
                                        <label className="text-xs font-semibold text-ink-muted">Valid until (optional)</label>
                                        <span className="text-[10px] text-ink-muted">{ISSUE_BLANK_HINT}</span>
                                    </div>
                                    <div className="max-h-60 overflow-y-auto border border-line rounded divide-y divide-line">
                                        {bulk.rows.map((c) => {
                                            const cid = csrId(c);
                                            const limit = validUntilLimit(ceilingFor(c));
                                            return (
                                                <div key={cid} className="px-3 py-2 space-y-1.5">
                                                    <div className="flex items-center gap-2">
                                                        <div className="flex-1 min-w-0">
                                                            <span className="block truncate text-xs text-ink" title={subjectToIssue(c)}>{subjectToIssue(c)}</span>
                                                            {limit && (
                                                                <span className="block truncate text-[10px] text-ink-muted" title={describeValidUntilLimit(limit)}>
                                                                    latest {limit.latest.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })}
                                                                </span>
                                                            )}
                                                        </div>
                                                        <input type="date" value={issueValidity[cid] || ''} min={today} max={limit?.maxDate}
                                                            title={limit ? describeValidUntilLimit(limit) : undefined}
                                                            onChange={(e) => setIssueValidity((prev) => ({ ...prev, [cid]: e.target.value }))}
                                                            className="px-2 py-1 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent" />
                                                    </div>
                                                    <RevokeReplacedChoice request={c} checked={!keepReplaced[cid]} disabled={bulkBusy}
                                                        onChange={(revoke) => setKeepReplaced((prev) => ({ ...prev, [cid]: !revoke }))} />
                                                </div>
                                            );
                                        })}
                                    </div>
                                    <p className="text-[10px] text-ink-muted px-1">Each date stops at the ceiling the server reports for that request (profile, space and issuing CA), in your local time; on the last day the certificate ends at that ceiling. The server checks again at issuance and rejects anything below the profile minimum.</p>
                                </div>
                            )}
                        </div>
                        <div className="px-5 py-4 border-t border-line flex gap-2 justify-end">
                            <button onClick={() => setBulk(null)} disabled={bulkBusy} className="px-4 py-2 text-xs bg-sunken text-ink rounded hover:bg-hover transition-colors disabled:opacity-50">Cancel</button>
                            <button onClick={runBulk} disabled={bulkBusy || (bulk.type === 'deny' && !bulkMessage.trim())}
                                className={`px-4 py-2 text-xs text-on-accent rounded transition-colors disabled:opacity-50 ${bulk.type === 'deny' ? 'bg-crit hover:bg-crit-hover' : 'bg-accent hover:bg-accent-hover'}`}>
                                {bulkBusy
                                    ? (bulk.type === 'approve' ? 'Approving…' : bulk.type === 'deny' ? 'Denying…' : 'Issuing…')
                                    : `${bulk.type === 'approve' ? 'Approve' : bulk.type === 'deny' ? 'Deny' : 'Issue'} ${bulk.rows.length}`}
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default CertificateRequests;
