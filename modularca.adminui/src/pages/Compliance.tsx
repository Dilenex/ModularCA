import React, { useState, useEffect, useCallback, useRef } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link } from 'react-router-dom';
import { apiGet, apiPost, apiBlob } from '../api/client';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { formatSort, type SortSpec } from '@shared/tableQuery';
import { useToast } from '@shared/context/ToastContext';
import { useScope } from '../context/ScopeContext';
import { SYSTEM_OPERATOR } from '../gates';
import { listDate, localDay } from './listDisplay';
import { toDateInputValue } from './validUntil';
import {
    ACCEPT_REASON_MAX, FINDING_STATES, FINDING_TYPES, acceptBody, acceptError, acceptanceLines, emptyFindingsText, findingTypeLabel,
    findingsQuery, inScopeSentence, lastScanLine, linkParts, rowAction,
    type ComplianceFinding, type ComplianceSummary, type FindingState,
} from './complianceView';
import { FINDING_COLUMN_SIZES, complianceCards } from './complianceLayout';
import { CounterGrid } from '../components/CounterGrid';
import { CardLayout } from '@shared/components/CardLayout';
import { GatedLink } from '../components/GatedLink';

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function toISODate(d: Date): string {
    return d.toISOString().split('T')[0];
}

function severityColor(severity: string): string {
    switch (severity) {
        case 'Critical': return 'bg-crit text-on-accent';
        case 'Warning': return 'bg-warn text-on-accent';
        case 'Info': return 'bg-info text-on-accent';
        default: return 'bg-sunken text-ink-muted';
    }
}

function truncate(text: string, max: number): string {
    if (!text) return '-';
    return text.length > max ? text.substring(0, max) + '...' : text;
}

const PAGE_SIZES = [25, 50, 100];
const DEFAULT_SORT: SortSpec = { key: 'severity', dir: 'asc' };

/** The box of a last-scan notice, in its status color. */
const SCAN_NOTICE: Record<'warning' | 'info', string> = {
    warning: 'bg-warn-soft border-warn/40',
    info: 'bg-info-soft border-info/40',
};

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

const StatCard: React.FC<{
    label: string;
    value: number | string;
    color: string;
}> = ({ label, value, color }) => (
    <div className="bg-raised border border-line rounded-lg p-4 flex flex-col">
        <span className="text-xs font-semibold text-ink-muted uppercase tracking-wide">{label}</span>
        <span className={`text-2xl font-bold mt-1 ${color}`}>{value}</span>
    </div>
);

/** A sentence with one word made a link. */
const LinkedText: React.FC<{ text: string; word: string; to: string }> = ({ text, word, to }) => {
    const [before, linked, after] = linkParts(text, word);
    return (
        <>
            {before}
            {linked && <GatedLink to={to} className="text-accent-ink hover:underline underline">{linked}</GatedLink>}
            {after}
        </>
    );
};

// ---------------------------------------------------------------------------
// Main Component
// ---------------------------------------------------------------------------

const Compliance: React.FC = () => {
    const { showToast } = useToast();

    // The page follows the console's scope, as Certificate Inventory and Post-Quantum Readiness do.
    const { caId: scopeCaId, spaceId: scopeSpaceId, caQuery, allows } = useScope();
    // Accepting and reopening need SystemOperator on the server; others see no action.
    const canAct = allows(SYSTEM_OPERATOR);

    const [summary, setSummary] = useState<ComplianceSummary | null>(null);
    const [summaryError, setSummaryError] = useState<NoticeInput | null>(null);

    const [findings, setFindings] = useState<ComplianceFinding[]>([]);
    const [totalCount, setTotalCount] = useState(0);
    const [findingsLoading, setFindingsLoading] = useState(true);
    const [findingsError, setFindingsError] = useState<NoticeInput | null>(null);

    const [state, setState] = useState<FindingState>('open');
    const [severityFilter, setSeverityFilter] = useState('');
    const [typeFilter, setTypeFilter] = useState('');
    const [page, setPage] = useState(1);
    const [pageSize, setPageSize] = useState(25);
    const [sort, setSort] = useState<SortSpec | null>(DEFAULT_SORT);

    const [acceptFor, setAcceptFor] = useState<ComplianceFinding | null>(null);
    const [acceptReason, setAcceptReason] = useState('');
    const [acceptUntil, setAcceptUntil] = useState('');
    const [acceptBusy, setAcceptBusy] = useState(false);
    const [reopeningIds, setReopeningIds] = useState<Set<string>>(new Set());

    const [exporting, setExporting] = useState(false);

    // A change of view starts at its first page; so does a change of scope.
    const firstPage = <T,>(set: (value: T) => void) => (value: T) => { set(value); setPage(1); };
    useEffect(() => { setPage(1); }, [scopeCaId, scopeSpaceId]);

    // Each load keeps its answer only while it is the latest, so a slow one for a scope left behind cannot replace the view.
    const summarySeq = useRef(0);
    const findingsSeq = useRef(0);

    const loadSummary = useCallback(async () => {
        const seq = ++summarySeq.current;
        setSummaryError(null);
        try {
            const data = await apiGet<ComplianceSummary>(`/api/v1/admin/compliance/summary${caQuery()}`);
            if (seq === summarySeq.current) setSummary(data);
        } catch (e: any) {
            if (seq !== summarySeq.current) return;
            setSummary(null);
            setSummaryError(errorNotice(e, 'Failed to load the compliance summary'));
        }
    }, [caQuery]);

    const query = findingsQuery({ state, severity: severityFilter, type: typeFilter, page, pageSize, sort: formatSort(sort) });

    const loadFindings = useCallback(async () => {
        const seq = ++findingsSeq.current;
        setFindingsLoading(true);
        setFindingsError(null);
        try {
            const data = await apiGet<{ items: ComplianceFinding[]; totalCount: number }>(`/api/v1/admin/compliance?${query}${caQuery(true)}`);
            if (seq !== findingsSeq.current) return;
            setFindings(data.items ?? []);
            setTotalCount(data.totalCount ?? 0);
        } catch (e: any) {
            if (seq !== findingsSeq.current) return;
            setFindings([]);
            setTotalCount(0);
            setFindingsError(errorNotice(e, 'Failed to load findings'));
        } finally {
            if (seq === findingsSeq.current) setFindingsLoading(false);
        }
    }, [query, caQuery]);

    useEffect(() => { loadSummary(); }, [loadSummary]);
    useEffect(() => { loadFindings(); }, [loadFindings]);

    const reload = async () => { await Promise.all([loadSummary(), loadFindings()]); };

    const openAccept = (f: ComplianceFinding) => {
        setAcceptReason('');
        setAcceptUntil('');
        setAcceptFor(f);
    };

    const today = toDateInputValue(new Date());
    const acceptProblem = acceptError(acceptReason, acceptUntil, today);

    const runAccept = async () => {
        if (!acceptFor || acceptProblem) return;
        setAcceptBusy(true);
        try {
            await apiPost(`/api/v1/admin/compliance/${acceptFor.id}/accept`, acceptBody(acceptReason, acceptUntil));
            showToast('success', 'Finding accepted');
            setAcceptFor(null);
            await reload();
        } catch (e: any) {
            showToast('error', e.message || 'Failed to accept the finding');
        } finally {
            setAcceptBusy(false);
        }
    };

    const handleReopen = async (id: string) => {
        setReopeningIds(prev => new Set(prev).add(id));
        try {
            await apiPost(`/api/v1/admin/compliance/${id}/reopen`);
            showToast('success', 'Finding reopened');
            await reload();
        } catch (e: any) {
            showToast('error', e.message || 'Failed to reopen the finding');
        } finally {
            setReopeningIds(prev => {
                const next = new Set(prev);
                next.delete(id);
                return next;
            });
        }
    };

    // The CSV is asked for as the report is. The dates bound only the report's history, which the
    // CSV does not show; the API requires them.
    const reportBody = useCallback(() => {
        const to = new Date();
        const from = new Date();
        from.setDate(from.getDate() - 30);
        const body: Record<string, string> = { fromDate: toISODate(from), toDate: toISODate(to) };
        if (scopeCaId) body.caId = scopeCaId;
        else if (scopeSpaceId) body.spaceId = scopeSpaceId;
        return body;
    }, [scopeCaId, scopeSpaceId]);

    const handleExportCsv = async () => {
        setExporting(true);
        try {
            const resp = await apiBlob('/api/v1/admin/compliance/export/csv', {
                method: 'POST',
                body: JSON.stringify(reportBody()),
            });

            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `compliance-report-${toISODate(new Date())}.csv`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (e: any) {
            showToast('error', e.message || 'CSV export failed');
        } finally {
            setExporting(false);
        }
    };

    const scanLine = lastScanLine(summary?.scan);
    const filtered = !!severityFilter || !!typeFilter;
    const stateLabel = FINDING_STATES.find((s) => s.key === state)!.label;

    const columns: DataTableColumn<ComplianceFinding>[] = [
        { key: 'severity', header: 'Severity', ...FINDING_COLUMN_SIZES.severity, truncate: false, sortable: true, exportValue: (v) => v.severity, render: (v) => <span className={`inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold ${severityColor(v.severity)}`}>{v.severity}</span> },
        { key: 'type', header: 'Type', ...FINDING_COLUMN_SIZES.type, sortable: true, exportValue: (v) => v.type, render: (v) => <span className="text-ink whitespace-nowrap" title={v.type}>{findingTypeLabel(v.type)}</span> },
        { key: 'description', header: 'Description', ...FINDING_COLUMN_SIZES.description, exportValue: (v) => v.description, render: (v) => <span className="text-ink-muted truncate" title={v.description}>{truncate(v.description, 80)}</span> },
        { key: 'certificate', header: 'Certificate', ...FINDING_COLUMN_SIZES.certificate, exportValue: (v) => displaySerial(v.certificateSerial ?? ''), render: (v) => <span className="data-mono text-ink-muted truncate" title={displaySerial(v.certificateSerial ?? '')}>{displaySerial(v.certificateSerial ?? '') || '—'}</span> },
        { key: 'detectedAt', header: 'Detected', ...FINDING_COLUMN_SIZES.detectedAt, sortable: true, exportValue: (v) => listDate(v.detectedAt), render: (v) => <span className="text-ink-muted whitespace-nowrap">{listDate(v.detectedAt)}</span> },
        ...(state === 'accepted' ? [
            { key: 'acceptedUntil', header: 'Accepted until', ...FINDING_COLUMN_SIZES.acceptedUntil, exportValue: (v: ComplianceFinding) => (v.acceptedUntil ? localDay(v.acceptedUntil) : 'No end date'), render: (v: ComplianceFinding) => <span className="text-ink-muted whitespace-nowrap">{v.acceptedUntil ? localDay(v.acceptedUntil) : 'No end date'}</span> },
        ] : []),
        ...(state === 'closed' ? [
            { key: 'resolvedAt', header: 'Closed', ...FINDING_COLUMN_SIZES.resolvedAt, exportValue: (v: ComplianceFinding) => listDate(v.resolvedAt), render: (v: ComplianceFinding) => <span className="text-ink-muted whitespace-nowrap">{listDate(v.resolvedAt)}</span> },
        ] : []),
        ...(canAct && state !== 'closed' ? [
            { key: 'actions', header: '', ...FINDING_COLUMN_SIZES.actions, align: 'right' as const, truncate: false, hideable: false, render: (v: ComplianceFinding) => {
                const action = rowAction(v.state);
                if (action === 'accept') return <button onClick={(e) => { e.stopPropagation(); openAccept(v); }} className={actionButton}>Accept</button>;
                if (action === 'reopen') return <button onClick={(e) => { e.stopPropagation(); handleReopen(v.id); }} disabled={reopeningIds.has(v.id)} className={actionButton}>{reopeningIds.has(v.id) ? 'Reopening…' : 'Reopen'}</button>;
                return null;
            } },
        ] : []),
    ];

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* One table card (complianceLayout.ts); the heading, the scan line and the counts move with it. */}
            <CardLayout header={(<>
                <div className="flex items-start justify-between gap-4 flex-wrap">
                    <div>
                        <h1 className="text-xl font-semibold text-ink">Compliance</h1>
                        <p className="text-sm text-ink-muted mt-1">
                            The findings of the compliance scan on the certificates in scope. Accept a finding you have weighed and keep; the scan closes a finding once its problem is gone.
                            The CSV export lists every certificate in scope, one row each.
                        </p>
                    </div>
                    <button onClick={handleExportCsv} disabled={exporting} className={actionButton}>
                        {exporting ? 'Exporting...' : 'Export Report (CSV)'}
                    </button>
                </div>

                {summaryError && <InlineNotice notice={summaryError} />}

                {/* The last scan, or that it is off or has not run: no findings must not read as nothing wrong. */}
                {scanLine.text && (scanLine.severity
                    ? (
                        <div className={`rounded border px-3 py-2 text-sm text-ink ${SCAN_NOTICE[scanLine.severity]}`}>
                            <LinkedText text={scanLine.text} word="Schedules" to="/schedules/jobs/Compliance" />
                        </div>
                    ) : (
                        <p className="text-sm text-ink-muted">
                            <LinkedText text={scanLine.text} word="Schedules" to="/schedules/jobs/Compliance" />
                        </p>
                    ))}

                {/* Open findings by severity, and the accepted ones: one grid as wide as the table (CounterGrid) */}
                <CounterGrid count={4}>
                    <StatCard label="Critical" value={summary?.critical ?? 0} color={(summary?.critical ?? 0) > 0 ? 'text-crit' : 'text-ink'} />
                    <StatCard label="Warning" value={summary?.warning ?? 0} color={(summary?.warning ?? 0) > 0 ? 'text-warn' : 'text-ink'} />
                    <StatCard label="Info" value={summary?.info ?? 0} color="text-ink" />
                    <StatCard label="Accepted" value={summary?.accepted ?? 0} color="text-ink" />
                </CounterGrid>
            </>)} cards={complianceCards(state, canAct).map((c) => ({ ...c, content: (
                <div className="space-y-4 sm:space-y-6 min-w-0">
                    {/* State, then filters */}
                    <DataTable<ComplianceFinding>
                        width="full"
                        above={(
                            <div className="flex flex-wrap gap-3 items-center">
                                <div className="flex rounded overflow-x-auto border border-line-strong max-w-full">
                                    {FINDING_STATES.map((s) => (
                                        <button key={s.key} onClick={() => firstPage(setState)(s.key)} aria-pressed={state === s.key}
                                            className={`shrink-0 px-3 py-1.5 text-xs font-medium transition-colors ${state === s.key ? 'bg-accent text-on-accent' : 'bg-sunken text-ink hover:bg-hover'}`}>
                                            {s.label}
                                        </button>
                                    ))}
                                </div>

                                <select
                                    value={severityFilter}
                                    onChange={(e) => firstPage(setSeverityFilter)(e.target.value)}
                                    aria-label="Severity"
                                    className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                >
                                    <option value="">All Severities</option>
                                    <option value="Critical">Critical</option>
                                    <option value="Warning">Warning</option>
                                    <option value="Info">Info</option>
                                </select>

                                <select
                                    value={typeFilter}
                                    onChange={(e) => firstPage(setTypeFilter)(e.target.value)}
                                    aria-label="Type"
                                    className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                >
                                    <option value="">All Types</option>
                                    {FINDING_TYPES.map(t => (
                                        <option key={t.type} value={t.type}>{t.label}</option>
                                    ))}
                                </select>
                            </div>
                        )}
                        tableId="compliance-findings"
                        title={`${stateLabel} Findings`}
                        rows={findings}
                        rowKey={(v) => v.id}
                        loading={findingsLoading}
                        error={findingsError}
                        empty={emptyFindingsText(state, summary?.scan, filtered)}
                        exportFileName={`compliance-findings-${state}`}
                        sort={sort}
                        onSortChange={firstPage(setSort)}
                        page={page}
                        pageSize={pageSize}
                        totalCount={totalCount}
                        onPageChange={setPage}
                        pageSizeOptions={PAGE_SIZES}
                        onPageSizeChange={firstPage(setPageSize)}
                        renderExpanded={(v) => (
                            <div className="space-y-2">
                                <div>
                                    <span className="text-xs font-semibold text-ink-muted">Full Description</span>
                                    <p className="text-sm text-ink mt-1">{v.description}</p>
                                </div>
                                <div className="flex gap-6 flex-wrap">
                                    <div>
                                        <span className="text-xs font-semibold text-ink-muted">Type</span>
                                        <p className="text-sm text-ink mt-1">{findingTypeLabel(v.type)} <span className="text-ink-muted data-mono">({v.type})</span></p>
                                    </div>
                                    <div>
                                        <span className="text-xs font-semibold text-ink-muted">Severity</span>
                                        <p className="text-sm text-ink mt-1">{v.severity}</p>
                                    </div>
                                    <div>
                                        <span className="text-xs font-semibold text-ink-muted">Detected</span>
                                        <p className="text-sm text-ink mt-1">{listDate(v.detectedAt)}</p>
                                    </div>
                                    {v.resolvedAt && (
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Closed</span>
                                            <p className="text-sm text-ink mt-1">{listDate(v.resolvedAt)}</p>
                                        </div>
                                    )}
                                    {v.certificateId && (
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Certificate</span>
                                            <p className="text-sm mt-1">
                                                <a href={`/admin/certificates?search=${encodeURIComponent(v.certificateSerial || v.certificateId)}`} className="text-accent-ink hover:underline underline font-mono">
                                                    {displaySerial(v.certificateSerial ?? '') || v.certificateId}
                                                </a>
                                            </p>
                                        </div>
                                    )}
                                    {v.sourceCertificateId && (
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Revoked certificate</span>
                                            <p className="text-sm mt-1">
                                                <a href={`/admin/certificates?search=${encodeURIComponent(v.sourceCertificateSerial || v.sourceCertificateId)}`} className="text-accent-ink hover:underline underline font-mono">
                                                    {displaySerial(v.sourceCertificateSerial ?? '') || v.sourceCertificateId}
                                                </a>
                                            </p>
                                        </div>
                                    )}
                                </div>
                                {acceptanceLines(v).length > 0 && (
                                    <div className="flex gap-6 flex-wrap">
                                        {acceptanceLines(v).map((line) => (
                                            <div key={line.label} className={line.label === 'Reason' ? 'basis-full' : ''}>
                                                <span className="text-xs font-semibold text-ink-muted">{line.label}</span>
                                                <p className="text-sm text-ink mt-1 whitespace-pre-wrap break-words">{line.value}</p>
                                            </div>
                                        ))}
                                    </div>
                                )}
                            </div>
                        )}
                        columns={columns}
                    />

                    {/* The certificates in scope, counted as Certificate Inventory counts them; the charts are there. */}
                    {summary && (() => {
                        const [before, linked, after] = linkParts(inScopeSentence(summary), 'Certificate Inventory');
                        return (
                            <p className="text-sm text-ink-muted">
                                {before}<Link to="/intel/inventory" className="text-accent-ink hover:underline underline">{linked}</Link>{after}
                            </p>
                        );
                    })()}
                </div>
            ) }))} />

            {/* Accept: a reason, and an optional end date */}
            {acceptFor && (
                <div className="fixed inset-0 bg-scrim flex items-center justify-center z-[60]" onClick={() => !acceptBusy && setAcceptFor(null)}>
                    <div className="dialog-panel bg-raised border border-line rounded-lg shadow-2xl w-full max-w-md mx-4" onClick={(e) => e.stopPropagation()}>
                        <div className="px-5 py-4 border-b border-line">
                            <h3 className="text-sm font-semibold text-ink">Accept finding</h3>
                        </div>
                        <div className="px-5 py-4 space-y-3">
                            <p className="text-xs text-ink-muted">
                                {findingTypeLabel(acceptFor.type)} on {displaySerial(acceptFor.certificateSerial ?? '') || acceptFor.certificateId}. The scan stops alerting for it and keeps checking; it closes the finding when the problem is gone. The health score still counts it.
                            </p>
                            <div>
                                <label htmlFor="accept-reason" className="block text-xs font-semibold text-ink-muted mb-1">Reason *</label>
                                <textarea id="accept-reason" value={acceptReason} onChange={(e) => setAcceptReason(e.target.value)} rows={3} maxLength={ACCEPT_REASON_MAX}
                                    placeholder="Why this certificate is kept as it is"
                                    className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink placeholder-ink-faint resize-none focus:outline-none focus:border-accent" />
                                <p className="text-[10px] text-ink-muted text-right">{acceptReason.trim().length} / {ACCEPT_REASON_MAX}</p>
                            </div>
                            <div>
                                <label htmlFor="accept-until" className="block text-xs font-semibold text-ink-muted mb-1">Until (optional)</label>
                                <input id="accept-until" type="date" value={acceptUntil} min={today} onChange={(e) => setAcceptUntil(e.target.value)}
                                    className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent" />
                                <p className="text-[10px] text-ink-muted mt-1">Blank for no end date. After the end of that day the finding is open again, and a critical one alerts again.</p>
                            </div>
                            {acceptReason && acceptProblem && <InlineNotice notice={acceptProblem} severity="warning" variant="line" />}
                        </div>
                        <div className="px-5 py-3 border-t border-line flex justify-end gap-2">
                            <button onClick={() => setAcceptFor(null)} disabled={acceptBusy} className={actionButton}>Cancel</button>
                            <button onClick={runAccept} disabled={acceptBusy || !!acceptProblem} className={actionButtonPrimary}>
                                {acceptBusy ? 'Accepting…' : 'Accept'}
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default Compliance;
