import React, { useState, useEffect, useCallback, useRef } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link } from 'react-router-dom';
import { apiGet, apiPost, apiBlob } from '../api/client';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { actionButton } from '@shared/components/actionButtons';
import { useToast } from '@shared/context/ToastContext';
import { useScope } from '../context/ScopeContext';
import { DISTRIBUTION_BAR, caCertificatesSentence, complianceAlgorithmLabel } from './certReports';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

interface AlgorithmDistributionEntry {
    algorithm: string;
    keySize: string;
    count: number;
}

interface ExpiryForecast {
    within30Days: number;
    within60Days: number;
    within90Days: number;
    within180Days: number;
    within365Days: number;
}

interface Counts {
    total: number;
    active: number;
    expired: number;
    revoked: number;
}

// The report also carries history, a static findings summary and the CSV rows; the page shows the
// live findings instead, and Certificate Inventory lists recent issuance and revocation.
interface ComplianceReport {
    generatedAt: string;
    caId: string | null;
    /** End-entity certificates only. */
    inventory: Counts;
    caCertificates?: Counts;
    algorithmDistribution: AlgorithmDistributionEntry[];
    expiryForecast: ExpiryForecast;
}

interface VulnerabilitySummary {
    critical: number;
    warning: number;
    info: number;
    resolved: number;
}

interface Vulnerability {
    id: string;
    severity: 'Critical' | 'Warning' | 'Info';
    type: string;
    description: string;
    certificateSerial: string;
    certificateId: string;
    detectedAt: string;
    resolvedAt: string | null;
    resolved: boolean;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function formatDateTime(d: string | null): string {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
    });
}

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

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

const Section: React.FC<{ title: string; children: React.ReactNode; right?: React.ReactNode }> = ({ title, children, right }) => (
    <div className="bg-raised border border-line rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-line flex items-center justify-between">
            <h3 className="text-sm font-semibold text-ink">{title}</h3>
            {right}
        </div>
        <div className="p-4">{children}</div>
    </div>
);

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

// ---------------------------------------------------------------------------
// Main Component
// ---------------------------------------------------------------------------

const Compliance: React.FC = () => {
    const { showToast } = useToast();

    // --- Live compliance report (inventory / algorithms / expiry / history) ---
    const [report, setReport] = useState<ComplianceReport | null>(null);
    const [reportLoading, setReportLoading] = useState(true);
    const [reportError, setReportError] = useState<NoticeInput | null>(null);

    // --- Live vulnerability findings (interactive) ---
    const [vulnerabilities, setVulnerabilities] = useState<Vulnerability[]>([]);
    const [vulnSummary, setVulnSummary] = useState<VulnerabilitySummary>({ critical: 0, warning: 0, info: 0, resolved: 0 });
    const [vulnLoading, setVulnLoading] = useState(true);
    const [vulnError, setVulnError] = useState<NoticeInput | null>(null);
    const [severityFilter, setSeverityFilter] = useState<string>('all');
    const [typeFilter, setTypeFilter] = useState<string>('all');
    const [showResolved, setShowResolved] = useState(false);
    const [resolvingIds, setResolvingIds] = useState<Set<string>>(new Set());

    const [exporting, setExporting] = useState(false);

    // The page follows the console's scope, as Certificate Inventory and Post-Quantum Readiness do.
    const { caId: scopeCaId, spaceId: scopeSpaceId, caQuery } = useScope();

    // The report and the CSV are asked for the same way. The dates bound only the report's
    // history, which neither the page nor the CSV shows; the API requires them.
    const reportBody = useCallback(() => {
        const to = new Date();
        const from = new Date();
        from.setDate(from.getDate() - 30);
        const body: Record<string, string> = { fromDate: toISODate(from), toDate: toISODate(to) };
        if (scopeCaId) body.caId = scopeCaId;
        else if (scopeSpaceId) body.spaceId = scopeSpaceId;
        return body;
    }, [scopeCaId, scopeSpaceId]);

    // Each load keeps its answer only while it is the latest, so a slow one for a scope left behind cannot replace the view.
    const reportSeq = useRef(0);
    const vulnSeq = useRef(0);

    const loadReport = useCallback(async () => {
        const seq = ++reportSeq.current;
        setReportLoading(true);
        setReportError(null);
        try {
            const data = await apiPost<ComplianceReport>('/api/v1/admin/compliance/report', reportBody());
            if (seq === reportSeq.current) setReport(data);
        } catch (e: any) {
            if (seq !== reportSeq.current) return;
            setReport(null);
            setReportError(errorNotice(e, 'Failed to load compliance data'));
        } finally {
            if (seq === reportSeq.current) setReportLoading(false);
        }
    }, [reportBody]);

    const loadVulnerabilities = useCallback(async () => {
        const seq = ++vulnSeq.current;
        setVulnLoading(true);
        setVulnError(null);
        try {
            const [vulnsResp, sum] = await Promise.all([
                apiGet<{ items?: Vulnerability[] } | Vulnerability[]>(`/api/v1/admin/compliance?includeResolved=true${caQuery(true)}`),
                apiGet<VulnerabilitySummary>(`/api/v1/admin/compliance/summary${caQuery()}`),
            ]);
            if (seq !== vulnSeq.current) return;
            const items = Array.isArray(vulnsResp) ? vulnsResp : (vulnsResp?.items ?? []);
            setVulnerabilities(items);
            setVulnSummary(sum);
        } catch (e: any) {
            if (seq === vulnSeq.current) setVulnError(errorNotice(e, 'Failed to load findings'));
        } finally {
            if (seq === vulnSeq.current) setVulnLoading(false);
        }
    }, [caQuery]);

    useEffect(() => {
        loadReport();
        loadVulnerabilities();
    }, [loadReport, loadVulnerabilities]);

    const handleResolve = async (id: string) => {
        setResolvingIds(prev => new Set(prev).add(id));
        try {
            await apiPost(`/api/v1/admin/compliance/${id}/resolve`);
            await loadVulnerabilities();
        } catch (e: any) {
            showToast('error', e.message || 'Failed to resolve finding');
        } finally {
            setResolvingIds(prev => {
                const next = new Set(prev);
                next.delete(id);
                return next;
            });
        }
    };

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

    // Derived vulnerability view
    const uniqueTypes = Array.from(new Set(vulnerabilities.map(v => v.type))).sort();
    const filteredVulns = vulnerabilities.filter(v => {
        if (!showResolved && v.resolved) return false;
        if (severityFilter !== 'all' && v.severity !== severityFilter) return false;
        if (typeFilter !== 'all' && v.type !== typeFilter) return false;
        return true;
    });

    // Algorithm distribution chart data
    const algoEntries = report?.algorithmDistribution ?? [];
    const algoMax = algoEntries.length > 0 ? Math.max(...algoEntries.map(e => e.count)) : 0;
    const algoTotal = algoEntries.reduce((s, e) => s + e.count, 0);

    // Expiry forecast entries
    const forecastEntries = report ? [
        { label: '30 days', count: report.expiryForecast.within30Days },
        { label: '60 days', count: report.expiryForecast.within60Days },
        { label: '90 days', count: report.expiryForecast.within90Days },
        { label: '180 days', count: report.expiryForecast.within180Days },
        { label: '365 days', count: report.expiryForecast.within365Days },
    ] : [];
    const forecastMax = forecastEntries.length > 0 ? Math.max(...forecastEntries.map(e => e.count), 1) : 1;

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <div className="flex items-start justify-between gap-4 flex-wrap">
                <div>
                    <h1 className="text-xl font-semibold text-ink">Compliance</h1>
                    <p className="text-sm text-ink-muted mt-1">
                        The certificates in scope as they are now: counts, key algorithms, expiry and the findings of the compliance scan.
                        The CSV export lists every certificate in scope, one row each.
                    </p>
                </div>
                <button onClick={handleExportCsv} disabled={exporting} className={actionButton}>
                    {exporting ? 'Exporting...' : 'Export Report (CSV)'}
                </button>
            </div>

            {/* Report load error */}
            {reportError && (
                <InlineNotice notice={reportError} />
            )}

            {/* Inventory Summary */}
            <div>
                <h2 className="text-sm font-semibold text-ink mb-3 uppercase tracking-wide">Inventory Summary</h2>
                {reportLoading ? (
                    <div className="text-ink-muted text-sm">Loading inventory...</div>
                ) : (
                    <>
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                            <StatCard label="Total" value={report?.inventory.total ?? 0} color="text-ink" />
                            <StatCard label="Active" value={report?.inventory.active ?? 0} color="text-ink" />
                            <StatCard label="Expired" value={report?.inventory.expired ?? 0} color="text-ink" />
                            <StatCard label="Revoked" value={report?.inventory.revoked ?? 0} color="text-ink" />
                        </div>
                        {report && (
                            <p className="text-xs text-ink-muted mt-2">End-entity certificates. {caCertificatesSentence(report.caCertificates)}</p>
                        )}
                    </>
                )}
            </div>

            {/* Algorithm Distribution */}
            <Section title="Algorithm Distribution">
                {reportLoading ? (
                    <span className="text-sm text-ink-muted">Loading...</span>
                ) : algoEntries.length === 0 ? (
                    <span className="text-sm text-ink-muted">No data</span>
                ) : (
                    <div className="space-y-1">
                        {algoEntries.map((entry) => {
                            const pct = algoMax > 0 ? (entry.count / algoMax) * 100 : 0;
                            const pctOfTotal = algoTotal > 0 ? ((entry.count / algoTotal) * 100).toFixed(1) : '0.0';
                            const label = complianceAlgorithmLabel(entry);
                            return (
                                <div key={label} className="flex items-center gap-3 py-1">
                                    <span className="text-xs text-ink w-36 truncate text-right">{label}</span>
                                    <div className="flex-1 h-5 bg-sunken rounded overflow-hidden">
                                        <div className={`h-full ${DISTRIBUTION_BAR} rounded`} style={{ width: `${pct}%` }} />
                                    </div>
                                    <span className="text-xs text-ink-muted w-20 text-right tabular-nums">
                                        {entry.count} ({pctOfTotal}%)
                                    </span>
                                </div>
                            );
                        })}
                    </div>
                )}
            </Section>

            {/* Expiry Forecast */}
            <Section title="Expiry Forecast">
                {reportLoading ? (
                    <span className="text-sm text-ink-muted">Loading...</span>
                ) : (
                    <div className="space-y-1">
                        {/* Cumulative buckets: a certificate expiring in 20 days is counted in every row. The
                            inventory page uses exclusive bands (0–30, 31–60, 61–90), so the two pages word
                            their labels differently on purpose. */}
                        <p className="text-[11px] text-ink-muted mb-1">Each row is cumulative: "within 90 days" includes everything already counted within 30 and 60 days.</p>
                        {forecastEntries.map(item => {
                            const pct = forecastMax > 0 ? (item.count / forecastMax) * 100 : 0;
                            return (
                                <div key={item.label} className="flex items-center gap-3 py-1">
                                    <span className="text-xs text-ink w-28 text-right">Within {item.label}</span>
                                    <div className="flex-1 h-5 bg-sunken rounded overflow-hidden">
                                        <div className={`h-full ${DISTRIBUTION_BAR} rounded`} style={{ width: `${pct}%` }} />
                                    </div>
                                    <span className="text-xs text-ink-muted w-10 text-right tabular-nums">{item.count}</span>
                                </div>
                            );
                        })}
                    </div>
                )}
            </Section>

            {/* Compliance findings — live interactive */}
            <div className="space-y-3">
                <h2 className="text-sm font-semibold text-ink uppercase tracking-wide">Findings</h2>

                {vulnError && (
                    <InlineNotice notice={vulnError} />
                )}

                {/* Summary cards */}
                <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
                    <StatCard label="Critical" value={vulnSummary.critical} color={vulnSummary.critical > 0 ? 'text-crit' : 'text-ink'} />
                    <StatCard label="Warning" value={vulnSummary.warning} color={vulnSummary.warning > 0 ? 'text-warn' : 'text-ink'} />
                    <StatCard label="Info" value={vulnSummary.info} color="text-ink" />
                    <StatCard label="Resolved" value={vulnSummary.resolved} color="text-ink" />
                </div>

                {/* Filters */}
                <div className="flex flex-wrap gap-4 items-center">
                    <select
                        value={severityFilter}
                        onChange={(e) => setSeverityFilter(e.target.value)}
                        className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                    >
                        <option value="all">All Severities</option>
                        <option value="Critical">Critical</option>
                        <option value="Warning">Warning</option>
                        <option value="Info">Info</option>
                    </select>

                    <select
                        value={typeFilter}
                        onChange={(e) => setTypeFilter(e.target.value)}
                        className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                    >
                        <option value="all">All Types</option>
                        {uniqueTypes.map(t => (
                            <option key={t} value={t}>{t}</option>
                        ))}
                    </select>

                    <label className="flex items-center gap-2 text-sm text-ink cursor-pointer">
                        <input
                            type="checkbox"
                            checked={showResolved}
                            onChange={(e) => setShowResolved(e.target.checked)}
                            className="rounded bg-raised border-line-strong text-accent-ink focus:ring-accent focus:ring-offset-0"
                        />
                        Show resolved
                    </label>
                </div>

                {/* Findings table */}
                <div className="bg-raised border border-line rounded-lg overflow-hidden">
                    <div className="px-4 py-2.5 border-b border-line flex items-center justify-between">
                        <h3 className="text-sm font-semibold text-ink">Findings</h3>
                        <span className="text-xs text-ink-muted">{filteredVulns.length} {filteredVulns.length === 1 ? 'finding' : 'findings'}</span>
                    </div>

                    <div className="overflow-auto max-h-[28rem]">
                        <DataTable<any>
                            tableId="compliance-findings"
                            rows={filteredVulns}
                            rowKey={(v) => v.id}
                            loading={vulnLoading}
                            empty="No findings"
                            sort={{ key: 'detected', dir: 'desc' }}
                            renderExpanded={(v) => (
                                <div className="space-y-2">
                                    <div>
                                        <span className="text-xs font-semibold text-ink-muted">Full Description</span>
                                        <p className="text-sm text-ink mt-1">{v.description}</p>
                                    </div>
                                    <div className="flex gap-6 flex-wrap">
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Type</span>
                                            <p className="text-sm text-ink mt-1">{v.type}</p>
                                        </div>
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Severity</span>
                                            <p className="text-sm text-ink mt-1">{v.severity}</p>
                                        </div>
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Detected</span>
                                            <p className="text-sm text-ink mt-1">{formatDateTime(v.detectedAt)}</p>
                                        </div>
                                        {v.resolvedAt && (
                                            <div>
                                                <span className="text-xs font-semibold text-ink-muted">Resolved</span>
                                                <p className="text-sm text-ok mt-1">{formatDateTime(v.resolvedAt)}</p>
                                            </div>
                                        )}
                                    </div>
                                    {v.certificateId && (
                                        <div>
                                            <span className="text-xs font-semibold text-ink-muted">Certificate</span>
                                            <p className="text-sm mt-1">
                                                <a href={`/admin/certificates?search=${encodeURIComponent(v.certificateSerial || v.certificateId)}`} className="text-accent-ink hover:underline underline font-mono">
                                                    {displaySerial(v.certificateSerial) || v.certificateId}
                                                </a>
                                            </p>
                                        </div>
                                    )}
                                </div>
                            )}
                            columns={[
                                { key: 'severity', header: 'Severity', defaultWidth: 110, truncate: false, sortable: true, exportValue: (v) => v.severity, render: (v) => <span className={`inline-block px-1.5 py-0.5 rounded text-[10px] font-semibold ${severityColor(v.severity)}`}>{v.severity}</span> },
                                { key: 'type', header: 'Type', defaultWidth: 160, sortable: true, exportValue: (v) => v.type, render: (v) => <span className={`text-ink whitespace-nowrap ${v.resolved ? 'opacity-60' : ''}`}>{v.type}</span> },
                                { key: 'description', header: 'Description', defaultWidth: 300, minWidth: 200, exportValue: (v) => v.description, render: (v) => <span className={`text-ink-muted truncate ${v.resolved ? 'opacity-60' : ''}`} title={v.description}>{truncate(v.description, 80)}</span> },
                                { key: 'certificate', header: 'Certificate', defaultWidth: 280, exportValue: (v) => displaySerial(v.certificateSerial), render: (v) => <span className="data-mono text-ink-muted truncate" title={displaySerial(v.certificateSerial)}>{displaySerial(v.certificateSerial) || '—'}</span> },
                                { key: 'detected', header: 'Detected', defaultWidth: 180, sortable: true, sortValue: (v) => v.detectedAt ? new Date(v.detectedAt) : null, exportValue: (v) => formatDateTime(v.detectedAt), render: (v) => <span className="text-ink-muted whitespace-nowrap">{formatDateTime(v.detectedAt)}</span> },
                                { key: 'actions', header: '', defaultWidth: 110, align: 'right', truncate: false, hideable: false, exportValue: (v) => (v.resolved ? 'Resolved' : ''), render: (v) => v.resolved
                                    ? <span className="text-[10px] text-ok">✓ Resolved</span>
                                    : <button onClick={() => handleResolve(v.id)} disabled={resolvingIds.has(v.id)} className={actionButton}>{resolvingIds.has(v.id) ? 'Resolving…' : 'Resolve'}</button> },
                            ] as DataTableColumn<any>[]}
                        />
                    </div>
                </div>
            </div>

            {/* Recent issuance and revocation are on Certificate Inventory; the page showed the same here. */}
            <p className="text-sm text-ink-muted">
                Recently issued and revoked certificates are listed on <Link to="/intel/inventory" className="text-accent-ink hover:underline underline">Certificate Inventory</Link>.
            </p>
        </div>
    );
};

export default Compliance;
