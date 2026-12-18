import React, { useState, useEffect, useMemo } from 'react';
import { displaySerial } from '@shared/serial';
import type { NoticeInput } from '@shared/notifications/notice';
import type { CertificateInventoryByCaModel, CertificateInventoryItemModel, CertificateInventorySummaryModel } from '@shared/generated';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { Link } from 'react-router-dom';
import { apiGet } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { browserTimeZone, retryWithoutTimeZone, timeZoneFallbackNotice } from './localDays';
import { dnDisplayName, listDate } from './listDisplay';
import { DISTRIBUTION_BAR, notGradedSentence } from './certReports';
import { INVENTORY_SUMMARY_PATH, caPagePath, caRowName, inventorySummaryParams, inventoryTiles, keyCharts, timelineRows } from './inventorySummary';

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

/** Color-coded stat card; with `to` it deep-links to the certificate list filtered to the same set. */
const StatCard: React.FC<{
    label: string;
    value: number;
    color: string;
    sub?: string;
    to?: string;
}> = ({ label, value, color, sub, to }) => {
    const body = (<>
        <span className="text-xs font-semibold text-ink-muted uppercase tracking-wide">{label}</span>
        <span className={`text-2xl font-bold mt-1 ${color}`}>{value}</span>
        {sub && <span className="text-[10px] text-ink-muted mt-0.5">{sub}</span>}
    </>);
    const frame = 'bg-raised border border-line rounded-lg p-4 flex flex-col';
    if (!to) return <div className={frame}>{body}</div>;
    return (
        <Link to={to} title="Open these certificates in the list" className={`${frame} hover:border-accent hover:bg-hover transition-colors`}>
            {body}
        </Link>
    );
};

/** Horizontal bar used in charts */
const HBar: React.FC<{
    label: string;
    count: number;
    max: number;
    total: number;
}> = ({ label, count, max, total }) => {
    const pct = max > 0 ? (count / max) * 100 : 0;
    const pctOfTotal = total > 0 ? ((count / total) * 100).toFixed(1) : '0.0';
    return (
        <div className="flex items-center gap-3 py-1">
            <span className="text-xs text-ink w-28 truncate text-right">{label}</span>
            <div className="flex-1 h-5 bg-sunken rounded overflow-hidden relative">
                <div className={`h-full ${DISTRIBUTION_BAR} rounded`} style={{ width: `${pct}%` }} />
            </div>
            <span className="text-xs text-ink-muted w-20 text-right tabular-nums">
                {count} ({pctOfTotal}%)
            </span>
        </div>
    );
};

/** Section wrapper */
const Section: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => (
    <div className="bg-raised border border-line rounded-lg overflow-hidden">
        <div className="px-4 py-3 border-b border-line">
            <h3 className="text-sm font-semibold text-ink">{title}</h3>
        </div>
        <div className="p-4">{children}</div>
    </div>
);

// ---------------------------------------------------------------------------
// Main Component
// ---------------------------------------------------------------------------

interface HealthSummary {
    /** Graded certificates; a revoked one is not graded. */
    total: number;
    notGraded?: number;
    averageScore: number;
    // Grade keys arrive camelCased ("a".."f").
    distribution: Record<string, number>;
}

const gradeColors: Record<string, string> = {
    A: 'bg-ok text-on-accent',
    B: 'bg-ok/40 text-ink',
    C: 'bg-warn/40 text-ink',
    D: 'bg-warn text-on-accent',
    F: 'bg-crit text-on-accent',
};

const gradeLabelColors: Record<string, string> = {
    A: 'text-ok',
    B: 'text-ok',
    C: 'text-warn',
    D: 'text-warn',
    F: 'text-crit',
};

const CertInventory: React.FC = () => {
    const [summary, setSummary] = useState<CertificateInventorySummaryModel | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    // Every part of the page follows the console's scope (a CA, a space or everything).
    const { caId, spaceId, caQuery } = useScope();
    const [healthSummary, setHealthSummary] = useState<HealthSummary | null>(null);
    const [healthLoading, setHealthLoading] = useState(true);
    // The server counts the expiring bands and the timeline in the reader's whole local days and months.
    const timeZone = useMemo(() => browserTimeZone(), []);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        setSummary(null);
        retryWithoutTimeZone(inventorySummaryParams({ caId, spaceId }, timeZone),
            (p) => apiGet<CertificateInventorySummaryModel>(`${INVENTORY_SUMMARY_PATH}?${p.toString()}`))
            .then((data) => { if (!cancelled) setSummary(data); })
            .catch((e) => { if (!cancelled) setError(errorNotice(e, 'Failed to load certificate data')); })
            .finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [caId, spaceId, timeZone]);

    // Fetch health scores summary
    useEffect(() => {
        let cancelled = false;
        setHealthLoading(true);
        setHealthSummary(null);
        apiGet<HealthSummary>(`/api/v1/admin/certificates/health/summary${caQuery()}`)
            .then((data) => {
                if (!cancelled) setHealthSummary(data);
            })
            .catch(() => {
                // Health scores are optional; silently ignore errors
            })
            .finally(() => {
                if (!cancelled) setHealthLoading(false);
            });
        return () => { cancelled = true; };
    }, [caQuery]);

    const tiles = useMemo(() => (summary ? inventoryTiles(summary) : []), [summary]);
    const keys = useMemo(() => keyCharts(summary?.keys ?? []), [summary]);
    const algoDist = keys.algorithms;
    const keySizeDist = keys.keySizes;
    const expiryTimeline = useMemo(() => timelineRows(summary?.expiryTimeline ?? []), [summary]);

    // Max for bar charts
    const algoMax = algoDist.length > 0 ? algoDist[0][1] : 0;
    const keySizeMax = keySizeDist.length > 0 ? keySizeDist[0][1] : 0;
    const expiryMax = Math.max(...expiryTimeline.map(m => m.count), 1);

    // ----- Render -----
    if (loading) {
        return (
            <div className="p-6">
                <h1 className="text-xl font-semibold text-ink mb-4">Certificate Inventory</h1>
                <div className="text-ink-muted">Loading certificate data...</div>
            </div>
        );
    }

    if (error || !summary) {
        return (
            <div className="p-6">
                <h1 className="text-xl font-semibold text-ink mb-4">Certificate Inventory</h1>
                {error && <InlineNotice notice={error} />}
            </div>
        );
    }

    const zoneNotice = timeZoneFallbackNotice('This page', timeZone, summary.timeZone);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <div className="flex items-center justify-between">
                <h1 className="text-xl font-semibold text-ink">Certificate Inventory</h1>
            </div>
            {zoneNotice && <InlineNotice notice={{ severity: 'info', detail: zoneNotice }} />}

            {/* 1. Summary Stats Bar. The expiry bands are exclusive (a certificate lands in exactly
                one), unlike the cumulative "within N days" rows on Compliance, so the labels say so. */}
            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 lg:grid-cols-7 gap-3">
                {tiles.map((t) => (
                    <StatCard key={t.label} label={t.label} value={t.value} sub={t.sub} color={t.warn ? 'text-warn' : 'text-ink'} to={t.to} />
                ))}
            </div>

            {/* 2. Expiry Timeline, right under the counts */}
            <Section title="Expiry Timeline (Active Certificates, Next 12 Months)">
                {expiryTimeline.every(m => m.count === 0) ? (
                    <span className="text-sm text-ink-muted">No active certificates expire in the next 12 months</span>
                ) : (
                    <div className="space-y-1">
                        {expiryTimeline.map(m => {
                            let barColor = DISTRIBUTION_BAR;
                            if (m.current) barColor = 'bg-crit';
                            else if (m.next) barColor = 'bg-warn';
                            return (
                                <div key={m.period} className="flex items-center gap-3 py-1">
                                    <span className={`text-xs w-28 text-right truncate ${m.current ? 'text-crit font-semibold' : m.next ? 'text-warn font-semibold' : 'text-ink'}`}>
                                        {m.label}
                                    </span>
                                    <div className="flex-1 h-5 bg-sunken rounded overflow-hidden">
                                        <div
                                            className={`h-full ${barColor} rounded`}
                                            style={{ width: `${expiryMax > 0 ? (m.count / expiryMax) * 100 : 0}%` }}
                                        />
                                    </div>
                                    <span className="text-xs text-ink-muted w-10 text-right tabular-nums">{m.count}</span>
                                </div>
                            );
                        })}
                        <p className="text-[10px] text-ink-muted pt-1">The current month counts from today: certificates that already expired are not in it.</p>
                    </div>
                )}
            </Section>

            {/* Health Scores, in the same scope */}
            {!healthLoading && healthSummary && (
                <Section title="Health Scores">
                    <div className="flex items-center gap-6">
                        <div className="flex flex-col items-center">
                            <span className="text-xs text-ink-muted mb-1">Average Score</span>
                            <span className={`text-3xl font-bold ${
                                healthSummary.total === 0 ? 'text-ink-muted' :
                                healthSummary.averageScore >= 90 ? 'text-ok' :
                                healthSummary.averageScore >= 80 ? 'text-accent-ink' :
                                healthSummary.averageScore >= 70 ? 'text-warn' :
                                healthSummary.averageScore >= 60 ? 'text-warn' :
                                'text-crit'
                            }`}>
                                {healthSummary.total === 0 ? '-' : healthSummary.averageScore.toFixed(1)}
                            </span>
                        </div>
                        <div className="flex-1">
                            <span className="text-xs text-ink-muted mb-2 block">Grade Distribution</span>
                            {(() => {
                                const grades = ['A', 'B', 'C', 'D', 'F'];
                                const raw = healthSummary.distribution || {};
                                const dist: Record<string, number> = Object.fromEntries(grades.map(g => [g, raw[g.toLowerCase()] ?? raw[g] ?? 0]));
                                const total = grades.reduce((s, g) => s + (dist[g] || 0), 0);
                                if (total === 0) return <span className="text-sm text-ink-muted">No data</span>;
                                return (
                                    <div>
                                        <div className="flex h-6 rounded overflow-hidden">
                                            {grades.map(g => {
                                                const count = dist[g] || 0;
                                                if (count === 0) return null;
                                                const pct = (count / total) * 100;
                                                return (
                                                    <div
                                                        key={g}
                                                        className={`${gradeColors[g]} flex items-center justify-center text-[10px] font-bold`}
                                                        style={{ width: `${pct}%` }}
                                                        title={`${g}: ${count} (${pct.toFixed(1)}%)`}
                                                    >
                                                        {pct >= 8 ? g : ''}
                                                    </div>
                                                );
                                            })}
                                        </div>
                                        <div className="flex gap-4 mt-2">
                                            {grades.map(g => {
                                                const count = dist[g] || 0;
                                                if (count === 0) return null;
                                                return (
                                                    <span key={g} className="text-xs">
                                                        <span className={`font-semibold ${gradeLabelColors[g]}`}>{g}</span>
                                                        <span className="text-ink-muted ml-1">{count}</span>
                                                    </span>
                                                );
                                            })}
                                        </div>
                                    </div>
                                );
                            })()}
                        </div>
                    </div>
                    {notGradedSentence(healthSummary.notGraded) && (
                        <p className="text-xs text-ink-muted mt-3">{notGradedSentence(healthSummary.notGraded)}</p>
                    )}
                </Section>
            )}

            {/* The key size card is left out when no key has a size worth counting (ML-DSA, Ed25519 and composite keys are named by their parameter set). */}
            <div className={`grid grid-cols-1 ${keySizeDist.length > 0 ? 'lg:grid-cols-2' : ''} gap-6`}>
                {/* 3. Algorithm Distribution */}
                <Section title="Algorithm Distribution (Active Certificates)">
                    {algoDist.length === 0 ? (
                        <span className="text-sm text-ink-muted">No active certificates</span>
                    ) : (
                        <div className="space-y-1">
                            {algoDist.map(([algo, count]) => (
                                <HBar key={algo} label={algo} count={count} max={algoMax} total={keys.total} />
                            ))}
                        </div>
                    )}
                </Section>

                {/* 4. Key Size Distribution */}
                {keySizeDist.length > 0 && (
                    <Section title="Key Size Distribution (Active Certificates)">
                        <div className="space-y-1">
                            {keySizeDist.map(([size, count]) => (
                                <HBar key={size} label={size} count={count} max={keySizeMax} total={keys.sizedTotal} />
                            ))}
                        </div>
                        <p className="text-[10px] text-ink-muted mt-2">
                            RSA, DSA and ECDSA keys only. Other algorithms are named by their parameter set, under Algorithm Distribution.
                        </p>
                    </Section>
                )}
            </div>

            {/* 5. Per-CA Breakdown. A CA's name opens its page; the console's Scope menu narrows the page. */}
            <Section title="Per-CA Breakdown">
                {summary.byCa.length === 0 ? (
                    <span className="text-sm text-ink-muted">No CA data</span>
                ) : (
                    <div className="overflow-x-auto">
                        <DataTable<CertificateInventoryByCaModel>
                            tableId="inventory-by-ca"
                            rows={summary.byCa}
                            rowKey={(r) => r.caId ?? 'none'}
                            empty="No certificates"
                            sort={{ key: 'total', dir: 'desc' }}
                            columns={[
                                { key: 'ca', header: 'CA Name', defaultWidth: 360, minWidth: 200, sortable: true, sortValue: (r) => caRowName(r), exportValue: (r) => caRowName(r), render: (r) => { const to = caPagePath(r); return to ? <Link to={to} className="text-accent-ink truncate hover:underline" title={`Open ${caRowName(r)}`}>{caRowName(r)}</Link> : <span className="text-ink-muted truncate">{caRowName(r)}</span>; } },
                                { key: 'total', header: 'Total', defaultWidth: 90, align: 'right', sortable: true, sortValue: (r) => r.total, exportValue: (r) => r.total, render: (r) => <span className="text-ink tabular-nums">{r.total}</span> },
                                { key: 'active', header: 'Active', defaultWidth: 90, align: 'right', sortable: true, sortValue: (r) => r.active, exportValue: (r) => r.active, render: (r) => <span className="text-ink tabular-nums">{r.active}</span> },
                                { key: 'expiring', header: 'In Expiry Warning', defaultWidth: 190, align: 'right', sortable: true, sortValue: (r) => r.inExpiryWarning, exportValue: (r) => r.inExpiryWarning, render: (r) => <span className={`tabular-nums ${r.inExpiryWarning > 0 ? 'text-warn' : 'text-ink-muted'}`}>{r.inExpiryWarning}</span> },
                                { key: 'revoked', header: 'Revoked', defaultWidth: 100, align: 'right', sortable: true, sortValue: (r) => r.revoked, exportValue: (r) => r.revoked, render: (r) => <span className="tabular-nums text-ink">{r.revoked}</span> },
                            ] as DataTableColumn<CertificateInventoryByCaModel>[]}
                        />
                    </div>
                )}
            </Section>

            {/* One table to a row, as on the certificates page: side by side each had half the width,
                which left the subject no room. Names show as common names, the whole DN on hover. */}
            <div className="grid grid-cols-1 gap-6">
                {/* 6. Recently Issued */}
                <Section title="Recently Issued">
                    {summary.recentlyIssued.length === 0 ? (
                        <span className="text-sm text-ink-muted">No certificates</span>
                    ) : (
                        <div className="overflow-x-auto">
                            <DataTable<CertificateInventoryItemModel>
                                tableId="inventory-recently-issued"
                                rows={summary.recentlyIssued}
                                rowKey={(c) => c.serialNumber}
                                empty="Nothing issued recently"
                                detailPath={(c) => `/certificates/${c.serialNumber}`}
                                columns={[
                                    { key: 'subject', header: 'Subject', defaultWidth: 280, minWidth: 160, sortable: true, sortValue: (c) => dnDisplayName(c.subjectDN), exportValue: (c) => c.subjectDN, render: (c) => <span className="text-ink truncate" title={c.subjectDN || undefined}>{dnDisplayName(c.subjectDN)}</span> },
                                    { key: 'serial', header: 'Serial', defaultWidth: 280, exportValue: (c) => displaySerial(c.serialNumber), render: (c) => <span className="data-mono text-ink-muted truncate" title={displaySerial(c.serialNumber)}>{displaySerial(c.serialNumber)}</span> },
                                    { key: 'issuer', header: 'Issuer', defaultWidth: 240, sortable: true, sortValue: (c) => dnDisplayName(c.issuer), exportValue: (c) => c.issuer, render: (c) => <span className="text-ink-muted truncate" title={c.issuer || undefined}>{dnDisplayName(c.issuer) || '-'}</span> },
                                    { key: 'issued', header: 'Issued', defaultWidth: 190, align: 'right', sortable: true, sortValue: (c) => new Date(c.notBefore), exportValue: (c) => listDate(c.notBefore), render: (c) => <span className="text-ink-muted whitespace-nowrap">{listDate(c.notBefore)}</span> },
                                ] as DataTableColumn<CertificateInventoryItemModel>[]}
                            />
                        </div>
                    )}
                </Section>

                {/* 7. Recently Revoked */}
                <Section title="Recently Revoked">
                    {summary.recentlyRevoked.length === 0 ? (
                        <span className="text-sm text-ink-muted">No revoked certificates</span>
                    ) : (
                        <div className="overflow-x-auto">
                            <DataTable<CertificateInventoryItemModel>
                                tableId="inventory-recently-revoked"
                                rows={summary.recentlyRevoked}
                                rowKey={(c) => c.serialNumber}
                                empty="Nothing revoked recently"
                                detailPath={(c) => `/certificates/${c.serialNumber}`}
                                columns={[
                                    { key: 'subject', header: 'Subject', defaultWidth: 280, minWidth: 160, sortable: true, sortValue: (c) => dnDisplayName(c.subjectDN), exportValue: (c) => c.subjectDN, render: (c) => <span className="text-ink truncate" title={c.subjectDN || undefined}>{dnDisplayName(c.subjectDN)}</span> },
                                    { key: 'serial', header: 'Serial', defaultWidth: 280, exportValue: (c) => displaySerial(c.serialNumber), render: (c) => <span className="data-mono text-ink-muted truncate" title={displaySerial(c.serialNumber)}>{displaySerial(c.serialNumber)}</span> },
                                    { key: 'reason', header: 'Reason', defaultWidth: 180, sortable: true, exportValue: (c) => c.revocationReason || 'Unspecified', render: (c) => <span className="text-ink-muted">{c.revocationReason || 'Unspecified'}</span> },
                                    { key: 'revoked', header: 'Revoked', defaultWidth: 190, align: 'right', sortable: true, sortValue: (c) => (c.revocationDate ? new Date(c.revocationDate) : null), exportValue: (c) => listDate(c.revocationDate), render: (c) => <span className="text-ink-muted whitespace-nowrap">{listDate(c.revocationDate)}</span> },
                                ] as DataTableColumn<CertificateInventoryItemModel>[]}
                            />
                        </div>
                    )}
                </Section>
            </div>
        </div>
    );
};

export default CertInventory;
