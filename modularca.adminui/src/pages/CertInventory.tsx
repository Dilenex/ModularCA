import React, { useState, useEffect, useMemo } from 'react';
import { displaySerial, shortSerial } from '@shared/serial';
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
import { DISTRIBUTION_BAR, HEALTH_SCORE_HINT, HEALTH_SCORE_RULES_HREF, notGradedSentence } from './certReports';
import { gateOfPath } from '../linkGates';
import { EXPIRY_CALENDAR_PATH, INVENTORY_SUMMARY_PATH, caPagePath, caRowName, inventorySummaryParams, inventoryTiles, keyCharts, type InventoryTile } from './inventorySummary';

/** The width the counts, the notices and the charts stop at on a wide screen, packed left. */
const BLOCK_WIDTH = 'max-w-5xl';

// ---------------------------------------------------------------------------
// Sub-components
// ---------------------------------------------------------------------------

const tileFrame = 'bg-raised border border-line rounded-lg px-4 py-3 flex flex-col min-w-[8rem]';

/**
 * A count in the compact shape of Post-Quantum Readiness: the label, then the number. With `to`
 * it deep-links to the certificate list filtered to the same set. A tile of several counts shows
 * them side by side, each linking to its own list, and may carry a link of its own in its small print.
 */
const StatCard: React.FC<{ tile: InventoryTile; extra?: React.ReactNode }> = ({ tile, extra }) => {
    const label = <span className="text-xs font-semibold text-ink-muted uppercase tracking-wide">{tile.label}</span>;
    const sub = (tile.sub || extra) && (
        <span className="text-[10px] text-ink-muted mt-0.5">{tile.sub}{tile.sub && extra ? ' · ' : ''}{extra}</span>
    );
    if (tile.parts) {
        return (
            <div className={tileFrame}>
                {label}
                <span className="mt-1 flex flex-wrap items-baseline gap-x-3">
                    {tile.parts.map((p) => (
                        <Link key={p.label} to={p.to} title="Open these certificates in the list" className="whitespace-nowrap rounded hover:bg-hover transition-colors">
                            <span className={`text-2xl font-bold ${p.warn ? 'text-warn' : 'text-ink'}`}>{p.value}</span>
                            <span className="text-xs text-ink-muted ml-1">{p.label}</span>
                        </Link>
                    ))}
                </span>
                {sub}
            </div>
        );
    }
    const body = (<>
        {label}
        <span className="text-2xl font-bold mt-1 text-ink">{tile.value}</span>
        {sub}
    </>);
    if (!tile.to) return <div className={tileFrame}>{body}</div>;
    return (
        <Link to={tile.to} title="Open these certificates in the list" className={`${tileFrame} hover:border-accent hover:bg-hover transition-colors`}>
            {body}
        </Link>
    );
};

/** Horizontal bar used in charts; the track stops at a readable length however wide the card is. */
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
            <span className="text-xs text-ink w-32 truncate text-right" title={label}>{label}</span>
            <div className="flex-1 max-w-sm h-5 bg-sunken rounded overflow-hidden relative">
                <div className={`h-full ${DISTRIBUTION_BAR} rounded`} style={{ width: `${pct}%` }} />
            </div>
            <span className="text-xs text-ink-muted w-20 text-right tabular-nums">
                {count} ({pctOfTotal}%)
            </span>
        </div>
    );
};

/** A titled card for a chart. Tables carry their own title in their header instead. */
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
    const { caId, spaceId, caQuery, allows } = useScope();
    const canOpenCa = allows(gateOfPath('/authorities/manage/'));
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

    // Max for bar charts
    const algoMax = algoDist.length > 0 ? algoDist[0][1] : 0;
    const keySizeMax = keySizeDist.length > 0 ? keySizeDist[0][1] : 0;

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
                {error && <div className={BLOCK_WIDTH}><InlineNotice notice={error} /></div>}
            </div>
        );
    }

    const zoneNotice = timeZoneFallbackNotice('This page', timeZone, summary.timeZone);

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <h1 className="text-xl font-semibold text-ink">Certificate Inventory</h1>
            {zoneNotice && <div className={BLOCK_WIDTH}><InlineNotice notice={{ severity: 'info', detail: zoneNotice }} /></div>}

            {/* The counts. The expiry bands are exclusive (a certificate lands in exactly one), unlike
                the cumulative "within N days" rows on Compliance; past 90 days is the Expiry Calendar's. */}
            <div className={`flex flex-wrap gap-3 ${BLOCK_WIDTH}`}>
                {tiles.map((t) => (
                    <StatCard key={t.key} tile={t}
                        extra={t.key === 'expiring' ? <Link to={EXPIRY_CALENDAR_PATH} className="text-accent-ink hover:underline">Expiry Calendar</Link> : undefined} />
                ))}
            </div>

            {/* Health Scores beside the key charts on a wide screen; the key size card is left out when
                no key has a size worth counting (ML-DSA, Ed25519 and composite keys are named by their parameter set). */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-6 items-start max-w-3xl xl:max-w-6xl">
                {!healthLoading && healthSummary && (
                    <Section title="Health Scores">
                        <div className="flex items-start gap-6">
                            <div className="flex flex-col items-center shrink-0">
                                <span className="text-xs text-ink-muted mb-1">Average Score</span>
                                <span className={`text-3xl font-bold ${
                                    healthSummary.total === 0 ? 'text-ink-muted' :
                                    healthSummary.averageScore >= 90 ? 'text-ok' :
                                    healthSummary.averageScore >= 80 ? 'text-accent-ink' :
                                    healthSummary.averageScore >= 60 ? 'text-warn' :
                                    'text-crit'
                                }`}>
                                    {healthSummary.total === 0 ? '-' : healthSummary.averageScore.toFixed(1)}
                                </span>
                            </div>
                            <div className="flex-1 min-w-0">
                                <span className="text-xs text-ink-muted mb-2 block">Grade Distribution</span>
                                {(() => {
                                    const grades = ['A', 'B', 'C', 'D', 'F'];
                                    const raw = healthSummary.distribution || {};
                                    const dist: Record<string, number> = Object.fromEntries(grades.map(g => [g, raw[g.toLowerCase()] ?? raw[g] ?? 0]));
                                    const total = grades.reduce((s, g) => s + (dist[g] || 0), 0);
                                    if (total === 0) return <span className="text-sm text-ink-muted">No data</span>;
                                    return (
                                        <div className="max-w-sm">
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
                                                            <span className={`font-semibold ${gradeLabelColors[g]}`}>{g}:</span>
                                                            <span className="text-ink-muted ml-1 tabular-nums">{count}</span>
                                                        </span>
                                                    );
                                                })}
                                            </div>
                                        </div>
                                    );
                                })()}
                            </div>
                        </div>
                        <p className="text-xs text-ink-muted mt-3">
                            {HEALTH_SCORE_HINT}{' '}
                            <a href={HEALTH_SCORE_RULES_HREF} target="_blank" rel="noopener" className="text-accent-ink hover:underline">The rules, in the Admin UI guide</a>
                        </p>
                        {notGradedSentence(healthSummary.notGraded) && (
                            <p className="text-xs text-ink-muted mt-1">{notGradedSentence(healthSummary.notGraded)}</p>
                        )}
                    </Section>
                )}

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

            {/* Per CA. A CA's name opens its page; the console's Scope menu narrows the page. */}
            <div className="max-w-3xl">
                <DataTable<CertificateInventoryByCaModel>
                    tableId="inventory-by-ca"
                    title="Per-CA Breakdown"
                    rows={summary.byCa}
                    rowKey={(r) => r.caId ?? 'none'}
                    empty="No certificates in this scope"
                    sort={{ key: 'total', dir: 'desc' }}
                    columns={[
                        { key: 'ca', header: 'CA Name', defaultWidth: 240, minWidth: 160, sortable: true, sortValue: (r) => caRowName(r), exportValue: (r) => caRowName(r), render: (r) => { const to = canOpenCa ? caPagePath(r) : null; return to ? <Link to={to} className="text-accent-ink truncate hover:underline" title={`Open ${caRowName(r)}`}>{caRowName(r)}</Link> : <span className="text-ink-muted truncate">{caRowName(r)}</span>; } },
                        { key: 'total', header: 'Total', defaultWidth: 90, grow: false, align: 'right', sortable: true, sortValue: (r) => r.total, exportValue: (r) => r.total, render: (r) => <span className="text-ink tabular-nums">{r.total}</span> },
                        { key: 'active', header: 'Active', defaultWidth: 90, grow: false, align: 'right', sortable: true, sortValue: (r) => r.active, exportValue: (r) => r.active, render: (r) => <span className="text-ink tabular-nums">{r.active}</span> },
                        { key: 'expiring', header: 'In Expiry Warning', defaultWidth: 180, grow: false, align: 'right', sortable: true, sortValue: (r) => r.inExpiryWarning, exportValue: (r) => r.inExpiryWarning, render: (r) => <span className={`tabular-nums ${r.inExpiryWarning > 0 ? 'text-warn' : 'text-ink-muted'}`}>{r.inExpiryWarning}</span> },
                        { key: 'revoked', header: 'Revoked', defaultWidth: 100, grow: false, align: 'right', sortable: true, sortValue: (r) => r.revoked, exportValue: (r) => r.revoked, render: (r) => <span className="tabular-nums text-ink">{r.revoked}</span> },
                    ] as DataTableColumn<CertificateInventoryByCaModel>[]}
                />
            </div>

            {/* Side by side only where both fit whole; otherwise one to a row, as on the certificates
                page. Names show as common names, the whole DN on hover. */}
            <div className="grid grid-cols-1 min-[1840px]:grid-cols-2 gap-6 items-start max-w-4xl min-[1840px]:max-w-none">
                <DataTable<CertificateInventoryItemModel>
                    tableId="inventory-recently-issued"
                    title="Recently Issued"
                    rows={summary.recentlyIssued}
                    rowKey={(c) => c.serialNumber}
                    empty="Nothing issued recently"
                    detailPath={(c) => `/certificates/${c.serialNumber}`}
                    columns={[
                        { key: 'subject', header: 'Subject', defaultWidth: 280, minWidth: 160, sortable: true, sortValue: (c) => dnDisplayName(c.subjectDN), exportValue: (c) => c.subjectDN, render: (c) => <span className="text-ink truncate" title={c.subjectDN || undefined}>{dnDisplayName(c.subjectDN)}</span> },
                        { key: 'serial', header: 'Serial', defaultWidth: 130, grow: false, exportValue: (c) => displaySerial(c.serialNumber), render: (c) => <span className="data-mono text-ink-muted truncate" title={displaySerial(c.serialNumber)}>{shortSerial(c.serialNumber)}</span> },
                        { key: 'issuer', header: 'Issuer', defaultWidth: 160, sortable: true, sortValue: (c) => dnDisplayName(c.issuer), exportValue: (c) => c.issuer, render: (c) => <span className="text-ink-muted truncate" title={c.issuer || undefined}>{dnDisplayName(c.issuer) || '-'}</span> },
                        { key: 'issued', header: 'Issued', dateTime: true, defaultWidth: 170, grow: false, sortable: true, sortValue: (c) => new Date(c.notBefore), exportValue: (c) => listDate(c.notBefore), render: (c) => <span className="text-ink-muted whitespace-nowrap">{listDate(c.notBefore)}</span> },
                    ] as DataTableColumn<CertificateInventoryItemModel>[]}
                />

                <DataTable<CertificateInventoryItemModel>
                    tableId="inventory-recently-revoked"
                    title="Recently Revoked"
                    rows={summary.recentlyRevoked}
                    rowKey={(c) => c.serialNumber}
                    empty="Nothing revoked recently"
                    detailPath={(c) => `/certificates/${c.serialNumber}`}
                    columns={[
                        { key: 'subject', header: 'Subject', defaultWidth: 280, minWidth: 160, sortable: true, sortValue: (c) => dnDisplayName(c.subjectDN), exportValue: (c) => c.subjectDN, render: (c) => <span className="text-ink truncate" title={c.subjectDN || undefined}>{dnDisplayName(c.subjectDN)}</span> },
                        { key: 'serial', header: 'Serial', defaultWidth: 130, grow: false, exportValue: (c) => displaySerial(c.serialNumber), render: (c) => <span className="data-mono text-ink-muted truncate" title={displaySerial(c.serialNumber)}>{shortSerial(c.serialNumber)}</span> },
                        { key: 'reason', header: 'Reason', defaultWidth: 160, sortable: true, exportValue: (c) => c.revocationReason || 'Unspecified', render: (c) => <span className="text-ink-muted truncate">{c.revocationReason || 'Unspecified'}</span> },
                        { key: 'revoked', header: 'Revoked', dateTime: true, defaultWidth: 170, grow: false, sortable: true, sortValue: (c) => (c.revocationDate ? new Date(c.revocationDate) : null), exportValue: (c) => listDate(c.revocationDate), render: (c) => <span className="text-ink-muted whitespace-nowrap">{listDate(c.revocationDate)}</span> },
                    ] as DataTableColumn<CertificateInventoryItemModel>[]}
                />
            </div>
        </div>
    );
};

export default CertInventory;
