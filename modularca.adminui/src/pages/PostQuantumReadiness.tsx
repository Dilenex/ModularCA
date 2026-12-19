import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { Chevron } from '@shared/components/Chevron';
import { FieldHint } from '@shared/components/forms';
import { apiGet } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { gateOfPath } from '../linkGates';
import { useScrollToHash } from '../hooks/useScrollToHash';
import { CardLayout } from '@shared/components/CardLayout';
import { tableAskWidth } from '@shared/tableTracks';
import { CounterGrid } from '../components/CounterGrid';
import { PQ_HEADER_BLOCKS, postQuantumCards } from './postQuantumLayout';
import {
    NO_VALUE, PQ_ANCHORS, TEXT, algorithmLabel, caLongLivedClassical, caTags, countedLine, dateHintLine, familyLabel, formatCount, formatLocalDay, instanceKeyAlgorithm,
    instanceKeyRows, instanceWide, keySignerRows, longLivedClassical, nextSteps, pageIntro, policyRuleLabels, policySentence, pqcOnlyBeforeModeText, pqcOnlyBreachNotices,
    pqcOnlyBreachRows, pqcOnlyBreachScanSentence, pqcOnlyConsoleCertificateText, pqcOnlyScopeName, pqcOnlyScopeState, pqcOnlyStoppedReason, pqcOnlyStoppedRows,
    protocolState, readinessQuery, referenceHeader, sealedSecretsSentence, sectionLines, storedKeyRows, summaryFigures, wholeDate,
    type CountRow, type FigurePart, type InstanceKeyRow, type KeySignerCounts, type NextStep, type PolicyRule, type PqcOnlyBreachRow, type PqcOnlyScope,
    type PqcOnlyStoppedRow, type ReadinessCa, type ReadinessProtocol, type ReadinessReport, type SshKeyType,
} from './postQuantumReadinessModel';

/** A section: its title and what it says, then its table, which carries no second title. */
const Section: React.FC<{ id?: string; title: string; says: string; children: React.ReactNode }> = ({ id, title, says, children }) => (
    <section id={id} className="space-y-2 scroll-mt-4">
        <div>
            <h2 className="text-sm font-semibold text-ink">{title}</h2>
            <p className="text-xs text-ink-muted mt-0.5">{says}</p>
        </div>
        {children}
    </section>
);

/** A section with nothing to report, in one line: "Stored Private Keys: none waiting to be re-encrypted." */
const OneLine: React.FC<{ id?: string; title: string; text: string; children?: React.ReactNode }> = ({ id, title, text, children }) => (
    <div id={id} className={`bg-raised border border-line rounded-lg px-4 py-3 flex flex-wrap items-baseline gap-x-2 gap-y-1 scroll-mt-4`}>
        <h3 className="text-sm font-semibold text-ink">{title}:</h3>
        <span className="text-sm text-ink-muted">{text}.</span>
        {children}
    </div>
);

const STEP_BADGE: Record<NextStep['tone'], { status: 'revoked' | 'held' | 'disabled'; label: string }> = {
    critical: { status: 'revoked', label: 'Critical' },
    warning: { status: 'held', label: 'To do' },
    unknown: { status: 'disabled', label: 'Not known' },
};

/**
 * The next steps at the top of the page: "Nothing left to move", or what to do and where. Its note
 * names Classical by Design, the page's last section, as a link that opens it and scrolls to it.
 */
const NextStepsCard: React.FC<{ report: ReadinessReport | null; failed: boolean; onShowProtocols: () => void }> = ({ report, failed, onShowProtocols }) => {
    const next = nextSteps(report, failed);
    const { allows } = useScope();
    const linkOrText = (to: string, text: string) => allows(gateOfPath(to))
        ? <Link key={to} to={to} className="text-accent-ink hover:underline">{text}</Link>
        : <span key={to} className="text-ink-muted">{text}</span>;
    return (
        <div id={PQ_ANCHORS.nextSteps} className={`bg-raised border border-line rounded-lg overflow-hidden scroll-mt-4`}>
            <div className={`px-4 py-3 ${next.steps.length > 0 ? 'border-b border-line' : ''}`}>
                <h2 className="text-lg font-bold text-ink">{next.headline}</h2>
                {next.done && (
                    <p className="text-xs text-ink-muted mt-1">
                        {TEXT.nextSteps.doneNote}{' '}
                        <button type="button" onClick={onShowProtocols} className="text-accent-ink hover:underline">{TEXT.protocols.title}</button>.
                    </p>
                )}
            </div>
            {next.steps.length > 0 && (
                <ul>
                    {next.steps.map((step) => (
                        <li key={step.key} className="flex items-baseline gap-2 px-4 py-2 border-b border-line last:border-b-0 text-xs flex-wrap">
                            <StatusBadge {...STEP_BADGE[step.tone]} />
                            <span className="text-ink">{step.text}.</span>
                            {step.links
                                ? step.links.map((l) => linkOrText(l.to, l.text))
                                : linkOrText(step.to, step.linkText)}
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
};

/** A figure; one of several counts names each count beside it, so the order of a title is not needed to read it. */
const StatCard: React.FC<{ label: string; value: string; parts?: FigurePart[]; sub: string; color: string }> = ({ label, value, parts, sub, color }) => (
    <div className="bg-raised border border-line rounded-lg p-4 flex flex-col">
        <span className="text-xs font-semibold text-ink-muted uppercase tracking-wide">{label}</span>
        {parts ? (
            <span className="mt-1 flex flex-wrap items-baseline gap-x-3">
                {parts.map((p) => (
                    <span key={p.label} className="whitespace-nowrap">
                        <span className={`text-2xl font-bold ${color}`}>{p.count}</span>
                        <span className="text-xs text-ink-muted ml-1">{p.label}</span>
                    </span>
                ))}
            </span>
        ) : (
            <span className={`text-2xl font-bold mt-1 ${color}`}>{value}</span>
        )}
        {sub && <span className="text-[10px] text-ink-muted mt-0.5">{sub}</span>}
    </div>
);

const count = (n: number | null, warn = false) => (
    <span className={`tabular-nums ${warn ? 'text-warn font-semibold' : 'text-ink'}`}>{formatCount(n)}</span>
);

/**
 * The columns of the certificate table: the key, what signed it, the family the pair counts as, and
 * the expiry buckets. No column grows: the frame is as wide as the columns, and the counts stay close.
 */
function certificateColumns(reference: string | null): DataTableColumn<KeySignerCounts>[] {
    const signedBy = (r: KeySignerCounts) => algorithmLabel(r.signedByAlgorithm, { postQuantumHalf: r.signedByPostQuantumHalf, classicalHalf: r.signedByClassicalHalf });
    const columns: DataTableColumn<KeySignerCounts>[] = [
        { key: 'algorithm', header: 'Key Algorithm', card: 'title', defaultWidth: 220, minWidth: 160, grow: false, sortable: true, exportValue: (r) => algorithmLabel(r.algorithm, r), render: (r) => <span className="text-ink truncate" title={familyLabel(r.family)}>{algorithmLabel(r.algorithm, r)}</span> },
        { key: 'signedBy', header: 'Signed With', defaultWidth: 200, grow: false, sortable: true, sortValue: (r) => signedBy(r), exportValue: (r) => signedBy(r), render: (r) => <span className="text-ink truncate" title={familyLabel(r.signedByFamily)}>{signedBy(r)}</span> },
        { key: 'family', header: 'Family', card: 'status', defaultWidth: 120, grow: false, truncate: false, sortable: true, exportValue: (r) => familyLabel(r.exposure), render: (r) => <Tag label={familyLabel(r.exposure)} /> },
        { key: 'total', header: 'Live', card: 'fact', defaultWidth: 80, grow: false, align: 'right', sortable: true, sortValue: (r) => r.total, exportValue: (r) => r.total, render: (r) => count(r.total) },
        { key: 'within1', header: 'Within 1 year', defaultWidth: 150, grow: false, align: 'right', sortable: true, sortValue: (r) => r.within1Year, exportValue: (r) => r.within1Year, render: (r) => count(r.within1Year) },
        { key: 'oneToThree', header: '1 to 3 years', defaultWidth: 130, grow: false, align: 'right', sortable: true, sortValue: (r) => r.oneToThreeYears, exportValue: (r) => r.oneToThreeYears, render: (r) => count(r.oneToThreeYears) },
        { key: 'beyond3', header: 'Beyond 3 years', card: 'fact', defaultWidth: 150, grow: false, align: 'right', sortable: true, sortValue: (r) => r.beyond3Years, exportValue: (r) => r.beyond3Years, render: (r) => count(r.beyond3Years, longLivedClassical({ family: r.exposure, beyond3Years: r.beyond3Years })) },
    ];
    if (reference)
        columns.push({ key: 'afterReference', header: reference, defaultWidth: 240, grow: false, align: 'right', sortable: true, sortValue: (r) => r.afterReferenceDate ?? 0, exportValue: (r) => r.afterReferenceDate, render: (r) => count(r.afterReferenceDate) });
    return columns;
}

const PostQuantumReadiness: React.FC = () => {
    const { caId, spaceId, caQuery, allows } = useScope();
    const canOpenCa = allows(gateOfPath('/authorities/manage/'));
    const [report, setReport] = useState<ReadinessReport | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [outlives, setOutlives] = useState('');
    const [protocolsOpen, setProtocolsOpen] = useState(false);
    const asked = wholeDate(outlives);
    useScrollToHash(report !== null);

    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        setError(null);
        apiGet<ReadinessReport>(`/api/v1/admin/post-quantum/readiness${readinessQuery(caQuery(), asked)}`)
            .then((data) => { if (!cancelled) setReport(data); })
            .catch((e) => { if (!cancelled) { setReport(null); setError(errorNotice(e, 'Failed to load the readiness report')); } })
            .finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [caQuery, asked]);

    // The verdict's link opens Classical by Design, then brings it into view once it has rendered open.
    const showProtocols = useCallback(() => {
        setProtocolsOpen(true);
        requestAnimationFrame(() => document.getElementById(PQ_ANCHORS.protocols)?.scrollIntoView({ behavior: 'smooth', block: 'start' }));
    }, []);

    const reference = report ? referenceHeader(report.certificates.referenceDate) : null;
    const threeYearsFrom = report?.certificates.threeYearsFrom ?? '';
    const lines = report ? sectionLines(report) : null;
    const wide = instanceWide(!!(caId || spaceId), report?.scope);

    // Every topic is one card of one width, the column's: the smallest step that holds the widest
    // table shown (each table's columns at their defaults), and Classical by Design's, which opens.
    const asks: number[] = [tableAskWidth([{ defaultWidth: 200 }, { defaultWidth: 220 }, { defaultWidth: 300 }, { defaultWidth: 240 }])];
    const track = <C extends DataTableColumn<any>>(columns: C[], open = false): C[] => { asks.push(tableAskWidth(columns, { open })); return columns; };

    const blocks: [string, React.ReactNode][] = [
        ['next-steps', (report || error || !loading) && <NextStepsCard report={report} failed={error !== null} onShowProtocols={showProtocols} />],
        ['loading', loading && !report && <div className="text-ink-muted text-sm">Loading the readiness report...</div>],
    ];
    if (report && lines) {
        blocks.push(
            ['scoped', report.scope.visibility === 'scoped' && <InlineNotice notice={TEXT.scopedNotice} severity="info" />],
            ...pqcOnlyBreachNotices(report.pqcOnly).map((n): [string, React.ReactNode] => [`breach-${n.key}`, <InlineNotice notice={n.text} severity="error" />]),
            ['figures', (
                <CounterGrid count={summaryFigures(report).length}>
                    {summaryFigures(report).map((f) => (
                        <StatCard key={f.key} label={f.label} value={f.value} parts={f.parts} sub={f.sub} color={f.tone === 'warn' ? 'text-warn' : 'text-ink'} />
                    ))}
                </CounterGrid>
            )],
            ['pqc-only', lines.pqcOnly ? (
                <OneLine title={TEXT.pqcOnly.title} text={lines.pqcOnly}>
                    <Link to="/settings?tab=Certificates" className="text-xs text-accent-ink hover:underline">PQC Only in Settings</Link>
                </OneLine>
            ) : report.pqcOnly && (
                <Section title={TEXT.pqcOnly.title} says={TEXT.pqcOnly.says}>
                    <InlineNotice notice={TEXT.pqcOnly.n13} severity="info" />
                    <DataTable<PqcOnlyScope>
                        tableId="pq-readiness-pqc-only-scopes" width="full"
                        rows={report.pqcOnly.scopes}
                        rowKey={(sc) => sc.spaceId ?? 'instance'}
                        loading={loading}
                        empty="No scope in view"
                        columns={track([
                            { key: 'scope', header: 'Scope', card: 'title', defaultWidth: 200, minWidth: 160, grow: false, sortable: true, exportValue: (sc) => pqcOnlyScopeName(sc), render: (sc) => <span className="text-ink truncate">{pqcOnlyScopeName(sc)}</span> },
                            { key: 'state', header: 'PQC Only', card: 'status', defaultWidth: 240, grow: false, truncate: false, exportValue: (sc) => pqcOnlyScopeState(sc), render: (sc) => <span className="text-ink-muted whitespace-normal">{pqcOnlyScopeState(sc)}</span> },
                            { key: 'stopped', header: 'Stopped CAs', card: 'fact', defaultWidth: 130, grow: false, align: 'right', sortable: true, sortValue: (sc) => sc.stoppedCaCount, exportValue: (sc) => sc.stoppedCaCount, render: (sc) => count(sc.on ? sc.stoppedCaCount : null) },
                            { key: 'before', header: 'Classical Issued Before', defaultWidth: 260, grow: false, truncate: false, exportValue: (sc) => pqcOnlyBeforeModeText(sc), render: (sc) => <span className="text-ink-muted whitespace-normal">{pqcOnlyBeforeModeText(sc)}</span> },
                            { key: 'breaches', header: 'Breaches', card: 'fact', defaultWidth: 120, grow: false, align: 'right', sortable: true, sortValue: (sc) => sc.breaches, exportValue: (sc) => sc.breaches, render: (sc) => <span className={`tabular-nums ${sc.breaches > 0 ? 'text-crit font-semibold' : 'text-ink'}`}>{sc.on ? formatCount(sc.breaches) : NO_VALUE}</span> },
                        ] as DataTableColumn<PqcOnlyScope>[])}
                    />
                    {/* The stopped CAs and the breaches are listed only when there are some: the table above already counts them. */}
                    {pqcOnlyStoppedRows(report.pqcOnly).length > 0 && (
                        <DataTable<PqcOnlyStoppedRow>
                            tableId="pq-readiness-pqc-only-stopped" width="full"
                            title={TEXT.pqcOnly.stoppedTitle}
                            rows={pqcOnlyStoppedRows(report.pqcOnly)}
                            rowKey={(ca) => `${ca.scope}-${ca.caId}`}
                            loading={loading}
                            empty={TEXT.pqcOnly.stoppedEmpty}
                            columns={track([
                                { key: 'name', header: 'CA', card: 'title', defaultWidth: 240, minWidth: 160, grow: false, sortable: true, exportValue: (ca) => ca.name, render: (ca) => (
                                    <span className="flex items-center gap-2 min-w-0">
                                        <span className="text-ink truncate" title={ca.name}>{ca.name}</span>
                                        {!ca.enabled && <Tag label="Disabled" />}
                                    </span>
                                ) },
                                { key: 'scope', header: 'Scope', defaultWidth: 150, grow: false, sortable: true, exportValue: (ca) => ca.scope, render: (ca) => <span className="text-ink-muted truncate">{ca.scope}</span> },
                                { key: 'why', header: 'Why It Stops', card: 'status', defaultWidth: 260, grow: false, truncate: false, exportValue: (ca) => pqcOnlyStoppedReason(ca), render: (ca) => <span className="text-ink-muted whitespace-normal">{pqcOnlyStoppedReason(ca)}</span> },
                                { key: 'key', header: 'Key', defaultWidth: 160, grow: false, exportValue: (ca) => ca.key, render: (ca) => <span className="text-ink truncate">{ca.key}</span> },
                                { key: 'live', header: 'Live Certificates', card: 'fact', defaultWidth: 190, grow: false, align: 'right', sortable: true, sortValue: (ca) => ca.liveCertificates, exportValue: (ca) => ca.liveCertificates, render: (ca) => count(ca.liveCertificates) },
                                { key: 'last', header: 'Last Expiry', defaultWidth: 140, grow: false, sortable: true, sortValue: (ca) => (ca.lastExpiry ? new Date(ca.lastExpiry) : null), exportValue: (ca) => formatLocalDay(ca.lastExpiry), render: (ca) => <span className="text-ink-muted whitespace-nowrap">{formatLocalDay(ca.lastExpiry)}</span> },
                                { key: 'responder', header: 'OCSP Responder Expires', defaultWidth: 220, grow: false, sortable: true, sortValue: (ca) => (ca.ocspResponderNotAfter ? new Date(ca.ocspResponderNotAfter) : null), exportValue: (ca) => formatLocalDay(ca.ocspResponderNotAfter), render: (ca) => <span className="text-ink-muted whitespace-nowrap">{formatLocalDay(ca.ocspResponderNotAfter)}</span> },
                            ] as DataTableColumn<PqcOnlyStoppedRow>[])}
                        />
                    )}
                    {pqcOnlyBreachRows(report.pqcOnly).length > 0 && (
                        <DataTable<PqcOnlyBreachRow>
                            tableId="pq-readiness-pqc-only-breaches" width="full"
                            title={TEXT.pqcOnly.breachTitle}
                            rows={pqcOnlyBreachRows(report.pqcOnly)}
                            rowKey={(b) => b.key}
                            loading={loading}
                            empty={TEXT.pqcOnly.breachEmpty}
                            columns={track([
                                { key: 'subject', header: 'Certificate', card: 'title', defaultWidth: 240, minWidth: 160, grow: false, exportValue: (b) => b.subject, render: (b) => <span className="text-ink truncate" title={b.subject}>{b.subject}</span> },
                                { key: 'serial', header: 'Serial', defaultWidth: 200, grow: false, exportValue: (b) => b.serialNumber, render: (b) => <span className="data-mono text-ink-muted truncate">{b.serialNumber}</span> },
                                { key: 'scope', header: 'Scope', defaultWidth: 150, grow: false, exportValue: (b) => b.scope, render: (b) => <span className="text-ink-muted truncate">{b.scope}</span> },
                                { key: 'found', header: 'What Was Found', card: 'fact', defaultWidth: 420, minWidth: 240, grow: false, truncate: false, exportValue: (b) => b.description, render: (b) => <span className="text-ink-muted whitespace-normal">{b.description}</span> },
                            ] as DataTableColumn<PqcOnlyBreachRow>[])}
                        />
                    )}
                    <p className="text-xs text-ink-muted">{pqcOnlyBreachScanSentence(report.pqcOnly.breachScan)}</p>
                    {/* One notice to a section: N13 above is it, so N11 is a plain sentence here. */}
                    {report.pqcOnly.consoleCertificate && (
                        <p className="text-xs text-ink-muted">{TEXT.pqcOnly.n11} {pqcOnlyConsoleCertificateText(report.pqcOnly.consoleCertificate)}</p>
                    )}
                </Section>
            )],
            ['cas', lines.cas ? <OneLine title={TEXT.cas.title} text={lines.cas} /> : (
                <Section title={TEXT.cas.title} says={TEXT.cas.says}>
                    <DataTable<ReadinessCa>
                        tableId="pq-readiness-cas" width="full"
                        rows={report.cas.items}
                        rowKey={(ca) => ca.id}
                        loading={loading}
                        empty={TEXT.cas.empty}
                        columns={track([
                            { key: 'name', header: 'CA', card: 'title', defaultWidth: 280, minWidth: 180, grow: false, truncate: false, sortable: true, sortValue: (ca) => ca.name, exportValue: (ca) => ca.name, render: (ca) => (
                                <span className="flex items-center gap-2 min-w-0">
                                    {canOpenCa
                                        ? <Link to={`/authorities/manage/${encodeURIComponent(ca.id)}`} className="text-ink truncate hover:underline" title={ca.name}>{ca.name}</Link>
                                        : <span className="text-ink truncate" title={ca.name}>{ca.name}</span>}
                                    {caTags(ca).map((tag) => <Tag key={tag} label={tag} />)}
                                </span>
                            ) },
                            { key: 'key', header: 'Key', card: 'fact', defaultWidth: 200, grow: false, sortable: true, exportValue: (ca) => algorithmLabel(ca.keyAlgorithm, ca), render: (ca) => <span className="text-ink truncate" title={ca.keyAlgorithm ?? ''}>{algorithmLabel(ca.keyAlgorithm, ca)}</span> },
                            { key: 'family', header: 'Family', card: 'status', defaultWidth: 120, grow: false, truncate: false, sortable: true, exportValue: (ca) => familyLabel(ca.family), render: (ca) => <Tag label={familyLabel(ca.family)} /> },
                            { key: 'signedBy', header: 'Signed With', defaultWidth: 180, grow: false, sortable: true, exportValue: (ca) => algorithmLabel(ca.signedByAlgorithm), render: (ca) => <span className="text-ink-muted truncate" title={familyLabel(ca.signedByFamily)}>{algorithmLabel(ca.signedByAlgorithm)}</span> },
                            { key: 'expires', header: 'Expires', card: 'fact', defaultWidth: 130, grow: false, sortable: true, sortValue: (ca) => (ca.notAfter ? new Date(ca.notAfter) : null), exportValue: (ca) => formatLocalDay(ca.notAfter), render: (ca) => <span className={`whitespace-nowrap ${caLongLivedClassical(ca, threeYearsFrom) ? 'text-warn font-semibold' : 'text-ink-muted'}`}>{formatLocalDay(ca.notAfter)}</span> },
                            { key: 'live', header: 'Live Certificates', defaultWidth: 190, grow: false, align: 'right', sortable: true, sortValue: (ca) => ca.liveCertificates, exportValue: (ca) => ca.liveCertificates, render: (ca) => count(ca.liveCertificates) },
                        ] as DataTableColumn<ReadinessCa>[])}
                    />
                </Section>
            )],
            ['certificates', lines.certificates ? <OneLine id={PQ_ANCHORS.certificates} title={TEXT.certificates.title} text={lines.certificates} /> : (
                <Section id={PQ_ANCHORS.certificates} title={TEXT.certificates.title} says={TEXT.certificates.says}>
                    {/* The date counts only in this table (its last column is the certificates still valid after it), so it
                        sits on the table's header beside the table's own tools, with its one hint line under it. */}
                    <DataTable<KeySignerCounts>
                        tableId="pq-readiness-certificates" width="full"
                        rows={keySignerRows(report.certificates)}
                        rowKey={(r) => `${r.algorithm}|${r.signedByAlgorithm}`}
                        loading={loading}
                        empty={TEXT.certificates.empty}
                        columns={track(certificateColumns(reference))}
                        headerControls={(
                            <div className="flex flex-col gap-0.5">
                                <div className="flex items-center gap-2 flex-wrap">
                                    <label htmlFor="pq-outlives" className="text-xs text-ink">{TEXT.dateLabel}</label>
                                    <input
                                        id="pq-outlives"
                                        type="date"
                                        value={outlives}
                                        onChange={(e) => setOutlives(e.target.value)}
                                        aria-describedby="pq-outlives-hint"
                                        className="px-2 py-1 bg-raised border border-line-strong rounded text-xs text-ink focus:outline-none focus:border-accent"
                                    />
                                    {outlives && <button type="button" onClick={() => setOutlives('')} className="px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors">Clear date</button>}
                                </div>
                                <FieldHint id="pq-outlives-hint">{dateHintLine(report.certificates)}</FieldHint>
                            </div>
                        )}
                    />
                </Section>
            )],
            ['policy', lines.policy ? (
                <OneLine title={TEXT.policy.title} text={lines.policy}>
                    <Link to="/settings?tab=Certificates" className="text-xs text-accent-ink hover:underline">Certificate Policy in Settings</Link>
                </OneLine>
            ) : (
                <Section title={TEXT.policy.title} says={TEXT.policy.says}>
                    <DataTable<PolicyRule>
                        tableId="pq-readiness-policy" width="full"
                        rows={report.algorithmPolicy.rules}
                        rowKey={(r) => `${r.kind}-${r.scope ?? 'all'}-${r.algorithm}-${r.date ?? ''}`}
                        loading={loading}
                        empty={TEXT.policy.empty}
                        columns={track([
                            { key: 'rule', header: 'Rule', card: 'fact', defaultWidth: 110, grow: false, truncate: false, sortable: true, exportValue: (r) => policyRuleLabels(r).rule, render: (r) => <Tag label={policyRuleLabels(r).rule} /> },
                            { key: 'algorithm', header: 'Algorithm', card: 'title', defaultWidth: 240, minWidth: 160, grow: false, sortable: true, exportValue: (r) => r.algorithm, render: (r) => <span className="data-mono text-ink truncate" title={r.algorithm}>{r.algorithm}</span> },
                            { key: 'family', header: 'Family', card: 'status', defaultWidth: 120, grow: false, truncate: false, sortable: true, exportValue: (r) => familyLabel(r.family), render: (r) => <Tag label={familyLabel(r.family)} /> },
                            { key: 'date', header: 'From', card: 'fact', defaultWidth: 130, grow: false, sortable: true, sortValue: (r) => (r.date ? new Date(r.date) : null), exportValue: (r) => policyRuleLabels(r).date, render: (r) => <span className="text-ink-muted whitespace-nowrap">{policyRuleLabels(r).date}</span> },
                            { key: 'inEffect', header: 'Refused Now', defaultWidth: 140, grow: false, sortable: true, exportValue: (r) => policyRuleLabels(r).inEffect, render: (r) => <span className="text-ink-muted">{policyRuleLabels(r).inEffect}</span> },
                            { key: 'after', header: 'Live Certificates After', defaultWidth: 240, grow: false, align: 'right', sortable: true, sortValue: (r) => r.liveCertificatesAfter ?? 0, exportValue: (r) => r.liveCertificatesAfter, render: (r) => count(r.liveCertificatesAfter, (r.liveCertificatesAfter ?? 0) > 0) },
                        ] as DataTableColumn<PolicyRule>[])}
                    />
                    <p className="text-xs text-ink-muted">{policySentence(report.algorithmPolicy)}</p>
                </Section>
            )],
            ['stored-keys', report.storedKeys && (lines.storedKeys ? <OneLine id={PQ_ANCHORS.storedKeys} title={TEXT.storedKeys.title} text={lines.storedKeys} /> : (
                <Section id={PQ_ANCHORS.storedKeys} title={TEXT.storedKeys.title} says={TEXT.storedKeys.says}>
                    <DataTable<CountRow>
                        tableId="pq-readiness-stored-keys" width="full"
                        rows={storedKeyRows(report.storedKeys)}
                        rowKey={(r) => r.key}
                        loading={loading}
                        empty={TEXT.storedKeys.empty}
                        columns={track([
                            { key: 'label', header: 'Stored Keys', card: 'title', defaultWidth: 280, minWidth: 180, grow: false, exportValue: (r) => r.label, render: (r) => <span className="text-ink">{r.label}</span> },
                            { key: 'count', header: 'Count', card: 'fact', defaultWidth: 100, grow: false, align: 'right', exportValue: (r) => r.count, render: (r) => count(r.count, r.warn) },
                        ] as DataTableColumn<CountRow>[])}
                    />
                </Section>
            ))],
            ['instance-keys', report.instanceKeys && (
                <Section id={PQ_ANCHORS.instanceKeys} title={TEXT.instanceKeys.title} says={TEXT.instanceKeys.says}>
                    <DataTable<InstanceKeyRow>
                        tableId="pq-readiness-instance-keys" width="full"
                        rows={instanceKeyRows(report.instanceKeys.items)}
                        rowKey={(k) => k.key}
                        loading={loading}
                        empty={TEXT.instanceKeys.empty}
                        columns={track([
                            { key: 'name', header: 'Key', card: 'title', defaultWidth: 200, minWidth: 160, grow: false, exportValue: (k) => k.name, render: (k) => <span className="text-ink">{k.name}</span> },
                            { key: 'algorithm', header: 'Algorithm', card: 'fact', defaultWidth: 170, grow: false, exportValue: (k) => instanceKeyAlgorithm(k), render: (k) => <span className="text-ink truncate">{instanceKeyAlgorithm(k)}</span> },
                            { key: 'family', header: 'Family', card: 'status', defaultWidth: 120, grow: false, truncate: false, exportValue: (k) => familyLabel(k.family), render: (k) => <Tag label={familyLabel(k.family)} /> },
                            { key: 'signedBy', header: 'Signed With', defaultWidth: 170, grow: false, exportValue: (k) => algorithmLabel(k.signedByAlgorithm), render: (k) => <span className="text-ink-muted truncate">{algorithmLabel(k.signedByAlgorithm)}</span> },
                            { key: 'expires', header: 'Expires', defaultWidth: 130, grow: false, exportValue: (k) => formatLocalDay(k.notAfter), render: (k) => <span className="text-ink-muted whitespace-nowrap">{formatLocalDay(k.notAfter)}</span> },
                            { key: 'inUse', header: 'In Use', defaultWidth: 90, grow: false, exportValue: (k) => (k.inUse ? 'Yes' : 'No'), render: (k) => <span className="text-ink-muted">{k.inUse ? 'Yes' : 'No'}</span> },
                        ] as DataTableColumn<InstanceKeyRow>[], true)}
                        // What a key protects is a paragraph: it reads in the row's details, not in a column.
                        renderExpanded={(k) => (
                            <div className="max-w-3xl">
                                <span className="text-xs font-semibold text-ink-muted">What it protects</span>
                                <p className="text-sm text-ink mt-1">{k.restsOnIt}</p>
                            </div>
                        )}
                    />
                    <p className="text-xs text-ink-muted">{sealedSecretsSentence(report.instanceKeys.sealedSecrets)}</p>
                </Section>
            )],
            // SSH CA keys only when there are some: an empty section has nothing to say.
            ['ssh', !lines.ssh && (
                <Section title={TEXT.ssh.title} says={TEXT.ssh.says}>
                    <DataTable<SshKeyType>
                        tableId="pq-readiness-ssh" width="full"
                        rows={report.sshCas.items}
                        rowKey={(k) => `${k.keyType}-${k.algorithm}`}
                        loading={loading}
                        empty={TEXT.ssh.empty}
                        columns={track([
                            { key: 'keyType', header: 'Key Type', card: 'title', defaultWidth: 220, minWidth: 160, grow: false, sortable: true, exportValue: (k) => k.keyType, render: (k) => <span className="data-mono text-ink truncate">{k.keyType}</span> },
                            { key: 'algorithm', header: 'Algorithm', card: 'fact', defaultWidth: 160, grow: false, sortable: true, exportValue: (k) => k.algorithm, render: (k) => <span className="text-ink">{k.algorithm}</span> },
                            { key: 'family', header: 'Family', card: 'status', defaultWidth: 120, grow: false, truncate: false, exportValue: (k) => familyLabel(k.family), render: (k) => <Tag label={familyLabel(k.family)} /> },
                            { key: 'count', header: 'Keys', card: 'fact', defaultWidth: 90, grow: false, align: 'right', sortable: true, sortValue: (k) => k.count, exportValue: (k) => k.count, render: (k) => count(k.count) },
                            { key: 'enabled', header: 'Enabled', defaultWidth: 110, grow: false, align: 'right', sortable: true, sortValue: (k) => k.enabled, exportValue: (k) => k.enabled, render: (k) => count(k.enabled) },
                        ] as DataTableColumn<SshKeyType>[])}
                    />
                </Section>
            )],
            // The same list on every install, so it starts folded to its one line; the verdict's link unfolds it.
            ['protocols', (
                <div id={PQ_ANCHORS.protocols} className={`bg-raised border border-line rounded-lg overflow-hidden scroll-mt-4`}>
                    <button type="button" onClick={() => setProtocolsOpen(!protocolsOpen)} aria-expanded={protocolsOpen}
                        className="w-full px-4 py-3 flex flex-wrap items-baseline gap-x-2 gap-y-1 text-left hover:bg-hover transition-colors">
                        <span className="text-ink-muted text-xs"><Chevron open={protocolsOpen} className="w-3 h-3" /></span>
                        <h3 className="text-sm font-semibold text-ink">{TEXT.protocols.title}:</h3>
                        <span className="text-sm text-ink-muted">{formatCount(report.protocols.items.length)} protocols and features that cannot be post-quantum yet.</span>
                    </button>
                    {protocolsOpen && (
                        <div className="p-4 border-t border-line space-y-3">
                            <p className="text-xs text-ink-muted">{TEXT.protocols.says}</p>
                            <DataTable<ReadinessProtocol>
                                tableId="pq-readiness-protocols" width="full"
                                rows={report.protocols.items}
                                rowKey={(p) => p.key}
                                loading={loading}
                                empty={TEXT.protocols.empty}
                                columns={[
                                    { key: 'name', header: 'Protocol or Feature', card: 'title', defaultWidth: 200, minWidth: 160, grow: false, exportValue: (p) => p.name, render: (p) => <span className="text-ink">{p.name}</span> },
                                    { key: 'state', header: 'On This Instance', card: 'fact', defaultWidth: 220, minWidth: 160, grow: false, truncate: false, exportValue: (p) => protocolState(p), render: (p) => <span className="text-ink-muted whitespace-normal">{protocolState(p)}</span> },
                                    { key: 'because', header: 'Why It Is Classical', defaultWidth: 300, minWidth: 200, grow: false, truncate: false, exportValue: (p) => p.classicalBecause, render: (p) => <span className="text-ink-muted whitespace-normal">{p.classicalBecause}</span> },
                                    { key: 'waitsOn', header: 'Waits On', defaultWidth: 240, minWidth: 160, grow: false, truncate: false, exportValue: (p) => p.waitsOn, render: (p) => <span className="text-ink-muted whitespace-normal">{p.waitsOn}</span> },
                                ] as DataTableColumn<ReadinessProtocol>[]}
                            />
                        </div>
                    )}
                </div>
            )],
            ['counted', <p className="text-[11px] text-ink-muted">{countedLine(report.generatedAt)}</p>],
        );
    }
    // The verdict, the notices and the figures are the header, at the top with the title; each topic
    // after them is a card of the column's width, in the page's order (postQuantumLayout.ts).
    const shown = blocks.filter(([, node]) => !!node);
    const inHeader = (id: string) => PQ_HEADER_BLOCKS.includes(id) || id.startsWith('breach-');
    const top = shown.filter(([id]) => inHeader(id));
    const topics = shown.filter(([id]) => !inHeader(id));
    const cards = postQuantumCards(topics.map(([id]) => id), Math.max(...asks)).map((c, i) => ({ ...c, content: topics[i][1] }));

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <CardLayout header={(<>
                <div>
                    <h1 className="text-xl font-semibold text-ink">{TEXT.title}</h1>
                    <p className="text-sm text-ink-muted mt-1">{pageIntro(wide)}</p>
                </div>
                {error && <InlineNotice notice={error} />}
                {top.map(([id, node]) => <React.Fragment key={id}>{node}</React.Fragment>)}
            </>)} cards={cards} />
        </div>
    );
};

export default PostQuantumReadiness;
