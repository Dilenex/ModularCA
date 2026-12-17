import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { DataTable, type DataTableColumn } from '@shared/components/DataTable';
import { StatusBadge, Tag } from '@shared/components/cards/StatusBadge';
import { Chevron } from '@shared/components/Chevron';
import { FieldHint } from '@shared/components/forms';
import { actionButton } from '@shared/components/actionButtons';
import { apiGet } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { useScrollToHash } from '../hooks/useScrollToHash';
import {
    PQ_ANCHORS, TEXT, algorithmLabel, caLongLivedClassical, caTags, familyLabel, formatCount, formatLocalDay, instanceKeyAlgorithm, instanceKeyRows,
    keySignerRows, longLivedClassical, nextSteps, policyRuleLabels, policySentence, pqcOnlyBeforeModeText, pqcOnlyBreachNotices, pqcOnlyBreachRows,
    pqcOnlyBreachScanSentence, pqcOnlyConsoleCertificateText, pqcOnlyScopeName, pqcOnlyScopeState, pqcOnlyStoppedReason, pqcOnlyStoppedRows,
    protocolState, readinessQuery, referenceHeader, referenceSentence, sealedSecretsSentence, sectionLines, storedKeyRows, summaryFigures, wholeDate,
    type CountRow, type FigurePart, type InstanceKeyRow, type KeySignerCounts, type NextStep, type PolicyRule, type PqcOnlyBreachRow, type PqcOnlyScope,
    type PqcOnlyStoppedRow, type ReadinessCa, type ReadinessProtocol, type ReadinessReport, type SshKeyType,
} from './postQuantumReadinessModel';

const Section: React.FC<{ id?: string; title: string; says: string; children: React.ReactNode }> = ({ id, title, says, children }) => (
    <div id={id} className="bg-raised border border-line rounded-lg overflow-hidden scroll-mt-4">
        <div className="px-4 py-3 border-b border-line">
            <h3 className="text-sm font-semibold text-ink">{title}</h3>
            <p className="text-xs text-ink-muted mt-1">{says}</p>
        </div>
        <div className="p-4">{children}</div>
    </div>
);

/** A section with nothing to report, in one line: "Breaches: none." */
const OneLine: React.FC<{ id?: string; title: string; text: string; children?: React.ReactNode }> = ({ id, title, text, children }) => (
    <div id={id} className="bg-raised border border-line rounded-lg px-4 py-3 flex flex-wrap items-baseline gap-x-2 gap-y-1 scroll-mt-4">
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

/** The next steps at the top of the page: "Nothing left to move", or what to do and where. */
const NextStepsCard: React.FC<{ report: ReadinessReport | null; failed: boolean }> = ({ report, failed }) => {
    const next = nextSteps(report, failed);
    return (
        <div id={PQ_ANCHORS.nextSteps} className="bg-raised border border-line rounded-lg overflow-hidden scroll-mt-4">
            <div className={`px-4 py-3 ${next.steps.length > 0 ? 'border-b border-line' : ''}`}>
                <h2 className="text-lg font-bold text-ink">{next.headline}</h2>
                {next.done && <p className="text-xs text-ink-muted mt-1">{TEXT.nextSteps.doneNote}</p>}
            </div>
            {next.steps.length > 0 && (
                <ul>
                    {next.steps.map((step) => (
                        <li key={step.key} className="flex items-baseline gap-2 px-4 py-2 border-b border-line last:border-b-0 text-xs flex-wrap">
                            <StatusBadge {...STEP_BADGE[step.tone]} />
                            <span className="text-ink">{step.text}.</span>
                            {step.links
                                ? step.links.map((l) => <Link key={l.to} to={l.to} className="text-accent-ink hover:underline">{l.text}</Link>)
                                : <Link to={step.to} className="text-accent-ink hover:underline">{step.linkText}</Link>}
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

/** The columns of the certificate table: the key, what signed it, the family the pair counts as, and the expiry buckets. */
function certificateColumns(reference: string | null): DataTableColumn<KeySignerCounts>[] {
    const signedBy = (r: KeySignerCounts) => algorithmLabel(r.signedByAlgorithm, { postQuantumHalf: r.signedByPostQuantumHalf, classicalHalf: r.signedByClassicalHalf });
    const columns: DataTableColumn<KeySignerCounts>[] = [
        { key: 'algorithm', header: 'Key Algorithm', card: 'title', defaultWidth: 260, minWidth: 160, sortable: true, exportValue: (r) => algorithmLabel(r.algorithm, r), render: (r) => <span className="text-ink truncate" title={familyLabel(r.family)}>{algorithmLabel(r.algorithm, r)}</span> },
        { key: 'signedBy', header: 'Signed With', defaultWidth: 240, sortable: true, sortValue: (r) => signedBy(r), exportValue: (r) => signedBy(r), render: (r) => <span className="text-ink truncate" title={familyLabel(r.signedByFamily)}>{signedBy(r)}</span> },
        { key: 'family', header: 'Family', card: 'status', defaultWidth: 130, truncate: false, sortable: true, exportValue: (r) => familyLabel(r.exposure), render: (r) => <Tag label={familyLabel(r.exposure)} /> },
        { key: 'total', header: 'Live', card: 'fact', defaultWidth: 100, align: 'right', sortable: true, sortValue: (r) => r.total, exportValue: (r) => r.total, render: (r) => count(r.total) },
        { key: 'within1', header: 'Within 1 year', defaultWidth: 150, align: 'right', sortable: true, sortValue: (r) => r.within1Year, exportValue: (r) => r.within1Year, render: (r) => count(r.within1Year) },
        { key: 'oneToThree', header: '1 to 3 years', defaultWidth: 150, align: 'right', sortable: true, sortValue: (r) => r.oneToThreeYears, exportValue: (r) => r.oneToThreeYears, render: (r) => count(r.oneToThreeYears) },
        { key: 'beyond3', header: 'Beyond 3 years', card: 'fact', defaultWidth: 160, align: 'right', sortable: true, sortValue: (r) => r.beyond3Years, exportValue: (r) => r.beyond3Years, render: (r) => count(r.beyond3Years, longLivedClassical({ family: r.exposure, beyond3Years: r.beyond3Years })) },
    ];
    if (reference)
        columns.push({ key: 'afterReference', header: reference, defaultWidth: 240, align: 'right', sortable: true, sortValue: (r) => r.afterReferenceDate ?? 0, exportValue: (r) => r.afterReferenceDate, render: (r) => count(r.afterReferenceDate) });
    return columns;
}

const PostQuantumReadiness: React.FC = () => {
    const { caQuery } = useScope();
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

    const reference = report ? referenceHeader(report.certificates.referenceDate) : null;
    const threeYearsFrom = report?.certificates.threeYearsFrom ?? '';
    const lines = report ? sectionLines(report) : null;

    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            <div>
                <h1 className="text-xl font-semibold text-ink">{TEXT.title}</h1>
                <p className="text-sm text-ink-muted mt-1">{TEXT.intro}</p>
            </div>

            {error && <InlineNotice notice={error} />}
            {(report || error || !loading) && <NextStepsCard report={report} failed={error !== null} />}
            {loading && !report && <div className="text-ink-muted text-sm">Loading the readiness report...</div>}

            {report && lines && (<>
                {report.scope.visibility === 'scoped' && <InlineNotice notice={TEXT.scopedNotice} severity="info" />}
                {pqcOnlyBreachNotices(report.pqcOnly).map((n) => <InlineNotice key={n.key} notice={n.text} severity="error" />)}

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
                    {summaryFigures(report).map((f) => (
                        <StatCard key={f.key} label={f.label} value={f.value} parts={f.parts} sub={f.sub} color={f.tone === 'warn' ? 'text-warn' : 'text-ink'} />
                    ))}
                </div>

                {lines.pqcOnly && (
                    <OneLine title={TEXT.pqcOnly.title} text={lines.pqcOnly}>
                        <Link to="/settings?tab=Certificates" className="text-xs text-accent-ink hover:underline">PQC Only in Settings</Link>
                    </OneLine>
                )}
                {report.pqcOnly && !lines.pqcOnly && (
                    <Section title={TEXT.pqcOnly.title} says={TEXT.pqcOnly.says}>
                        <div className="space-y-4">
                            <InlineNotice notice={TEXT.pqcOnly.n13} severity="info" />
                            <DataTable<PqcOnlyScope>
                                tableId="pq-readiness-pqc-only-scopes"
                                rows={report.pqcOnly.scopes}
                                rowKey={(sc) => sc.spaceId ?? 'instance'}
                                loading={loading}
                                empty="No scope in view"
                                columns={[
                                    { key: 'scope', header: 'Scope', card: 'title', defaultWidth: 240, minWidth: 160, sortable: true, exportValue: (sc) => pqcOnlyScopeName(sc), render: (sc) => <span className="text-ink truncate">{pqcOnlyScopeName(sc)}</span> },
                                    { key: 'state', header: 'PQC Only', card: 'status', defaultWidth: 260, truncate: false, exportValue: (sc) => pqcOnlyScopeState(sc), render: (sc) => <span className="text-ink-muted whitespace-normal">{pqcOnlyScopeState(sc)}</span> },
                                    { key: 'stopped', header: 'Stopped CAs', card: 'fact', defaultWidth: 150, align: 'right', sortable: true, sortValue: (sc) => sc.stoppedCaCount, exportValue: (sc) => sc.stoppedCaCount, render: (sc) => count(sc.on ? sc.stoppedCaCount : null) },
                                    { key: 'before', header: 'Classical Issued Before', defaultWidth: 280, truncate: false, exportValue: (sc) => pqcOnlyBeforeModeText(sc), render: (sc) => <span className="text-ink-muted whitespace-normal">{pqcOnlyBeforeModeText(sc)}</span> },
                                    { key: 'breaches', header: 'Breaches', card: 'fact', defaultWidth: 120, align: 'right', sortable: true, sortValue: (sc) => sc.breaches, exportValue: (sc) => sc.breaches, render: (sc) => <span className={`tabular-nums ${sc.breaches > 0 ? 'text-crit font-semibold' : 'text-ink'}`}>{sc.on ? formatCount(sc.breaches) : '—'}</span> },
                                ] as DataTableColumn<PqcOnlyScope>[]}
                            />
                            {pqcOnlyStoppedRows(report.pqcOnly).length === 0
                                ? <p className="text-xs"><span className="font-semibold text-ink">{TEXT.pqcOnly.stoppedTitle}:</span> <span className="text-ink-muted">none.</span></p>
                                : (<>
                                    <h4 className="text-xs font-semibold text-ink">{TEXT.pqcOnly.stoppedTitle}</h4>
                                    <DataTable<PqcOnlyStoppedRow>
                                        tableId="pq-readiness-pqc-only-stopped"
                                        rows={pqcOnlyStoppedRows(report.pqcOnly)}
                                        rowKey={(ca) => `${ca.scope}-${ca.caId}`}
                                        loading={loading}
                                        empty={TEXT.pqcOnly.stoppedEmpty}
                                        columns={[
                                            { key: 'name', header: 'CA', card: 'title', defaultWidth: 260, minWidth: 160, sortable: true, exportValue: (ca) => ca.name, render: (ca) => (
                                                <span className="flex items-center gap-2 min-w-0">
                                                    <span className="text-ink truncate" title={ca.name}>{ca.name}</span>
                                                    {!ca.enabled && <Tag label="Disabled" />}
                                                </span>
                                            ) },
                                            { key: 'scope', header: 'Scope', defaultWidth: 160, sortable: true, exportValue: (ca) => ca.scope, render: (ca) => <span className="text-ink-muted truncate">{ca.scope}</span> },
                                            { key: 'why', header: 'Why It Stops', card: 'status', defaultWidth: 300, truncate: false, exportValue: (ca) => pqcOnlyStoppedReason(ca), render: (ca) => <span className="text-ink-muted whitespace-normal">{pqcOnlyStoppedReason(ca)}</span> },
                                            { key: 'key', header: 'Key', defaultWidth: 180, exportValue: (ca) => ca.key, render: (ca) => <span className="text-ink truncate">{ca.key}</span> },
                                            { key: 'live', header: 'Live Certificates', card: 'fact', defaultWidth: 190, align: 'right', sortable: true, sortValue: (ca) => ca.liveCertificates, exportValue: (ca) => ca.liveCertificates, render: (ca) => count(ca.liveCertificates) },
                                            { key: 'last', header: 'Last Expiry', defaultWidth: 140, sortable: true, sortValue: (ca) => (ca.lastExpiry ? new Date(ca.lastExpiry) : null), exportValue: (ca) => formatLocalDay(ca.lastExpiry), render: (ca) => <span className="text-ink-muted whitespace-nowrap">{formatLocalDay(ca.lastExpiry)}</span> },
                                            { key: 'responder', header: 'OCSP Responder Expires', defaultWidth: 220, sortable: true, sortValue: (ca) => (ca.ocspResponderNotAfter ? new Date(ca.ocspResponderNotAfter) : null), exportValue: (ca) => formatLocalDay(ca.ocspResponderNotAfter), render: (ca) => <span className="text-ink-muted whitespace-nowrap">{formatLocalDay(ca.ocspResponderNotAfter)}</span> },
                                        ] as DataTableColumn<PqcOnlyStoppedRow>[]}
                                    />
                                </>)}
                            {pqcOnlyBreachRows(report.pqcOnly).length === 0
                                ? <p className="text-xs"><span className="font-semibold text-ink">{TEXT.pqcOnly.breachTitle}:</span> <span className="text-ink-muted">none.</span></p>
                                : (<>
                                    <h4 className="text-xs font-semibold text-ink">{TEXT.pqcOnly.breachTitle}</h4>
                                    <DataTable<PqcOnlyBreachRow>
                                        tableId="pq-readiness-pqc-only-breaches"
                                        rows={pqcOnlyBreachRows(report.pqcOnly)}
                                        rowKey={(b) => b.key}
                                        loading={loading}
                                        empty={TEXT.pqcOnly.breachEmpty}
                                        columns={[
                                            { key: 'subject', header: 'Certificate', card: 'title', defaultWidth: 260, minWidth: 160, exportValue: (b) => b.subject, render: (b) => <span className="text-ink truncate" title={b.subject}>{b.subject}</span> },
                                            { key: 'serial', header: 'Serial', defaultWidth: 200, exportValue: (b) => b.serialNumber, render: (b) => <span className="data-mono text-ink-muted truncate">{b.serialNumber}</span> },
                                            { key: 'scope', header: 'Scope', defaultWidth: 160, exportValue: (b) => b.scope, render: (b) => <span className="text-ink-muted truncate">{b.scope}</span> },
                                            { key: 'found', header: 'What Was Found', card: 'fact', defaultWidth: 520, minWidth: 240, truncate: false, exportValue: (b) => b.description, render: (b) => <span className="text-ink-muted whitespace-normal">{b.description}</span> },
                                        ] as DataTableColumn<PqcOnlyBreachRow>[]}
                                    />
                                </>)}
                            <p className="text-xs text-ink-muted">{pqcOnlyBreachScanSentence(report.pqcOnly.breachScan)}</p>
                            {/* One notice to a card: N13 above is it, so N11 is a plain sentence here. */}
                            {report.pqcOnly.consoleCertificate && (
                                <p className="text-xs text-ink-muted">{TEXT.pqcOnly.n11} {pqcOnlyConsoleCertificateText(report.pqcOnly.consoleCertificate)}</p>
                            )}
                        </div>
                    </Section>
                )}

                {lines.cas ? <OneLine title={TEXT.cas.title} text={lines.cas} /> : (
                    <Section title={TEXT.cas.title} says={TEXT.cas.says}>
                        <DataTable<ReadinessCa>
                            tableId="pq-readiness-cas"
                            rows={report.cas.items}
                            rowKey={(ca) => ca.id}
                            loading={loading}
                            empty={TEXT.cas.empty}
                            columns={[
                                { key: 'name', header: 'CA', card: 'title', defaultWidth: 300, minWidth: 180, truncate: false, sortable: true, sortValue: (ca) => ca.name, exportValue: (ca) => ca.name, render: (ca) => (
                                    <span className="flex items-center gap-2 min-w-0">
                                        <Link to={`/authorities/manage/${encodeURIComponent(ca.id)}`} className="text-ink truncate hover:underline" title={ca.name}>{ca.name}</Link>
                                        {caTags(ca).map((tag) => <Tag key={tag} label={tag} />)}
                                    </span>
                                ) },
                                { key: 'key', header: 'Key', card: 'fact', defaultWidth: 240, sortable: true, exportValue: (ca) => algorithmLabel(ca.keyAlgorithm, ca), render: (ca) => <span className="text-ink truncate" title={ca.keyAlgorithm ?? ''}>{algorithmLabel(ca.keyAlgorithm, ca)}</span> },
                                { key: 'family', header: 'Family', card: 'status', defaultWidth: 130, truncate: false, sortable: true, exportValue: (ca) => familyLabel(ca.family), render: (ca) => <Tag label={familyLabel(ca.family)} /> },
                                { key: 'signedBy', header: 'Signed With', defaultWidth: 220, sortable: true, exportValue: (ca) => algorithmLabel(ca.signedByAlgorithm), render: (ca) => <span className="text-ink-muted truncate" title={familyLabel(ca.signedByFamily)}>{algorithmLabel(ca.signedByAlgorithm)}</span> },
                                { key: 'expires', header: 'Expires', card: 'fact', defaultWidth: 140, sortable: true, sortValue: (ca) => (ca.notAfter ? new Date(ca.notAfter) : null), exportValue: (ca) => formatLocalDay(ca.notAfter), render: (ca) => <span className={`whitespace-nowrap ${caLongLivedClassical(ca, threeYearsFrom) ? 'text-warn font-semibold' : 'text-ink-muted'}`}>{formatLocalDay(ca.notAfter)}</span> },
                                { key: 'live', header: 'Live Certificates', defaultWidth: 190, align: 'right', sortable: true, sortValue: (ca) => ca.liveCertificates, exportValue: (ca) => ca.liveCertificates, render: (ca) => count(ca.liveCertificates) },
                            ] as DataTableColumn<ReadinessCa>[]}
                        />
                    </Section>
                )}

                {lines.certificates ? <OneLine id={PQ_ANCHORS.certificates} title={TEXT.certificates.title} text={lines.certificates} /> : (
                    <Section id={PQ_ANCHORS.certificates} title={TEXT.certificates.title} says={TEXT.certificates.says}>
                        {/* The date counts only in this table: its last column is the certificates still valid after it. */}
                        <div className="mb-4">
                            <div className="flex flex-wrap gap-4 items-end">
                                <div className="flex flex-col gap-1">
                                    <label htmlFor="pq-outlives" className="text-xs text-ink-muted">{TEXT.dateLabel}</label>
                                    <input
                                        id="pq-outlives"
                                        type="date"
                                        value={outlives}
                                        onChange={(e) => setOutlives(e.target.value)}
                                        className="px-3 py-2 bg-raised border border-line-strong rounded text-sm text-ink focus:outline-none focus:border-accent"
                                    />
                                </div>
                                {outlives && <button type="button" onClick={() => setOutlives('')} className={actionButton}>Clear date</button>}
                                <span className="text-[11px] text-ink-muted self-center">{referenceSentence(report.certificates)}</span>
                            </div>
                            <FieldHint className="mt-2">{TEXT.dateHint}</FieldHint>
                        </div>
                        <DataTable<KeySignerCounts>
                            tableId="pq-readiness-certificates"
                            rows={keySignerRows(report.certificates)}
                            rowKey={(r) => `${r.algorithm}|${r.signedByAlgorithm}`}
                            loading={loading}
                            empty={TEXT.certificates.empty}
                            columns={certificateColumns(reference)}
                        />
                    </Section>
                )}

                {lines.policy ? (
                    <OneLine title={TEXT.policy.title} text={lines.policy}>
                        <Link to="/settings?tab=Certificates" className="text-xs text-accent-ink hover:underline">Certificate Policy in Settings</Link>
                    </OneLine>
                ) : (
                    <Section title={TEXT.policy.title} says={TEXT.policy.says}>
                        <DataTable<PolicyRule>
                            tableId="pq-readiness-policy"
                            rows={report.algorithmPolicy.rules}
                            rowKey={(r) => `${r.kind}-${r.scope ?? 'all'}-${r.algorithm}-${r.date ?? ''}`}
                            loading={loading}
                            empty={TEXT.policy.empty}
                            columns={[
                                { key: 'rule', header: 'Rule', card: 'fact', defaultWidth: 120, truncate: false, sortable: true, exportValue: (r) => policyRuleLabels(r).rule, render: (r) => <Tag label={policyRuleLabels(r).rule} /> },
                                { key: 'algorithm', header: 'Algorithm', card: 'title', defaultWidth: 280, minWidth: 160, sortable: true, exportValue: (r) => r.algorithm, render: (r) => <span className="data-mono text-ink truncate" title={r.algorithm}>{r.algorithm}</span> },
                                { key: 'family', header: 'Family', card: 'status', defaultWidth: 130, truncate: false, sortable: true, exportValue: (r) => familyLabel(r.family), render: (r) => <Tag label={familyLabel(r.family)} /> },
                                { key: 'date', header: 'From', card: 'fact', defaultWidth: 140, sortable: true, sortValue: (r) => (r.date ? new Date(r.date) : null), exportValue: (r) => policyRuleLabels(r).date, render: (r) => <span className="text-ink-muted whitespace-nowrap">{policyRuleLabels(r).date}</span> },
                                { key: 'inEffect', header: 'Refused Now', defaultWidth: 140, sortable: true, exportValue: (r) => policyRuleLabels(r).inEffect, render: (r) => <span className="text-ink-muted">{policyRuleLabels(r).inEffect}</span> },
                                { key: 'after', header: 'Live Certificates After', defaultWidth: 240, align: 'right', sortable: true, sortValue: (r) => r.liveCertificatesAfter ?? 0, exportValue: (r) => r.liveCertificatesAfter, render: (r) => count(r.liveCertificatesAfter, (r.liveCertificatesAfter ?? 0) > 0) },
                            ] as DataTableColumn<PolicyRule>[]}
                        />
                        <p className="text-xs text-ink-muted mt-3">{policySentence(report.algorithmPolicy)}</p>
                    </Section>
                )}

                {report.storedKeys && (lines.storedKeys ? <OneLine id={PQ_ANCHORS.storedKeys} title={TEXT.storedKeys.title} text={lines.storedKeys} /> : (
                    <Section id={PQ_ANCHORS.storedKeys} title={TEXT.storedKeys.title} says={TEXT.storedKeys.says}>
                        <DataTable<CountRow>
                            tableId="pq-readiness-stored-keys"
                            rows={storedKeyRows(report.storedKeys)}
                            rowKey={(r) => r.key}
                            loading={loading}
                            empty={TEXT.storedKeys.empty}
                            columns={[
                                { key: 'label', header: 'Stored Keys', card: 'title', defaultWidth: 300, minWidth: 180, exportValue: (r) => r.label, render: (r) => <span className="text-ink">{r.label}</span> },
                                { key: 'count', header: 'Count', card: 'fact', defaultWidth: 110, align: 'right', exportValue: (r) => r.count, render: (r) => count(r.count, r.warn) },
                            ] as DataTableColumn<CountRow>[]}
                        />
                    </Section>
                ))}

                {report.instanceKeys && (
                    <Section id={PQ_ANCHORS.instanceKeys} title={TEXT.instanceKeys.title} says={TEXT.instanceKeys.says}>
                        <DataTable<InstanceKeyRow>
                            tableId="pq-readiness-instance-keys"
                            rows={instanceKeyRows(report.instanceKeys.items)}
                            rowKey={(k) => k.key}
                            loading={loading}
                            empty={TEXT.instanceKeys.empty}
                            columns={[
                                { key: 'name', header: 'Key', card: 'title', defaultWidth: 220, minWidth: 160, exportValue: (k) => k.name, render: (k) => <span className="text-ink">{k.name}</span> },
                                { key: 'algorithm', header: 'Algorithm', card: 'fact', defaultWidth: 200, exportValue: (k) => instanceKeyAlgorithm(k), render: (k) => <span className="text-ink truncate">{instanceKeyAlgorithm(k)}</span> },
                                { key: 'family', header: 'Family', card: 'status', defaultWidth: 130, truncate: false, exportValue: (k) => familyLabel(k.family), render: (k) => <Tag label={familyLabel(k.family)} /> },
                                { key: 'signedBy', header: 'Signed With', defaultWidth: 200, exportValue: (k) => algorithmLabel(k.signedByAlgorithm), render: (k) => <span className="text-ink-muted truncate">{algorithmLabel(k.signedByAlgorithm)}</span> },
                                { key: 'expires', header: 'Expires', defaultWidth: 140, exportValue: (k) => formatLocalDay(k.notAfter), render: (k) => <span className="text-ink-muted whitespace-nowrap">{formatLocalDay(k.notAfter)}</span> },
                                { key: 'inUse', header: 'In Use', defaultWidth: 100, exportValue: (k) => (k.inUse ? 'Yes' : 'No'), render: (k) => <span className="text-ink-muted">{k.inUse ? 'Yes' : 'No'}</span> },
                                { key: 'restsOnIt', header: 'What It Protects', defaultWidth: 520, minWidth: 240, truncate: false, exportValue: (k) => k.restsOnIt, render: (k) => <span className="text-ink-muted whitespace-normal">{k.restsOnIt}</span> },
                            ] as DataTableColumn<InstanceKeyRow>[]}
                        />
                        <p className="text-xs text-ink-muted mt-3">{sealedSecretsSentence(report.instanceKeys.sealedSecrets)}</p>
                    </Section>
                )}

                {lines.ssh ? <OneLine title={TEXT.ssh.title} text={lines.ssh} /> : (
                    <Section title={TEXT.ssh.title} says={TEXT.ssh.says}>
                        <DataTable<SshKeyType>
                            tableId="pq-readiness-ssh"
                            rows={report.sshCas.items}
                            rowKey={(k) => `${k.keyType}-${k.algorithm}`}
                            loading={loading}
                            empty={TEXT.ssh.empty}
                            columns={[
                                { key: 'keyType', header: 'Key Type', card: 'title', defaultWidth: 240, minWidth: 160, sortable: true, exportValue: (k) => k.keyType, render: (k) => <span className="data-mono text-ink truncate">{k.keyType}</span> },
                                { key: 'algorithm', header: 'Algorithm', card: 'fact', defaultWidth: 180, sortable: true, exportValue: (k) => k.algorithm, render: (k) => <span className="text-ink">{k.algorithm}</span> },
                                { key: 'family', header: 'Family', card: 'status', defaultWidth: 130, truncate: false, exportValue: (k) => familyLabel(k.family), render: (k) => <Tag label={familyLabel(k.family)} /> },
                                { key: 'count', header: 'Keys', card: 'fact', defaultWidth: 100, align: 'right', sortable: true, sortValue: (k) => k.count, exportValue: (k) => k.count, render: (k) => count(k.count) },
                                { key: 'enabled', header: 'Enabled', defaultWidth: 110, align: 'right', sortable: true, sortValue: (k) => k.enabled, exportValue: (k) => k.enabled, render: (k) => count(k.enabled) },
                            ] as DataTableColumn<SshKeyType>[]}
                        />
                    </Section>
                )}

                {/* The same list on every install, so it starts folded to its one line. */}
                <div className="bg-raised border border-line rounded-lg overflow-hidden">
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
                                tableId="pq-readiness-protocols"
                                rows={report.protocols.items}
                                rowKey={(p) => p.key}
                                loading={loading}
                                empty={TEXT.protocols.empty}
                                columns={[
                                    { key: 'name', header: 'Protocol or Feature', card: 'title', defaultWidth: 280, minWidth: 180, exportValue: (p) => p.name, render: (p) => <span className="text-ink">{p.name}</span> },
                                    { key: 'state', header: 'On This Instance', card: 'fact', defaultWidth: 280, minWidth: 160, truncate: false, exportValue: (p) => protocolState(p), render: (p) => <span className="text-ink-muted whitespace-normal">{protocolState(p)}</span> },
                                    { key: 'because', header: 'Why It Is Classical', defaultWidth: 420, minWidth: 220, truncate: false, exportValue: (p) => p.classicalBecause, render: (p) => <span className="text-ink-muted whitespace-normal">{p.classicalBecause}</span> },
                                    { key: 'waitsOn', header: 'Waits On', defaultWidth: 360, minWidth: 200, truncate: false, exportValue: (p) => p.waitsOn, render: (p) => <span className="text-ink-muted whitespace-normal">{p.waitsOn}</span> },
                                ] as DataTableColumn<ReadinessProtocol>[]}
                            />
                        </div>
                    )}
                </div>

                <p className="text-[11px] text-ink-muted">
                    Counted {new Date(report.generatedAt).toLocaleString('en-US')}. A report is kept for up to one minute, so a change may take that long to show.
                </p>
            </>)}
        </div>
    );
};

export default PostQuantumReadiness;
