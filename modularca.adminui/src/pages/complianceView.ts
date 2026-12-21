/*
 * The pure parts of the Compliance page: its states, the queries it sends, the wording of the
 * last-scan line and the empty table, the accept dialog's checks and the line of certificate
 * counts. Kept free of React so tests/modularca.web.tests can cover them.
 */
import { caCertificatesSentence } from './certReports';
import { listDate, localDay } from './listDisplay';
import { validUntilNotAfter } from './validUntil';

/** A finding's state, as the list endpoint filters by it. */
export type FindingState = 'open' | 'accepted' | 'closed';

/** The segmented control above the findings, in its order. */
export const FINDING_STATES: readonly { key: FindingState; label: string }[] = [
    { key: 'open', label: 'Open' },
    { key: 'accepted', label: 'Accepted' },
    { key: 'closed', label: 'Closed' },
];

export type FindingSeverity = 'Critical' | 'Warning' | 'Info';

/** A row of GET /api/v1/admin/compliance. */
export interface ComplianceFinding {
    id: string;
    certificateId: string;
    certificateSerial: string | null;
    severity: FindingSeverity;
    type: string;
    description: string;
    /** The revoked certificate behind a flag a revocation raised; null for a finding the scan raised. */
    sourceCertificateId?: string | null;
    sourceCertificateSerial?: string | null;
    detectedAt: string;
    resolvedAt: string | null;
    acceptedAt: string | null;
    acceptedByUsername: string | null;
    acceptReason: string | null;
    acceptedUntil: string | null;
    state: FindingState;
}

/** The compliance scan's switch and last run, as the summary and Post-Quantum Readiness report it. */
export interface ComplianceScanStatus {
    enabled: boolean;
    lastRunAt: string | null;
    /** success, failed, cancelled or skipped; null when it has never run. */
    lastResult: string | null;
}

export interface CertificateCounts {
    total: number;
    active: number;
    expired: number;
    revoked: number;
}

/** GET /api/v1/admin/compliance/summary. */
export interface ComplianceSummary {
    critical: number;
    warning: number;
    info: number;
    accepted: number;
    closed: number;
    scan: ComplianceScanStatus;
    inventory: CertificateCounts;
    caCertificates: CertificateCounts;
}

/**
 * The finding types the scan raises, with the names the page gives them, and the one a revocation
 * raises on the certificates renewed from the revoked one.
 */
export const FINDING_TYPES: readonly { type: string; label: string }[] = [
    { type: 'WeakKey', label: 'Weak key' },
    { type: 'DeprecatedAlgorithm', label: 'Deprecated algorithm' },
    { type: 'PqcOnlyBreach', label: 'PQC Only breach' },
    { type: 'OverLongValidity', label: 'Validity too long' },
    { type: 'MissingSANs', label: 'No SANs' },
    { type: 'ExpiringWithoutRenewal', label: 'Expiring, no renewal' },
    { type: 'OutlivesAlgorithmSunset', label: 'Outlives algorithm sunset' },
    { type: 'WildcardCert', label: 'Wildcard name' },
    { type: 'RenewedFromRevoked', label: 'Renewed from a revoked certificate' },
    { type: 'SharesCompromisedKey', label: 'Shares a compromised key' },
];

/** The page's name for a finding type; a type it does not know is shown as it came. */
export function findingTypeLabel(type: string): string {
    return FINDING_TYPES.find((t) => t.type === type)?.label ?? type;
}

export interface FindingsQuery {
    state: FindingState;
    /** A severity, or '' for all. */
    severity: string;
    /** A finding type, or '' for all. */
    type: string;
    page: number;
    pageSize: number;
    /** The wire form of the sort (`severity`, `-detectedAt`), or '' for the server's order. */
    sort: string;
}

/** The query string of a findings page, without the scope, which the caller appends. */
export function findingsQuery(q: FindingsQuery): string {
    const params = new URLSearchParams();
    params.set('state', q.state);
    if (q.severity) params.set('severity', q.severity);
    if (q.type) params.set('type', q.type);
    params.set('page', String(q.page));
    params.set('pageSize', String(q.pageSize));
    if (q.sort) params.set('sort', q.sort);
    return params.toString();
}

/** The last-scan line: a notice when the scan is off, has not run or failed, a plain line otherwise. */
export interface LastScanLine {
    /** warning (amber) and info (cyan) are notices; null is a plain line. */
    severity: 'warning' | 'info' | null;
    text: string;
}

/**
 * What the page says about the compliance scan above the findings, so that no findings never
 * looks the same when the scan is off or has never run. Every text names Schedules, where the
 * scan is switched on and run, and the page links that word.
 */
export function lastScanLine(scan: ComplianceScanStatus | null | undefined): LastScanLine {
    if (!scan) return { severity: null, text: '' };
    if (!scan.enabled && !scan.lastRunAt)
        return { severity: 'warning', text: 'The compliance scan is switched off and has never run, so no certificate has been checked and an empty list means nothing. Turn it on under Schedules.' };
    if (!scan.enabled)
        return { severity: 'warning', text: `The compliance scan is switched off, so no certificate is being checked. The findings are those it left on ${localDay(scan.lastRunAt)}. Turn it on under Schedules.` };
    if (!scan.lastRunAt)
        return { severity: 'info', text: 'The compliance scan is on but has not run yet, so no certificate has been checked. It runs on its schedule, and Schedules can also run it now.' };
    if (scan.lastResult === 'failed')
        return { severity: 'warning', text: `The last compliance scan, on ${localDay(scan.lastRunAt)}, failed, so the findings may be out of date. Schedules shows the error and can run the scan again.` };
    const result = scan.lastResult === 'cancelled' ? 'cancelled' : scan.lastResult === 'skipped' ? 'skipped' : 'completed';
    return { severity: null, text: `Last compliance scan: ${listDate(scan.lastRunAt)}, ${result}. Its schedule is on Schedules.` };
}

/** Splits `text` at the last `word` in it, so the page can make that word a link. `word` is empty when absent. */
export function linkParts(text: string, word: string): [string, string, string] {
    const at = text.lastIndexOf(word);
    if (at < 0) return [text, '', ''];
    return [text.slice(0, at), word, text.slice(at + word.length)];
}

/** What the table says when it has no row: never only "No findings" while the scan is off or has not run. */
export function emptyFindingsText(state: FindingState, scan: ComplianceScanStatus | null | undefined, filtered: boolean): string {
    const none = `No ${state} findings${filtered ? ' match these filters' : ''}.`;
    if (scan && !scan.enabled) return `${none} The compliance scan is switched off, so this says nothing about the certificates.`;
    if (scan && !scan.lastRunAt) return `${none} The compliance scan has not run yet.`;
    return none;
}

/** The longest reason an acceptance holds; the server refuses more. */
export const ACCEPT_REASON_MAX = 500;

/**
 * What stops the accept dialog from sending, or null. `until` is the date input's value, blank
 * for no end date; `today` is the reader's day in the same form. The end date may be today: the
 * acceptance then lasts to the end of it.
 */
export function acceptError(reason: string, until: string, today: string): string | null {
    const trimmed = reason.trim();
    if (!trimmed) return 'Give the reason for accepting this finding.';
    if (trimmed.length > ACCEPT_REASON_MAX) return `The reason is at most ${ACCEPT_REASON_MAX} characters.`;
    if (until && until < today) return 'The end date cannot be in the past.';
    return null;
}

/** The body of POST /api/v1/admin/compliance/{id}/accept: the end date as the end of that local day, or none. */
export function acceptBody(reason: string, until: string): { reason: string; until?: string } {
    const end = until ? validUntilNotAfter(until, null) : undefined;
    return end ? { reason: reason.trim(), until: end } : { reason: reason.trim() };
}

/** The lines of a finding's detail that say who accepted it, when, until when and why; none when it is not accepted. */
export function acceptanceLines(f: Pick<ComplianceFinding, 'acceptedAt' | 'acceptedByUsername' | 'acceptReason' | 'acceptedUntil'>): { label: string; value: string }[] {
    if (!f.acceptedAt) return [];
    return [
        { label: 'Accepted by', value: f.acceptedByUsername || '-' },
        { label: 'Accepted on', value: localDay(f.acceptedAt) },
        { label: 'Until', value: f.acceptedUntil ? localDay(f.acceptedUntil) : 'No end date' },
        { label: 'Reason', value: f.acceptReason || '-' },
    ];
}

/** The action a row offers: Accept for an open finding, Reopen for an accepted one, none for a closed one. */
export function rowAction(state: FindingState): 'accept' | 'reopen' | null {
    return state === 'open' ? 'accept' : state === 'accepted' ? 'reopen' : null;
}

const count = (n: number) => n.toLocaleString('en-US');

/** The line under the findings: the certificates in scope, end-entity then CA, with a link to Certificate Inventory. */
export function inScopeSentence(summary: Pick<ComplianceSummary, 'inventory' | 'caCertificates'> | null | undefined): string {
    if (!summary) return '';
    const ee = summary.inventory;
    const noun = ee.total === 1 ? 'end-entity certificate' : 'end-entity certificates';
    return `In scope: ${count(ee.total)} ${noun}, ${count(ee.active)} active, ${count(ee.expired)} expired and ${count(ee.revoked)} revoked. `
        + `${caCertificatesSentence(summary.caCertificates)} Certificate Inventory has the details.`;
}
