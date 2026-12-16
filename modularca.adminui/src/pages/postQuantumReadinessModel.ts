/**
 * The Post-Quantum Readiness page as data: the report GET /api/v1/admin/post-quantum/readiness
 * returns (schema version 2, which added the PQC Only group), and everything the page says about
 * it. Pure, so tests/modularca.web.tests covers it.
 *
 * Color is status only. A family is a neutral tag; amber marks the one thing to act on, a
 * classical key or certificate that is long-lived. The one red is C14, a certificate that breaks
 * PQC Only mode, which should never happen.
 */
import { compositeDescription } from '@shared/compositeMlDsa';
import { PQC_ONLY_N11, pqcOnlyDate } from './pqcOnly';

export type Family = 'classical' | 'postQuantum' | 'composite' | 'symmetric' | 'unknown';

export interface ExpiryCounts {
    total: number;
    within1Year: number;
    oneToThreeYears: number;
    beyond3Years: number;
    afterReferenceDate: number | null;
}

export interface AlgorithmCounts extends ExpiryCounts {
    algorithm: string;
    family: Family;
    postQuantumHalf: string | null;
    classicalHalf: string | null;
}

export interface ReadinessCa {
    id: string;
    name: string;
    label: string | null;
    spaceId: string | null;
    kind: 'root' | 'intermediate' | null;
    isSystemSigning: boolean;
    enabled: boolean;
    keyAlgorithm: string | null;
    family: Family;
    postQuantumHalf: string | null;
    classicalHalf: string | null;
    signedByAlgorithm: string | null;
    signedByFamily: Family;
    notAfter: string | null;
    liveCertificates: number;
    keyStorage: string;
}

export interface InstanceKey {
    key: string;
    algorithm: string | null;
    family: Family;
    signedByAlgorithm: string | null;
    signedByFamily: Family | null;
    notAfter: string | null;
    inUse: boolean;
    source: string;
    restsOnIt: string;
}

export interface ReadinessProtocol {
    key: string;
    name: string;
    classicalBecause: string;
    roadmapItem: string;
    waitsOn: string;
    state: 'enabled' | 'disabled' | 'notMeasured' | 'measured' | 'notVisible';
    count: number | null;
    countOf: string | null;
    /** On the TLS key exchange row, for a caller who sees the whole instance; null or absent otherwise. */
    tlsSessions?: TlsSession[] | null;
}

/** What the first TLS handshake of one kind of connection negotiated, on the node that answered. */
export interface TlsSession {
    kind: string;
    state: 'observed' | 'awaiting' | 'noTls' | 'notInUse' | 'notObservable';
    protocol: string | null;
    cipherSuite: string | null;
    keyExchangeGroup: string | null;
    keyExchangeGroupNote: string | null;
    classification: 'postQuantumHybrid' | 'postQuantum' | 'classical' | 'notKnown' | null;
    observedAt: string | null;
    detail: string | null;
}

export interface PolicyRule {
    kind: 'forbidden' | 'sunset';
    /** The certificates the rule applies to: `all`, `ca` or `endEntity`. */
    scope?: 'all' | 'ca' | 'endEntity';
    algorithm: string;
    family: Family;
    date: string | null;
    inEffect: boolean;
    liveCertificatesAfter: number | null;
}

export interface SshKeyType {
    keyType: string;
    algorithm: string;
    family: Family;
    count: number;
    enabled: number;
}

/** A CA PQC Only mode stops: it issues nothing new in its scope. */
export interface PqcOnlyStoppedCa {
    caId: string;
    name: string;
    stopped: 'classicalKey' | 'classicalChain';
    key: string;
    classicalAbove: string | null;
    enabled: boolean;
    notAfter: string;
    liveCertificates: number;
    lastExpiry: string | null;
    ocspResponderNotAfter: string | null;
}

/** An unresolved breach finding of the compliance scan. */
export interface PqcOnlyBreachItem {
    certificateId: string;
    serialNumber: string;
    subject: string;
    detectedAt: string;
    description: string;
}

/** PQC Only mode for the instance (spaceId null) or one space. */
export interface PqcOnlyScope {
    spaceId: string | null;
    name: string;
    on: boolean;
    since: string | null;
    source: 'instance' | 'space' | 'both' | null;
    stoppedCaCount: number;
    stoppedCas: PqcOnlyStoppedCa[];
    classicalBeforeMode: number;
    classicalBeforeModeLastExpiry: string | null;
    breaches: number;
    breachItems: PqcOnlyBreachItem[];
}

/** The report's PQC Only group (schema version 2). */
export interface PqcOnlyGroup {
    basis: string;
    anyOn: boolean;
    scopes: PqcOnlyScope[];
    consoleCertificate: {
        certificateId: string;
        serialNumber: string;
        subject: string;
        key: string;
        caName: string | null;
        notAfter: string;
        issuedInMode: boolean;
    } | null;
    breachScan: { basis: string; enabled: boolean; lastRunAt: string | null };
}

export interface ReadinessReport {
    schemaVersion: number;
    generatedAt: string;
    scope: { visibility: 'instance' | 'scoped'; caId: string | null; spaceId: string | null };
    summary: {
        casClassical: number;
        casPostQuantum: number;
        casComposite: number;
        casUnknown: number;
        liveCertificatesClassical: number;
        liveCertificatesPostQuantum: number;
        liveCertificatesUnknown: number;
        classicalCertificatesBeyond3Years: number;
        storedKeysRsaWrapped: number | null;
    };
    cas: { basis: string; total: number; classical: number; postQuantum: number; composite: number; unknown: number; items: ReadinessCa[] };
    certificates: {
        basis: string;
        oneYearFrom: string;
        threeYearsFrom: string;
        referenceDate: string | null;
        referenceSource: 'request' | 'sunsetRule' | 'none';
        all: ExpiryCounts;
        classical: ExpiryCounts;
        postQuantum: ExpiryCounts;
        unknown: ExpiryCounts;
        bySubjectKey: AlgorithmCounts[];
        bySigningAlgorithm: AlgorithmCounts[];
    };
    storedKeys: { basis: string; awaitingRewrap: number; onCertificates: number; onRequests: number; rsaWrapped: number; wrapNotKnown: number } | null;
    instanceKeys: {
        basis: string;
        items: InstanceKey[];
        sealedSecrets: { basis: string; onRecord: number; underSignerKeyAlone: number | null };
    } | null;
    sshCas: { basis: string; total: number; classical: number; items: SshKeyType[] };
    protocols: { basis: string; items: ReadinessProtocol[] };
    algorithmPolicy: {
        basis: string;
        enforced: boolean;
        rules: PolicyRule[];
        earliestClassicalSunset: string | null;
        certificatesOutlivingClassicalSunset: number | null;
    };
    /** Absent from a server older than schema version 2. */
    pqcOnly?: PqcOnlyGroup;
}

/** The page's own sentences, in one place so their length and wording are tested. */
export const TEXT = {
    title: 'Post-Quantum Readiness',
    intro: 'What on this instance rests on classical public-key cryptography (RSA, ECDSA, EdDSA), what is already post-quantum, and what cannot move yet. Counted from the instance\'s own records; nothing here changes anything.',
    scopedNotice: 'You are seeing the certificate authorities you hold certificate access to. The instance\'s own keys, its stored keys and its passkey count belong to the whole instance and are not shown in this scope.',
    dateLabel: 'Count certificates still valid after',
    dateHint: 'Leave it empty to use the earliest sunset date of a classical algorithm.',
    cas: {
        title: 'Certificate Authorities',
        says: 'Each X.509 CA by the key of its current certificate. A composite key is post-quantum with a classical half.',
        empty: 'No certificate authorities in this scope',
    },
    bySubjectKey: {
        title: 'Live Certificates by Key',
        says: 'Unexpired, unrevoked end-entity certificates by the algorithm of their own key, as the request behind each one records it.',
        empty: 'No live certificates in this scope',
    },
    bySigningAlgorithm: {
        title: 'Live Certificates by Signing Algorithm',
        says: 'The same certificates by the key of the CA certificate that signed them.',
        empty: 'No live certificates in this scope',
    },
    policy: {
        title: 'Algorithm Policy',
        says: 'What the certificate policy forbids now and what it sunsets, with the live certificates still valid after each sunset date.',
        empty: 'No forbidden algorithm and no sunset rule',
    },
    storedKeys: {
        title: 'Stored Private Keys',
        says: 'Stored end-entity keys the start-time re-wrap has not yet moved to the passphrase-derived wrap.',
        empty: 'No stored keys',
    },
    instanceKeys: {
        title: 'This Instance\'s Own Keys',
        says: 'The keys the instance itself depends on, and what rests on each.',
        empty: 'No keys read',
    },
    ssh: {
        title: 'SSH CA Keys',
        says: 'SSH CA keys by key type. Every type the product offers is classical; no post-quantum SSH key type exists in it yet.',
        empty: 'No SSH CA keys in this scope',
    },
    pqcOnly: {
        title: 'PQC Only',
        says: 'Where PQC Only mode is on, the CAs it stops, the classical certificates issued before it, and any certificate that breaks it.',
        /** N13, notice (cyan). */
        n13: 'PQC Only covers CA keys and certificates. TLS key exchange, DPoP, passkeys and the signer channel are classical by protocol, and ACME account keys are whatever each client chose, classical or ML-DSA. They are reported separately below.',
        /** N11, notice (cyan), beside the console certificate. */
        n11: PQC_ONLY_N11,
        stoppedTitle: 'CAs PQC Only Stops',
        stoppedEmpty: 'No CA in a PQC Only scope is stopped',
        breachTitle: 'Breaches',
        breachEmpty: 'No breach found',
    },
    protocols: {
        title: 'Classical by Design',
        says: 'Protocols and features that cannot be post-quantum yet: why, and what each waits on. The TLS row shows what this node\'s connections negotiated.',
        empty: 'Nothing listed',
    },
} as const;

/** A family as a tag names it. */
export function familyLabel(family: Family | null | undefined): string {
    switch (family) {
        case 'classical': return 'Classical';
        case 'postQuantum': return 'Post-quantum';
        case 'composite': return 'Composite';
        case 'symmetric': return 'Symmetric';
        default: return 'Not known';
    }
}

/** An algorithm as a table names it: a composite by both halves, anything else as it came, and a dash for none. */
export function algorithmLabel(algorithm: string | null | undefined, halves?: { postQuantumHalf?: string | null; classicalHalf?: string | null }): string {
    if (!algorithm) return '—';
    if (halves?.postQuantumHalf && halves.classicalHalf) return `${halves.postQuantumHalf} with ${halves.classicalHalf}`;
    return compositeDescription(algorithm);
}

/** A date as the page writes it, in UTC so a sunset date reads as the day it names. */
export function formatDay(value: string | null | undefined): string {
    if (!value) return '—';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '—';
    return date.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' });
}

/** The same instant as the yyyy-MM-dd a date input holds. */
export function isoDay(value: string | null | undefined): string {
    if (!value) return '';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '' : date.toISOString().slice(0, 10);
}

/** A count as the page writes it. */
export const formatCount = (n: number | null | undefined): string => (n == null ? '—' : n.toLocaleString('en-US'));

/**
 * The date to ask with: what the date box holds once it is a whole date of this millennium, and
 * nothing before that. A date box reports 0002, 0020 and 0203 on the way to 2030; none of them is asked for.
 */
export function wholeDate(entered: string): string {
    return /^2\d{3}-\d{2}-\d{2}$/.test(entered) ? entered : '';
}

/** The query the page asks with: the console's scope, then the date when one is entered. */
export function readinessQuery(scopeQuery: string, outlives: string): string {
    const date = wholeDate(outlives);
    return date ? `${scopeQuery}${scopeQuery ? '&' : '?'}outlives=${date}` : scopeQuery;
}

/** One count of a figure that holds several, with the word that says what it counts. */
export interface FigurePart {
    count: string;
    label: string;
}

export interface SummaryFigure {
    key: string;
    label: string;
    /** The figure as one line of text: for a figure with parts, each count followed by its word. */
    value: string;
    /** Set for a figure of several counts, so each is read with its own word. */
    parts?: FigurePart[];
    sub: string;
    /** `warn` where the figure is something to act on; `neutral` otherwise. */
    tone: 'neutral' | 'warn';
}

/** A figure's parts and its one-line value: "0 classical · 3 post-quantum". */
function split(parts: FigurePart[]): Pick<SummaryFigure, 'value' | 'parts'> {
    return { parts, value: parts.map((p) => `${p.count} ${p.label}`).join(' · ') };
}

/** The figures at the top of the page. The stored-key figure is left out of a scoped view. */
export function summaryFigures(report: ReadinessReport): SummaryFigure[] {
    const s = report.summary;
    const postQuantumCas = s.casPostQuantum + s.casComposite;
    const caNotes = [
        s.casComposite > 0 ? `post-quantum includes composite: ${formatCount(s.casComposite)}` : '',
        s.casUnknown > 0 ? `not read: ${formatCount(s.casUnknown)}` : '',
    ].filter(Boolean);
    const figures: SummaryFigure[] = [
        {
            key: 'cas', label: 'CAs', ...split([{ count: formatCount(s.casClassical), label: 'classical' }, { count: formatCount(postQuantumCas), label: 'post-quantum' }]),
            sub: caNotes.join('; '), tone: 'neutral',
        },
        {
            key: 'certificates', label: 'Live certificates',
            ...split([{ count: formatCount(s.liveCertificatesClassical), label: 'classical' }, { count: formatCount(s.liveCertificatesPostQuantum), label: 'post-quantum' }]),
            sub: s.liveCertificatesUnknown > 0 ? `not known: ${formatCount(s.liveCertificatesUnknown)}` : '', tone: 'neutral',
        },
        {
            key: 'longLived', label: 'Classical certificates beyond 3 years', value: formatCount(s.classicalCertificatesBeyond3Years),
            sub: 'classical key or classical CA', tone: s.classicalCertificatesBeyond3Years > 0 ? 'warn' : 'neutral',
        },
    ];
    if (s.storedKeysRsaWrapped != null)
        figures.push({
            key: 'storedKeys', label: 'Stored keys still RSA-wrapped', value: formatCount(s.storedKeysRsaWrapped),
            sub: 'readable from any old copy of the database', tone: s.storedKeysRsaWrapped > 0 ? 'warn' : 'neutral',
        });
    return figures;
}

/** Whether a row of certificate counts is classical and long-lived: the cell that is amber. */
export function longLivedClassical(row: { family: Family; beyond3Years: number }): boolean {
    return row.family === 'classical' && row.beyond3Years > 0;
}

/** Whether a CA is classical with a certificate that runs three years or more from when the report was taken. */
export function caLongLivedClassical(ca: Pick<ReadinessCa, 'family' | 'notAfter'>, threeYearsFrom: string): boolean {
    if (ca.family !== 'classical' || !ca.notAfter) return false;
    return new Date(ca.notAfter).getTime() >= new Date(threeYearsFrom).getTime();
}

/** The tags beside a CA's name. */
export function caTags(ca: Pick<ReadinessCa, 'kind' | 'isSystemSigning' | 'enabled'>): string[] {
    const tags: string[] = [];
    if (ca.kind === 'root') tags.push('Root');
    if (ca.kind === 'intermediate') tags.push('Intermediate');
    if (ca.isSystemSigning) tags.push('System signing');
    if (!ca.enabled) tags.push('Disabled');
    return tags;
}

/** The header of the column that counts against the reference date, or null when there is no date. */
export function referenceHeader(referenceDate: string | null): string | null {
    return referenceDate ? `Valid after ${formatDay(referenceDate)}` : null;
}

/** One sentence on where the reference date came from. */
export function referenceSentence(certificates: Pick<ReadinessReport['certificates'], 'referenceDate' | 'referenceSource'>): string {
    if (!certificates.referenceDate) return 'No date to count against: enter one, or set a sunset rule for a classical algorithm in Settings.';
    return certificates.referenceSource === 'request'
        ? `Counting certificates still valid after ${formatDay(certificates.referenceDate)}, the date entered.`
        : `Counting certificates still valid after ${formatDay(certificates.referenceDate)}, the earliest sunset date of a classical algorithm.`;
}

const TLS_KIND_NAMES: Readonly<Record<string, string>> = {
    console: 'Console',
    signer: 'Signer',
    database: 'Database',
    smtp: 'Mail server',
    ldap: 'Directory',
    outboundHttp: 'Outgoing HTTPS',
};

const TLS_CLASS_NAMES: Readonly<Record<string, string>> = {
    postQuantumHybrid: 'post-quantum hybrid',
    postQuantum: 'post-quantum',
    classical: 'classical',
};

/** The kinds the row always names; the others are named once they have made a connection. */
const TLS_KINDS_ALWAYS_SHOWN = ['console', 'signer', 'database'];

/** What one kind of connection negotiated, in a few words. */
export function tlsSessionSummary(session: TlsSession): string {
    switch (session.state) {
        case 'observed': {
            const protocol = `${session.protocol ?? 'TLS'}${session.kind === 'database' ? ' (from the server\'s view)' : ''}`;
            if (session.keyExchangeGroup) {
                const named = session.classification ? TLS_CLASS_NAMES[session.classification] : undefined;
                return `${protocol}, ${session.keyExchangeGroup}${named ? ` (${named})` : ''}`;
            }
            return session.classification === 'classical' ? `${protocol}, classical` : `${protocol}, group not exposed`;
        }
        case 'noTls': return 'no TLS';
        case 'notInUse': return 'not in use';
        case 'notObservable': return 'cannot be observed';
        default: return 'no connection yet';
    }
}

/** The TLS key exchange row's sentence: one clause per kind of connection. */
export function tlsSessionsSentence(sessions: readonly TlsSession[]): string {
    return sessions
        .filter((s) => TLS_KINDS_ALWAYS_SHOWN.includes(s.kind) || s.state === 'observed' || s.state === 'noTls')
        .map((s) => `${TLS_KIND_NAMES[s.kind] ?? s.kind}: ${tlsSessionSummary(s)}.`)
        .join(' ');
}

/** What a protocol row says of this instance. */
export function protocolState(protocol: Pick<ReadinessProtocol, 'state' | 'count' | 'countOf' | 'tlsSessions'>): string {
    const counted = protocol.count != null && protocol.countOf ? `${protocol.countOf}: ${formatCount(protocol.count)}` : '';
    switch (protocol.state) {
        case 'enabled': return counted ? `Enabled. ${counted}` : 'Enabled';
        case 'disabled': return counted && protocol.count! > 0 ? `Disabled. ${counted}` : 'Disabled';
        case 'measured': return protocol.tlsSessions?.length ? tlsSessionsSentence(protocol.tlsSessions) : 'Measured';
        case 'notMeasured': return protocol.tlsSessions?.length ? `Nothing measured yet. ${tlsSessionsSentence(protocol.tlsSessions)}` : 'Not measured by this report';
        default: return 'Not shown in this scope';
    }
}

export interface InstanceKeyRow extends InstanceKey { name: string }

const INSTANCE_KEY_NAMES: Readonly<Record<string, string>> = {
    systemSigningKey: 'System signing key',
    journalCheckpointKey: 'Journal checkpoint key',
    webTlsKey: 'Web TLS key',
    signerChannelIdentity: 'Signer channel identity',
    sessionTokenKey: 'Session token key',
};

/** The instance's keys with the name the page gives each; a key the page does not know keeps the name it came with. */
export function instanceKeyRows(keys: readonly InstanceKey[]): InstanceKeyRow[] {
    return keys.map((k) => ({ ...k, name: INSTANCE_KEY_NAMES[k.key] ?? k.key }));
}

/** How the page says an instance key's algorithm is known. */
export function instanceKeyAlgorithm(key: Pick<InstanceKey, 'algorithm' | 'source' | 'inUse'>): string {
    if (!key.algorithm) return 'Not read';
    return key.source === 'rule' ? `${key.algorithm} (by rule)` : key.algorithm;
}

export interface CountRow { key: string; label: string; count: number; warn: boolean }

/** The stored-key counts as rows. */
export function storedKeyRows(stored: NonNullable<ReadinessReport['storedKeys']>): CountRow[] {
    return [
        { key: 'awaiting', label: 'Awaiting the re-wrap', count: stored.awaitingRewrap, warn: false },
        { key: 'certificates', label: 'Of those, on certificates', count: stored.onCertificates, warn: false },
        { key: 'requests', label: 'Of those, on requests', count: stored.onRequests, warn: false },
        { key: 'rsa', label: 'Still wrapped with RSA-OAEP', count: stored.rsaWrapped, warn: stored.rsaWrapped > 0 },
        { key: 'notKnown', label: 'Wrapping CA not on record', count: stored.wrapNotKnown, warn: false },
    ];
}

/** One sentence on the secrets sealed under the system signing key. */
export function sealedSecretsSentence(sealed: NonNullable<ReadinessReport['instanceKeys']>['sealedSecrets']): string {
    const base = `Sealed secrets on record: ${formatCount(sealed.onRecord)} (secret settings and CMP shared secrets).`;
    return sealed.underSignerKeyAlone == null
        ? `${base} How many still rest on the system signing key alone was not read.`
        : `${base} Still sealed under a key derived from the system signing key alone: ${formatCount(sealed.underSignerKeyAlone)}.`;
}

/** One sentence under the policy table. */
export function policySentence(policy: ReadinessReport['algorithmPolicy']): string {
    const enforced = policy.enforced ? '' : ' The certificate policy is switched off, so none of this is enforced at issuance.';
    if (policy.earliestClassicalSunset == null || policy.certificatesOutlivingClassicalSunset == null)
        return `No sunset rule names a classical algorithm.${enforced}`;
    return `Classical certificates that outlive their sunset: ${formatCount(policy.certificatesOutlivingClassicalSunset)}. `
        + `The earliest sunset of a classical algorithm is ${formatDay(policy.earliestClassicalSunset)}.${enforced}`;
}

/** A policy rule's first cell and its date cell. */
export function policyRuleLabels(rule: Pick<PolicyRule, 'kind' | 'date' | 'inEffect'>): { rule: string; date: string; inEffect: string } {
    return {
        rule: rule.kind === 'forbidden' ? 'Forbidden' : 'Sunset',
        date: rule.kind === 'forbidden' ? 'Now' : formatDay(rule.date),
        inEffect: rule.inEffect ? 'Yes' : 'No',
    };
}

/** A scope as the PQC Only table names it. */
export const pqcOnlyScopeName = (scope: Pick<PqcOnlyScope, 'spaceId' | 'name'>): string => (scope.spaceId ? scope.name : 'Instance');

/** Whether a scope is in the mode and since when, with where the mode comes from for a space. */
export function pqcOnlyScopeState(scope: Pick<PqcOnlyScope, 'spaceId' | 'on' | 'since' | 'source'>): string {
    if (!scope.on || !scope.since) return 'Off';
    const from = scope.spaceId && scope.source === 'instance' ? ' (instance)' : scope.spaceId && scope.source === 'both' ? ' (space and instance)' : '';
    return `On since ${pqcOnlyDate(scope.since)}${from}`;
}

/** C14, critical (red): certificates of a scope that break the mode. */
export function pqcOnlyC14(count: number, scope: Pick<PqcOnlyScope, 'spaceId' | 'name'>): string {
    const where = scope.spaceId ? `space '${scope.name}'` : 'the instance';
    return count === 1
        ? `1 certificate issued in ${where} since PQC Only was turned on is not post-quantum. This should not happen: report it, and revoke it unless you know why it exists.`
        : `${formatCount(count)} certificates issued in ${where} since PQC Only was turned on are not post-quantum. This should not happen: report it, and revoke them unless you know why they exist.`;
}

/** One C14 per scope in the mode with breaches, in the report's order. */
export function pqcOnlyBreachNotices(group: PqcOnlyGroup | null | undefined): { key: string; text: string }[] {
    return (group?.scopes ?? [])
        .filter((s) => s.on && s.breaches > 0)
        .map((s) => ({ key: s.spaceId ?? 'instance', text: pqcOnlyC14(s.breaches, s) }));
}

/** Why a CA stops, as its row says it. */
export function pqcOnlyStoppedReason(ca: Pick<PqcOnlyStoppedCa, 'stopped' | 'classicalAbove'>): string {
    if (ca.stopped === 'classicalKey') return 'Classical key';
    return ca.classicalAbove ? `Under a classical CA (${ca.classicalAbove})` : 'Under a classical CA';
}

/** A stopped CA with the scope it belongs to, for the one table that lists them all. */
export interface PqcOnlyStoppedRow extends PqcOnlyStoppedCa { scope: string }

/** Every stopped CA of the scopes in the mode, each with its scope's name. */
export function pqcOnlyStoppedRows(group: PqcOnlyGroup | null | undefined): PqcOnlyStoppedRow[] {
    return (group?.scopes ?? []).filter((s) => s.on).flatMap((s) => s.stoppedCas.map((ca) => ({ ...ca, scope: pqcOnlyScopeName(s) })));
}

/** A breach with the scope it was counted in. */
export interface PqcOnlyBreachRow extends PqcOnlyBreachItem { scope: string; key: string }

/** Every breach of the scopes in the mode, each with its scope's name. */
export function pqcOnlyBreachRows(group: PqcOnlyGroup | null | undefined): PqcOnlyBreachRow[] {
    return (group?.scopes ?? []).filter((s) => s.on).flatMap((s) =>
        s.breachItems.map((b) => ({ ...b, scope: pqcOnlyScopeName(s), key: `${s.spaceId ?? 'instance'}-${b.certificateId}` })));
}

/** The classical certificates issued before the mode, as the scope table's cell says them. */
export function pqcOnlyBeforeModeText(scope: Pick<PqcOnlyScope, 'on' | 'classicalBeforeMode' | 'classicalBeforeModeLastExpiry'>): string {
    if (!scope.on) return '—';
    if (scope.classicalBeforeMode === 0) return 'None';
    return `${formatCount(scope.classicalBeforeMode)}, the last expiring ${formatDay(scope.classicalBeforeModeLastExpiry)}`;
}

/** One sentence on where the breach counts come from. */
export function pqcOnlyBreachScanSentence(scan: PqcOnlyGroup['breachScan']): string {
    if (!scan.enabled) return 'The compliance scan is switched off, so breaches are not looked for. Turn it on in Settings.';
    if (!scan.lastRunAt) return 'Breaches are found by the compliance scan, which has not run yet.';
    return `Breaches are found by the compliance scan, last run ${formatDay(scan.lastRunAt)}.`;
}

/** The console certificate's line under N11. */
export function pqcOnlyConsoleCertificateText(certificate: NonNullable<PqcOnlyGroup['consoleCertificate']>): string {
    const ca = certificate.caName ? ` from ${certificate.caName}` : '';
    return `${certificate.subject}: ${certificate.key}${ca}, expires ${formatDay(certificate.notAfter)}.`;
}
