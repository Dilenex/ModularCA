/**
 * The Post-Quantum Readiness page as data: the report GET /api/v1/admin/post-quantum/readiness
 * returns (schema version 3), the next steps it leads to, and everything the page says about it.
 * Pure, so tests/modularca.web.tests covers it.
 *
 * Color is status only. A family is a neutral tag; amber marks the one thing to act on, a
 * classical key or certificate that is long-lived. The one red is C14, a certificate that breaks
 * PQC Only mode, which should never happen.
 */
import { compositeDescription } from '@shared/compositeMlDsa';
import { localDay } from './listDisplay';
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

/** The live certificates of one key algorithm signed with one algorithm (schema version 3). */
export interface KeySignerCounts extends ExpiryCounts {
    algorithm: string;
    family: Family;
    postQuantumHalf: string | null;
    classicalHalf: string | null;
    signedByAlgorithm: string;
    signedByFamily: Family;
    signedByPostQuantumHalf: string | null;
    signedByClassicalHalf: string | null;
    /** `classical` when either family is, `postQuantum` when both are post-quantum or composite, otherwise `unknown`. */
    exposure: Family;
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
        /** Absent from a server older than schema version 3. */
        byKeyAndSigner?: KeySignerCounts[];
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
    /** The intro when the page shows less than the whole instance: a CA or space in the Scope menu, or a scoped viewer. */
    introScoped: 'What in this scope rests on classical public-key cryptography (RSA, ECDSA, EdDSA), what is already post-quantum, and what cannot move yet. Counted from the instance\'s own records; nothing here changes anything.',
    scopedNotice: 'You are seeing the certificate authorities you hold certificate access to. The instance\'s own keys, its stored keys and its passkey count belong to the whole instance and are not shown in this scope.',
    dateLabel: 'Count certificates still valid after',
    cas: {
        title: 'Certificate Authorities',
        says: 'Each X.509 CA by the key of its current certificate. A composite key is post-quantum with a classical half.',
        empty: 'No certificate authorities in this scope',
    },
    certificates: {
        title: 'Live Certificates',
        says: 'Unexpired, unrevoked end-entity certificates by their own key, as their request records it, and the key that signed them. Either one classical makes the certificate classical.',
        empty: 'No live certificates in this scope',
    },
    policy: {
        title: 'Algorithm Policy',
        says: 'What the certificate policy forbids now and what it sunsets, with the live certificates still valid after each sunset date.',
        empty: 'No forbidden algorithm and no sunset rule',
    },
    storedKeys: {
        title: 'Stored Private Keys',
        says: 'Stored end-entity keys waiting to be re-encrypted under the passphrase-derived key, which each start of the node does while the signer is unlocked.',
        empty: 'No stored keys',
        none: 'none waiting to be re-encrypted',
    },
    instanceKeys: {
        title: 'This Instance\'s Own Keys',
        says: 'The keys the instance itself depends on, and what each one protects.',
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
        off: 'off for the instance and every space in view',
    },
    protocols: {
        title: 'Classical by Design',
        says: 'Protocols and features that cannot be post-quantum yet: why, and what each waits on. The TLS row shows what this node\'s connections negotiated.',
        empty: 'Nothing listed',
    },
    nextSteps: {
        title: 'Next Steps',
        done: 'Nothing left to move',
        doneInScope: 'Nothing left to move in this scope',
        /** Followed by a link that opens Classical by Design and scrolls to it. */
        doneNote: 'What cannot move yet, and why, is under',
        failed: 'Not known: the report did not load',
        loading: 'Reading the report...',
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

/** What a cell holds when it has no value, as on the console's other tables. */
export const NO_VALUE = '-';

/** An algorithm as a table names it: a composite by both halves, anything else as it came, and a dash for none. */
export function algorithmLabel(algorithm: string | null | undefined, halves?: { postQuantumHalf?: string | null; classicalHalf?: string | null }): string {
    if (!algorithm) return NO_VALUE;
    if (halves?.postQuantumHalf && halves.classicalHalf) return `${halves.postQuantumHalf} with ${halves.classicalHalf}`;
    return compositeDescription(algorithm);
}

/** A certificate's date or the time of a run: the reader's own day, as on the certificate and CA pages. */
export const formatLocalDay = (value: string | null | undefined): string => localDay(value, NO_VALUE);

/**
 * A policy or reference date: a whole day, which the server sends as its first instant in UTC. It
 * is read in UTC so it names the day set wherever the reader is. An instant, such as when the
 * report was counted, is the reader's local time instead ({@link countedLine}).
 */
export function formatDay(value: string | null | undefined): string {
    if (!value) return NO_VALUE;
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return NO_VALUE;
    return date.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', timeZone: 'UTC' });
}

/** The same instant as the yyyy-MM-dd a date input holds. */
export function isoDay(value: string | null | undefined): string {
    if (!value) return '';
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? '' : date.toISOString().slice(0, 10);
}

/** A count as the page writes it. */
export const formatCount = (n: number | null | undefined): string => (n == null ? NO_VALUE : n.toLocaleString('en-US'));

/**
 * The line under the report: when it was counted, in the reader's local time as the console writes
 * a time ("Dec 18, 2026, 05:40 PM", no seconds), and how long a report is kept.
 */
export function countedLine(generatedAt: string): string {
    const d = new Date(generatedAt);
    const when = Number.isNaN(d.getTime())
        ? NO_VALUE
        : d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    return `Counted ${when}. A report is kept for up to one minute, so a change may take that long to show.`;
}

/**
 * Whether the page shows the whole instance: no CA or space picked in the Scope menu, and a viewer
 * who sees every CA. Before the report loads only the menu is known.
 */
export function instanceWide(consoleScoped: boolean, scope?: ReadinessReport['scope'] | null): boolean {
    if (consoleScoped) return false;
    if (!scope) return true;
    return scope.visibility === 'instance' && !scope.caId && !scope.spaceId;
}

/** The intro under the title, which says "this instance" only when the page shows all of it. */
export const pageIntro = (wide: boolean): string => (wide ? TEXT.intro : TEXT.introScoped);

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

/** The one hint line under the date field: what the date does, and where the date counted comes from when none is entered. */
export function dateHintLine(certificates: Pick<ReadinessReport['certificates'], 'referenceDate' | 'referenceSource'>): string {
    if (certificates.referenceSource === 'request' && certificates.referenceDate)
        return 'Adds a column of the live certificates still valid after this date.';
    if (certificates.referenceDate)
        return `Left empty, it is ${formatDay(certificates.referenceDate)}, the earliest sunset date of a classical algorithm.`;
    return 'For a deadline, such as the day classical keys must be gone: adds a column of the live certificates still valid after it.';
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
        { key: 'awaiting', label: 'Waiting to be re-encrypted', count: stored.awaitingRewrap, warn: false },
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
    if (!scope.on) return NO_VALUE;
    if (scope.classicalBeforeMode === 0) return 'None';
    return `${formatCount(scope.classicalBeforeMode)}, the last expiring ${formatLocalDay(scope.classicalBeforeModeLastExpiry)}`;
}

/** One sentence on where the breach counts come from. */
export function pqcOnlyBreachScanSentence(scan: PqcOnlyGroup['breachScan']): string {
    if (!scan.enabled) return 'The compliance scan is switched off, so breaches are not looked for. Turn it on in Settings.';
    if (!scan.lastRunAt) return 'Breaches are found by the compliance scan, which has not run yet.';
    return `Breaches are found by the compliance scan, last run ${formatLocalDay(scan.lastRunAt)}.`;
}

/** The console certificate's line under N11. */
export function pqcOnlyConsoleCertificateText(certificate: NonNullable<PqcOnlyGroup['consoleCertificate']>): string {
    const ca = certificate.caName ? ` from ${certificate.caName}` : '';
    return `${certificate.subject}: ${certificate.key}${ca}, expires ${formatLocalDay(certificate.notAfter)}.`;
}

/** The rows of the one certificate table: each pair of key and signing algorithm, classical rows first as the server sorts them. */
export function keySignerRows(certificates: Pick<ReadinessReport['certificates'], 'byKeyAndSigner'>): KeySignerCounts[] {
    return certificates.byKeyAndSigner ?? [];
}

/** One step of the next-steps list: what to do, and where it is done. */
export interface NextStep {
    key: string;
    /** `critical` for a breach of PQC Only; `warning` for something to move; `unknown` for something the report could not read. */
    tone: 'critical' | 'warning' | 'unknown';
    text: string;
    to: string;
    linkText: string;
    /** For a step about several CAs: each one's page. */
    links?: { text: string; to: string }[];
}

export interface NextSteps {
    headline: string;
    /** Nothing left to move, and nothing left unread. */
    done: boolean;
    steps: NextStep[];
}

const things = (n: number, one: string, many: string) => `${formatCount(n)} ${n === 1 ? one : many}`;

/** The most CAs a step names one by one. */
const NAMED_CAS = 5;

/**
 * What to do next, most pressing first: breaches of PQC Only, a breach scan that is off or has
 * not run while the mode is on, classical CAs to re-key, classical certificates to reissue, stored
 * keys and sealed secrets that still wait, and then whatever the report could not read. "Nothing
 * left to move" only when the list is empty: never while the report did not load, a breach
 * exists, breaches are not looked for, or a part could not be read.
 */
export function nextSteps(report: ReadinessReport | null, loadFailed = false): NextSteps {
    if (!report) return { headline: loadFailed ? TEXT.nextSteps.failed : TEXT.nextSteps.loading, done: false, steps: [] };
    const steps: NextStep[] = [];
    const s = report.summary;
    const pqcOnly = report.pqcOnly;

    const breaches = (pqcOnly?.scopes ?? []).filter((sc) => sc.on).reduce((n, sc) => n + sc.breaches, 0);
    if (breaches > 0)
        steps.push({ key: 'breaches', tone: 'critical', text: `${things(breaches, 'certificate breaks', 'certificates break')} PQC Only: revoke ${breaches === 1 ? 'it' : 'them'}`, to: '/intel/compliance', linkText: 'Compliance' });
    if (pqcOnly?.anyOn && !pqcOnly.breachScan.enabled)
        steps.push({ key: 'scan-off', tone: 'warning', text: 'The compliance scan is off, so breaches of PQC Only are not looked for: turn it on', to: '/settings?tab=Certificates', linkText: 'Compliance Scan in Settings' });
    else if (pqcOnly?.anyOn && !pqcOnly.breachScan.lastRunAt)
        steps.push({ key: 'scan-never', tone: 'unknown', text: 'The compliance scan has not run yet, so breaches of PQC Only are not known', to: '/intel/compliance', linkText: 'Compliance' });

    const classicalCas = report.cas.items.filter((ca) => ca.family === 'classical');
    const casClassical = Math.max(s.casClassical, classicalCas.length);
    if (casClassical > 0) {
        const one = classicalCas.length === 1 ? classicalCas[0] : null;
        steps.push({
            key: 'cas', tone: 'warning', text: `${things(casClassical, 'classical CA', 'classical CAs')}: re-key ${casClassical === 1 ? 'it' : 'them'} to a post-quantum key`,
            to: one ? `/authorities/manage/${encodeURIComponent(one.id)}` : '/authorities/manage',
            linkText: one ? one.name : 'Certificate Authorities',
            ...(one || classicalCas.length === 0 ? {} : {
                links: classicalCas.slice(0, NAMED_CAS).map((ca) => ({ text: ca.name, to: `/authorities/manage/${encodeURIComponent(ca.id)}` })),
            }),
        });
    }
    if (s.liveCertificatesClassical > 0)
        steps.push({
            key: 'certificates', tone: 'warning',
            text: `${things(s.liveCertificatesClassical, 'live certificate is', 'live certificates are')} classical: reissue ${s.liveCertificatesClassical === 1 ? 'it' : 'them'} under a post-quantum CA with Bulk Reissue, on each CA's page`,
            to: '/authorities/manage', linkText: 'Certificate Authorities',
        });
    if (report.storedKeys && report.storedKeys.awaitingRewrap > 0)
        steps.push({
            key: 'stored-keys', tone: 'warning',
            text: `${things(report.storedKeys.awaitingRewrap, 'stored key is', 'stored keys are')} waiting to be re-encrypted: the next start of the node does it while the signer is unlocked`,
            to: '/audit?actionType=StoredKeyRewrapRun', linkText: 'Why a key was left, in Audit Logs',
        });
    const sealed = report.instanceKeys?.sealedSecrets;
    if (sealed && (sealed.underSignerKeyAlone ?? 0) > 0)
        steps.push({
            key: 'sealed-secrets', tone: 'warning',
            text: `${things(sealed.underSignerKeyAlone!, 'sealed secret rests', 'sealed secrets rest')} on the system signing key alone: the next start of the node re-seals ${sealed.underSignerKeyAlone === 1 ? 'it' : 'them'} while the signer is unlocked`,
            to: '/audit?actionType=SealedSecretResealRun', linkText: 'Why a secret was left, in Audit Logs',
        });

    if (s.casUnknown > 0)
        steps.push({ key: 'cas-unknown', tone: 'unknown', text: `${things(s.casUnknown, 'CA has a key', 'CAs have keys')} that could not be read`, to: '/authorities/manage', linkText: 'Certificate Authorities' });
    if (s.liveCertificatesUnknown > 0)
        steps.push({ key: 'certificates-unknown', tone: 'unknown', text: `${things(s.liveCertificatesUnknown, 'live certificate has', 'live certificates have')} no key or issuer on record, so ${s.liveCertificatesUnknown === 1 ? 'it is' : 'they are'} not known to be post-quantum`, to: '/intel/inventory', linkText: 'Certificate Inventory' });
    for (const key of instanceKeyRows(report.instanceKeys?.items ?? []).filter((k) => k.inUse && !k.algorithm))
        steps.push({ key: `instance-key-${key.key}`, tone: 'unknown', text: `The ${key.name.toLowerCase()} could not be read`, to: `#${PQ_ANCHORS.instanceKeys}`, linkText: TEXT.instanceKeys.title });
    if (sealed && sealed.underSignerKeyAlone == null)
        steps.push({ key: 'sealed-unknown', tone: 'unknown', text: 'Whether sealed secrets still rest on the system signing key alone was not read', to: `#${PQ_ANCHORS.instanceKeys}`, linkText: TEXT.instanceKeys.title });

    if (steps.length === 0)
        return { headline: report.scope.visibility === 'scoped' ? TEXT.nextSteps.doneInScope : TEXT.nextSteps.done, done: true, steps };
    return { headline: TEXT.nextSteps.title, done: false, steps };
}

/** The ids of the page's sections, for links from the next steps. */
export const PQ_ANCHORS = {
    nextSteps: 'pq-next-steps',
    certificates: 'pq-certificates',
    instanceKeys: 'pq-instance-keys',
    storedKeys: 'pq-stored-keys',
    protocols: 'pq-classical-by-design',
} as const;

/** The one line a section shrinks to when it has nothing to report, or null when it has something. */
export interface SectionLines {
    pqcOnly: string | null;
    cas: string | null;
    certificates: string | null;
    policy: string | null;
    storedKeys: string | null;
    ssh: string | null;
}

export function sectionLines(report: ReadinessReport): SectionLines {
    return {
        pqcOnly: report.pqcOnly && !report.pqcOnly.anyOn ? TEXT.pqcOnly.off : null,
        cas: report.cas.items.length === 0 ? 'none in this scope' : null,
        certificates: report.certificates.all.total === 0 ? 'none in this scope' : null,
        policy: report.algorithmPolicy.rules.length === 0 ? 'no forbidden algorithm and no sunset rule' : null,
        storedKeys: report.storedKeys && report.storedKeys.awaitingRewrap === 0 ? TEXT.storedKeys.none : null,
        ssh: report.sshCas.items.length === 0 ? 'none in this scope' : null,
    };
}
