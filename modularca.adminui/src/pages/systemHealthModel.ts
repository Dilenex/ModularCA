/*
 * System Health as data: what each card found, the "Needs attention" list gathered from them, the
 * headline above it, and the lines the cards write. No React here, so tests/modularca.web.tests
 * covers it.
 *
 * A check whose data did not load is unknown: it is listed as such and never counted as healthy.
 * The server's own status (healthy, degraded, unhealthy) always leads the headline.
 */
import type { CertificateLifecycleSummaryModel, InstanceModeStatus, ProtocolActivityModel } from '@shared/generated';
import { listDate } from './listDisplay';
import { configRunState, pairNoticeWords, pairStateOf } from './protocolSettingsForm';
import { ocspRefusingText, ocspRows } from './ocspReadiness';
import {
    PROTOCOL_CANNOT_RUN, PROTOCOL_MISCONFIGURED, cmpSignerFindings, profileNotAllowedFindings, protocolAdvisoryTitle, protocolFindings, systemProfileFindings,
} from './protocolAdvisories';
import { journalBadge } from './journalHealth';
import { sshKeyReadiness } from './sshKeyCustody';
import { sshCaKeyPath } from './sshPlaces';
import { caKeyFindings, sessionMaximumAdvice, type PasswordPolicyGuidance } from './tighterDefaults';
import { advisoryTitle, advisoryTone } from './caLifecycle';
import { lifecycleHealth } from './certLifecycle';
import { INSTANCE_MODE_ANCHOR, modeName, modeTitle } from './instanceMode';
import { crlFindings, crlWatched, type CaCrlRow, type CrlFinding } from './crlStatus';

/**
 * A fetch that failed, kept apart from a fetch that returned nothing. On the page whose job is
 * spotting broken subsystems, a dead endpoint must never read as "zero" or "none".
 */
export type Fetched<T> = { ok: true; value: T } | { ok: false; error: string };

/** Settles a request as a `Fetched`: never rejects. */
export function fetched<T>(p: Promise<T>): Promise<Fetched<T>> {
    return p.then((value) => ({ ok: true as const, value }))
        .catch((err: any) => ({ ok: false as const, error: err?.message || 'request failed' }));
}

/** The cards that check something: each is shown in full while it has something to say, and folds into the Healthy line otherwise. */
export type HealthCardId = 'checks' | 'ocsp' | 'protocols' | 'baseline' | 'backups' | 'certificates' | 'schedules';

/** The checking cards in page order, with the id other pages and notices link to (`/health#id`). */
export const HEALTH_CARDS: readonly { id: HealthCardId; anchor: string; label: string }[] = [
    { id: 'checks', anchor: 'health-checks', label: 'Health Checks' },
    { id: 'ocsp', anchor: 'ocsp-responders', label: 'OCSP Responders' },
    { id: 'protocols', anchor: 'enrollment-protocols', label: 'Enrollment Protocols' },
    { id: 'baseline', anchor: 'security-baseline', label: 'Security Baseline' },
    { id: 'backups', anchor: 'backups', label: 'Backups' },
    { id: 'certificates', anchor: 'certificate-statistics', label: 'Certificates' },
    { id: 'schedules', anchor: 'schedules-and-features', label: 'Schedules and Features' },
];

export const NEEDS_ATTENTION_ANCHOR = 'needs-attention';
export const PROTOCOL_ACTIVITY_ANCHOR = 'protocol-activity';
export const SYSTEM_STATUS_ANCHOR = 'system-status';

/** The id of a checking card's element. */
export const cardAnchor = (id: HealthCardId): string => HEALTH_CARDS.find((c) => c.id === id)!.anchor;

/** A place on System Health, as a route inside this console. */
export const healthPath = (anchor: string): string => `/health#${anchor}`;

/** The checking card a URL hash (`#backups`) points at, or null for any other hash. */
export function cardOfHash(hash: string | null | undefined): HealthCardId | null {
    const id = decodeURIComponent((hash ?? '').replace(/^#/, ''));
    return HEALTH_CARDS.find((c) => c.anchor === id)?.id ?? null;
}

/** Everything the page reads; null while a read is under way. */
export interface HealthInputs {
    /** `/health/ready`. */
    health: Fetched<any> | null;
    /** `/api/v1/admin/authorities/hierarchy`. */
    hierarchy: Fetched<any[]> | null;
    /** `/api/v1/admin/ssh/ca-keys`. */
    sshKeys: Fetched<any[]> | null;
    /** `/api/v1/admin/security-policy`. */
    securityPolicy: Fetched<any> | null;
    /** `/api/v1/admin/password-policy/guidance`. */
    guidance: Fetched<PasswordPolicyGuidance> | null;
    /** `/api/v1/admin/backup/dr-status`. */
    backups: Fetched<any> | null;
    /** `/api/v1/admin/crl-schedules/current`: each CA's current CRL and its schedule. */
    crlSchedules: Fetched<CaCrlRow[]> | null;
    /** `/api/v1/admin/features`. */
    features: Fetched<any[]> | null;
    /** `/api/v1/admin/certificates/lifecycle-summary`. */
    certificates: Fetched<CertificateLifecycleSummaryModel> | null;
    /** `/api/v1/admin/audit/protocol-activity`. */
    activity: Fetched<ProtocolActivityModel> | null;
    /** `/api/v1/admin/instance-mode`. */
    mode: Fetched<InstanceModeStatus> | null;
}

/** Which reads each checking card rests on. */
const CARD_INPUTS: Record<HealthCardId, (keyof HealthInputs)[]> = {
    checks: ['health'],
    ocsp: ['hierarchy'],
    protocols: ['hierarchy'],
    baseline: ['hierarchy', 'sshKeys', 'securityPolicy', 'guidance'],
    backups: ['backups'],
    certificates: ['certificates'],
    schedules: ['crlSchedules', 'features'],
};

/** The heading of the finding for profiles whose stored values stop issuance (`checks.profileValues`); the server writes its detail. */
export const PROFILE_VALUES_TEXT = 'Some profiles hold values that stop issuance';

/**
 * The finding for a certificate policy that is switched off (`checks.certificatePolicy.enabled`
 * false): an instance that turned the expired-certificate count off before 0.4.7, or a backup of
 * one, comes up with it off, and the Settings card header was the only other sign.
 */
export const CERTIFICATE_POLICY_OFF = {
    text: 'Certificate policy is switched off',
    detail: 'Issuance does not enforce the minimum RSA key size, required SANs, forbidden algorithms or algorithm sunset rules. Turn it back on in the Certificate Policy card of Settings.',
    to: '/settings?tab=Certificates',
    linkText: 'Certificate Policy in Settings',
} as const;

/**
 * The finding for certificate sign-in that is on with no public domain set
 * (`checks.certificateSignIn`): the certificate host sends the browser back to the public domain
 * only, so every certificate sign-in is refused. Until 0.5.0 a startup log line was the only sign.
 */
export const CERTIFICATE_SIGN_IN_NO_DOMAIN = {
    text: 'Certificate sign-in is on but no public domain is set',
    detail: 'Sign-in with a client certificate cannot send the browser back to the console, so it is refused. Set the public domain in the Public Domain card of Settings, then restart.',
    to: '/settings?tab=General',
    linkText: 'Public Domain in Settings',
} as const;

/** Why CMP without a signer needs attention, as the CMP settings say it. */
const CMP_SIGNER_DETAIL = 'Its responses are signed with the CA certificate, which OpenSSL-based clients reject; shared-secret clients are unaffected. Issue a CMP signer on the CA page.';

/** Red, amber, unknown (a read failed), and a notice (cyan) that is information only. */
export type AttentionTone = 'crit' | 'warn' | 'unknown' | 'notice';

/** One line of "Needs attention". */
export interface AttentionItem {
    key: string;
    tone: AttentionTone;
    /** The card the line comes from. */
    card: HealthCardId | 'activity' | 'mode';
    text: string;
    /** How many things a counting line stands for. */
    count?: number;
    /** Why, in the server's words, shown after the text; the card it comes from then has nothing to add for it. */
    detail?: string;
    /** Where it is fixed, or the card that says more, as a route inside this console. */
    to: string;
    linkText: string;
}

const TONE_ORDER: Record<AttentionTone, number> = { crit: 0, warn: 1, unknown: 2, notice: 3 };

const plural = (n: number, one: string, many: string) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** What a failed read leaves unknown, said once per read. */
const UNKNOWN: Record<keyof HealthInputs, { card: AttentionItem['card']; text: string; to: string; linkText: string }> = {
    health: { card: 'checks', text: 'The readiness check did not answer, so the database, keystore, signer and journal are not known', to: healthPath('health-checks'), linkText: 'Health Checks' },
    hierarchy: { card: 'ocsp', text: 'The list of CAs did not load, so OCSP, the enrollment protocols and the CA key notices are not known', to: healthPath('ocsp-responders'), linkText: 'OCSP Responders' },
    sshKeys: { card: 'baseline', text: 'The SSH CA keys did not load, so their notices are not known', to: healthPath('security-baseline'), linkText: 'Security Baseline' },
    securityPolicy: { card: 'baseline', text: 'The security policy did not load, so the session lifetime is not checked', to: healthPath('security-baseline'), linkText: 'Security Baseline' },
    guidance: { card: 'baseline', text: 'The password policy guidance did not load, so the password policy is not checked', to: healthPath('security-baseline'), linkText: 'Security Baseline' },
    backups: { card: 'backups', text: 'The backup status did not load, so whether a current backup exists is not known', to: healthPath('backups'), linkText: 'Backups' },
    crlSchedules: { card: 'schedules', text: 'The CRLs of the CAs did not load, so whether every CRL is current is not known', to: healthPath('schedules-and-features'), linkText: 'Schedules and Features' },
    features: { card: 'schedules', text: 'The feature flags did not load', to: healthPath('schedules-and-features'), linkText: 'Schedules and Features' },
    certificates: { card: 'certificates', text: 'The certificate counts did not load, so expiring certificates are not known', to: healthPath('certificate-statistics'), linkText: 'Certificates' },
    activity: { card: 'activity', text: 'The protocol audit counts did not load', to: healthPath(PROTOCOL_ACTIVITY_ANCHOR), linkText: 'Protocol Activity' },
    mode: { card: 'mode', text: 'The instance mode could not be read', to: healthPath(INSTANCE_MODE_ANCHOR), linkText: 'Instance mode' },
};

const CHECK_KEYS = ['database', 'auditDatabase', 'keystore', 'signer', 'tlsCertificate', 'diskSpace'] as const;

/** One sub-check of `/health/ready` that is not healthy, in a sentence. */
function checkSentence(key: typeof CHECK_KEYS[number], check: any): string {
    const status = check?.status;
    switch (key) {
        case 'database': return 'The database does not answer';
        case 'auditDatabase': return 'The audit database does not answer';
        case 'keystore': return check?.caSigners === 0 ? 'The keystore holds no CA key' : 'The keystore could not be read';
        case 'signer': return check?.unlocked === false ? 'The signer is locked: nothing can be issued until its keystore unlocks' : 'The signer does not answer';
        case 'tlsCertificate':
            if (typeof check?.daysRemaining === 'number') return `The console's TLS certificate expires in ${plural(check.daysRemaining, 'day', 'days')}`;
            if (typeof check?.detail === 'string' && check.detail) return 'No console TLS certificate is loaded';
            return status === 'unhealthy' ? "The console's TLS certificate has expired" : "The console's TLS certificate could not be read";
        case 'diskSpace': return 'Disk space on this host is low';
    }
}

/** What the readiness answer has to say. */
function readinessItems(health: any): AttentionItem[] {
    const items: AttentionItem[] = [];
    const checks = health?.checks ?? {};
    const card = { card: 'checks' as const, to: healthPath('health-checks'), linkText: 'Health Checks' };

    for (const key of CHECK_KEYS) {
        const check = checks[key];
        const status = check?.status;
        if (status !== 'unhealthy' && status !== 'degraded') continue;
        items.push({
            key: `check-${key}`, tone: status === 'unhealthy' ? 'crit' : 'warn', text: checkSentence(key, check), ...card,
            ...(key === 'tlsCertificate' ? { to: '/webtls', linkText: 'Web TLS Certificate' } : {}),
        });
    }

    const keystore = checks.keystore;
    const expired = typeof keystore?.expiredCaCerts === 'number' ? keystore.expiredCaCerts : 0;
    const expiring = (typeof keystore?.expiringCaCerts === 'number' ? keystore.expiringCaCerts : 0) - expired;
    if (expired > 0)
        items.push({ key: 'keystore-expired', tone: 'crit', card: 'checks', count: expired, text: `${plural(expired, 'CA certificate', 'CA certificates')} in the keystore ${expired === 1 ? 'has' : 'have'} expired`, to: '/authorities/manage', linkText: 'Certificate Authorities' });
    if (expiring > 0)
        items.push({ key: 'keystore-expiring', tone: 'warn', card: 'checks', count: expiring, text: `${plural(expiring, 'CA certificate expires', 'CA certificates expire')} within 30 days`, to: '/authorities/manage', linkText: 'Certificate Authorities' });

    const journal = journalBadge(checks.journal);
    if (journal && (journal.tone === 'crit' || journal.tone === 'warn'))
        items.push({ key: 'journal', tone: journal.tone, text: `Signer journal: ${journal.label}`, ...card });

    if (checks.certificatePolicy?.enabled === false)
        items.push({ key: 'certificate-policy-off', tone: 'warn', card: 'checks', ...CERTIFICATE_POLICY_OFF });
    if (checks.profileValues?.status === 'warning')
        items.push({ key: 'profile-values', tone: 'warn', card: 'checks', text: PROFILE_VALUES_TEXT, detail: checks.profileValues.message, to: '/profiles', linkText: 'Profiles' });
    if (checks.certificateSignIn?.enabled === true && checks.certificateSignIn.publicDomainSet === false)
        items.push({ key: 'certificate-sign-in-no-domain', tone: 'warn', card: 'checks', ...CERTIFICATE_SIGN_IN_NO_DOMAIN });

    const ssh = sshKeyReadiness(checks.signer?.sshKeys);
    for (const k of ssh?.notHeld ?? [])
        items.push({ key: `ssh-not-held-${k.id}`, tone: 'crit', card: 'checks', text: `SSH CA key ${k.name} is not held by the signer`, to: sshCaKeyPath(k.id), linkText: 'SSH CA key' });
    for (const k of ssh?.awaitingImport ?? [])
        items.push({ key: `ssh-awaiting-${k.id}`, tone: 'warn', card: 'checks', text: `SSH CA key ${k.name} waits to be imported into the signer`, to: sshCaKeyPath(k.id), linkText: 'SSH CA key' });

    // A status the sub-checks above do not explain (another check of the answer) is still said.
    const status = health?.status;
    if ((status === 'unhealthy' || status === 'degraded') && !items.some((i) => i.tone === 'crit' || i.tone === 'warn'))
        items.push({ key: 'readiness', tone: status === 'unhealthy' ? 'crit' : 'warn', text: `The readiness check reports ${status}`, ...card });
    return items;
}

/**
 * The "Needs attention" lines for the protocol advisories of the CA hierarchy: a protocol that
 * cannot run, one that issues under a system profile or a profile its request profile does not
 * allow, and CMP with no signing certificate. With `includeCa`, only the CAs it admits: the
 * Dashboard of a CA administrator lists those of the CAs the account manages.
 */
export function protocolAttentionItems(hierarchy: any[], includeCa: (caId: string) => boolean = () => true): AttentionItem[] {
    const items: AttentionItem[] = [];
    for (const f of protocolFindings(hierarchy).filter((x) => includeCa(x.caId)))
        items.push({ key: `protocol-${f.caId}-${f.protocol}-${f.advisory.reason}`, tone: PROTOCOL_CANNOT_RUN.tone, card: 'protocols', text: protocolAdvisoryTitle(f.protocol, f.advisory, f.caName), detail: f.advisory.message || undefined, to: '/authorities/protocols', linkText: 'Protocol Configuration' });
    for (const f of systemProfileFindings(hierarchy).filter((x) => includeCa(x.caId)))
        items.push({ key: `system-profile-${f.caId}-${f.protocol}`, tone: PROTOCOL_MISCONFIGURED.tone, card: 'protocols', text: `${f.protocol} on ${f.caName} issues under a system profile`, to: '/authorities/protocols', linkText: 'Protocol Configuration' });
    for (const f of cmpSignerFindings(hierarchy).filter((x) => includeCa(x.caId)))
        items.push({ key: `cmp-signer-${f.caId}`, tone: PROTOCOL_MISCONFIGURED.tone, card: 'protocols', text: `CMP on ${f.caName} has no CMP signing certificate`, detail: CMP_SIGNER_DETAIL, to: '/authorities/protocols', linkText: 'Protocol Configuration' });
    for (const f of profileNotAllowedFindings(hierarchy).filter((x) => includeCa(x.caId))) {
        // The Protocol Configuration panel's words for the same pair.
        const words = f.config?.requestProfileName
            ? pairNoticeWords({
                protocol: f.protocol, where: f.caName, current: f.config.certProfileName ?? null, requestProfileName: f.config.requestProfileName,
                lead: f.config.allowedCertProfileNames?.[0] ?? null, state: pairStateOf(configRunState(f.config)), whereInTitle: true,
            })
            : { title: `${f.protocol} on ${f.caName} is set to a profile its request profile does not allow`, detail: f.message };
        items.push({ key: `profile-not-allowed-${f.caId}-${f.protocol}`, tone: PROTOCOL_MISCONFIGURED.tone, card: 'protocols', text: words.title, detail: words.detail, to: '/authorities/protocols', linkText: 'Protocol Configuration' });
    }
    return items
        .map((item, index) => ({ item, index }))
        .sort((a, b) => TONE_ORDER[a.item.tone] - TONE_ORDER[b.item.tone] || a.index - b.index)
        .map(({ item }) => item);
}

/** Every line of "Needs attention", critical first, then warnings, unknowns and notices. */
export function attentionItems(inputs: HealthInputs): AttentionItem[] {
    const items: AttentionItem[] = [];

    for (const key of Object.keys(UNKNOWN) as (keyof HealthInputs)[]) {
        const read = inputs[key];
        if (read && !read.ok) items.push({ key: `unknown-${key}`, tone: 'unknown', ...UNKNOWN[key] });
    }

    if (inputs.health?.ok) items.push(...readinessItems(inputs.health.value));

    if (inputs.mode?.ok) {
        const name = modeName(inputs.mode.value.mode);
        if (name !== 'full')
            items.push({ key: 'mode', tone: name === 'dr' ? 'crit' : 'warn', card: 'mode', text: `${modeTitle(name)} is on`, to: healthPath(INSTANCE_MODE_ANCHOR), linkText: 'Instance mode' });
    }

    if (inputs.hierarchy?.ok) {
        const hierarchy = inputs.hierarchy.value;
        for (const r of ocspRows(hierarchy).filter((row) => row.problem))
            items.push({ key: `ocsp-${r.id}`, tone: 'crit', card: 'ocsp', text: ocspRefusingText(r), to: `/authorities/manage/${encodeURIComponent(r.id)}`, linkText: 'CA page' });
        items.push(...protocolAttentionItems(hierarchy));
        for (const f of caKeyFindings(hierarchy, inputs.sshKeys?.ok ? inputs.sshKeys.value : [])) {
            const tone = advisoryTone(f.advisory);
            items.push({ key: `ca-key-${f.link}-${f.advisory.reason}`, tone, card: 'baseline', text: `${f.caName}: ${advisoryTitle(f.advisory)}`, to: f.link, linkText: 'CA page' });
        }
    }

    if (inputs.securityPolicy?.ok && sessionMaximumAdvice(inputs.securityPolicy.value?.maxSessionLifetimeHours))
        items.push({ key: 'session-lifetime', tone: 'notice', card: 'baseline', text: 'The maximum session lifetime is longer than a new install starts with', to: '/settings?tab=Security', linkText: 'Sessions in Settings' });
    if (inputs.guidance?.ok) {
        const g = inputs.guidance.value;
        const differences = g.nist80063B.meets ? 0 : g.nist80063B.differences.length;
        if (differences > 0)
            items.push({ key: 'password-policy', tone: 'notice', card: 'baseline', text: `The password policy differs from NIST SP 800-63B in ${plural(differences, 'way', 'ways')}`, to: '/settings?tab=Security', linkText: 'Password Policy in Settings' });
        if (g.bundledBlocklist.inUse && !g.bundledBlocklist.available)
            items.push({ key: 'blocklist', tone: 'warn', card: 'baseline', text: `The bundled password blocklist is on, but ${g.bundledBlocklist.fileName} is missing on this node`, to: '/settings?tab=Security', linkText: 'Password Policy in Settings' });
    }

    if (inputs.backups?.ok) {
        const view = backupView(inputs.backups.value);
        if (view.tone === 'crit' || view.tone === 'warn')
            items.push({ key: 'backups', tone: view.tone, card: 'backups', text: view.label, to: '/backup', linkText: 'Backup & Restore' });
    }

    if (inputs.certificates?.ok) {
        for (const item of lifecycleHealth(inputs.certificates.value).filter((i) => i.tone === 'crit' || i.tone === 'warn'))
            items.push({ key: `certificates-${item.key}`, tone: item.tone as 'crit' | 'warn', card: 'certificates', text: capitalize(item.detail), to: item.to, linkText: 'Leaf Certificates' });
    }

    if (inputs.crlSchedules?.ok) {
        const mode = inputs.mode?.ok ? modeName(inputs.mode.value.mode) : 'full';
        for (const f of crlLine(inputs.crlSchedules.value, new Date(), mode).findings)
            items.push({ key: f.key, tone: f.tone, card: 'schedules', text: f.text, to: '/distribution?tab=crl', linkText: 'CA Distribution' });
    }

    return items
        .map((item, index) => ({ item, index }))
        .sort((a, b) => TONE_ORDER[a.item.tone] - TONE_ORDER[b.item.tone] || a.index - b.index)
        .map(({ item }) => item);
}

const capitalize = (text: string) => (text ? text[0].toUpperCase() + text.slice(1) : text);

/** Where a checking card stands: still loading, a read failed, something to say, or nothing to say. */
export type CardState = 'loading' | 'unknown' | 'attention' | 'healthy';

/** The state of each checking card, from its reads and the lines it gave "Needs attention". */
export function cardStates(inputs: HealthInputs, items: readonly AttentionItem[]): Record<HealthCardId, CardState> {
    const states = {} as Record<HealthCardId, CardState>;
    for (const { id } of HEALTH_CARDS) {
        const reads = CARD_INPUTS[id].map((key) => inputs[key]);
        states[id] = reads.some((r) => r === null) ? 'loading'
            : reads.some((r) => r && !r.ok) ? 'unknown'
            : items.some((i) => i.card === id) ? 'attention'
            : 'healthy';
    }
    return states;
}

/** The headline at the top of the page, and how loud it is. */
export interface HealthHeadline {
    text: string;
    tone: 'ok' | 'warn' | 'crit' | 'unknown' | 'loading';
}

/**
 * "Healthy", "1 thing needs attention", "Degraded, 2 things need attention": the server's own
 * status first, then the lines of "Needs attention" that are not notices. "Healthy" is left out
 * while a line is red or amber, so the word never sits beside a dot of another color. A notice
 * alone adds "1 notice". While the readiness check has not answered: "Checking...".
 */
export function healthHeadline(health: Fetched<any> | null, items: readonly AttentionItem[]): HealthHeadline {
    if (!health) return { text: 'Checking...', tone: 'loading' };
    const status: string | undefined = health.ok ? health.value?.status : undefined;
    const word = !health.ok ? 'Not known' : status === 'healthy' ? 'Healthy' : status === 'degraded' ? 'Degraded' : status === 'unhealthy' ? 'Unhealthy' : capitalize(String(status ?? 'Not known'));
    const pressing = items.filter((i) => i.tone !== 'notice').length;
    const notices = items.length - pressing;
    const needs = `${pressing} ${pressing === 1 ? 'thing needs' : 'things need'} attention`;
    const text = pressing > 0 ? (status === 'healthy' && health.ok ? capitalize(needs) : `${word}, ${needs}`)
        : notices > 0 ? `${word}, ${plural(notices, 'notice', 'notices')}`
        : word;
    const crit = status === 'unhealthy' || items.some((i) => i.tone === 'crit');
    const warn = status === 'degraded' || items.some((i) => i.tone === 'warn' || i.tone === 'unknown');
    const tone = crit ? 'crit' : !health.ok ? 'unknown' : warn || (status !== 'healthy') ? 'warn' : 'ok';
    return { text, tone };
}

/** The dot beside the headline, by its tone. */
export const HEADLINE_DOT: Record<HealthHeadline['tone'], string> = { ok: 'bg-ok', warn: 'bg-warn', crit: 'bg-crit', unknown: 'bg-ink-faint', loading: 'bg-ink-faint' };

/** A time in the past as whole hours: "less than an hour ago", "1 hour ago", "5 hours ago", and in days from two days on. */
export function hoursAgo(hours: number): string {
    if (!Number.isFinite(hours) || hours < 1) return 'less than an hour ago';
    const whole = Math.floor(hours);
    if (whole < 48) return `${plural(whole, 'hour', 'hours')} ago`;
    return `${plural(Math.floor(whole / 24), 'day', 'days')} ago`;
}

/** The Backups card, from `/api/v1/admin/backup/dr-status`. */
export interface BackupView {
    /** "Backups: current", "Backups: none" and so on. */
    label: string;
    tone: 'ok' | 'warn' | 'crit' | 'unknown';
    badge: { status: 'active' | 'expired' | 'revoked' | 'disabled'; label: string };
    /** "Last backup Dec 15, 2026, 02:00 AM, 9 hours ago", or that none was made. */
    last: string;
    count: number | null;
    /** Where the archives are kept: on this host, and nowhere else unless someone copies them. */
    where: string;
    issues: string[];
}

export function backupView(dr: any): BackupView {
    const readiness: string = dr?.drReadiness || dr?.readiness || 'Unknown';
    const count = typeof dr?.backupCount === 'number' ? dr.backupCount : null;
    const none = count === 0 || !dr?.lastBackupTimestamp;
    const [word, tone]: [string, BackupView['tone']] =
        readiness === 'Ready' ? ['current', 'ok']
        : readiness === 'Warning' ? ['older than 3 days', 'warn']
        : readiness === 'Critical' ? (none ? ['none', 'crit'] : dr?.latestBackupValid === false ? ['the latest failed its check', 'crit'] : ['out of date', 'crit'])
        : ['not known', 'unknown'];
    const badgeStatus = tone === 'ok' ? 'active' : tone === 'warn' ? 'expired' : tone === 'crit' ? 'revoked' : 'disabled';
    const dir = typeof dr?.backupDirectory === 'string' && dr.backupDirectory.trim() !== '' ? dr.backupDirectory : null;
    const ago = typeof dr?.lastBackupAgeHours === 'number' ? `, ${hoursAgo(dr.lastBackupAgeHours)}` : '';
    return {
        label: `Backups: ${word}`,
        tone,
        badge: { status: badgeStatus, label: capitalize(word) },
        last: none ? 'No backup has been made.' : `Last backup ${listDate(dr.lastBackupTimestamp)}${ago}.`,
        count,
        where: none
            ? `Backups are written to ${dir ?? 'the backup directory'}, on this host only.`
            : `Kept on this host only${dir ? `, in ${dir}` : ''}. Nothing copies them elsewhere: keep a copy off the host.`,
        issues: Array.isArray(dr?.issues) ? dr.issues.filter((i: unknown): i is string => typeof i === 'string') : [],
    };
}

/** The CRL line of Schedules and Features. */
export interface CrlLine {
    text: string;
    /** How many CRLs have a finding, said in amber or red; null when there is none. */
    warn: string | null;
    /** Red when a published CRL has expired, amber for a schedule that is off, missing or has not run. */
    tone: 'crit' | 'warn' | null;
    /** One line per CA whose CRL needs attention (`crlFindings`). */
    findings: CrlFinding[];
}

/**
 * How many CAs publish a current CRL on a schedule that is on, and since when every one of them
 * has: the oldest thisUpdate, so a CRL that stopped being published is not hidden by a newer one.
 * A CA whose certificate has expired and a retired key are not counted.
 */
export function crlLine(rows: readonly CaCrlRow[], now: Date = new Date(), mode: string = 'full'): CrlLine {
    const watched = rows.filter((r) => crlWatched(r, now));
    if (watched.length === 0) return { text: 'No CA has a CRL to publish.', warn: null, tone: null, findings: [] };
    const findings = crlFindings(rows, now, mode);
    const troubled = new Set(findings.map((f) => f.key));
    const fine = watched.filter((r) => !troubled.has(`crl-${r.caCertificateId}`));
    let text = `${fine.length} of ${plural(watched.length, 'CA publishes', 'CAs publish')} a current CRL on schedule.`;
    const oldest = fine.map((r) => r.thisUpdate).filter((t): t is string => !!t)
        .sort((a, b) => new Date(a).getTime() - new Date(b).getTime())[0];
    if (oldest) text += ` ${fine.length === 1 ? 'Published' : 'Every one published since'} ${listDate(oldest, now)}.`;
    const tone = findings.some((f) => f.tone === 'crit') ? 'crit' : findings.length > 0 ? 'warn' : null;
    const warn = findings.length > 0 ? `${plural(findings.length, 'CRL needs', 'CRLs need')} attention` : null;
    return { text, warn, tone, findings };
}

/** The Certificates line: the counts of end-entity certificates in one sentence. */
export function certificateLine(s: Pick<CertificateLifecycleSummaryModel, 'total' | 'active' | 'revoked' | 'expired' | 'inExpiryWarning'>): string {
    return `${plural(s.total, 'certificate', 'certificates')}: ${s.active.toLocaleString('en-US')} active, ${s.revoked.toLocaleString('en-US')} revoked, `
        + `${s.expired.toLocaleString('en-US')} expired, ${s.inExpiryWarning.toLocaleString('en-US')} in expiry warning.`;
}

/** The keystore's two counts, each with what it counts. */
export function keystoreFacts(keystore: any): { label: string; value: string; hint: string }[] {
    if (typeof keystore?.caSigners !== 'number') return [];
    const facts = [{ label: 'CA keys held', value: keystore.caSigners.toLocaleString('en-US'), hint: 'the CAs whose private key the keystore holds' }];
    if (typeof keystore.trustedCerts === 'number')
        facts.push({ label: 'CA certificates trusted', value: keystore.trustedCerts.toLocaleString('en-US'), hint: 'every CA certificate in the keystore, with its key or without' });
    return facts;
}

/** The labels of the checking cards with nothing to say, for the one line they fold into. */
export function healthyCards(states: Record<HealthCardId, CardState>): { id: HealthCardId; anchor: string; label: string }[] {
    return HEALTH_CARDS.filter((c) => states[c.id] === 'healthy');
}
