import { listFromValue } from '@shared/components/chipList';
import { parseIp } from '@shared/validators';

/*
 * What the Notifications page says about each event and about delivery, kept free of React so
 * tests/modularca.web.tests can check it. What is said here follows the server:
 * NotificationService.SendNotification sends an event by email when email is on and the event's
 * switch is on, and posts it to every webhook endpoint that subscribes to it whatever the switch
 * says. Security alerts are sent as SecurityAlert:<type> under the one SecurityAlert switch.
 */

/** Who an event's email goes to. */
export type EventRecipient = 'admins' | 'account';

export interface NotificationEventInfo {
    /** The plain name, shown first. */
    title: string;
    /** What raises the event in this version. */
    raisedBy: string;
    /**
     * `account`: the email goes to the address of the account concerned, and to the event's own
     * recipients as copies; never to the default admin recipients.
     */
    recipient: EventRecipient;
    /** The gray line under the title in the list, only where it adds to the title. */
    note?: string;
}

/** Every event the server lists (NotificationEvents.All, which the bootstrap seeds), by its internal name. */
export const NOTIFICATION_EVENTS: Readonly<Record<string, NotificationEventInfo>> = {
    AccountLocked: { title: 'Account locked', recipient: 'admins', raisedBy: 'An account reaching the failed sign-in limit, at password or TOTP sign-in, a protocol credential or a password change.' },
    BulkReissueFinished: { title: 'Bulk reissue finished', recipient: 'admins', raisedBy: 'A bulk reissue finishing or being canceled, with what it reissued and what failed.' },
    CertExpiring: {
        title: 'Certificate expiring', recipient: 'admins',
        raisedBy: "The daily expiry scan, as a certificate's expiry warning starts, at each reminder inside it and as its alert starts; and auto-renewal, for a renewal that waits for approval.",
    },
    CertIssued: { title: 'Certificate issued', recipient: 'admins', raisedBy: 'Auto-renewal issuing a replacement certificate. Other issuance does not raise it.' },
    CertRevoked: { title: 'Certificate revoked', recipient: 'admins', raisedBy: 'Each certificate revocation.' },
    CrlGenerationFailed: { title: 'CRL generation failed', recipient: 'admins', note: 'Scheduled runs only', raisedBy: "A scheduled CRL generation that fails, once for each failed run, naming the CA and the error." },
    CsrPendingApproval: { title: 'Request waiting for approval', recipient: 'admins', raisedBy: "A certificate request, from any enrollment protocol, that waits for an administrator's approval." },
    PasswordExpiring: {
        title: 'Password expiring', recipient: 'account',
        raisedBy: "The daily expiry scan, 14, 7 and 1 days before an account's local password expires, while the password policy sets a maximum age. Not for directory or service accounts.",
    },
    PasswordReset: { title: 'Password reset', recipient: 'account', note: 'By an administrator', raisedBy: "An administrator resetting an account's password. The notice carries neither the password nor a link." },
    SecurityAlert: {
        title: 'Security alerts', recipient: 'admins', note: 'Every alert type, under one switch',
        raisedBy: 'Risky operations and failures, such as stale backups, failing jobs and configuration changes, at or above the minimum severity on the Security alerts tab.',
    },
    SshCaKeyReviewDue: { title: 'SSH CA key review due', recipient: 'admins', raisedBy: "The daily expiry scan, once for each SSH CA key whose review date is near or has passed." },
    TlsCertRenewed: { title: 'Web TLS certificate renewed', recipient: 'admins', raisedBy: 'The web TLS renewal job replacing the certificate the console and API are served with.' },
    TlsRenewalFailed: { title: 'Web TLS renewal failed', recipient: 'admins', raisedBy: 'The web TLS renewal job failing to replace the certificate the console and API are served with.' },
};

/** Events the daily expiry scan raises: none is sent while the scan is off. */
export const DAILY_SCAN_EVENTS: readonly string[] = ['CertExpiring', 'PasswordExpiring', 'SshCaKeyReviewDue'];

/** The plain name of an event, or the internal name for one this console does not know. */
export const eventTitle = (eventType: string): string => NOTIFICATION_EVENTS[eventType]?.title ?? eventType;

/**
 * The gray line under an event's title: the console's note where it adds to the title, none where
 * the stored description only says the title again (or says what an older version called it), and
 * the stored description for an event this console does not know, whose title is its bare name.
 */
export function eventNote(pref: Pick<NotificationPreference, 'eventType' | 'description'>): string | null {
    const info = NOTIFICATION_EVENTS[pref.eventType];
    if (info) return info.note ?? null;
    return pref.description?.trim() || null;
}

/** One notification preference as GET /api/v1/admin/notifications returns it. */
export interface NotificationPreference {
    id?: string;
    eventType: string;
    enabled: boolean;
    recipients?: string | null;
    description?: string | null;
}

/** What the page knows of delivery: GET /api/v1/admin/notifications/delivery, or the same fields of GET /api/v1/admin/config. */
export interface DeliveryState {
    email?: { enabled?: boolean; smtpHost?: string | null; fromAddress?: string | null; adminRecipients?: unknown } | null;
    webhook?: { enabled?: boolean; endpoints?: { events?: string[] | null }[] | null } | null;
}

const recipientsOf = (value: unknown): string[] => listFromValue(value).map((r) => r.trim()).filter(Boolean);

/** The admin recipients, as a list. */
export const adminRecipients = (state: DeliveryState | null | undefined): string[] => recipientsOf(state?.email?.adminRecipients);

/** The From address earlier versions filled in. It is still used where it is stored, and the page asks for another. */
export const OLD_DEFAULT_FROM = 'ca@example.com';

/** Whether email can send at all: on, with an SMTP server and a From address. */
export const emailReady = (state: DeliveryState | null | undefined): boolean =>
    !!state?.email?.enabled && !!state.email.smtpHost?.trim() && !!state.email.fromAddress?.trim();

/** The endpoints webhooks would post to: none while webhooks are off. */
export const activeEndpoints = (state: DeliveryState | null | undefined): { events?: string[] | null }[] =>
    state?.webhook?.enabled ? (state.webhook.endpoints ?? []) : [];

/**
 * Whether an endpoint takes an event: it lists none (every event) or names it, ignoring case.
 * A typed event (`SecurityAlert:BackupStale`) is also taken by the name before its colon, as the
 * server does; for the SecurityAlert row itself, an endpoint naming some alert types takes it in part.
 */
export const endpointTakes = (endpoint: { events?: string[] | null }, eventType: string): boolean => {
    if (!endpoint.events?.length) return true;
    const wanted = eventType.toLowerCase();
    const base = wanted.includes(':') ? wanted.slice(0, wanted.indexOf(':')) : wanted;
    return endpoint.events.some((e) => { const n = e.toLowerCase(); return n === wanted || n === base || n.startsWith(`${wanted}:`); });
};

/** Whether an endpoint takes only some types of a typed event such as SecurityAlert. */
const takesSomeTypesOnly = (endpoint: { events?: string[] | null }, eventType: string): boolean =>
    !!endpoint.events?.length && !endpoint.events.some((e) => e.toLowerCase() === eventType.toLowerCase())
    && endpoint.events.some((e) => e.toLowerCase().startsWith(`${eventType.toLowerCase()}:`));

/** Where an event's email goes. */
export type ResolvedRecipients =
    | { kind: 'account'; copies: string[] }
    | { kind: 'override'; addresses: string[] }
    | { kind: 'admins'; addresses: string[] }
    | { kind: 'none' };

export function resolveRecipients(pref: NotificationPreference, state: DeliveryState | null | undefined): ResolvedRecipients {
    if (NOTIFICATION_EVENTS[pref.eventType]?.recipient === 'account') return { kind: 'account', copies: recipientsOf(pref.recipients) };
    const override = recipientsOf(pref.recipients);
    if (override.length) return { kind: 'override', addresses: override };
    const admins = adminRecipients(state);
    return admins.length ? { kind: 'admins', addresses: admins } : { kind: 'none' };
}

/** One channel that carries an event, with what limits it. */
export interface EventChannel {
    channel: 'email' | 'webhook';
    /** For a webhook: how many endpoints take the event. */
    endpoints?: number;
    /** Set when the channel carries the event only in part. */
    partial?: string;
}

/** The state shown in an event's Status column. */
export type EventDeliveryStatus = 'enabled' | 'no-delivery' | 'disabled';

export interface EventDelivery {
    status: EventDeliveryStatus;
    channels: EventChannel[];
}

/**
 * Which channels carry an event, and the status that follows: `enabled` when at least one does,
 * `no-delivery` when its email switch is on and none does, `disabled` when the switch is off and
 * no webhook takes it either.
 */
export function eventDelivery(pref: NotificationPreference, state: DeliveryState | null | undefined): EventDelivery {
    const channels: EventChannel[] = [];
    const recipients = resolveRecipients(pref, state);
    if (pref.enabled && emailReady(state) && recipients.kind !== 'none') channels.push({ channel: 'email' });

    const taking = activeEndpoints(state).filter((e) => endpointTakes(e, pref.eventType));
    if (taking.length > 0) {
        const partial = taking.every((e) => takesSomeTypesOnly(e, pref.eventType)) ? 'some alert types only' : undefined;
        channels.push({ channel: 'webhook', endpoints: taking.length, partial });
    }

    if (channels.length) return { status: 'enabled', channels };
    return { status: pref.enabled ? 'no-delivery' : 'disabled', channels };
}

/** The Channels column, in words. */
export const channelsText = (channels: readonly EventChannel[]): string =>
    channels.length === 0 ? 'None' : channels.map((c) => c.channel === 'email' ? 'Email'
        : `Webhook (${c.endpoints} endpoint${c.endpoints === 1 ? '' : 's'}${c.partial ? `, ${c.partial}` : ''})`).join(', ');

/** The banner above the tabs. */
export interface DeliveryBanner {
    tone: 'success' | 'warning';
    text: string;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** Why email delivers nothing, or null when it delivers. */
function emailBlocker(state: DeliveryState | null | undefined): string | null {
    if (!state?.email?.enabled) return 'email is off';
    if (!state.email.smtpHost?.trim()) return 'email has no SMTP server';
    if (!state.email.fromAddress?.trim()) return 'email has no From address';
    if (adminRecipients(state).length === 0) return 'email has no admin recipient';
    return null;
}

/** Why webhooks deliver nothing, or null when they deliver. */
function webhookBlocker(state: DeliveryState | null | undefined): string | null {
    if (!state?.webhook?.enabled) return (state?.webhook?.endpoints?.length ?? 0) > 0 ? 'webhooks are off' : 'no webhook endpoint is set';
    if (!state.webhook.endpoints?.length) return 'no webhook endpoint is set';
    return null;
}

/**
 * What the banner says, from the delivery settings as saved: green when every channel that is
 * switched on can deliver and at least one does, amber otherwise. Each amber text says what to
 * do; every text is 20 to 40 words.
 */
export function deliveryBanner(state: DeliveryState | null | undefined): DeliveryBanner {
    const email = emailBlocker(state);
    const webhook = webhookBlocker(state);
    const recipients = adminRecipients(state).length;
    const endpoints = state?.webhook?.endpoints?.length ?? 0;
    const byEmail = `by email to ${plural(recipients, 'admin recipient', 'admin recipients')}`;
    const byWebhook = `to ${plural(endpoints, 'webhook endpoint', 'webhook endpoints')}`;

    if (email && webhook)
        return { tone: 'warning', text: `Nothing is delivered: ${email} and ${webhook}, so no one is told about these events. Set up email, or add a webhook endpoint, on the Delivery tab.` };

    const emailSwitchedOnButBlocked = !!state?.email?.enabled && !!email;
    const webhookSwitchedOnButBlocked = !!state?.webhook?.enabled && !!webhook;
    if (!email && !webhook)
        return { tone: 'success', text: `Delivering ${byEmail} and ${byWebhook}. The Events tab says which of these channels carries each event, and to whom its email goes.` };
    if (!email)
        return webhookSwitchedOnButBlocked
            ? { tone: 'warning', text: `Delivering ${byEmail} only: webhooks are on but no webhook endpoint is set, so nothing is posted. Add an endpoint on the Delivery tab, or turn webhooks off.` }
            : { tone: 'success', text: `Delivering ${byEmail}; ${webhook}. The Events tab says which events go out, and to whom each event's email goes.` };
    return emailSwitchedOnButBlocked
        ? { tone: 'warning', text: `Delivering ${byWebhook} only: email is on but ${email.replace('email ', '')}, so no email goes out. Complete the email settings on the Delivery tab, or turn email off.` }
        : { tone: 'success', text: `Delivering ${byWebhook}; ${email}. The Events tab says which events each endpoint takes, as endpoints may limit themselves to some events.` };
}

/** Why Send Test Email is unavailable, or null when it is not; the server refuses for the same reasons. */
export function testEmailBlockedReason(state: DeliveryState | null | undefined): string | null {
    const blocker = emailBlocker(state);
    if (!blocker) return null;
    return `Unavailable: ${blocker}. Save email settings that fix it first.`;
}

/** Why Send Test Webhook is unavailable, or null when it is not. */
export function testWebhookBlockedReason(state: DeliveryState | null | undefined): string | null {
    const blocker = webhookBlocker(state);
    return blocker ? `Unavailable: ${blocker}. Save webhook settings that fix it first.` : null;
}

/* --- Webhook endpoints, as the Delivery tab edits them --- */

/** One endpoint as GET /api/v1/admin/config returns it: `secret` is `***` when one is stored, empty when not. */
export interface StoredEndpoint {
    url: string;
    events?: string[] | null;
    secret?: string | null;
}

/** One row of the endpoint editor. */
export interface EndpointDraft {
    /** Position in the list as read; null for a new endpoint. */
    index: number | null;
    url: string;
    events: string[];
    /** Whether a secret is stored for the endpoint as read. */
    secretSet: boolean;
    /** A new secret typed in; blank keeps the stored one. Never filled from the server. */
    newSecret: string;
    clearSecret: boolean;
    /** The URL as read, to tell whether it changed. */
    originalUrl: string | null;
}

export const draftsFromStored = (endpoints: readonly StoredEndpoint[] | null | undefined): EndpointDraft[] =>
    (endpoints ?? []).map((e, index) => ({
        index, url: e.url ?? '', events: [...(e.events ?? [])], secretSet: !!e.secret, newSecret: '', clearSecret: false, originalUrl: e.url ?? '',
    }));

export const newDraft = (): EndpointDraft => ({ index: null, url: '', events: [], secretSet: false, newSecret: '', clearSecret: false, originalUrl: null });

/** The `endpoints` of PUT /api/v1/admin/config/webhook (WebhookEndpointUpdate on the server). */
export const endpointsBody = (drafts: readonly EndpointDraft[]) =>
    drafts.map((d) => ({
        index: d.index,
        url: d.url.trim(),
        secret: d.clearSecret || !d.newSecret ? null : d.newSecret,
        clearSecret: d.clearSecret,
        events: d.events,
    }));

const isPrivateAddress = (host: string): boolean => {
    const ip = parseIp(host.replace(/^\[|\]$/g, ''));
    if (!ip) return false;
    const b = ip.bytes;
    if (ip.family === 4)
        return b[0] === 10 || b[0] === 127 || b[0] === 0 || (b[0] === 172 && b[1] >= 16 && b[1] <= 31) || (b[0] === 192 && b[1] === 168) || (b[0] === 169 && b[1] === 254);
    const loopback = b.slice(0, 15).every((x) => x === 0) && b[15] === 1;
    const mapped = b.slice(0, 10).every((x) => x === 0) && b[10] === 0xff && b[11] === 0xff;
    if (mapped) return isPrivateAddress(b.slice(12).join('.'));
    return loopback || (b[0] & 0xfe) === 0xfc || (b[0] === 0xfe && (b[1] & 0xc0) === 0x80);
};

/**
 * What is wrong with an endpoint URL, or null: the checks WebhookService.EndpointUrlProblem makes
 * at save (https only, as deliveries have always required; no credentials; not localhost or a
 * private, loopback or link-local address). A host name is checked by the server at delivery.
 */
export function endpointUrlProblem(url: string): string | null {
    const value = url.trim();
    if (!value) return 'Enter the URL events are posted to.';
    let parsed: URL;
    try { parsed = new URL(value); } catch { return 'Enter an absolute URL, starting https://.'; }
    if (parsed.protocol !== 'https:') return 'Only https URLs are delivered to.';
    if (!parsed.hostname) return 'The URL has no host.';
    if (parsed.username || parsed.password) return 'Put credentials in the signing secret, not in the URL.';
    if (parsed.hostname.toLowerCase() === 'localhost') return 'localhost is not allowed as a webhook target.';
    if (isPrivateAddress(parsed.hostname)) return 'Private, loopback and link-local addresses are refused at delivery.';
    return null;
}

/** Why the endpoint list cannot be saved, or null: each URL valid and present once, and a changed URL's secret re-entered or cleared. */
export function endpointsBlockedReason(drafts: readonly EndpointDraft[]): string | null {
    const seen = new Set<string>();
    for (let i = 0; i < drafts.length; i++) {
        const d = drafts[i];
        const problem = endpointUrlProblem(d.url);
        if (problem) return `Endpoint ${i + 1}: ${problem}`;
        const key = d.url.trim().toLowerCase();
        if (seen.has(key)) return `Endpoint ${i + 1}: this URL is already in the list.`;
        seen.add(key);
        if (secretNeedsReentry(d)) return `Endpoint ${i + 1}: re-enter its signing secret, or clear it, as its URL changed.`;
    }
    return null;
}

/** Whether a stored secret would follow a changed URL: the server refuses that. */
export const secretNeedsReentry = (d: EndpointDraft): boolean =>
    d.secretSet && d.originalUrl != null && d.url.trim() !== d.originalUrl.trim() && !d.newSecret && !d.clearSecret;

/**
 * Where the saved endpoints are read from, beside the Endpoints heading. `kept` is `secretState`
 * of `webhook.endpoints`. A start moves endpoints the file holds into the database when it can,
 * and an empty list is never moved, so `file` with no endpoints means nothing is set anywhere.
 */
export function endpointsOriginText(kept: 'environment' | 'waiting' | 'stored' | 'file' | null, storedCount: number): string | null {
    if (kept === 'stored') return 'Kept in the database, wrapped by the signer with their secrets.';
    if (kept === 'file' && storedCount > 0)
        return "Still read from this host's config.yaml. Saving here stores them in the database.";
    return null;
}

/** The event names an endpoint's filter may be given, for suggestions. */
export const WEBHOOK_EVENT_SUGGESTIONS: readonly string[] = Object.keys(NOTIFICATION_EVENTS).sort();
