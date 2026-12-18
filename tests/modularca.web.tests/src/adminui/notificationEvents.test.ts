import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    type DeliveryState, type NotificationPreference, NOTIFICATION_EVENTS, WEBHOOK_EVENT_SUGGESTIONS, channelsText, deliveryBanner, draftsFromStored,
    endpointTakes, endpointUrlProblem, endpointsBlockedReason, endpointsBody, endpointsOriginText, eventDelivery, eventNote, eventTitle, newDraft, resolveRecipients,
    testEmailBlockedReason,
} from '@adminui/pages/notificationEvents';
import { fieldBadgesUnderCard } from '@adminui/pages/settingsMeta';

const words = (text: string): number => text.trim().split(/\s+/).length;
const repo = resolve(__dirname, '../../../..');

const mail = { enabled: true, smtpHost: 'smtp.example.com', fromAddress: 'pki@example.com', adminRecipients: 'ops@example.com, sec@example.com' };
const hooks = { enabled: true, endpoints: [{ events: [] }, { events: ['certrevoked'] }] };
const pref = (eventType: string, enabled = true, recipients: string | null = null): NotificationPreference => ({ eventType, enabled, recipients });

describe('the event list', () => {
    it('names every event the server lists and seeds a preference for', () => {
        const catalog = readFileSync(resolve(repo, 'ModularCA.Core/Services/NotificationEvents.cs'), 'utf8');
        const seeded = [...catalog.matchAll(/new\("(\w+)", "/g)].map((m) => m[1]);
        expect(seeded.length).toBeGreaterThanOrEqual(13);
        for (const e of seeded) expect(NOTIFICATION_EVENTS[e], e).toBeDefined();
        expect(Object.keys(NOTIFICATION_EVENTS).sort()).toEqual([...new Set(seeded)].sort());
        expect(readFileSync(resolve(repo, 'ModularCA.Bootstrap/BootstrapProfileSeeder.cs'), 'utf8')).toContain('NotificationEvents.All');
    });

    it('gives a row to the events that were only a footnote, and says what raises every event', () => {
        for (const e of ['CsrPendingApproval', 'TlsRenewalFailed', 'BulkReissueFinished', 'SshCaKeyReviewDue', 'SecurityAlert'])
            expect(NOTIFICATION_EVENTS[e], e).toBeDefined();
        for (const [name, info] of Object.entries(NOTIFICATION_EVENTS)) expect(info.raisedBy.length, name).toBeGreaterThan(10);
        expect(NOTIFICATION_EVENTS.PasswordReset.raisedBy).toMatch(/neither the password nor a link/);
        expect(WEBHOOK_EVENT_SUGGESTIONS).toContain('SecurityAlert');
        expect(WEBHOOK_EVENT_SUGGESTIONS).toContain('CrlGenerationFailed');
    });

    it('shows the plain name, and the internal name for an event it does not know', () => {
        expect(eventTitle('CertRevoked')).toBe('Certificate revoked');
        expect(eventTitle('SomethingNew')).toBe('SomethingNew');
    });
});

describe('the banner', () => {
    const cases: [string, DeliveryState, 'success' | 'warning'][] = [
        ['both deliver', { email: mail, webhook: hooks }, 'success'],
        ['email only, webhooks off', { email: mail, webhook: { enabled: false, endpoints: [] } }, 'success'],
        ['webhooks only, email off', { email: { enabled: false }, webhook: hooks }, 'success'],
        ['nothing set up', { email: { enabled: false }, webhook: { enabled: false } }, 'warning'],
        ['email on without a server', { email: { enabled: true, smtpHost: '', adminRecipients: 'a@example.com' }, webhook: hooks }, 'warning'],
        ['email on without a recipient', { email: { enabled: true, smtpHost: 'smtp.example.com', adminRecipients: '' }, webhook: hooks }, 'warning'],
        ['webhooks on without an endpoint', { email: mail, webhook: { enabled: true, endpoints: [] } }, 'warning'],
        ['webhooks set up but off, email off', { email: { enabled: false }, webhook: { enabled: false, endpoints: [{ events: [] }] } }, 'warning'],
    ];

    it.each(cases)('is the right tone, in 20 to 40 words: %s', (_name, state, tone) => {
        const banner = deliveryBanner(state);
        expect(banner.tone).toBe(tone);
        expect(words(banner.text)).toBeGreaterThanOrEqual(20);
        expect(words(banner.text)).toBeLessThanOrEqual(40);
    });

    it('counts what it delivers to', () => {
        expect(deliveryBanner({ email: mail, webhook: hooks }).text).toContain('2 admin recipients');
        expect(deliveryBanner({ email: mail, webhook: hooks }).text).toContain('2 webhook endpoints');
    });
});

describe('an event row', () => {
    it('is enabled with the channels that carry it', () => {
        const d = eventDelivery(pref('CertRevoked'), { email: mail, webhook: hooks });
        expect(d.status).toBe('enabled');
        expect(channelsText(d.channels)).toBe('Email, Webhook (2 endpoints)');
    });

    it('counts only the endpoints that take the event, ignoring case', () => {
        const d = eventDelivery(pref('AccountLocked', false), { email: mail, webhook: hooks });
        expect(d.status).toBe('enabled');
        expect(channelsText(d.channels)).toBe('Webhook (1 endpoint)');
    });

    it('says No delivery when its email is on and nothing can carry it', () => {
        expect(eventDelivery(pref('CertRevoked'), { email: { enabled: false }, webhook: { enabled: false } }).status).toBe('no-delivery');
        expect(eventDelivery(pref('CertRevoked'), { email: { ...mail, adminRecipients: '' }, webhook: { enabled: false } }).status).toBe('no-delivery');
    });

    it('is Disabled when its email is off and no webhook takes it', () => {
        expect(eventDelivery(pref('CertIssued', false), { email: mail, webhook: { enabled: false } }).status).toBe('disabled');
    });

    it('is carried for the events that were not raised before', () => {
        for (const e of ['CrlGenerationFailed', 'PasswordReset', 'PasswordExpiring'])
            expect(eventDelivery(pref(e), { email: mail, webhook: hooks }).status, e).toBe('enabled');
    });

    it('needs no email for expiry webhooks, as the daily scan runs for webhooks alone', () => {
        const d = eventDelivery(pref('CertExpiring'), { email: { enabled: false }, webhook: hooks });
        expect(channelsText(d.channels)).toBe('Webhook (1 endpoint)');
    });

    it('counts an endpoint that names SecurityAlert, or some alert types, for the SecurityAlert row', () => {
        expect(endpointTakes({ events: ['SecurityAlert'] }, 'SecurityAlert:BackupStale')).toBe(true);
        expect(endpointTakes({ events: ['securityalert:backupstale'] }, 'SecurityAlert')).toBe(true);
        expect(endpointTakes({ events: ['CertRevoked'] }, 'SecurityAlert')).toBe(false);
        const some = eventDelivery(pref('SecurityAlert', false), { email: mail, webhook: { enabled: true, endpoints: [{ events: ['SecurityAlert:BackupStale'] }] } });
        expect(channelsText(some.channels)).toBe('Webhook (1 endpoint, some alert types only)');
        const all = eventDelivery(pref('SecurityAlert', false), { email: mail, webhook: { enabled: true, endpoints: [{ events: ['SecurityAlert'] }] } });
        expect(channelsText(all.channels)).toBe('Webhook (1 endpoint)');
    });

    it('delivers no email without a From address', () => {
        const d = eventDelivery(pref('CertRevoked'), { email: { ...mail, fromAddress: '' }, webhook: { enabled: false } });
        expect(d.status).toBe('no-delivery');
    });
});

describe('the recipients of an event', () => {
    it('are the override, else the admin default, else none', () => {
        expect(resolveRecipients(pref('CertRevoked', true, 'pki@example.com'), { email: mail })).toEqual({ kind: 'override', addresses: ['pki@example.com'] });
        expect(resolveRecipients(pref('CertRevoked'), { email: mail })).toEqual({ kind: 'admins', addresses: ['ops@example.com', 'sec@example.com'] });
        expect(resolveRecipients(pref('CertRevoked'), { email: { ...mail, adminRecipients: ' ' } })).toEqual({ kind: 'none' });
    });

    it("are the account's own address for password mail, with the event's recipients as copies and never the admin default", () => {
        expect(resolveRecipients(pref('PasswordReset', true, 'x@example.com'), { email: mail })).toEqual({ kind: 'account', copies: ['x@example.com'] });
        expect(resolveRecipients(pref('PasswordExpiring'), { email: mail })).toEqual({ kind: 'account', copies: [] });
    });
});

describe('Send Test Email', () => {
    it('is unavailable for the reasons the server refuses', () => {
        expect(testEmailBlockedReason({ email: { enabled: false } })).toContain('email is off');
        expect(testEmailBlockedReason({ email: { enabled: true, smtpHost: '' } })).toContain('no SMTP server');
        expect(testEmailBlockedReason({ email: { enabled: true, smtpHost: 'smtp.example.com', fromAddress: ' ' } })).toContain('no From address');
        expect(testEmailBlockedReason({ email: { ...mail, adminRecipients: '' } })).toContain('no admin recipient');
        expect(testEmailBlockedReason({ email: mail })).toBeNull();
    });

    it('is named in the banner when the From address is missing, in 20 to 40 words', () => {
        const banner = deliveryBanner({ email: { ...mail, fromAddress: '' }, webhook: hooks });
        expect(banner.tone).toBe('warning');
        expect(banner.text).toContain('no From address');
        expect(words(banner.text)).toBeLessThanOrEqual(40);
    });

    it('offers an empty From address with a placeholder, never the old default', () => {
        const page = readFileSync(resolve(repo, 'modularca.adminui/src/pages/NotificationDelivery.tsx'), 'utf8');
        expect(page).not.toContain('placeholder="ca@example.com"');
        expect(readFileSync(resolve(repo, 'ModularCA.Bootstrap/BootstrapDatabaseSetup.cs'), 'utf8')).not.toContain('"ca@example.com"');
    });
});

describe('the Live tag', () => {
    const live = { key: 'email.smtpHost', applies: 'live', kept: 'database', source: 'database' } as any;
    const restart = { key: 'email.smtpPort', applies: 'restart', kept: 'database', source: 'database' } as any;

    it('is shown once by the card, and a field keeps only a tag that differs from its card', () => {
        expect(fieldBadgesUnderCard(live, 'live').map((b) => b.label)).toEqual([]);
        expect(fieldBadgesUnderCard(restart, 'live').map((b) => b.label)).toEqual(['Restart']);
        expect(fieldBadgesUnderCard(live, null).map((b) => b.label)).toEqual(['Live']);
    });

    it('is left to the card header on every card of the Notifications page', () => {
        const page = readFileSync(resolve(repo, 'modularca.adminui/src/pages/NotificationDelivery.tsx'), 'utf8');
        expect(page.match(/<CardFieldsScope fields=/g)?.length).toBe(3);
    });
});

describe('the event rows', () => {
    it('stay gray: amber is the banner\'s alone', () => {
        const page = readFileSync(resolve(repo, 'modularca.adminui/src/pages/NotificationManagement.tsx'), 'utf8');
        expect(page).not.toContain('status="held"');
        expect(page).not.toContain("'text-warn'");
        expect(page).not.toMatch(/className="text-warn">No recipients/);
    });
});

describe('webhook endpoints', () => {
    it.each([
        ['', 'Enter the URL'],
        ['hooks.example.com/x', 'absolute URL'],
        ['http://hooks.example.com/x', 'Only https'],
        ['https://user:pw@hooks.example.com/x', 'credentials'],
        ['https://localhost/x', 'localhost'],
        ['https://10.1.2.3/x', 'Private'],
        ['https://192.168.0.5/x', 'Private'],
        ['https://169.254.169.254/x', 'Private'],
        ['https://[::1]/x', 'Private'],
        ['https://[fd00::1]/x', 'Private'],
        ['https://[::ffff:127.0.0.1]/x', 'Private'],
    ])('refuses %s', (url, expected) => {
        expect(endpointUrlProblem(url)).toContain(expected);
    });

    it('accepts a public https URL', () => {
        expect(endpointUrlProblem('https://hooks.example.com/modularca?x=1')).toBeNull();
        expect(endpointUrlProblem('https://203.0.113.10/hook')).toBeNull();
    });

    it('never sends a stored secret back, and keeps it unless one is typed or cleared', () => {
        const drafts = draftsFromStored([{ url: 'https://a.example/h', events: ['CertRevoked'], secret: '***' }, { url: 'https://b.example/h', secret: '' }]);
        expect(drafts[0].secretSet).toBe(true);
        expect(drafts[0].newSecret).toBe('');
        expect(drafts[1].secretSet).toBe(false);
        const body = endpointsBody([drafts[0], { ...drafts[1], newSecret: 'new-secret' }, { ...newDraft(), url: 'https://c.example/h' }]);
        expect(body).toEqual([
            { index: 0, url: 'https://a.example/h', secret: null, clearSecret: false, events: ['CertRevoked'] },
            { index: 1, url: 'https://b.example/h', secret: 'new-secret', clearSecret: false, events: [] },
            { index: null, url: 'https://c.example/h', secret: null, clearSecret: false, events: [] },
        ]);
        expect(JSON.stringify(body)).not.toContain('***');
    });

    it('blocks saving a duplicate URL, or a changed URL that would carry its stored secret', () => {
        const [a] = draftsFromStored([{ url: 'https://a.example/h', secret: '***' }]);
        expect(endpointsBlockedReason([a, { ...newDraft(), url: 'https://A.example/h' }])).toContain('already in the list');
        expect(endpointsBlockedReason([{ ...a, url: 'https://elsewhere.example/h' }])).toContain('re-enter its signing secret');
        expect(endpointsBlockedReason([{ ...a, url: 'https://elsewhere.example/h', clearSecret: true }])).toBeNull();
        expect(endpointsBlockedReason([{ ...a, url: 'https://elsewhere.example/h', newSecret: 's' }])).toBeNull();
    });
});

describe('where the webhook endpoints are read from', () => {
    it('claims the file only when the file really holds endpoints', () => {
        expect(endpointsOriginText('file', 0)).toBeNull();
        expect(endpointsOriginText('file', 2)).toContain('config.yaml');
        expect(endpointsOriginText('file', 2)).not.toContain('signer');
        expect(endpointsOriginText('stored', 0)).toContain('database');
        expect(endpointsOriginText(null, 3)).toBeNull();
        expect(endpointsOriginText('environment', 1)).toBeNull();
    });
});

describe('the gray line under an event', () => {
    it('is shown only where it adds to the title, never the stored description that repeats it or an older name', () => {
        expect(eventNote({ eventType: 'CertRevoked', description: 'Certificate revoked' })).toBeNull();
        expect(eventNote({ eventType: 'TlsCertRenewed', description: 'API TLS certificate auto-renewed' })).toBeNull();
        expect(eventNote({ eventType: 'CrlGenerationFailed', description: 'Scheduled CRL generation failed' })).toBe('Scheduled runs only');
        expect(eventNote({ eventType: 'SecurityAlert', description: null })).toBe('Every alert type, under one switch');
        // An event this console does not know is titled by its bare name, so its description says what it is.
        expect(eventNote({ eventType: 'SomethingNew', description: 'Something new happened' })).toBe('Something new happened');
        expect(eventNote({ eventType: 'SomethingNew', description: '  ' })).toBeNull();
        for (const [type, info] of Object.entries(NOTIFICATION_EVENTS))
            if (info.note) expect(info.title.toLowerCase(), type).not.toContain(info.note.toLowerCase());
    });
});
