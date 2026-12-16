import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    type DeliveryState, type NotificationPreference, NOTIFICATION_EVENTS, channelsText, deliveryBanner, draftsFromStored, endpointUrlProblem,
    endpointsBlockedReason, endpointsBody, endpointsOriginText, eventDelivery, eventTitle, newDraft, resolveRecipients, testEmailBlockedReason,
} from '@adminui/pages/notificationEvents';

const words = (text: string): number => text.trim().split(/\s+/).length;
const repo = resolve(__dirname, '../../../..');

const mail = { enabled: true, smtpHost: 'smtp.example.com', adminRecipients: 'ops@example.com, sec@example.com' };
const hooks = { enabled: true, endpoints: [{ events: [] }, { events: ['certrevoked'] }] };
const pref = (eventType: string, enabled = true, recipients: string | null = null): NotificationPreference => ({ eventType, enabled, recipients });

describe('the event list', () => {
    it('names every event the server seeds a preference for', () => {
        const seeder = readFileSync(resolve(repo, 'ModularCA.Bootstrap/BootstrapProfileSeeder.cs'), 'utf8');
        const seeded = [...seeder.matchAll(/new NotificationPreferenceEntity\s*\{\s*EventType\s*=\s*"(\w+)"/g)].map((m) => m[1]);
        expect(seeded.length).toBeGreaterThanOrEqual(8);
        for (const e of seeded) expect(NOTIFICATION_EVENTS[e], e).toBeDefined();
        expect(Object.keys(NOTIFICATION_EVENTS).sort()).toEqual([...new Set(seeded)].sort());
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

    it('is Not raised for an event nothing raises, whatever is set up', () => {
        expect(eventDelivery(pref('CrlGenerationFailed'), { email: mail, webhook: hooks }).status).toBe('not-raised');
    });

    it('notes that expiry webhooks need email for the daily scan', () => {
        const d = eventDelivery(pref('CertExpiring'), { email: { enabled: false }, webhook: hooks });
        expect(channelsText(d.channels)).toContain('only for renewals that wait for approval');
    });
});

describe('the recipients of an event', () => {
    it('are the override, else the admin default, else none', () => {
        expect(resolveRecipients(pref('CertRevoked', true, 'pki@example.com'), { email: mail })).toEqual({ kind: 'override', addresses: ['pki@example.com'] });
        expect(resolveRecipients(pref('CertRevoked'), { email: mail })).toEqual({ kind: 'admins', addresses: ['ops@example.com', 'sec@example.com'] });
        expect(resolveRecipients(pref('CertRevoked'), { email: { ...mail, adminRecipients: ' ' } })).toEqual({ kind: 'none' });
    });

    it("are the account's own address for password mail", () => {
        expect(resolveRecipients(pref('PasswordReset', true, 'x@example.com'), { email: mail })).toEqual({ kind: 'account' });
    });
});

describe('Send Test Email', () => {
    it('is unavailable for the reasons the server refuses', () => {
        expect(testEmailBlockedReason({ email: { enabled: false } })).toContain('email is off');
        expect(testEmailBlockedReason({ email: { enabled: true, smtpHost: '' } })).toContain('no SMTP server');
        expect(testEmailBlockedReason({ email: { enabled: true, smtpHost: 'smtp.example.com', adminRecipients: '' } })).toContain('no admin recipient');
        expect(testEmailBlockedReason({ email: mail })).toBeNull();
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
