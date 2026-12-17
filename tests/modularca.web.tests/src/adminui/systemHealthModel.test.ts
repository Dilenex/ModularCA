import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
    HEALTH_CARDS, attentionItems, backupView, cardOfHash, cardStates, certificateLine, crlLine, healthHeadline, healthPath, healthyCards,
    hoursAgo, keystoreFacts, type Fetched, type HealthInputs,
} from '@adminui/pages/systemHealthModel';
import { INSTANCE_MODE_PATH } from '@adminui/pages/instanceMode';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');
const ok = <T,>(value: T): Fetched<T> => ({ ok: true, value });
const failed: Fetched<never> = { ok: false, error: 'HTTP 500' };

const healthyReady = {
    status: 'healthy',
    checks: {
        database: { status: 'healthy' }, auditDatabase: { status: 'healthy' }, keystore: { status: 'healthy', caSigners: 4, trustedCerts: 5, keystoreDirectoryExists: true },
        signer: { status: 'healthy', unlocked: true, keyCount: 4, backend: 'file' }, tlsCertificate: { status: 'healthy' }, diskSpace: { status: 'healthy' },
        journal: { status: 'ok', verified: true },
    },
};

const summary = {
    generatedAt: '2026-12-16T12:00:00Z', replacementWindowDays: 30, total: 12, active: 10, revoked: 1, expired: 1, inExpiryWarning: 0, inExpiryWarningNotReplaced: 0,
    inExpiryAlert: 0, inExpiryAlertNotReplaced: 0, expiringWithin7Days: 0, expiringWithin30Days: 0, expiringWithin7DaysNotReplaced: 0, expiringWithin30DaysNotReplaced: 0,
    recentlyExpiredNotReplaced: 0, expiredNotReplaced: 0, expiredReplaced: 1, retiredOrDismissed: 0,
} as any;

/** Every read answered, and nothing to say. */
function calm(over: Partial<HealthInputs> = {}): HealthInputs {
    return {
        health: ok(healthyReady),
        hierarchy: ok([{ id: 'r', name: 'Root', ocspResponder: { mode: 'delegated', problem: null }, protocolConfigs: [], children: [] }]),
        sshKeys: ok([]),
        securityPolicy: ok({ maxSessionLifetimeHours: 12 }),
        guidance: ok({ nist80063B: { preset: 'nist-sp-800-63b', name: 'NIST', meets: true, differences: [] }, bundledBlocklist: { available: true, entries: 10, fileName: 'x.txt', inUse: true } }),
        backups: ok({ drReadiness: 'Ready', lastBackupTimestamp: '2026-12-16T02:00:00Z', lastBackupAgeHours: 10.6, backupCount: 3, latestBackupValid: true, backupDirectory: '/var/lib/modularca/backups', issues: [] }),
        crlSchedules: ok([{ enabled: true, lastGenerated: '2026-12-16T06:00:00Z' }]),
        features: ok([{ enabled: true }]),
        certificates: ok(summary),
        activity: ok({ since: '2026-12-15T12:00:00Z', hours: 24, est: 0, scep: 0, cmp: 0, acme: 0, msae: 0 } as any),
        mode: ok({ mode: 'full', source: 'default', hubConnection: false, stillWorks: '' } as any),
        ...over,
    };
}

describe('the headline of System Health', () => {
    it('is the server\'s own status alone when nothing needs attention', () => {
        const inputs = calm();
        const items = attentionItems(inputs);
        expect(items).toEqual([]);
        expect(healthHeadline(inputs.health, items)).toEqual({ text: 'Healthy', tone: 'ok' });
    });

    it('counts what needs attention after the status, so a healthy server with a refusing protocol says so', () => {
        const inputs = calm({
            hierarchy: ok([{ id: 'r', name: 'Root', protocolConfigs: [{ protocol: 'SCEP', enabled: true, advisories: [{ reason: 'ScepRequiresRsaKey', message: 'SCEP needs RSA.' }] }] }]),
        });
        const items = attentionItems(inputs);
        expect(healthHeadline(inputs.health, items)).toEqual({ text: 'Healthy, 1 thing needs attention', tone: 'crit' });
        expect(items[0]).toMatchObject({ tone: 'crit', card: 'protocols', text: 'SCEP on Root refuses every client', to: '/authorities/protocols' });
    });

    it('leads with a degraded or unhealthy status, and never says healthy when the readiness check failed', () => {
        const degraded = calm({ health: ok({ ...healthyReady, status: 'degraded', checks: { ...healthyReady.checks, diskSpace: { status: 'degraded', lowDiskSpace: true } } }) });
        const backupsOld = { ...degraded, backups: ok({ drReadiness: 'Warning', lastBackupTimestamp: '2026-12-10T02:00:00Z', backupCount: 1, latestBackupValid: true }) };
        expect(healthHeadline(backupsOld.health, attentionItems(backupsOld))).toEqual({ text: 'Degraded, 2 things need attention', tone: 'warn' });
        const unhealthy = calm({ health: ok({ status: 'unhealthy', checks: {} }) });
        expect(healthHeadline(unhealthy.health, attentionItems(unhealthy))).toEqual({ text: 'Unhealthy, 1 thing needs attention', tone: 'crit' });
        const noAnswer = calm({ health: failed });
        expect(healthHeadline(noAnswer.health, attentionItems(noAnswer))).toEqual({ text: 'Not known, 1 thing needs attention', tone: 'unknown' });
        expect(healthHeadline(null, [])).toEqual({ text: 'Checking...', tone: 'loading' });
    });

    it('adds notices without calling them something that needs attention', () => {
        const inputs = calm({ securityPolicy: ok({ maxSessionLifetimeHours: 72 }) });
        const items = attentionItems(inputs);
        expect(items.map((i) => i.tone)).toEqual(['notice']);
        expect(healthHeadline(inputs.health, items)).toEqual({ text: 'Healthy, 1 notice', tone: 'ok' });
    });
});

describe('the Needs attention list', () => {
    it('lists every read that failed as not known, and never counts its card as healthy', () => {
        const inputs = calm({ hierarchy: failed, backups: failed, activity: failed, mode: failed, certificates: failed });
        const items = attentionItems(inputs);
        expect(items.map((i) => [i.key, i.tone])).toEqual([
            ['unknown-hierarchy', 'unknown'], ['unknown-backups', 'unknown'], ['unknown-certificates', 'unknown'], ['unknown-activity', 'unknown'], ['unknown-mode', 'unknown'],
        ]);
        const states = cardStates(inputs, items);
        expect(states).toMatchObject({ ocsp: 'unknown', protocols: 'unknown', baseline: 'unknown', backups: 'unknown', certificates: 'unknown', checks: 'healthy', schedules: 'healthy' });
        expect(healthyCards(states).map((c) => c.id)).toEqual(['checks', 'schedules']);
        expect(items.find((i) => i.key === 'unknown-mode')!.to).toBe(INSTANCE_MODE_PATH);
    });

    it('holds a card back from healthy while its reads are under way', () => {
        const inputs = calm({ guidance: null, health: null });
        const states = cardStates(inputs, attentionItems(inputs));
        expect(states.baseline).toBe('loading');
        expect(states.checks).toBe('loading');
        expect(healthyCards(states).map((c) => c.id)).not.toContain('baseline');
    });

    it('puts critical lines first, then warnings, unknowns and notices, each linked to its card or where it is fixed', () => {
        const inputs = calm({
            securityPolicy: ok({ maxSessionLifetimeHours: 72 }),
            sshKeys: failed,
            backups: ok({ drReadiness: 'Warning', lastBackupTimestamp: '2026-12-10T02:00:00Z', lastBackupAgeHours: 150, backupCount: 2, latestBackupValid: true }),
            hierarchy: ok([{ id: 'r', name: 'Root', ocspResponder: { mode: 'none', problem: 'No responder certificate.' }, protocolConfigs: [] }]),
        });
        const items = attentionItems(inputs);
        expect(items.map((i) => [i.tone, i.text, i.to])).toEqual([
            ['crit', 'OCSP for Root refuses every request', '/authorities/manage/r'],
            ['warn', 'Backups: older than 3 days', '/backup'],
            ['unknown', 'The SSH CA keys did not load, so their notices are not known', healthPath('security-baseline')],
            ['notice', 'The maximum session lifetime is longer than a new install starts with', '/settings?tab=Security'],
        ]);
    });

    it('says what the readiness answer found: a locked signer, a TLS certificate near its end, the journal and SSH keys', () => {
        const items = attentionItems(calm({
            health: ok({
                status: 'unhealthy',
                checks: {
                    ...healthyReady.checks,
                    signer: { status: 'unhealthy', unlocked: false, sshKeys: { total: 2, held: 0, notHeld: [{ id: 'k1', name: 'Hosts' }], awaitingImport: [{ id: 'k2', name: 'Users' }] } },
                    tlsCertificate: { status: 'degraded', daysRemaining: 12 },
                    keystore: { status: 'healthy', caSigners: 3, trustedCerts: 3, expiringCaCerts: 2, expiredCaCerts: 1 },
                    journal: { status: 'crl_refused' },
                },
            }),
        }));
        expect(items.map((i) => [i.tone, i.text])).toEqual([
            ['crit', 'The signer is locked: nothing can be issued until its keystore unlocks'],
            ['crit', '1 CA certificate in the keystore has expired'],
            ['crit', 'Signer journal: CRL refused'],
            ['crit', 'SSH CA key Hosts is not held by the signer'],
            ['warn', "The console's TLS certificate expires in 12 days"],
            ['warn', '1 CA certificate expires within 30 days'],
            ['warn', 'SSH CA key Users waits to be imported into the signer'],
        ]);
        expect(items.find((i) => i.text.startsWith("The console's TLS"))!.to).toBe('/webtls');
    });

    it('still says a status the sub-checks do not explain', () => {
        expect(attentionItems(calm({ health: ok({ status: 'degraded', checks: healthyReady.checks }) })))
            .toEqual([expect.objectContaining({ key: 'readiness', tone: 'warn', text: 'The readiness check reports degraded' })]);
    });

    it('lists a mode other than full, DR mode in red, and links to the mode on this page', () => {
        expect(attentionItems(calm({ mode: ok({ mode: 'maintenance' } as any) }))).toEqual([
            { key: 'mode', tone: 'warn', card: 'mode', text: 'Maintenance mode is on', to: INSTANCE_MODE_PATH, linkText: 'Instance mode' },
        ]);
        expect(attentionItems(calm({ mode: ok({ mode: 'dr' } as any) }))[0]).toMatchObject({ tone: 'crit', text: 'DR mode is on' });
    });

    it('lists expiring certificates without a replacement, CRL schedules that never published, and CA notices', () => {
        const items = attentionItems(calm({
            certificates: ok({ ...summary, inExpiryWarning: 3, inExpiryWarningNotReplaced: 2 }),
            crlSchedules: ok([{ enabled: true, lastGenerated: '2026-12-16T06:00:00Z' }, { enabled: true, lastGenerated: null }]),
            hierarchy: ok([{ id: 'r', name: 'Root', protocolConfigs: [], keyAdvisories: [{ reason: 'CaCertificateExpiring', message: 'm', severity: 'warning', title: 'Expires soon' }] }]),
        }));
        expect(items.map((i) => [i.card, i.text, i.to])).toEqual([
            ['baseline', 'Root: Expires soon', '/authorities/manage/r'],
            ['certificates', '2 certificates in their expiry warning with no replacement', '/certificates?status=expiring&replaced=no'],
            ['schedules', '1 CRL schedule has not published a CRL yet', '/schedules'],
        ]);
    });
});

describe('the lines the cards write', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('give ages in whole hours, then days', () => {
        expect(hoursAgo(0.4)).toBe('less than an hour ago');
        expect(hoursAgo(1.9)).toBe('1 hour ago');
        expect(hoursAgo(2.5)).toBe('2 hours ago');
        expect(hoursAgo(47.9)).toBe('47 hours ago');
        expect(hoursAgo(50)).toBe('2 days ago');
        expect(hoursAgo(Number.NaN)).toBe('less than an hour ago');
    });

    it('say whether backups are current and that they are kept on this host only', () => {
        process.env.TZ = 'UTC';
        const view = backupView({ drReadiness: 'Ready', lastBackupTimestamp: '2026-12-16T02:00:00Z', lastBackupAgeHours: 10.6, backupCount: 3, backupDirectory: '/var/lib/modularca/backups', issues: [] });
        expect(view.label).toBe('Backups: current');
        expect(view.tone).toBe('ok');
        expect(view.last).toBe('Last backup Dec 16, 2026, 02:00 AM, 10 hours ago.');
        expect(view.where).toBe('Kept on this host only, in /var/lib/modularca/backups. Nothing copies them elsewhere: keep a copy off the host.');
        expect(backupView({ drReadiness: 'Critical', backupCount: 0, issues: ['No backup archives found'] })).toMatchObject({
            label: 'Backups: none', tone: 'crit', last: 'No backup has been made.', where: 'Backups are written to the backup directory, on this host only.', issues: ['No backup archives found'],
        });
        expect(backupView({ drReadiness: 'Critical', lastBackupTimestamp: '2026-12-01T00:00:00Z', backupCount: 2, latestBackupValid: false }).label).toBe('Backups: the latest failed its check');
        expect(backupView({ drReadiness: 'Critical', lastBackupTimestamp: '2026-12-01T00:00:00Z', backupCount: 2, latestBackupValid: true }).label).toBe('Backups: out of date');
        expect(backupView({}).label).toBe('Backups: not known');
        expect(backupView({}).label).not.toMatch(/DR Readiness/);
    });

    it('say since when every CRL has been published, from the schedule that waited longest', () => {
        process.env.TZ = 'UTC';
        const now = new Date('2026-12-16T12:00:00Z');
        expect(crlLine([], now).text).toBe('No CRL schedule is set.');
        expect(crlLine([{ enabled: true, lastGenerated: '2026-12-16T06:00:00Z' }, { enabled: true, lastGenerated: '2026-12-16T04:00:00Z' }, { enabled: false }], now))
            .toEqual({ text: '2 of 3 CRL schedules on. Every CRL published since Dec 16, 2026, 04:00 AM.', warn: null, neverRun: 0 });
        expect(crlLine([{ enabled: true, lastRun: '2026-12-16T06:00:00Z' }], now).text).toBe('1 of 1 CRL schedule on. CRL published Dec 16, 2026, 06:00 AM.');
        expect(crlLine([{ enabled: true, lastGenerated: '2026-12-16T06:00:00Z' }, { enabled: true }, { enabled: true }], now))
            .toEqual({ text: '3 of 3 CRL schedules on. The others published since Dec 16, 2026, 06:00 AM.', warn: '2 CRL schedules have not published a CRL yet', neverRun: 2 });
    });

    it('put the certificate counts on one line, and explain the keystore counts', () => {
        expect(certificateLine({ total: 1234, active: 1200, revoked: 30, expired: 4, inExpiryWarning: 2 }))
            .toBe('1,234 certificates: 1,200 active, 30 revoked, 4 expired, 2 in expiry warning.');
        expect(keystoreFacts({ caSigners: 4, trustedCerts: 5 })).toEqual([
            { label: 'CA keys held', value: '4', hint: 'the CAs whose private key the keystore holds' },
            { label: 'CA certificates trusted', value: '5', hint: 'every CA certificate in the keystore, with its key or without' },
        ]);
        expect(keystoreFacts({ status: 'unhealthy' })).toEqual([]);
    });
});

describe('the places on System Health that links point at', () => {
    it('finds the card a hash names, and nothing for any other hash', () => {
        expect(cardOfHash('#backups')).toBe('backups');
        expect(cardOfHash('#ocsp-responders')).toBe('ocsp');
        expect(cardOfHash('#instance-mode')).toBeNull();
        expect(cardOfHash('')).toBeNull();
        expect(cardOfHash(null)).toBeNull();
    });

    it('gives every card its anchor on the page, opens the folded cards for a link into them, and keeps the mode anchor', () => {
        const page = source('pages/SystemHealth.tsx');
        for (const c of HEALTH_CARDS) expect(page, c.anchor).toContain(`id="${c.anchor}"`);
        expect(page).toContain('useScrollToHash(ready)');
        expect(page).toContain("healthyOpen ?? (touring || (hashCard !== null && states[hashCard] === 'healthy'))");
        expect(source('components/InstanceModeCard.tsx')).toContain('id={INSTANCE_MODE_ANCHOR}');
        // Two places for the mode card: the top while the mode restricts anything, the bottom otherwise.
        expect(page).toContain('{modeTop && modeCard}');
        expect(page).toContain('{!modeTop && modeCard}');
        expect(page).not.toContain('DR Readiness');
        expect(page).not.toContain('Oldest last CRL');
        expect(page).not.toContain('Trusted Certs');
    });

    it('keeps the words of the list American and plain', () => {
        const model = source('pages/systemHealthModel.ts');
        expect(model).not.toMatch(/colour|behaviour|licence|enrolment|authoris|organis/i);
    });
});
