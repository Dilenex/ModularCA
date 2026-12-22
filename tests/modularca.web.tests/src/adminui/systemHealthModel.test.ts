import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
    CERTIFICATE_POLICY_OFF, CERTIFICATE_SIGN_IN_NO_DOMAIN, HEALTH_CARDS, attentionItems, backupView, cardOfHash, cardStates, certificateLine, crlLine, healthHeadline, healthPath, healthyCards,
    hoursAgo, keystoreFacts, type Fetched, type HealthInputs,
} from '@adminui/pages/systemHealthModel';
import { INSTANCE_MODE_PATH } from '@adminui/pages/instanceMode';
import { pairNoticeWords } from '@adminui/pages/protocolSettingsForm';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');
const ok = <T,>(value: T): Fetched<T> => ({ ok: true, value });
const failed: Fetched<never> = { ok: false, error: 'HTTP 500' };

/** One CA's current CRL as /crl-schedules/current sends it: on schedule and valid for days. */
const crlRow = (over: Record<string, unknown> = {}): any => ({
    caId: 'ca-1', caName: 'Root', caEnabled: true, caCertificateId: 'cert-1', caCertificateSerial: '01',
    caCertificateNotAfter: '2099-01-01T00:00:00Z', keyGeneration: null, scheduleId: 's-1', scheduleName: 'Root CRL', scheduleEnabled: true,
    updateInterval: '0 */6 * * *', nextRunUtc: '2099-01-01T06:00:00Z', fullScheduleCount: 1, hasDelta: false,
    crlNumber: 7, entryCount: 0, thisUpdate: '2026-12-16T06:00:00Z', nextUpdate: '2099-01-01T06:00:00Z', ...over,
});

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
        crlSchedules: ok([crlRow()]),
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

    it('says a protocol on a CA that is not issuing is not issuing, since it still answers', () => {
        const inputs = calm({
            hierarchy: ok([{ id: 'r', name: 'Root', protocolConfigs: [{ protocol: 'ACME', enabled: true, advisories: [{ reason: 'CaDisabled', message: 'The CA is disabled.' }] }] }]),
        });
        expect(attentionItems(inputs)[0]).toMatchObject({ tone: 'warn', text: 'ACME on Root is not issuing', detail: 'The CA is disabled.' });
    });

    it('says what needs attention without calling a healthy server with a refusing protocol healthy, and gives the reason once', () => {
        const inputs = calm({
            hierarchy: ok([{ id: 'r', name: 'Root', protocolConfigs: [{ protocol: 'SCEP', enabled: true, advisories: [{ reason: 'ScepRequiresRsaKey', message: 'SCEP needs RSA.' }] }] }]),
        });
        const items = attentionItems(inputs);
        expect(healthHeadline(inputs.health, items)).toEqual({ text: '1 thing needs attention', tone: 'warn' });
        expect(items[0]).toMatchObject({ tone: 'warn', card: 'protocols', text: 'SCEP on Root refuses every client', detail: 'SCEP needs RSA.', to: '/authorities/protocols' });
        // The card repeats none of it: it lists only protocols under a system profile.
        const page = source('pages/SystemHealth.tsx');
        expect(page).not.toContain('label="Cannot run"');
        expect(page).toContain('{item.detail && <span className="text-ink-muted">{item.detail}</span>}');
    });

    it('lists CMP without a signer and a profile its request profile does not allow, in amber, with Protocol Configuration as the action', () => {
        const inputs = calm({
            hierarchy: ok([{
                id: 'r', name: 'Root', isEnabled: true, cmpSigningCertificateId: null, certificate: { carriesDigitalSignature: false },
                protocolConfigs: [
                    { protocol: 'CMP', enabled: true, advisories: [] },
                    { protocol: 'EST', enabled: true, advisories: [], certProfileNotAllowed: 'The request profile does not allow it. Allowed: TLS Server.' },
                    { protocol: 'SCEP', enabled: false, advisories: [], certProfileNotAllowed: 'Not this one either.' },
                ],
            }]),
        });
        const items = attentionItems(inputs);
        expect(items.map((i) => i.key)).toEqual(['cmp-signer-r', 'profile-not-allowed-r-EST']);
        for (const item of items) expect(item).toMatchObject({ tone: 'warn', card: 'protocols', to: '/authorities/protocols', linkText: 'Protocol Configuration' });
        expect(items[0].text).toBe('CMP on Root has no CMP signing certificate');
        expect(items[1].detail).toContain('Allowed: TLS Server.');
    });

    it('words a profile its request profile does not allow as the Protocol Configuration panel does: every enrollment is refused', () => {
        const est = {
            protocol: 'EST', enabled: true, certProfileName: 'Main Certificate Profile', requestProfileName: 'Enterprise Server (EST)',
            advisories: [{ reason: 'CertProfileNotAllowedByRequestProfile', message: 'EST on this CA is set to a certificate profile its request profile does not allow, so every enrollment is refused.' }],
            certProfileNotAllowed: "The request profile 'Enterprise Server (EST)' does not permit this request: the certificate profile is not one it allows. Allowed: TLS Server.",
            allowedCertProfileNames: ['TLS Server'],
        };
        const items = attentionItems(calm({ hierarchy: ok([{ id: 'r', name: 'Root', isEnabled: true, cmpSigningCertificateId: 'x', protocolConfigs: [est] }]) }));
        // One item for the pair, not a second one for its advisory.
        expect(items.filter((i) => i.card === 'protocols').map((i) => i.key)).toEqual(['profile-not-allowed-r-EST']);
        const item = items.find((i) => i.key === 'profile-not-allowed-r-EST')!;
        const panel = pairNoticeWords({ protocol: 'EST', where: 'Root', current: 'Main Certificate Profile', requestProfileName: 'Enterprise Server (EST)', lead: 'TLS Server', state: 'cannotRun' });
        expect(item.text).toBe('EST on Root is set to a profile its request profile does not allow');
        expect(item.detail).toBe(panel.detail);
        expect(item.detail).toContain('Every enrollment is refused until the certificate profile is changed.');
        expect(item.detail).not.toContain('does not permit this request');
    });

    it('leaves "Healthy" out beside an amber dot too', () => {
        const inputs = calm({ backups: ok({ drReadiness: 'Warning', lastBackupTimestamp: '2026-12-10T02:00:00Z', backupCount: 1, latestBackupValid: true }) });
        const items = attentionItems(inputs);
        expect(healthHeadline(inputs.health, items)).toEqual({ text: '1 thing needs attention', tone: 'warn' });
        const two = calm({ backups: failed, securityPolicy: failed });
        expect(healthHeadline(two.health, attentionItems(two))).toEqual({ text: '2 things need attention', tone: 'warn' });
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

    it('lists profiles whose stored values stop issuance, with the sentence the server wrote and a link to Profiles', () => {
        const message = "Requests can be refused under certificate profile 'A' (unreadable usage list). Open each on the Profiles page, correct it and save.";
        const warned = ok({ ...healthyReady, checks: { ...healthyReady.checks, profileValues: { status: 'warning', message } } });
        expect(attentionItems(calm({ health: warned }))).toEqual([
            { key: 'profile-values', tone: 'warn', card: 'checks', text: 'Some profiles hold values that stop issuance', detail: message, to: '/profiles', linkText: 'Profiles' },
        ]);
        const fine = ok({ ...healthyReady, checks: { ...healthyReady.checks, profileValues: { status: 'ok' } } });
        expect(attentionItems(calm({ health: fine }))).toEqual([]);
        const unknown = ok({ ...healthyReady, checks: { ...healthyReady.checks, profileValues: { status: 'unknown', message: 'x' } } });
        expect(attentionItems(calm({ health: unknown }))).toEqual([]);
    });

    it('warns in amber that the certificate policy is switched off, says what is not enforced in 20 to 40 words, and links to its Settings card', () => {
        const off = ok({ ...healthyReady, checks: { ...healthyReady.checks, certificatePolicy: { enabled: false } } });
        const items = attentionItems(calm({ health: off }));
        expect(items).toEqual([{ key: 'certificate-policy-off', tone: 'warn', card: 'checks', ...CERTIFICATE_POLICY_OFF }]);
        expect(items[0].to).toBe('/settings?tab=Certificates');
        expect(items[0].detail).toMatch(/minimum RSA key size, required SANs, forbidden algorithms or algorithm sunset rules/);
        const words = `${items[0].text} ${items[0].detail}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(healthHeadline(off, items).tone).toBe('warn');

        const on = ok({ ...healthyReady, checks: { ...healthyReady.checks, certificatePolicy: { enabled: true } } });
        expect(attentionItems(calm({ health: on }))).toEqual([]);
        // An older server that does not report it says nothing either.
        expect(attentionItems(calm())).toEqual([]);
    });

    it('warns in amber that certificate sign-in is on without a public domain, in 20 to 40 words, and links to the Public Domain card', () => {
        const signIn = (enabled: boolean, publicDomainSet: boolean) =>
            ok({ ...healthyReady, checks: { ...healthyReady.checks, certificateSignIn: { enabled, publicDomainSet } } });
        const broken = signIn(true, false);
        const items = attentionItems(calm({ health: broken }));
        expect(items).toEqual([{ key: 'certificate-sign-in-no-domain', tone: 'warn', card: 'checks', ...CERTIFICATE_SIGN_IN_NO_DOMAIN }]);
        expect(items[0].to).toBe('/settings?tab=General');
        expect(items[0].detail).toMatch(/refused/);
        expect(items[0].detail).toMatch(/Public Domain card of Settings/);
        const words = `${items[0].text} ${items[0].detail}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
        expect(healthHeadline(broken, items).tone).toBe('warn');

        // Off, or on with a public domain, or a server that does not report it: nothing to say.
        expect(attentionItems(calm({ health: signIn(false, false) }))).toEqual([]);
        expect(attentionItems(calm({ health: signIn(true, true) }))).toEqual([]);
        expect(attentionItems(calm())).toEqual([]);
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

    it('lists expiring certificates without a replacement, CRLs that have not published, and CA notices', () => {
        const items = attentionItems(calm({
            certificates: ok({ ...summary, inExpiryWarning: 3, inExpiryWarningNotReplaced: 2 }),
            crlSchedules: ok([crlRow(), crlRow({ caId: 'ca-2', caName: 'Issuing', caCertificateId: 'cert-2', crlNumber: null, thisUpdate: null, nextUpdate: null })]),
            hierarchy: ok([{ id: 'r', name: 'Root', protocolConfigs: [], keyAdvisories: [{ reason: 'CaCertificateExpiring', message: 'm', severity: 'warning', title: 'Expires soon' }] }]),
        }));
        expect(items.map((i) => [i.card, i.text, i.to])).toEqual([
            ['baseline', 'Root: Expires soon', '/authorities/manage/r'],
            ['certificates', '2 certificates in their expiry warning with no replacement', '/certificates?status=expiring&replaced=no'],
            ['schedules', 'Issuing has not published a CRL yet', '/distribution?tab=crl'],
        ]);
    });

    it('warns of a CRL schedule that is off or missing, and is red once the published CRL has expired', () => {
        const items = attentionItems(calm({
            crlSchedules: ok([
                crlRow({ caName: 'Off CA', caCertificateId: 'c-off', scheduleEnabled: false }),
                crlRow({ caName: 'Unscheduled CA', caCertificateId: 'c-none', scheduleId: null, scheduleEnabled: null }),
                crlRow({ caName: 'Lapsed CA', caCertificateId: 'c-lapsed', scheduleEnabled: false, nextUpdate: '2020-01-01T00:00:00Z' }),
            ]),
        }));
        expect(items.map((i) => [i.tone, i.text.replace(/ (runs out|expired) .*?(?=;| and|$)/, ' $1 DATE')])).toEqual([
            ['crit', 'The CRL of Lapsed CA expired DATE and its CRL schedule is off'],
            ['warn', 'The CRL schedule of Off CA is off; its CRL runs out DATE'],
            ['warn', 'Unscheduled CA has no CRL schedule; its CRL runs out DATE'],
        ]);
    });

    it('leaves out a CA whose certificate has expired, but not a disabled one', () => {
        const lapsed = { scheduleEnabled: false, nextUpdate: '2020-01-01T00:00:00Z' };
        expect(attentionItems(calm({
            crlSchedules: ok([
                crlRow({ ...lapsed, caCertificateId: 'c', caCertificateNotAfter: '2021-01-01T00:00:00Z' }),
            ]),
        }))).toEqual([]);
        expect(attentionItems(calm({ crlSchedules: ok([crlRow({ ...lapsed, caEnabled: false })]) })).map((i) => i.tone)).toEqual(['crit']);
    });

    it('says outside full mode that turning a schedule on waits for it', () => {
        const items = attentionItems(calm({
            mode: ok({ mode: 'restricted' } as any),
            crlSchedules: ok([crlRow({ scheduleEnabled: false })]),
        }));
        expect(items.find((i) => i.card === 'schedules')?.text).toMatch(/is off; its CRL runs out .*; turning it on needs full mode$/);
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

    it('say how many CAs publish a current CRL and since when every one has, from the oldest of their CRLs', () => {
        process.env.TZ = 'UTC';
        const now = new Date('2026-12-16T12:00:00Z');
        expect(crlLine([], now).text).toBe('No CA has a CRL to publish.');
        expect(crlLine([crlRow(), crlRow({ caCertificateId: 'cert-2', thisUpdate: '2026-12-16T04:00:00Z' })], now))
            .toEqual({ text: '2 of 2 CAs publish a current CRL on schedule. Every one published since Dec 16, 2026, 04:00 AM.', warn: null, tone: null, findings: [] });
        expect(crlLine([crlRow()], now).text).toBe('1 of 1 CA publishes a current CRL on schedule. Published Dec 16, 2026, 06:00 AM.');
        const line = crlLine([crlRow(), crlRow({ caCertificateId: 'cert-2', scheduleEnabled: false, nextUpdate: '2026-12-16T10:00:00Z' })], now);
        expect(line).toMatchObject({ text: '1 of 2 CAs publish a current CRL on schedule. Published Dec 16, 2026, 06:00 AM.', warn: '1 CRL needs attention', tone: 'crit' });
        expect(line.findings.map((f) => f.text)).toEqual(['The CRL of Root expired Dec 16, 2026, 10:00 AM and its CRL schedule is off']);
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
        expect(page).toContain('mode: modeCard,');
        expect(page).toContain('systemHealthCards({ modeTop, findings, healthy: healthy.length > 0 })');
        expect(page).not.toContain('DR Readiness');
        expect(page).not.toContain('Oldest last CRL');
        expect(page).not.toContain('Trusted Certs');
    });

    it('keeps the words of the list American and plain', () => {
        const model = source('pages/systemHealthModel.ts');
        expect(model).not.toMatch(/colour|behaviour|licence|enrolment|authoris|organis/i);
    });
});
