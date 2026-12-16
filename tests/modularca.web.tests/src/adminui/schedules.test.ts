import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { readCron } from '@adminui/pages/cronReading';
import { CONTINUOUS_JOBS, SCHEDULER_JOB_CATALOG, hasFriendlyName, schedulerJobInfo } from '@adminui/pages/schedulerJobCatalog';
import {
    formatLocal, formatRelative, formatUtc, mergeConfigForm, parseUtc, sameConfigForm, schedulerStatus, schedulerStatusText, schedulesTab, shortInstanceId,
    type SchedulerConfigForm,
} from '@adminui/pages/schedulesModel';

/**
 * Every job name GET /api/v1/admin/scheduler/jobs can return: the keys of the dispatch table in
 * ModularCA.Core/Services/SchedulerJobRegistry.cs, in its order. Continuous jobs are the entries
 * built with `setEnabled: null`.
 */
const SERVER_JOB_NAMES = [
    'BackupCreation', 'BackupVerification', 'AuditRetention', 'AutoRenewal', 'Compliance', 'CertExpiryNotification',
    'CertExpire', 'AcmeCleanup', 'ProtocolCleanup', 'SshLoginNameSweep', 'LdapGroupSync', 'TlsRenewal',
];
const SERVER_CONTINUOUS_JOBS = ['AcmeCleanup', 'ProtocolCleanup', 'SshLoginNameSweep', 'TlsRenewal'];

const registrySource = readFileSync(resolve(__dirname, '../../../../ModularCA.Core/Services/SchedulerJobRegistry.cs'), 'utf8');

describe('scheduler job catalog', () => {
    it('mirrors the server registry', () => {
        const names = [...registrySource.matchAll(/\["(\w+)"\]\s*=\s*new JobEntry\(/g)].map((m) => m[1]);
        expect(names).toEqual(SERVER_JOB_NAMES);
        const continuous = [...registrySource.matchAll(/\["(\w+)"\]\s*=\s*new JobEntry\(((?:(?!new JobEntry\()[\s\S])*?)setEnabled:\s*null/g)].map((m) => m[1]);
        expect(continuous).toEqual(SERVER_CONTINUOUS_JOBS);
    });

    it.each(SERVER_JOB_NAMES)('has a friendly name and a description for %s', (name) => {
        const info = SCHEDULER_JOB_CATALOG[name];
        expect(info).toBeDefined();
        expect(info.friendlyName.trim()).not.toBe('');
        expect(info.friendlyName).not.toBe(name);
        expect(info.description.trim().length).toBeGreaterThan(20);
        expect(hasFriendlyName(name)).toBe(true);
    });

    it('has no entry the server does not return', () => {
        expect(Object.keys(SCHEDULER_JOB_CATALOG).sort()).toEqual([...SERVER_JOB_NAMES].sort());
    });

    it('gives each job its own friendly name', () => {
        const names = Object.values(SCHEDULER_JOB_CATALOG).map((i) => i.friendlyName);
        expect(new Set(names).size).toBe(names.length);
    });

    it('marks the continuous jobs the server cannot disable', () => {
        expect([...CONTINUOUS_JOBS].sort()).toEqual([...SERVER_CONTINUOUS_JOBS].sort());
    });

    it('links only to console routes that exist', () => {
        const app = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/App.tsx'), 'utf8');
        const routes = new Set([...app.matchAll(/<Route path="([^"]+)"/g)].map((m) => m[1]));
        for (const info of Object.values(SCHEDULER_JOB_CATALOG)) {
            if (info.link) expect(routes, info.link.to).toContain(info.link.to);
        }
    });

    it('keeps the two renewal jobs apart', () => {
        expect(SCHEDULER_JOB_CATALOG.AutoRenewal.description).toMatch(/not CA certificates/);
        expect(SCHEDULER_JOB_CATALOG.AutoRenewal.description).toMatch(/Web TLS renewal/);
        expect(SCHEDULER_JOB_CATALOG.TlsRenewal.description).toMatch(/console and API/);
        expect(SCHEDULER_JOB_CATALOG.TlsRenewal.description).toMatch(/Certificate auto-renewal/);
        expect(SCHEDULER_JOB_CATALOG.TlsRenewal.link?.to).toBe('/webtls');
    });

    it('falls back to the internal name with no description for an unknown job', () => {
        expect(schedulerJobInfo('NewServerJob')).toEqual({ friendlyName: 'NewServerJob', description: '' });
        expect(hasFriendlyName('NewServerJob')).toBe(false);
        expect(schedulerJobInfo('toString').friendlyName).toBe('toString');
        expect(schedulerJobInfo('backupcreation').friendlyName).toBe('backupcreation');
    });
});

describe('readCron', () => {
    it.each([
        ['*/5 * * * *', 'Every 5 minutes'],
        ['*/10 * * * *', 'Every 10 minutes'],
        ['*/15 * * * *', 'Every 15 minutes'],
        ['*/30 * * * *', 'Every 30 minutes'],
        ['* * * * *', 'Every minute'],
        ['*/1 * * * *', 'Every minute'],
        ['0 * * * *', 'Every hour at :00'],
        ['5 */1 * * *', 'Every hour at :05'],
        ['0 */6 * * *', 'Every 6 hours from 00:00 UTC'],
        ['30 */12 * * *', 'Every 12 hours from 00:30 UTC'],
        ['0 5 * * *', 'Daily at 05:00 UTC'],
        ['0 2 * * *', 'Daily at 02:00 UTC'],
        ['0 0 * * *', 'Daily at 00:00 UTC'],
        ['59 23 * * *', 'Daily at 23:59 UTC'],
        ['00 05 * * *', 'Daily at 05:00 UTC'],
        ['  0   3  *  *  *  ', 'Daily at 03:00 UTC'],
        ['0 4 * * 1-5', 'Weekdays at 04:00 UTC'],
        ['0 4 * * 0', 'Weekly on Sunday at 04:00 UTC'],
        ['15 6 * * 1', 'Weekly on Monday at 06:15 UTC'],
        ['0 4 * * 6', 'Weekly on Saturday at 04:00 UTC'],
        ['0 3 1 * *', 'Monthly on day 1 at 03:00 UTC'],
        ['0 3 28 * *', 'Monthly on day 28 at 03:00 UTC'],
    ])('reads %s as "%s"', (expression, reading) => {
        expect(readCron(expression)).toBe(reading);
    });

    it('reads every default schedule in SystemConfig', () => {
        for (const expression of ['0 3 * * *', '*/10 * * * *', '0 5 * * *', '*/15 * * * *', '*/5 * * * *', '0 2 * * *', '0 6 * * *', '0 1 * * *', '0 4 * * *']) {
            expect(readCron(expression), expression).not.toBeNull();
        }
    });

    it.each([
        // empty or not five fields
        [''], ['   '], [null], [undefined], ['0 5 * *'], ['0 0 5 * * *'], ['@daily'], ['0 5 * * * extra'],
        // steps that do not divide the hour or the day evenly
        ['*/7 * * * *'], ['*/45 * * * *'], ['0 */5 * * *'], ['0 */7 * * *'],
        // out of range or malformed
        ['*/0 * * * *'], ['*/60 * * * *'], ['60 * * * *'], ['0 24 * * *'], ['0 */24 * * *'], ['-1 5 * * *'], ['a b c d e'], ['0 5 * * 7'], ['0 5 0 * *'], ['0 5 32 * *'], ['000 5 * * *'], ['0 5 * * */2'],
        // days a month may not have, and names
        ['0 3 29 * *'], ['0 3 31 * *'], ['0 5 * * MON'], ['0 5 * JAN *'],
        // shapes it does not state
        ['0 5 * 1 *'], ['0 5 1 1 *'], ['0 5 1 * 1'], ['0,30 * * * *'], ['0 1,13 * * *'], ['0-30 * * * *'], ['0 9-17 * * *'], ['*/15 9 * * *'], ['*/15 */2 * * *'],
        ['* 5 * * *'], ['0 5 */2 * *'], ['0 5 * * 1-6'], ['0 5 * * 1,3'], ['0 0-23/2 * * *'], ['0 5 ? * *'], ['0 5 L * *'],
    ])('refuses %j', (expression) => {
        expect(readCron(expression as string | null | undefined)).toBeNull();
    });
});

describe('scheduler timestamps', () => {
    it('reads a zoneless timestamp as UTC and a zoned one as given', () => {
        expect(parseUtc('2026-12-15T05:00:00')?.toISOString()).toBe('2026-12-15T05:00:00.000Z');
        expect(parseUtc('2026-12-15T05:00:00Z')?.toISOString()).toBe('2026-12-15T05:00:00.000Z');
        expect(parseUtc('2026-12-15T06:00:00+01:00')?.toISOString()).toBe('2026-12-15T05:00:00.000Z');
        expect(parseUtc('2026-12-15T05:00:00.1234567')?.toISOString()).toBe('2026-12-15T05:00:00.123Z');
        expect(parseUtc(null)).toBeNull();
        expect(parseUtc('')).toBeNull();
        expect(parseUtc('not a date')).toBeNull();
    });

    it('shows UTC for the hover title', () => {
        expect(formatUtc('2026-12-15T05:00:00')).toBe('2026-12-15 05:00:00 UTC');
        expect(formatUtc(null)).toBe('');
    });

    it('shows the time in the given zone with the zone named', () => {
        expect(formatLocal('2026-12-15T05:00:00', { timeZone: 'UTC' })).toBe('Dec 15, 05:00 UTC');
        expect(formatLocal('2026-12-15T05:00:00', { timeZone: 'America/New_York' })).toBe('Dec 15, 00:00 EST');
        expect(formatLocal('2026-12-15T05:00:00', { timeZone: 'UTC', withYear: true })).toBe('Dec 15, 2026, 05:00 UTC');
        expect(formatLocal(null)).toBe('');
        expect(formatLocal('garbage')).toBe('garbage');
    });

    it('says how long ago or how soon', () => {
        const now = Date.parse('2026-12-15T05:00:00Z');
        expect(formatRelative('2026-12-15T05:00:30', now)).toBe('in 30 seconds');
        expect(formatRelative('2026-12-15T04:59:59', now)).toBe('1 second ago');
        expect(formatRelative('2026-12-15T05:15:00', now)).toBe('in 15 minutes');
        expect(formatRelative('2026-12-15T02:00:00', now)).toBe('3 hours ago');
        expect(formatRelative('2026-12-17T05:00:00', now)).toBe('in 2 days');
        expect(formatRelative(null, now)).toBe('');
    });
});

describe('schedulerStatus', () => {
    const now = Date.parse('2026-12-15T05:00:00Z');
    const lease = (expiresAtUtc: string) => ({ instanceId: 'abcdef0123456789', acquiredAtUtc: '2026-12-15T04:59:30', expiresAtUtc });

    it('reads an unexpired lease as running', () => {
        expect(schedulerStatus(lease('2026-12-15T05:00:30'), 30, now)).toEqual({ kind: 'running', instanceId: 'abcdef0123456789', renewedAtUtc: '2026-12-15T04:59:30' });
    });

    it('allows one poll interval after expiry, since a short lease lapses between polls', () => {
        expect(schedulerStatus(lease('2026-12-15T04:59:45'), 30, now).kind).toBe('running');
        expect(schedulerStatus(lease('2026-12-15T04:59:30'), 30, now).kind).toBe('stale');
        expect(schedulerStatus(lease('2026-12-15T04:50:00'), 30, now)).toEqual({ kind: 'stale', instanceId: 'abcdef0123456789', expiresAtUtc: '2026-12-15T04:50:00' });
    });

    it('reads no lease as none', () => {
        expect(schedulerStatus(null, 30, now)).toEqual({ kind: 'none' });
        expect(schedulerStatus({ instanceId: 'x', acquiredAtUtc: '', expiresAtUtc: 'bad' }, 30, now)).toEqual({ kind: 'none' });
    });

    it('words the running case plainly, without the holder or the lease', () => {
        const line = schedulerStatusText(schedulerStatus(lease('2026-12-15T05:00:30'), 30, now), now);
        expect(line).toEqual({ tone: 'ok', text: 'The scheduler is running.', detail: 'Last checked in 30 seconds ago.' });
        expect(`${line.text} ${line.detail}`).not.toMatch(/lease|abcdef/);
        expect(schedulerStatusText(schedulerStatus(lease('2026-12-15T04:50:00'), 30, now), now).tone).toBe('warn');
        expect(schedulerStatusText({ kind: 'none' }, now).tone).toBe('warn');
    });

    it('shortens a long instance id', () => {
        expect(shortInstanceId('abcdef0123456789')).toBe('abcdef012345…');
        expect(shortInstanceId('host-1')).toBe('host-1');
    });
});

describe('schedules tab', () => {
    it('opens Settings only when the URL names it', () => {
        expect(schedulesTab('settings')).toBe('settings');
        expect(schedulesTab('jobs')).toBe('jobs');
        expect(schedulesTab(null)).toBe('jobs');
        expect(schedulesTab('Settings')).toBe('jobs');
        expect(schedulesTab('crl')).toBe('jobs');
    });
});

describe('mergeConfigForm', () => {
    const server: SchedulerConfigForm = { leaseTtl: '60', policy: 'SkipMissed', defaultTimeout: '120', alertThreshold: '3' };
    const changed: SchedulerConfigForm = { ...server, leaseTtl: '90' };

    it('takes the server values first', () => {
        expect(mergeConfigForm(null, null, server)).toBe(server);
    });

    it('follows the server while the form is untouched', () => {
        expect(mergeConfigForm({ ...server }, server, changed)).toBe(changed);
    });

    it('keeps unsaved edits through a re-fetch', () => {
        const edited = { ...server, policy: 'RunOnce' };
        expect(mergeConfigForm(edited, server, server)).toBe(edited);
        expect(mergeConfigForm(edited, server, changed)).toBe(edited);
    });

    it('compares every field', () => {
        expect(sameConfigForm(server, { ...server })).toBe(true);
        for (const key of Object.keys(server) as (keyof SchedulerConfigForm)[]) {
            expect(sameConfigForm(server, { ...server, [key]: 'x' }), key).toBe(false);
        }
    });
});
