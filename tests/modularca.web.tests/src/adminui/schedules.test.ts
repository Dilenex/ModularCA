import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { readCron, readCronLocal, scheduleText, zoneName, zoneOffsetMinutes } from '@adminui/pages/cronReading';
import { CONTINUOUS_JOBS, SCHEDULER_JOB_CATALOG, followsNote, hasFriendlyName, schedulerJobInfo } from '@adminui/pages/schedulerJobCatalog';
import {
    formatLocal, formatRelative, formatUtc, mergeConfigForm, overdueTitle, parseUtc, sameConfigForm, schedulerStatus, schedulerStatusText, schedulesTab, shortInstanceId,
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

describe('readCronLocal', () => {
    const winter = new Date('2026-12-16T12:00:00Z');
    const summer = new Date('2026-07-16T12:00:00Z');

    it('reads a schedule in UTC as UTC', () => {
        for (const expression of ['0 2 * * *', '0 4 * * 1-5', '15 6 * * 1', '0 3 1 * *', '0 */6 * * *', '5 * * * *', '*/15 * * * *'])
            expect(readCronLocal(expression, { timeZone: 'UTC', at: winter }), expression).toBe(readCron(expression));
    });

    it.each([
        ['0 2 * * *', 'Daily at 21:00 EST'],
        ['0 2 * * 1', 'Weekly on Sunday at 21:00 EST'],
        ['0 2 * * 0', 'Weekly on Saturday at 21:00 EST'],
        ['0 2 * * 1-5', 'Sunday to Thursday at 21:00 EST'],
        ['0 2 1 * *', 'Monthly on the last day at 21:00 EST'],
        ['0 2 15 * *', 'Monthly on day 14 at 21:00 EST'],
        ['0 6 15 * *', 'Monthly on day 15 at 01:00 EST'],
        ['0 */6 * * *', 'Every 6 hours from 01:00 EST'],
        ['5 * * * *', 'Every hour at :05'],
        ['*/10 * * * *', 'Every 10 minutes'],
    ])('reads %s in New York in winter as "%s"', (expression, reading) => {
        expect(readCronLocal(expression, { timeZone: 'America/New_York', at: winter })).toBe(reading);
    });

    it('follows daylight saving: the same UTC schedule is an hour later in a New York summer', () => {
        expect(readCronLocal('0 2 * * *', { timeZone: 'America/New_York', at: summer })).toBe('Daily at 22:00 EDT');
        expect(readCronLocal('0 2 * * *', { timeZone: 'America/Los_Angeles', at: winter })).toBe('Daily at 18:00 PST');
        expect(readCronLocal('0 2 * * *', { timeZone: 'America/Los_Angeles', at: summer })).toBe('Daily at 19:00 PDT');
        expect(readCronLocal('0 2 * * *', { timeZone: 'Europe/London', at: summer })).toBe('Daily at 03:00 GMT+1');
    });

    it.each([
        ['0 20 * * 5', 'Weekly on Saturday at 05:00 GMT+9'],
        ['0 20 * * 6', 'Weekly on Sunday at 05:00 GMT+9'],
        ['0 20 * * 1-5', 'Tuesday to Saturday at 05:00 GMT+9'],
        ['0 20 15 * *', 'Monthly on day 16 at 05:00 GMT+9'],
        ['5 */6 * * *', 'Every 6 hours from 03:05 GMT+9'],
        ['0 2 * * *', 'Daily at 11:00 GMT+9'],
    ])('reads %s in Tokyo, a day ahead, as "%s"', (expression, reading) => {
        expect(readCronLocal(expression, { timeZone: 'Asia/Tokyo', at: winter })).toBe(reading);
    });

    it('moves the minute in a zone a half hour off', () => {
        expect(readCronLocal('5 * * * *', { timeZone: 'Asia/Kolkata', at: winter })).toBe('Every hour at :35');
        expect(readCronLocal('0 2 * * *', { timeZone: 'Asia/Kolkata', at: winter })).toBe('Daily at 07:30 GMT+5:30');
    });

    it('does not read a monthly day the zone moves past the 28th', () => {
        expect(readCronLocal('0 20 28 * *', { timeZone: 'Asia/Tokyo', at: winter })).toBeNull();
        expect(readCronLocal('0 2 28 * *', { timeZone: 'America/New_York', at: winter })).toBe('Monthly on day 27 at 21:00 EST');
    });

    it('writes 12-hour times for the pages outside Schedules', () => {
        expect(readCronLocal('0 2 * * *', { timeZone: 'America/New_York', at: winter, hour12: true })).toBe('Daily at 9:00 PM EST');
        expect(readCronLocal('0 5 * * *', { timeZone: 'UTC', at: winter, hour12: true })).toBe('Daily at 5:00 AM UTC');
        expect(readCronLocal('0 0 * * *', { timeZone: 'UTC', at: winter, hour12: true })).toBe('Daily at 12:00 AM UTC');
        expect(readCronLocal('0 12 * * *', { timeZone: 'UTC', at: winter, hour12: true })).toBe('Daily at 12:00 PM UTC');
    });

    it('reads nothing readCron does not read', () => {
        expect(readCronLocal('0 9-17 * * *', { timeZone: 'Asia/Tokyo', at: winter })).toBeNull();
        expect(readCronLocal(null)).toBeNull();
    });

    it('reads in the zone the run times use, whatever zone the tests run in', () => {
        // The browser's zone when none is given: the same offset and name formatLocal shows.
        const at = new Date('2026-12-16T02:00:00Z');
        const offset = zoneOffsetMinutes(at);
        expect(offset).toBe(0 - at.getTimezoneOffset() + 0);
        const local = readCronLocal('0 2 * * *', { at });
        expect(local).toBe(`Daily at ${formatLocal('2026-12-16T02:00:00').slice(-(5 + 1 + zoneName(at).length))}`);
    });
});

describe('scheduleText', () => {
    const winter = new Date('2026-12-16T12:00:00Z');

    it('shows the reading in the zone and UTC with the expression on hover', () => {
        expect(scheduleText('0 2 * * *', { timeZone: 'America/New_York', at: winter }))
            .toEqual({ text: 'Daily at 21:00 EST', raw: false, title: 'Daily at 02:00 UTC (cron 0 2 * * *)' });
    });

    it('falls back to the UTC reading, then to the expression', () => {
        expect(scheduleText('0 20 28 * *', { timeZone: 'Asia/Tokyo', at: winter })?.text).toBe('Monthly on day 28 at 20:00 UTC');
        expect(scheduleText('0 9-17 * * *')).toEqual({ text: '0 9-17 * * *', raw: true, title: 'Cron 0 9-17 * * *, evaluated in UTC' });
        expect(scheduleText('  ')).toBeNull();
        expect(scheduleText(null)).toBeNull();
    });
});

describe('overdue jobs', () => {
    it('say on hover when the missed run was due, in the zone and in UTC', () => {
        expect(overdueTitle('2026-12-16T02:00:00', 'America/New_York'))
            .toBe('A run was due at Dec 15, 2026, 21:00 EST (2026-12-16 02:00:00 UTC), and none has been recorded since.');
        expect(overdueTitle(null)).toBeNull();
        expect(overdueTitle('garbage')).toBeNull();
    });

    it('carry an amber badge on the Schedules page and the job page', () => {
        const ui = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/schedulerUi.tsx'), 'utf8');
        expect(ui).toContain('<StatusBadge status="held" label="Overdue" />');
        for (const file of ['Schedules.tsx', 'SchedulerJobDetail.tsx'])
            expect(readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages', file), 'utf8')).toContain('<OverdueBadge overdueSinceUtc=');
    });
});

describe('a job that follows another', () => {
    it('runs Backup verification after Backup creation while that is enabled', () => {
        expect(followsNote('BackupVerification', [{ name: 'BackupCreation', enabled: true }])).toBe('after Backup creation');
        expect(followsNote('BackupVerification', [{ name: 'BackupCreation', enabled: false }])).toBeNull();
        expect(followsNote('BackupVerification', [])).toBeNull();
        expect(followsNote('BackupCreation', [{ name: 'BackupVerification', enabled: true }])).toBeNull();
        expect(followsNote('NewServerJob', [{ name: 'BackupCreation', enabled: true }])).toBeNull();
    });

    it('names only jobs the catalog knows', () => {
        for (const info of Object.values(SCHEDULER_JOB_CATALOG))
            if (info.follows) expect(SERVER_JOB_NAMES).toContain(info.follows);
    });
});
