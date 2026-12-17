/// <summary>
/// The pure half of the Schedules pages: timestamps, the scheduler status line, the tab in the URL
/// and the merge that keeps unsaved settings through a re-fetch.
/// </summary>

/** How often the Schedules pages load their data again while the tab is visible. */
export const SCHEDULES_REFRESH_MS = 30_000;

/// <summary>
/// The API sends scheduler, CRL and LDAP timestamps as UTC instants without a zone (EF and NCrontab
/// give DateTimeKind.Unspecified). A zoneless string is read as UTC; a zoned one as given.
/// </summary>
export function parseUtc(iso: string | null | undefined): Date | null {
    if (!iso) return null;
    const hasTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(iso);
    const d = new Date(hasTz ? iso : `${iso}Z`);
    return isNaN(d.getTime()) ? null : d;
}

/// <summary>The instant in the browser's zone, e.g. "Dec 15, 2026, 05:00 EST". `timeZone` is for tests.</summary>
export function formatLocal(iso: string | null | undefined, options: { withYear?: boolean; timeZone?: string } = {}): string {
    const d = parseUtc(iso);
    if (!d) return iso ?? '';
    return d.toLocaleString('en-US', {
        year: options.withYear ? 'numeric' : undefined,
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
        hourCycle: 'h23',
        timeZoneName: 'short',
        timeZone: options.timeZone,
    });
}

/// <summary>The instant in UTC for a hover title, e.g. "2026-12-15 05:00:00 UTC".</summary>
export function formatUtc(iso: string | null | undefined): string {
    const d = parseUtc(iso);
    if (!d) return '';
    return `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

/// <summary>"in 5 minutes" or "3 hours ago" relative to `now` (ms since the epoch); "" when there is no time.</summary>
export function formatRelative(iso: string | null | undefined, now: number): string {
    const d = parseUtc(iso);
    if (!d) return '';
    const deltaMs = d.getTime() - now;
    const abs = Math.abs(deltaMs);
    const sec = Math.floor(abs / 1000);
    const min = Math.floor(sec / 60);
    const hr = Math.floor(min / 60);
    const day = Math.floor(hr / 24);
    const [value, unit] = sec < 60 ? [sec, 'second'] : min < 60 ? [min, 'minute'] : hr < 24 ? [hr, 'hour'] : [day, 'day'];
    const label = `${value} ${unit}${value === 1 ? '' : 's'}`;
    return deltaMs >= 0 ? `in ${label}` : `${label} ago`;
}

export interface LeaseLike {
    instanceId: string;
    acquiredAtUtc: string;
    expiresAtUtc: string;
}

export type SchedulerStatus =
    | { kind: 'running'; instanceId: string; renewedAtUtc: string }
    | { kind: 'stale'; instanceId: string; expiresAtUtc: string }
    | { kind: 'none' };

/// <summary>
/// Whether an instance is running the scheduler, from the lease alone. The holder renews the lease
/// once per poll (AcquiredAtUtc is the last renewal), so a lease that ran out less than one poll
/// interval ago is still read as held: with a short lease TTL it lapses between polls.
/// </summary>
export function schedulerStatus(lease: LeaseLike | null | undefined, pollIntervalSeconds: number, now: number): SchedulerStatus {
    if (!lease) return { kind: 'none' };
    const expires = parseUtc(lease.expiresAtUtc);
    if (!expires) return { kind: 'none' };
    const graceMs = Math.max(0, pollIntervalSeconds) * 1000;
    return expires.getTime() + graceMs > now
        ? { kind: 'running', instanceId: lease.instanceId, renewedAtUtc: lease.acquiredAtUtc }
        : { kind: 'stale', instanceId: lease.instanceId, expiresAtUtc: lease.expiresAtUtc };
}

/// <summary>
/// The status line in words. Running is a quiet line: plain words and when the scheduler last
/// checked in; the holder and the lease times are under Coordination. The other two are warnings.
/// </summary>
export function schedulerStatusText(status: SchedulerStatus, now: number): { tone: 'ok' | 'warn'; text: string; detail?: string } {
    if (status.kind === 'running')
        return { tone: 'ok', text: 'The scheduler is running.', detail: `Last checked in ${formatRelative(status.renewedAtUtc, now)}.` };
    if (status.kind === 'stale')
        return {
            tone: 'warn',
            text: `No instance has renewed the scheduler lease since it expired ${formatRelative(status.expiresAtUtc, now)}, so scheduled jobs may not be running. `
                + 'A long job can delay renewal; if this lasts, check the service on each node.',
        };
    return {
        tone: 'warn',
        text: 'No instance has taken the scheduler lease yet, so no scheduled job has run here. '
            + 'The service takes the lease on its first poll; if this lasts, check that the service is running.',
    };
}

/// <summary>
/// The hover title of a job's Overdue badge: when the run it missed fell due, in the zone and in
/// UTC. Null when the server does not call the job overdue (overdueSinceUtc is null).
/// </summary>
export function overdueTitle(overdueSinceUtc: string | null | undefined, timeZone?: string): string | null {
    if (!parseUtc(overdueSinceUtc)) return null;
    return `A run was due at ${formatLocal(overdueSinceUtc, { withYear: true, timeZone })} (${formatUtc(overdueSinceUtc)}), and none has been recorded since.`;
}

/// <summary>An instance id cut to 12 characters for a sentence; the full id goes in a title.</summary>
export function shortInstanceId(id: string): string {
    return id.length > 12 ? `${id.slice(0, 12)}…` : id;
}

export type SchedulesTab = 'jobs' | 'settings';

/** The tab named by `?tab=`; anything else is Jobs. */
export function schedulesTab(param: string | null | undefined): SchedulesTab {
    return param === 'settings' ? 'settings' : 'jobs';
}

export interface SchedulerConfigForm {
    leaseTtl: string;
    policy: string;
    defaultTimeout: string;
    alertThreshold: string;
}

export function sameConfigForm(a: SchedulerConfigForm, b: SchedulerConfigForm): boolean {
    return a.leaseTtl === b.leaseTtl && a.policy === b.policy && a.defaultTimeout === b.defaultTimeout && a.alertThreshold === b.alertThreshold;
}

/// <summary>
/// The form after the server's values change from `previousServer` to `nextServer`: an untouched
/// form follows the server, one with unsaved edits keeps them.
/// </summary>
export function mergeConfigForm(current: SchedulerConfigForm | null, previousServer: SchedulerConfigForm | null, nextServer: SchedulerConfigForm): SchedulerConfigForm {
    if (!current || !previousServer || sameConfigForm(current, previousServer)) return nextServer;
    return current;
}
