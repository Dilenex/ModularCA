/*
 * What the Settings page says of syslog forwarding, the Windows Event Log and the metrics
 * endpoint: whether anything is sent, from what the node reported at its start (`logSinks` in
 * GET /api/v1/admin/config, LogSinkState on the server), and what a Save sends. The three are
 * switched by feature flags that the node reads when it starts, the same switches the Features
 * tab shows. No JSX here, so tests/modularca.web.tests covers it.
 */

import type { LogSinkState } from '@shared/generated';

/** `logSinks` of GET /api/v1/admin/config: what this node does since it started. */
export type { LogSinkState };

/** The syslog settings as GET /api/v1/admin/config returns them under `logging.syslog`. */
export interface SyslogSettings {
    host?: string | null;
    port?: number | string | null;
    protocol?: string | null;
    appName?: string | null;
    facility?: string | null;
}

/** The feature flags each card switches, by the key the server stores. */
export const SINK_FLAGS = {
    syslog: 'Syslog.Enabled',
    eventLog: 'EventLog.Enabled',
    metrics: 'Metrics.Enabled',
} as const;

/** The facilities the server accepts (SyslogUpdateRequest.SyslogFacilities). */
export const SYSLOG_FACILITIES: readonly string[] = [
    'Kernel', 'User', 'Mail', 'Daemons', 'Auth', 'Syslog', 'LPR', 'News', 'UUCP', 'Cron', 'Auth2', 'FTP', 'NTP',
    'LogAudit', 'LogAlert', 'Cron2', 'Local0', 'Local1', 'Local2', 'Local3', 'Local4', 'Local5', 'Local6', 'Local7',
];

/** One line under a card's switch: the text and whether it is a warning. */
export interface SinkLine {
    text: string;
    tone: 'muted' | 'warn';
}

const RESTART_NOTE = ' Saved changes take effect when the node next starts.';

const hostOf = (syslog: SyslogSettings | null | undefined) => (syslog?.host ?? '').trim();

/** Where syslog would send with these settings, as the server writes it: `host:port (UDP)`; null without a host. */
export function syslogTarget(syslog: SyslogSettings | null | undefined): string | null {
    const host = hostOf(syslog);
    if (!host) return null;
    const protocol = String(syslog?.protocol ?? '').toUpperCase() === 'TCP' ? 'TCP' : 'UDP';
    return `${host}:${syslog?.port || 514} (${protocol})`;
}

/**
 * Whether syslog forwards anything, and where. `flag` is the Syslog.Enabled flag as stored (null
 * when it could not be read); `syslog` the stored settings; `state` what the node reported at its
 * start. A difference between the two means a restart is waiting.
 */
export function syslogLine(flag: boolean | null, syslog: SyslogSettings | null | undefined, state: LogSinkState | null | undefined): SinkLine {
    const target = syslogTarget(syslog);
    if (state?.known) {
        const pending = (flag !== null && flag !== state.syslogFlagEnabled) || (state.syslogSending && target !== state.syslogTarget)
            || (!state.syslogSending && state.syslogFlagEnabled && !!target);
        const note = pending ? RESTART_NOTE : '';
        if (state.syslogSending) return { text: `Sending to ${state.syslogTarget} since this node started.${note}`, tone: 'muted' };
        if (state.syslogFlagEnabled) return { text: `Nothing is sent: the switch is on, but no syslog host was set when this node started.${note}`, tone: 'warn' };
        return { text: `Off: nothing is sent.${note}`, tone: 'muted' };
    }
    if (flag === false) return { text: 'Off: nothing is sent.', tone: 'muted' };
    if (!target) return { text: 'Nothing is sent: no syslog host is set.', tone: 'warn' };
    return { text: `Sends to ${target} from the node's next start.`, tone: 'muted' };
}

/** The syslog card's header: a few words on what is sent. */
export function syslogSummary(flag: boolean | null, syslog: SyslogSettings | null | undefined, state: LogSinkState | null | undefined): string {
    if (state?.known) return state.syslogSending ? `Sending to ${state.syslogTarget}` : state.syslogFlagEnabled ? 'Nothing sent: no host' : 'Off';
    const target = syslogTarget(syslog);
    return flag === false ? 'Off' : target ? `Host ${target}` : 'Nothing sent: no host';
}

/** The Windows Event Log card's header: a few words on what is written. */
export function eventLogSummary(flag: boolean | null, state: LogSinkState | null | undefined): string {
    if (state?.known) return !state.eventLogSupported ? 'Not Windows: nothing written' : state.eventLogWriting ? 'Writing' : 'Off';
    return flag === false ? 'Off' : 'Windows only';
}

/** Whether anything is written to the Windows Event Log, which exists only on Windows. */
export function eventLogLine(flag: boolean | null, state: LogSinkState | null | undefined, logName: string | null | undefined): SinkLine {
    if (state?.known && !state.eventLogSupported) {
        return { text: 'This node does not run on Windows, so nothing is written to an event log, whatever the switch says.', tone: 'muted' };
    }
    if (state?.known) {
        const pending = flag !== null && flag !== state.eventLogFlagEnabled ? RESTART_NOTE : '';
        return state.eventLogWriting
            ? { text: `Writing to the ${logName || 'Application'} log since this node started.${pending}`, tone: 'muted' }
            : { text: `Off: nothing is written.${pending}`, tone: 'muted' };
    }
    return { text: 'Written only on a node that runs on Windows.', tone: 'muted' };
}

/** Whether the metrics endpoint serves, and who may scrape it. */
export function metricsLine(flag: boolean | null, path: string | null | undefined, state: LogSinkState | null | undefined): SinkLine {
    const where = path || '/metrics';
    if (state?.known) {
        const pending = flag !== null && flag !== state.metricsServing ? RESTART_NOTE : '';
        return state.metricsServing
            ? { text: `Serving at ${where} since this node started.${pending}`, tone: 'muted' }
            : { text: `Off: ${where} answers 503 to every scraper.${pending}`, tone: 'muted' };
    }
    return flag === false ? { text: `Off: ${where} answers 503 to every scraper.`, tone: 'muted' } : { text: `Serves at ${where}.`, tone: 'muted' };
}

/** The hint under the metrics switch: who can scrape, as the endpoint enforces it. */
export const METRICS_HINT =
    'Serves Prometheus metrics at the path below. Only a caller signed in with permission to view the audit log at system scope '
    + '(the SystemAuditor policy) can scrape them; anyone else is refused, and the IP access rules apply too.';

/** The syslog card's fields, in the order the card shows them. */
export const SYSLOG_FIELDS = ['host', 'port', 'protocol', 'appName', 'facility'] as const;

/**
 * The body of the syslog card's Save: its fields that differ from what is stored. The endpoint
 * leaves a field the body does not carry as it is.
 */
export function syslogBody(syslog: SyslogSettings | null | undefined, stored: SyslogSettings | null | undefined): Partial<SyslogSettings> {
    const body: Record<string, unknown> = {};
    for (const field of SYSLOG_FIELDS) {
        const value = syslog?.[field];
        if (value === undefined || JSON.stringify(value) === JSON.stringify(stored?.[field])) continue;
        body[field] = field === 'host' || field === 'appName' ? String(value ?? '').trim() : value;
    }
    return body as Partial<SyslogSettings>;
}

/** Why the syslog card's Save is blocked, or null. Mirrors the server's checks (AdminConfigController.SyslogUpdateError). */
export function syslogProblem(syslog: SyslogSettings | null | undefined): string | null {
    const host = hostOf(syslog);
    if (host && (/[\s/\\@?#]/.test(host) || host.includes('://') || (host.match(/:/g) ?? []).length === 1)) {
        return 'Write the host as a host name or an IP address, with no scheme, path or port.';
    }
    const port = Number(syslog?.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return 'The port must be between 1 and 65535.';
    const appName = String(syslog?.appName ?? '').trim();
    if (appName.length < 1 || appName.length > 48 || /[^\x21-\x7e]/.test(appName)) return 'The app name must be 1 to 48 printable ASCII characters, without spaces.';
    return null;
}

/** The flag changes a card's Save sends after its settings: the flag when it differs from what is stored, else nothing. */
export function flagChange(name: string, edited: boolean | null, stored: boolean | null): { name: string; enabled: boolean } | null {
    return edited === null || stored === null || edited === stored ? null : { name, enabled: edited };
}

/** The line a Features tab row adds for a flag the node reads at its start, or null for any other flag. */
export function featureFlagLine(name: string, enabled: boolean, config: { logSinks?: LogSinkState | null; logging?: { syslog?: SyslogSettings | null; eventLog?: { logName?: string | null } | null } | null; metrics?: { path?: string | null } | null } | null): SinkLine | null {
    if (!config) return null;
    if (name === SINK_FLAGS.syslog) return syslogLine(enabled, config.logging?.syslog, config.logSinks);
    if (name === SINK_FLAGS.eventLog) return eventLogLine(enabled, config.logSinks, config.logging?.eventLog?.logName);
    if (name === SINK_FLAGS.metrics) return metricsLine(enabled, config.metrics?.path, config.logSinks);
    return null;
}
