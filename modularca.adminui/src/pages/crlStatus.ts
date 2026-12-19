/*
 * Each CA's CRL as the Distribution page and System Health read it, from
 * GET /api/v1/admin/crl-schedules/current: what is wrong with it, what the disable dialog says,
 * and the words for a schedule's interval and overlap. No React here, so
 * tests/modularca.web.tests covers it.
 */
import type { CaCrlStatusDto } from '@shared/generated';
import { listDate } from './listDisplay';

/** One CA key's CRL, as the server sends it. */
export type CaCrlRow = CaCrlStatusDto;

/** The CA's name, and which key when the row is for an earlier key still publishing after a re-key. */
export function crlRowName(row: Pick<CaCrlRow, 'caName' | 'keyGeneration'>): string {
    return row.keyGeneration != null ? `${row.caName} (key ${row.keyGeneration})` : row.caName;
}

/** The full page of a row's CRL schedule, or null for a CA that has none. */
export const crlSchedulePath = (row: Pick<CaCrlRow, 'scheduleId'>): string | null =>
    row.scheduleId ? `/distribution/crl/${row.scheduleId}` : null;

/**
 * When a row's schedule runs next, as the schedule's own page says it: a date and time, '-' for
 * no schedule or one that is off. The interval goes in its own column.
 */
export function crlNextRunText(row: Pick<CaCrlRow, 'scheduleId' | 'scheduleEnabled' | 'nextRunUtc'>, now: Date = new Date()): string {
    if (row.scheduleId == null || !row.scheduleEnabled) return '-';
    return listDate(row.nextRunUtc, now);
}

/**
 * A date in the CRL table: on the reader's own today the time alone ("05:00 PM"), so the column
 * does not repeat today's date on every row; any other day as listDate writes it. `title` is the
 * full value, for the cell's title attribute.
 */
export function crlTableDate(value: string | null | undefined, now: Date = new Date()): { text: string; title?: string } {
    const full = listDate(value, now);
    if (!value || full === '-') return { text: full };
    const d = new Date(value);
    const today = d.getFullYear() === now.getFullYear() && d.getMonth() === now.getMonth() && d.getDate() === now.getDate();
    return today ? { text: d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }), title: full } : { text: full };
}

const RUN_RESULT: Readonly<Record<string, string>> = { success: 'Succeeded', failed: 'Failed', cancelled: 'Cancelled', skipped: 'Skipped' };

/**
 * The schedule's last run in words, as the scheduler recorded it: "Succeeded Dec 18, 2026, 05:00 PM",
 * or "Failed …" with its error; `tone` is crit for a failure. Null when it has not run.
 */
export function crlLastRun(row: Pick<CaCrlRow, 'lastRunUtc' | 'lastRunResult' | 'lastRunError'>, now: Date = new Date()): { text: string; error?: string; tone: 'ok' | 'crit' | 'muted' } | null {
    if (!row.lastRunResult && !row.lastRunUtc) return null;
    const result = row.lastRunResult ?? '';
    const word = RUN_RESULT[result] ?? (result || 'Ran');
    const when = row.lastRunUtc ? ` ${listDate(row.lastRunUtc, now)}` : '';
    const tone = result === 'failed' ? 'crit' : result === 'success' ? 'ok' : 'muted';
    return { text: `${word}${when}`, error: result === 'failed' && row.lastRunError ? row.lastRunError : undefined, tone };
}

/** The current delta CRL in words: "No. 12, valid until …"; null when none was published. */
export function crlDeltaText(row: Pick<CaCrlRow, 'deltaCrlNumber' | 'deltaNextUpdate'>, now: Date = new Date()): string | null {
    if (row.deltaCrlNumber == null) return null;
    return row.deltaNextUpdate ? `No. ${row.deltaCrlNumber}, valid until ${listDate(row.deltaNextUpdate, now)}` : `No. ${row.deltaCrlNumber}`;
}

/** A finding about one CA's CRL: red once the published CRL has expired, amber before that. */
export interface CrlFinding {
    key: string;
    tone: 'crit' | 'warn';
    text: string;
    caId: string;
}

/** How long after its next run a schedule may still be signing before the run counts as missed. */
const LATE_AFTER_MS = 10 * 60_000;

const late = (row: CaCrlRow, now: Date) => !!row.nextRunUtc && now.getTime() - new Date(row.nextRunUtc).getTime() > LATE_AFTER_MS;

const expired = (row: CaCrlRow, now: Date) => !!row.nextUpdate && new Date(row.nextUpdate).getTime() <= now.getTime();

/**
 * Whether System Health looks after this row's CRL. Not for a CA whose CRL protocol is switched
 * off, or one whose certificate has expired: nothing it issued is still valid. A disabled CA counts:
 * what it issued is still relied on. A retired key never has a row: its last CRL is final.
 */
export function crlWatched(row: CaCrlRow, now: Date = new Date()): boolean {
    if (row.crlServed === false) return false;
    return !row.caCertificateNotAfter || new Date(row.caCertificateNotAfter).getTime() > now.getTime();
}

/**
 * What is wrong with each watched CRL. Red: the published CRL has expired, and relying parties
 * that check revocation refuse the CA's certificates. Amber: no schedule, a schedule that is off
 * (the CRL then runs out at its nextUpdate, and revocations stop reaching it), one that has not
 * published yet, or one whose run is overdue: the old CRL is still valid through the overlap, so
 * nothing else would say that new revocations may not be in it. Outside full mode a schedule cannot be turned on, which the line says.
 */
export function crlFindings(rows: readonly CaCrlRow[], now: Date = new Date(), mode: string = 'full'): CrlFinding[] {
    const findings: CrlFinding[] = [];
    const frozen = mode !== 'full' ? '; turning it on needs full mode' : '';
    for (const row of rows) {
        if (!crlWatched(row, now)) continue;
        const name = crlRowName(row);
        const key = `crl-${row.caCertificateId}`;
        const runsOut = row.nextUpdate ? listDate(row.nextUpdate, now) : null;
        if (expired(row, now)) {
            const why = row.scheduleId == null ? ' and it has no CRL schedule'
                : row.scheduleEnabled === false ? ' and its CRL schedule is off' : '';
            findings.push({ key, tone: 'crit', caId: row.caId, text: `The CRL of ${name} expired ${runsOut}${why}` });
        } else if (row.scheduleId == null) {
            findings.push({ key, tone: 'warn', caId: row.caId, text: `${name} has no CRL schedule${runsOut ? `; its CRL runs out ${runsOut}` : ''}` });
        } else if (row.scheduleEnabled === false) {
            findings.push({ key, tone: 'warn', caId: row.caId, text: `The CRL schedule of ${name} is off${runsOut ? `; its CRL runs out ${runsOut}` : ''}${frozen}` });
        } else if (row.crlNumber == null) {
            findings.push({ key, tone: 'warn', caId: row.caId, text: `${name} has not published a CRL yet` });
        } else if (late(row, now)) {
            findings.push({ key, tone: 'warn', caId: row.caId, text: `The CRL of ${name} was due ${listDate(row.nextRunUtc!, now)} and is not signed yet${runsOut ? `; the current one runs out ${runsOut}` : ''}` });
        }
    }
    return findings.sort((a, b) => (a.tone === b.tone ? 0 : a.tone === 'crit' ? -1 : 1));
}

/**
 * The disable dialog's text: which CA, when its current CRL runs out, and that revocations stop
 * reaching it. A CA's last CRL stays published; it is not replaced until the schedule is on again.
 */
export function disableMessage(caName: string, nextUpdate: string | null | undefined, now: Date = new Date()): string {
    const until = nextUpdate
        ? (new Date(nextUpdate).getTime() <= now.getTime()
            ? `Its current CRL already ran out ${listDate(nextUpdate, now)}.`
            : `Its current CRL stays valid until ${listDate(nextUpdate, now)} and is not replaced after that.`)
        : 'It has no published CRL.';
    return `No new CRL is signed for ${caName} while this schedule is off, and revocations stop reaching its CRL. ${until} `
        + 'Relying parties that check revocation then refuse its certificates.';
}

/** The update intervals offered by name; anything else is Custom, a cron expression. */
export const CRL_INTERVAL_PRESETS: readonly { value: string; label: string }[] = [
    { value: '0 * * * *', label: 'Every hour' },
    { value: '0 */6 * * *', label: 'Every 6 hours' },
    { value: '0 */12 * * *', label: 'Every 12 hours' },
    { value: '0 0 * * *', label: 'Every day' },
    { value: '0 0 * * 0', label: 'Every week' },
];

/** The preset a cron expression is, or `custom`. */
export function intervalPreset(cron: string | null | undefined): string {
    const trimmed = (cron ?? '').trim().replace(/\s+/g, ' ');
    return CRL_INTERVAL_PRESETS.find((p) => p.value === trimmed)?.value ?? 'custom';
}

/**
 * A TimeSpan as the server sends it ("01:30:00", "1.00:00:00") in words: "1 hour 30 minutes",
 * "1 day", "None" for zero. Text that is not a TimeSpan is returned as it is.
 */
export function overlapText(span: string | null | undefined): string {
    if (!span) return 'None';
    const m = /^(?:(\d+)\.)?(\d{1,2}):(\d{2}):(\d{2})(?:\.\d+)?$/.exec(span.trim());
    if (!m) return span;
    const parts: string[] = [];
    const add = (n: number, one: string, many: string) => { if (n > 0) parts.push(`${n} ${n === 1 ? one : many}`); };
    add(Number(m[1] ?? 0), 'day', 'days');
    add(Number(m[2]), 'hour', 'hours');
    add(Number(m[3]), 'minute', 'minutes');
    add(Number(m[4]), 'second', 'seconds');
    return parts.length > 0 ? parts.join(' ') : 'None';
}

/**
 * What the overlap period is, on the create form and the edit form alike. The limits are the
 * server's (CrlValidity): a CRL's nextUpdate is the schedule's next run plus the overlap.
 */
export const OVERLAP_HINT = 'How long a CRL stays valid after the next one is due, so there is always a current one. At least 10 minutes, at most 30 days.';

/**
 * Converts a friendly overlap duration into the `hh:mm:ss` form System.Text.Json binds to a
 * TimeSpan. Accepts `90s`, `30m`, `1h`, `1h30m`, a bare number (minutes), or an already
 * well-formed `hh:mm:ss` (with an optional `d.` day prefix, which is how a TimeSpan of a day or
 * more comes back from the server). Empty means no overlap. Returns null when the text is
 * unparseable, so the caller can say so instead of posting something the API rejects with a 400.
 */
export function toTimeSpan(text: string): string | null {
    const trimmed = text.trim();
    if (trimmed === '') return '00:00:00';
    if (/^(?:\d+\.)?\d{1,3}:[0-5]?\d:[0-5]?\d$/.test(trimmed)) return trimmed;

    let seconds: number;
    if (/^\d+$/.test(trimmed)) {
        seconds = parseInt(trimmed, 10) * 60;
    } else {
        const parts = trimmed.match(/^(?:(\d+)h)?(?:(\d+)m)?(?:(\d+)s)?$/i);
        if (!parts || (!parts[1] && !parts[2] && !parts[3])) return null;
        seconds = Number(parts[1] ?? 0) * 3600 + Number(parts[2] ?? 0) * 60 + Number(parts[3] ?? 0);
    }

    const pad = (n: number) => String(n).padStart(2, '0');
    return `${pad(Math.floor(seconds / 3600))}:${pad(Math.floor((seconds % 3600) / 60))}:${pad(seconds % 60)}`;
}
