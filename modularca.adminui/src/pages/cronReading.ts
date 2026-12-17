/// <summary>
/// A plain reading of the five-field cron expressions the scheduler uses (minute hour
/// day-of-month month day-of-week, evaluated in UTC by NCrontab). Only shapes it can state exactly
/// are read; anything else returns null and the page shows the raw expression alone. The reading
/// is given in UTC (readCron) or in a time zone (readCronLocal), where a day that changes between
/// UTC and that zone moves the weekday or the day of the month with it.
/// </summary>

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const DAY_MINUTES = 24 * 60;

function num(field: string, min: number, max: number): number | null {
    if (!/^\d{1,2}$/.test(field)) return null;
    const n = Number(field);
    return n >= min && n <= max ? n : null;
}

/** `*` and `*\/1` both mean every value; `*\/n` returns n, anything else null. */
function step(field: string, max: number): number | null {
    if (field === '*') return 1;
    const m = /^\*\/(\d{1,2})$/.exec(field);
    if (!m) return null;
    const n = Number(m[1]);
    return n >= 1 && n <= max ? n : null;
}

const pad = (n: number) => String(n).padStart(2, '0');
const mod = (n: number, m: number) => ((n % m) + m) % m;

/** The shapes the reader states, with times as minutes of the UTC day. */
type CronShape =
    | { kind: 'minutes'; every: number }
    | { kind: 'hourly'; minute: number }
    | { kind: 'hours'; every: number; minute: number }
    | { kind: 'daily'; at: number }
    | { kind: 'weekdays'; at: number }
    | { kind: 'weekly'; day: number; at: number }
    | { kind: 'monthly'; day: number; at: number };

function parseCron(expression: string | null | undefined): CronShape | null {
    if (!expression) return null;
    const fields = expression.trim().split(/\s+/);
    if (fields.length !== 5) return null;
    const [minute, hour, dom, month, dow] = fields;
    if (month !== '*') return null;

    const minuteStep = step(minute, 59);
    const hourStep = step(hour, 23);
    const minuteAt = num(minute, 0, 59);
    const hourAt = num(hour, 0, 23);

    if (dom === '*' && dow === '*') {
        if (minuteStep !== null && hour === '*') {
            if (60 % minuteStep !== 0) return null;
            return { kind: 'minutes', every: minuteStep };
        }
        if (minuteAt !== null && hourStep === 1) return { kind: 'hourly', minute: minuteAt };
        if (minuteAt !== null && hourStep !== null) {
            if (24 % hourStep !== 0) return null;
            return { kind: 'hours', every: hourStep, minute: minuteAt };
        }
        if (minuteAt !== null && hourAt !== null) return { kind: 'daily', at: hourAt * 60 + minuteAt };
        return null;
    }

    if (minuteAt === null || hourAt === null) return null;
    const at = hourAt * 60 + minuteAt;

    if (dom === '*') {
        if (dow === '1-5') return { kind: 'weekdays', at };
        const day = num(dow, 0, 6);
        return day === null ? null : { kind: 'weekly', day, at };
    }

    if (dow === '*') {
        const day = num(dom, 1, 28);
        return day === null ? null : { kind: 'monthly', day, at };
    }

    return null;
}

/** How a reading writes a time of day. */
interface Clock {
    /** Minutes the zone is ahead of UTC. */
    offset: number;
    /** The zone's name, e.g. "UTC", "EST", "GMT+9". */
    zone: string;
    /** "9:00 PM" rather than "21:00". */
    hour12: boolean;
}

function timeOfDay(minutes: number, clock: Clock): string {
    const h = Math.floor(minutes / 60);
    const m = minutes % 60;
    if (!clock.hour12) return `${pad(h)}:${pad(m)} ${clock.zone}`;
    return `${h % 12 === 0 ? 12 : h % 12}:${pad(m)} ${h < 12 ? 'AM' : 'PM'} ${clock.zone}`;
}

function render(shape: CronShape, clock: Clock): string | null {
    switch (shape.kind) {
        case 'minutes':
            return shape.every === 1 ? 'Every minute' : `Every ${shape.every} minutes`;
        case 'hourly':
            return `Every hour at :${pad(mod(shape.minute + clock.offset, 60))}`;
        case 'hours': {
            const times = Array.from({ length: 24 / shape.every }, (_, k) => mod(k * shape.every * 60 + shape.minute + clock.offset, DAY_MINUTES));
            return `Every ${shape.every} hours from ${timeOfDay(Math.min(...times), clock)}`;
        }
        default: {
            const local = shape.at + clock.offset;
            const shift = Math.floor(local / DAY_MINUTES);
            const time = timeOfDay(mod(local, DAY_MINUTES), clock);
            if (shape.kind === 'daily') return `Daily at ${time}`;
            if (shape.kind === 'weekdays') {
                if (shift === 0) return `Weekdays at ${time}`;
                return `${WEEKDAYS[mod(1 + shift, 7)]} to ${WEEKDAYS[mod(5 + shift, 7)]} at ${time}`;
            }
            if (shape.kind === 'weekly') return `Weekly on ${WEEKDAYS[mod(shape.day + shift, 7)]} at ${time}`;
            const day = shape.day + shift;
            // Day 1 a day earlier is the last day of the month before. Day 28 a day later is the
            // 29th, which February often lacks: not a reading that holds every month.
            if (day < 1) return `Monthly on the last day at ${time}`;
            if (day > 28) return null;
            return `Monthly on day ${day} at ${time}`;
        }
    }
}

/// <summary>
/// Reads "Every 15 minutes", "Every hour at :05", "Every 6 hours from 00:00 UTC",
/// "Daily at 05:00 UTC", "Weekdays at 05:00 UTC", "Weekly on Monday at 05:00 UTC" and
/// "Monthly on day 1 at 05:00 UTC". Returns null for any other expression.
/// </summary>
export function readCron(expression: string | null | undefined): string | null {
    const shape = parseCron(expression);
    return shape ? render(shape, { offset: 0, zone: 'UTC', hour12: false }) : null;
}

/** Minutes `timeZone` (the browser's when not given) is ahead of UTC at `at`. */
export function zoneOffsetMinutes(at: Date, timeZone?: string): number {
    const parts = new Intl.DateTimeFormat('en-US', {
        timeZone, hourCycle: 'h23', year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit',
    }).formatToParts(at);
    const part = (type: string) => Number(parts.find((p) => p.type === type)?.value ?? 0);
    const asUtc = Date.UTC(part('year'), part('month') - 1, part('day'), part('hour') % 24, part('minute'), part('second'));
    return Math.round((asUtc - Math.floor(at.getTime() / 1000) * 1000) / 60_000);
}

/** The short name of `timeZone` at `at`, as the run times show it: "EST", "EDT", "GMT+9", "UTC". */
export function zoneName(at: Date, timeZone?: string): string {
    return new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'short' }).formatToParts(at)
        .find((p) => p.type === 'timeZoneName')?.value ?? 'UTC';
}

export interface LocalReadingOptions {
    /** The zone to read in; the browser's when not given. */
    timeZone?: string;
    /**
     * The instant whose offset and zone name apply, normally the next run: a zone with daylight
     * saving reads the same UTC schedule an hour apart in summer and winter. Now when not given.
     */
    at?: Date | null;
    /** 12-hour times ("9:00 PM EST"); the Schedules pages use 24-hour times. */
    hour12?: boolean;
}

/// <summary>
/// readCron in a time zone, e.g. "0 2 * * *" in New York in December reads "Daily at 21:00 EST",
/// and "0 2 * * 1" reads "Weekly on Sunday at 21:00 EST". The offset is the zone's at `at`. Null
/// for what readCron does not read, and for a monthly day the zone moves past the 28th.
/// </summary>
export function readCronLocal(expression: string | null | undefined, options: LocalReadingOptions = {}): string | null {
    const shape = parseCron(expression);
    if (!shape) return null;
    const at = options.at && !isNaN(options.at.getTime()) ? options.at : new Date();
    return render(shape, { offset: zoneOffsetMinutes(at, options.timeZone), zone: zoneName(at, options.timeZone), hour12: !!options.hour12 });
}

/** What a schedule shows, and its hover title. */
export interface ScheduleText {
    /** The reading in the zone, the UTC reading when only that holds, or the expression when there is no reading. */
    text: string;
    /** Whether `text` is the raw expression. */
    raw: boolean;
    /** "Daily at 02:00 UTC (cron 0 2 * * *)"; for a raw expression, that it is evaluated in UTC. */
    title: string;
}

/// <summary>
/// The text of a cron expression for the console, the reading in the zone, with the UTC reading
/// and the expression in its hover title. Null for an empty expression.
/// </summary>
export function scheduleText(expression: string | null | undefined, options: LocalReadingOptions = {}): ScheduleText | null {
    const trimmed = expression?.trim();
    if (!trimmed) return null;
    const utc = readCron(trimmed);
    if (!utc) return { text: trimmed, raw: true, title: `Cron ${trimmed}, evaluated in UTC` };
    return { text: readCronLocal(trimmed, options) ?? utc, raw: false, title: `${utc} (cron ${trimmed})` };
}
