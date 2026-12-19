/**
 * The console's one statement of the time zone its dates are in. Dates in the console carry no
 * zone; the footer says once which zone they are shown in: the browser's own.
 */

/** An offset east of UTC in minutes as "UTC+HH:MM" / "UTC-HH:MM", and plain "UTC" at zero. */
export function utcOffsetText(offsetMinutes: number): string {
    if (offsetMinutes === 0) return 'UTC';
    const sign = offsetMinutes > 0 ? '+' : '-';
    const abs = Math.abs(offsetMinutes);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `UTC${sign}${pad(Math.floor(abs / 60))}:${pad(abs % 60)}`;
}

function zonePart(now: Date, timeZone: string | undefined, style: 'short' | 'longOffset'): string | undefined {
    try {
        return new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: style })
            .formatToParts(now).find((p) => p.type === 'timeZoneName')?.value;
    } catch {
        return undefined;
    }
}

/** The zone's offset east of UTC at `now`, in minutes. */
function offsetMinutes(now: Date, timeZone: string | undefined): number {
    const m = /^GMT(?:([+-])(\d{1,2})(?::?(\d{2}))?)?$/.exec(zonePart(now, timeZone, 'longOffset') ?? '');
    if (m) return m[1] ? (m[1] === '-' ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3] ?? 0)) : 0;
    // No longOffset support: the browser's own zone still has its offset.
    return timeZone === undefined ? -now.getTimezoneOffset() : 0;
}

/**
 * "Times are shown in MST (UTC-07:00)": the zone's short name and its offset at `now`, so it
 * follows daylight saving. Where the zone has no short name (the formatter answers "GMT+5:30"),
 * the offset alone; in UTC itself, "UTC" once. `timeZone` is for tests; the console passes none,
 * which is the browser's zone.
 */
export function timeZoneNote(now: Date = new Date(), timeZone?: string): string {
    const offset = utcOffsetText(offsetMinutes(now, timeZone));
    const short = zonePart(now, timeZone, 'short');
    const named = short && !/^(GMT|UTC)([+-]|$)/.test(short) ? short : null;
    return named && named !== offset ? `Times are shown in ${named} (${offset})` : `Times are shown in ${offset}`;
}
