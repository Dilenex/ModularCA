/**
 * Local days as the console shows them, turned into the instants the server filters by. The
 * certificate list's date boxes and links hold a day as yyyy-MM-dd in the reader's time zone; the
 * server reads a bare date as UTC midnight, which put a certificate that expires late in the
 * evening west of UTC on the next day. These helpers send the day's own start and end instead.
 */

const DAY = /^(\d{4})-(\d{2})-(\d{2})$/;

const pad = (n: number) => String(n).padStart(2, '0');

/** The local day `d` falls on, as yyyy-MM-dd. */
export function localDayOf(d: Date): string {
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** The local day `days` calendar days after the one `now` falls on, as yyyy-MM-dd (a day of 23 or 25 hours counts as one). */
export function localDayFromNow(days: number, now: Date = new Date()): string {
    return localDayOf(new Date(now.getFullYear(), now.getMonth(), now.getDate() + days));
}

/** The first instant of the local day `day` (yyyy-MM-dd), or null when it is not a real date. */
export function localDayStart(day: string): Date | null {
    const m = DAY.exec(day);
    if (!m) return null;
    const [y, mo, d] = [+m[1], +m[2] - 1, +m[3]];
    const start = new Date(y, mo, d);
    // new Date rolls Feb 31 over into March: such a day is not one.
    return start.getFullYear() === y && start.getMonth() === mo && start.getDate() === d ? start : null;
}

/** The last millisecond of the local day `day` (yyyy-MM-dd): one before the next day starts, whatever its length. */
export function localDayEnd(day: string): Date | null {
    const start = localDayStart(day);
    if (!start) return null;
    return new Date(new Date(start.getFullYear(), start.getMonth(), start.getDate() + 1).getTime() - 1);
}

/**
 * The query value for a date filter: a local day (yyyy-MM-dd) becomes its first instant for a
 * lower bound and its last millisecond for an upper bound, so both ends include the whole day
 * and the next day's first second is left out. Anything else (an instant from a hand-written
 * link, say) is passed on as it is, for the server to read or refuse.
 */
export function dayBoundParam(value: string, edge: 'from' | 'to'): string {
    const bound = edge === 'from' ? localDayStart(value) : localDayEnd(value);
    return bound ? bound.toISOString() : value;
}

/** The first and last day (yyyy-MM-dd) of a month, `month` counted from 1. */
export function monthDays(year: number, month: number): { first: string; last: string } {
    return { first: localDayOf(new Date(year, month - 1, 1)), last: localDayOf(new Date(year, month, 0)) };
}

/** The reader's IANA time zone, which the server counts expiry days and months in, or undefined when the browser gives none. */
export function browserTimeZone(): string | undefined {
    try {
        return Intl.DateTimeFormat().resolvedOptions().timeZone || undefined;
    } catch {
        return undefined;
    }
}

/**
 * Asks with the reader's time zone, and once more without it when the server does not know the
 * zone (400): the server then counts in UTC and its answer's timeZone says so.
 */
export function retryWithoutTimeZone<T>(params: URLSearchParams, get: (params: URLSearchParams) => Promise<T>): Promise<T> {
    return get(params).catch((err: unknown) => {
        if ((err as { status?: number } | null)?.status !== 400 || !params.has('timeZone')) throw err;
        const utc = new URLSearchParams(params);
        utc.delete('timeZone');
        return get(utc);
    });
}

/**
 * The notice for counts taken in another zone than the reader's (the server could not use it), or
 * null when the zones agree or either is unknown. `what` names the page part: "This calendar".
 */
export function timeZoneFallbackNotice(what: string, asked: string | undefined, answered: string | undefined | null): string | null {
    if (!asked || !answered || asked === answered) return null;
    return `${what} counts days and months in ${answered}, because the server could not use your time zone (${asked}). A certificate that expires near midnight can show a day off from the list.`;
}
