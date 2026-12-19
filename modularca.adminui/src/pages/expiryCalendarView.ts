/*
 * The pure parts of the Expiry Calendar: its address, the months the bars cover, the counts with
 * or without revoked certificates, the bar scale, keyboard moves in the month grid, the links to
 * the certificate list and the accessible names. No JSX, so the web tests can cover it.
 */
import { dayBoundParam, localDayOf } from './localDays';

/** Width of the calendar to the bars, side by side. One place to change it. */
export const CALENDAR_TO_BARS: readonly [number, number] = [4, 1];

/**
 * The height of a day in the month grid: tall enough for the day and its count, and as tall as the
 * window allows the six weeks to fill it, up to a limit. The 24rem is what stands above and around
 * the grid (the console's top bar, the title line, the tiles and the month's header).
 */
export const DAY_CELL_HEIGHT = 'clamp(4rem, calc((100vh - 24rem) / 6), 7.5rem)';

/** The label over the tiles: they count only the certificates that expire in the months the bars show. */
export function tileRowLabel(range: CalendarRange): string {
    return range === 'all' ? 'Every certificate in scope' : 'Expiring in this range';
}

/** The least height of one bar row, in px. */
export const MIN_BAR_ROW_PX = 15;

/**
 * The line height of a bar row's labels, in px. Without it a row takes the page's 20 px line
 * height and 18 rows no longer fit where {@link defaultRange} counted on {@link MIN_BAR_ROW_PX}.
 */
export const BAR_LABEL_LINE_PX = 13;

/** The ranges offered: a number of months from the current one, or every month with a certificate. */
export type CalendarRange = number | 'all';

export const RANGE_OPTIONS: readonly { label: string; value: CalendarRange }[] = [
    { label: '12 months', value: 12 },
    { label: '18 months', value: 18 },
    { label: '24 months', value: 24 },
    { label: '5 years', value: 60 },
    { label: 'All', value: 'all' },
];

/** A month, `month` counted from 1. */
export interface YearMonth {
    year: number;
    month: number;
}

/** What the page address holds; a value left out is the default (the range that fits, the current month, revoked hidden). */
export interface CalendarAddress {
    range: CalendarRange | null;
    month: YearMonth | null;
    showRevoked: boolean;
}

/** A month as the address and the server write it: yyyy-MM. */
export function periodOf(m: YearMonth): string {
    return `${m.year}-${String(m.month).padStart(2, '0')}`;
}

/** Reads yyyy-MM, or null when it is not a month. */
export function parsePeriod(value: string | null | undefined): YearMonth | null {
    const match = /^(\d{4})-(\d{2})$/.exec(value ?? '');
    if (!match) return null;
    const month = Number(match[2]);
    return month >= 1 && month <= 12 ? { year: Number(match[1]), month } : null;
}

/** Reads the calendar's view from the page address: range, month and revoked. Unknown values are ignored. */
export function readCalendarAddress(params: URLSearchParams): CalendarAddress {
    const rawRange = params.get('range');
    const range = RANGE_OPTIONS.find((o) => String(o.value) === rawRange)?.value ?? null;
    return { range, month: parsePeriod(params.get('month')), showRevoked: params.get('revoked') === '1' };
}

/** The page address with `change` applied; other parameters are kept. */
export function writeCalendarAddress(params: URLSearchParams, change: Partial<CalendarAddress>): URLSearchParams {
    const next = new URLSearchParams(params);
    if ('range' in change) { if (change.range == null) next.delete('range'); else next.set('range', String(change.range)); }
    if ('month' in change) { if (change.month == null) next.delete('month'); else next.set('month', periodOf(change.month)); }
    if ('showRevoked' in change) { if (change.showRevoked) next.set('revoked', '1'); else next.delete('revoked'); }
    return next;
}

/** 18 months when 18 rows of at least {@link MIN_BAR_ROW_PX} fit the bars beside the calendar, else 12 (also when the parts are stacked). */
export function defaultRange(plotHeightPx: number | null, sideBySide: boolean): 12 | 18 {
    if (!sideBySide || plotHeightPx == null) return 12;
    return plotHeightPx >= 18 * MIN_BAR_ROW_PX ? 18 : 12;
}

/** The month `d` falls in. */
export const monthOf = (d: Date): YearMonth => ({ year: d.getFullYear(), month: d.getMonth() + 1 });

/** The month `n` months after `m`. */
export function addMonths(m: YearMonth, n: number): YearMonth {
    const d = new Date(m.year, m.month - 1 + n, 1);
    return monthOf(d);
}

const monthIndex = (m: YearMonth) => m.year * 12 + m.month - 1;

/**
 * The months the bars cover: from the current month for `range` months, or for "All" from the
 * earlier of the current month and the first month with a certificate to the later of the current
 * month and the last.
 */
export function windowMonths(now: Date, range: CalendarRange, periods: readonly string[]): YearMonth[] {
    const current = monthOf(now);
    let first = current;
    let last = range === 'all' ? current : addMonths(current, Math.max(1, range) - 1);
    if (range === 'all') {
        const months = periods.map(parsePeriod).filter((m): m is YearMonth => m !== null).sort((a, b) => monthIndex(a) - monthIndex(b));
        if (months.length > 0) {
            if (monthIndex(months[0]) < monthIndex(first)) first = months[0];
            if (monthIndex(months[months.length - 1]) > monthIndex(last)) last = months[months.length - 1];
        }
    }
    const out: YearMonth[] = [];
    for (let m = first; monthIndex(m) <= monthIndex(last) && out.length < 1200; m = addMonths(m, 1)) out.push(m);
    return out;
}

/** The counts of a month or a day, by state today. */
export interface ExpiryCounts {
    active: number;
    expiringSoon: number;
    expired: number;
    revoked: number;
    total: number;
}

export const emptyCounts = (): ExpiryCounts => ({ active: 0, expiringSoon: 0, expired: 0, revoked: 0, total: 0 });

/** The counts shown: with revoked certificates hidden, they are left out of the total too. */
export function visibleCounts(c: ExpiryCounts | null | undefined, showRevoked: boolean): ExpiryCounts {
    if (!c) return emptyCounts();
    return showRevoked ? { ...c } : { ...c, revoked: 0, total: c.total - c.revoked };
}

/** Sums counts. */
export function sumCounts(list: readonly ExpiryCounts[]): ExpiryCounts {
    return list.reduce((a, b) => ({
        active: a.active + b.active,
        expiringSoon: a.expiringSoon + b.expiringSoon,
        expired: a.expired + b.expired,
        revoked: a.revoked + b.revoked,
        total: a.total + b.total,
    }), emptyCounts());
}

/**
 * One scale for every bar: ticks at whole, round values (1, 2 or 5 times a power of ten apart),
 * at most `maxTicks` steps, the last tick at or above `max`. An empty chart still has 0 and 1.
 */
export function niceScale(max: number, maxTicks = 4): { max: number; ticks: number[] } {
    const top = Math.max(1, Math.ceil(max));
    const rough = top / Math.max(1, maxTicks);
    const power = Math.pow(10, Math.floor(Math.log10(rough)));
    const step = Math.max(1, [1, 2, 5, 10].map((f) => f * power).find((s) => s >= rough) ?? 10 * power);
    const end = Math.ceil(top / step) * step;
    const ticks: number[] = [];
    for (let t = 0; t <= end; t += step) ticks.push(t);
    return { max: end, ticks };
}

/** Where a value sits on the scale, in percent of the bar track. */
export const scalePercent = (value: number, scaleMax: number) => (scaleMax > 0 ? Math.min(100, (value / scaleMax) * 100) : 0);

/** Days in a month. */
export const daysIn = (m: YearMonth) => new Date(m.year, m.month, 0).getDate();

/**
 * The day the arrow, Home or End key moves focus to in the month grid, staying in the month; null
 * for any other key.
 */
export function moveDayFocus(day: number, key: string, daysInMonth: number): number | null {
    const clamp = (d: number) => Math.min(daysInMonth, Math.max(1, d));
    switch (key) {
        case 'ArrowLeft': return clamp(day - 1);
        case 'ArrowRight': return clamp(day + 1);
        case 'ArrowUp': return clamp(day - 7);
        case 'ArrowDown': return clamp(day + 7);
        case 'Home': return 1;
        case 'End': return daysInMonth;
        default: return null;
    }
}

/**
 * The 42 cells of a six-week month grid, Sunday first: the day of the month, or null before the
 * first and after the last. Six rows always, so the grid keeps one height from month to month.
 */
export function monthCells(m: YearMonth): (number | null)[] {
    const firstDow = new Date(m.year, m.month - 1, 1).getDay();
    const cells: (number | null)[] = Array.from({ length: 42 }, () => null);
    for (let d = 1; d <= daysIn(m); d++) cells[firstDow + d - 1] = d;
    return cells;
}

/** A cell of the month grid: a day of the month, a cell of one of its weeks outside it, or a blank after its last week. */
export type MonthCell = { kind: 'day'; day: number } | { kind: 'outside' } | { kind: 'blank' };

/**
 * The 42 cells of the six-week grid (monthCells) by kind: every week that holds a day of the month
 * is seven cells, those before the 1st and after the last day `outside`; the rows after the last
 * week stay `blank`, so the grid keeps one height from month to month.
 */
export function monthWeekCells(m: YearMonth): MonthCell[] {
    const cells = monthCells(m);
    const lastWeek = Math.floor(cells.lastIndexOf(daysIn(m)) / 7);
    return cells.map((d, i): MonthCell => (d !== null ? { kind: 'day', day: d } : Math.floor(i / 7) <= lastWeek ? { kind: 'outside' } : { kind: 'blank' }));
}

/**
 * A link to the certificate list for the local days `firstDay` to `lastDay` (yyyy-MM-dd), both
 * included. With revoked certificates hidden, days wholly past ask for expired certificates and days
 * wholly ahead for active ones, the states the calendar counted; days that hold now ask for every status.
 */
export function certificateListForDays(firstDay: string, lastDay: string, showRevoked: boolean, now: Date = new Date()): string {
    const params = new URLSearchParams();
    let status = 'all';
    if (!showRevoked) {
        const start = new Date(dayBoundParam(firstDay, 'from'));
        const end = new Date(dayBoundParam(lastDay, 'to'));
        if (end < now) status = 'expired';
        else if (start > now) status = 'active';
    }
    params.set('status', status);
    params.set('notAfterFrom', firstDay);
    params.set('notAfterTo', lastDay);
    return `/certificates?${params.toString()}`;
}

/**
 * The certificate-list query that finds the first certificate to expire after the bars' last month:
 * sorted by expiry, one row, revoked ones left out unless shown.
 */
export function nextExpiryParams(after: YearMonth, showRevoked: boolean, scope: { caId?: string | null; spaceId?: string | null }): URLSearchParams {
    const params = new URLSearchParams({ sort: 'notAfter', page: '1', pageSize: '1' });
    if (!showRevoked) params.set('status', 'active');
    const next = addMonths(after, 1);
    params.set('notAfterFrom', dayBoundParam(localDayOf(new Date(next.year, next.month - 1, 1)), 'from'));
    if (scope.caId) params.set('caId', scope.caId);
    else if (scope.spaceId) params.set('spaceId', scope.spaceId);
    return params;
}

/** "December 2026". */
export const monthName = (m: YearMonth) => new Date(m.year, m.month - 1, 1).toLocaleDateString('en-US', { month: 'long', year: 'numeric' });

/** "Dec '26", a bar's label. */
export const shortMonthName = (m: YearMonth) =>
    `${new Date(m.year, m.month - 1, 1).toLocaleDateString('en-US', { month: 'short' })} '${String(m.year).slice(2)}`;

const plural = (n: number, one: string, many: string) => `${n.toLocaleString('en-US')} ${n === 1 ? one : many}`;

/** The parts of a count read out: "2 in expiry warning, 3 active". */
function countParts(c: ExpiryCounts, showRevoked: boolean): string {
    const parts = [`${c.expiringSoon} in expiry warning`, `${c.active} active`, `${c.expired} expired`];
    if (showRevoked) parts.push(`${c.revoked} revoked`);
    return parts.join(', ');
}

/** A bar's accessible name: the month, what expires in it, and what a click does. */
export function barLabel(m: YearMonth, c: ExpiryCounts, showRevoked: boolean): string {
    const what = c.total === 0 ? 'no certificates expire' : `${plural(c.total, 'certificate expires', 'certificates expire')}: ${countParts(c, showRevoked)}`;
    return `${monthName(m)}, ${what}. Show this month in the calendar.`;
}

/** A day cell's accessible name. */
export function dayLabel(date: Date, c: ExpiryCounts, showRevoked: boolean): string {
    const day = date.toLocaleDateString('en-US', { weekday: 'long', month: 'long', day: 'numeric', year: 'numeric' });
    if (c.total === 0) return `${day}, no certificates expire`;
    return `${day}, ${plural(c.total, 'certificate expires', 'certificates expire')}: ${countParts(c, showRevoked)}. Open them in the certificate list.`;
}

/**
 * The month the calendar's "Next expiry" link jumps to: the first month after `shown` that the
 * bars show with a certificate expiring in it. Null when `shown` has some itself, or when no later
 * month of the range has any.
 */
export function nextExpiryMonth(shown: YearMonth, shownTotal: number, rows: readonly { month: YearMonth; counts: ExpiryCounts }[]): YearMonth | null {
    if (shownTotal > 0) return null;
    const after = rows.find((r) => monthIndex(r.month) > monthIndex(shown) && r.counts.total > 0);
    return after ? after.month : null;
}

/** "Mar 2027", the month the "Next expiry" link names. */
export const monthYearName = (m: YearMonth) => new Date(m.year, m.month - 1, 1).toLocaleDateString('en-US', { month: 'short', year: 'numeric' });
