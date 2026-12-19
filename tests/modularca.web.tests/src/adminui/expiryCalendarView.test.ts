import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import {
    BAR_LABEL_LINE_PX, CALENDAR_TO_BARS, DAY_CELL_HEIGHT, MIN_BAR_ROW_PX, monthYearName, nextExpiryMonth, tileRowLabel, addMonths, barLabel, certificateListForDays, dayLabel, defaultRange, emptyCounts, monthCells, monthName,
    moveDayFocus, nextExpiryParams, niceScale, parsePeriod, periodOf, readCalendarAddress, scalePercent, shortMonthName, sumCounts, visibleCounts,
    windowMonths, writeCalendarAddress,
} from '@adminui/pages/expiryCalendarView';

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8');

describe('the Expiry Calendar address', () => {
    it('reads range, month and revoked, ignoring what it does not know', () => {
        expect(readCalendarAddress(new URLSearchParams('range=18&month=2027-03&revoked=1'))).toEqual({ range: 18, month: { year: 2027, month: 3 }, showRevoked: true });
        expect(readCalendarAddress(new URLSearchParams('range=all'))).toEqual({ range: 'all', month: null, showRevoked: false });
        expect(readCalendarAddress(new URLSearchParams('range=7&month=2027-13&revoked=yes'))).toEqual({ range: null, month: null, showRevoked: false });
    });

    it('writes a change and keeps the rest, so a reload or a shared link shows the same view', () => {
        const start = new URLSearchParams('range=24&other=x');
        const next = writeCalendarAddress(start, { month: { year: 2028, month: 1 }, showRevoked: true });
        expect(next.toString()).toBe('range=24&other=x&month=2028-01&revoked=1');
        expect(readCalendarAddress(next)).toEqual({ range: 24, month: { year: 2028, month: 1 }, showRevoked: true });
        expect(writeCalendarAddress(next, { month: null, showRevoked: false, range: 'all' }).toString()).toBe('range=all&other=x');
        expect(start.toString()).toBe('range=24&other=x');
    });

    it('reads and writes months as yyyy-MM', () => {
        expect(periodOf({ year: 2027, month: 3 })).toBe('2027-03');
        expect(parsePeriod('2027-03')).toEqual({ year: 2027, month: 3 });
        expect(parsePeriod('2027-3')).toBeNull();
        expect(parsePeriod(null)).toBeNull();
        expect(addMonths({ year: 2026, month: 12 }, 1)).toEqual({ year: 2027, month: 1 });
        expect(addMonths({ year: 2027, month: 1 }, -1)).toEqual({ year: 2026, month: 12 });
    });
});

describe('the Expiry Calendar layout', () => {
    it('sets the calendar four times as wide as the bars, in one constant', () => {
        expect(CALENDAR_TO_BARS).toEqual([4, 1]);
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).toContain('CALENDAR_TO_BARS[0]');
        expect(page).toContain('lg:[grid-template-columns:var(--expiry-columns)]');
        // Stacked on a narrow screen, the calendar first.
        expect(page.indexOf('<MonthGrid')).toBeLessThan(page.indexOf('expiry-bars-title'));
    });

    it('shows 18 months when 18 rows fit beside the calendar, else 12', () => {
        expect(defaultRange(18 * MIN_BAR_ROW_PX, true)).toBe(18);
        expect(defaultRange(18 * MIN_BAR_ROW_PX - 1, true)).toBe(12);
        expect(defaultRange(900, false)).toBe(12);
        expect(defaultRange(null, true)).toBe(12);
    });

    it('keeps a bar row at its least height, so the 18 rows it counted on fit', () => {
        // A row is as tall as its labels' line: the page's 20 px line made 18 rows 360 px where 270 were counted.
        expect(BAR_LABEL_LINE_PX).toBeLessThanOrEqual(MIN_BAR_ROW_PX);
        expect(BAR_LABEL_LINE_PX).toBeGreaterThanOrEqual(12);
        const page = source('pages/ExpiryCalendar.tsx');
        const start = page.indexOf('style={{ flex: \'1 0 auto\', minHeight: MIN_BAR_ROW_PX }}');
        expect(start).toBeGreaterThan(0);
        const row = page.slice(start, page.indexOf('</li>', start));
        expect(row).toContain('style={{ lineHeight: `${BAR_LABEL_LINE_PX}px` }}');
        // Nothing in the row adds height of its own: no vertical padding, no other line height, no larger text.
        expect(row).not.toMatch(/\b(py|pt|pb|my|mt|mb)-|\bleading-|\btext-(xs|sm|base)\b/);
    });

    it('lays a month out in six weeks, Sunday first', () => {
        // March 2027 starts on a Monday.
        const cells = monthCells({ year: 2027, month: 3 });
        expect(cells).toHaveLength(42);
        expect(cells.slice(0, 3)).toEqual([null, 1, 2]);
        expect(cells[31]).toBe(31);
        expect(cells[32]).toBeNull();
    });

    it('has no legend and no bucket drill-down; the tiles carry the colors', () => {
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).not.toContain('{/* legend */}');
        expect(page).not.toContain('Current period');
        expect(page).not.toContain('Quarter');
        expect(page).toContain('expiryWindowCaption(firstDate, lastDate, range === \'all\')');
    });
});

describe('the Expiry Calendar header, tiles and month grid', () => {
    const row = (year: number, month: number, total: number) => ({ month: { year, month }, counts: { ...emptyCounts(), active: total, total } });
    const rows = [row(2026, 12, 0), row(2027, 1, 0), row(2027, 2, 0), row(2027, 3, 2), row(2027, 4, 5)];

    it('links an empty month to the next month of the range with an expiry, and to none otherwise', () => {
        expect(nextExpiryMonth({ year: 2026, month: 12 }, 0, rows)).toEqual({ year: 2027, month: 3 });
        expect(nextExpiryMonth({ year: 2027, month: 3 }, 0, rows)).toEqual({ year: 2027, month: 4 });
        // The month shown has expiries of its own.
        expect(nextExpiryMonth({ year: 2026, month: 12 }, 4, rows)).toBeNull();
        // Nothing later in the range.
        expect(nextExpiryMonth({ year: 2027, month: 4 }, 0, rows)).toBeNull();
        expect(nextExpiryMonth({ year: 2026, month: 12 }, 0, rows.slice(0, 3))).toBeNull();
        // A month before the range leads into it.
        expect(nextExpiryMonth({ year: 2025, month: 6 }, 0, rows)).toEqual({ year: 2027, month: 3 });
        expect(monthYearName({ year: 2027, month: 3 })).toBe('Mar 2027');
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).toContain('Next expiry: {monthYearName(nextMonth)}');
    });

    it('puts the range controls on the one line under the title, and labels the tiles', () => {
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).not.toContain('When certificates expire, by day and by month');
        expect(page).not.toContain('<FilterBar>');
        const line = page.slice(page.indexOf('<h1'), page.indexOf('Show revoked'));
        expect(line).toContain("expiryWindowCaption(firstDate, lastDate, range === 'all')");
        expect(line).toContain('RANGE_OPTIONS.map');
        expect(tileRowLabel(18)).toBe('Expiring in this range');
        expect(tileRowLabel('all')).toBe('Every certificate in scope');
        // The tiles stand in one grid as wide as the header, as Certificate Inventory's and Compliance's do.
        expect(page.indexOf('<CounterGrid count={tiles.length}>')).toBeGreaterThan(page.indexOf('{tileRowLabel(range)}'));
        expect(page.indexOf('{tileRowLabel(range)}')).toBeLessThan(page.indexOf('<MonthGrid'));
    });

    it('opens a month in Leaf Certificates with an outlined button, only when it has expiries', () => {
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).not.toContain('actionButtonPrimary');
        expect(page).toContain('{!loading && !error && monthTotal > 0 && <button type="button" onClick={onViewMonth} className={actionButton}>Open in Leaf Certificates</button>}');
    });

    it('gives the days the height the window allows, and today a marker of its own apart from teal', () => {
        expect(DAY_CELL_HEIGHT).toMatch(/^clamp\(4rem, /);
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).toContain('style={{ gridAutoRows: DAY_CELL_HEIGHT }}');
        expect(page).not.toContain('h-11');
        expect(page).not.toContain("isToday ? 'border-accent");
        expect(page).toMatch(/const TODAY_MARKER = '[^']*bg-ink text-raised/);
        expect(page).toContain('<span className={TODAY_MARKER} aria-hidden="true">{now.getDate()}</span> Today');
        // Teal is for the selected month's bar; the current month's label is plain.
        expect(page).toContain("isSelected ? 'bg-sunken ring-1 ring-accent' : ''");
        expect(page).not.toContain("isCurrent ? 'text-accent-ink");
    });
});

describe('the months the bars cover', () => {
    it('start at the current month', () => {
        const now = new Date(2026, 11, 16);
        const months = windowMonths(now, 12, []);
        expect(months).toHaveLength(12);
        expect(periodOf(months[0])).toBe('2026-12');
        expect(periodOf(months[11])).toBe('2027-11');
        expect(windowMonths(now, 18, [])).toHaveLength(18);
    });

    it('for All, reach from the first to the last month with a certificate, the current month included', () => {
        const now = new Date(2026, 11, 16);
        expect(windowMonths(now, 'all', ['2026-10', '2027-02', 'junk']).map(periodOf)).toEqual(['2026-10', '2026-11', '2026-12', '2027-01', '2027-02']);
        expect(windowMonths(now, 'all', []).map(periodOf)).toEqual(['2026-12']);
    });
});

describe('counts with revoked certificates hidden', () => {
    const c = { active: 3, expiringSoon: 2, expired: 1, revoked: 4, total: 10 };

    it('leaves them out of the total, and keeps them when shown', () => {
        expect(visibleCounts(c, false)).toEqual({ active: 3, expiringSoon: 2, expired: 1, revoked: 0, total: 6 });
        expect(visibleCounts(c, true)).toEqual(c);
        expect(visibleCounts(undefined, true)).toEqual(emptyCounts());
        expect(sumCounts([c, visibleCounts(c, false)])).toEqual({ active: 6, expiringSoon: 4, expired: 2, revoked: 4, total: 16 });
    });
});

describe('the bar scale', () => {
    it('puts ticks at real, round values on one scale', () => {
        expect(niceScale(0)).toEqual({ max: 1, ticks: [0, 1] });
        expect(niceScale(3)).toEqual({ max: 3, ticks: [0, 1, 2, 3] });
        expect(niceScale(7)).toEqual({ max: 8, ticks: [0, 2, 4, 6, 8] });
        expect(niceScale(13)).toEqual({ max: 15, ticks: [0, 5, 10, 15] });
        expect(niceScale(100)).toEqual({ max: 100, ticks: [0, 50, 100] });
        expect(niceScale(1234).ticks.every((t) => Number.isInteger(t))).toBe(true);
    });

    it('places a value on the track from the shared baseline', () => {
        expect(scalePercent(4, 8)).toBe(50);
        expect(scalePercent(9, 8)).toBe(100);
        expect(scalePercent(1, 0)).toBe(0);
    });

    it('draws axis text in theme tokens', () => {
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).toMatch(/text-\[10px\] text-ink-muted tabular-nums/);
        expect(page).not.toMatch(/text-(gray|slate|zinc)-\d/);
    });
});

describe('keyboard and names in the month grid', () => {
    it('moves by day with left and right, by week with up and down, and stays in the month', () => {
        expect(moveDayFocus(10, 'ArrowLeft', 31)).toBe(9);
        expect(moveDayFocus(10, 'ArrowRight', 31)).toBe(11);
        expect(moveDayFocus(10, 'ArrowUp', 31)).toBe(3);
        expect(moveDayFocus(10, 'ArrowDown', 31)).toBe(17);
        expect(moveDayFocus(2, 'ArrowUp', 31)).toBe(1);
        expect(moveDayFocus(27, 'ArrowDown', 28)).toBe(28);
        expect(moveDayFocus(5, 'Home', 30)).toBe(1);
        expect(moveDayFocus(5, 'End', 30)).toBe(30);
        expect(moveDayFocus(5, 'Enter', 30)).toBeNull();
    });

    it('names bars and days with what expires and what a click does', () => {
        const c = { active: 3, expiringSoon: 2, expired: 0, revoked: 1, total: 6 };
        expect(barLabel({ year: 2027, month: 3 }, c, true))
            .toBe('March 2027, 6 certificates expire: 2 in expiry warning, 3 active, 0 expired, 1 revoked. Show this month in the calendar.');
        expect(barLabel({ year: 2027, month: 3 }, emptyCounts(), false)).toBe('March 2027, no certificates expire. Show this month in the calendar.');
        expect(dayLabel(new Date(2027, 2, 4), visibleCounts(c, false), false))
            .toBe('Thursday, March 4, 2027, 5 certificates expire: 2 in expiry warning, 3 active, 0 expired. Open them in the certificate list.');
        expect(dayLabel(new Date(2027, 2, 5), emptyCounts(), false)).toBe('Friday, March 5, 2027, no certificates expire');
        expect(monthName({ year: 2027, month: 3 })).toBe('March 2027');
        expect(shortMonthName({ year: 2027, month: 3 })).toBe("Mar '27");
    });
});

describe('links to the certificate list', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('asks for the state the calendar counted when revoked certificates are hidden', () => {
        process.env.TZ = 'America/Denver';
        const now = new Date('2027-03-14T18:00:00Z');
        expect(certificateListForDays('2027-03-10', '2027-03-10', false, now)).toBe('/certificates?status=expired&notAfterFrom=2027-03-10&notAfterTo=2027-03-10');
        expect(certificateListForDays('2027-03-20', '2027-03-20', false, now)).toBe('/certificates?status=active&notAfterFrom=2027-03-20&notAfterTo=2027-03-20');
        expect(certificateListForDays('2027-03-01', '2027-03-31', false, now)).toBe('/certificates?status=all&notAfterFrom=2027-03-01&notAfterTo=2027-03-31');
        expect(certificateListForDays('2027-03-20', '2027-03-20', true, now)).toBe('/certificates?status=all&notAfterFrom=2027-03-20&notAfterTo=2027-03-20');
    });

    it('finds the next expiry after the last month of the bars, in the scope', () => {
        process.env.TZ = 'Asia/Tokyo';
        const p = nextExpiryParams({ year: 2027, month: 11 }, false, { spaceId: 's' });
        expect(p.toString()).toBe('sort=notAfter&page=1&pageSize=1&status=active&notAfterFrom=2027-11-30T15%3A00%3A00.000Z&spaceId=s');
        expect(nextExpiryParams({ year: 2027, month: 11 }, true, { caId: 'c', spaceId: 's' }).has('status')).toBe(false);
        expect(nextExpiryParams({ year: 2027, month: 11 }, true, { caId: 'c', spaceId: 's' }).get('caId')).toBe('c');
    });

    it('says "Next expiry" with a button to its month when the window is empty', () => {
        const page = source('pages/ExpiryCalendar.tsx');
        expect(page).toContain('Next expiry: {localDay(nextExpiry.notAfter)}');
        expect(page).toContain('onClick={() => setAddress({ month: next })}');
        expect(page).toContain('label="Show revoked"');
    });
});
