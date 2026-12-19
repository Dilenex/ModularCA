import React, { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { filterControlClass } from '@shared/components/FilterBar';
import { ToggleField } from '@shared/components/forms';
import { errorNotice } from '@shared-auth/api/notices';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { apiGet } from '../api/client';
import { useScope } from '../context/ScopeContext';
import { actionButton } from '@shared/components/actionButtons';
import { expiryWindowCaption } from './certReports';
import { browserTimeZone, dayBoundParam, localDayOf, monthDays, retryWithoutTimeZone, timeZoneFallbackNotice } from './localDays';
import { localDay } from './listDisplay';
import { expiryCalendarCards } from './expiryCalendarLayout';
import { CounterGrid } from '../components/CounterGrid';
import { CardLayout } from '@shared/components/CardLayout';
import {
    BAR_LABEL_LINE_PX, CALENDAR_TO_BARS, DAY_CELL_HEIGHT, MIN_BAR_ROW_PX, RANGE_OPTIONS, addMonths, barLabel, certificateListForDays, dayLabel, daysIn, defaultRange,
    monthName, monthWeekCells, monthOf, monthYearName, moveDayFocus, nextExpiryMonth, nextExpiryParams, niceScale, periodOf, readCalendarAddress, scalePercent,
    shortMonthName, sumCounts, tileRowLabel, visibleCounts, windowMonths, writeCalendarAddress,
    type CalendarAddress, type ExpiryCounts, type YearMonth,
} from './expiryCalendarView';

// ── types ──────────────────────────────────────────────────────────────────
interface Bucket extends ExpiryCounts {
    period: string;
    year: number;
    month: number;
    day: number;
}
interface HistogramResponse {
    granularity: string;
    /** The zone the server counted days and months in: the one asked for, or UTC on a host that resolves none. */
    timeZone?: string;
    buckets: Bucket[];
    totals: ExpiryCounts;
}

// Status colors, shared by the bar segments, the day badges and the tiles (which stand in for a legend).
const SEG = {
    expiringSoon: 'bg-warn',
    active: 'bg-ok',
    expired: 'bg-ink-muted',
    revoked: 'bg-crit',
};

/** The day badge's color: the most pressing state present. */
function cellColor(c: ExpiryCounts): string {
    if (c.expiringSoon > 0) return SEG.expiringSoon;
    if (c.active > 0) return SEG.active;
    if (c.expired > 0) return SEG.expired;
    return SEG.revoked;
}

/** The histogram, in the reader's time zone; asked again without it when the server does not know it. */
const loadHistogram = (params: URLSearchParams) =>
    retryWithoutTimeZone(params, (p) => apiGet<HistogramResponse>(`/api/v1/admin/certificates/expiry-histogram?${p.toString()}`));

/** Whether the calendar and the bars stand side by side (Tailwind's lg). */
function useSideBySide(): boolean {
    const query = '(min-width: 1024px)';
    const [wide, setWide] = useState(() => typeof window.matchMedia === 'function' && window.matchMedia(query).matches);
    useEffect(() => {
        if (typeof window.matchMedia !== 'function') return;
        const list = window.matchMedia(query);
        const update = () => setWide(list.matches);
        list.addEventListener('change', update);
        return () => list.removeEventListener('change', update);
    }, []);
    return wide;
}

type NextExpiry = { state: 'idle' } | { state: 'loading' } | { state: 'found'; notAfter: string } | { state: 'none' };

const ExpiryCalendar: React.FC = () => {
    const navigate = useNavigate();
    const [searchParams, setSearchParams] = useSearchParams();
    const address = useMemo(() => readCalendarAddress(searchParams), [searchParams]);
    const setAddress = useCallback((change: Partial<CalendarAddress>) =>
        setSearchParams((prev) => writeCalendarAddress(prev, change), { replace: true }), [setSearchParams]);
    const showRevoked = address.showRevoked;

    const [resp, setResp] = useState<HistogramResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<NoticeInput | null>(null);
    // The page follows the console's scope (a CA, a space or everything), as Certificate Inventory does.
    const { caId, spaceId: scopeSpaceId } = useScope();
    const now = useMemo(() => new Date(), []);
    const timeZone = useMemo(() => browserTimeZone(), []);

    // The bars show 18 months when they fit beside the calendar, else 12, unless the address names a range.
    const sideBySide = useSideBySide();
    const [plotHeight, setPlotHeight] = useState<number | null>(null);
    const observer = useRef<ResizeObserver | null>(null);
    const plotRef = useCallback((el: HTMLDivElement | null) => {
        observer.current?.disconnect();
        observer.current = null;
        if (!el) return;
        setPlotHeight(el.clientHeight);
        if (typeof ResizeObserver === 'function') {
            observer.current = new ResizeObserver(() => setPlotHeight(el.clientHeight));
            observer.current.observe(el);
        }
    }, []);
    const range = address.range ?? defaultRange(plotHeight, sideBySide);

    const selected: YearMonth = address.month ?? monthOf(now);
    const [dayBuckets, setDayBuckets] = useState<Bucket[] | null>(null);
    const [dayLoading, setDayLoading] = useState(false);
    const [dayError, setDayError] = useState<NoticeInput | null>(null);
    const [nextExpiry, setNextExpiry] = useState<NextExpiry>({ state: 'idle' });

    // Every month of the scope, once per scope. A load whose scope has changed is dropped.
    useEffect(() => {
        let cancelled = false;
        setLoading(true);
        const params = new URLSearchParams();
        if (timeZone) params.set('timeZone', timeZone);
        if (caId) params.set('caId', caId);
        else if (scopeSpaceId) params.set('spaceId', scopeSpaceId);
        loadHistogram(params)
            .then((data) => { if (!cancelled) { setResp(data); setError(null); } })
            .catch((err) => { if (!cancelled) setError(errorNotice(err, 'The request failed.')); })
            .finally(() => { if (!cancelled) setLoading(false); });
        return () => { cancelled = true; };
    }, [caId, scopeSpaceId, timeZone]);

    // The days of the calendar's month, from the first instant of its first local day to the last of its last.
    const selectedPeriod = periodOf(selected);
    useEffect(() => {
        let cancelled = false;
        setDayLoading(true);
        setDayBuckets(null);
        setDayError(null);
        const { first, last } = monthDays(selected.year, selected.month);
        const params = new URLSearchParams();
        params.set('granularity', 'day');
        params.set('from', dayBoundParam(first, 'from'));
        params.set('to', dayBoundParam(last, 'to'));
        if (timeZone) params.set('timeZone', timeZone);
        if (caId) params.set('caId', caId);
        else if (scopeSpaceId) params.set('spaceId', scopeSpaceId);
        loadHistogram(params)
            .then((data) => { if (!cancelled) setDayBuckets(data.buckets); })
            .catch((err) => { if (!cancelled) setDayError(errorNotice(err, 'The days of this month did not load.')); })
            .finally(() => { if (!cancelled) setDayLoading(false); });
        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [selectedPeriod, caId, scopeSpaceId, timeZone]);

    const bucketMap = useMemo(() => {
        const m = new Map<string, Bucket>();
        resp?.buckets.forEach((b) => m.set(b.period, b));
        return m;
    }, [resp]);

    const rows = useMemo(() => windowMonths(now, range, resp?.buckets.map((b) => b.period) ?? [])
        .map((m) => ({ month: m, counts: visibleCounts(bucketMap.get(periodOf(m)), showRevoked) })), [now, range, resp, bucketMap, showRevoked]);
    const windowTotals = useMemo(() => sumCounts(rows.map((r) => r.counts)), [rows]);
    const scale = useMemo(() => niceScale(Math.max(0, ...rows.map((r) => r.counts.total))), [rows]);
    const lastMonth = rows.length > 0 ? rows[rows.length - 1].month : monthOf(now);
    const windowEmpty = !loading && !error && windowTotals.total === 0;

    // An empty window says when the next certificate expires after it.
    const lastPeriod = periodOf(lastMonth);
    useEffect(() => {
        if (!windowEmpty || range === 'all') { setNextExpiry({ state: 'idle' }); return; }
        let cancelled = false;
        setNextExpiry({ state: 'loading' });
        const params = nextExpiryParams(lastMonth, showRevoked, { caId, spaceId: scopeSpaceId });
        apiGet<{ items?: { notAfter?: string }[] }>(`/api/v1/admin/certificates?${params.toString()}`)
            .then((r) => {
                if (cancelled) return;
                const notAfter = r?.items?.[0]?.notAfter;
                setNextExpiry(notAfter ? { state: 'found', notAfter } : { state: 'none' });
            })
            .catch(() => { if (!cancelled) setNextExpiry({ state: 'idle' }); });
        return () => { cancelled = true; };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [windowEmpty, range, lastPeriod, showRevoked, caId, scopeSpaceId]);

    const zoneNotice = !loading && !error ? timeZoneFallbackNotice('This calendar', timeZone, resp?.timeZone) : null;
    const tiles = [
        { label: 'In expiry warning', value: windowTotals.expiringSoon, dot: SEG.expiringSoon, emphasis: windowTotals.expiringSoon > 0 },
        { label: 'Active', value: windowTotals.active, dot: SEG.active },
        { label: 'Expired', value: windowTotals.expired, dot: SEG.expired },
        ...(showRevoked ? [{ label: 'Revoked', value: windowTotals.revoked, dot: SEG.revoked }] : []),
    ];
    const firstDate = rows.length > 0 ? new Date(rows[0].month.year, rows[0].month.month - 1, 1) : now;
    const lastDate = new Date(lastMonth.year, lastMonth.month - 1, 1);
    const columns = { '--expiry-columns': `${CALENDAR_TO_BARS[0]}fr ${CALENDAR_TO_BARS[1]}fr` } as React.CSSProperties;
    // The month shown has nothing expiring while a later month of the range has: the calendar's header links to it.
    const shownTotal = visibleCounts(bucketMap.get(selectedPeriod), showRevoked).total;
    const nextMonth = loading || error ? null : nextExpiryMonth(selected, shownTotal, rows);

    return (
        <div className="p-3 sm:p-6 space-y-4">
            {/* One wide card, the calendar with the bars at its right (expiryCalendarLayout.ts); the title, the
                controls and the counts are its header. The counts stand in one grid as wide as the card (CounterGrid),
                as Certificate Inventory's and Compliance's do. */}
            <CardLayout headerClassName="space-y-4" header={(<>
                {/* The title, then one line: what the page counts, with the controls that change it. */}
                <div>
                    <h1 className="text-xl font-semibold text-ink">Expiry Calendar</h1>
                    <div className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-2">
                        <p className="text-sm text-ink-muted">{expiryWindowCaption(firstDate, lastDate, range === 'all')}</p>
                        <label className="inline-flex items-center gap-2 text-sm text-ink-muted">
                            Range
                            <select value={String(range)} onChange={(e) => setAddress({ range: e.target.value === 'all' ? 'all' : Number(e.target.value) })} className={`${filterControlClass} py-1`}>
                                {RANGE_OPTIONS.map((o) => <option key={String(o.value)} value={String(o.value)}>{o.label}</option>)}
                            </select>
                        </label>
                        <ToggleField label="Show revoked" checked={showRevoked} onChange={(v) => setAddress({ showRevoked: v })} />
                    </div>
                </div>

                {loading && <div className="p-4 text-sm text-ink-muted">Loading expiry data…</div>}
                {error && <InlineNotice notice={error} />}
                {zoneNotice && <InlineNotice notice={{ severity: 'info', detail: zoneNotice }} />}
                {!loading && !error && (
                    <section aria-labelledby="expiry-tiles-title" className="space-y-1.5">
                        {/* They count the certificates expiring in the months the bars show, not the instance's totals. */}
                        <h2 id="expiry-tiles-title" className="label-caps text-ink-muted">{tileRowLabel(range)}</h2>
                        <CounterGrid count={tiles.length}>
                            {tiles.map((t) => (
                                <div key={t.label} className={`bg-raised border rounded-lg px-4 py-2 ${t.emphasis ? 'border-warn' : 'border-line'}`}>
                                    <div className="flex items-center gap-2 text-xs text-ink-muted">
                                        <span className={`w-2.5 h-2.5 rounded ${t.dot} inline-block`} aria-hidden="true"></span>{t.label}
                                    </div>
                                    <div className="text-xl font-bold text-ink">{t.value}</div>
                                </div>
                            ))}
                        </CounterGrid>
                    </section>
                )}
            </>)} cards={expiryCalendarCards(!loading && !error).map((c) => ({ ...c, content: (
                <div className="grid grid-cols-1 gap-4 lg:[grid-template-columns:var(--expiry-columns)]" style={columns}>
                    <MonthGrid
                        month={selected}
                        buckets={dayBuckets}
                        loading={dayLoading}
                        error={dayError}
                        showRevoked={showRevoked}
                        now={now}
                        nextMonth={nextMonth}
                        onMonth={(m) => setAddress({ month: m })}
                        onDay={(day) => navigate(certificateListForDays(day, day, showRevoked))}
                        onViewMonth={() => {
                            const { first, last } = monthDays(selected.year, selected.month);
                            navigate(certificateListForDays(first, last, showRevoked));
                        }}
                    />

                    {/* The bars, as tall as the calendar beside them; below it on a narrow screen. */}
                    <section className="relative bg-raised border border-line rounded-lg min-h-[22rem] lg:min-h-0" aria-labelledby="expiry-bars-title">
                        <div className="flex flex-col p-4 h-[22rem] lg:h-auto lg:absolute lg:inset-0">
                            <h2 id="expiry-bars-title" className="text-sm font-semibold text-ink mb-2">By month</h2>
                            <div ref={plotRef} className="flex-1 min-h-0 overflow-y-auto">
                                {windowEmpty ? (
                                    <div className="text-sm text-ink-muted space-y-2 py-2">
                                        <p>No certificates expire in these months.</p>
                                        {nextExpiry.state === 'loading' && <p>Looking for the next expiry…</p>}
                                        {nextExpiry.state === 'none' && <p>None expires later either.</p>}
                                        {nextExpiry.state === 'found' && (() => {
                                            const next = monthOf(new Date(nextExpiry.notAfter));
                                            return (
                                                <>
                                                    <p className="text-ink">Next expiry: {localDay(nextExpiry.notAfter)}</p>
                                                    <button type="button" className={actionButton} onClick={() => setAddress({ month: next })}>Show {monthName(next)}</button>
                                                </>
                                            );
                                        })()}
                                    </div>
                                ) : (
                                    <ul className="flex flex-col min-h-full" aria-label="Certificates expiring by month">
                                        {rows.map(({ month: m, counts: c }) => {
                                            const isSelected = periodOf(m) === selectedPeriod;
                                            const isCurrent = periodOf(m) === periodOf(monthOf(now));
                                            const seg = (n: number) => `${scalePercent(n, scale.max)}%`;
                                            return (
                                                <li key={periodOf(m)} className="flex" style={{ flex: '1 0 auto', minHeight: MIN_BAR_ROW_PX }}>
                                                    <button type="button" onClick={() => setAddress({ month: m })} aria-label={barLabel(m, c, showRevoked)} aria-pressed={isSelected}
                                                        title={barLabel(m, c, showRevoked)} style={{ lineHeight: `${BAR_LABEL_LINE_PX}px` }}
                                                        className={`w-full flex items-stretch gap-1 rounded px-0.5 transition-colors hover:bg-hover focus:outline-none focus-visible:ring-2 focus-visible:ring-accent ${isSelected ? 'bg-sunken ring-1 ring-accent' : ''}`}>
                                                        <span className={`w-11 shrink-0 self-center text-[11px] text-right whitespace-nowrap ${isCurrent ? 'text-ink font-semibold' : 'text-ink-muted'}`}>{shortMonthName(m)}</span>
                                                        <span className="relative flex-1 border-l border-line-strong" aria-hidden="true">
                                                            {scale.ticks.slice(1).map((t) => (
                                                                <span key={t} className="absolute inset-y-0 border-l border-line" style={{ left: seg(t) }} />
                                                            ))}
                                                            <span className="absolute left-0 top-1/2 -translate-y-1/2 h-[60%] max-h-3 flex overflow-hidden rounded-r-sm" style={{ width: seg(c.total) }}>
                                                                {c.expiringSoon > 0 && <span className={`${SEG.expiringSoon} h-full`} style={{ width: `${(c.expiringSoon / Math.max(1, c.total)) * 100}%` }} />}
                                                                {c.active > 0 && <span className={`${SEG.active} h-full`} style={{ width: `${(c.active / Math.max(1, c.total)) * 100}%` }} />}
                                                                {c.expired > 0 && <span className={`${SEG.expired} h-full`} style={{ width: `${(c.expired / Math.max(1, c.total)) * 100}%` }} />}
                                                                {showRevoked && c.revoked > 0 && <span className={`${SEG.revoked} h-full`} style={{ width: `${(c.revoked / Math.max(1, c.total)) * 100}%` }} />}
                                                            </span>
                                                        </span>
                                                        <span className="w-7 shrink-0 self-center text-[11px] text-right tabular-nums text-ink" aria-hidden="true">{c.total}</span>
                                                    </button>
                                                </li>
                                            );
                                        })}
                                    </ul>
                                )}
                            </div>
                            {!windowEmpty && (
                                <div className="flex gap-1 mt-1 px-0.5" aria-hidden="true">
                                    <span className="w-11 shrink-0" />
                                    <span className="relative flex-1 h-4">
                                        {scale.ticks.map((t, i) => (
                                            <span key={t} className={`absolute top-0 text-[10px] text-ink-muted tabular-nums ${i === 0 ? '' : i === scale.ticks.length - 1 ? '-translate-x-full' : '-translate-x-1/2'}`}
                                                style={{ left: `${scalePercent(t, scale.max)}%` }}>{t}</span>
                                        ))}
                                    </span>
                                    <span className="w-7 shrink-0" />
                                </div>
                            )}
                        </div>
                    </section>
                </div>
            ) }))} />
        </div>
    );
};

// ── month grid ─────────────────────────────────────────────────────────────
const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'];

/** Today's day number: a neutral filled disc, apart from teal (the day in focus) and the status colors of the counts. */
const TODAY_MARKER = 'inline-flex items-center justify-center min-w-[1.25rem] h-5 px-1 rounded-full bg-ink text-raised font-semibold text-[11px]';

interface MonthGridProps {
    month: YearMonth;
    buckets: Bucket[] | null;
    loading: boolean;
    error: NoticeInput | null;
    showRevoked: boolean;
    now: Date;
    /** The next month of the range with an expiry, when the month shown has none; null otherwise. */
    nextMonth: YearMonth | null;
    onMonth: (m: YearMonth | null) => void;
    /** A local day, yyyy-MM-dd. */
    onDay: (day: string) => void;
    onViewMonth: () => void;
}

/**
 * The month's days, six weeks tall whatever the month and as tall as the window allows, each with
 * the number of certificates that expire on it. Its weeks are whole: the days of the first and last
 * week outside the month are quiet empty frames, skipped by the keyboard. The days are one tab stop: the arrow keys, Home and
 * End move between them. Today has its own marker; teal is the day in focus.
 */
const MonthGrid: React.FC<MonthGridProps> = ({ month, buckets, loading, error, showRevoked, now, nextMonth, onMonth, onDay, onViewMonth }) => {
    const dayMap = useMemo(() => {
        const m = new Map<number, ExpiryCounts>();
        (buckets ?? []).forEach((b) => m.set(b.day, visibleCounts(b, showRevoked)));
        return m;
    }, [buckets, showRevoked]);

    const current = monthOf(now);
    const isCurrentMonth = periodOf(month) === periodOf(current);
    const days = daysIn(month);
    const cells = useMemo(() => monthWeekCells(month), [month]);
    const monthTotal = [...dayMap.values()].reduce((s, c) => s + c.total, 0);

    const [focusDay, setFocusDay] = useState(1);
    useEffect(() => { setFocusDay(isCurrentMonth ? now.getDate() : 1); }, [month.year, month.month, isCurrentMonth, now]);
    const dayRefs = useRef<(HTMLButtonElement | null)[]>([]);
    const onKeyDown = (e: React.KeyboardEvent, day: number) => {
        const next = moveDayFocus(day, e.key, days);
        if (next == null) return;
        e.preventDefault();
        setFocusDay(next);
        dayRefs.current[next]?.focus();
    };

    const navButton = 'px-2 py-1 text-sm rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors';
    return (
        <section className="bg-raised border border-line rounded-lg p-4" aria-labelledby="expiry-month-title">
            <div className="flex items-center justify-between mb-3 flex-wrap gap-2">
                <div className="flex items-center gap-2">
                    <button type="button" className={navButton} onClick={() => onMonth(addMonths(month, -1))} aria-label="Previous month">‹</button>
                    <h2 id="expiry-month-title" className="text-sm font-semibold text-ink min-w-[9rem] text-center">{monthName(month)}</h2>
                    <button type="button" className={navButton} onClick={() => onMonth(addMonths(month, 1))} aria-label="Next month">›</button>
                    <span className="text-xs text-ink-muted ml-1">{loading || error ? '' : `${monthTotal} expiring`}</span>
                    {nextMonth && (
                        <button type="button" onClick={() => onMonth(nextMonth)} className="text-xs text-accent-ink hover:underline ml-1">
                            Next expiry: {monthYearName(nextMonth)}
                        </button>
                    )}
                </div>
                <div className="flex items-center gap-2">
                    {!isCurrentMonth && <button type="button" onClick={() => onMonth(null)} className={actionButton}>This month</button>}
                    {/* A link to another page, so outlined; offered only for a month with something to open. */}
                    {!loading && !error && monthTotal > 0 && <button type="button" onClick={onViewMonth} className={actionButton}>Open in Leaf Certificates</button>}
                </div>
            </div>

            {error && <div className="mb-3"><InlineNotice notice={error} /></div>}

            <div className="grid grid-cols-7 gap-1 mb-1" aria-hidden="true">
                {WEEKDAYS.map((w) => <div key={w} className="text-[11px] text-center text-ink-muted font-medium">{w}</div>)}
            </div>
            <div className="grid grid-cols-7 gap-1" role="group" aria-label={`Days of ${monthName(month)}`} aria-busy={loading}
                style={{ gridAutoRows: DAY_CELL_HEIGHT }}>
                {cells.map((cell, i) => {
                    // A day of the first or last week outside the month: the frame only, quieter, not a stop.
                    if (cell.kind === 'outside') return <div key={`o${i}`} aria-hidden="true" className="rounded border border-line/60 bg-sunken/60" />;
                    if (cell.kind === 'blank') return <div key={`b${i}`} aria-hidden="true" />;
                    const d = cell.day;
                    const date = new Date(month.year, month.month - 1, d);
                    const c = dayMap.get(d) ?? visibleCounts(null, showRevoked);
                    const has = !loading && c.total > 0;
                    const isToday = isCurrentMonth && now.getDate() === d;
                    return (
                        <button key={d} type="button" ref={(el) => { dayRefs.current[d] = el; }}
                            tabIndex={d === focusDay ? 0 : -1}
                            aria-disabled={!has}
                            aria-current={isToday ? 'date' : undefined}
                            aria-label={loading || error ? `${monthName(month)} ${d}, counts not loaded` : dayLabel(date, c, showRevoked)}
                            title={has ? dayLabel(date, c, showRevoked) : undefined}
                            onFocus={() => setFocusDay(d)}
                            onKeyDown={(e) => onKeyDown(e, d)}
                            onClick={() => { if (has) onDay(localDayOf(date)); }}
                            className={`relative h-full rounded border border-line flex items-end justify-end p-1.5 transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-accent
                                ${has ? 'cursor-pointer hover:bg-hover' : 'cursor-default'}`}>
                            <span className={`absolute top-1 left-1 text-[11px] ${isToday ? TODAY_MARKER : `px-0.5 ${has ? 'text-ink' : 'text-ink-muted'}`}`}>{d}</span>
                            {has && (
                                <span className={`min-w-[1.6rem] px-1.5 py-0.5 rounded text-xs font-semibold text-on-accent text-center tabular-nums ${cellColor(c)}`}>{c.total.toLocaleString('en-US')}</span>
                            )}
                        </button>
                    );
                })}
            </div>
            {isCurrentMonth && (
                <p className="mt-2 flex items-center gap-1.5 text-[11px] text-ink-muted">
                    <span className={TODAY_MARKER} aria-hidden="true">{now.getDate()}</span> Today
                </p>
            )}
        </section>
    );
};

export default ExpiryCalendar;
