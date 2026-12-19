/*
 * Grid tracks for DataTable columns. No React here, so tests/modularca.web.tests can cover it.
 *
 * Tables are left-packed: every column is as wide as its content needs (its default width, or
 * the width a user set), and the slack goes to ONE place.
 *
 *  - A table with a flexible column (`flex: true`) gives the slack to that column. Its other
 *    columns stay at their default or user-set width and do not grow, unless one asks to with
 *    `grow: true`.
 *  - A table with no flexible column gets a trailing blank spacer that takes the slack. There,
 *    a column nobody has resized may first grow a little, up to GROWTH times its default, while
 *    there is room: on a wide screen that shows text that would otherwise be cut off beside an
 *    empty spacer. It gives the room back before anything scrolls. Narrow columns (status,
 *    counts, short enums) do not grow: their content already fits.
 *
 * Why the two cases differ: CSS grid hands free space to `minmax(default, limit)` tracks BEFORE
 * a `1fr` track sees any. Beside a blank spacer that costs nothing. Beside a flexible column it
 * starves that column, which sits at its minimum until every growing column is full; on the CA
 * page's certificate history that pushed the action buttons off the table's edge.
 *
 * The frame around the columns is not as wide as they are: it takes one of three steps of its
 * container (`tableStep`), so tables on different pages line up on the same few edges.
 */

import { NARROW_SCREEN_BELOW_PX } from './narrowScreen';

/** Default width, in px, of a column that declares none. */
export const DEFAULT_COLUMN_WIDTH = 120;

/** A column at least this wide by default is holding text or an identifier, and may grow. */
export const GROWS_FROM = 150;

/** How far a growing column may go beyond its default. */
export const GROWTH = 1.6;

/** The narrowest a flexible column gets when it declares no minimum, in px. */
export const FLEX_MIN_WIDTH = 80;

/**
 * The width, in px, of a date-and-time column (`dateTime: true`): "Dec 18, 2026, 04:59 PM" at the
 * cell's text size, with its padding. Such a column is never narrower by default and never grows.
 */
export const DATE_TIME_WIDTH = 190;

/** The trailing blank track of a table with no flexible column: it takes the slack and collapses to nothing. */
export const SPACER_TRACK = 'minmax(0, 1fr)';

/** The widest an unsized column of this default width may become. */
export const growLimit = (defaultWidth: number): number =>
    defaultWidth >= GROWS_FROM ? Math.round(defaultWidth * GROWTH) : defaultWidth;

/**
 * Whether an unsized, non-flexible column may grow into free space. A column that says
 * (`grow: true` or `grow: false`) is taken at its word. One that does not grows only in a table
 * with no flexible column: beside a flexible column the slack is that column's.
 */
export const columnGrows = (grow: boolean | undefined, tableHasFlexColumn: boolean): boolean =>
    grow ?? !tableHasFlexColumn;

/**
 * The CSS grid track for a column that does not flex. A width the user set is kept exactly; an
 * unsized column that may grow gets `minmax(default, limit)`, which the grid fills only from free
 * space; one that may not (`grow = false`) stays at its default. Whether a column may grow is
 * `columnGrows`: callers laying out a whole table use `tableColumnTracks`.
 */
export const columnTrack = (defaultWidth: number | undefined, userWidth: number | undefined, grow = true): string => {
    if (userWidth != null) return `${userWidth}px`;
    const base = defaultWidth ?? DEFAULT_COLUMN_WIDTH;
    if (!grow) return `${base}px`;
    const limit = growLimit(base);
    return limit > base ? `minmax(${base}px, ${limit}px)` : `${base}px`;
};

/** The CSS grid track of a flexible column: never under its minimum, and all the slack above it. */
export const flexTrack = (minWidth: number | undefined): string => `minmax(${minWidth ?? FLEX_MIN_WIDTH}px, 1fr)`;

/** What the track computation reads of a column. */
export interface TrackColumn {
    /** Default pixel width of a column the user has not resized. Ignored when `flex`. */
    defaultWidth?: number;
    /** For a flexible column, the narrowest it gets. */
    minWidth?: number;
    /** This column takes the table's slack. */
    flex?: boolean;
    /** Whether an unsized column of 150px or more may grow; unset, it grows only in a table with no flexible column. */
    grow?: boolean;
    /** The column holds a date and time: it is at least DATE_TIME_WIDTH wide, so the whole value shows, and does not grow. */
    dateTime?: boolean;
}

/** The width a column has before anyone resizes it: its default, raised to DATE_TIME_WIDTH for a date-and-time column. */
export const defaultColumnWidth = (column: TrackColumn): number => {
    const base = column.defaultWidth ?? DEFAULT_COLUMN_WIDTH;
    return column.dateTime ? Math.max(base, DATE_TIME_WIDTH) : base;
};

/**
 * The width, in px, a table's columns take when there is room for all of them: a user-set width
 * as set, a column that may grow at its limit, any other at its default, a flexible one at its
 * minimum. `leading` is the width of the open and tick columns before them. It is what
 * `tableStep` must find room for.
 */
export function tableFitWidth<C extends TrackColumn>(
    columns: readonly C[],
    userWidth: (column: C) => number | undefined = () => undefined,
    leading = 0,
): number {
    const hasFlex = columns.some((c) => c.flex);
    let width = leading;
    for (const c of columns) {
        if (c.flex) { width += c.minWidth ?? FLEX_MIN_WIDTH; continue; }
        const set = userWidth(c);
        if (set != null) { width += set; continue; }
        const base = defaultColumnWidth(c);
        width += !c.dateTime && columnGrows(c.grow, hasFlex) ? growLimit(base) : base;
    }
    return width;
}

/** Width, in px, of the leading column that opens a row (expand, drawer or page). */
export const OPEN_COLUMN_WIDTH = 32;
/** Width, in px, of the leading tick column of a selectable table. */
export const TICK_COLUMN_WIDTH = 36;
/** The table frame's left and right border, in px. */
export const TABLE_BORDER_WIDTH = 2;

/** What a table card adds around its columns. */
export interface TableAskOptions {
    /** Rows open something (expand, drawer, page or a click handler): the open column is shown. */
    open?: boolean;
    /** Rows can be ticked: the tick column is shown. */
    tick?: boolean;
}

/**
 * The width, in px, a table asks for as a Synergy card (cardLayout.ts): every column shown by
 * default at its default width (a growing column too, not its GROWTH limit; a date-and-time
 * column at least DATE_TIME_WIDTH; a flexible one at its minimum), plus the open and tick columns
 * and the frame's border. Columns that start hidden are left out. Widths a reader set are not
 * counted, so a card's ask, and with it the page's layout, is the same for every reader.
 */
export function tableAskWidth<C extends TrackColumn & { defaultHidden?: boolean }>(columns: readonly C[], options: TableAskOptions = {}): number {
    let width = (options.open ? OPEN_COLUMN_WIDTH : 0) + (options.tick ? TICK_COLUMN_WIDTH : 0) + TABLE_BORDER_WIDTH;
    for (const c of columns) {
        if (c.defaultHidden) continue;
        width += c.flex ? (c.minWidth ?? FLEX_MIN_WIDTH) : defaultColumnWidth(c);
    }
    return width;
}

/** A table frame's width as a share of its container: half, three quarters, or all of it. */
export type TableStep = 'half' | 'threeQuarters' | 'full';

/** The steps from narrowest to widest, with the share of the container each takes. */
export const TABLE_STEPS: ReadonlyArray<{ step: TableStep; share: number }> = [
    { step: 'half', share: 0.5 },
    { step: 'threeQuarters', share: 0.75 },
    { step: 'full', share: 1 },
];

/**
 * How much room to spare a narrower step must leave before a table moves down to it. More than
 * a scroll bar: a frame that narrows can make the page shorter, its scroll bar go, and its
 * container wider by that much, which must not move the table back and forth.
 */
export const STEP_SLACK = 24;

const rank = (step: TableStep): number => TABLE_STEPS.findIndex((s) => s.step === step);

/**
 * The frame step of a table whose columns need `neededWidth` px, in a container `containerWidth`
 * px wide: the smallest step that holds the columns whole, or full when none does (the table
 * then shrinks its growing columns and scrolls). A container under the phone width always gets
 * full.
 *
 * `previous` is the step the table has now. A wider step is taken as soon as it is needed; a
 * narrower one only with STEP_SLACK px to spare, so the step chosen at a width stays chosen when
 * the frame taking it changes the container by a scroll bar.
 */
export function tableStep(neededWidth: number, containerWidth: number, previous?: TableStep): TableStep {
    if (containerWidth < NARROW_SCREEN_BELOW_PX) return 'full';
    const fits = TABLE_STEPS.find((s) => neededWidth <= s.share * containerWidth)?.step ?? 'full';
    if (previous == null || rank(fits) >= rank(previous)) return fits;
    if (containerWidth - STEP_SLACK < NARROW_SCREEN_BELOW_PX) return previous;
    return TABLE_STEPS.slice(0, rank(previous))
        .find((s) => neededWidth <= s.share * containerWidth - STEP_SLACK)?.step ?? previous;
}

/**
 * The grid tracks of a table's visible columns, in order, with the trailing spacer when no
 * column flexes. `userWidth` gives the width a user set for a column, if any; it always wins
 * for a column that does not flex.
 */
export function tableColumnTracks<C extends TrackColumn>(
    columns: readonly C[],
    userWidth: (column: C) => number | undefined = () => undefined,
): string[] {
    const hasFlex = columns.some((c) => c.flex);
    const tracks = columns.map((c) =>
        c.flex ? flexTrack(c.minWidth)
            : columnTrack(defaultColumnWidth(c), userWidth(c), !c.dateTime && columnGrows(c.grow, hasFlex)));
    if (!hasFlex) tracks.push(SPACER_TRACK);
    return tracks;
}
