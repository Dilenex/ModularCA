/**
 * Sortable, resizable, column-configurable data table with CSV export.
 *
 * Shared because adminui and userui held near-identical 460-line copies that had already drifted
 * in the one place it mattered: userui's CSV export was missing the spreadsheet formula-injection
 * neutralisation below, so a certificate field beginning with "=" was exported as a live formula.
 * That is the more exposed of the two apps for this, since its rows are built from CSR-supplied
 * subject and SAN values.
 *
 * The preference store arrives via TablePrefsProvider rather than an imported API client — see
 * context/TablePrefsContext.tsx.
 */
import React, { useState, useEffect, useRef, useReducer, useMemo, useCallback } from 'react';
import { InlineNotice } from './InlineNotice';
import type { NoticeInput } from '../notifications/notice';
import { useNavigate } from 'react-router-dom';
import { useTablePrefs } from '../context/TablePrefsContext';
import { renameColumnKeys } from '../tablePrefsKeys';
import { AUTO_REFRESH_SECONDS, autoRefreshDue, autoRefreshLabel } from '../tableRefresh';
import { Chevron } from './Chevron';
import { Drawer } from './Drawer';
import { sortRows } from '../tableSort';
import { findRows, pagerHasPages, rowCountLabel } from '../tableFind';
import { OPEN_COLUMN_WIDTH, TABLE_BORDER_WIDTH, TICK_COLUMN_WIDTH, defaultColumnWidth, tableColumnTracks, tableFitWidth, tableStep, type TableStep } from '../tableTracks';
import type { SortSpec } from '../tableQuery';
import { CARD_PANEL_ATTRIBUTE, cardLayout, cardTapOpens, sortFromOptionValue, sortOptionValue, type CardRole } from '../tableCard';
import { useNarrowScreen } from '../hooks/useNarrowScreen';
import { actionButton } from './actionButtons';

/* ── public API ───────────────────────────────────────────────────────────── */
export interface DataTableColumn<Row> {
    /** Stable key — used for width/visibility persistence and as the React key. */
    key: string;
    /** Header label. */
    header: string;
    /** Cell renderer. */
    render: (row: Row) => React.ReactNode;
    /** Value used for CSV export. Falls back to the rendered value when it's a string/number. */
    exportValue?: (row: Row) => string | number | null | undefined;
    /** Default pixel width when the user hasn't resized this column. Ignored when `flex`. */
    defaultWidth?: number;
    /** Minimum pixel width while resizing (default 60). */
    minWidth?: number;
    /** This column takes the table's leftover width. It has no resize handle and no stored width. */
    flex?: boolean;
    /**
     * Whether an unsized column of 150px or more may grow into free space, up to 1.6 times its
     * default. Left unset, a column grows only in a table that has no `flex` column; in one that
     * has, the leftover width is the flex column's and every other column stays at its default
     * (or user-set) width. Set true to let a column grow anyway: it then takes free space before
     * the flex column gets any. Set false to keep a column at its default in every table.
     */
    grow?: boolean;
    /** The column holds a date and time: it is wide enough for the whole value ("Dec 18, 2026, 04:59 PM") and does not grow. */
    dateTime?: boolean;
    /** Allow drag-resizing (default true). */
    resizable?: boolean;
    /** Allow hiding via the columns menu (default true). */
    hideable?: boolean;
    /** Start hidden until the reader shows it from the columns menu. A layout already stored keeps its own choice. */
    defaultHidden?: boolean;
    /** Truncate overflowing cell content (default true). Set false for badge/action cells. */
    truncate?: boolean;
    /** Cell + header alignment. */
    align?: 'left' | 'right' | 'center';
    /** Header tooltip. */
    headerTitle?: string;
    /** Clicking the header sorts by this column (default false). */
    sortable?: boolean;
    /** Value to sort by client-side. Falls back to `exportValue`. Ignored when the parent sorts (onSortChange). */
    sortValue?: (row: Row) => string | number | boolean | Date | null | undefined;
    /**
     * This column's part in the row's card on a narrow screen (tableCard.ts): `title` is the
     * card's heading, `status` the badge beside it, `fact` a labelled line underneath (mark one
     * or two). Unmarked columns are behind the card's "All fields" button. A table that marks no
     * column at all gets its first columns. Has no effect on the table itself.
     */
    card?: CardRole;
}

export interface DataTableBulkAction<Row> {
    label: string;
    onClick: (selected: Row[]) => void;
    /** Only enabled when exactly one row is selected (e.g. Edit). */
    single?: boolean;
    variant?: 'default' | 'danger' | 'primary';
    /** Optional per-row guard; when it returns false for any selected row the action is disabled, and when it is false for every row that can be ticked the action is left out. */
    enabledFor?: (row: Row) => boolean;
}

export interface DataTableProps<Row> {
    /** Stable id used for persistence, e.g. "whitelists". */
    tableId: string;
    /** Column keys renamed since a layout was stored, old to new, so stored widths and hidden flags carry over. */
    renamedColumns?: Record<string, string>;
    columns: DataTableColumn<Row>[];
    rows: Row[];
    rowKey: (row: Row) => string;
    loading?: boolean;
    /** A failure to load, shown in place of the rows. A string or a structured notice. */
    error?: NoticeInput | null;
    empty?: React.ReactNode;
    title?: string;
    /** Offer a find box that narrows the rows already loaded, by the text of every column.
     *  Not for a table whose parent pages or filters on the server. */
    findable?: boolean;
    /**
     * Server mode: the text in the table's own find box. With `onSearchChange` the box is the
     * parent's, which filters on the server (debouncing as it likes); `findable` is then ignored.
     */
    search?: string;
    /** Server mode: the reader typed in the find box. */
    onSearchChange?: (text: string) => void;
    /** Placeholder of the server-mode find box: what it searches. */
    searchPlaceholder?: string;
    /** How many rows the list holds before the page's own filters. When it differs from the row count, the title's count reads "(3 of 4)". */
    unfilteredCount?: number;
    /**
     * The frame's width as a share of its container. `auto` (the default) takes the smallest of
     * half, three quarters and full that holds the columns whole (tableStep), and full on a phone.
     * A table that fills a card, a drawer or a grid cell passes `full`; as a Synergy card
     * (CardLayout) it passes `full` and the card asks for `tableAskWidth` of its columns.
     */
    width?: 'auto' | TableStep;
    /** What sits directly above the frame, such as the page's filter row: it gets the frame's width at every step, inside the card when the table is one. A row's cells can reveal a control on hover with `group-hover/row:`. */
    above?: React.ReactNode;
    /** The table's own "+ New" button: at the right end of the selection line, or of the header's first line when there is none. */
    toolbarAction?: React.ReactNode;
    /** Controls that change what the table shows, such as a date field, on the header's first line before the table's own tools. Not for "+ New". */
    headerControls?: React.ReactNode;
    /** Asks the parent to load the rows again. When given, the header shows a Refresh button and
     *  an auto-refresh switch, and the rows stay on screen while they reload. For tables whose
     *  rows appear without the reader doing anything: logs. */
    onRefresh?: () => void;
    /** Seconds between automatic refreshes while the switch is on. */
    autoRefreshSeconds?: number;
    /** Show selection checkboxes + bulk-action toolbar; the toolbar is left out while there is no row to tick and nothing ticked. */
    selectable?: boolean;
    /** With `selectable`: which rows can be ticked. A row that cannot shows no checkbox and is left out of "select all". */
    rowSelectable?: (row: Row) => boolean;
    bulkActions?: DataTableBulkAction<Row>[];
    /** Base filename for CSV export (without extension). Defaults to tableId. */
    exportFileName?: string;
    /** Hide the CSV export button. */
    disableExport?: boolean;
    /** When provided, rows are expandable (accordion — only one open at a time) showing this panel. */
    renderExpanded?: (row: Row) => React.ReactNode;
    /** When provided, clicking a row opens a read-only slide-over drawer with this content. */
    renderDrawer?: (row: Row) => React.ReactNode;
    /**
     * Called when a row is clicked, for a caller that owns its own drawer or detail surface.
     * Makes rows clickable like `renderDrawer` does; takes precedence over the built-in drawer.
     * Exists because the built-in drawer cannot ask "discard unsaved changes?" before closing.
     */
    onRowClick?: (row: Row) => void;
    /** Drawer header title for a row (used with renderDrawer). */
    drawerTitle?: (row: Row) => React.ReactNode;
    /** Full-page detail route for a row. Shown as an "Open full page" CTA in the drawer, or
     *  navigated to directly on row-click when no drawer is provided. Null for a row with no page. */
    detailPath?: (row: Row) => string | null;

    /* ── cross-page selection (server-paginated tables) ── */
    /** Controlled selection. When provided, the parent owns the selected key set and DataTable
     *  won't prune keys missing from the current `rows` — so selection persists across pages. */
    selectedKeys?: Set<string>;
    onSelectedKeysChange?: (next: Set<string>) => void;
    /** Total rows matching the current filter across all pages — enables the "select all N" banner. */
    totalCount?: number;
    /** Parent flag: every row matching the current filter is selected (beyond the loaded page). */
    allMatchingSelected?: boolean;
    /** User clicked "Select all N matching" in the banner. */
    onSelectAllMatching?: () => void;
    /** Clears selection (and any all-matching flag). Used by Deselect in controlled mode. */
    onClearSelection?: () => void;
    /** Override the CSV export action (e.g. to export across pages). When set, the Export button calls this. */
    onExport?: () => void;
    /** Show a busy/disabled state on the export button. */
    exporting?: boolean;

    /* ── sorting ── */
    /** The current sort. With `onSortChange` the parent owns it (server mode); without, the
     *  table sorts its rows itself and this is the initial sort. */
    sort?: SortSpec | null;
    /** Server mode: the parent re-queries with the new sort. */
    onSortChange?: (sort: SortSpec | null) => void;

    /* ── paging (server mode) ── */
    /** 1-based page; with `onPageChange` the table shows a pager and the parent fetches the page. */
    page?: number;
    pageSize?: number;
    /** Total pages, or derive from `totalCount` and `pageSize`. */
    totalPages?: number;
    onPageChange?: (page: number) => void;
    /** Offer a page-size picker with these sizes. */
    pageSizeOptions?: number[];
    onPageSizeChange?: (size: number) => void;
}

interface Prefs { widths: Record<string, number>; hidden: string[]; autoRefresh?: boolean; }

/**
 * A cell is written for a fixed-width column and usually truncates itself to one line. As a
 * card's heading, or in its field list, the same cell has the card's width and may wrap, so
 * a long subject or path is read whole.
 */
const CARD_WRAP = '[overflow-wrap:anywhere] [&_.truncate]:whitespace-normal [&_.truncate]:overflow-visible';

/** Stable empty set so controlled selection has a constant identity when no keys are passed. */
const EMPTY_SET: Set<string> = new Set();

/* ── component ────────────────────────────────────────────────────────────── */
export function DataTable<Row>({
    tableId, renamedColumns, columns, rows: loadedRows, rowKey, loading, error, empty, title, findable: findableProp, toolbarAction, onRowClick: onRowOpen,
    search, onSearchChange, searchPlaceholder, unfilteredCount, width = 'auto', above, headerControls,
    onRefresh, autoRefreshSeconds = AUTO_REFRESH_SECONDS,
    selectable, rowSelectable, bulkActions, exportFileName, disableExport, renderExpanded,
    renderDrawer, drawerTitle, detailPath,
    selectedKeys, onSelectedKeysChange, totalCount, allMatchingSelected,
    onSelectAllMatching, onClearSelection, onExport, exporting,
    sort: sortProp, onSortChange, page, pageSize, totalPages: totalPagesProp, onPageChange, pageSizeOptions, onPageSizeChange,
}: DataTableProps<Row>) {
    const navigate = useNavigate();

    const serverFind = !!onSearchChange;
    const findable = !!findableProp && !serverFind;
    const [typed, setTyped] = useState('');
    const rows = useMemo(() => (findable ? findRows(loadedRows, columns, typed) : loadedRows), [findable, loadedRows, columns, typed]);

    /* sorting — the parent's when it re-queries (server mode); otherwise the table's own */
    const [internalSort, setInternalSort] = useState<SortSpec | null>(sortProp ?? null);
    const sort = onSortChange ? (sortProp ?? null) : internalSort;
    const sortedRows = useMemo(() => (onSortChange ? rows : sortRows(rows, columns, sort)), [rows, columns, sort, onSortChange]);
    const applySort = (next: SortSpec | null) => { if (onSortChange) onSortChange(next); else setInternalSort(next); };
    const toggleSort = (key: string) => {
        applySort(!sort || sort.key !== key ? { key, dir: 'asc' } : sort.dir === 'asc' ? { key, dir: 'desc' } : null);
    };

    /* paging (server mode): shown when the parent owns the page */
    const totalPages = totalPagesProp ?? (totalCount != null && pageSize ? Math.max(1, Math.ceil(totalCount / pageSize)) : undefined);
    const paged = !!onPageChange && page != null;
    const expandable = !!renderExpanded;
    // A leading "open" column appears when a row can be expanded, peeked (drawer), or navigated.
    const hasRowOpen = expandable || !!renderDrawer || !!detailPath || !!onRowOpen;
    const [drawerRow, setDrawerRow] = useState<Row | null>(null);
    const defaultHiddenKeys = useMemo(() => columns.filter((c) => c.defaultHidden).map((c) => c.key), [columns]);
    const [storedPrefs, setPrefs] = useTablePrefs<Prefs>(`table:${tableId}`, { widths: {}, hidden: defaultHiddenKeys });
    const prefs = useMemo(() => renameColumnKeys(storedPrefs, renamedColumns), [storedPrefs, renamedColumns]);
    const prefsRef = useRef(prefs); prefsRef.current = prefs;

    /* narrow screens: each row is a card (tableCard.ts), not a grid row. One or the other is
       rendered, never both, so a control and its state exist once. */
    const narrow = useNarrowScreen();
    const card = useMemo(() => cardLayout(columns, prefs.hidden), [columns, prefs.hidden]);
    const sortableCols = useMemo(() => columns.filter((c) => c.sortable), [columns]);
    const [fieldsKey, setFieldsKey] = useState<string | null>(null);
    const cardId = React.useId();

    const visibleCols = useMemo(() => columns.filter((c) => !prefs.hidden.includes(c.key)), [columns, prefs.hidden]);

    // A column fills leftover horizontal space ONLY when it opts in with `flex: true`. When no
    // column does, we don't stretch an arbitrary one — instead a blank trailing spacer track (added
    // to the grid below) soaks up the slack, so every real column keeps its natural width and the
    // row packs to the left. The spacer is a layout-only track: it isn't a real column, so it stays
    // out of the CSV export and the columns menu.
    const flexKeys = useMemo(
        () => new Set(visibleCols.filter((c) => c.flex).map((c) => c.key)),
        [visibleCols],
    );
    const useSpacer = flexKeys.size === 0;

    /* accordion expansion — only one row open at a time */
    const [expandedKey, setExpandedKey] = useState<string | null>(null);
    useEffect(() => {
        if (expandedKey && !rows.some((r) => rowKey(r) === expandedKey)) setExpandedKey(null);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [rows]);

    /* selection — internal by default; controlled (persists across pages) when onSelectedKeysChange is set */
    const controlled = !!onSelectedKeysChange;
    const [internalSelected, setInternalSelected] = useState<Set<string>>(new Set());
    const selected = controlled ? (selectedKeys ?? EMPTY_SET) : internalSelected;
    const commitSelection = useCallback((next: Set<string>) => {
        if (controlled) onSelectedKeysChange!(next); else setInternalSelected(next);
    }, [controlled, onSelectedKeysChange]);
    // Drop stale keys when the row set changes (internal mode only — controlled selection spans pages).
    useEffect(() => {
        if (controlled) return;
        setInternalSelected((prev) => {
            if (prev.size === 0) return prev;
            const next = new Set<string>();
            for (const r of rows) { const k = rowKey(r); if (prev.has(k)) next.add(k); }
            return next.size === prev.size ? prev : next;
        });
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [rows, controlled]);

    const allKeys = useMemo(() => (rowSelectable ? sortedRows.filter(rowSelectable) : sortedRows).map(rowKey), [sortedRows, rowKey, rowSelectable]);
    const allSelected = allKeys.length > 0 && allKeys.every((k) => selected.has(k));
    const someSelected = selected.size > 0 && !allSelected;
    const selectAllRef = useRef<HTMLInputElement>(null);
    // `narrow` is a dependency because the checkbox is a different element in each presentation.
    useEffect(() => { if (selectAllRef.current) selectAllRef.current.indeterminate = someSelected && !allMatchingSelected; }, [someSelected, allMatchingSelected, narrow]);

    const toggleAll = () => {
        const next = new Set(selected);
        if (allSelected) { for (const k of allKeys) next.delete(k); } else { for (const k of allKeys) next.add(k); }
        commitSelection(next);
    };
    const toggleRow = (k: string) => { const n = new Set(selected); n.has(k) ? n.delete(k) : n.add(k); commitSelection(n); };
    const clearSelection = () => { if (controlled && onClearSelection) onClearSelection(); else commitSelection(new Set()); };
    const selectedRows = useMemo(() => sortedRows.filter((r) => selected.has(rowKey(r))), [sortedRows, selected, rowKey]);
    // When the parent has flagged "all matching" selected, the count reflects the server-wide total.
    const selectionCount = allMatchingSelected && totalCount != null ? totalCount : selected.size;

    // A table that can be refreshed keeps its rows on screen while they reload; any other shows
    // "Loading…" in their place, as does a refreshable one that has no rows yet.
    const busy = !!loading && (!onRefresh || loadedRows.length === 0);
    // A table that holds nothing has no layout to arrange, no rows to export and none to tick. One a server or its page filters can come back empty and fill again, so it keeps its buttons.
    const holdsNothing = !loading && !error && loadedRows.length === 0 && totalCount == null && !onExport;
    const bare = holdsNothing && !selectable;
    // The selection line only where a row can be ticked or something is: an empty table, or an
    // empty page of one a server pages, offers nothing to act on.
    const tickable = useMemo(() => (rowSelectable ? loadedRows.filter(rowSelectable) : loadedRows), [loadedRows, rowSelectable]);
    const selecting = !!selectable && !error && (tickable.length > 0 || selected.size > 0 || !!allMatchingSelected);
    // An action no row here could take is left out, not shown dimmed: Delete where every row is built-in.
    const offeredActions = useMemo(
        () => (bulkActions ?? []).filter((a) => !a.enabledFor || selected.size > 0 || tickable.some(a.enabledFor)),
        [bulkActions, tickable, selected.size]);

    /* auto-refresh: the reader's choice per table, kept with the table's layout */
    const refreshRef = useRef(onRefresh); refreshRef.current = onRefresh;
    const refreshState = useRef({ selectedCount: 0, drawerOpen: false });
    refreshState.current = { selectedCount: selected.size, drawerOpen: drawerRow != null };
    const autoRefresh = !!onRefresh && !!prefs.autoRefresh;
    useEffect(() => {
        if (!autoRefresh) return;
        const timer = setInterval(() => {
            if (autoRefreshDue({ enabled: true, pageHidden: document.hidden, ...refreshState.current }))
                refreshRef.current?.();
        }, Math.max(5, autoRefreshSeconds) * 1000);
        return () => clearInterval(timer);
    }, [autoRefresh, autoRefreshSeconds]);

    /* column resize */
    const headerRefs = useRef<Record<string, HTMLDivElement | null>>({});
    const dragRef = useRef<{ key: string; startX: number; startWidth: number; w: number } | null>(null);
    const [dragging, setDragging] = useState(false);
    const [, force] = useReducer((x) => x + 1, 0);

    const onResizeStart = (e: React.MouseEvent, col: DataTableColumn<Row>) => {
        e.preventDefault(); e.stopPropagation();
        const el = headerRefs.current[col.key];
        const startWidth = el ? Math.round(el.getBoundingClientRect().width) : (prefs.widths[col.key] ?? defaultColumnWidth(col));
        dragRef.current = { key: col.key, startX: e.clientX, startWidth, w: startWidth };
        setDragging(true);
    };

    useEffect(() => {
        if (!dragging) return;
        const onMove = (e: MouseEvent) => {
            const d = dragRef.current; if (!d) return;
            const col = columns.find((c) => c.key === d.key);
            const min = col?.minWidth ?? 60;
            d.w = Math.max(min, Math.round(d.startWidth + (e.clientX - d.startX)));
            force();
        };
        const onUp = () => {
            const d = dragRef.current;
            if (d) setPrefs({ ...prefsRef.current, widths: { ...prefsRef.current.widths, [d.key]: d.w } });
            dragRef.current = null;
            setDragging(false);
        };
        window.addEventListener('mousemove', onMove);
        window.addEventListener('mouseup', onUp);
        return () => { window.removeEventListener('mousemove', onMove); window.removeEventListener('mouseup', onUp); };
    }, [dragging, columns, setPrefs]);

    const widthFor = (col: DataTableColumn<Row>): number | undefined => {
        if (dragRef.current && dragRef.current.key === col.key) return dragRef.current.w;
        return prefs.widths[col.key];
    };

    // The column tracks (tableColumnTracks): a flex column → minmax(min, 1fr) so it takes the
    // slack; a resized column → its px width; an unsized one → its default, which grows a little
    // while there is room only in a table with no flex column (or when the column asks to).
    // With no flex column a trailing blank spacer takes the slack, so columns left-pack; it
    // collapses to 0 and never forces a scroll. Resizing changes only the dragged column, and
    // horizontal scroll kicks in past `tableMinWidth`.
    const gridTemplate = useMemo(() => {
        const parts: string[] = [];
        if (hasRowOpen) parts.push(`${OPEN_COLUMN_WIDTH}px`);
        if (selectable) parts.push(`${TICK_COLUMN_WIDTH}px`);
        parts.push(...tableColumnTracks(visibleCols, widthFor));
        return parts.join(' ');
        // dragging/force drive live width updates via dragRef
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [visibleCols, selectable, hasRowOpen, prefs.widths, flexKeys, dragging, useSpacer]);

    // Floor width: below this the table scrolls horizontally instead of squashing fixed columns.
    // Identical for the header and every row so columns stay aligned and scroll in unison (this is
    // why we don't use content-driven `max-content`, which would let rows compute different widths).
    const tableMinWidth = useMemo(() => {
        let min = (hasRowOpen ? OPEN_COLUMN_WIDTH : 0) + (selectable ? TICK_COLUMN_WIDTH : 0);
        for (const c of visibleCols) min += flexKeys.has(c.key) ? (c.minWidth ?? 80) : (widthFor(c) ?? defaultColumnWidth(c));
        return min;
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [visibleCols, selectable, hasRowOpen, prefs.widths, flexKeys, dragging]);

    /* frame step (tableStep): the container is the wrapper's parent, measured by one observer.
       The needed width counts stored widths only, so a drag in progress does not move the frame;
       it reads no rows, so the step holds while the table loads or is empty. Its 2px are the border. */
    const neededWidth = useMemo(
        () => tableFitWidth(visibleCols, (c) => prefs.widths[c.key], (hasRowOpen ? OPEN_COLUMN_WIDTH : 0) + (selectable ? TICK_COLUMN_WIDTH : 0)) + TABLE_BORDER_WIDTH,
        [visibleCols, selectable, hasRowOpen, prefs.widths]);
    const wrapRef = useRef<HTMLDivElement>(null);
    const [containerWidth, setContainerWidth] = useState<number | null>(null);
    useEffect(() => {
        const parent = wrapRef.current?.parentElement;
        if (width !== 'auto' || !parent || typeof ResizeObserver === 'undefined') return;
        let frame = 0;
        const observer = new ResizeObserver((entries) => {
            const measured = Math.round(entries[entries.length - 1].contentRect.width);
            // A hidden tab panel measures 0: keep the step it had until it is shown.
            if (measured === 0) return;
            cancelAnimationFrame(frame);
            frame = requestAnimationFrame(() => setContainerWidth(measured));
        });
        observer.observe(parent);
        return () => { observer.disconnect(); cancelAnimationFrame(frame); };
    }, [width]);
    // Full until the first measurement. The step taken is kept from render to render (set while
    // rendering, React's pattern for state derived from a previous render) so tableStep can hold it.
    const [autoStep, setAutoStep] = useState<{ step: TableStep | null; needed: number; container: number | null }>(
        { step: null, needed: neededWidth, container: null });
    if (containerWidth != null && (autoStep.needed !== neededWidth || autoStep.container !== containerWidth)) {
        setAutoStep({ step: tableStep(neededWidth, containerWidth, autoStep.step ?? undefined), needed: neededWidth, container: containerWidth });
    }
    const step: TableStep = width === 'auto' ? (autoStep.step ?? 'full') : width;
    const stepClass = step === 'half' ? 'md:w-1/2' : step === 'threeQuarters' ? 'md:w-3/4' : '';

    /* column visibility menu */
    const [menuOpen, setMenuOpen] = useState(false);
    const toggleColumn = (key: string) => {
        const hidden = prefs.hidden.includes(key) ? prefs.hidden.filter((k) => k !== key) : [...prefs.hidden, key];
        setPrefs({ ...prefs, hidden });
    };
    const resetLayout = () => setPrefs({ widths: {}, hidden: defaultHiddenKeys });

    /* CSV export */
    const exportCsv = useCallback(() => {
        const rowsOut = selected.size > 0 ? selectedRows : sortedRows;
        const cols = visibleCols;
        const esc = (v: unknown) => {
            if (typeof v === 'number') return String(v);
            let s = v == null ? '' : String(v);
            // Neutralize spreadsheet formula injection (OWASP): a leading =,+,-,@,tab,CR can be
            // executed as a formula (DDE/HYPERLINK/WEBSERVICE) when the CSV is opened in Excel/Sheets.
            if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
            return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
        };
        const cellVal = (c: DataTableColumn<Row>, r: Row): string | number => {
            if (c.exportValue) { const v = c.exportValue(r); return v == null ? '' : v; }
            const rendered = c.render(r);
            return typeof rendered === 'string' || typeof rendered === 'number' ? rendered : '';
        };
        const lines = [cols.map((c) => esc(c.header)).join(',')];
        for (const r of rowsOut) lines.push(cols.map((c) => esc(cellVal(c, r))).join(','));
        const blob = new Blob(['﻿' + lines.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = `${exportFileName || tableId}.csv`;
        document.body.appendChild(a); a.click(); a.remove();
        URL.revokeObjectURL(url);
    }, [sortedRows, selectedRows, selected.size, visibleCols, exportFileName, tableId]);

    const alignCls = (a?: string) => (a === 'right' ? 'text-right justify-end' : a === 'center' ? 'text-center justify-center' : 'text-left');
    const bulkBtnCls = (v?: string) =>
        v === 'danger' ? 'bg-crit-soft text-crit border-crit/40 hover:bg-crit/15'
            : v === 'primary' ? 'bg-accent text-on-accent border-accent hover:bg-accent-hover'
                : 'bg-raised text-ink border-line-strong hover:bg-hover';

    return (
        <div ref={wrapRef} data-table-step={step} className={stepClass}>
        {above != null && <div className="mb-4">{above}</div>}
        <div className="bg-raised border border-line rounded-lg overflow-hidden">
            {/* header, first line: what the table is, and the tools for looking at it */}
            <div className="px-3 py-2 border-b border-line flex items-center justify-between gap-2 flex-wrap">
                <h3 className="text-sm font-semibold text-ink min-h-[28px] flex items-center gap-1">{title}<span className={`text-ink-muted font-normal ${title ? '' : 'text-xs'}`}>{rowCountLabel(!!title, rows.length, loadedRows.length, totalCount, unfilteredCount)}</span></h3>
                <div data-tour="table-tools" className="flex items-center gap-2 max-md:flex-wrap max-md:gap-y-3">
                    {headerControls}
                    {onRefresh && (
                        <>
                            <label className="inline-flex items-center gap-1.5 text-xs text-ink-muted cursor-pointer select-none"
                                title={`Reload every ${autoRefreshSeconds} seconds. Pauses while rows are ticked, a row is open, or the page is in the background.`}>
                                <input type="checkbox" checked={!!prefs.autoRefresh}
                                    onChange={(e) => setPrefs({ ...prefsRef.current, autoRefresh: e.target.checked })} />
                                {autoRefreshLabel(autoRefreshSeconds)}
                            </label>
                            <button type="button" onClick={onRefresh} disabled={!!loading}
                                className="px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-50 transition-colors">
                                {loading ? 'Refreshing…' : 'Refresh'}
                            </button>
                        </>
                    )}
                    {findable && (
                        <input type="search" value={typed} onChange={(e) => setTyped(e.target.value)} placeholder="Find in this table"
                            aria-label={title ? `Find in ${title}` : 'Find in this table'}
                            className="w-48 max-md:w-auto max-md:flex-1 max-md:min-w-0 px-2.5 py-1 text-xs bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:border-accent" />
                    )}
                    {serverFind && (
                        <input type="search" value={search ?? ''} onChange={(e) => onSearchChange!(e.target.value)} placeholder={searchPlaceholder ?? 'Find'}
                            title={searchPlaceholder}
                            aria-label={title ? `Find in ${title}` : 'Find in this table'}
                            className="w-64 max-md:w-auto max-md:flex-1 max-md:min-w-0 px-2.5 py-1 text-xs bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:border-accent" />
                    )}
                    {/* Cards have no header row to click: the sortable columns are a picker. */}
                    {narrow && sortableCols.length > 0 && (
                        <select aria-label="Sort by" value={sortOptionValue(sort)}
                            onChange={(e) => applySort(sortFromOptionValue(e.target.value))}
                            className="max-w-full min-w-0 px-2 py-1 text-xs bg-raised border border-line-strong rounded text-ink focus:outline-none focus:border-accent">
                            <option value="">Sort: as listed</option>
                            {sortableCols.map((c) => (
                                <React.Fragment key={c.key}>
                                    <option value={sortOptionValue({ key: c.key, dir: 'asc' })}>{c.header}, ascending</option>
                                    <option value={sortOptionValue({ key: c.key, dir: 'desc' })}>{c.header}, descending</option>
                                </React.Fragment>
                            ))}
                        </select>
                    )}
                    {/* The Columns menu lays out the table. A card's fields are the table's choice,
                        so a narrow screen has no menu; a column hidden on a wide screen stays out
                        of a card's "All fields". */}
                    {!narrow && !bare && (
                    <div className="relative">
                        <button onClick={() => setMenuOpen((o) => !o)}
                            className="px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors inline-flex items-center gap-1">
                            Columns <Chevron direction={menuOpen ? 'up' : 'down'} className="w-2.5 h-2.5" />
                        </button>
                        {menuOpen && (
                            <>
                                <div className="fixed inset-0 z-10" onClick={() => setMenuOpen(false)} />
                                <div className="absolute right-0 mt-1 z-20 w-52 bg-raised border border-line rounded shadow-lg p-2 space-y-1">
                                    {columns.map((c) => {
                                        const hidden = prefs.hidden.includes(c.key);
                                        const locked = c.hideable === false;
                                        return (
                                            <label key={c.key} className={`flex items-center gap-2 text-xs px-1 py-0.5 rounded ${locked ? 'opacity-50' : 'cursor-pointer hover:bg-hover'}`}>
                                                <input type="checkbox" checked={!hidden} disabled={locked} onChange={() => toggleColumn(c.key)}
                                                    className="h-3.5 w-3.5 rounded border-line-strong accent-accent" />
                                                <span className="text-ink">{c.header}</span>
                                            </label>
                                        );
                                    })}
                                    <button onClick={() => { resetLayout(); setMenuOpen(false); }}
                                        className="w-full mt-1 px-1 py-1 text-[11px] text-accent-ink hover:underline text-left">Reset columns</button>
                                </div>
                            </>
                        )}
                    </div>
                    )}
                    {!disableExport && !bare && (
                        <button onClick={onExport ?? exportCsv} disabled={exporting}
                            className="px-2.5 py-1 text-xs rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors disabled:opacity-50"
                            title={onExport ? 'Export matching rows (CSV)' : (selected.size > 0 ? `Export ${selected.size} selected row(s)` : 'Export all rows')}>
                            {exporting ? 'Exporting…' : 'Export CSV'}
                        </button>
                    )}
                    {!selecting && toolbarAction}
                </div>
            </div>

            {/* header, second line: what can be done with the ticked rows, and "+ New" at the right.
                With nothing to tick there is no second line, and "+ New" ends the first. */}
            {selecting && (
                <div data-tour="table-selection" className="px-3 py-1.5 border-b border-line flex items-center gap-2 flex-wrap min-h-[36px]">
                    {/* Cards have no header row: its select-all checkbox is here instead. */}
                    {narrow && !busy && !error && rows.length > 0 && (
                        <label className="inline-flex items-center gap-2 text-xs text-ink cursor-pointer select-none">
                            <input ref={selectAllRef} type="checkbox" checked={allSelected} onChange={toggleAll}
                                className="h-3.5 w-3.5 rounded border-line-strong accent-accent" />
                            Select all
                        </label>
                    )}
                    <span className={`text-xs w-24 shrink-0 ${selected.size > 0 ? 'font-semibold text-ink' : 'text-ink-muted'}`}>
                        {selected.size > 0 ? `${selectionCount} selected` : 'None selected'}
                    </span>
                    {detailPath && (
                        <button disabled={selected.size !== 1}
                            onClick={() => { const to = selectedRows[0] ? detailPath(selectedRows[0]) : null; if (to) navigate(to); }}
                            className={`px-2.5 py-1 text-xs rounded border transition-colors disabled:opacity-40 disabled:cursor-not-allowed ${bulkBtnCls()}`}>
                            Details
                        </button>
                    )}
                    {offeredActions.map((a) => {
                        const disabled = selected.size === 0 || (a.single && selected.size !== 1) || (a.enabledFor ? !selectedRows.every(a.enabledFor) : false);
                        return (
                            <button key={a.label} disabled={disabled} onClick={() => a.onClick(selectedRows)}
                                className={`px-2.5 py-1 text-xs rounded border transition-colors disabled:opacity-40 disabled:cursor-not-allowed ${bulkBtnCls(disabled ? undefined : a.variant)}`}>
                                {a.label}
                            </button>
                        );
                    })}
                    {selected.size > 0
                        ? <button onClick={clearSelection} className="text-xs text-ink-muted hover:underline">Deselect</button>
                        : <span className="text-xs text-ink-faint">{detailPath || offeredActions.length ? 'Tick rows to act on them.' : 'Tick rows to export only those.'}</span>}
                    {toolbarAction && <div className="ml-auto flex items-center gap-2">{toolbarAction}</div>}
                </div>
            )}

            {/* select-all-matching banner (controlled / server-paginated tables) */}
            {selectable && controlled && totalCount != null && totalCount > allKeys.length && (allSelected || allMatchingSelected) && (
                <div className="px-3 py-2 border-b border-line bg-accent-soft text-xs text-accent-ink flex items-center gap-2 justify-center">
                    {allMatchingSelected ? (
                        <>
                            <span>All <strong>{totalCount}</strong> rows matching this filter are selected.</span>
                            <button onClick={clearSelection} className="font-semibold underline hover:no-underline">Clear selection</button>
                        </>
                    ) : (
                        <>
                            <span>All <strong>{allKeys.length}</strong> on this page are selected.</span>
                            {onSelectAllMatching && (
                                <button onClick={onSelectAllMatching} className="font-semibold underline hover:no-underline">Select all {totalCount} matching</button>
                            )}
                        </>
                    )}
                </div>
            )}

            {/* states */}
            {busy && <div className="p-4 text-sm text-ink-muted text-center">Loading…</div>}
            {error && <div className="p-3"><InlineNotice notice={error} /></div>}
            {!busy && !loading && !error && rows.length === 0 && (
                <div className={bare ? 'px-3 py-3 text-xs text-ink-muted' : 'p-6 text-sm text-ink-muted text-center'}>
                    {loadedRows.length > 0 ? <>Nothing here matches "{typed}". <button onClick={() => setTyped('')} className="text-accent-ink hover:underline">Clear</button></> : (empty || 'No rows')}
                </div>
            )}

            {/* cards: the same rows on a narrow screen. A tap opens what a click on the row opens;
                the chevron is the same action as a real button, for a keyboard and a screen reader. */}
            {narrow && !busy && !error && rows.length > 0 && (
                <ul data-table-cards className="divide-y divide-line" aria-busy={!!loading}>
                    {sortedRows.map((r, i) => {
                        const k = rowKey(r);
                        const isSel = selected.has(k);
                        const isExp = expandedKey === k;
                        const fieldsOpen = fieldsKey === k;
                        const titleId = `${cardId}-title-${i}`;
                        const fieldsId = `${cardId}-fields-${i}`;
                        // Same order as the grid row: the caller's handler, the drawer, the accordion, the page.
                        const expandsInPlace = !onRowOpen && !renderDrawer && expandable;
                        const open = () => {
                            if (onRowOpen) onRowOpen(r);
                            else if (renderDrawer) setDrawerRow(r);
                            else if (expandable) setExpandedKey((cur) => (cur === k ? null : k));
                            else if (detailPath) { const to = detailPath(r); if (to) navigate(to); }
                        };
                        const onCardClick = hasRowOpen
                            ? (e: React.MouseEvent<HTMLLIElement>) => {
                                // Not from a control, and not from inside this card's expanded panel.
                                if (!cardTapOpens<Element>(e.target as Element, e.currentTarget)) return;
                                open();
                            }
                            : undefined;
                        return (
                            <li key={k} onClick={onCardClick}
                                className={`px-3 py-3 tabular-nums ${hasRowOpen ? 'cursor-pointer' : ''} ${isSel ? 'bg-accent-soft' : isExp ? 'bg-sunken' : ''}`}>
                                <div className="flex items-start gap-1">
                                    {selectable && (
                                        <span className="shrink-0 w-9">
                                            {(!rowSelectable || rowSelectable(r)) && (
                                                <label className="-m-3 p-3 inline-flex cursor-pointer">
                                                    <input type="checkbox" checked={isSel} onChange={() => toggleRow(k)}
                                                        aria-label="Select" aria-describedby={titleId}
                                                        className="h-3.5 w-3.5 rounded border-line-strong accent-accent" />
                                                </label>
                                            )}
                                        </span>
                                    )}
                                    <div className="min-w-0 flex-1">
                                        <div className="flex items-start justify-between gap-2">
                                            <div id={titleId} className={`min-w-0 text-sm font-medium text-ink ${CARD_WRAP}`}>
                                                {card.title ? card.title.render(r) : null}
                                            </div>
                                            {card.status && <div className="shrink-0">{card.status.render(r)}</div>}
                                        </div>
                                        {card.facts.length > 0 && (
                                            <dl className="mt-1.5 space-y-1">
                                                {card.facts.map((c) => (
                                                    <div key={c.key} className="flex items-baseline gap-2 min-w-0">
                                                        <dt className="label-caps shrink-0">{c.header}</dt>
                                                        <dd className="min-w-0 flex-1 text-sm text-ink truncate">{c.render(r)}</dd>
                                                    </div>
                                                ))}
                                            </dl>
                                        )}
                                        {card.rest.length > 0 && (
                                            <button type="button" aria-expanded={fieldsOpen} aria-controls={fieldsId}
                                                onClick={() => setFieldsKey(fieldsOpen ? null : k)}
                                                className="mt-2 inline-flex items-center gap-1 text-xs text-accent-ink hover:underline">
                                                {fieldsOpen ? 'Fewer fields' : 'All fields'}
                                                <Chevron direction={fieldsOpen ? 'up' : 'down'} className="w-2.5 h-2.5" />
                                            </button>
                                        )}
                                        {fieldsOpen && (
                                            <dl id={fieldsId} className="mt-2 space-y-2">
                                                {card.rest.map((c) => (
                                                    <div key={c.key} className="min-w-0">
                                                        <dt className="label-caps">{c.header}</dt>
                                                        <dd className={`min-w-0 text-sm text-ink ${CARD_WRAP}`}>{c.render(r)}</dd>
                                                    </div>
                                                ))}
                                            </dl>
                                        )}
                                    </div>
                                    {hasRowOpen && (
                                        <button type="button" onClick={open}
                                            aria-label={expandsInPlace ? 'Details' : 'Open'} aria-describedby={titleId}
                                            aria-expanded={expandsInPlace ? isExp : undefined}
                                            className="shrink-0 -my-1 -mr-2 p-3 rounded text-ink-faint hover:bg-hover">
                                            <Chevron {...(expandsInPlace ? { open: isExp } : { direction: 'right' as const })} className="w-3 h-3" />
                                        </button>
                                    )}
                                </div>
                                {isExp && renderExpanded && (
                                    <div {...{ [CARD_PANEL_ATTRIBUTE]: '' }} className="mt-3 -mx-3 -mb-3 border-t border-line bg-sunken px-3 py-3 cursor-auto">
                                        {renderExpanded(r)}
                                    </div>
                                )}
                            </li>
                        );
                    })}
                </ul>
            )}

            {/* grid */}
            {!narrow && !busy && !error && rows.length > 0 && (
                <div className="overflow-x-auto" aria-busy={!!loading}>
                    {/* header */}
                    <div className="grid items-center border-b border-line bg-sunken" style={{ gridTemplateColumns: gridTemplate, minWidth: tableMinWidth }}>
                        {hasRowOpen && <div className="py-2" />}
                        {selectable && (
                            <div className="flex items-center justify-center py-2">
                                <input ref={selectAllRef} type="checkbox" checked={allSelected} onChange={toggleAll}
                                    className="h-3.5 w-3.5 rounded border-line-strong accent-accent" />
                            </div>
                        )}
                        {visibleCols.map((c) => (
                            <div key={c.key} ref={(el) => { headerRefs.current[c.key] = el; }} title={c.headerTitle ?? (c.sortable ? `Sort by ${c.header}` : undefined)}
                                onClick={c.sortable ? () => toggleSort(c.key) : undefined}
                                role={c.sortable ? 'button' : undefined}
                                aria-sort={c.sortable && sort?.key === c.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : undefined}
                                className={`relative flex items-center gap-1 px-3 py-2 label-caps select-none overflow-hidden ${alignCls(c.align)} ${c.sortable ? 'cursor-pointer hover:text-ink' : ''}`}>
                                <span className="truncate">{c.header}</span>
                                {c.sortable && (
                                    <span aria-hidden="true" className={`text-[10px] flex-shrink-0 ${sort?.key === c.key ? 'text-accent-ink' : 'text-ink-faint'}`}>
                                        {sort?.key === c.key ? (sort.dir === 'asc' ? '\u25B2' : '\u25BC') : '\u21C5'}
                                    </span>
                                )}
                                {c.resizable !== false && !flexKeys.has(c.key) && (
                                    <div onMouseDown={(e) => onResizeStart(e, c)}
                                        className="absolute top-0 right-0 h-full w-1.5 cursor-col-resize hover:bg-accent-hover active:bg-accent-hover" />
                                )}
                            </div>
                        ))}
                        {useSpacer && <div aria-hidden className="py-2" />}
                    </div>
                    {/* rows */}
                    {sortedRows.map((r) => {
                        const k = rowKey(r);
                        const isSel = selected.has(k);
                        const isExp = expandedKey === k;
                        const onRowClick = hasRowOpen
                            ? (e: React.MouseEvent) => {
                                // Don't act when the click lands on an interactive control inside a cell.
                                if ((e.target as HTMLElement).closest('button,input,a,select,textarea,label')) return;
                                if (onRowOpen) onRowOpen(r);
                                else if (renderDrawer) setDrawerRow(r);
                                else if (expandable) setExpandedKey((cur) => (cur === k ? null : k));
                                else if (detailPath) { const to = detailPath(r); if (to) navigate(to); }
                            }
                            : undefined;
                        return (
                            <React.Fragment key={k}>
                                <div style={{ gridTemplateColumns: gridTemplate, minWidth: tableMinWidth }} onClick={onRowClick}
                                    className={`group/row grid items-center border-b border-line tabular-nums transition-colors ${hasRowOpen ? 'cursor-pointer' : ''} ${isSel ? 'bg-accent-soft' : isExp ? 'bg-sunken' : 'hover:bg-hover'}`}>
                                    {hasRowOpen && (
                                        <div className="flex items-center justify-center py-2 text-ink-faint select-none">
                                            <Chevron {...(expandable ? { open: isExp } : { direction: 'right' as const })} className="w-2.5 h-2.5" />
                                        </div>
                                    )}
                                    {selectable && (
                                        <div className="flex items-center justify-center py-2">
                                            {(!rowSelectable || rowSelectable(r)) && (
                                                <input type="checkbox" checked={isSel} onChange={() => toggleRow(k)}
                                                    className="h-3.5 w-3.5 rounded border-line-strong accent-accent" />
                                            )}
                                        </div>
                                    )}
                                    {visibleCols.map((c) => (
                                        <div key={c.key} className={`px-3 py-2 text-sm text-ink min-w-0 overflow-hidden flex items-center ${alignCls(c.align)}`}>
                                            <div className={c.truncate === false ? 'min-w-0' : 'truncate w-full'}>{c.render(r)}</div>
                                        </div>
                                    ))}
                                    {useSpacer && <div aria-hidden />}
                                </div>
                                {isExp && renderExpanded && (
                                    <div className="border-b border-line bg-sunken px-4 py-3" style={{ minWidth: tableMinWidth }}>
                                        {renderExpanded(r)}
                                    </div>
                                )}
                            </React.Fragment>
                        );
                    })}
                </div>
            )}

            {/* pager (server mode); none under an empty first page, which has nothing to page through */}
            {paged && !(page === 1 && loadedRows.length === 0 && !totalCount) && (
                <div className="px-3 py-2 border-t border-line flex items-center gap-3 flex-wrap text-xs text-ink-muted">
                    <span>
                        {totalCount != null ? `${totalCount} row${totalCount === 1 ? '' : 's'} · ` : ''}
                        {totalPages != null ? `page ${page} of ${totalPages}` : `page ${page}`}
                    </span>
                    {/* The buttons follow the count; a single page has nowhere to go and shows none. */}
                    {pagerHasPages(page!, totalPages, loadedRows.length, pageSize) && (
                        <span className="flex items-center gap-2">
                            <button onClick={() => onPageChange!(1)} disabled={page! <= 1}
                                className="px-2 py-1 rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-40 disabled:cursor-not-allowed">First</button>
                            <button onClick={() => onPageChange!(page! - 1)} disabled={page! <= 1}
                                className="px-2 py-1 rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-40 disabled:cursor-not-allowed">Previous</button>
                            <button onClick={() => onPageChange!(page! + 1)} disabled={totalPages != null ? page! >= totalPages : rows.length < (pageSize ?? 0)}
                                className="px-2 py-1 rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-40 disabled:cursor-not-allowed">Next</button>
                            {totalPages != null && (
                                <button onClick={() => onPageChange!(totalPages)} disabled={page! >= totalPages}
                                    className="px-2 py-1 rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-40 disabled:cursor-not-allowed">Last</button>
                            )}
                        </span>
                    )}
                    {pageSizeOptions && onPageSizeChange && pageSize != null && (
                        <label className="flex items-center gap-1">
                            <span>Rows</span>
                            <select value={pageSize} onChange={(e) => onPageSizeChange(Number(e.target.value))}
                                className="px-1.5 py-0.5 rounded border border-line-strong bg-raised text-ink">
                                {pageSizeOptions.map((n) => <option key={n} value={n}>{n}</option>)}
                            </select>
                        </label>
                    )}
                </div>
            )}

            {/* read-only detail drawer */}
            {renderDrawer && (
                <Drawer
                    open={!!drawerRow}
                    onClose={() => setDrawerRow(null)}
                    title={drawerRow ? (drawerTitle ? drawerTitle(drawerRow) : 'Details') : ''}
                    footer={drawerRow && detailPath?.(drawerRow) ? (
                        <button onClick={() => { const to = detailPath(drawerRow); if (to) navigate(to); }}
                            className={actionButton}>
                            Open full page →
                        </button>
                    ) : undefined}>
                    {drawerRow ? renderDrawer(drawerRow) : null}
                </Drawer>
            )}
        </div>
        </div>
    );
}

// No default export: shared/README.md rule 3. Every call site already imported the named
// binding, so nothing changes for them.
