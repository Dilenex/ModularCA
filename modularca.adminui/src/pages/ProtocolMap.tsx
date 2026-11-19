import React, { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'react';
import { actionButton } from '@shared/components/actionButtons';
import { useNarrowScreen } from '@shared/hooks/useNarrowScreen';
import {
    RELATION_SHORT, caSummary, curveEmphasis, curvePath, curveStyle, groupScrollTop, groupSize, isBoxInView, isEnabledState, isGroupStart,
    nextOrderBy, orderForProtocol, pageScrollTop, positionLine, relationState, relationsOf, selectionAnnouncement, splitPinned,
    systemServes, usageCount, viewWindow, withSelected,
    type Box, type Emphasis, type MapCa, type RelationState,
} from './protocolMapModel';

/**
 * The map of which CA runs which protocol (the pure half is protocolMapModel.ts).
 *
 * On a wide screen: the CAs in a column on the left, the protocols on the right, and a curve
 * from a CA to each protocol it has enabled. On a narrow one: a list, each CA with its protocols
 * as chips, and no curves.
 *
 * The drawing is decoration. Its svg element is hidden from assistive technology; every CA and every
 * protocol is a button, each CA's button says its protocols and their states in words, and the
 * line under the heading is a polite status that says what the selection is. A relationship's
 * state is told by line style and by words, never by color alone.
 *
 * The CA column is an ordinary scrolling element with CSS scroll snapping, a group at a time.
 * Nothing here listens for the mouse wheel or scrolls the page: the curves are measured again
 * when the column scrolls, when the map is resized, and after every render. The measuring
 * function touches only refs, so the effects that install its listeners never re-run because a
 * caller passed a new callback (the pattern of components/tour/TourOverlay.tsx).
 */

export interface ProtocolMapProps {
    /** The CAs to list: already narrowed by the Space dropdown and the filter, in their usual order. */
    cas: MapCa[];
    /** The selected CA, which is shown even when the filters would leave it out. */
    selectedCa: MapCa | null;
    protocols: readonly string[];
    /** The protocols switched on instance-wide; null when that could not be read, which hides nothing. */
    systemProtocols: string[] | null;
    selectedProtocol: string | null;
    /** Selects a CA; an empty id deselects. */
    onSelectCa: (caId: string) => void;
    /** Selects a protocol; null deselects. */
    onSelectProtocol: (protocol: string | null) => void;
    /** Selects a CA and a protocol at once: a chip of the narrow list. */
    onOpen: (caId: string, protocol: string) => void;
    onClear: () => void;
    /** The selected CA's protocol settings. Rendered after the map, or inside the CA's row of the narrow list. */
    settings: React.ReactNode;
}

/** What was measured: the boxes of the nodes a curve may end on, and where the column is scrolled to. */
interface Geometry {
    key: string;
    cas: Record<string, Box>;
    protocols: Record<string, Box>;
    scrollTop: number;
    rowHeight: number;
    viewHeight: number;
}

const NO_GEOMETRY: Geometry = { key: '', cas: {}, protocols: {}, scrollTop: 0, rowHeight: 0, viewHeight: 0 };

const EMPHASIS_CLASS: Record<Emphasis, string> = { overview: 'opacity-40', strong: 'opacity-100', faded: 'opacity-15' };

const nodeBase = 'w-full h-full flex items-center gap-2 px-3 rounded border text-left text-sm motion-safe:transition-colors';
const nodePlain = 'bg-raised border-line-strong text-ink hover:bg-hover';
const nodeDimmed = 'bg-raised border-line text-ink-muted hover:bg-hover';
const nodeSelected = 'bg-accent-soft border-accent text-ink font-semibold';

/** The warning mark: an exclamation mark in a ring. Always beside words that say what it means. */
const WarnMark: React.FC = () => (
    <span aria-hidden="true" className="inline-flex shrink-0 items-center justify-center w-4 h-4 rounded-full border border-warn text-warn text-[10px] font-bold leading-none">!</span>
);

const plural = (n: number): string => (n === 1 ? 'CA' : 'CAs');

const ProtocolMap: React.FC<ProtocolMapProps> = (props) => {
    const narrow = useNarrowScreen();
    const { cas, selectedCa, selectedProtocol, protocols, systemProtocols, onClear } = props;
    const status = selectionAnnouncement({ ca: selectedCa, protocol: selectedProtocol, protocols, systemProtocols, listed: cas });
    const hasSelection = !!selectedCa || !!selectedProtocol;

    return (
        <>
            <section aria-labelledby="protocol-map-heading" className="bg-raised border border-line rounded-lg overflow-hidden">
                <div className="px-4 py-3 border-b border-line flex flex-wrap items-center justify-between gap-2">
                    <h3 id="protocol-map-heading" className="text-sm font-semibold text-ink">Which CA runs which protocol</h3>
                    <button type="button" onClick={onClear} disabled={!hasSelection} className={actionButton}>Clear selection</button>
                </div>
                <div className="p-4 space-y-3">
                    <p className="text-xs text-ink-muted">
                        {narrow
                            ? 'Each CA lists its protocols and whether each is on, off, or enabled but not served. Tap a CA to select it, or a protocol to open its settings for that CA.'
                            : 'Each curve joins a CA to a protocol it has enabled. A solid curve is served; a dashed curve is enabled for the CA but switched off instance-wide. Select a CA, then a protocol, to open its settings.'}
                    </p>
                    {/* Says what is selected, and is announced when that changes. */}
                    <p role="status" aria-live="polite" className="text-sm text-ink">{status}</p>
                    {narrow ? <ProtocolList {...props} /> : <ProtocolDiagram {...props} />}
                </div>
            </section>
            {/* On a narrow screen the settings open inside the selected CA's row instead. */}
            {!(narrow && selectedCa) && props.settings}
        </>
    );
};

/* ─── Wide: two columns and the curves between them ─── */

const ProtocolDiagram: React.FC<ProtocolMapProps> = ({ cas, selectedCa, protocols, systemProtocols, selectedProtocol, onSelectCa, onSelectProtocol }) => {
    const selectedCaId = selectedCa?.id ?? '';
    const mapRef = useRef<HTMLDivElement | null>(null);
    const scrollerRef = useRef<HTMLDivElement | null>(null);
    const frame = useRef(0);
    const [geometry, setGeometry] = useState<Geometry>(NO_GEOMETRY);
    const geometryRef = useRef(geometry);
    geometryRef.current = geometry;

    // The protocol the column is ordered by, adjusted while rendering so the order and the
    // selection never disagree for a frame.
    const [orderBy, setOrderBy] = useState<string | null>(null);
    const wantedOrder = nextOrderBy(orderBy, selectedCaId, selectedProtocol);
    if (wantedOrder !== orderBy) setOrderBy(wantedOrder);

    const { pinned, rest } = splitPinned(orderForProtocol(cas, wantedOrder, systemProtocols), selectedCa);

    /* ─── Where the nodes are ─── */

    /** Reads the nodes' boxes relative to the map. Touches only refs, so its identity never changes. */
    const measure = useCallback(() => {
        const map = mapRef.current;
        if (!map) return;
        const scroller = scrollerRef.current;
        const origin = map.getBoundingClientRect();
        const boxOf = (el: Element): Box => {
            const r = el.getBoundingClientRect();
            const half = (n: number) => Math.round(n * 2) / 2;
            return { top: half(r.top - origin.top), left: half(r.left - origin.left), width: half(r.width), height: half(r.height) };
        };
        const view = scroller ? boxOf(scroller) : null;
        const caBoxes: Record<string, Box> = {};
        map.querySelectorAll<HTMLElement>('[data-map-ca]').forEach((el) => {
            const box = boxOf(el);
            // A curve is drawn only to a CA in view, and to the pinned one.
            if (el.hasAttribute('data-map-pinned') || (view && isBoxInView(box, view))) caBoxes[el.dataset.mapCa ?? ''] = box;
        });
        const protocolBoxes: Record<string, Box> = {};
        map.querySelectorAll<HTMLElement>('[data-map-protocol]').forEach((el) => { protocolBoxes[el.dataset.mapProtocol ?? ''] = boxOf(el); });
        const row = scroller?.querySelector('li');
        const next = {
            cas: caBoxes,
            protocols: protocolBoxes,
            scrollTop: scroller ? Math.round(scroller.scrollTop) : 0,
            rowHeight: row ? row.getBoundingClientRect().height : 0,
            viewHeight: scroller ? scroller.clientHeight : 0,
        };
        const key = JSON.stringify(next);
        setGeometry((prev) => (prev.key === key ? prev : { key, ...next }));
    }, []);

    // After every render: the data, the order or the selection may have moved a node. A
    // measurement that finds nothing moved keeps the same state, so this does not loop.
    useLayoutEffect(() => { measure(); });

    useEffect(() => {
        const map = mapRef.current;
        if (!map) return;
        const observer = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(() => measure());
        observer?.observe(map);
        if (scrollerRef.current) observer?.observe(scrollerRef.current);
        window.addEventListener('resize', measure);
        return () => {
            observer?.disconnect();
            window.removeEventListener('resize', measure);
            cancelAnimationFrame(frame.current);
        };
    }, [measure]);

    /** The column scrolled: follow it with the curves, once per frame. */
    const onColumnScroll = () => {
        cancelAnimationFrame(frame.current);
        frame.current = requestAnimationFrame(measure);
    };

    /* ─── Paging and focus ─── */

    const perGroup = groupSize(geometry.viewHeight, geometry.rowHeight);
    const view = viewWindow(geometry.scrollTop, geometry.rowHeight, geometry.viewHeight, rest.length);
    const previousTop = pageScrollTop(geometry.scrollTop, geometry.rowHeight, geometry.viewHeight, rest.length, -1);
    const nextTop = pageScrollTop(geometry.scrollTop, geometry.rowHeight, geometry.viewHeight, rest.length, 1);

    /** Moves by a group; the stylesheet makes it glide, or jump for a reader who asked for less motion. */
    const page = (top: number | null) => { if (top !== null) scrollerRef.current?.scrollTo({ top }); };

    /** Brings the group holding a row to the top of the column, at once. */
    const showGroupOf = (index: number) => {
        const g = geometryRef.current;
        if (!(g.rowHeight > 0)) return;
        scrollerRef.current?.scrollTo({ top: groupScrollTop(index, groupSize(g.viewHeight, g.rowHeight), g.rowHeight), behavior: 'instant' });
    };

    // A new order starts from its top, where the CAs that use the protocol are.
    useLayoutEffect(() => { scrollerRef.current?.scrollTo({ top: 0, behavior: 'instant' }); }, [wantedOrder]);

    // Selecting a CA moves its button to the pinned place, and deselecting moves it back: the
    // button that was pressed is gone either way, so focus follows the CA to where it now is.
    const refocus = useRef<string | null>(null);
    const restRef = useRef(rest);
    restRef.current = rest;
    useLayoutEffect(() => {
        const id = refocus.current;
        refocus.current = null;
        if (id === null) return;
        const index = restRef.current.findIndex((ca) => ca.id === id);
        if (index >= 0) showGroupOf(index);
        const buttons = mapRef.current?.querySelectorAll<HTMLElement>('[data-map-ca]') ?? [];
        for (const button of buttons) {
            if (button.dataset.mapCa === id) { button.focus({ preventScroll: true }); break; }
        }
    }, [selectedCaId]);

    const pressCa = (ca: MapCa) => {
        refocus.current = ca.id;
        onSelectCa(ca.id === selectedCaId ? '' : ca.id);
    };

    /* ─── The nodes ─── */

    const caButton = (ca: MapCa, index: number | null) => {
        const relations = relationsOf(ca, protocols, systemProtocols);
        const served = relations.filter((r) => r.state === 'served').length;
        const notServed = relations.filter((r) => r.state === 'notServed').length;
        const selected = ca.id === selectedCaId;
        // With a protocol selected and no CA, the CAs that do not have it step back.
        const dimmed = !selectedCaId && !!selectedProtocol && !isEnabledState(relationState(ca.rows, selectedProtocol, systemProtocols));
        return (
            <button
                type="button"
                data-map-ca={ca.id}
                data-map-pinned={index === null ? '' : undefined}
                aria-pressed={selected}
                onClick={() => pressCa(ca)}
                // Reached with the keyboard: show the whole group of the row, as the snapping would.
                onFocus={index === null ? undefined : (e) => { if (e.currentTarget.matches(':focus-visible')) showGroupOf(index); }}
                className={`${nodeBase} ${selected ? nodeSelected : dimmed ? nodeDimmed : nodePlain}`}
            >
                <span className="min-w-0 flex-1">
                    <span className="block truncate">{ca.name}</span>
                    {ca.spaceName && <span className="block truncate text-[11px] font-normal text-ink-muted">{ca.spaceName}</span>}
                </span>
                <span aria-hidden="true" className="shrink-0 flex items-center gap-1 text-[11px] font-normal text-ink-muted whitespace-nowrap">
                    {notServed > 0 && <><WarnMark /><span className="text-warn">{notServed} not served</span></>}
                    <span>{served} served</span>
                </span>
                <span className="sr-only">{caSummary(ca, protocols, systemProtocols)}</span>
            </button>
        );
    };

    const protocolButton = (protocol: string) => {
        const servedHere = systemServes(protocol, systemProtocols);
        const state: RelationState | null = selectedCa ? relationState(selectedCa.rows, protocol, systemProtocols) : null;
        const count = usageCount(cas, protocol, systemProtocols);
        const selected = protocol === selectedProtocol;
        // The protocols the selected CA does not have step back, and can still be selected.
        const dimmed = state !== null && !isEnabledState(state);
        let words: string;
        if (!servedHere) {
            words = state === 'notServed' ? 'Enabled here, off instance-wide'
                : state === null && count > 0 ? `${count} ${plural(count)}, off instance-wide`
                : 'Off instance-wide';
        } else if (state !== null) {
            words = `${RELATION_SHORT[state]} for this CA`;
        } else {
            words = `${count} ${plural(count)}`;
        }
        return (
            <li key={protocol} className="flex-1 min-h-0">
                <button
                    type="button"
                    data-map-protocol={protocol}
                    data-system={servedHere ? 'on' : 'off'}
                    aria-pressed={selected}
                    onClick={() => onSelectProtocol(selected ? null : protocol)}
                    className={`${nodeBase} ${selected ? nodeSelected : dimmed ? nodeDimmed : nodePlain}`}
                >
                    <span className="min-w-0">
                        <span className="block">{protocol}</span>
                        <span className={`flex items-center gap-1 text-[11px] font-normal ${servedHere ? 'text-ink-muted' : 'text-warn'}`}>
                            {!servedHere && <WarnMark />}
                            <span>{words}</span>
                        </span>
                    </span>
                </button>
            </li>
        );
    };

    /* ─── The curves ─── */

    const curves: { key: string; emphasis: Emphasis; node: React.ReactNode }[] = [];
    for (const ca of pinned ? [pinned, ...rest] : rest) {
        const from = geometry.cas[ca.id];
        if (!from) continue;
        for (const { protocol, state } of relationsOf(ca, protocols, systemProtocols)) {
            const style = curveStyle(state);
            const to = geometry.protocols[protocol];
            if (!style || !to) continue;
            const emphasis = curveEmphasis(selectedCaId, selectedProtocol, ca.id, protocol);
            curves.push({
                key: `${ca.id}:${protocol}`,
                emphasis,
                node: (
                    <path
                        key={`${ca.id}:${protocol}`}
                        d={curvePath(from, to)}
                        data-state={state}
                        fill="none"
                        stroke={state === 'served' ? 'var(--accent)' : 'var(--warn)'}
                        strokeWidth={emphasis === 'strong' ? 2 : 1.25}
                        strokeDasharray={style.dash ?? undefined}
                        strokeLinecap="round"
                        className={`protocol-map-curve ${EMPHASIS_CLASS[emphasis]}`}
                    />
                ),
            });
        }
    }
    // The emphasized curves last, so they are drawn over the others.
    curves.sort((a, b) => Number(a.emphasis === 'strong') - Number(b.emphasis === 'strong'));

    return (
        <div className="space-y-3">
            {/* Before the column in reading and focus order: where the column is, and the way to move it without a wheel. */}
            <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-ink-muted">{positionLine(view, rest.length)}{pinned ? ', and the selected CA above them' : ''}</span>
                <button type="button" onClick={() => page(previousTop)} disabled={previousTop === null} aria-label="Previous group of CAs" className={actionButton}>Previous</button>
                <button type="button" onClick={() => page(nextTop)} disabled={nextTop === null} aria-label="Next group of CAs" className={actionButton}>Next</button>
            </div>

            <div ref={mapRef} className="relative flex items-stretch">
                {/* Decoration only: every fact it shows is in the buttons' text. */}
                <svg aria-hidden="true" focusable="false" className="absolute inset-0 w-full h-full pointer-events-none overflow-visible">
                    {curves.map((c) => c.node)}
                </svg>

                <div role="group" aria-label="Certificate authorities" className="w-[45%] max-w-sm min-w-0 flex flex-col">
                    {/* The selected CA stays here while the others scroll beneath it. */}
                    <div className="h-11 py-0.5">
                        {pinned
                            ? caButton(pinned, null)
                            : <p className="h-full flex items-center px-3 rounded border border-dashed border-line text-xs text-ink-muted">No CA selected</p>}
                    </div>
                    {/* An ordinary scrolling element that snaps to groups. `dir` puts its scroll bar
                        on the left, out of the way of the curves; the list inside reads left to right. */}
                    <div ref={scrollerRef} dir="rtl" onScroll={onColumnScroll}
                        className="protocol-map-scroll h-[22rem] overflow-y-auto snap-y snap-mandatory [scrollbar-width:thin]">
                        <ul dir="ltr">
                            {rest.map((ca, index) => (
                                <li key={ca.id} className={`h-11 py-0.5 ${isGroupStart(index, perGroup) ? 'snap-start' : ''}`}>
                                    {caButton(ca, index)}
                                </li>
                            ))}
                        </ul>
                        {rest.length === 0 && (
                            <p dir="ltr" className="px-3 py-2 text-xs text-ink-muted">{pinned ? 'No other CA matches the space and filter.' : 'No CA matches the space and filter.'}</p>
                        )}
                    </div>
                </div>

                <div className="flex-1 min-w-16" aria-hidden="true" />

                <ul aria-label="Protocols" className="w-44 shrink-0 flex flex-col gap-2 py-0.5">
                    {protocols.map(protocolButton)}
                </ul>
            </div>

            <ul className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-ink-muted">
                <li className="flex items-center gap-2">
                    <svg aria-hidden="true" focusable="false" width="28" height="8"><line x1="1" y1="4" x2="27" y2="4" stroke="var(--accent)" strokeWidth="2" strokeLinecap="round" /></svg>
                    Solid: enabled and served
                </li>
                <li className="flex items-center gap-2">
                    <svg aria-hidden="true" focusable="false" width="28" height="8"><line x1="1" y1="4" x2="27" y2="4" stroke="var(--warn)" strokeWidth="2" strokeDasharray="6 5" strokeLinecap="round" /></svg>
                    Dashed: enabled for the CA, off instance-wide, not served
                </li>
                <li>No curve: not enabled</li>
            </ul>
        </div>
    );
};

/* ─── Narrow: a list, and no curves ─── */

const CHIP_CLASS: Record<RelationState, string> = {
    served: 'border-solid border-accent bg-accent-soft text-ink',
    notServed: 'border-dashed border-warn bg-warn-soft text-warn',
    off: 'border-solid border-line text-ink-muted',
    unreported: 'border-dashed border-line-strong text-ink-muted',
};

const ProtocolList: React.FC<ProtocolMapProps> = ({ cas, selectedCa, protocols, systemProtocols, selectedProtocol, onSelectCa, onOpen, settings }) => {
    const rows = withSelected(cas, selectedCa);
    if (rows.length === 0) return <p className="text-xs text-ink-muted">No CA matches the space and filter.</p>;
    return (
        <ul data-protocol-list="" className="divide-y divide-line">
            {rows.map((ca) => {
                const selected = ca.id === selectedCa?.id;
                return (
                    <li key={ca.id} className="py-3 space-y-2">
                        <button
                            type="button"
                            aria-pressed={selected}
                            onClick={() => onSelectCa(selected ? '' : ca.id)}
                            className={`w-full px-3 py-2 rounded border text-left ${selected ? nodeSelected : nodePlain}`}
                        >
                            <span className="block text-sm break-words">{ca.name}</span>
                            {ca.spaceName && <span className="block text-xs font-normal text-ink-muted break-words">{ca.spaceName}</span>}
                            <span className="sr-only">{caSummary(ca, protocols, systemProtocols)}</span>
                        </button>
                        <ul aria-label={`Protocols of ${ca.name}`} className="flex flex-wrap gap-2">
                            {relationsOf(ca, protocols, systemProtocols).map(({ protocol, state }) => (
                                <li key={protocol}>
                                    <button
                                        type="button"
                                        data-state={state}
                                        aria-pressed={selected && selectedProtocol === protocol}
                                        onClick={() => onOpen(ca.id, protocol)}
                                        className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-xs ${CHIP_CLASS[state]} ${selected && selectedProtocol === protocol ? 'font-semibold' : ''}`}
                                    >
                                        {(state === 'notServed' || state === 'unreported') && <WarnMark />}
                                        {protocol}: {RELATION_SHORT[state]}
                                    </button>
                                </li>
                            ))}
                        </ul>
                        {selected && <div className="space-y-3 pt-1">{settings}</div>}
                    </li>
                );
            })}
        </ul>
    );
};

export default ProtocolMap;
