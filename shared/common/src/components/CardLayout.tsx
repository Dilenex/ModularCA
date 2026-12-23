/**
 * Lays out a page's cards with the "Synergy" rule in cardLayout.ts: measures each card at the
 * width the rule gives it, settles the plan and places the cards, centered when they end short of
 * the page. TablePage is the one-table form of it.
 */
import React, { useCallback, useLayoutEffect, useMemo, useRef, useState } from 'react';
import {
    CARD_GAP_PX, cardBlock, cardBoxStyle, cardDataAttributes, cardFlowOrder, cardHeaderStyle, pairsInFlow, samePlacement, settleCardLayout,
    type CardHeights, type CardPlan, type PlacedCard, type CardSettlement, type CardSpec, type CardStatic,
} from '../cardLayout';
import { useNarrowScreen } from '../hooks/useNarrowScreen';

/** One card of a CardLayout. */
export interface CardLayoutCard {
    /** Stable and unique within the layout; it is the React key, so the card keeps its state when it moves. */
    id: string;
    /** The width, in px, the card's content needs. Fixes the card's kind. */
    ask: number;
    /** Pins the card at full width above or below the others. */
    static?: CardStatic;
    /** Marks a table: at least half wide on a page of one or two cards, a quarter on any other, where its place leaves room. */
    table?: boolean;
    /** A medium or small card that comes first: beside the wide cards, or before them (CardSpec's `lead`). */
    lead?: boolean;
    /** A wide card that keeps its listed place after the medium and small cards (CardSpec's `trailing`). */
    trailing?: boolean;
    /** Never stretched to line up with its neighbors: it keeps its own height (CardSpec's `noStretch`). */
    noStretch?: boolean;
    /** The height the card is ordered by among the medium cards, in place of its measured one (CardSpec's `orderHeight`). */
    orderHeight?: number;
    content: React.ReactNode;
}

/**
 * Props of CardLayout. Its parent gives no horizontal padding to it (cards are placed from the
 * parent's content edge) and spaces the header from the cards, as a page's `space-y-*` does.
 */
export interface CardLayoutProps {
    cards: readonly CardLayoutCard[];
    /**
     * What sits above the cards and moves with them: the title row, the tab strip, a notice or a
     * form that belongs to the table. Not a card and not counted in the extent; once placed it
     * starts at the cards' left edge and is as wide as their extent. Its items are spaced as a
     * page's are.
     */
    header?: React.ReactNode;
    /** Classes of the header, which space its items. By default a page's `space-y-4 sm:space-y-6`. */
    headerClassName?: string;
    /** Classes of the cards' container. */
    className?: string;
    /** `listed` keeps medium cards in the page's order instead of tallest first (see CardPlanOptions). */
    mediumOrder?: 'tallest' | 'listed';
    /**
     * Every card set the page can show in this place (each tab's cards, or a record's view and
     * edit), as declared, this one included. The cards and the header then keep one block for all
     * of them (cardBlock): as wide as the widest set, and the cards start at its left edge, so
     * nothing above them moves when the set changes. Left out, the block is this set's own.
     */
    blockSets?: readonly (readonly CardSpec[])[];
}

type View = { mode: 'flow' } | { mode: 'placed'; inputs: string; settlement: CardSettlement };

/** Whether a node is inside a card wrapper that is stretched past its card's own height (it has a min-height). */
function insideStretchedCard(node: Node): boolean {
    const element = node instanceof Element ? node : node.parentElement;
    const wrapper = element?.closest<HTMLElement>('[data-card-kind]');
    return !!wrapper && wrapper.style.minHeight !== '';
}

/**
 * A container that places its cards with the Synergy rule.
 *
 * While the window is under the phone width (useNarrowScreen, the line DataTable switches to
 * cards at), and until the cards are first measured, the cards are in plain document flow in zone
 * order, each full width except count tiles, which sit two to a row. The window decides, not the container: a 1024 px window leaves 752 px beside the menu,
 * which is a tablet's layout, not a phone's. Otherwise each card is absolutely placed and the container gets an explicit
 * height; the DOM order is the reading order, so keyboard order follows what the eye sees. Cards
 * that end short of the container are centered as a block, and `header` gets the block's left
 * edge and width (with `blockSets`, the block of every set the page can show there); before the
 * first measurement and under the phone width it is in plain flow.
 * Settling runs in a layout effect, so the first paint is already placed. A card wrapper stretches
 * its card to a stretched height with `min-height`, so content that grows still grows it, which
 * the card observer sees; content that changes inside a stretched card settles again too, since
 * the wrapper does not shrink with it. No animation.
 */
export function CardLayout({ cards, header, headerClassName = 'space-y-4 sm:space-y-6', className, mediumOrder, blockSets }: CardLayoutProps) {
    const inputs = JSON.stringify(cards.map((c) => [c.id, c.ask, c.static ?? '', !!c.table, !!c.lead, !!c.trailing, !!c.noStretch, c.orderHeight ?? null]));
    const blockKey = blockSets ? JSON.stringify(blockSets.map((set) => set.map((c) => [c.id, c.ask, c.static ?? '', !!c.table, !!c.lead, !!c.trailing, c.height ?? 0]))) : '';
    // Keyed on the declarations alone, like the cards.
    const sets: CardSpec[][] | null = useMemo(() => (blockKey ? (JSON.parse(blockKey) as [string, number, string, boolean, boolean, boolean, number][][])
        .map((set) => set.map(([id, ask, s, table, lead, trailing, height]) => ({ id, ask, static: (s || undefined) as CardStatic | undefined, table, lead, trailing, height }))) : null), [blockKey]);
    // Keyed on the inputs alone, so a new array holding the same cards does not re-settle.
    const specs: CardSpec[] = useMemo(() => (JSON.parse(inputs) as [string, number, string, boolean, boolean, boolean, boolean, number | null][])
        .map(([id, ask, s, table, lead, trailing, noStretch, orderHeight]) => ({ id, ask, static: (s || undefined) as CardStatic | undefined, table, lead, trailing, noStretch, orderHeight: orderHeight ?? undefined })), [inputs]);
    const [view, setView] = useState<View>({ mode: 'flow' });
    const container = useRef<HTMLDivElement>(null);
    const wrappers = useRef(new Map<string, HTMLDivElement>());
    const refs = useRef(new Map<string, (node: HTMLDivElement | null) => void>());
    const cardObserver = useRef<ResizeObserver | null>(null);
    const current = useRef<CardSettlement | null>(null);
    const heights = useRef<Record<string, number>>({});
    const narrow = useNarrowScreen();

    const settle = useCallback(() => {
        const box = container.current;
        if (!box) return;
        const C = box.clientWidth;
        if (narrow) {
            current.current = null;
            box.style.height = '';
            setView((v) => (v.mode === 'flow' ? v : { mode: 'flow' }));
            return;
        }
        // A hidden panel measures 0: keep what it had until it is shown.
        if (C === 0) return;
        const measure = (plan: CardPlan): CardHeights => {
            for (const c of plan.cards) {
                const w = wrappers.current.get(c.id);
                if (w) { w.style.width = `${c.width}px`; w.style.minHeight = ''; }
            }
            const h: Record<string, number> = {};
            for (const c of plan.cards) h[c.id] = wrappers.current.get(c.id)?.getBoundingClientRect().height ?? 0;
            return h;
        };
        const block = sets ? cardBlock(sets, C, { narrow: false, mediumOrder }) : null;
        const result = settleCardLayout(specs.map((s) => ({ ...s, height: heights.current[s.id] })), C, measure,
            { previous: current.current?.plan, narrow: false, mediumOrder, block });
        heights.current = { ...result.heights };
        // Measuring wrote widths React does not know about; put every box back to what the next render will say.
        for (const c of result.placement.cards) {
            const w = wrappers.current.get(c.id);
            if (!w) continue;
            const s = cardBoxStyle(c);
            w.style.position = s.position;
            w.style.left = `${s.left}px`;
            w.style.top = `${s.top}px`;
            w.style.width = `${s.width}px`;
            w.style.minHeight = s.minHeight === undefined ? '' : `${s.minHeight}px`;
        }
        box.style.height = `${result.placement.height}px`;
        const unchanged = samePlacement(current.current?.placement, result.placement);
        current.current = result;
        setView((v) => (unchanged && v.mode === 'placed' && v.inputs === inputs ? v : { mode: 'placed', inputs, settlement: result }));
    }, [specs, inputs, narrow, mediumOrder, sets]);

    const settleRef = useRef(settle);
    settleRef.current = settle;
    useLayoutEffect(() => { settle(); }, [settle]);

    useLayoutEffect(() => {
        let frame = 0;
        const schedule = () => {
            if (frame) return;
            frame = requestAnimationFrame(() => { frame = 0; settleRef.current(); });
        };
        const outer = new ResizeObserver(schedule);
        const inner = new ResizeObserver(schedule);
        // A stretched card's wrapper keeps its min-height when the card's content shrinks (a table
        // that finished loading), so the card observer never sees it: a change of content inside a
        // stretched card settles again, which measures the card at its own height.
        const content = new MutationObserver((records) => { if (records.some((r) => insideStretchedCard(r.target))) schedule(); });
        if (container.current) {
            outer.observe(container.current);
            content.observe(container.current, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ['class', 'hidden', 'open'] });
        }
        for (const w of wrappers.current.values()) inner.observe(w);
        cardObserver.current = inner;
        return () => {
            if (frame) cancelAnimationFrame(frame);
            outer.disconnect();
            inner.disconnect();
            content.disconnect();
            cardObserver.current = null;
        };
    }, []);

    const refFor = (id: string) => {
        let ref = refs.current.get(id);
        if (!ref) {
            ref = (node: HTMLDivElement | null) => {
                const old = wrappers.current.get(id);
                if (old && old !== node) { cardObserver.current?.unobserve(old); wrappers.current.delete(id); }
                if (node) { wrappers.current.set(id, node); cardObserver.current?.observe(node); }
                else refs.current.delete(id);
            };
            refs.current.set(id, ref);
        }
        return ref;
    };

    const byId = new Map(cards.map((c) => [c.id, c]));
    const placed = view.mode === 'placed' && view.inputs === inputs ? view.settlement.placement : null;
    const list: { id: string; kind: PlacedCard['kind']; zone: PlacedCard['zone']; box?: PlacedCard }[] = placed
        ? placed.cards.map((c) => ({ id: c.id, kind: c.kind, zone: c.zone, box: c }))
        : cardFlowOrder(specs);
    const containerStyle: React.CSSProperties = placed
        ? { position: 'relative', height: placed.height, minWidth: 0 }
        : { display: 'flex', flexWrap: 'wrap', gap: CARD_GAP_PX, minWidth: 0 };
    // In flow a card is full width, but count tiles sit two to a row.
    const flowBasis = (id: string): string => {
        const card = byId.get(id);
        return card && pairsInFlow(card) ? `calc(50% - ${CARD_GAP_PX / 2}px)` : '100%';
    };

    return (
        <>
            {header != null && header !== false && (
                <div className={`${headerClassName} min-w-0`} style={cardHeaderStyle(placed)}>{header}</div>
            )}
            <div ref={container} className={className} style={containerStyle}>
                {list.map((c) => (
                    <div key={c.id} ref={refFor(c.id)} {...cardDataAttributes(c)}
                        style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', minWidth: 0, ...(c.box ? cardBoxStyle(c.box) : { flex: `1 1 ${flowBasis(c.id)}` }) }}>
                        {byId.get(c.id)?.content}
                    </div>
                ))}
            </div>
        </>
    );
}
