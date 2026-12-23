import { NARROW_SCREEN_BELOW_PX } from './narrowScreen';

/**
 * The "Synergy" card layout: a pure engine that turns the cards of a console page into widths,
 * columns and positions. No DOM here; components/CardLayout.tsx measures and applies it.
 *
 * Cards state the width their content needs (`ask`); that alone fixes their kind. Widths are steps
 * of the content width (quarter, third, half, two thirds, three quarters, full), and a step is a
 * ceiling: a card never gets less than min(ask, C). Zones always come in this order: static top,
 * wide cards, medium and small cards, leftover small cards, static bottom. Wide cards stack in
 * one column of one width. When the cards end short of the content width, the placement centers
 * them as one block (cardCenterOffset); a page that shows one of several card sets in one place
 * (tabs, view and edit) keeps one block for all of them (cardBlock).
 */

/** Space between two cards, across and down. */
export const CARD_GAP_PX = 16;
/** Largest ask of a small card. */
export const SMALL_CARD_MAX_ASK_PX = 330;
/** Largest ask of a medium card; anything wider is a wide card. */
export const MEDIUM_CARD_MAX_ASK_PX = 760;
/** How far a card may be stretched to end on its row's line, and the least a column row may give when squaring off. */
export const CARD_STRETCH_MAX_PX = 48;
/** The share of its height a column row may give when a column is squared off, when that is more than CARD_STRETCH_MAX_PX. */
export const CARD_STRETCH_SHARE = 0.3;
/** How many plans a settle tries before it keeps the last one. */
export const MAX_CARD_PLANS = 3;
/** A page with at most this many non-static cards is "empty": a table on it is at least half wide. */
export const EMPTY_PAGE_MAX_CARDS = 2;
/** Small cards beyond this many that all fit one row at their asks take one row instead of rows of four. */
export const SMALL_ROW_MIN_CARDS = 4;

/** In plain flow (under the phone width), a card asking for no more than this sits two to a row: a count tile, not a list or a table. */
export const NARROW_PAIR_MAX_ASK_PX = 200;

/** Whether a card in plain flow shares its row with another: a count tile, never a static card (a notice or a strip above the others). */
export function pairsInFlow(card: { ask: number; static?: unknown }): boolean {
    return !card.static && card.ask > 0 && card.ask <= NARROW_PAIR_MAX_ASK_PX;
}

const EPS = 1e-6;

/** A card's kind, from its ask alone, never from the screen. */
export type CardKind = 'small' | 'medium' | 'wide';
/** Where a card sits: `lead` the lead cards before the wide cards, `mixed` the medium and small zone, `leftover` the small cards after it. */
export type CardZone = 'top' | 'lead' | 'wide' | 'mixed' | 'leftover' | 'bottom';
/** A static card is full width and pinned above or below everything else. */
export type CardStatic = 'top' | 'bottom';

/** One card as the engine sees it. */
export interface CardSpec {
    /** Stable, unique within the page. */
    id: string;
    /** The width, in px, the card's content needs. */
    ask: number;
    /** Pins the card at full width above (`top`) or below (`bottom`) all other cards, in listed order. */
    static?: CardStatic;
    /**
     * Marks a table. A table's floor is half on an empty page (one or two non-static cards) and a
     * quarter on any other. A floor only widens a table where its place leaves room; it never
     * changes the table's kind or zone, and a table in a narrower side column takes that width.
     */
    table?: boolean;
    /** The card's height, in px, as last measured or estimated. Missing counts as 0. */
    height?: number;
    /**
     * The height the card is ordered by among the medium cards, in place of `height`: the height
     * it reserves, for a card whose measured height moves a little with what it holds, so two such
     * cards never change places when one outgrows the other.
     */
    orderHeight?: number;
    /**
     * A medium or small card that comes first: in the side column beside the wide cards when there
     * is one it fits, otherwise before the wide cards (zone `lead`), in listed order.
     */
    lead?: boolean;
    /**
     * A wide card that keeps its listed place after the medium and small cards instead of coming
     * first: in their columns, at their width, when its ask fits half the content width and there
     * are medium or small cards to join; otherwise under them at the block's width.
     */
    trailing?: boolean;
    /**
     * Never stretched: the card keeps its own height where its line is taller, and a line of such
     * cards takes no share when its column is squared off, so a column of them that ends short
     * leaves the room under its last card. For cards whose height changes with what they hold. It
     * changes the placement only, never the plan.
     */
    noStretch?: boolean;
}

/** The width steps for a content width. */
export interface CardSteps {
    quarter: number;
    third: number;
    half: number;
    twoThirds: number;
    threeQuarters: number;
    full: number;
}

/** One card's place on a line: its left edge and width. */
export interface PlanSlot {
    id: string;
    x: number;
    width: number;
}

/** A column of a section: lines stacked tight, each line one or more cards side by side. */
export interface PlanColumn {
    x: number;
    width: number;
    lines: PlanSlot[][];
}

/**
 * A horizontal band of the page. A `row` is one line of cards; a `block` is wide cards beside a
 * side column, each side stacked tight; `columns` are two or three columns stacked tight and
 * independently. The kind also says how a short side is squared off.
 */
export interface PlanSection {
    kind: 'row' | 'block' | 'columns';
    zone: CardZone;
    columns: PlanColumn[];
}

/** A card's kind, zone and width in a plan. */
export interface PlannedCard {
    id: string;
    kind: CardKind;
    zone: CardZone;
    x: number;
    width: number;
    /** The card is never stretched (CardSpec's `noStretch`). */
    noStretch?: boolean;
}

/** The structure and widths for a set of cards at a content width. Heights only decided its order and counts. */
export interface CardPlan {
    width: number;
    narrow: boolean;
    /** The page holds at most EMPTY_PAGE_MAX_CARDS non-static cards, so a table's floor is half. */
    empty: boolean;
    sections: PlanSection[];
    /** Every card, in the order the plan placed them. */
    cards: PlannedCard[];
    /** Equal for two plans with the same structure and widths. */
    signature: string;
    /** Equal for two plans made from the same cards (heights aside) and content width. */
    inputs: string;
}

/** A card's final box. `height` is present only where the card is stretched past its own height. */
export interface PlacedCard {
    id: string;
    kind: CardKind;
    zone: CardZone;
    x: number;
    y: number;
    width: number;
    height?: number;
}

/** A placed line of a column. `height` is the line's final height, after squaring off. */
export interface PlacedLine {
    ids: string[];
    y: number;
    height: number;
}

/** A placed section, for inspection and tests. */
export interface PlacedSection {
    kind: PlanSection['kind'];
    zone: CardZone;
    top: number;
    bottom: number;
    columns: { x: number; width: number; lines: PlacedLine[] }[];
}

/** The leftmost and rightmost edge any card reaches, in px from the container's left edge. */
export interface CardExtent {
    left: number;
    right: number;
}

/** The positions for a plan once the cards' heights at its widths are known. */
export interface CardPlacement {
    width: number;
    narrow: boolean;
    /** How far, in whole px, every card was moved right to center the block (cardCenterOffset). */
    offset: number;
    /** The cards' extent after that move: where a header above the cards starts and how wide it is. */
    extent: CardExtent;
    /** The container's height. */
    height: number;
    /** Every card, in reading order. */
    cards: PlacedCard[];
    /** Card ids in reading order: top to bottom, then left to right. */
    order: string[];
    sections: PlacedSection[];
}

/** Card heights by id. */
export type CardHeights = Readonly<Record<string, number>>;

/** How a plan is made beyond its cards and width. */
export interface CardPlanOptions {
    /**
     * Lay every card full width in one column. Left out, it is whether the content width is under
     * the phone width; CardLayout passes whether the window is, as DataTable does for its cards.
     */
    narrow?: boolean;
    /**
     * The order of medium cards in their columns. `tallest` (the default) puts the tallest first.
     * `listed` keeps the page's own order, for cards whose height changes with what they hold:
     * sorted by height, two of them would change sides when one outgrew the other.
     */
    mediumOrder?: 'tallest' | 'listed';
}

/** A card's kind from its ask: small up to 330 px, medium up to 760 px, wide beyond. */
export function cardKind(ask: number): CardKind {
    return ask <= SMALL_CARD_MAX_ASK_PX ? 'small' : ask <= MEDIUM_CARD_MAX_ASK_PX ? 'medium' : 'wide';
}

/** The width steps of content width `width`, gaps taken out. */
export function cardSteps(width: number): CardSteps {
    const C = Math.max(0, width), g = CARD_GAP_PX;
    const quarter = (C - 3 * g) / 4, third = (C - 2 * g) / 3;
    return { quarter, third, half: (C - g) / 2, twoThirds: C - g - third, threeQuarters: C - g - quarter, full: C };
}

/** Whether content width `width` is under the phone width, where every card is full width in one column. */
export function isNarrowCardWidth(width: number): boolean {
    return width < NARROW_SCREEN_BELOW_PX;
}

interface Item {
    id: string;
    kind: CardKind;
    static?: CardStatic;
    table: boolean;
    lead: boolean;
    trailing: boolean;
    noStretch: boolean;
    /** min(ask, C). */
    need: number;
    h: number;
    /** What a medium card is ordered by: its `orderHeight`, or its height. */
    o: number;
    index: number;
}

const num = (n: number | undefined) => (typeof n === 'number' && Number.isFinite(n) && n > 0 ? n : 0);
const fits = (need: number, width: number) => need <= width + EPS;
const round = (n: number) => Math.round(n * 100) / 100;

/** A static card belongs to its zone; any other card goes by kind. Before a plan, small and medium cards share `mixed`. */
function baseZone(c: Pick<CardSpec, 'ask' | 'static'>): CardZone {
    if (c.static) return c.static;
    return cardKind(c.ask) === 'wide' ? 'wide' : 'mixed';
}

/** Whether a card is a trailing wide card (CardSpec's `trailing`). */
const isTrailing = (c: Pick<CardSpec, 'ask' | 'static' | 'trailing'>) => !!c.trailing && !c.static && cardKind(num(c.ask)) === 'wide';

/**
 * The cards in zone order with no width to go on: static top, lead, wide, small, medium, trailing
 * wide, static bottom, each in listed order. This is the one-column order below the phone width
 * and the plain-flow order before the first measurement.
 */
export function cardFlowOrder(cards: readonly CardSpec[]): { id: string; kind: CardKind; zone: CardZone }[] {
    const bucket = (c: CardSpec) => c.static === 'top' ? 0 : c.static === 'bottom' ? 4 : c.lead && cardKind(c.ask) !== 'wide' ? 0.5
        : isTrailing(c) ? 3.5 : ({ wide: 1, small: 2, medium: 3 } as const)[cardKind(c.ask)];
    return cards
        .map((c, index) => ({ c, index, b: bucket(c) }))
        .sort((a, b) => a.b - b.b || a.index - b.index)
        .map(({ c, b }) => ({ id: c.id, kind: cardKind(c.ask), zone: b === 0.5 ? 'lead' as const : b === 3.5 ? 'mixed' as const : baseZone(c) }));
}

/**
 * Plans the cards at content width `width`, using each card's `height` as its height estimate.
 *
 * The heights decide only the order of the medium cards (tallest first, ties in listed order) and
 * how many cards go beside or under another; the result's widths do not depend on them.
 *
 * Wide cards stack in one column and share one width, decided by the widest ask among them: two
 * thirds with a column of medium cards beside it, three quarters (or what the widest ask leaves)
 * with a column of small cards beside it, and with no side column the widest width any of them
 * would get alone (the smallest step that holds the widest ask when the stack is the whole page).
 * Lead cards go in that side column, or before the wide cards. When the side column ends past
 * what the wide cards may be stretched, the cards next in listed order go under the wide cards,
 * each that brings the two ends closer; a card too tall to do so is passed over and the next one
 * tried. A single medium or small card that would be left alone after the block goes last in the
 * block's shorter column: the side column where it fits, otherwise under the wide cards at their
 * width; where that would leave the two ends farther apart than before by more than squaring
 * covers, it goes under the block instead, as wide as the wide cards. A trailing wide card
 * (`trailing`) joins the medium and small cards after the block when its ask fits half the content
 * width, and otherwise goes under them at the block's width.
 * More than four small cards left for the medium and small zone that all fit one row in equal
 * shares (no share below the widest ask) take that row, ahead of the medium cards; a single small
 * card goes last in a column, or after medium cards laid one to a row, never alone on a line.
 *
 * Table floors: half on an empty page (at most EMPTY_PAGE_MAX_CARDS non-static cards), a quarter
 * on any other. A table alone on its line on an empty page takes the smallest of half, two thirds,
 * three quarters and full that holds its ask. A table sharing a line is widened to its floor only
 * when the line still fits its row or column; otherwise it keeps the width the rule gives the
 * line. A floor never decides a card's kind, zone or column, so a table in a side column narrower
 * than a quarter takes the side column's width.
 */
export function planCardLayout(cards: readonly CardSpec[], width: number, options: CardPlanOptions = {}): CardPlan {
    const plan = planCards(cards, width, options);
    return options.mediumOrder === 'listed' ? { ...plan, inputs: plan.inputs + LISTED_MARK } : plan;
}

const LISTED_MARK = '|listed';

function planCards(cards: readonly CardSpec[], width: number, options: CardPlanOptions): CardPlan {
    const C = Math.max(0, Number.isFinite(width) ? width : 0), g = CARD_GAP_PX, S = cardSteps(C);
    const narrow = options.narrow ?? isNarrowCardWidth(C);
    const empty = cards.filter((c) => !c.static).length <= EMPTY_PAGE_MAX_CARDS;
    const floor = narrow ? C : empty ? S.half : S.quarter;
    const items: Item[] = cards.map((c, index) => ({
        id: c.id, kind: cardKind(num(c.ask)), static: c.static, table: !!c.table, lead: !!c.lead && !c.static && cardKind(num(c.ask)) !== 'wide',
        trailing: isTrailing(c), noStretch: !!c.noStretch, index, h: num(c.height), o: num(c.orderHeight ?? c.height), need: Math.min(C, num(c.ask)),
    }));

    const sections: PlanSection[] = [];
    const placed: PlannedCard[] = [];
    const slot = (c: Item, x: number, w: number, zone: CardZone): PlanSlot => {
        placed.push({ id: c.id, kind: c.kind, zone, x, width: w, ...(c.noStretch ? { noStretch: true } : null) });
        return { id: c.id, x, width: w };
    };
    /** The widths of a line of cards `w` wide in `room`: each table raised to its floor when the line still fits. */
    const widths = (list: Item[], w: number, room: number): number[] => {
        const raised = list.map((c) => (c.table && !c.static && floor > w + EPS ? floor : w));
        return raised.reduce((t, x) => t + x + g, -g) <= room + EPS ? raised : list.map(() => w);
    };
    /** A line of cards from `x0`, each `w` wide unless a floor widens it. */
    const line = (list: Item[], x0: number, w: number, room: number, zone: CardZone): PlanSlot[] => {
        const ws = widths(list, w, room);
        let x = x0;
        return list.map((c, k) => { const s = slot(c, x, ws[k], zone); x += ws[k] + g; return s; });
    };
    /** A plain row of cards `w` wide, from the left. */
    const row = (list: Item[], w: number, zone: CardZone) =>
        sections.push({ kind: 'row', zone, columns: [{ x: 0, width: C, lines: [line(list, 0, w, C, zone)] }] });
    /** A card alone on its line: full width, or for a table on an empty page the smallest step from half that holds it. */
    const solo = (c: Item, zone: CardZone) => {
        let w = C;
        if (empty && c.table && !c.static && !narrow) w = [S.half, S.twoThirds, S.threeQuarters, C].find((s) => fits(c.need, s)) ?? C;
        row([c], w, zone);
    };
    const rows = (list: Item[], across: number, zone: CardZone) => {
        const w = across === 4 ? S.quarter : across === 2 ? S.half : C;
        for (let i = 0; i < list.length; i += across) {
            const part = list.slice(i, i + across);
            if (across === 1 || (part.length === 1 && empty && part[0].table)) solo(part[0], zone);
            else row(part, w, zone);
        }
    };

    const tops = items.filter((c) => c.static === 'top');
    const bottoms = items.filter((c) => c.static === 'bottom');
    const wides = items.filter((c) => !c.static && c.kind === 'wide' && !c.trailing);
    const trailing = items.filter((c) => c.trailing);
    const smalls = items.filter((c) => !c.static && c.kind === 'small');
    const mids = items.filter((c) => !c.static && c.kind === 'medium');

    if (narrow) {
        for (const c of tops) row([c], C, 'top');
        for (const c of items.filter((i) => i.lead)) row([c], C, 'lead');
        for (const c of [...wides, ...smalls, ...mids, ...trailing, ...bottoms]) if (!c.lead) row([c], C, c.static ?? (c.kind === 'wide' && !c.trailing ? 'wide' : 'mixed'));
        return finish(C, narrow, empty, sections, placed, cards);
    }

    for (const c of tops) row([c], C, 'top');
    if (options.mediumOrder !== 'listed') mids.sort((a, b) => b.o - a.o || a.index - b.index);

    const widest = (list: Item[]) => list.reduce((m, c) => Math.max(m, c.need), 0);
    const shape = (b: Item): { w: number; side: number; medium: boolean } | null => {
        if (fits(b.need, S.twoThirds) && mids.some((m) => fits(m.need, S.third))) return { w: S.twoThirds, side: S.third, medium: true };
        if (!smalls.length) return null;
        const smallNeed = widest(smalls);
        if (fits(smallNeed, S.quarter) && fits(b.need, S.threeQuarters)) return { w: S.threeQuarters, side: S.quarter, medium: false };
        const side = Math.min(S.quarter, C - g - b.need);
        if (side > 0 && fits(smallNeed, side)) return { w: C - g - side, side, medium: false };
        return null;
    };
    // Wide cards stacked in one column share one width: the shape the widest ask allows, with a
    // side column where there is room for one. Without one, a stack that is all the page holds
    // takes the smallest step that holds the widest ask, a stack with other cards the full width,
    // and a wide card alone the width it had (full, or on an empty page a table's smallest step).
    if (wides.length) {
        const need = widest(wides);
        const sh = shape({ ...wides[0], need });
        const from = sh ? (sh.medium ? mids : smalls) : null;
        const sideFits = (c: Item) => !!sh && (sh.medium ? c.kind === 'medium' && fits(c.need, S.third) : c.kind === 'small');
        // Lead cards that cannot go beside the wide cards go before them.
        const leadsBefore = items.filter((c) => c.lead && !sideFits(c));
        if (leadsBefore.length) {
            for (const c of leadsBefore) (c.kind === 'small' ? smalls : mids).splice((c.kind === 'small' ? smalls : mids).indexOf(c), 1);
            const leadNeed = widest(leadsBefore);
            rows(leadsBefore, leadsBefore.every((c) => c.kind === 'small') && fits(leadNeed, S.quarter) ? 4 : fits(leadNeed, S.half) ? 2 : 1, 'lead');
        }
        if (!sh) {
            const step = [S.half, S.twoThirds, S.threeQuarters, C].find((x) => fits(need, x)) ?? C;
            // A stack that is the whole page takes its step and is centered; beside other cards it spans the page as they do.
            const others = mids.length + smalls.length + leadsBefore.length + trailing.length > 0;
            const w = wides.length > 1 ? (others ? C : step) : empty && wides[0].table ? step : C;
            for (const c of wides) row([c], w, 'wide');
        } else {
            let target = wides.reduce((t, b) => t + b.h + g, -g);
            const pool = [...from!.filter((c) => c.lead && sideFits(c)).sort((a, b) => a.index - b.index), ...from!.filter((c) => !c.lead && sideFits(c))];
            const fills: Item[] = [];
            let used = -g;
            for (const c of pool) {
                if (fills.length && !c.lead && used + g + c.h - target > target - used) break;
                fills.push(c);
                used += g + c.h;
            }
            for (const f of fills) from!.splice(from!.indexOf(f), 1);
            // When the side column ends past what the wide cards may be stretched, the cards next in
            // listed order go under the wide cards, each that brings the two ends closer; one too
            // tall to is passed over, so a short card after it can still close the gap. Cards that
            // read in listed order (small ones, and medium ones in `listed` order) do not pass one
            // of their kind.
            const under: Item[] = [];
            const take = (c: Item) => (c.kind === 'small' ? smalls : mids).splice((c.kind === 'small' ? smalls : mids).indexOf(c), 1);
            const rest = [...mids, ...smalls].sort((a, b) => a.index - b.index);
            const passed = new Set<CardKind>();
            for (const c of rest) {
                if (used - target <= CARD_STRETCH_MAX_PX * (wides.length + under.length) + EPS) break;
                if (passed.has(c.kind)) continue;
                if (target + g + c.h - used > used - target) {
                    if (c.kind === 'small' || options.mediumOrder === 'listed') passed.add(c.kind);
                    continue;
                }
                under.push(c);
                target += g + c.h;
                take(c);
            }
            // A single card left for the zone after the block would end on an edge of its own: it
            // goes last in the block's shorter column instead (the side column where it fits), unless
            // the ends would then be farther apart than they were by more than squaring covers; such
            // a card goes under the block, as wide as the wide cards.
            const left = [...mids, ...smalls];
            let lone: Item | null = null;
            if (left.length === 1 && !trailing.length) {
                const c = left[0];
                const toSide = used < target && (sh.medium ? fits(c.need, sh.side) : c.kind === 'small');
                // The column it joins and the other one: where each ends and how many lines it has.
                const [joins, other] = toSide
                    ? [{ end: used + g + c.h, lines: fills.length + 1 }, { end: target, lines: wides.length + under.length }]
                    : [{ end: target + g + c.h, lines: wides.length + under.length + 1 }, { end: used, lines: fills.length }];
                const shorter = joins.end < other.end ? joins : other;
                const inBlock = (toSide || fits(c.need, sh.w))
                    && Math.abs(joins.end - other.end) <= Math.abs(used - target) + CARD_STRETCH_MAX_PX * shorter.lines + EPS;
                if (inBlock && toSide) { fills.push(c); used += g + c.h; }
                else if (inBlock) { under.push(c); target += g + c.h; }
                else if (fits(c.need, sh.w)) lone = c;
                if (inBlock || lone) take(c);
            }
            const x = sh.w + g;
            sections.push({
                kind: 'block', zone: 'wide', columns: [
                    { x: 0, width: sh.w, lines: [...wides, ...under].map((b) => [slot(b, 0, sh.w, 'wide')]) },
                    { x, width: sh.side, lines: fills.map((f) => [slot(f, x, sh.side, 'wide')]) },
                ],
            });
            if (lone) row([lone], sh.w, 'mixed');
        }
    }

    // More than four small cards that all fit one row (each an equal share of it, never below the
    // widest ask) take one row, ahead of the medium cards.
    if (smalls.length > SMALL_ROW_MIN_CARDS && smalls.length * (widest(smalls) + g) - g <= C + EPS) {
        const n = smalls.length;
        row(smalls.splice(0), (C - (n - 1) * g) / n, 'mixed');
    }

    // Trailing wide cards that fit half join the medium and small cards, in listed order among them.
    const joined = mids.length + smalls.length ? trailing.filter((c) => fits(c.need, S.half)) : [];
    if (joined.length) {
        mids.push(...joined);
        mids.sort(options.mediumOrder === 'listed' ? (a, b) => a.index - b.index : (a, b) => b.o - a.o || a.index - b.index);
    }

    const smallNeed = widest(smalls), midNeed = widest(mids);
    const smallAcross = fits(smallNeed, S.quarter) ? 4 : fits(smallNeed, S.half) ? 2 : 1;
    const midAcross = mids.length >= 3 && fits(midNeed, S.third) ? 3 : fits(midNeed, S.half) ? 2 : 1;
    type Col = PlanColumn & { bottom: number };
    const column = (x: number, width: number): Col => ({ x, width, lines: [], bottom: -g });
    const push = (col: Col, list: Item[], w: number) => {
        col.lines.push(line(list, col.x, w, col.width, 'mixed'));
        col.bottom += g + Math.max(...list.map((c) => c.h));
    };
    const columns = (cols: Col[]) => {
        const used = cols.filter((c) => c.lines.length).map(({ x, width, lines }) => ({ x, width, lines }));
        if (used.length) sections.push({ kind: 'columns', zone: 'mixed', columns: used });
    };

    const shortest = (cols: Col[]) => cols.reduce((a, b) => (b.bottom < a.bottom ? b : a));
    if (midAcross === 3) {
        // A single small card would be alone on its row: it goes last in the shortest column instead.
        const lone = smalls.length === 1 ? smalls.pop()! : null;
        rows(smalls.splice(0), smallAcross, 'mixed');
        const cols = [0, 1, 2].map((k) => column(k * (S.third + g), S.third));
        for (const m of mids.splice(0)) push(shortest(cols), [m], S.third);
        if (lone) push(shortest(cols), [lone], S.third);
        columns(cols);
    } else if (smallAcross === 4 && midAcross === 2) {
        const L = column(0, S.half), R = column(S.half + g, S.half);
        // A single small card would be alone on its line: it goes last in the shorter column instead, at its width.
        const lone = smalls.length === 1 && mids.length ? smalls.pop()! : null;
        while (mids.length) {
            const m = mids.shift()!;
            if (!smalls.length) { push(L.bottom <= R.bottom ? L : R, [m], S.half); continue; }
            push(R, [m], S.half);
            while (smalls.length) {
                const after = L.bottom + g + Math.max(...smalls.slice(0, 2).map((c) => c.h));
                if (L.lines.length && after - R.bottom > R.bottom - L.bottom) break;
                push(L, smalls.splice(0, 2), S.quarter);
            }
        }
        if (lone && !smalls.length) push(shortest([L, R]), [lone], S.half);
        else if (lone) smalls.push(lone);
        columns([L, R]);
        rows(smalls.splice(0), 4, 'leftover');
    } else if (smallAcross === 2 && midAcross === 2) {
        rows([...smalls.splice(0), ...mids.splice(0)], 2, 'mixed');
    } else if (smalls.length === 1 && smallAcross > 1 && midAcross === 1 && mids.length) {
        // A single small card would be alone on a line of its own: it goes after the medium cards, at their width.
        rows(mids.splice(0), 1, 'mixed');
        rows(smalls.splice(0), 1, 'mixed');
    } else {
        rows(smalls.splice(0), smallAcross, 'mixed');
        rows(mids.splice(0), midAcross, 'mixed');
    }

    // The other trailing wide cards go under everything else, as wide as the block above them.
    for (const c of trailing) {
        if (joined.includes(c)) continue;
        const right = placed.filter((p) => p.zone !== 'top').reduce((m, p) => Math.max(m, p.x + p.width), 0);
        if (right > 0) row([c], fits(c.need, right) ? right : C, 'mixed');
        else solo(c, 'mixed');
    }

    for (const c of bottoms) row([c], C, 'bottom');
    return finish(C, narrow, empty, sections, placed, cards);
}

function inputsOf(cards: readonly CardSpec[], width: number, narrow: boolean): string {
    return JSON.stringify([round(width), narrow, cards.map((c) => [c.id, num(c.ask), c.static ?? '', !!c.table, !!c.lead, !!c.trailing, !!c.noStretch])]);
}

function finish(C: number, narrow: boolean, empty: boolean, sections: PlanSection[], cards: PlannedCard[], specs: readonly CardSpec[]): CardPlan {
    const signature = JSON.stringify([narrow, sections.map((s) => [s.kind, s.zone, s.columns.map((col) =>
        [round(col.x), round(col.width), col.lines.map((l) => l.map((p) => [p.id, round(p.x), round(p.width)]))])])]);
    return { width: C, narrow, empty, sections, cards, signature, inputs: inputsOf(specs, C, narrow) };
}

/**
 * The leftmost and rightmost edge the cards of a plan reach, before centering. A plan with no
 * cards has the full extent, so a header over no cards keeps the content width.
 */
export function cardPlanExtent(plan: Pick<CardPlan, 'width' | 'cards'>): CardExtent {
    if (!plan.cards.length) return { left: 0, right: plan.width };
    let left = Infinity, right = -Infinity;
    for (const c of plan.cards) { left = Math.min(left, c.x); right = Math.max(right, c.x + c.width); }
    return { left, right };
}

/**
 * How far, in whole px, every card of a plan moves right so the block of cards is centered: half
 * of what the extent leaves of the content width, rounded down. Zero when any card is full width
 * (the extent is full), when the plan is the one-column phone plan, and for a plan with no cards.
 * It depends on the plan alone, never on heights, so a data refresh does not move the block.
 */
export function cardCenterOffset(plan: Pick<CardPlan, 'width' | 'narrow' | 'cards'>): number {
    if (plan.narrow || !plan.cards.length) return 0;
    const { left, right } = cardPlanExtent(plan);
    const spare = plan.width - (right - left);
    return spare < 1 ? 0 : Math.floor(spare / 2) - left;
}

/**
 * Where a page's block of cards sits when the page shows one of several card sets in the same
 * place (tabs, or a record's view and edit): `offset` moves every card right, `extent` is where
 * the header starts and ends. Both are the same whichever set is shown.
 */
export interface CardBlock {
    offset: number;
    extent: CardExtent;
}

/** The block of extents (before centering) at content width `width`: their union, centered as cardCenterOffset centers one plan. */
function blockOf(width: number, extents: readonly CardExtent[]): CardBlock {
    if (!extents.length) return { offset: 0, extent: { left: 0, right: width } };
    const left = Math.min(...extents.map((e) => e.left)), right = Math.max(...extents.map((e) => e.right));
    const spare = width - (right - left);
    const offset = spare < 1 ? 0 : Math.floor(spare / 2) - left;
    return { offset, extent: { left: left + offset, right: right + offset } };
}

/**
 * The block of a page that shows one of several card sets in the same place, at content width
 * `width`: as wide as the widest extent among the sets' plans, centered as one plan would be. Each
 * set's cards start at the block's left edge, so the header over them and the cards' left edge do
 * not move when the set changes. Sets with no cards are left out; with none left, the block is
 * the full width. Below the phone width it is the full width and moves nothing.
 */
export function cardBlock(sets: readonly (readonly CardSpec[])[], width: number, options: CardPlanOptions = {}): CardBlock {
    const C = Math.max(0, Number.isFinite(width) ? width : 0);
    const narrow = options.narrow ?? isNarrowCardWidth(C);
    if (narrow) return { offset: 0, extent: { left: 0, right: C } };
    const plans = sets.filter((s) => s.length).map((s) => planCardLayout(s, C, { ...options, narrow }));
    return blockOf(C, plans.map(cardPlanExtent));
}

/**
 * Places a plan once the cards' heights at the plan's widths are known.
 *
 * Every card is moved right by cardCenterOffset, so cards that end short of the content width
 * are centered as one block; their positions relative to one another do not change. Given a
 * `block` (cardBlock), the cards move by the block's offset instead and the extent is the block's,
 * widened to the plan's own cards should they reach past it.
 *
 * Columns stack tight. A column that ends short is squared off: in a `block` when the shortfall
 * is at most 48 px per line, shared evenly; in `columns` when the lines' allowances
 * (max(48 px, 30% of the line's height)) add up to at least the shortfall, shared in proportion.
 * Within a line, a card at most 48 px shorter than the line's tallest card is stretched to the
 * line's final height; a shorter one keeps its own height. A `noStretch` card is never stretched,
 * and a line of only such cards takes no share and counts as no line when squaring off.
 */
export function placeCardLayout(plan: CardPlan, heights: CardHeights, block?: CardBlock | null): CardPlacement {
    const g = CARD_GAP_PX;
    const kindOf = new Map(plan.cards.map((c) => [c.id, c]));
    const own = (id: string) => num(Object.prototype.hasOwnProperty.call(heights, id) ? heights[id] : 0);
    const kept = block && !plan.narrow
        ? blockOf(plan.width, [
            { left: block.extent.left - block.offset, right: block.extent.right - block.offset },
            ...(plan.cards.length ? [cardPlanExtent(plan)] : []),
        ])
        : null;
    const offset = kept ? kept.offset : cardCenterOffset(plan);
    const out: PlacedCard[] = [];
    const placedSections: PlacedSection[] = [];
    let y = 0;
    for (const s of plan.sections) {
        const cols = s.columns.map((col) => {
            let fy = y;
            const lines = col.lines.map((line) => {
                const natural = Math.max(0, ...line.map((p) => own(p.id)));
                const l = { line, y: fy, natural, height: natural };
                fy += natural + g;
                return l;
            });
            return { col, lines, bottom: fy - g };
        });
        const bottom = Math.max(...cols.map((c) => c.bottom));
        for (const c of cols) {
            // A line of only `noStretch` cards takes no share.
            const gives = c.lines.map((l) => l.line.some((p) => !kindOf.get(p.id)!.noStretch));
            const spare = bottom - c.bottom, n = gives.filter(Boolean).length;
            if (spare <= 0.5 || !n) continue;
            let shares: number[] | null = null;
            if (s.kind === 'block' && spare / n <= CARD_STRETCH_MAX_PX + EPS) shares = gives.map((k) => (k ? spare / n : 0));
            if (s.kind === 'columns') {
                const allow = c.lines.map((l, i) => (gives[i] ? Math.max(CARD_STRETCH_MAX_PX, CARD_STRETCH_SHARE * l.natural) : 0));
                const total = allow.reduce((a, b) => a + b, 0);
                if (total >= spare) shares = allow.map((a) => (spare * a) / total);
            }
            if (!shares) continue;
            let shift = 0;
            c.lines.forEach((l, i) => { l.y += shift; l.height += shares![i]; shift += shares![i]; });
        }
        for (const c of cols) for (const l of c.lines) for (const p of l.line) {
            const h = own(p.id), info = kindOf.get(p.id)!;
            const card: PlacedCard = { id: p.id, kind: info.kind, zone: info.zone, x: p.x + offset, y: l.y, width: p.width };
            if (!info.noStretch && l.height - h > EPS && l.natural - h <= CARD_STRETCH_MAX_PX + EPS) card.height = l.height;
            out.push(card);
        }
        placedSections.push({
            kind: s.kind, zone: s.zone, top: y, bottom,
            columns: cols.map((c) => ({ x: c.col.x + offset, width: c.col.width, lines: c.lines.map((l) => ({ ids: l.line.map((p) => p.id), y: l.y, height: l.height })) })),
        });
        y = bottom + g;
    }
    const cards = out
        .map((c, i) => ({ c, i }))
        .sort((a, b) => round(a.c.y) - round(b.c.y) || round(a.c.x) - round(b.c.x) || a.i - b.i)
        .map(({ c }) => c);
    const extent = kept ? kept.extent : cardPlanExtent(plan);
    return {
        width: plan.width, narrow: plan.narrow, offset, extent: kept ? extent : { left: extent.left + offset, right: extent.right + offset },
        height: Math.max(0, y - g), cards, order: cards.map((c) => c.id), sections: placedSections,
    };
}

/** Why a settle stopped. */
export type SettleReason = 'stable' | 'returned' | 'limit';

/** The kept plan, its placement and the heights it was placed with. */
export interface CardSettlement {
    plan: CardPlan;
    placement: CardPlacement;
    heights: CardHeights;
    /** How many plans were tried. */
    plans: number;
    reason: SettleReason;
}

/**
 * Plans, measures and places until the plan holds still, for content whose height depends on the
 * width it is given.
 *
 * Start from `previous` when it was made from the same cards at the same width (the plan on
 * screen), else from a plan of the cards' own `height` estimates. Measure the plan's cards at its
 * widths and plan again from those heights. Stop when:
 * - the new plan has the same structure and widths: keep it (`stable`);
 * - the new plan is one already tried: keep that one, the plan it came back to (`returned`), so
 *   two plans that call for each other do not alternate, and the next settle from it ends the same way;
 * - MAX_CARD_PLANS plans have been tried: keep the last one tried (`limit`).
 * The kept plan is always placed with heights measured at its own widths, and in `block` when
 * one is given (cardBlock).
 */
export function settleCardLayout(
    cards: readonly CardSpec[],
    width: number,
    measure: (plan: CardPlan) => CardHeights,
    options: CardPlanOptions & { previous?: CardPlan | null; maxPlans?: number; block?: CardBlock | null } = {},
): CardSettlement {
    const maxPlans = Math.max(1, options.maxPlans ?? MAX_CARD_PLANS);
    const prev = options.previous;
    const C = Math.max(0, Number.isFinite(width) ? width : 0);
    const planOptions: CardPlanOptions = { narrow: options.narrow ?? isNarrowCardWidth(C), mediumOrder: options.mediumOrder };
    const inputs = inputsOf(cards, C, planOptions.narrow!) + (options.mediumOrder === 'listed' ? LISTED_MARK : '');
    let plan = prev && prev.inputs === inputs ? prev : planCardLayout(cards, width, planOptions);
    const tried: { plan: CardPlan; heights: CardHeights }[] = [];
    const done = (p: CardPlan, h: CardHeights, reason: SettleReason): CardSettlement =>
        ({ plan: p, placement: placeCardLayout(p, h, options.block), heights: h, plans: tried.length, reason });
    for (;;) {
        const heights = measure(plan);
        tried.push({ plan, heights });
        const next = planCardLayout(cards.map((c) => ({ ...c, height: heights[c.id] })), width, planOptions);
        if (next.signature === plan.signature) return done(plan, heights, 'stable');
        const seen = tried.find((t) => t.plan.signature === next.signature);
        if (seen) return done(seen.plan, seen.heights, 'returned');
        if (tried.length >= maxPlans) return done(plan, heights, 'limit');
        plan = next;
    }
}

/** Whether two placements put every card in the same box and order, within half a pixel. */
export function samePlacement(a: CardPlacement | null | undefined, b: CardPlacement | null | undefined): boolean {
    if (!a || !b) return a === b;
    if (a.cards.length !== b.cards.length || Math.abs(a.height - b.height) > 0.5 || a.narrow !== b.narrow || a.offset !== b.offset
        || Math.abs(a.extent.left - b.extent.left) > 0.5 || Math.abs(a.extent.right - b.extent.right) > 0.5) return false;
    return a.cards.every((c, i) => {
        const d = b.cards[i];
        return c.id === d.id && c.zone === d.zone && c.kind === d.kind && Math.abs(c.x - d.x) <= 0.5 && Math.abs(c.y - d.y) <= 0.5
            && Math.abs(c.width - d.width) <= 0.5 && Math.abs((c.height ?? -1) - (d.height ?? -1)) <= 0.5;
    });
}

/**
 * The cards of a list page whose content is one table: a single table card. The page counts as
 * empty, so the table takes the smallest of half, two thirds, three quarters and full that holds
 * `ask`, and the placement centers it.
 */
export function tablePageCards(ask: number, id = 'table'): CardSpec[] {
    return [{ id, ask, table: true }];
}

/**
 * The inline style of the header above the cards (CardLayout's `header`): the cards' left edge
 * and the extent's width, so the title starts where the cards do. Nothing in plain flow.
 */
export function cardHeaderStyle(placement: CardPlacement | null): { marginLeft: number; width: number } | undefined {
    if (!placement || placement.narrow) return undefined;
    return { marginLeft: placement.extent.left, width: placement.extent.right - placement.extent.left };
}

/** The inline style that puts a card wrapper in its box. `minHeight` only for a stretched card, so content can still grow it. */
export function cardBoxStyle(card: PlacedCard): { position: 'absolute'; left: number; top: number; width: number; minHeight?: number } {
    const style: { position: 'absolute'; left: number; top: number; width: number; minHeight?: number } =
        { position: 'absolute', left: card.x, top: card.y, width: card.width };
    if (card.height !== undefined) style.minHeight = card.height;
    return style;
}

/** The inspection attributes of a card wrapper. */
export function cardDataAttributes(card: { kind: CardKind; zone: CardZone }): { 'data-card-kind': CardKind; 'data-card-zone': CardZone } {
    return { 'data-card-kind': card.kind, 'data-card-zone': card.zone };
}
