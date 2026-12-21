import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    CARD_GAP_PX, MAX_CARD_PLANS, cardBlock, cardBoxStyle, cardCenterOffset, cardDataAttributes, cardFlowOrder, cardHeaderStyle, cardKind,
    cardPlanExtent, cardSteps, placeCardLayout, planCardLayout, samePlacement, settleCardLayout, tablePageCards,
    type CardHeights, type CardPlacement, type CardPlan, type CardSpec, type CardZone, type PlacedCard,
} from '@shared/cardLayout';
import { NARROW_SCREEN_BELOW_PX } from '@shared/narrowScreen';

/**
 * The "Synergy" card layout engine. The reference sample is the prototype's dashboard: one wide
 * table, three medium cards, eight small cards and a static chart at the bottom.
 */

const g = CARD_GAP_PX;
const heightsOf = (cards: readonly CardSpec[]): Record<string, number> => Object.fromEntries(cards.map((c) => [c.id, c.height ?? 0]));
const layout = (cards: readonly CardSpec[], C: number): { plan: CardPlan; placement: CardPlacement; at: (id: string) => PlacedCard } => {
    const plan = planCardLayout(cards, C);
    const placement = placeCardLayout(plan, heightsOf(cards));
    const at = (id: string) => {
        const c = placement.cards.find((p) => p.id === id);
        if (!c) throw new Error(`no card ${id}`);
        return c;
    };
    return { plan, placement, at };
};
const near = (actual: number, expected: number) => expect(Math.abs(actual - expected)).toBeLessThan(0.01);
const small = (id: string, extra: Partial<CardSpec> = {}): CardSpec => ({ id, ask: 250, height: 92, ...extra });

const SAMPLE: CardSpec[] = [
    { id: 'certs', ask: 1267, height: 330 },
    small('exp'), small('pend'), small('crl'),
    { id: 'attn', ask: 600, height: 190 },
    small('ocsp'), small('bak'),
    { id: 'cas', ask: 516, height: 140 },
    small('sign'), small('sched'),
    { id: 'act', ask: 560, height: 338 },
    small('db'),
    { id: 'months', ask: 1400, static: 'bottom', height: 260 },
];

/** [id, zone, x, y, width, stretched height] for every card, in reading order. */
type Row = [string, CardZone, number, number, number, number?];
const expectRows = (placement: CardPlacement, rows: Row[]) => {
    expect(placement.order).toEqual(rows.map((r) => r[0]));
    rows.forEach(([id, zone, x, y, w, h], i) => {
        const c = placement.cards[i];
        expect(c.id).toBe(id);
        expect(c.zone).toBe(zone);
        near(c.x, x); near(c.y, y); near(c.width, w);
        if (h === undefined) expect(c.height).toBeUndefined();
        else near(c.height!, h);
    });
};

describe('kinds and steps', () => {
    it('takes the kind from the ask alone', () => {
        expect([0, 250, 330, 331, 760, 761, 5000].map(cardKind)).toEqual(['small', 'small', 'small', 'medium', 'medium', 'wide', 'wide']);
    });

    it('keeps every card\'s kind at every width', () => {
        for (let C = 320; C <= 2600; C += 37) {
            for (const c of planCardLayout(SAMPLE, C).cards) expect(c.kind).toBe(cardKind(SAMPLE.find((s) => s.id === c.id)!.ask));
        }
    });

    it('takes the gaps out of each step', () => {
        const s = cardSteps(1380);
        expect(s).toEqual({ quarter: 333, third: 1348 / 3, half: 682, twoThirds: 1364 - 1348 / 3, threeQuarters: 1031, full: 1380 });
        expect(4 * s.quarter + 3 * g).toBe(1380);
        expect(s.third + g + s.twoThirds).toBeCloseTo(1380, 9);
    });
});

describe('the reference sample', () => {
    it('at 1380: the wide card full width, six small cards left of the tallest medium card, two more with the second at the right, the third under the shorter column', () => {
        // Right column ends 28 px short of the left (544 vs 572): shared 101.4 : 57 between its two cards.
        expectRows(layout(SAMPLE, 1380).placement, [
            ['certs', 'wide', 0, 0, 1380],
            ['exp', 'mixed', 0, 346, 333], ['pend', 'mixed', 349, 346, 333], ['act', 'mixed', 698, 346, 682, 338 + 28 * 101.4 / 158.4],
            ['crl', 'mixed', 0, 454, 333], ['ocsp', 'mixed', 349, 454, 333],
            ['bak', 'mixed', 0, 562, 333], ['sign', 'mixed', 349, 562, 333],
            ['sched', 'mixed', 0, 670, 333], ['db', 'mixed', 349, 670, 333],
            ['attn', 'mixed', 698, 346 + 338 + g + 28 * 101.4 / 158.4, 682, 190 + 28 * 57 / 158.4],
            ['cas', 'mixed', 0, 778, 682],
            ['months', 'bottom', 0, 934, 1380],
        ]);
    });

    // From 1572 the five small cards left after the side column fit one row, so they take it ahead
    // of the medium cards; the left column (act, 338) then ends 8 px short of the right (attn, cas: 346).
    it('at 1572: the ceiling case, the wide card keeps its 1267 and the side column takes the 289 left; the other five small cards in one row', () => {
        const share = (1572 - 4 * g) / 5;
        expectRows(layout(SAMPLE, 1572).placement, [
            ['certs', 'wide', 0, 0, 1267],
            ['exp', 'wide', 1283, 0, 289, 92 + 22 / 3], ['pend', 'wide', 1283, 108 + 22 / 3, 289, 92 + 22 / 3], ['crl', 'wide', 1283, 216 + 44 / 3, 289, 92 + 22 / 3],
            ...(['ocsp', 'bak', 'sign', 'sched', 'db'].map((id, k): Row => [id, 'mixed', k * (share + g), 346, share])),
            ['act', 'mixed', 0, 454, 778, 346],
            ['attn', 'mixed', 794, 454, 778],
            ['cas', 'mixed', 794, 454 + 190 + g, 778],
            ['months', 'bottom', 0, 816, 1572],
        ]);
    });

    it('at 1732: the wide card at three quarters with three small cards, the other five small cards in one row, the medium cards in two columns', () => {
        const { placement } = layout(SAMPLE, 1732);
        const share = (1732 - 4 * g) / 5;
        expectRows(placement, [
            ['certs', 'wide', 0, 0, 1295],
            ['exp', 'wide', 1311, 0, 421, 92 + 22 / 3], ['pend', 'wide', 1311, 108 + 22 / 3, 421, 92 + 22 / 3], ['crl', 'wide', 1311, 216 + 44 / 3, 421, 92 + 22 / 3],
            ...(['ocsp', 'bak', 'sign', 'sched', 'db'].map((id, k): Row => [id, 'mixed', k * (share + g), 346, share])),
            ['act', 'mixed', 0, 454, 858, 346],
            ['attn', 'mixed', 874, 454, 858],
            ['cas', 'mixed', 874, 454 + 190 + g, 858],
            ['months', 'bottom', 0, 816, 1732],
        ]);
        expect(placement.height).toBe(816 + 260);
    });

    it('at 2372: the wide card at two thirds with the tallest medium card beside it; the eight small cards in one row, then the two medium cards', () => {
        const share = (2372 - 7 * g) / 8;
        expectRows(layout(SAMPLE, 2372).placement, [
            ['certs', 'wide', 0, 0, 2372 - g - 2340 / 3, 338], ['act', 'wide', 2372 - 2340 / 3, 0, 780],
            ...(['exp', 'pend', 'crl', 'ocsp', 'bak', 'sign', 'sched', 'db'].map((id, k): Row => [id, 'mixed', k * (share + g), 354, share])),
            ['attn', 'mixed', 0, 462, 1178],
            ['cas', 'mixed', 1194, 462, 1178],
            ['months', 'bottom', 0, 668, 2372],
        ]);
    });
});

const ZONE_RANK: Record<CardZone, number> = { top: 0, lead: 0.5, wide: 1, mixed: 2, leftover: 3, bottom: 4 };

describe('zones', () => {
    it('come in order at every width', () => {
        for (let C = 320; C <= 2600; C += 13) {
            const ranks = planCardLayout(SAMPLE, C).sections.map((s) => ZONE_RANK[s.zone]);
            expect(ranks).toEqual([...ranks].sort((a, b) => a - b));
        }
    });

    it('put static cards full width at the top and the bottom, in listed order', () => {
        const cards = [{ id: 'b1', ask: 300, static: 'bottom' as const, height: 50 }, { id: 't1', ask: 900, static: 'top' as const, height: 40 },
            ...SAMPLE.slice(0, 12), { id: 't2', ask: 200, static: 'top' as const, height: 30 }, { id: 'b2', ask: 2000, static: 'bottom' as const, height: 60 }];
        for (const C of [800, 1380, 2372]) {
            const { placement, at } = layout(cards, C);
            expect(placement.order.slice(0, 2)).toEqual(['t1', 't2']);
            expect(placement.order.slice(-2)).toEqual(['b1', 'b2']);
            for (const id of ['t1', 't2', 'b1', 'b2']) { expect(at(id).width).toBe(C); expect(at(id).x).toBe(0); }
            expect(at('t1').kind).toBe('wide');
            expect(at('t2').kind).toBe('small');
            expect(at('t2').zone).toBe('top');
            expect(at('b2').y + 60).toBe(placement.height);
        }
    });
});

describe('more than one wide card', () => {
    it('shares one side column between wide cards with the same side width, stacked tight', () => {
        const cards = [{ id: 'w1', ask: 1200, height: 200 }, { id: 'w2', ask: 1250, height: 200 }, ...['a', 'b', 'c', 'd', 'e', 'f'].map((id) => small(id))];
        const { plan, at } = layout(cards, 1732);
        const block = plan.sections[0];
        expect(block.kind).toBe('block');
        expect(block.columns[0].lines.map((l) => l[0].id)).toEqual(['w1', 'w2']);
        expect(block.columns[1].lines.map((l) => l[0].id)).toEqual(['a', 'b', 'c', 'd']);
        expect(at('w2').y).toBe(200 + g);
        expect(at('w1').width).toBe(1295);
        expect(at('a').x).toBe(1311);
    });

    it('gives every wide card the width the widest ask decides, so a stack has one width', () => {
        const cards = [{ id: 'w1', ask: 1100, height: 300 }, { id: 'w2', ask: 1500, height: 300 }, { id: 'm1', ask: 500, height: 280 }, small('a')];
        const { plan, at } = layout(cards, 1732);
        // w1 alone would take two thirds with m1 beside it. w2 is wider than three quarters, and the
        // 216 px left beside it does not hold a, so both are full width and m1 and a go to their zone.
        expect(plan.sections.map((s) => [s.kind, s.zone])).toEqual([['row', 'wide'], ['row', 'wide'], ['columns', 'mixed']]);
        expect(at('w1').width).toBe(1732);
        expect(at('w2').width).toBe(1732);
        expect(at('m1').zone).toBe('mixed');
        expect(at('a').zone).toBe('mixed');
    });

    it('raises the narrower wide cards of a stack to the step of the widest ask, or the full width beside other cards', () => {
        // A stack that is the whole page: the smallest step that holds the widest ask, centered.
        const alone = [{ id: 'w1', ask: 900, height: 200 }, { id: 'w2', ask: 1180, height: 200 }, { id: 'w3', ask: 800, height: 100 }];
        for (const id of ['w1', 'w2', 'w3']) near(layout(alone, 2288).at(id).width, cardSteps(2288).twoThirds);
        for (const id of ['w1', 'w2', 'w3']) near(layout(alone, 1648).at(id).width, cardSteps(1648).threeQuarters);
        expect(layout(alone, 2288).placement.offset).toBe(Math.floor((2288 - cardSteps(2288).twoThirds) / 2));
        // With a medium card that cannot go beside them (no third holds it at 1648), the stack spans the page as the zone under it does.
        const busy = [...alone, { id: 'm', ask: 600, height: 100 }];
        for (const id of ['w1', 'w2', 'w3']) expect(layout(busy, 1648).at(id).width).toBe(1648);
        // An empty page of two tables: the step that holds the wider.
        const tables = [{ id: 't1', ask: 950, table: true, height: 200 }, { id: 't2', ask: 1180, table: true, height: 200 }];
        for (const id of ['t1', 't2']) near(layout(tables, 2288).at(id).width, cardSteps(2288).twoThirds);
        for (const id of ['t1', 't2']) near(layout(tables, 1648).at(id).width, cardSteps(1648).threeQuarters);
    });

    it('puts lead cards beside the wide cards, or before them where no side column holds them', () => {
        const cards: CardSpec[] = [
            { id: 'a', ask: 500, height: 300, lead: true }, { id: 'b', ask: 500, height: 350, lead: true },
            { id: 'w1', ask: 900, height: 300 }, { id: 'w2', ask: 1100, height: 300 }, { id: 'm', ask: 560, height: 400 },
        ];
        // At 2288 a third holds them: first in the side column, in listed order, ahead of the taller m.
        const wide = layout(cards, 2288).plan;
        expect(wide.sections[0].columns[1].lines.map((l) => l[0].id).slice(0, 2)).toEqual(['a', 'b']);
        // At 1296 no third holds them: they come first, two halves across, before the wide cards.
        const narrow = layout(cards, 1296);
        expect(narrow.plan.sections.map((s) => s.zone)).toEqual(['lead', 'wide', 'wide', 'mixed']);
        expect(narrow.at('a').y).toBe(0);
        expect(narrow.at('b').x).toBe(640 + g);
        expect(narrow.at('w1').y).toBe(350 + g);
        // The flow order and the phone order lead with them too.
        expect(cardFlowOrder(cards).map((c) => c.id)).toEqual(['a', 'b', 'w1', 'w2', 'm']);
        expect(planCardLayout(cards, 500).cards.map((c) => c.id)).toEqual(['a', 'b', 'w1', 'w2', 'm']);
    });

    it('sends the cards next in listed order under the wide cards when the side column ends past what they may be stretched', () => {
        const cards: CardSpec[] = [
            { id: 'w1', ask: 900, height: 150 }, { id: 'w2', ask: 1000, height: 150 },
            { id: 'side1', ask: 500, height: 400, lead: true }, { id: 'side2', ask: 500, height: 300, lead: true },
            { id: 'n1', ask: 560, height: 180 }, { id: 'n2', ask: 560, height: 150 }, { id: 'n3', ask: 290, height: 120 },
        ];
        const { plan, placement } = layout(cards, 2288);
        // The side column (716) ends 400 past the wide cards (316): n1 and n2 go under them (to 678). n3, the one card
        // left, would be alone after the block: it goes last in the shorter column, under the wide cards too.
        expect(plan.sections).toHaveLength(1);
        expect(plan.sections[0].columns[0].lines.map((l) => l[0].id)).toEqual(['w1', 'w2', 'n1', 'n2', 'n3']);
        near(plan.cards.find((c) => c.id === 'n1')!.width, cardSteps(2288).twoThirds);
        // No card is stretched past the limit.
        for (const c of placement.cards) expect((c.height ?? 0) - (cards.find((k) => k.id === c.id)!.height ?? 0)).toBeLessThanOrEqual(48);
    });

    it('passes over a card too tall to close the gap, and tries the next one in listed order', () => {
        const cards: CardSpec[] = [
            { id: 'side1', ask: 500, height: 380, lead: true }, { id: 'side2', ask: 500, height: 430, lead: true },
            { id: 'w1', ask: 900, height: 300 }, { id: 'tall', ask: 560, height: 700 }, { id: 'w2', ask: 900, height: 80 }, { id: 'w3', ask: 1100, height: 110 },
            { id: 'short', ask: 560, height: 200 },
        ];
        const { plan } = layout(cards, 2288);
        // The side column (826) ends 304 past the wide cards (522); 'tall' would end them 412 apart the other way, 'short' 88.
        expect(plan.sections[0].columns[0].lines.map((l) => l[0].id)).toEqual(['w1', 'w2', 'w3', 'short']);
        // 'tall' is then the one card left, too tall for the block: it goes under it, as wide as the wide cards.
        expect(plan.sections.map((s) => s.kind)).toEqual(['block', 'row']);
        expect(plan.sections[1].columns[0].lines).toEqual([[{ id: 'tall', x: 0, width: cardSteps(2288).twoThirds }]]);
    });
});

describe('the medium and small zone', () => {
    it('uses three third-wide columns for three or more medium cards that fit a third, after the small cards in rows of four', () => {
        const cards = [{ id: 'm1', ask: 500, height: 200 }, { id: 'm2', ask: 500, height: 300 }, { id: 'm3', ask: 400, height: 100 }, { id: 'm4', ask: 500, height: 150 },
            small('a', { ask: 330 }), small('b'), small('c'), small('d'), small('e'), small('f')];
        // Six small cards of a 330 px ask do not fit one row of 2,000 px, so they go in rows of four.
        const { plan, at } = layout(cards, 2000);
        const third = (2000 - 2 * g) / 3;
        expect(plan.sections.map((s) => s.kind)).toEqual(['row', 'row', 'columns']);
        expect(at('e').y).toBe(92 + g);
        const top = 2 * (92 + g);
        // Tallest first, each under the shortest column, ties to the left: m2, m1, m4, then m3 under m4 (150 < 200 < 300).
        expect([at('m2').x, at('m1').x, at('m4').x]).toEqual([0, third + g, 2 * (third + g)]);
        expect(at('m2').y).toBe(top);
        expect(at('m3').x).toBe(2 * (third + g));
        // The third column (150 + 100 + gap) ends 34 px short of the first and takes it, 48 : 48.
        expect(at('m3').y).toBe(top + 150 + 17 + g);
        for (const id of ['m1', 'm2', 'm3', 'm4']) near(at(id).width, third);
    });

    it('puts small cards that fit only a half two across, then the medium cards', () => {
        const cards = [small('a', { ask: 320 }), small('b'), { id: 'm1', ask: 380, height: 120 }, small('c')];
        const C = 800; // quarter 188, half 392
        const { plan, at } = layout(cards, C);
        expect(plan.sections.every((s) => s.kind === 'row')).toBe(true);
        expect(plan.sections.map((s) => s.columns[0].lines[0].map((p) => p.id))).toEqual([['a', 'b'], ['c', 'm1']]);
        expect(at('m1').width).toBe(392);
        expect(at('m1').x).toBe(392 + g);
    });

    it('with no small cards, sends each medium card under the shorter column', () => {
        const cards = [{ id: 'm1', ask: 500, height: 100 }, { id: 'm2', ask: 500, height: 300 }, { id: 'm3', ask: 600, height: 150 }];
        const { at } = layout(cards, 1400);
        expect([at('m2').x, at('m2').y]).toEqual([0, 0]);
        expect([at('m3').x, at('m3').y]).toEqual([692 + g, 0]);
        // The right column (150 + 100 + gap) ends 34 px short of 300 and shares it 48 : 48.
        expect([at('m1').x, at('m1').y]).toEqual([692 + g, 150 + 17 + g]);
    });

    it('with no medium cards, puts small cards in rows of four', () => {
        const cards = ['a', 'b', 'c', 'd', 'e'].map((id) => small(id));
        const { plan, at } = layout(cards, 1300);
        expect(plan.sections.map((s) => [s.zone, s.columns[0].lines[0].length])).toEqual([['leftover', 4], ['leftover', 1]]);
        expect(at('e').y).toBe(108);
        expect(at('d').x).toBe(3 * (313 + g));
    });

    it('puts more than four small cards in one row, in equal shares, where they all fit it at the widest ask', () => {
        const seven = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map((id) => small(id, { ask: 200 }));
        const withLists = [...seven, { id: 'm1', ask: 560, height: 400 }, { id: 'm2', ask: 560, height: 300 }];
        for (const C of [1648, 2288]) {
            const { plan, at } = layout(withLists, C);
            expect(plan.sections[0].columns[0].lines[0].map((p) => p.id)).toEqual(['a', 'b', 'c', 'd', 'e', 'f', 'g']);
            near(at('g').width, (C - 6 * g) / 7);
            near(at('g').x + at('g').width, C);
            expect(at('m1').y).toBe(92 + g);
        }
        // Seven do not fit 1,296 at 200 each: the medium and small zone as before, the small cards beside the medium cards.
        expect(layout(withLists, 1296).plan.sections.map((s) => s.kind)).toEqual(['columns']);
        // Four or fewer keep their quarter.
        expect(layout(seven.slice(0, 4), 2288).at('a').width).toBe(cardSteps(2288).quarter);
    });

    it('gives a single card its place, centered, and an empty page nothing', () => {
        expect(layout([small('a')], 1380).at('a')).toEqual({ id: 'a', kind: 'small', zone: 'leftover', x: 523, y: 0, width: 333 });
        expect(layout([{ id: 'm', ask: 600, height: 10 }], 1380).at('m').width).toBe(682);
        expect(layout([{ id: 'w', ask: 900, height: 10 }], 1380).at('w').width).toBe(1380);
        const none = layout([], 1380).placement;
        expect(none.height).toBe(0);
        expect(none.cards).toEqual([]);
    });
});

describe('below the phone width', () => {
    it('makes every card full width, one column, in zone order', () => {
        const C = NARROW_SCREEN_BELOW_PX - 1;
        const { placement, plan } = layout(SAMPLE, C);
        expect(plan.narrow).toBe(true);
        expect(placement.cards.every((c) => c.width === C && c.x === 0)).toBe(true);
        expect(placement.order).toEqual(['certs', 'exp', 'pend', 'crl', 'ocsp', 'bak', 'sign', 'sched', 'db', 'attn', 'cas', 'act', 'months']);
        expect(placement.order).toEqual(cardFlowOrder(SAMPLE).map((c) => c.id));
        expect(layout(SAMPLE, NARROW_SCREEN_BELOW_PX).plan.narrow).toBe(false);
    });
});

describe('table floors', () => {
    const smallestFromHalf = (ask: number, C: number) => {
        const s = cardSteps(C);
        return [s.half, s.twoThirds, s.threeQuarters, C].find((w) => Math.min(ask, C) <= w + 1e-6)!;
    };

    it('gives a table alone on a page the smallest of half, two thirds, three quarters and full that holds it', () => {
        for (const C of [768, 1000, 1380, 1572, 1732, 2372, 2600]) {
            for (const ask of [120, 250, 330, 400, 600, 700, 760, 900, 1267, 1800, 2600]) {
                const cards = [{ id: 't', ask, table: true, height: 300 }];
                const { at } = layout(cards, C);
                expect(at('t').x).toBe(Math.floor((C - smallestFromHalf(ask, C)) / 2));
                near(at('t').width, smallestFromHalf(ask, C));
                expect(at('t').kind).toBe(cardKind(ask));
                // With static cards around it the page is still a page of tables.
                const { at: at2 } = layout([{ id: 's', ask: 200, static: 'top', height: 50 }, ...cards, { id: 'b', ask: 900, static: 'bottom', height: 50 }], C);
                near(at2('t').width, smallestFromHalf(ask, C));
            }
        }
        // Spot checks: 700 at 1000 is three quarters (746), 1267 at 2372 two thirds, 900 at 2400 half.
        near(layout([{ id: 't', ask: 700, table: true }], 1000).at('t').width, 746);
        near(layout([{ id: 't', ask: 1267, table: true }], 2372).at('t').width, 2372 - g - 2340 / 3);
        near(layout([{ id: 't', ask: 900, table: true }], 2400).at('t').width, 1192);
    });

    it('counts a page of one or two non-static cards as empty, whatever they are', () => {
        const t = (id: string, ask: number, extra: Partial<CardSpec> = {}): CardSpec => ({ id, ask, table: true, height: 200, ...extra });
        expect(planCardLayout([t('a', 300)], 1380).empty).toBe(true);
        expect(planCardLayout([t('a', 300), { id: 'm', ask: 500, height: 100 }], 1380).empty).toBe(true);
        expect(planCardLayout([{ id: 's', ask: 900, static: 'top' }, t('a', 300), t('b', 300), { id: 'z', ask: 900, static: 'bottom' }], 1380).empty).toBe(true);
        expect(planCardLayout([t('a', 300), t('b', 300), t('c', 300)], 1380).empty).toBe(false);
    });

    it('on an empty page puts two tables that fit a half side by side as halves, and stacks them otherwise', () => {
        for (const C of [800, 1380, 2372]) {
            const half = cardSteps(C).half;
            // Two small tables: a row of quarters, each raised to its half floor.
            const small2 = layout([{ id: 'a', ask: 200, table: true, height: 200 }, { id: 'b', ask: 150, table: true, height: 220 }], C);
            near(small2.at('a').width, half); near(small2.at('b').width, half);
            expect(small2.at('b').y).toBe(0);
            near(small2.at('b').x, half + g);
            // Two medium tables that fit a half: the two half columns.
            const mid2 = layout([{ id: 'a', ask: Math.min(700, Math.floor(half)), table: true, height: 200 }, { id: 'b', ask: 340, table: true, height: 220 }], C);
            near(mid2.at('a').width, half); near(mid2.at('b').width, half);
            expect(mid2.at('a').y).toBe(0); expect(mid2.at('b').y).toBe(0);
        }
        // One does not fit a half at 1380 (682): they stack, each at the smallest step from half that holds it.
        const stacked = layout([{ id: 'a', ask: 700, table: true, height: 200 }, { id: 'b', ask: 400, table: true, height: 100 }], 1380);
        expect(stacked.at('a').y).toBe(0);
        expect(stacked.at('b').y).toBe(200 + g);
        near(stacked.at('a').width, 1380 - g - 1348 / 3);
        near(stacked.at('b').width, 682);
    });

    it('on an empty page puts a lone small table after the medium card, in the shorter column, at that column\'s width', () => {
        const { at } = layout([{ id: 't', ask: 250, table: true, height: 150 }, { id: 'm', ask: 600, height: 300 }], 1380);
        expect(at('m').x).toBe(0);
        expect(at('t').x).toBe(698);
        near(at('t').width, 682);
        expect(at('t').kind).toBe('small');
    });

    it('on a busy page lets a table take a third or a quarter, and never widens it out of a row', () => {
        const cards = [{ id: 'a', ask: 300, table: true, height: 200 }, { id: 'b', ask: 280, table: true, height: 220 },
            { id: 'm1', ask: 400, table: true, height: 300 }, { id: 'm2', ask: 400, table: true, height: 250 }, { id: 'm3', ask: 400, table: true, height: 150 }];
        const { plan, at } = layout(cards, 2372);
        expect(plan.empty).toBe(false);
        // The small tables in a row of quarters, the medium tables in three third-wide columns.
        expect(plan.sections.map((s) => s.kind)).toEqual(['row', 'columns']);
        near(at('a').width, cardSteps(2372).quarter);
        for (const id of ['m1', 'm2', 'm3']) near(at(id).width, 2340 / 3);
    });

    it('never lets a floor block a side column: a table there takes the side column\'s width', () => {
        const busy = SAMPLE.map((c) => (c.id === 'exp' ? { ...c, table: true } : c));
        const { at, plan } = layout(busy, 1572);
        expect(plan.empty).toBe(false);
        expect(at('certs').width).toBe(1267);
        expect(at('exp').zone).toBe('wide');
        expect(at('exp').width).toBe(289);
        expect(at('exp').width).toBeLessThan(cardSteps(1572).quarter);
        expect(at('exp').kind).toBe('small');
    });

    it('makes a table full width below the phone width', () => {
        expect(layout([{ id: 't', ask: 300, table: true }], 500).at('t').width).toBe(500);
    });
});

describe('centering', () => {
    const table = (ask: number): CardSpec[] => [{ id: 't', ask, table: true, height: 300 }];

    it('takes the extent from the leftmost and rightmost edge any card reaches, and the full width with no cards', () => {
        expect(cardPlanExtent(planCardLayout(table(900), 2400))).toEqual({ left: 0, right: 1192 });
        expect(cardPlanExtent(planCardLayout(SAMPLE, 1380))).toEqual({ left: 0, right: 1380 });
        expect(cardPlanExtent(planCardLayout([], 1380))).toEqual({ left: 0, right: 1380 });
        // Two small cards in a row of quarters reach the end of the second quarter.
        expect(cardPlanExtent(planCardLayout([small('a'), small('b')], 1380))).toEqual({ left: 0, right: 2 * 333 + g });
    });

    it('moves every card right by half of what the extent leaves, in whole pixels', () => {
        // 1192 of 2400: 1208 px over, 604 each side.
        expect(cardCenterOffset(planCardLayout(table(900), 2400))).toBe(604);
        // A half of 2401 (1192.5) leaves 1208.5: 604 px, rounded down.
        expect(cardCenterOffset(planCardLayout(table(900), 2401))).toBe(604);
        // Two thirds of 2372 (1576) leave 796: 398 each side.
        const p = planCardLayout(table(1267), 2372);
        expect(cardCenterOffset(p)).toBe(398);
        const placed = placeCardLayout(p, { t: 300 });
        expect(placed.offset).toBe(398);
        expect(placed.cards[0].x).toBe(398);
        near(placed.extent.left, 398);
        near(placed.extent.right, 398 + 1576);
        expect(placed.sections[0].columns[0].x).toBe(398);
        // Cards keep their places relative to one another: two small cards a quarter and a gap apart.
        const two = placeCardLayout(planCardLayout([small('a'), small('b')], 1380), { a: 92, b: 92 });
        expect(two.offset).toBe(Math.floor((1380 - (2 * 333 + g)) / 2));
        expect(two.cards[1].x - two.cards[0].x).toBe(333 + g);
    });

    it('does not move a page with a full-width card, a page of halves that fill it, or a page with no cards', () => {
        expect(placeCardLayout(planCardLayout(SAMPLE, 1380), heightsOf(SAMPLE)).offset).toBe(0);
        expect(cardCenterOffset(planCardLayout([{ id: 'w', ask: 900 }, ...table(400)], 2400))).toBe(0);
        expect(cardCenterOffset(planCardLayout([{ id: 's', ask: 0, static: 'top' }, ...table(400)], 2400))).toBe(0);
        expect(cardCenterOffset(planCardLayout([{ id: 'a', ask: 200, table: true }, { id: 'b', ask: 150, table: true }], 1380))).toBe(0);
        const none = placeCardLayout(planCardLayout([], 1380), {});
        expect(none.offset).toBe(0);
        expect(none.extent).toEqual({ left: 0, right: 1380 });
    });

    it('never moves the one-column phone plan', () => {
        const C = NARROW_SCREEN_BELOW_PX - 1;
        const p = planCardLayout(table(300), C);
        expect(p.narrow).toBe(true);
        expect(cardCenterOffset(p)).toBe(0);
        expect(placeCardLayout(p, { t: 300 }).cards[0].x).toBe(0);
        expect(cardHeaderStyle(placeCardLayout(p, { t: 300 }))).toBeUndefined();
        // Planned as not narrow at the same width, a lone table is centered.
        expect(cardCenterOffset(planCardLayout(table(300), C, { narrow: false }))).toBeGreaterThan(0);
    });

    it('depends on the plan alone: other heights do not move the block', () => {
        const p = planCardLayout([...table(700), { id: 'm', ask: 500, height: 100 }], 2400);
        const a = placeCardLayout(p, { t: 300, m: 100 });
        const b = placeCardLayout(p, { t: 40, m: 900 });
        expect(a.offset).toBe(b.offset);
        expect(a.extent).toEqual(b.extent);
        expect(a.cards.map((c) => c.x)).toEqual(b.cards.map((c) => c.x));
    });

    it('gives the header the cards\' left edge and the extent\'s width, and nothing before a placement', () => {
        const placed = placeCardLayout(planCardLayout(table(900), 2400), { t: 300 });
        expect(cardHeaderStyle(placed)).toEqual({ marginLeft: 604, width: 1192 });
        expect(cardHeaderStyle(placeCardLayout(planCardLayout(SAMPLE, 1380), heightsOf(SAMPLE)))).toEqual({ marginLeft: 0, width: 1380 });
        expect(cardHeaderStyle(null)).toBeUndefined();
    });

    it('lays out a one-table list page as a single table card', () => {
        expect(tablePageCards(950)).toEqual([{ id: 'table', ask: 950, table: true }]);
        expect(tablePageCards(950, 'roles')[0].id).toBe('roles');
    });

    it('tells placements with another offset apart', () => {
        const p = planCardLayout(table(900), 2400);
        const a = placeCardLayout(p, { t: 300 });
        expect(samePlacement(a, { ...a, offset: a.offset + 1 })).toBe(false);
        expect(samePlacement(a, { ...a, extent: { left: a.extent.left, right: a.extent.right + 2 } })).toBe(false);
    });
});

/** A small deterministic generator (mulberry32). */
function rng(seed: number) {
    let a = seed >>> 0;
    return () => {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randomCards(r: () => number, sameMediumHeight: boolean): CardSpec[] {
    const n = Math.floor(r() * 15);
    const int = (lo: number, hi: number) => lo + Math.floor(r() * (hi - lo + 1));
    const medH = int(60, 400);
    return Array.from({ length: n }, (_, i): CardSpec => {
        const k = r();
        const ask = k < 0.45 ? int(100, 330) : k < 0.8 ? int(331, 760) : int(761, 2400);
        const s = r();
        return {
            id: `c${i}`, ask,
            static: s < 0.06 ? 'top' : s < 0.12 ? 'bottom' : undefined,
            table: r() < 0.15 ? true : undefined,
            height: cardKind(ask) === 'medium' && sameMediumHeight ? medH : ask <= 330 && r() < 0.6 ? 92 : int(40, 520),
        };
    });
}

function checkInvariants(cards: CardSpec[], C: number) {
    const plan = planCardLayout(cards, C);
    const heights = heightsOf(cards);
    const p = placeCardLayout(plan, heights);
    const eps = 1e-6;
    expect(p.cards.map((c) => c.id).sort()).toEqual(cards.map((c) => c.id).sort());
    expect(placeCardLayout(planCardLayout(cards, C), heights)).toEqual(p);

    const S = cardSteps(C);
    const empty = cards.filter((c) => !c.static).length <= 2;
    expect(plan.empty).toBe(empty);
    const box = (c: PlacedCard) => ({ x0: c.x, x1: c.x + c.width, y0: c.y, y1: c.y + (c.height ?? heights[c.id]) });
    for (const c of p.cards) {
        const spec = cards.find((s) => s.id === c.id)!;
        const b = box(c);
        expect(c.kind).toBe(cardKind(spec.ask));
        expect(b.x0).toBeGreaterThanOrEqual(-eps);
        expect(b.x1).toBeLessThanOrEqual(C + eps);
        expect(b.y0).toBeGreaterThanOrEqual(-eps);
        expect(b.y1).toBeLessThanOrEqual(p.height + eps);
        expect(c.width).toBeGreaterThanOrEqual(Math.min(spec.ask, C) - eps);
        // A table alone on its line on an empty page is at least half wide.
        const alone = p.sections.some((sec) => sec.columns.some((col) => col.lines.some((l) => l.ids.length === 1 && l.ids[0] === c.id && col.width >= C - eps)));
        if (spec.table && !spec.static && !plan.narrow && empty && alone) expect(c.width).toBeGreaterThanOrEqual(Math.min(S.half, C) - eps);
        if (c.height !== undefined) expect(c.height).toBeGreaterThan(heights[c.id]);
    }
    for (let i = 0; i < p.cards.length; i++) {
        for (let j = i + 1; j < p.cards.length; j++) {
            const a = box(p.cards[i]), b = box(p.cards[j]);
            const overlap = a.x0 < b.x1 - eps && b.x0 < a.x1 - eps && a.y0 < b.y1 - eps && b.y0 < a.y1 - eps;
            expect(overlap, `${p.cards[i].id} and ${p.cards[j].id} overlap at ${C}`).toBe(false);
        }
    }
    // Sections follow one another one gap apart; the lines of a column too, each line as tall as its tallest card.
    let top = 0;
    for (const s of p.sections) {
        expect(s.top).toBeCloseTo(top, 6);
        for (const col of s.columns) {
            let y = s.top;
            for (const line of col.lines) {
                expect(line.y).toBeCloseTo(y, 6);
                for (const id of line.ids) {
                    const c = p.cards.find((k) => k.id === id)!;
                    expect(c.y).toBeCloseTo(line.y, 6);
                    expect(c.height ?? heights[id]).toBeLessThanOrEqual(line.height + eps);
                }
                expect(line.height).toBeCloseTo(Math.max(0, ...line.ids.map((id) => p.cards.find((k) => k.id === id)!.height ?? heights[id])), 6);
                y = line.y + line.height + g;
            }
            expect(y - g).toBeLessThanOrEqual(s.bottom + eps);
        }
        top = s.bottom + g;
    }
    expect(p.height).toBeCloseTo(Math.max(0, top - g), 6);
    // Small cards read in listed order.
    const smalls = cards.filter((c) => !c.static && cardKind(c.ask) === 'small').map((c) => c.id);
    expect(p.order.filter((id) => smalls.includes(id))).toEqual(smalls);
    return plan;
}

describe('a sweep over random pages', () => {
    it('never overlaps, stays inside, gives every card its ask, stacks one gap apart and repeats itself', () => {
        const r = rng(20261219);
        for (let k = 0; k < 600; k++) {
            const cards = randomCards(r, false);
            const C = 320 + Math.floor(r() * 2281);
            checkInvariants(cards, C);
            checkInvariants(cards, NARROW_SCREEN_BELOW_PX + Math.floor(r() * 3));
        }
    });

    it('keeps medium cards of one height in listed order, beside the wide cards and in their own zone', () => {
        const r = rng(7);
        for (let k = 0; k < 300; k++) {
            const cards = randomCards(r, true);
            const plan = checkInvariants(cards, 320 + Math.floor(r() * 2281));
            const mids = cards.filter((c) => !c.static && cardKind(c.ask) === 'medium').map((c) => c.id);
            for (const zone of ['wide', 'mixed'] as const) {
                const placed = plan.cards.filter((c) => c.kind === 'medium' && c.zone === zone).map((c) => c.id);
                expect(placed).toEqual(mids.filter((id) => placed.includes(id)));
            }
        }
    });
});

describe('settling with heights that depend on width', () => {
    /** Text that wraps: a card's height grows as its width shrinks. */
    const wrapping = (cards: CardSpec[], seed: number) => {
        const r = rng(seed);
        const text = new Map(cards.map((c) => [c.id, 200 + Math.floor(r() * 4000)]));
        return (plan: CardPlan): CardHeights =>
            Object.fromEntries(plan.cards.map((c) => [c.id, 48 + 20 * Math.ceil(text.get(c.id)! / Math.max(40, (c.width - 32) / 7))]));
    };

    it('stops within the plan limit, places the kept plan with its own heights, and keeps it when settled again', () => {
        const r = rng(99);
        const reasons = { stable: 0, returned: 0, limit: 0 };
        for (let k = 0; k < 400; k++) {
            const cards = randomCards(r, false).map((c) => ({ ...c, height: undefined }));
            const C = 800 + Math.floor(r() * 1800);
            let calls = 0;
            const base = wrapping(cards, k);
            const measure = (plan: CardPlan) => { calls++; return base(plan); };
            const s = settleCardLayout(cards, C, measure);
            reasons[s.reason]++;
            expect(s.plans).toBeLessThanOrEqual(MAX_CARD_PLANS);
            expect(calls).toBe(s.plans);
            expect(s.heights).toEqual(base(s.plan));
            expect(s.placement).toEqual(placeCardLayout(s.plan, base(s.plan)));
            if (s.reason !== 'limit') {
                const again = settleCardLayout(cards.map((c) => ({ ...c, height: s.heights[c.id] })), C, base, { previous: s.plan });
                expect(again.plan.signature).toBe(s.plan.signature);
                expect(samePlacement(again.placement, s.placement)).toBe(true);
            }
        }
        expect(reasons.stable).toBeGreaterThan(300);
    });

    it('keeps the plan it came back to when two plans call for each other, and the screen does not flip', () => {
        const cards: CardSpec[] = [{ id: 'm1', ask: 500, height: 300 }, { id: 'm2', ask: 500, height: 100 }, small('a'), small('b')];
        // Whichever medium card a plan puts first measures shorter than the other.
        const measure = (plan: CardPlan): CardHeights => {
            const first = plan.cards.find((c) => c.kind === 'medium')!.id;
            return { a: 92, b: 92, m1: first === 'm1' ? 100 : 300, m2: first === 'm1' ? 300 : 100 };
        };
        const s = settleCardLayout(cards, 1380, measure);
        expect(s.reason).toBe('returned');
        expect(s.plans).toBe(2);
        expect(s.plan.cards.find((c) => c.kind === 'medium')!.id).toBe('m1');
        let previous = s.plan;
        for (let i = 0; i < 5; i++) {
            const again = settleCardLayout(cards.map((c) => ({ ...c, height: undefined })), 1380, measure, { previous });
            expect(again.plan.signature).toBe(s.plan.signature);
            previous = again.plan;
        }
        const capped = settleCardLayout(cards, 1380, measure, { maxPlans: 1 });
        expect(capped.reason).toBe('limit');
        expect(capped.plan.signature).toBe(s.plan.signature);
        expect(capped.heights).toEqual(measure(s.plan));
    });

    it('starts afresh when the cards or the width change', () => {
        const plan = planCardLayout(SAMPLE, 1380);
        const s = settleCardLayout(SAMPLE, 1732, () => heightsOf(SAMPLE), { previous: plan });
        expect(s.plan.width).toBe(1732);
        expect(s.reason).toBe('stable');
        expect(s.plans).toBe(1);
    });
});

describe('one block for several card sets (tabs, view and edit)', () => {
    const half = [{ id: 'm', ask: 600, height: 100 }];
    const twoThirds = [{ id: 't', ask: 1300, table: true, height: 100 }];

    it('is as wide as the widest set\'s extent and centered as one plan would be', () => {
        const C = 2288, S = cardSteps(C);
        const block = cardBlock([half, twoThirds], C, { narrow: false });
        near(block.extent.right - block.extent.left, S.twoThirds);
        expect(block.offset).toBe(Math.floor((C - S.twoThirds) / 2));
        // The narrower set starts at the block's left edge, not centered inside it; the header takes the block's place.
        const placed = placeCardLayout(planCardLayout(half, C, { narrow: false }), { m: 100 }, block);
        expect(placed.cards[0].x).toBe(block.offset);
        expect(placed.extent).toEqual(block.extent);
        expect(placed.offset).toBe(block.offset);
        expect(cardHeaderStyle(placed)).toEqual({ marginLeft: block.extent.left, width: block.extent.right - block.extent.left });
    });

    it('leaves out sets with no cards, is the full width with none, and moves nothing below the phone width', () => {
        expect(cardBlock([[], half], 2288, { narrow: false })).toEqual(cardBlock([half], 2288, { narrow: false }));
        expect(cardBlock([[], []], 2288, { narrow: false })).toEqual({ offset: 0, extent: { left: 0, right: 2288 } });
        expect(cardBlock([half, twoThirds], 500)).toEqual({ offset: 0, extent: { left: 0, right: 500 } });
        // A set with no cards placed in a block gives its header the block's place.
        const none = placeCardLayout(planCardLayout([], 2288, { narrow: false }), {}, cardBlock([half], 2288, { narrow: false }));
        expect(none.extent).toEqual(cardBlock([half], 2288, { narrow: false }).extent);
    });

    it('widens to a plan that reaches past it, so no card leaves the header\'s span', () => {
        const C = 2288;
        const narrowBlock = cardBlock([half], C, { narrow: false });
        const placed = placeCardLayout(planCardLayout(twoThirds, C, { narrow: false }), { t: 100 }, narrowBlock);
        expect(placed).toEqual(placeCardLayout(planCardLayout(twoThirds, C, { narrow: false }), { t: 100 }));
    });

    it('is settled into, and CardLayout takes it from its blockSets', () => {
        const block = cardBlock([half, twoThirds], 2288, { narrow: false });
        const settled = settleCardLayout(half, 2288, () => ({ m: 100 }), { narrow: false, block });
        expect(settled.placement.offset).toBe(block.offset);
        const layout = readFileSync(fileURLToPath(new URL('../../../../shared/common/src/components/CardLayout.tsx', import.meta.url)), 'utf8');
        expect(layout).toContain('const block = sets ? cardBlock(sets, C, { narrow: false, mediumOrder }) : null;');
    });
});

describe('the CardLayout component', () => {
    const source = readFileSync(fileURLToPath(new URL('../../../../shared/common/src/components/CardLayout.tsx', import.meta.url)), 'utf8');

    it('labels each wrapper with its kind and zone', () => {
        expect(cardDataAttributes({ kind: 'small', zone: 'wide' })).toEqual({ 'data-card-kind': 'small', 'data-card-zone': 'wide' });
        expect(source).toContain('{...cardDataAttributes(c)}');
    });

    it('flows in zone order before it is measured', () => {
        const order = cardFlowOrder([{ id: 'b', ask: 100, static: 'bottom' }, { id: 'm', ask: 500 }, { id: 's', ask: 100 }, { id: 'w', ask: 900 }, { id: 't', ask: 900, static: 'top' }]);
        expect(order).toEqual([
            { id: 't', kind: 'wide', zone: 'top' }, { id: 'w', kind: 'wide', zone: 'wide' }, { id: 's', kind: 'small', zone: 'mixed' },
            { id: 'm', kind: 'medium', zone: 'mixed' }, { id: 'b', kind: 'small', zone: 'bottom' },
        ]);
        expect(source).toContain(': cardFlowOrder(specs)');
    });

    it('renders the header above the cards, outside the extent, with the placement\'s left edge and width', () => {
        expect(source).toContain('header?: React.ReactNode;');
        expect(source).toContain('style={cardHeaderStyle(placed)}>{header}</div>');
        expect(source.indexOf('{header}</div>')).toBeLessThan(source.indexOf('<div ref={container}'));
    });

    it('renders the cards in reading order, keyed by id, and places them with min-height only where stretched', () => {
        const { placement } = layout(SAMPLE, 1380);
        expect(cardBoxStyle(placement.cards[0])).toEqual({ position: 'absolute', left: 0, top: 0, width: 1380 });
        expect(cardBoxStyle(placement.cards.find((c) => c.id === 'act')!).minHeight).toBeCloseTo(338 + 28 * 101.4 / 158.4, 6);
        expect(source).toContain('placed.cards.map(');
        expect(source).toContain('key={c.id}');
    });

    it('settles in a layout effect, with one observer for the container and one for the cards, and no animation', () => {
        expect(source).toContain('useLayoutEffect(() => { settle(); }, [settle]);');
        expect(source.split('new ResizeObserver(').length - 1).toBe(2);
        expect(source).not.toMatch(/transition\w*\s*:|animation\w*\s*:|\banimate-|\btransition-/);
    });

    it('tells a changed placement from the same one', () => {
        const a = layout(SAMPLE, 1380).placement;
        expect(samePlacement(a, layout(SAMPLE, 1380).placement)).toBe(true);
        expect(samePlacement(a, layout(SAMPLE, 1381).placement)).toBe(false);
        expect(samePlacement(null, null)).toBe(true);
        expect(samePlacement(a, null)).toBe(false);
    });
});

describe('medium cards in listed order', () => {
    const cards = [
        { id: 'email', ask: 600, height: 200 },
        { id: 'webhooks', ask: 600, height: 420 },
    ];
    const leftOf = (plan: ReturnType<typeof planCardLayout>) => {
        const placed = placeCardLayout(plan, { email: 200, webhooks: 420 }).cards;
        return [...placed].sort((a, b) => a.x - b.x)[0].id;
    };

    it('puts the tallest first by default, so the taller card leads', () => {
        expect(leftOf(planCardLayout(cards, 1648))).toBe('webhooks');
    });

    it('keeps the page order when asked, whichever card is taller', () => {
        expect(leftOf(planCardLayout(cards, 1648, { mediumOrder: 'listed' }))).toBe('email');
        const grown = cards.map((c) => (c.id === 'email' ? { ...c, height: 900 } : c));
        expect(planCardLayout(grown, 1648, { mediumOrder: 'listed' }).signature)
            .toBe(planCardLayout(cards, 1648, { mediumOrder: 'listed' }).signature);
    });

    it('does not reuse a plan made in the other order', () => {
        expect(planCardLayout(cards, 1648, { mediumOrder: 'listed' }).inputs).not.toBe(planCardLayout(cards, 1648).inputs);
    });
});

describe('cards that do not stretch (noStretch)', () => {
    const listed = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false, mediumOrder: 'listed' });
    const place = (cards: readonly CardSpec[], C: number) => placeCardLayout(listed(cards, C), heightsOf(cards));
    const box = (p: CardPlacement, id: string) => p.cards.find((c) => c.id === id)!;
    // At 1296 px: a in the left column, b over c in the right one, which ends 34 px short.
    const columns: CardSpec[] = [{ id: 'a', ask: 600, height: 300 }, { id: 'b', ask: 600, height: 150 }, { id: 'c', ask: 600, height: 100 }];
    const none = (cards: readonly CardSpec[]) => cards.map((c) => ({ ...c, noStretch: true }));

    it('squares off a short column by stretching its cards when no card says otherwise', () => {
        const p = place(columns, 1296);
        expect(p.sections.map((s) => s.kind)).toEqual(['columns']);
        near(box(p, 'b').height!, 167);
        near(box(p, 'c').y, 183);
        near(box(p, 'c').height!, 117);
    });

    it('keeps every card as tall as its content and stacks the column tight, the room left under its last card', () => {
        const p = place(none(columns), 1296);
        expect(p.cards.every((c) => c.height === undefined)).toBe(true);
        near(box(p, 'b').y, 0);
        near(box(p, 'c').y, 150 + g);
        expect(p.height).toBe(place(columns, 1296).height);
    });

    it('gives a short column\'s room to the lines that may stretch, never to a line of only noStretch cards', () => {
        const p = place(columns.map((c) => (c.id === 'b' ? { ...c, noStretch: true } : c)), 1296);
        expect(box(p, 'b').height).toBeUndefined();
        near(box(p, 'c').y, 150 + g);
        near(box(p, 'c').height!, 134);
    });

    it('leaves a block\'s side column short instead of stretching its noStretch cards, and still squares the others', () => {
        const block: CardSpec[] = [{ id: 'w', ask: 900, height: 300 }, { id: 'm1', ask: 400, height: 130 }, { id: 'm2', ask: 400, height: 130 }];
        const plain = place(block, 1380);
        expect(plain.sections.map((s) => s.kind)).toEqual(['block']);
        near(box(plain, 'm1').height!, 142);
        near(box(plain, 'm2').height!, 142);
        const one = place(block.map((c) => (c.id === 'm1' ? { ...c, noStretch: true } : c)), 1380);
        expect(box(one, 'm1').height).toBeUndefined();
        near(box(one, 'm2').y, 130 + g);
        near(box(one, 'm2').height!, 154);
        const both = place(block.map((c) => (c.id === 'w' ? c : { ...c, noStretch: true })), 1380);
        expect(both.cards.every((c) => c.height === undefined)).toBe(true);
    });

    it('keeps its own height beside a taller card on the same line', () => {
        const row: CardSpec[] = [small('s1', { height: 92 }), small('s2', { height: 80 }), small('s3'), small('s4')];
        near(box(place(row, 1380), 's2').height!, 92);
        expect(box(place(row.map((c) => (c.id === 's2' ? { ...c, noStretch: true } : c)), 1380), 's2').height).toBeUndefined();
    });

    it('changes the placement only: the plan is the same, but a plan made without it is not reused', () => {
        for (const C of [752, 1296, 1648, 2288]) {
            expect(listed(none(columns), C).signature).toBe(listed(columns, C).signature);
            expect(listed(none(columns), C).inputs).not.toBe(listed(columns, C).inputs);
        }
        expect(listed(none(columns), 1296).cards.every((c) => c.noStretch)).toBe(true);
        expect(listed(columns, 1296).cards.some((c) => 'noStretch' in c)).toBe(false);
    });

    it('is passed through by CardLayout, in the inputs it settles on', () => {
        const source = readFileSync(fileURLToPath(new URL('../../../../shared/common/src/components/CardLayout.tsx', import.meta.url)), 'utf8');
        expect(source).toContain('noStretch?: boolean;');
        expect(source).toContain("!!c.lead, !!c.trailing, !!c.noStretch, c.orderHeight ?? null]));");
        expect(source).toContain('table, lead, trailing, noStretch, orderHeight: orderHeight ?? undefined }))');
    });
});

describe('card layout: a card ordered by the height it reserves', () => {
    it('keeps two medium cards in place when the shorter one is measured taller', () => {
        const cards = (attention: number) => [
            { id: 'attention', ask: 560, height: attention, orderHeight: 308 },
            { id: 'activity', ask: 560, height: 399, orderHeight: 399 },
        ];
        const order = (attention: number) => planCardLayout(cards(attention), 1400).cards.map((c) => c.id);
        expect(order(308)).toEqual(order(450));
        // Without it, the measured height decides, and the two change places.
        const measured = (attention: number) => planCardLayout(cards(attention).map(({ orderHeight: _, ...c }) => c), 1400).cards.map((c) => c.id);
        expect(measured(308)).not.toEqual(measured(450));
    });
});
