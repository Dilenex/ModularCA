import { describe, expect, it } from 'vitest';
import {
    CARD_CONTROL_SELECTOR, CARD_PANEL_ATTRIBUTE, CARD_PANEL_SELECTOR, FALLBACK_FACTS,
    cardLayout, cardTapOpens, sortFromOptionValue, sortOptionValue, type CardColumn,
} from '@shared/tableCard';

const keys = (columns: readonly (CardColumn | undefined)[]) => columns.map((c) => c?.key);

/**
 * On a narrow screen a table row is a card: a title, a status and one or two facts, with the
 * rest of the row behind "All fields". A table marks the columns; one that marks none still
 * gets a sensible card.
 */
describe('the card a table row becomes on a narrow screen', () => {
    const marked: CardColumn[] = [
        { key: 'status', card: 'status' },
        { key: 'serial', card: 'fact' },
        { key: 'subject', card: 'title' },
        { key: 'keyAlg' },
        { key: 'notAfter', card: 'fact' },
    ];

    it('is made of the columns the table marked, facts in column order', () => {
        const card = cardLayout(marked);
        expect(card.title?.key).toBe('subject');
        expect(card.status?.key).toBe('status');
        expect(keys(card.facts)).toEqual(['serial', 'notAfter']);
        expect(keys(card.rest)).toEqual(['keyAlg']);
    });

    it('shows every column exactly once, on the card or behind "All fields"', () => {
        const card = cardLayout(marked);
        const all = [card.title, card.status, ...card.facts, ...card.rest];
        expect(keys(all).sort()).toEqual(keys(marked).sort());
    });

    it('keeps a marked field on the card when the reader hid that column, and hides the rest of what they hid', () => {
        const card = cardLayout(marked, ['notAfter', 'keyAlg']);
        expect(keys(card.facts)).toEqual(['serial', 'notAfter']);
        expect(card.rest).toEqual([]);
    });

    it('takes the first unmarked column as the title when a table marked facts but no title', () => {
        const card = cardLayout([{ key: 'a', card: 'fact' }, { key: 'b' }, { key: 'c' }]);
        expect(card.title?.key).toBe('b');
        expect(keys(card.facts)).toEqual(['a']);
        expect(keys(card.rest)).toEqual(['c']);
    });

    it('falls back to the first columns for a table that marked nothing', () => {
        const card = cardLayout([{ key: 'name' }, { key: 'kind' }, { key: 'owner' }, { key: 'created' }]);
        expect(card.title?.key).toBe('name');
        expect(card.status).toBeUndefined();
        expect(keys(card.facts)).toEqual(['kind', 'owner']);
        expect(card.facts).toHaveLength(FALLBACK_FACTS);
        expect(keys(card.rest)).toEqual(['created']);
    });

    it('in the fallback, a column keyed "status" is the badge wherever it stands, and never the title', () => {
        const card = cardLayout([{ key: 'status' }, { key: 'username' }, { key: 'email' }, { key: 'lastLogin' }, { key: 'groups' }]);
        expect(card.status?.key).toBe('status');
        expect(card.title?.key).toBe('username');
        expect(keys(card.facts)).toEqual(['email', 'lastLogin']);
        expect(keys(card.rest)).toEqual(['groups']);
    });

    it('copes with a table of one column, and with none', () => {
        expect(cardLayout([{ key: 'status' }])).toEqual({ title: { key: 'status' }, status: undefined, facts: [], rest: [] });
        expect(cardLayout([])).toEqual({ title: undefined, status: undefined, facts: [], rest: [] });
    });
});

describe('the sort picker that stands in for the header row', () => {
    it('round-trips a sort through its option value', () => {
        for (const sort of [{ key: 'notAfter', dir: 'asc' as const }, { key: 'subject', dir: 'desc' as const }, { key: 'a:b', dir: 'asc' as const }]) {
            expect(sortFromOptionValue(sortOptionValue(sort))).toEqual(sort);
        }
    });

    it('reads the empty option, and anything it does not know, as "as listed"', () => {
        expect(sortOptionValue(null)).toBe('');
        expect(sortFromOptionValue('')).toBeNull();
        expect(sortFromOptionValue('subject')).toBeNull();
        expect(sortFromOptionValue('up:subject')).toBeNull();
        expect(sortFromOptionValue('asc:')).toBeNull();
    });
});

/**
 * A stand-in for the elements of a card, with the two DOM methods the decision reads. The test
 * project has no document, so the tree is built by hand: `closest` walks up from the element
 * itself, as the DOM's does, and understands the two selectors DataTable uses.
 */
class El {
    parent: El | null = null;

    constructor(readonly tag: string, readonly attributes: readonly string[] = []) {}

    add(child: El): El {
        child.parent = this;
        return child;
    }

    closest(selectors: string): El | null {
        const matches = (el: El) => selectors.split(',').some((s) => {
            const one = s.trim();
            return one.startsWith('[') ? el.attributes.includes(one.slice(1, -1)) : el.tag === one;
        });
        let el: El | null = this;
        while (el && !matches(el)) el = el.parent;
        return el;
    }

    contains(other: El | null): boolean {
        let el = other;
        while (el && el !== this) el = el.parent;
        return el === this;
    }
}

/** A card as DataTable renders it when its row is expanded: a header, then the panel inside the same `li`. */
function expandedCard() {
    const card = new El('li');
    const header = card.add(new El('div'));
    const title = header.add(new El('div'));
    const titleText = title.add(new El('span'));
    const fact = header.add(new El('dd'));
    const selectLabel = header.add(new El('label'));
    const select = selectLabel.add(new El('input'));
    const chevronButton = header.add(new El('button'));
    const chevron = chevronButton.add(new El('svg'));
    const panel = card.add(new El('div', [CARD_PANEL_ATTRIBUTE]));
    const panelValue = panel.add(new El('dl')).add(new El('dd'));
    const panelText = panelValue.add(new El('span'));
    const panelButton = panel.add(new El('button'));
    const panelLink = panel.add(new El('p')).add(new El('a'));
    return { card, header, title, titleText, fact, selectLabel, select, chevronButton, chevron, panel, panelValue, panelText, panelButton, panelLink };
}

describe('a tap on a card whose row is expanded', () => {
    it('reads the selectors the component marks its elements with', () => {
        expect(CARD_PANEL_SELECTOR).toBe(`[${CARD_PANEL_ATTRIBUTE}]`);
        expect(CARD_CONTROL_SELECTOR.split(',')).toEqual(['button', 'input', 'a', 'select', 'textarea', 'label']);
    });

    it('toggles the card from its header: the title, a fact, or the bare card', () => {
        const c = expandedCard();
        for (const target of [c.card, c.header, c.title, c.titleText, c.fact]) expect(cardTapOpens(target, c.card)).toBe(true);
    });

    it('does not toggle it from anywhere inside the expanded panel, text included', () => {
        const c = expandedCard();
        for (const target of [c.panel, c.panelValue, c.panelText, c.panelButton, c.panelLink]) {
            expect(cardTapOpens(target, c.card)).toBe(false);
        }
    });

    it('leaves a control in the header to itself, as before', () => {
        const c = expandedCard();
        for (const target of [c.selectLabel, c.select, c.chevronButton, c.chevron]) expect(cardTapOpens(target, c.card)).toBe(false);
    });

    it('does nothing for a tap with no target', () => {
        expect(cardTapOpens(null, expandedCard().card)).toBe(false);
    });

    it('still opens a card of a table shown inside another card\'s panel, and only that card', () => {
        const outer = expandedCard();
        const inner = expandedCard();
        outer.panel.add(new El('ul')).add(inner.card);

        // The tap bubbles to both cards. The inner card's header opens the inner card...
        expect(cardTapOpens(inner.titleText, inner.card)).toBe(true);
        // ...and is inside the outer card's panel, so the outer card stays as it is.
        expect(cardTapOpens(inner.titleText, outer.card)).toBe(false);
        // Inside the inner panel, neither moves.
        expect(cardTapOpens(inner.panelText, inner.card)).toBe(false);
        expect(cardTapOpens(inner.panelText, outer.card)).toBe(false);
    });
});
