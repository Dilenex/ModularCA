import { describe, expect, it } from 'vitest';
import { FALLBACK_FACTS, cardLayout, sortFromOptionValue, sortOptionValue, type CardColumn } from '@shared/tableCard';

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
