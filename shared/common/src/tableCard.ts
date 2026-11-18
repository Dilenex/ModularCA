/**
 * Which of a table's columns make a row's card on a narrow screen.
 *
 * Below the narrow-screen width (narrowScreen.ts) DataTable shows each row as a card: a title, a
 * status beside it, and one or two facts underneath, with the row's other columns behind an
 * "All fields" button. A table says which columns those are by marking them where it defines
 * them, with `card` on the column. A table that marks nothing gets the fallback below, which is
 * right surprisingly often because the console's tables lead with what a row is.
 *
 * Kept apart from the component, and free of React, so the test project can check the choice.
 */

/** A column's part in the card: the heading, the badge beside it, or a labelled line underneath. */
export type CardRole = 'title' | 'status' | 'fact';

/** As much of a DataTable column as the card layout reads. */
export interface CardColumn {
    key: string;
    card?: CardRole;
}

/** The columns of a card, in the order they are shown. `rest` is what "All fields" lists. */
export interface CardLayout<C> {
    title: C | undefined;
    status: C | undefined;
    facts: C[];
    rest: C[];
}

/** How many columns after the title a table that marked nothing shows as facts. */
export const FALLBACK_FACTS = 2;

/**
 * The card for a set of columns.
 *
 * Marked: the first column marked `title` (or, with none, the first unmarked column), the first
 * marked `status`, and every column marked `fact`, in column order.
 *
 * Unmarked: the status is the column keyed `status` when there is one, the title is the first
 * other column, and the facts are the two after it.
 *
 * `hidden` is the reader's own column choice (the Columns menu). It never removes a field from
 * the card itself, which the table chose; it does keep a hidden column out of "All fields".
 */
export function cardLayout<C extends CardColumn>(columns: readonly C[], hidden: readonly string[] = []): CardLayout<C> {
    let title: C | undefined;
    let status: C | undefined;
    let facts: C[];

    if (columns.some((c) => c.card)) {
        title = columns.find((c) => c.card === 'title') ?? columns.find((c) => !c.card);
        status = columns.find((c) => c.card === 'status');
        facts = columns.filter((c) => c.card === 'fact');
    } else {
        status = columns.find((c) => c.key === 'status');
        title = columns.find((c) => c !== status);
        facts = columns.filter((c) => c !== status && c !== title).slice(0, FALLBACK_FACTS);
    }

    // A table of one column, or of a status alone: that column is the title, and there is no badge.
    if (!title) { title = status ?? columns[0]; status = undefined; }

    const shown = new Set<C | undefined>([title, status, ...facts]);
    const rest = columns.filter((c) => !shown.has(c) && !hidden.includes(c.key));
    return { title, status, facts, rest };
}

/** The value of the narrow screen's sort picker for a sort, and back. An empty value is "as listed". */
export function sortOptionValue(sort: { key: string; dir: 'asc' | 'desc' } | null): string {
    return sort ? `${sort.dir}:${sort.key}` : '';
}

/** Reads a sort picker value. Anything that is not one of its options is "as listed". */
export function sortFromOptionValue(value: string): { key: string; dir: 'asc' | 'desc' } | null {
    const at = value.indexOf(':');
    const dir = value.slice(0, at);
    if (at < 1 || (dir !== 'asc' && dir !== 'desc') || at === value.length - 1) return null;
    return { key: value.slice(at + 1), dir };
}
