/** The slice of a table column that quick-find reads: the same text the CSV export writes. */
export interface FindableColumn<Row> {
    exportValue?: (row: Row) => string | number | null | undefined;
}

/**
 * The rows in which every word typed appears in some column's text, ignoring case. Words may be
 * in different columns ("root staging"). Nothing typed returns the rows as given.
 */
export function findRows<Row>(rows: Row[], columns: FindableColumn<Row>[], typed: string): Row[] {
    const words = typed.toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length === 0) return rows;
    return rows.filter((row) => {
        const text = columns.map((c) => String(c.exportValue?.(row) ?? '')).join('\n').toLowerCase();
        return words.every((w) => text.includes(w));
    });
}

/**
 * The count in a table's header: "(3)" after a title, "(2 of 3)" while the find box narrows it,
 * and in words ("3 rows") for a table without a title, where a bare "(3)" says nothing.
 * `unfiltered` is how many rows the list holds before the page's own filters: when it differs
 * from the count, the count reads "3 of 4".
 */
export function rowCountLabel(titled: boolean, shown: number, loaded: number, total?: number, unfiltered?: number): string {
    const narrowed = shown !== loaded;
    const count = narrowed ? loaded : (total ?? shown);
    const of = narrowed ? count : unfiltered != null && unfiltered !== count ? unfiltered : null;
    const text = of != null ? `${narrowed ? shown : count} of ${of}` : `${count}`;
    return titled ? `(${text})` : `${text} ${(of ?? count) === 1 ? 'row' : 'rows'}`;
}

/**
 * Whether a server-paged table has a page other than the one shown, so its First, Previous, Next
 * and Last buttons have somewhere to go. Without a page count, a full page may have a next one.
 */
export function pagerHasPages(page: number, totalPages: number | undefined, rowsOnPage: number, pageSize: number | undefined): boolean {
    if (totalPages != null) return totalPages > 1 || page > 1;
    return page > 1 || (pageSize != null && pageSize > 0 && rowsOnPage >= pageSize);
}
