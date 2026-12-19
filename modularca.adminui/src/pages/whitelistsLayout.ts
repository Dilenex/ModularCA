/*
 * IP Access Lists' cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them. Data
 * only, so the web tests can plan the page at any width without a browser. Whitelists.tsx spreads
 * the column widths into its columns, so the table's ask cannot drift from them.
 *
 * Two cards: the rules table (wide) and the address test box (medium), which sits beside the table
 * where the table fits two thirds of the page and the box a third, and after it otherwise. The
 * master switch belongs to the rules and opens to several times its height, so it is in the
 * header with the precedence line and the enforcement banner, above the table and moving with it.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the rules table's columns, by column key. The CA column is shown only when a rule names a CA. */
export const RULE_COLUMN_SIZES = {
    name: { defaultWidth: 260, minWidth: 160 },
    appliesTo: { defaultWidth: 200 },
    ca: { defaultWidth: 150 },
    cidrs: { defaultWidth: 280 },
    enabled: { defaultWidth: 160 },
    updated: { dateTime: true, defaultWidth: 150 },
} as const satisfies Record<string, TrackColumn>;

/** The rules table's ask: rows expand and can be ticked. 1,160 px, 1,310 with the CA column. */
export function rulesTableAsk(caColumn: boolean): number {
    const c = RULE_COLUMN_SIZES;
    return tableAskWidth([c.name, c.appliesTo, ...(caColumn ? [c.ca] : []), c.cidrs, c.enabled, c.updated], { open: true, tick: true });
}

/**
 * The test box's ask: the address, the request target and a custom path stacked, each a label
 * and an input of about 380, with padding; the three go side by side from 672 px.
 */
export const ADDRESS_TEST_ASK = 620;

/** The page's cards: the rules table, then the address test box. */
export function whitelistsCards(caColumn: boolean): CardSpec[] {
    return [
        { id: 'rules', ask: rulesTableAsk(caColumn), table: true },
        { id: 'test', ask: ADDRESS_TEST_ASK },
    ];
}
