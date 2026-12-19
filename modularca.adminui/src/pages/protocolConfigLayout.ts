/*
 * Protocol Configuration's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them.
 * Data only, so the web tests can plan the page at any width without a browser. ProtocolConfig.tsx
 * spreads the column widths into its columns, so the table's ask cannot drift from them.
 *
 * Two blocks: the CAs-by-protocol table, and the panel a cell (or "Defaults for New CAs") opens,
 * one protocol's settings on one CA or the defaults for new CAs. Alone, the table is the page's
 * one card and takes the smallest step that holds it. With the panel open, the panel sits beside
 * the table where the table fits two thirds of the page and the panel a third (a 1,648 px page and
 * wider, with every protocol shown); otherwise it follows the table at half width.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the table's columns: the CA, its space, and one column for each protocol shown. */
export const PROTOCOL_COLUMN_SIZES = {
    ca: { defaultWidth: 220, minWidth: 140 },
    space: { defaultWidth: 140 },
    protocol: { defaultWidth: 120 },
} as const satisfies Record<string, TrackColumn>;

/** The table's ask with `protocols` protocol columns: 1,082 px with all six. */
export function protocolTableAsk(protocols: number): number {
    const c = PROTOCOL_COLUMN_SIZES;
    return tableAskWidth([c.ca, c.space, ...Array.from({ length: protocols }, () => c.protocol)]);
}

/**
 * The panel's ask: its fields stacked, a label and an input of about 360 (the client address with
 * its Copy button), switches with a line of description, and padding.
 */
export const PROTOCOL_PANEL_ASK = 520;

/** The page's cards: the table, and the open panel after it. */
export function protocolConfigCards(facts: { protocols: number; panel: boolean }): CardSpec[] {
    return [
        { id: 'table', ask: protocolTableAsk(facts.protocols), table: true },
        ...(facts.panel ? [{ id: 'panel', ask: PROTOCOL_PANEL_ASK }] : []),
    ];
}
