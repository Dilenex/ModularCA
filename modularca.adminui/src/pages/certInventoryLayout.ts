/*
 * Certificate Inventory's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them.
 * Data only, so the web tests can plan the page at any width without a browser. The tables'
 * column widths are here and CertInventory.tsx spreads them into its columns, so an ask cannot
 * drift from its table.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/**
 * The width settings of Per-CA Breakdown's columns, by column key. The CA name starts at its floor,
 * so the table is a medium card that pairs with the charts; it grows into the card's slack. The
 * counts keep the widths their headings need.
 */
export const PER_CA_COLUMN_SIZES = {
    ca: { defaultWidth: 160, minWidth: 160 },
    total: { defaultWidth: 90, grow: false },
    active: { defaultWidth: 90, grow: false },
    expiring: { defaultWidth: 180, grow: false },
    revoked: { defaultWidth: 100, grow: false },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of Recently Issued's columns, by column key. */
export const ISSUED_COLUMN_SIZES = {
    subject: { defaultWidth: 280, minWidth: 160 },
    serial: { defaultWidth: 130, grow: false },
    issuer: { defaultWidth: 160 },
    issued: { dateTime: true, defaultWidth: 170, grow: false },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of Recently Revoked's columns, by column key. */
export const REVOKED_COLUMN_SIZES = {
    subject: { defaultWidth: 280, minWidth: 160 },
    serial: { defaultWidth: 130, grow: false },
    reason: { defaultWidth: 160 },
    revoked: { dateTime: true, defaultWidth: 170, grow: false },
} as const satisfies Record<string, TrackColumn>;

/** Per-CA Breakdown's ask: a medium table, within half of a 1,296 px page. 622 px. */
export const PER_CA_TABLE_ASK = tableAskWidth(Object.values(PER_CA_COLUMN_SIZES));
/** Recently Issued's ask: rows open the certificate. 794 px. */
export const ISSUED_TABLE_ASK = tableAskWidth(Object.values(ISSUED_COLUMN_SIZES), { open: true });
/** Recently Revoked's ask: rows open the certificate. 794 px. */
export const REVOKED_TABLE_ASK = tableAskWidth(Object.values(REVOKED_COLUMN_SIZES), { open: true });

/**
 * The width, in px, each other card asks for.
 * - health: the average score (about 90), the grade bar (up to 384) and padding.
 * - chart: a bar label (128), a bar of a readable length (about 280), the count and share (80), gaps and padding.
 */
export const INVENTORY_ASKS = { health: 560, chart: 560 } as const;

/** Height, in px, every count tile shares, whether its counts wrap or it has a line under them. */
export const INVENTORY_TILE_PX = 120;

/** What decides which cards the page shows. */
export interface InventoryLayoutFacts {
    /** Health Scores loaded. */
    health: boolean;
    /** Some key has a size worth counting. */
    keySizes: boolean;
}

/**
 * The page's cards, in listed order: Health Scores, Algorithm Distribution and Key Size
 * Distribution (medium), Per-CA Breakdown (a medium table), and the two Recently tables (wide
 * tables). The count tiles are not cards: they sit in the header with the title, one grid as wide
 * as the cards (CounterGrid), as on Compliance, the Expiry Calendar and Post-Quantum Readiness.
 * The heights are estimates for the first plan.
 */
export function certInventoryCards(facts: InventoryLayoutFacts): (CardSpec & { height: number })[] {
    return [
        ...(facts.health ? [{ id: 'health', ask: INVENTORY_ASKS.health, height: 200 }] : []),
        { id: 'algorithms', ask: INVENTORY_ASKS.chart, height: 240 },
        ...(facts.keySizes ? [{ id: 'key-sizes', ask: INVENTORY_ASKS.chart, height: 220 }] : []),
        { id: 'per-ca', ask: PER_CA_TABLE_ASK, table: true, height: 260 },
        { id: 'recently-issued', ask: ISSUED_TABLE_ASK, table: true, height: 420 },
        { id: 'recently-revoked', ask: REVOKED_TABLE_ASK, table: true, height: 420 },
    ];
}
