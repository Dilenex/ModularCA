/*
 * Spaces Policy's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them. Data
 * only, so the web tests can plan the page at any width without a browser. The All Spaces table
 * spreads SPACE_COLUMN_SIZES into its columns, so its ask cannot drift from them.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the All Spaces table's columns, by column key. */
export const SPACE_COLUMN_SIZES = {
    status: { defaultWidth: 110 },
    name: { defaultWidth: 240, minWidth: 140 },
    cas: { defaultWidth: 100 },
    users: { defaultWidth: 100 },
    certs: { defaultWidth: 120 },
    pqcOnly: { defaultWidth: 150 },
    created: { dateTime: true, defaultWidth: 160 },
} as const satisfies Record<string, TrackColumn>;

/** The All Spaces table's ask: rows open a drawer and can be ticked. 1,080 px. */
export const SPACES_TABLE_ASK = tableAskWidth(Object.values(SPACE_COLUMN_SIZES), { open: true, tick: true });

/**
 * The width, in px, each other card asks for.
 * - instance: the per-CA quota grid with its CA column between its least and most (10 to 16 rem),
 *   six fixed number columns and their gaps, and padding; the policy form above it is two fields
 *   across.
 * - realms: the Kerberos realms table (seven columns at their defaults, the open column and the
 *   frame) and the card's padding.
 * - quorum: a quorum row: a name of about 240 px, the 96 px field, the "effective 2 · inherited"
 *   note, Save, gaps and padding.
 */
export const SPACES_POLICY_ASKS = { instance: 860, realms: 1300, quorum: 560 } as const;

/** A Spaces Policy card: its spec for the engine and its height estimate. */
export interface SpacesPolicyCard extends CardSpec {
    height: number;
}

/**
 * Spaces Policy's cards, in listed order. The four counters are one static card at the top: as
 * small cards they would be placed after every wide card, under the tables they sum up. Then the
 * All Spaces table, the Instance card and the instance's Kerberos realms (wide), and the approval
 * quorum (medium). The counters, the Instance card and the realms come with the summary they
 * show, as they did before the layout.
 */
export function spacesPolicyCards(facts: { totals: boolean; instance: boolean }): SpacesPolicyCard[] {
    return [
        ...(facts.totals ? [{ id: 'counters', ask: 0, static: 'top' as const, height: 82 }] : []),
        { id: 'spaces', ask: SPACES_TABLE_ASK, table: true, height: 360 },
        ...(facts.instance ? [
            { id: 'instance', ask: SPACES_POLICY_ASKS.instance, height: 520 },
            { id: 'realms', ask: SPACES_POLICY_ASKS.realms, height: 260 },
        ] : []),
        { id: 'quorum', ask: SPACES_POLICY_ASKS.quorum, height: 300 },
    ];
}
