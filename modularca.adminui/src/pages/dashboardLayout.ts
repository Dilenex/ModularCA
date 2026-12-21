/*
 * The Dashboard's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them: each
 * card's ask, whether it is static, and for a list card the rows it holds. Data only, so the web
 * tests can plan the page at any width without a browser. Dashboard.tsx renders them through
 * CardLayout and sizes each list card's body from the same numbers.
 */
import type { CardSpec } from '@shared/cardLayout';

/** Height, in px, of one row of a list card (Recent Activity, Recent Certificates, CA Overview, Pending Requests): rows are one line and fixed. */
export const LIST_ROW_PX = 44;
/** Height, in px, of a card's header line (title and "View All"), with its border. */
export const CARD_HEADER_PX = 45;
/** Height, in px, of a card's own frame: its top and bottom border. */
export const CARD_FRAME_PX = 2;
/** Height, in px, a Needs attention entry is reserved: a title line, a detail line and padding. */
export const ATTENTION_ROW_PX = 57;
/** Height, in px, of the footer line under Needs attention that links to the rest. */
export const ATTENTION_FOOTER_PX = 33;
/** Height, in px, every count tile shares. */
export const TILE_PX = 104;

/**
 * The rows each list card holds, whether it has that many or not: a card with fewer keeps its
 * height (blank room inside it), so a refresh or a quiet day does not move the cards around it.
 * The counts make the columns end together by construction, with or without Pending Certificate
 * Requests and at two or three columns: CA Overview and Recent Certificates hold three each (both
 * link to the rest), so the two stacked (374 px) end with Recent Activity's eight rows (399) and
 * Needs attention's four entries (308) within what a column may be stretched; Pending Certificate
 * Requests holds four.
 */
export const RESERVED_ROWS = { activity: 8, attention: 4, cas: 3, certificates: 3, requests: 4 } as const;

/**
 * The width, in px, each card asks for: what its content needs to read on one line per row.
 * - tile: "PENDING REQUESTS" or "12 not replaced, 3 in alert" at 12px, and 32px of padding.
 * - attention: name and "Expires in 12 days" (about 290), the View, Dismiss and Reissue buttons
 *   (about 200), the dot, gaps and padding.
 * - activity: date and time (140), result (45), actor ("system-bootstrap", 100), action (up to
 *   about 165), "x3", gaps, padding and the chevron.
 * - cas: Root/Sub tag, a CA name of about 200, "12 certs", the Enabled badge, padding.
 * - certificates: status, the first 12 serial digits, the subject's name, padding and chevron.
 * - requests: status, Renewal tag, subject, key algorithm, padding and chevron.
 */
export const DASHBOARD_ASKS = { tile: 200, attention: 560, activity: 560, cas: 440, certificates: 440, requests: 480 } as const;

/** The count tiles, in the order they are listed: the three to act on first. */
export const TILE_IDS = ['tile-expiring', 'tile-expired', 'tile-pending', 'tile-total', 'tile-active', 'tile-revoked', 'tile-groups'] as const;
export type TileId = typeof TILE_IDS[number];

/** The static cards above the others, in the order they are listed. */
export const DASHBOARD_TOP_IDS = ['offer', 'start', 'outgrown', 'tokens', 'administrators', 'health'] as const;
export type DashboardTopId = typeof DASHBOARD_TOP_IDS[number];

/** A Dashboard card: its spec for the engine, its height estimate, and for a list card the rows it holds. */
export interface DashboardCard extends CardSpec {
    height: number;
    rows?: number;
}

/** What decides which cards the Dashboard shows. */
export interface DashboardFacts {
    /** The static cards shown (crash-course offer, Start here, the two administrator notices, the warning about enrollment tokens made without a CA, the System Health strip). */
    tops: readonly DashboardTopId[];
    /** The count tiles the viewer may see. */
    tiles: readonly TileId[];
    /** Recent Activity: the viewer may read the audit log. */
    activity: boolean;
    /** Pending Certificate Requests: only while there are some. */
    requests: boolean;
}

/** The reserved height of a list card's body: its rows, and for Needs attention the footer line. */
export function reservedBodyPx(card: keyof typeof RESERVED_ROWS): number {
    return card === 'attention'
        ? RESERVED_ROWS.attention * ATTENTION_ROW_PX + ATTENTION_FOOTER_PX
        : RESERVED_ROWS[card] * LIST_ROW_PX;
}

/** The estimated height of a static card, for the plan before it is measured. */
const TOP_PX: Record<DashboardTopId, number> = { offer: 56, start: 64, outgrown: 40, tokens: 56, administrators: 56, health: 100 };

/**
 * The Dashboard's cards, in listed order: the static cards, each count tile (small), then Needs
 * attention, Recent Activity, CA Overview, Recent Certificates and Pending Certificate Requests
 * (medium), each with its reserved height.
 */
export function dashboardCards(facts: DashboardFacts): DashboardCard[] {
    const list = (id: keyof typeof RESERVED_ROWS): DashboardCard => {
        const height = CARD_FRAME_PX + CARD_HEADER_PX + reservedBodyPx(id);
        // Ordered by the height it reserves: an entry that wraps to a third line must not move the cards.
        return { id, ask: DASHBOARD_ASKS[id], rows: RESERVED_ROWS[id], height, orderHeight: height };
    };
    return [
        ...DASHBOARD_TOP_IDS.filter((id) => facts.tops.includes(id)).map((id): DashboardCard => ({ id, ask: 0, static: 'top', height: TOP_PX[id] })),
        ...TILE_IDS.filter((id) => facts.tiles.includes(id)).map((id): DashboardCard => ({ id, ask: DASHBOARD_ASKS.tile, height: TILE_PX })),
        list('attention'),
        ...(facts.activity ? [list('activity')] : []),
        list('cas'),
        list('certificates'),
        ...(facts.requests ? [list('requests')] : []),
    ];
}
