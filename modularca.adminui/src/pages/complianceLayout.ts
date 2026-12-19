/*
 * Compliance's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them. Data only,
 * so the web tests can plan the page at any width without a browser. Compliance.tsx spreads the
 * column widths into its columns, so the table's ask cannot drift from them.
 *
 * The page is one table card, the findings, with the state and filter row above the table and the
 * scope line under it, inside the card. The four counts sit in the header, over the table and
 * moving with it: as small cards the engine would place them after the wide table (under every
 * row of findings) wherever they do not fit beside it, which is the case below a 1,648 px page.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';
import type { FindingState } from './complianceView';

/** The width settings of the findings table's columns, by column key. */
export const FINDING_COLUMN_SIZES = {
    severity: { defaultWidth: 110 },
    type: { defaultWidth: 180 },
    description: { defaultWidth: 300, minWidth: 200 },
    certificate: { defaultWidth: 240 },
    detectedAt: { dateTime: true, defaultWidth: 180 },
    acceptedUntil: { defaultWidth: 150 },
    resolvedAt: { dateTime: true, defaultWidth: 180 },
    actions: { defaultWidth: 110 },
} as const satisfies Record<string, TrackColumn>;

/**
 * The findings table's ask for a state: its columns at their defaults (Accepted adds "Accepted
 * until", Closed adds "Closed" and has no action), rows open their details. 1,164 px for the open
 * findings of an operator who can act.
 */
export function findingsTableAsk(state: FindingState, canAct: boolean): number {
    const c = FINDING_COLUMN_SIZES;
    return tableAskWidth([
        c.severity, c.type, c.description, c.certificate, c.detectedAt,
        ...(state === 'accepted' ? [c.acceptedUntil] : []),
        ...(state === 'closed' ? [c.resolvedAt] : []),
        ...(canAct && state !== 'closed' ? [c.actions] : []),
    ], { open: true });
}

/** The page's one card: the findings table. The page is empty, so it takes the smallest of half, two thirds, three quarters and full that holds it. */
export function complianceCards(state: FindingState, canAct: boolean): CardSpec[] {
    return [{ id: 'findings', ask: findingsTableAsk(state, canAct), table: true }];
}
