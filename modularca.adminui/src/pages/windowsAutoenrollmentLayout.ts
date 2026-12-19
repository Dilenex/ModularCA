/*
 * Windows Autoenrollment's cards, on both tabs, as the Synergy layout (shared/common/src/cardLayout.ts)
 * sees them. Data only, so the web tests can plan the page at any width without a browser.
 * WindowsTemplates.tsx spreads the template columns' widths into its columns, so the table's ask
 * cannot drift from them.
 *
 * Setup: the checklist and the recent enrollments are wide cards, so they keep their order in one
 * column, and what clients are given (with the setup kit) is a medium card beside them where a
 * third of the page holds it, from a 1,296 px page; on a narrower page it follows them. It opens to
 * several times its height, and alone in its column it pushes no other card. The CA picker, the
 * tabs and the readiness line are the header. Templates: one table card.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the Templates table's columns, by column key. */
export const TEMPLATE_COLUMN_SIZES = {
    name: { defaultWidth: 240 },
    kind: { defaultWidth: 110 },
    certProfile: { defaultWidth: 180 },
    signingProfile: { defaultWidth: 180 },
    windows: { defaultWidth: 220 },
    enabled: { defaultWidth: 110 },
} as const satisfies Record<string, TrackColumn>;

/** The Templates table's ask: rows open the template's page. 1,074 px. */
export const TEMPLATES_TABLE_ASK = tableAskWidth(Object.values(TEMPLATE_COLUMN_SIZES), { open: true });

/**
 * The width, in px, each Setup card asks for.
 * - checklist: a step to do, its number, its title and state, a line of detail and its one or two
 *   buttons at the right ("Turn on Windows autoenrollment", "Open Protocol Config").
 * - recent: the five columns of an enrollment: when (150), outcome (90), template, requester and reason.
 * - client: the policy server's address and id as label, value and Copy lines, and the setup kit's realm lines.
 */
export const MSAE_ASKS = { checklist: 800, recent: 800, client: 400 } as const;

/** What decides the Setup tab's cards. */
export interface MsaeSetupFacts {
    /** The CA's readiness has been read. */
    readiness: boolean;
    /** The viewer may read the CA's audit log: the recent enrollments are shown. */
    recent: boolean;
}

/** The Setup tab's cards, in their order: the checklist, what clients are given, and the recent enrollments. None until the readiness is read. */
export function msaeSetupCards(facts: MsaeSetupFacts): CardSpec[] {
    if (!facts.readiness) return [];
    return [
        { id: 'checklist', ask: MSAE_ASKS.checklist },
        { id: 'client', ask: MSAE_ASKS.client },
        ...(facts.recent ? [{ id: 'recent', ask: MSAE_ASKS.recent }] : []),
    ];
}

/** The Templates tab's one card, the templates table. The page is empty, so it takes the smallest of half, two thirds, three quarters and full that holds it. */
export function msaeTemplatesCards(): CardSpec[] {
    return [{ id: 'templates', ask: TEMPLATES_TABLE_ASK, table: true }];
}

/** Both tabs' cards as declared once the check has run, for the one block the page keeps on either tab. */
export function msaeBlockSets(facts: { recent: boolean }): CardSpec[][] {
    return [msaeSetupCards({ readiness: true, recent: facts.recent }), msaeTemplatesCards()];
}
