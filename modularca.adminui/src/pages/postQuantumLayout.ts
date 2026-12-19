/*
 * Post-Quantum Readiness's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them.
 * Data only, so the web tests can plan the page at any width without a browser.
 *
 * The page reads as one column of one width, top to bottom. The verdict, the notices over the
 * report and the four figures are the header, at the top with the title. Then one card to a
 * topic, in the page's order: PQC Only, CAs, Certificates, Algorithm Policy, Stored Private Keys,
 * Instance Keys, SSH CA Keys, Classical by Design and the line saying when it was counted. Every
 * card asks for the column's width, the widest table the page shows (from 952 px for PQC Only's
 * scopes to 1,362 px for its stopped CAs; Classical by Design's 962 px always counts, as it can
 * open): so all are wide cards of one ask, stacked in listed order, and the stack, being the whole
 * page, takes the smallest step that holds that ask and is centered with the header. Each table
 * spans its card.
 */
import type { CardSpec } from '@shared/cardLayout';

/** The blocks that go in the header rather than in a card: the verdict, the loading line, the scope notice and the figures (and each PQC Only breach notice, `breach-…`). */
export const PQ_HEADER_BLOCKS: readonly string[] = ['next-steps', 'loading', 'scoped', 'figures'];

/** The page's cards for the topics shown, in the order given, each asking for the column's width `ask`. */
export function postQuantumCards(ids: readonly string[], ask: number): CardSpec[] {
    return ids.map((id) => ({ id, ask }));
}
