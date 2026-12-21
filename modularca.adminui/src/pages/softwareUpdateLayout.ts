/*
 * The Software Update page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees
 * them. Data only, so the web tests can plan the page at any width without a browser.
 */
import type { CardSpec } from '@shared/cardLayout';

/**
 * The least width, in px, of each Earlier Updates column, its 16 px gap included: the outcome
 * badge (a refused or failed run's result note has a row of its own under the run); a version
 * range such as "0.4.7-dev.1.15 to 0.4.7-dev.1.16" and a date and time, each on one line; the
 * signature words and who ran it, in two lines at most. SoftwareUpdate.tsx gives each heading its
 * width, and the table takes the card's width when the card is wider.
 */
export const EARLIER_UPDATE_COLUMNS = { outcome: 110, versions: 230, finished: 180, signature: 230, runBy: 168 } as const;

/** What the Earlier Updates card puts around its table: 24 px of padding each side and a 1 px border. */
const EARLIER_FRAME_PX = 50;

/**
 * The width, in px, each card asks for.
 * - instance: the running version and release key, the paragraph on the key, the host commands.
 *   The widest of the medium cards, so that three of them stand side by side only from a 1,952 px
 *   page, where Earlier Updates fits half of it and joins them (two columns, never three).
 * - follow: the update under way and its notice.
 * - staged: the staged package's details, with Apply Update and Discard beside the title.
 * - upload: the file field and "Upload and Verify" on one line.
 * - last: the last run's label and value rows, as This Instance's; its installer output opens inside it.
 * - earlier: the Earlier Updates table, its columns and the card's frame (968 px): a wide card,
 *   which keeps its place after the others (`trailing`), in their columns at half width from a
 *   1,952 px page and under them, as wide as they are, on a narrower one.
 */
export const SOFTWARE_UPDATE_ASKS = {
    instance: 640, follow: 560, staged: 560, upload: 520, last: 560,
    earlier: Object.values(EARLIER_UPDATE_COLUMNS).reduce((a, b) => a + b, 0) + EARLIER_FRAME_PX,
} as const;

/** The classes every card of the page starts with. */
export const SOFTWARE_UPDATE_CARD_CLASS = 'bg-raised border border-line rounded-lg p-6';

/** A Software Update card: its spec for the engine and its height estimate. */
export interface SoftwareUpdateCard extends CardSpec {
    height: number;
}

/** What decides which cards the page shows. */
export interface SoftwareUpdateFacts {
    /** An update this tab requested is under way or just finished. */
    follow: boolean;
    /** A package is staged. */
    staged: boolean;
    /** The helper's last run, when it is not the one followed. */
    lastUpdate: boolean;
    /** The installer output of the run followed above. */
    followedLog: boolean;
    /** Earlier runs were read from the audit log. */
    earlier: boolean;
}

/**
 * The page's cards, in listed order (the page lays them out in that order, `mediumOrder="listed"`,
 * so none changes sides as its content grows). Medium: This Instance, the update under way, the
 * staged package, Upload a Package and Last Update (its installer output opens inside it). Wide and
 * trailing: Earlier Updates (a table), after them. Static at the bottom, full width: the installer
 * output of the update followed above, which opens to several times its height.
 * Every card is `noStretch`: each is as tall as its content, and a column that ends short leaves
 * the room under its last card instead of inside one.
 */
export function softwareUpdateCards(facts: SoftwareUpdateFacts): SoftwareUpdateCard[] {
    const cards: SoftwareUpdateCard[] = [
        { id: 'instance', ask: SOFTWARE_UPDATE_ASKS.instance, height: 300 },
        ...(facts.follow ? [{ id: 'follow', ask: SOFTWARE_UPDATE_ASKS.follow, height: 160 }] : []),
        ...(facts.staged ? [{ id: 'staged', ask: SOFTWARE_UPDATE_ASKS.staged, height: 260 }] : []),
        { id: 'upload', ask: SOFTWARE_UPDATE_ASKS.upload, height: 200 },
        ...(facts.lastUpdate ? [{ id: 'last', ask: SOFTWARE_UPDATE_ASKS.last, height: 240 }] : []),
        ...(facts.followedLog ? [{ id: 'log', ask: 0, static: 'bottom' as const, height: 70 }] : []),
        ...(facts.earlier ? [{ id: 'earlier', ask: SOFTWARE_UPDATE_ASKS.earlier, table: true, trailing: true, height: 260 }] : []),
    ];
    return cards.map((c) => ({ ...c, noStretch: true }));
}
