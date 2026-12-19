/*
 * The Software Update page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees
 * them. Data only, so the web tests can plan the page at any width without a browser.
 */
import type { CardSpec } from '@shared/cardLayout';

/**
 * The width, in px, each medium card asks for: the column of about 600 px these cards had, which
 * holds a label column and a SHA-256 fingerprint in two lines.
 * - instance: the running version and release key, the paragraph on the key, the host commands.
 * - follow: the update under way and its notice.
 * - staged: the staged package's details, with Apply Update and Discard beside the title.
 * - upload: the file field and "Upload and Verify" on one line.
 * - last: the last run's label and value rows, as This Instance's; its installer output opens inside it.
 * - earlier: the Earlier Updates table: its five columns as they usually read, about 570 px with
 *   their gaps, and the card's padding; within half of a 1,296 px page by 20 px. A long result
 *   note wraps under its badge.
 */
export const SOFTWARE_UPDATE_ASKS = { instance: 560, follow: 560, staged: 560, upload: 520, last: 560, earlier: 620 } as const;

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
 * staged package, Upload a Package, Last Update (its installer output opens inside it) and Earlier
 * Updates (a table). Static at the bottom, full width: the installer output of the update followed
 * above, which opens to several times its height.
 */
export function softwareUpdateCards(facts: SoftwareUpdateFacts): SoftwareUpdateCard[] {
    return [
        { id: 'instance', ask: SOFTWARE_UPDATE_ASKS.instance, height: 300 },
        ...(facts.follow ? [{ id: 'follow', ask: SOFTWARE_UPDATE_ASKS.follow, height: 160 }] : []),
        ...(facts.staged ? [{ id: 'staged', ask: SOFTWARE_UPDATE_ASKS.staged, height: 260 }] : []),
        { id: 'upload', ask: SOFTWARE_UPDATE_ASKS.upload, height: 200 },
        ...(facts.lastUpdate ? [{ id: 'last', ask: SOFTWARE_UPDATE_ASKS.last, height: 240 }] : []),
        ...(facts.followedLog ? [{ id: 'log', ask: 0, static: 'bottom' as const, height: 70 }] : []),
        ...(facts.earlier ? [{ id: 'earlier', ask: SOFTWARE_UPDATE_ASKS.earlier, height: 260 }] : []),
    ];
}
