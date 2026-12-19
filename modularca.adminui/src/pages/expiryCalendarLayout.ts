/*
 * The Expiry Calendar's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them.
 * Data only, so the web tests can plan the page at any width without a browser.
 *
 * One wide card: the month calendar with the by-month bars at its right, 4:1 (CALENDAR_TO_BARS),
 * kept together because the bars are as tall as the calendar beside them, which two cards could
 * not be. The three or four counts sit in the header, over the calendar's column: as small cards
 * the engine would stack them in a quarter-wide column beside a three-quarter calendar, or put
 * them under it on a narrower page.
 */
import type { CardSpec } from '@shared/cardLayout';

/**
 * The calendar card's ask: the month's header line (the arrows and month name, "12 expiring",
 * "Next expiry: September 2027", "This month" and "Open in Leaf Certificates") of about 640 px,
 * seven day columns of 80 px, and the bars at a quarter of that beside them. Wide, so it is full
 * width at every page width.
 */
export const CALENDAR_ASK = 820;

/** The page's cards: the calendar once the counts have loaded, nothing while loading or after a failure. */
export function expiryCalendarCards(loaded: boolean): CardSpec[] {
    return loaded ? [{ id: 'calendar', ask: CALENDAR_ASK }] : [];
}
