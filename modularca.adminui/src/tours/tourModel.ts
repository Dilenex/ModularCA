/**
 * The guided tours of the console, as a model with no React and no DOM in it.
 *
 * A tour is an ordered list of stops. A stop names one thing on a page (by the `data-tour`
 * attribute that marks it) and carries a title and a short text. A page walkthrough is a tour
 * whose stops are all on one page; the crash course is a tour whose stops name the page each one
 * is on, so it moves from page to page. A tour points and never acts: nothing here, and nothing
 * in the components that run it, clicks, opens or submits anything on the page.
 *
 * Everything that decides which stops a person sees, in which order, and what happens when a
 * stop's target is not on the page is a pure function in this file, covered by the test project.
 * The tours themselves are plain data in tourDefinitions.ts.
 */

/** The fewest and the most words a stop's text, and the offer card's text, may have. */
export const STOP_TEXT_MIN_WORDS = 20;
export const STOP_TEXT_MAX_WORDS = 40;

/**
 * How long a tour waits for a page's content before deciding a stop's target is absent, counted
 * from the moment the page was arrived at. A page that has been open for longer is looked at once.
 */
export const TARGET_WAIT_MS = 4000;

/** How often the page is looked at while a tour waits for a target. */
export const TARGET_POLL_MS = 100;

/** A link shown on a stop's card, below its text. A plain `<a href>`: the tour never follows it. */
export interface TourLink {
    href: string;
    label: string;
}

/**
 * One part of what a stop points at: a field of a form, a button, a table's line of actions. A
 * stop that has parts gets an Elaborate button on its card, which goes through them one at a
 * time, each with the highlight around it, and comes back to the stop. A part says what the thing
 * does or what choosing it decides. Like the stop, it points and never acts, so a part that is
 * not on the page (a field behind a tab that is not open) is left out.
 */
export interface TourPart {
    /** The `data-tour` name of the part, looked for inside the stop's target first. */
    target: string;
    title: string;
    /** 20 to 40 words, as a stop's text. */
    text: string;
}

export interface TourStop {
    /**
     * The page the stop is on, as a path of the console's navigation (nav.ts). Set on the stops
     * of a crash course, which goes there before showing the stop and leaves the stop out for a
     * person who may not open that page. A page walkthrough's stops omit it: they are on the
     * page the walkthrough was started from.
     */
    path?: string;
    /**
     * The `data-tour` name of the element the stop points at, or null for a stop that points at
     * nothing and is shown in the middle of the screen (the last stop of a crash course).
     */
    target: string | null;
    /**
     * Set when the target's name marks several elements that are one thing together (the
     * Dashboard's counters, each a card of its own): the highlight goes round all of them.
     */
    group?: boolean;
    title: string;
    /** 20 to 40 words. Names the element as the console labels it, so nothing depends on seeing the highlight. */
    text: string;
    /** The parts the card's Elaborate button goes through. A stop without any has no such button. */
    parts?: TourPart[];
    link?: TourLink;
}

export interface Tour {
    id: string;
    /** The side of the console the tour belongs to. */
    portal: 'admin' | 'user';
    /** `page`: a walkthrough of one page. `course`: a crash course that crosses pages. */
    kind: 'page' | 'course';
    /** The dialog's accessible name, for example "Dashboard walkthrough". */
    label: string;
    /**
     * Whether the server remembers, per account, that the tour was started, finished or
     * declined, so its offer card is shown once. Set on the crash courses.
     */
    remembered?: boolean;
    stops: TourStop[];
}

/** The number of words in a text, as the 20-to-40 rule counts them. */
export function wordCount(text: string): number {
    const trimmed = text.trim();
    return trimmed === '' ? 0 : trimmed.split(/\s+/).length;
}

/** The slice of a navigation table (nav.ts) this file reads: paths and the gate of each. */
export interface TourNavSection<G> {
    items: ReadonlyArray<{ path: string; gate?: G }>;
}

/**
 * The stops of a tour that the signed-in person may see.
 *
 * A stop on a named page is kept only when the console's navigation lists that page and the
 * person passes its gate: the same table and the same check that decide whether the sidebar
 * shows the link, so a tour never leads to a page that answers "Access Denied". Stops without a
 * page (a walkthrough's stops, a crash course's closing stop) are always kept.
 */
export function stopsFor<G>(tour: Tour, sections: ReadonlyArray<TourNavSection<G>>, allows: (gate: G | undefined) => boolean): TourStop[] {
    const items = sections.flatMap((s) => s.items);
    return tour.stops.filter((stop) => {
        if (stop.path === undefined) return true;
        const item = items.find((i) => i.path === stop.path);
        return !!item && allows(item.gate);
    });
}

/** Whether a tour has anything to point at: a closing stop alone is not a tour. */
export function hasPointingStop(stops: ReadonlyArray<TourStop>): boolean {
    return stops.some((s) => s.target !== null);
}

/** Whether the address is the page a stop is on. A trailing slash is not a different page. */
export function onPage(pathname: string, path: string): boolean {
    const trim = (p: string) => (p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p);
    return trim(pathname) === trim(path);
}

/** A tour in progress: the stops still in it and the one in view. */
export interface TourPosition {
    stops: TourStop[];
    index: number;
    /** The way the reader last moved, which is the way a missing stop is stepped over. */
    direction: 1 | -1;
}

/**
 * What a tour does when the stop it was about to show has no target on the page: the stop is
 * dropped, so the counter never counts it, and the tour goes on in the direction the reader was
 * moving. Going back past the first stop turns around and goes forward again. Returns null when
 * nothing is left to show, which ends the tour.
 */
export function withoutMissingStop(position: TourPosition): TourPosition | null {
    const stops = position.stops.filter((_, i) => i !== position.index);
    if (stops.length === 0) return null;
    if (position.direction === 1) {
        // The stop after the dropped one now sits at the same index.
        if (position.index < stops.length) return { stops, index: position.index, direction: 1 };
        return null;
    }
    if (position.index > 0) return { stops, index: position.index - 1, direction: -1 };
    return { stops, index: 0, direction: 1 };
}

/**
 * Where Next or Back leads from one part of a stop: the index of another part, or null for back
 * to the stop itself, which is where going forward from the last part ends. Going back from the
 * first part stays on it.
 */
export function partAfter(part: number, count: number, direction: 1 | -1): number | null {
    const next = part + direction;
    if (next < 0) return part;
    return next >= count ? null : next;
}

/** The text of the counter on a stop's card. */
export function counterText(index: number, count: number): string {
    return `${index + 1} of ${count}`;
}

/** Whether a stop is the last one, whose forward button says Done. */
export function isLastStop(index: number, count: number): boolean {
    return index >= count - 1;
}

/**
 * Whether a tour may start. Never while another tour runs, while a modal dialog is open, or
 * while something covers the control that asked for it (every dialog of the console, and the
 * step-up prompt, is a layer over the whole page).
 */
export function mayStartTour(state: { running: boolean; modalOpen: boolean; triggerCovered: boolean }): boolean {
    return !state.running && !state.modalOpen && !state.triggerCovered;
}

/* ─── Remembering an offer ─── */

/** What the server keeps about a remembered tour, under the account's preferences. */
export interface TourRecord {
    /**
     * `offered`: the offer was shown and nothing was chosen yet. `dismissed`: the offer was
     * declined. `started`: the tour was begun. `completed`: it was taken to its end.
     */
    state: 'offered' | 'dismissed' | 'started' | 'completed';
    /** When, as an ISO 8601 instant. */
    at: string;
    /** For `offered`: the account's last sign-in (`lastLoginAt` of `/api/v1/account`) when it was shown. */
    signIn?: string | null;
}

/** The key of a tour's record among the account's preferences (`/api/v1/me/preferences`). */
export function tourPreferenceKey(tourId: string): string {
    return `tour:${tourId}`;
}

/** The record to store for a tour; `signIn` is kept for an `offered` record only. */
export function tourRecord(state: TourRecord['state'], now: Date, signIn?: string | null): TourRecord {
    return state === 'offered' ? { state, at: now.toISOString(), signIn: signIn ?? null } : { state, at: now.toISOString() };
}

/**
 * Whether the dashboard offers a tour: during one sign-in only, the first in which it is shown.
 *
 * `loading` until the account's preferences have answered, so the card never flashes for someone
 * who declined it. `offer` when they hold no record of the tour, and while they hold an `offered`
 * record from this same sign-in (`signIn`, the account's last sign-in, equals the one recorded),
 * so a reload does not take it away. `seen` for any other record: the offer is made in one
 * sign-in, and dismissing, starting or finishing the tour, or signing in again, ends it. `seen`
 * also when the preferences could not be read, because a card that cannot be dismissed for good
 * should not be shown.
 */
export function offerState(preferences: Record<string, unknown> | null | 'unavailable', tourId: string, signIn?: string | null): 'loading' | 'offer' | 'seen' {
    if (preferences === null) return 'loading';
    if (preferences === 'unavailable') return 'seen';
    const record = preferences[tourPreferenceKey(tourId)] as Partial<TourRecord> | null | undefined;
    if (record === undefined || record === null) return 'offer';
    return record.state === 'offered' && typeof signIn === 'string' && record.signIn === signIn ? 'offer' : 'seen';
}

/* ─── Geometry ─── */

export interface Box {
    top: number;
    left: number;
    width: number;
    height: number;
}

export interface Size {
    width: number;
    height: number;
}

/** The room kept between the highlight and its target, the card and the highlight, and the card and the screen edge. */
export const HIGHLIGHT_PAD = 6;
export const CARD_GAP = 12;
export const SCREEN_MARGIN = 12;

/** The smallest box around all of `boxes`, or null when there are none. */
export function unionBox(boxes: readonly Box[]): Box | null {
    if (boxes.length === 0) return null;
    const top = Math.min(...boxes.map((b) => b.top));
    const left = Math.min(...boxes.map((b) => b.left));
    const bottom = Math.max(...boxes.map((b) => b.top + b.height));
    const right = Math.max(...boxes.map((b) => b.left + b.width));
    return { top, left, width: right - left, height: bottom - top };
}

/**
 * The highlight drawn around a target: the target's box, a little larger, and never beyond the
 * screen, so a table taller than the window is outlined where it can be seen.
 */
export function highlightBox(target: Box, viewport: Size, pad = HIGHLIGHT_PAD): Box {
    const top = Math.max(target.top - pad, SCREEN_MARGIN / 2);
    const left = Math.max(target.left - pad, SCREEN_MARGIN / 2);
    const bottom = Math.min(target.top + target.height + pad, viewport.height - SCREEN_MARGIN / 2);
    const right = Math.min(target.left + target.width + pad, viewport.width - SCREEN_MARGIN / 2);
    return { top, left, width: Math.max(right - left, 0), height: Math.max(bottom - top, 0) };
}

/**
 * Where a stop's card goes: under the highlight when there is room, else above it, else beside
 * it, else over its lower end. Always wholly on the screen. With no highlight, in the middle.
 */
export function placeCard(highlight: Box | null, card: Size, viewport: Size): { top: number; left: number } {
    const clampLeft = (left: number) => Math.max(SCREEN_MARGIN, Math.min(left, viewport.width - card.width - SCREEN_MARGIN));
    const clampTop = (top: number) => Math.max(SCREEN_MARGIN, Math.min(top, viewport.height - card.height - SCREEN_MARGIN));
    if (!highlight) {
        return { top: clampTop((viewport.height - card.height) / 2), left: clampLeft((viewport.width - card.width) / 2) };
    }
    const bottom = highlight.top + highlight.height;
    const right = highlight.left + highlight.width;
    // Each answer is clamped as well: a highlight that is itself off the screen (a target the
    // page could not scroll into view) must not take the card with it.
    if (bottom + CARD_GAP + card.height + SCREEN_MARGIN <= viewport.height) {
        return { top: clampTop(bottom + CARD_GAP), left: clampLeft(highlight.left) };
    }
    if (highlight.top - CARD_GAP - card.height >= SCREEN_MARGIN) {
        return { top: clampTop(highlight.top - CARD_GAP - card.height), left: clampLeft(highlight.left) };
    }
    if (right + CARD_GAP + card.width + SCREEN_MARGIN <= viewport.width) {
        return { top: clampTop(highlight.top), left: clampLeft(right + CARD_GAP) };
    }
    if (highlight.left - CARD_GAP - card.width >= SCREEN_MARGIN) {
        return { top: clampTop(highlight.top), left: clampLeft(highlight.left - CARD_GAP - card.width) };
    }
    return { top: clampTop(viewport.height), left: clampLeft(viewport.width) };
}
