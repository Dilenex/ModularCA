/** The attribute that marks a tour's targets in the page sources, always with a literal name. */
export const TOUR_ATTRIBUTE = 'data-tour';

/**
 * The first element marked with this tour name that is laid out, or null. With `within`, the
 * element is looked for inside that one first: a part of a stop is in the stop's target, and a
 * mark of a shared component (a table's line of actions) is on the page once per table. Reads
 * the page and changes nothing.
 */
export function findTourTarget(name: string, within?: HTMLElement | null): HTMLElement | null {
    const laidOut = (root: ParentNode) => {
        const marked = root.querySelectorAll<HTMLElement>(`[${TOUR_ATTRIBUTE}="${name}"]`);
        for (const el of Array.from(marked)) {
            if (el.getClientRects().length > 0) return el;
        }
        return null;
    };
    return (within && within.isConnected ? laidOut(within) : null) ?? laidOut(document);
}

/** Every element marked with this tour name that is laid out, in page order: a stop marked as a group. */
export function findTourTargets(name: string): HTMLElement[] {
    return Array.from(document.querySelectorAll<HTMLElement>(`[${TOUR_ATTRIBUTE}="${name}"]`))
        .filter((el) => el.getClientRects().length > 0);
}
