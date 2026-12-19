/**
 * Content that stays mounted while the card showing it comes and goes. Each piece renders through
 * a portal into an element of its own, and the card that shows it moves that element in; a piece
 * whose card is not on the page waits in its element, out of the document, as a hidden tab's
 * panel did. A tabbed page on the card layout gives each tab its own cards, and its panels keep
 * what they show (an open ceremony, a report) across a change of tab.
 */
import React, { useLayoutEffect, useRef } from 'react';
import { createPortal } from 'react-dom';

/** The parking elements of one page, by id, made once each. */
export function useParking(): (id: string) => HTMLDivElement {
    const elements = useRef(new Map<string, HTMLDivElement>());
    return (id: string) => {
        let el = elements.current.get(id);
        if (!el) {
            el = document.createElement('div');
            el.className = 'grid min-w-0';
            elements.current.set(id, el);
        }
        return el;
    };
}

/** Every piece, each rendered into its parking element. Render it once, outside the layout. */
export function ParkedContent({ pieces, element }: { pieces: Readonly<Record<string, React.ReactNode>>; element: (id: string) => HTMLDivElement }) {
    return <>{Object.entries(pieces).map(([id, node]) => createPortal(node, element(id), id))}</>;
}

/** Where a card shows a parked piece: moves the piece's element in while the card is on the page. */
export function ParkedSlot({ element }: { element: HTMLDivElement }) {
    const host = useRef<HTMLDivElement>(null);
    useLayoutEffect(() => {
        const box = host.current;
        if (!box) return;
        box.appendChild(element);
        return () => { if (element.parentNode === box) box.removeChild(element); };
    }, [element]);
    return <div ref={host} className="grid min-w-0" />;
}
