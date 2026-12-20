import React, { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { counterText, highlightBox, isLastStop, placeCard, unionBox, type Box, type Size, type TourPart, type TourStop } from '../../tours/tourModel';
import { findTourTargets } from './tourTarget';

/**
 * What a tour draws: a layer over the whole page, a highlight around the stop's target, and the
 * stop's card.
 *
 * The layer makes the tour modal. Nothing under it can be clicked or reached with Tab while a
 * tour runs, which is how "a tour points and never acts" holds for the reader's own hands too,
 * and why no other dialog can open on top of a tour.
 *
 * The card is a dialog, labelled by the stop's title and described by its text. Each stop is a
 * new dialog element, so a screen reader announces it when focus arrives. The text names what
 * the highlight is around, so the highlight adds nothing a reader cannot get from the card.
 *
 * A stop may have parts. Its card then has an Elaborate button, and the parts are shown as stops
 * of their own, one at a time: the same card, with the stop's title where the tour's name was,
 * a counter of the parts, and "Back to section" where Close was. Each part is a new dialog
 * element like any stop, so focus and announcement need nothing more.
 *
 * Focus. Three effects move it, and each runs on one event only:
 *   - a stop opens or closes (`stopKey` changes): focus goes to the new card, or to the layer
 *     while the next stop is looked for;
 *   - the tour closes (this component unmounts): focus returns to the control that started the
 *     tour, or to the page's main region when that control is gone.
 * None of them depends on a function or an object passed in, which are new on every render of
 * the provider: the callbacks are read through refs. ConfirmModal.tsx tells what happened when
 * a dialog's focus effect depended on its caller's `onCancel`.
 */

interface TourOverlayProps {
    /** The tour's name, or the title of the stop whose parts are in view. */
    label: string;
    /** The stop in view, or the part of a stop in view; null while the next one is being looked for. */
    stop: TourStop | TourPart | null;
    /** Whether what is in view is a part of a stop: the counter then counts the stop's parts. */
    inPart: boolean;
    /** Whether the stop in view has parts to go through. */
    canElaborate: boolean;
    /** Shows the first part of the stop in view. */
    onElaborate: () => void;
    index: number;
    count: number;
    /** The element the stop points at; null for a stop that points at nothing. */
    target: HTMLElement | null;
    /** The control that started the tour. A ref, so reading it is not a reason to re-run anything. */
    openerRef: React.RefObject<HTMLElement | null>;
    onNext: () => void;
    onBack: () => void;
    onClose: () => void;
    /** The target left the page while its stop was in view. */
    onTargetLost: () => void;
}

/** The card's size before it has been measured. */
const CARD_GUESS: Size = { width: 352, height: 230 };

/** How often the target's place is read again, for a page that moves under the tour without scrolling. */
const MEASURE_MS = 400;

const sameBox = (a: Box | null, b: Box | null) =>
    a === b || (!!a && !!b && a.top === b.top && a.left === b.left && a.width === b.width && a.height === b.height);

const TourOverlay: React.FC<TourOverlayProps> = ({ label, stop, inPart, canElaborate, onElaborate, index, count, target, openerRef, onNext, onBack, onClose, onTargetLost }) => {
    const layerRef = useRef<HTMLDivElement | null>(null);
    const cardRef = useRef<HTMLDivElement | null>(null);
    const titleId = React.useId();
    const textId = React.useId();

    // Read through refs: see the note on focus above.
    const onCloseRef = useRef(onClose);
    onCloseRef.current = onClose;
    const onTargetLostRef = useRef(onTargetLost);
    onTargetLostRef.current = onTargetLost;

    // One value per stop in view; empty while the next stop is looked for. Stops can be dropped
    // from a tour as it runs, so the index alone does not identify one.
    const stopKey = stop ? `${index}:${stop.target ?? ''}:${stop.title}` : '';

    /* ─── Where things are ─── */

    const [viewport, setViewport] = useState<Size>(() => ({ width: window.innerWidth, height: window.innerHeight }));
    const [targetBox, setTargetBox] = useState<Box | null>(null);
    const groupName = !inPart && stop && 'group' in stop && stop.group ? stop.target : null;
    const [cardSize, setCardSize] = useState<Size | null>(null);

    useLayoutEffect(() => {
        const measure = () => {
            setViewport((prev) => (prev.width === window.innerWidth && prev.height === window.innerHeight
                ? prev : { width: window.innerWidth, height: window.innerHeight }));
            if (!target) { setTargetBox(null); return; }
            if (!target.isConnected || target.getClientRects().length === 0) { onTargetLostRef.current(); return; }
            // A group stop goes round every element of its name; the one found is among them.
            const marked = groupName ? findTourTargets(groupName) : [];
            const box = unionBox((marked.length > 0 ? marked : [target]).map((el) => {
                const r = el.getBoundingClientRect();
                return { top: r.top, left: r.left, width: r.width, height: r.height };
            }))!;
            setTargetBox((prev) => (sameBox(prev, box) ? prev : box));
        };
        measure();
        const timer = window.setInterval(measure, MEASURE_MS);
        window.addEventListener('resize', measure);
        // Capture: the page scrolls inside its main region, and scroll events do not bubble.
        document.addEventListener('scroll', measure, true);
        return () => {
            window.clearInterval(timer);
            window.removeEventListener('resize', measure);
            document.removeEventListener('scroll', measure, true);
        };
    }, [target, groupName]);

    useLayoutEffect(() => {
        const card = cardRef.current;
        if (!card) return;
        const r = card.getBoundingClientRect();
        setCardSize((prev) => (prev && prev.width === r.width && prev.height === r.height ? prev : { width: r.width, height: r.height }));
    }, [stopKey, viewport]);

    const highlight = target && targetBox ? highlightBox(targetBox, viewport) : null;
    const place = placeCard(highlight, cardSize ?? CARD_GUESS, viewport);

    /* ─── Focus and keys ─── */

    // A stop opened or closed: focus the new card, or hold focus on the layer in between.
    useEffect(() => {
        if (stopKey) cardRef.current?.focus();
        else layerRef.current?.focus();
    }, [stopKey]);

    // The tour closed: focus goes back to where it was.
    useEffect(() => {
        return () => {
            const opener = openerRef.current;
            if (opener && document.contains(opener)) { opener.focus(); return; }
            const main = document.getElementById('content');
            if (main) main.focus();
        };
    }, [openerRef]);

    // Escape closes; Tab stays within the card. On the document, in the capture phase, so the
    // page under the layer never sees either key while a tour runs.
    useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if (e.key === 'Escape') {
                e.preventDefault();
                e.stopPropagation();
                onCloseRef.current();
                return;
            }
            if (e.key !== 'Tab') return;
            const layer = layerRef.current;
            if (!layer) return;
            const stops = Array.from(layer.querySelectorAll<HTMLElement>('button:not([disabled]), a[href]'));
            e.preventDefault();
            e.stopPropagation();
            if (stops.length === 0) { layer.focus(); return; }
            const at = stops.indexOf(document.activeElement as HTMLElement);
            const to = e.shiftKey ? (at <= 0 ? stops.length - 1 : at - 1) : (at === -1 || at === stops.length - 1 ? 0 : at + 1);
            stops[to].focus();
        };
        document.addEventListener('keydown', onKey, true);
        return () => document.removeEventListener('keydown', onKey, true);
    }, []);

    const last = isLastStop(index, count);

    return (
        <div ref={layerRef} tabIndex={-1} data-tour-layer="" className="fixed inset-0 z-[80] outline-none">
            {/* Takes every click meant for the page. Dimmed itself only when no highlight does the dimming. */}
            <div className={`absolute inset-0 ${highlight ? '' : 'bg-scrim'}`} aria-hidden="true" />
            {highlight && (
                <div className="tour-highlight" aria-hidden="true"
                    style={{ top: highlight.top, left: highlight.left, width: highlight.width, height: highlight.height }} />
            )}
            {!stop && <p role="status" className="sr-only">Loading the next stop.</p>}
            {stop && (
                <div key={stopKey} ref={cardRef} tabIndex={-1} role="dialog" aria-modal="true"
                    aria-labelledby={titleId} aria-describedby={textId}
                    className="fixed w-[22rem] max-w-[calc(100vw-1.5rem)] max-h-[calc(100dvh-1.5rem)] overflow-y-auto bg-raised border border-line rounded-lg shadow-2xl p-4 space-y-3"
                    style={{ top: place.top, left: place.left }}>
                    <div className="flex items-baseline justify-between gap-3">
                        <span className="label-caps">{label}</span>
                        <span className="text-xs text-ink-muted whitespace-nowrap">{counterText(index, count)}</span>
                    </div>
                    <h2 id={titleId} className="text-base font-semibold text-ink">{stop.title}</h2>
                    <p id={textId} className="text-sm text-ink-muted">{stop.text}</p>
                    {'link' in stop && stop.link && (
                        <p className="text-sm">
                            <a href={stop.link.href} className="text-accent-ink underline hover:no-underline">{stop.link.label}</a>
                        </p>
                    )}
                    <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        <span className="flex items-center gap-2">
                            <button type="button" onClick={onClose} className={actionButton}>{inPart ? 'Back to section' : 'Close'}</button>
                            {canElaborate && <button type="button" onClick={onElaborate} className={actionButton}>Elaborate</button>}
                        </span>
                        <span className="flex items-center gap-2">
                            <button type="button" onClick={onBack} disabled={index === 0} className={actionButton}>Back</button>
                            <button type="button" onClick={onNext} className={actionButtonPrimary}>{last ? 'Done' : 'Next'}</button>
                        </span>
                    </div>
                </div>
            )}
        </div>
    );
};

export default TourOverlay;
