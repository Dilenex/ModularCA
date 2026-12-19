import React, { createContext, useCallback, useContext, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { useLocation, useNavigate } from 'react-router-dom';
import { useToast } from '@shared/context/ToastContext';
import { apiGet, apiPut } from '../../api/client';
import { useScope } from '../../context/ScopeContext';
import { navSections } from '../../nav';
import { PORTAL } from '../../portal';
import { tourById } from '../../tours/tourDefinitions';
import {
    TARGET_POLL_MS, TARGET_WAIT_MS, hasPointingStop, mayStartTour, offerState, onPage, partAfter, stopsFor, tourPreferenceKey,
    tourRecord, withoutMissingStop, type Tour, type TourPart, type TourRecord, type TourStop,
} from '../../tours/tourModel';
import TourOverlay from './TourOverlay';
import { findTourTarget as findTarget } from './tourTarget';

/**
 * Runs the console's tours (see tours/tourModel.ts for what a tour is).
 *
 * One provider, inside the router and the scope, above the layout. It holds the tour in
 * progress, goes to the page of a crash course's next stop, waits a bounded time for the stop's
 * target and steps over the stop when the target is not there, and draws the overlay. It also
 * reads and writes the per-account record of a remembered tour, which is one entry of the
 * account's preferences (`/api/v1/me/preferences`): the server keeps it, not this browser.
 *
 * A tour points and never acts. Apart from moving between the pages of a crash course, nothing
 * here touches the page: no click, no dialog, no request that changes anything but the record
 * of the tour itself.
 */

export interface TourContextValue {
    /** Whether a tour is in progress. */
    active: boolean;
    /**
     * Starts a tour. `trigger` is the control that asked, which gets focus back at the end.
     * Returns false, and says why in a toast, when the tour cannot start: another is running, a
     * dialog or the step-up prompt is open, or there is nothing on the page to point at.
     */
    start: (tourId: string, trigger?: HTMLElement | null) => boolean;
    /** Whether the dashboard offers a remembered tour; asks the server once when first called for. */
    offerOf: (tourId: string) => 'loading' | 'offer' | 'seen';
    /** Reads the account's tour records, once. Called by the offer card when it mounts. */
    loadRecords: () => void;
    /** Records that the offer of a tour was declined. */
    dismissOffer: (tourId: string) => void;
    /** Records that the offer of a tour was shown in this sign-in, the only one it is made in. */
    markOffered: (tourId: string) => void;
}

const TourContext = createContext<TourContextValue>({
    active: false,
    start: () => false,
    offerOf: () => 'seen',
    loadRecords: () => {},
    dismissOffer: () => {},
    markOffered: () => {},
});

export const useTour = () => useContext(TourContext);

/** The tour in progress. */
interface Run {
    tour: Tour;
    stops: TourStop[];
    index: number;
    direction: 1 | -1;
    /** False while the stop's page is being opened or its target looked for. */
    shown: boolean;
    /** The address the stop in view was shown on; leaving it by other means ends the tour. */
    shownPath: string;
    /** The parts of the stop in view that are on the page, for its Elaborate button to go through. */
    parts: TourPart[];
    /** The part in view, or null when the stop itself is. */
    part: number | null;
}

/** Whether a modal dialog is open anywhere on the page. */
function modalDialogOpen(): boolean {
    return document.querySelector('[aria-modal="true"]') !== null;
}

/**
 * Whether something lies over the control that asked for the tour. Every dialog of the console,
 * and the step-up prompt, is a layer across the whole window, so a covered control means one is
 * open, whether or not it announces itself as a dialog.
 */
function covered(trigger: HTMLElement | null): boolean {
    if (!trigger || !trigger.isConnected) return false;
    const r = trigger.getBoundingClientRect();
    if (r.width === 0 || r.height === 0) return false;
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    if (x < 0 || y < 0 || x > window.innerWidth || y > window.innerHeight) return false;
    const top = document.elementFromPoint(x, y);
    return !!top && top !== trigger && !trigger.contains(top);
}

export const TourProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
    const location = useLocation();
    const navigate = useNavigate();
    const { allows } = useScope();
    const { showToast } = useToast();

    const [run, setRun] = useState<Run | null>(null);
    const [target, setTarget] = useState<HTMLElement | null>(null);
    /** The element of the part in view, inside `target`. */
    const [partTarget, setPartTarget] = useState<HTMLElement | null>(null);
    const targetRef = useRef<HTMLElement | null>(null);
    targetRef.current = target;
    const runRef = useRef<Run | null>(null);
    runRef.current = run;

    /** The control that started the tour, for focus to return to. */
    const openerRef = useRef<HTMLElement | null>(null);
    /** When the page in view was arrived at: the wait for a target is counted from here. */
    const pageSinceRef = useRef<number>(Date.now());
    /** The stop the tour last went to another page for, so a redirect cannot make it go again. */
    const wentForRef = useRef<TourStop | null>(null);
    /** Whether the tour in progress has shown a stop yet. */
    const shownAnyRef = useRef(false);

    /* ─── The per-account record of remembered tours ─── */

    const [preferences, setPreferences] = useState<Record<string, unknown> | null | 'unavailable'>(null);
    // The account's last sign-in, which an offer is kept for; null when it could not be read.
    const [signIn, setSignIn] = useState<string | null>(null);
    const signInRef = useRef<string | null>(null);
    // What this page load wrote, kept apart from what the server answered so that an answer
    // that left before the write cannot bring an offer back.
    const [written, setWritten] = useState<Record<string, TourRecord>>({});
    const loadStartedRef = useRef(false);

    // The preferences count as read once the account's last sign-in is known too, so an offer is
    // never judged against the wrong sign-in.
    const loadRecords = useCallback(() => {
        if (loadStartedRef.current) return;
        loadStartedRef.current = true;
        const account = apiGet<{ lastLoginAt?: string | null }>('/api/v1/account', { toast: false })
            .then((me) => (typeof me?.lastLoginAt === 'string' ? me.lastLoginAt : null))
            .catch(() => null);
        apiGet<Record<string, unknown>>('/api/v1/me/preferences', { toast: false })
            .then(async (data) => {
                const last = await account;
                signInRef.current = last;
                setSignIn(last);
                setPreferences(data ?? {});
            })
            .catch(() => setPreferences('unavailable'));
    }, []);

    const remember = useCallback((tourId: string, state: TourRecord['state']) => {
        const record = tourRecord(state, new Date(), signInRef.current);
        setWritten((prev) => ({ ...prev, [tourId]: record }));
        // Not awaited and not toasted: if it fails, the offer is made again at the next sign-in,
        // which is the right outcome for a record that was not kept.
        apiPut(`/api/v1/me/preferences/${encodeURIComponent(tourPreferenceKey(tourId))}`, record, { toast: false })
            .catch(() => { /* the offer returns */ });
    }, []);

    const offerOf = useCallback((tourId: string) => {
        const mine = written[tourId];
        if (mine) return mine.state === 'offered' ? 'offer' : 'seen';
        return offerState(preferences, tourId, signIn);
    }, [written, preferences, signIn]);
    const dismissOffer = useCallback((tourId: string) => remember(tourId, 'dismissed'), [remember]);
    // The first time an offer is shown, it is recorded with the sign-in it belongs to; once that
    // sign-in is over, the offer is not made again.
    const markOffered = useCallback((tourId: string) => {
        if (written[tourId] || preferences === null || preferences === 'unavailable') return;
        if (preferences[tourPreferenceKey(tourId)] != null) return;
        remember(tourId, 'offered');
    }, [written, preferences, remember]);

    /* ─── Starting and ending ─── */

    const end = useCallback((completed: boolean) => {
        const current = runRef.current;
        if (!current) return;
        if (completed && current.tour.remembered) remember(current.tour.id, 'completed');
        setTarget(null);
        setPartTarget(null);
        setRun(null);
    }, [remember]);

    const start = useCallback((tourId: string, trigger?: HTMLElement | null): boolean => {
        const tour = tourById(tourId);
        if (!tour || tour.portal !== PORTAL) return false;
        const opener = trigger ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null);
        if (!mayStartTour({ running: runRef.current !== null, modalOpen: modalDialogOpen(), triggerCovered: covered(opener) })) {
            if (runRef.current === null) showToast('info', 'Close the open dialog first, then start the tour again.');
            return false;
        }
        const stops = stopsFor(tour, navSections, allows);
        if (!hasPointingStop(stops)) {
            showToast('info', 'There is nothing for this tour to show you with your current access.');
            return false;
        }
        openerRef.current = opener;
        wentForRef.current = null;
        shownAnyRef.current = false;
        if (tour.remembered) remember(tour.id, 'started');
        setTarget(null);
        setPartTarget(null);
        setRun({ tour, stops, index: 0, direction: 1, shown: false, shownPath: '', parts: [], part: null });
        return true;
    }, [allows, remember, showToast]);

    /** Brings a tour element into view. Jumps, never glides: nothing to turn off for someone who asked for less motion. */
    const bringIntoView = (el: HTMLElement) => {
        const tall = el.getBoundingClientRect().height > window.innerHeight * 0.7;
        el.scrollIntoView({ block: tall ? 'start' : 'center', inline: 'nearest', behavior: 'instant' as ScrollBehavior });
    };

    /**
     * Shows a part of the stop in view, or the stop itself for `null`. A part that has left the
     * page since the stop was shown is dropped, and the one after it (before it, going back) is
     * shown in its place; with none left, the stop itself is.
     */
    const showPart = useCallback((current: Run, wanted: number | null, direction: 1 | -1) => {
        let parts = current.parts;
        let at = wanted;
        while (at !== null && at >= 0 && at < parts.length) {
            const el = findTarget(parts[at].target, targetRef.current);
            if (el) {
                bringIntoView(el);
                setPartTarget(el);
                setRun({ ...current, parts, part: at });
                return;
            }
            const gone = at;
            parts = parts.filter((_, i) => i !== gone);
            if (direction === -1) at -= 1;
        }
        setPartTarget(null);
        if (targetRef.current?.isConnected) bringIntoView(targetRef.current);
        setRun({ ...current, parts, part: null });
    }, []);

    /** The Elaborate button: the first part of the stop in view. */
    const elaborate = useCallback(() => {
        const current = runRef.current;
        if (!current || !current.shown || current.part !== null || current.parts.length === 0) return;
        showPart(current, 0, 1);
    }, [showPart]);

    const step = useCallback((direction: 1 | -1) => {
        const current = runRef.current;
        if (!current || !current.shown) return;
        if (current.part !== null) {
            const to = partAfter(current.part, current.parts.length, direction);
            if (to !== current.part) showPart(current, to, direction);
            return;
        }
        const next = current.index + direction;
        if (next < 0) return;
        if (next >= current.stops.length) { end(true); return; }
        setTarget(null);
        setRun({ ...current, index: next, direction, shown: false, parts: [], part: null });
    }, [end, showPart]);

    const next = useCallback(() => step(1), [step]);
    const back = useCallback(() => step(-1), [step]);
    /** Close, and Escape: out of a stop's parts back to the stop, and from a stop out of the tour. */
    const close = useCallback(() => {
        const current = runRef.current;
        if (current && current.shown && current.part !== null) { showPart(current, null, 1); return; }
        end(false);
    }, [end, showPart]);

    /** The target of the stop in view left the page (the page drew itself again): look for it once more. */
    const targetLost = useCallback(() => {
        const current = runRef.current;
        if (!current || !current.shown) return;
        setTarget(null);
        setPartTarget(null);
        setRun({ ...current, shown: false, part: null });
    }, []);

    /* ─── Finding the stop ─── */

    // Declared before the effect below, so the arrival time is new when that effect reads it.
    const pathname = location.pathname;
    useLayoutEffect(() => { pageSinceRef.current = Date.now(); }, [pathname]);

    useLayoutEffect(() => {
        if (!run || run.shown) return;
        const stop = run.stops[run.index];

        const show = (el: HTMLElement | null) => {
            if (el) bringIntoView(el);
            wentForRef.current = null;
            shownAnyRef.current = true;
            setTarget(el);
            // The parts that are on the page now. One behind a tab that is not open is left out,
            // and a stop with none left gets no Elaborate button.
            const parts = el ? (stop.parts ?? []).filter((p) => findTarget(p.target, el) !== null) : [];
            setPartTarget(null);
            setRun({ ...run, shown: true, shownPath: pathname, parts, part: null });
        };

        // The target is not on the page: the stop is left out and the tour goes on without it.
        const skip = () => {
            const rest = withoutMissingStop(run);
            if (!rest || (!shownAnyRef.current && !hasPointingStop(rest.stops))) {
                if (!shownAnyRef.current) showToast('info', 'There is nothing on this page for the tour to point at yet.');
                // Stepping forward past the last stop is the end of the tour, as Done is.
                end(shownAnyRef.current && run.direction === 1);
                return;
            }
            wentForRef.current = null;
            setRun({ ...run, ...rest, shown: false });
        };

        if (stop.path !== undefined && !onPage(pathname, stop.path)) {
            // Went there already and was sent somewhere else: the page is not this person's to open.
            if (wentForRef.current === stop) { skip(); return; }
            wentForRef.current = stop;
            navigate(stop.path);
            return;
        }
        if (stop.target === null) { show(null); return; }

        const name = stop.target;
        const found = findTarget(name);
        if (found) { show(found); return; }
        const deadline = pageSinceRef.current + TARGET_WAIT_MS;
        if (Date.now() >= deadline) { skip(); return; }
        const timer = window.setInterval(() => {
            const el = findTarget(name);
            if (el) { window.clearInterval(timer); show(el); }
            else if (Date.now() >= deadline) { window.clearInterval(timer); skip(); }
        }, TARGET_POLL_MS);
        return () => window.clearInterval(timer);
    }, [run, pathname, navigate, end, showToast]);

    // Leaving the page of the stop in view by any other means (the browser's Back button) ends the tour.
    useEffect(() => {
        const current = runRef.current;
        if (current && current.shown && current.shownPath !== pathname) end(false);
    }, [pathname, end]);

    /** The part of the stop in view, when one is. */
    const part = run && run.shown && run.part !== null ? run.parts[run.part] ?? null : null;

    const value = useMemo<TourContextValue>(() => ({ active: run !== null, start, offerOf, loadRecords, dismissOffer, markOffered }),
        [run, start, offerOf, loadRecords, dismissOffer, markOffered]);

    return (
        <TourContext.Provider value={value}>
            {children}
            {run && (
                <TourOverlay
                    label={part ? run.stops[run.index].title : run.tour.label}
                    stop={run.shown ? (part ?? run.stops[run.index]) : null}
                    inPart={part !== null}
                    canElaborate={run.shown && part === null && run.parts.length > 0}
                    onElaborate={elaborate}
                    index={part ? run.part! : run.index}
                    count={part ? run.parts.length : run.stops.length}
                    target={run.shown ? (part ? partTarget : target) : null}
                    openerRef={openerRef}
                    onNext={next}
                    onBack={back}
                    onClose={close}
                    onTargetLost={targetLost}
                />
            )}
        </TourContext.Provider>
    );
};
