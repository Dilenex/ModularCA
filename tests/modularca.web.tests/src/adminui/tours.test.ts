import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Capabilities } from '@shared/generated';
import type { CaCapabilities, EffectiveCapabilities } from '@adminui/authz';
import { ALL_SCOPE, MINE_SCOPE, gateAllows } from '@adminui/scope';
import {
    ADMIN_CRASH_COURSE, CRASH_COURSE_OFFER_LEAD, CRASH_COURSE_OFFER_TEXT, QUICK_START_HREF, SELF_CRASH_COURSE, TOURS, tourById,
} from '@adminui/tours/tourDefinitions';
import {
    SCREEN_MARGIN, STOP_TEXT_MAX_WORDS, STOP_TEXT_MIN_WORDS, counterText, hasPointingStop, highlightBox, isLastStop, mayStartTour,
    offerState, onPage, partAfter, placeCard, stopsFor, tourPreferenceKey, tourRecord, unionBox, withoutMissingStop, wordCount, type TourStop,
} from '@adminui/tours/tourModel';

/**
 * The console's tours: page walkthroughs and the crash course. The overlay that draws a tour
 * needs a browser, which this project does not have; what is pinned here is everything a tour is
 * built from. The definitions are checked against the page sources, so a tour cannot go on
 * pointing at something a page no longer has, and the functions that decide which stops are
 * shown, in which order and where are called directly.
 */

const repo = resolve(__dirname, '../../../..');
const adminSrc = join(repo, 'modularca.adminui/src');

function sourceFiles(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sourceFiles(path);
        return entry.name.endsWith('.tsx') ? [path] : [];
    });
}

const pageSources = [adminSrc, join(repo, 'shared/common/src'), join(repo, 'shared/authenticated/src')]
    .flatMap(sourceFiles)
    .map((path) => ({ path, text: readFileSync(path, 'utf8').replace(/\r\n/g, '\n') }));

/** Every `data-tour="name"` a page source defines, with the files that define it. */
const marks = new Map<string, string[]>();
for (const { path, text } of pageSources) {
    for (const match of text.matchAll(/data-tour="([^"]*)"/g)) {
        marks.set(match[1], [...(marks.get(match[1]) ?? []), path]);
    }
}

const allStops = TOURS.flatMap((tour) => tour.stops.map((stop) => ({ tour: tour.id, stop })));
/** Every part of every stop: what a card's Elaborate button goes through. */
const allParts = allStops.flatMap(({ tour, stop }) => (stop.parts ?? []).map((part) => ({ tour, stop, part })));
// Line endings are normalized: a checkout on Windows has CRLF, and these tests match source text over several lines.
const read = (relative: string) => readFileSync(join(adminSrc, relative), 'utf8').replace(/\r\n/g, '\n');

afterEach(() => vi.unstubAllGlobals());

describe('the targets of the tours', () => {
    it('are each defined by a page source, so no stop points at a name nothing carries', () => {
        const undefinedTargets = allStops
            .filter(({ stop }) => stop.target !== null && !marks.has(stop.target))
            .map(({ tour, stop }) => `${tour}: ${stop.target}`);
        expect(undefinedTargets).toEqual([]);
        const undefinedParts = allParts
            .filter(({ part }) => !marks.has(part.target))
            .map(({ tour, part }) => `${tour}: ${part.target}`);
        expect(undefinedParts).toEqual([]);
    });

    it('are each used by a stop, so a mark left behind by a removed stop is found', () => {
        const used = new Set([...allStops.map(({ stop }) => stop.target), ...allParts.map(({ part }) => part.target)]);
        expect([...marks.keys()].filter((name) => !used.has(name))).toEqual([]);
    });

    it('are each defined once, as a plain lowercase name', () => {
        for (const [name, files] of marks) {
            expect(name, files.join(', ')).toMatch(/^[a-z][a-z0-9]*(-[a-z0-9]+)+$/);
            expect(files, name).toHaveLength(1);
        }
    });

    it('are written as literals, which is what lets the checks above read them', () => {
        const computed = pageSources.filter(({ text }) => /data-tour=\{/.test(text)).map(({ path }) => path);
        expect(computed).toEqual([]);
    });

    it('cover the first cut: pages on both sides of the console', () => {
        expect(marks.size).toBeGreaterThanOrEqual(20);
    });
});

describe('the text of the tours', () => {
    it('is 20 to 40 words on every stop', () => {
        for (const { tour, stop } of allStops) {
            const words = wordCount(stop.text);
            expect(words, `${tour} / ${stop.title}: ${words} words`).toBeGreaterThanOrEqual(STOP_TEXT_MIN_WORDS);
            expect(words, `${tour} / ${stop.title}: ${words} words`).toBeLessThanOrEqual(STOP_TEXT_MAX_WORDS);
        }
    });

    it('is 20 to 40 words on every part behind an Elaborate button, with a title', () => {
        expect(allParts.length).toBeGreaterThan(0);
        for (const { tour, stop, part } of allParts) {
            const words = wordCount(part.text);
            const where = `${tour} / ${stop.title} / ${part.title}: ${words} words`;
            expect(words, where).toBeGreaterThanOrEqual(STOP_TEXT_MIN_WORDS);
            expect(words, where).toBeLessThanOrEqual(STOP_TEXT_MAX_WORDS);
            expect(part.title.trim(), where).not.toBe('');
            expect(part.text, where).not.toMatch(/Modular CA|\b(enrolment|behaviour|licence|cancelled|organisation)/i);
        }
    });

    it('goes into the fields of the request form and the ways of supplying a key, on both sides', () => {
        for (const side of ['admin-request', 'self-request']) {
            const stops = TOURS.find((tour) => tour.id === side)!.stops;
            expect(stops.find((s) => s.target === 'request-profiles')!.parts!.map((p) => p.title))
                .toEqual(['Certificate Authority', 'Request Profile', 'Certificate Profile', 'Signing Profile']);
            expect(stops.find((s) => s.target === 'request-key')!.parts!.map((p) => p.title))
                .toEqual(['Paste CSR', 'Upload CSR File', 'Generate Key Pair']);
        }
        for (const course of TOURS.filter((tour) => tour.kind === 'course')) {
            expect(course.stops.find((s) => s.target === 'request-profiles')!.parts).toHaveLength(4);
        }
    });

    it('says of a table what can be done from it, to one row and to many, and not what its columns are', () => {
        const parts = allParts.filter(({ stop }) => stop.target === 'certificates-table').map(({ part }) => part);
        expect(parts.length).toBeGreaterThan(0);
        expect(parts.map((p) => p.target)).toContain('table-selection');
        expect(parts.find((p) => p.target === 'table-selection')!.text).toMatch(/many at once/);
    });

    it('moves through the parts of a stop and ends back on the stop', () => {
        expect(partAfter(0, 3, 1)).toBe(1);
        expect(partAfter(2, 3, 1)).toBeNull();
        expect(partAfter(1, 3, -1)).toBe(0);
        expect(partAfter(0, 3, -1)).toBe(0);
        expect(partAfter(0, 1, 1)).toBeNull();
    });

    it('is 20 to 40 words on the dashboard card that offers the crash course', () => {
        const words = wordCount(`${CRASH_COURSE_OFFER_LEAD} ${CRASH_COURSE_OFFER_TEXT}`);
        expect(words).toBeGreaterThanOrEqual(STOP_TEXT_MIN_WORDS);
        expect(words).toBeLessThanOrEqual(STOP_TEXT_MAX_WORDS);
    });

    it('counts words the way the rule means', () => {
        expect(wordCount('')).toBe(0);
        expect(wordCount('  one   two\nthree ')).toBe(3);
    });

    it('gives every stop a title, and names the product as one word', () => {
        for (const { tour, stop } of allStops) {
            expect(stop.title.trim(), tour).not.toBe('');
            expect(`${stop.title} ${stop.text}`).not.toMatch(/Modular CA/);
        }
    });

    it('uses American spelling', () => {
        const british = /\b(enrolment|behaviour|licence|cancelled|organisation|colour|authorise[ds]?)\b/i;
        for (const { tour, stop } of allStops) expect(`${stop.title} ${stop.text}`, tour).not.toMatch(british);
        expect(CRASH_COURSE_OFFER_TEXT).not.toMatch(british);
    });
});

describe('the shape of the tours', () => {
    it('gives every tour its own id and at least two stops', () => {
        expect(new Set(TOURS.map((t) => t.id)).size).toBe(TOURS.length);
        for (const tour of TOURS) {
            expect(tour.stops.length, tour.id).toBeGreaterThanOrEqual(2);
            expect(tourById(tour.id)).toBe(tour);
        }
        expect(tourById('no-such-tour')).toBeUndefined();
    });

    it('keeps a page walkthrough on its page: its stops name no page and each points at something', () => {
        for (const tour of TOURS.filter((t) => t.kind === 'page')) {
            for (const stop of tour.stops) {
                expect(stop.path, `${tour.id} / ${stop.title}`).toBeUndefined();
                expect(stop.target, `${tour.id} / ${stop.title}`).not.toBeNull();
            }
            expect(tour.remembered ?? false, tour.id).toBe(false);
        }
    });

    it('has a crash course for each side, remembered, ending on the docs Quick Start', () => {
        const courses = TOURS.filter((t) => t.kind === 'course');
        expect(courses.map((t) => [t.id, t.portal])).toEqual([[ADMIN_CRASH_COURSE, 'admin'], [SELF_CRASH_COURSE, 'user']]);
        for (const course of courses) {
            expect(course.remembered).toBe(true);
            const closing = course.stops[course.stops.length - 1];
            expect(closing.target).toBeNull();
            expect(closing.path).toBeUndefined();
            expect(closing.link?.href).toBe(QUICK_START_HREF);
            // Every other stop is on a named page and points at something there.
            for (const stop of course.stops.slice(0, -1)) {
                expect(stop.path, stop.title).toBeDefined();
                expect(stop.target, stop.title).not.toBeNull();
            }
        }
        expect(QUICK_START_HREF).toBe('/docs/quick-start');
    });

    it('sends the crash courses only to pages the navigation lists', async () => {
        // portal.ts reads the address the bundle was loaded under when it is first imported.
        vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
        const { adminNavSections, userNavSections } = await import('@adminui/nav');
        const paths = {
            admin: adminNavSections.flatMap((s) => s.items).map((i) => i.path),
            user: userNavSections.flatMap((s) => s.items).map((i) => i.path),
        };
        for (const tour of TOURS) {
            for (const stop of tour.stops) {
                if (stop.path !== undefined) expect(paths[tour.portal], `${tour.id} / ${stop.title}`).toContain(stop.path);
            }
        }
    });
});

describe('which stops a person sees', () => {
    const ca = (id: string, ...capabilities: CaCapabilities['capabilities']): CaCapabilities => ({
        id, label: id, name: id, isSshCa: false, spaceId: 's1', spaceName: 'Acme', spaceSlug: 'acme', capabilities,
    });
    const systemAdmin: EffectiveCapabilities = {
        system: [Capabilities.SystemManage, Capabilities.CaManage, Capabilities.CertRevoke, Capabilities.CertView, Capabilities.CertRequest, Capabilities.AuditView], cas: [],
    };
    const auditor: EffectiveCapabilities = { system: [], cas: [ca('acme-root', Capabilities.CertView, Capabilities.AuditView)] };
    const caAdmin: EffectiveCapabilities = { system: [], cas: [ca('acme-root', Capabilities.CaManage, Capabilities.CertRevoke, Capabilities.CertView, Capabilities.CertRequest)] };

    const adminCourse = tourById(ADMIN_CRASH_COURSE)!;

    async function adminStops(caps: EffectiveCapabilities): Promise<TourStop[]> {
        vi.stubGlobal('window', { location: { pathname: '/admin/dashboard', search: '' } });
        const { adminNavSections } = await import('@adminui/nav');
        // The same check the sidebar and the routes make: the gate of the page, under the scope.
        return stopsFor(adminCourse, adminNavSections, (gate) => gateAllows(caps, gate, ALL_SCOPE));
    }

    it('is the whole crash course for a system administrator', async () => {
        expect(await adminStops(systemAdmin)).toEqual(adminCourse.stops);
    });

    it('leaves out the pages an auditor cannot open, and keeps the closing stop', async () => {
        const stops = await adminStops(auditor);
        expect(stops.map((s) => s.path)).toEqual(['/dashboard', '/certificates', undefined]);
    });

    it('leaves System Health out for a CA administrator, who has every other page', async () => {
        const stops = await adminStops(caAdmin);
        expect(stops.map((s) => s.path)).toEqual(['/dashboard', '/authorities/manage', '/profiles', '/certificates/request', '/certificates', undefined]);
    });

    it('is the whole self-service crash course for a person who may request, and leaves the requester pages out for one who may not', async () => {
        vi.stubGlobal('window', { location: { pathname: '/user/dashboard', search: '' } });
        const { userNavSections } = await import('@adminui/nav');
        const course = tourById(SELF_CRASH_COURSE)!;
        const requester: EffectiveCapabilities = {
            system: [],
            cas: [{ id: 'a', label: 'a', name: 'a', isSshCa: false, spaceId: null, spaceName: '', spaceSlug: '', capabilities: [Capabilities.CertRequest] }],
            spaces: [],
        };
        expect(stopsFor(course, userNavSections, (gate) => gateAllows(requester, gate, MINE_SCOPE))).toEqual(course.stops);
        const auditor = stopsFor(course, userNavSections, (gate) => gateAllows({ system: [], cas: [] }, gate, MINE_SCOPE));
        expect(auditor.map((s) => s.path)).not.toContain('/request');
        expect(auditor.map((s) => s.path)).not.toContain('/certificates');
        expect(auditor.map((s) => s.path)).toContain('/authorities');
    });

    it('leaves out a stop on a page the navigation does not list, and never a walkthrough stop', () => {
        const tour = { ...adminCourse, stops: [{ path: '/nowhere', target: 'x-y', title: 'T', text: 't' }, ...adminCourse.stops.slice(-1)] };
        const stops = stopsFor(tour, [{ items: [{ path: '/dashboard' }] }], () => true);
        expect(stops).toEqual(adminCourse.stops.slice(-1));
        expect(hasPointingStop(stops)).toBe(false);

        const walkthrough = tourById('admin-dashboard')!;
        expect(stopsFor(walkthrough, [], () => false)).toEqual(walkthrough.stops);
        expect(hasPointingStop(walkthrough.stops)).toBe(true);
    });
});

describe('a stop whose target is not on the page', () => {
    const stop = (title: string): TourStop => ({ target: `t-${title}`, title, text: '' });
    const [a, b, c] = [stop('a'), stop('b'), stop('c')];

    it('is dropped going forward, and the next stop takes its place', () => {
        expect(withoutMissingStop({ stops: [a, b, c], index: 1, direction: 1 })).toEqual({ stops: [a, c], index: 1, direction: 1 });
        expect(withoutMissingStop({ stops: [a, b, c], index: 0, direction: 1 })).toEqual({ stops: [b, c], index: 0, direction: 1 });
    });

    it('ends the tour when it was the last one going forward', () => {
        expect(withoutMissingStop({ stops: [a, b, c], index: 2, direction: 1 })).toBeNull();
    });

    it('is dropped going back, and the stop before it is shown', () => {
        expect(withoutMissingStop({ stops: [a, b, c], index: 1, direction: -1 })).toEqual({ stops: [a, c], index: 0, direction: -1 });
    });

    it('turns the tour around when it was the first one going back', () => {
        expect(withoutMissingStop({ stops: [a, b, c], index: 0, direction: -1 })).toEqual({ stops: [b, c], index: 0, direction: 1 });
    });

    it('ends the tour when it was the only one', () => {
        expect(withoutMissingStop({ stops: [a], index: 0, direction: 1 })).toBeNull();
        expect(withoutMissingStop({ stops: [a], index: 0, direction: -1 })).toBeNull();
    });

    it('can never leave a tour stuck: dropping stops one after another always ends', () => {
        for (const direction of [1, -1] as const) {
            let position: ReturnType<typeof withoutMissingStop> = { stops: [a, b, c], index: 1, direction };
            let steps = 0;
            while (position && steps < 10) { position = withoutMissingStop(position); steps++; }
            expect(position).toBeNull();
            expect(steps).toBeLessThanOrEqual(3);
        }
    });
});

describe('the card of a stop', () => {
    it('counts from one and says Done on the last stop', () => {
        expect(counterText(2, 6)).toBe('3 of 6');
        expect(isLastStop(4, 6)).toBe(false);
        expect(isLastStop(5, 6)).toBe(true);
        expect(isLastStop(0, 1)).toBe(true);
    });

    it('knows the page a stop is on, with or without a trailing slash', () => {
        expect(onPage('/certificates', '/certificates')).toBe(true);
        expect(onPage('/certificates/', '/certificates')).toBe(true);
        expect(onPage('/certificates/request', '/certificates')).toBe(false);
        expect(onPage('/', '/dashboard')).toBe(false);
    });

    const viewport = { width: 1280, height: 800 };
    const card = { width: 352, height: 230 };
    const onScreen = (place: { top: number; left: number }) => {
        expect(place.top).toBeGreaterThanOrEqual(SCREEN_MARGIN);
        expect(place.left).toBeGreaterThanOrEqual(SCREEN_MARGIN);
        expect(place.top + card.height).toBeLessThanOrEqual(viewport.height - SCREEN_MARGIN);
        expect(place.left + card.width).toBeLessThanOrEqual(viewport.width - SCREEN_MARGIN);
    };

    it('goes under the highlight when there is room, above it when there is not', () => {
        const under = placeCard({ top: 100, left: 300, width: 400, height: 80 }, card, viewport);
        expect(under).toEqual({ top: 192, left: 300 });
        const above = placeCard({ top: 600, left: 300, width: 400, height: 150 }, card, viewport);
        expect(above.top).toBe(600 - 12 - card.height);
        onScreen(under);
        onScreen(above);
    });

    it('goes beside a highlight as tall as the screen, and over its corner when there is no room at all', () => {
        const beside = placeCard({ top: 6, left: 20, width: 500, height: 788 }, card, viewport);
        expect(beside.left).toBe(532);
        const over = placeCard({ top: 6, left: 6, width: 1268, height: 788 }, card, viewport);
        onScreen(beside);
        onScreen(over);
    });

    it('is in the middle of the screen for a stop that points at nothing', () => {
        expect(placeCard(null, card, viewport)).toEqual({ top: 285, left: 464 });
    });

    it('is on the screen wherever the highlight is, on a phone too', () => {
        const phone = { width: 390, height: 700 };
        for (const top of [-400, 0, 300, 650, 2000]) {
            for (const left of [-50, 0, 200, 380]) {
                const place = placeCard(highlightBox({ top, left, width: 300, height: 120 }, phone), card, phone);
                expect(place.top).toBeGreaterThanOrEqual(SCREEN_MARGIN);
                expect(place.left).toBeGreaterThanOrEqual(SCREEN_MARGIN);
                expect(place.left + card.width).toBeLessThanOrEqual(phone.width - SCREEN_MARGIN);
                expect(place.top + card.height).toBeLessThanOrEqual(phone.height - SCREEN_MARGIN);
            }
        }
    });

    it('draws the highlight a little larger than its target and never beyond the screen', () => {
        expect(highlightBox({ top: 100, left: 200, width: 300, height: 50 }, viewport)).toEqual({ top: 94, left: 194, width: 312, height: 62 });
        const tall = highlightBox({ top: -500, left: 0, width: 1280, height: 3000 }, viewport);
        expect(tall).toEqual({ top: 6, left: 6, width: 1268, height: 788 });
    });

    it('a group stop goes round every element of its name: the Dashboard\'s counters, not the first alone', () => {
        expect(unionBox([])).toBeNull();
        expect(unionBox([
            { top: 100, left: 20, width: 200, height: 120 },
            { top: 100, left: 236, width: 200, height: 120 },
            { top: 236, left: 20, width: 200, height: 120 },
        ])).toEqual({ top: 100, left: 20, width: 416, height: 256 });
        const stop = tourById('admin-dashboard')!.stops.find((s) => s.target === 'dashboard-stats')!;
        expect(stop.group).toBe(true);
        const dashboard = read('pages/Dashboard.tsx');
        expect(dashboard).toContain('nodes[t.id] = <div data-tour="dashboard-stats" className="grid">{t.node}</div>;');
    });
});

describe('starting a tour', () => {
    it('is refused while another runs, while a dialog is open, and while something covers the button', () => {
        expect(mayStartTour({ running: false, modalOpen: false, triggerCovered: false })).toBe(true);
        expect(mayStartTour({ running: true, modalOpen: false, triggerCovered: false })).toBe(false);
        expect(mayStartTour({ running: false, modalOpen: true, triggerCovered: false })).toBe(false);
        expect(mayStartTour({ running: false, modalOpen: false, triggerCovered: true })).toBe(false);
    });

    it('checks for an open dialog and a covered button before anything else', () => {
        const provider = read('components/tour/TourProvider.tsx');
        expect(provider).toContain("mayStartTour({ running: runRef.current !== null, modalOpen: modalDialogOpen(), triggerCovered: covered(opener) })");
        expect(provider).toContain(`document.querySelector('[aria-modal="true"]')`);
        expect(provider).toContain('document.elementFromPoint(x, y)');
    });
});

describe('remembering the crash course offer', () => {
    it('keeps the record on the server, under the account\'s preferences, and not in this browser', () => {
        expect(tourPreferenceKey(ADMIN_CRASH_COURSE)).toBe('tour:admin-crash-course');
        const provider = read('components/tour/TourProvider.tsx');
        expect(provider).toContain("apiGet<Record<string, unknown>>('/api/v1/me/preferences'");
        expect(provider).toContain('apiPut(`/api/v1/me/preferences/${encodeURIComponent(tourPreferenceKey(tourId))}`');
        for (const file of ['TourProvider.tsx', 'TourOverlay.tsx', 'TourOffer.tsx', 'WalkthroughButton.tsx']) {
            expect(read(`components/tour/${file}`), file).not.toMatch(/localStorage|sessionStorage/);
        }
    });

    it('records when, and which of declined, started and finished', () => {
        expect(tourRecord('dismissed', new Date('2026-11-16T10:00:00Z'))).toEqual({ state: 'dismissed', at: '2026-11-16T10:00:00.000Z' });
    });

    it('offers once: not before the server has answered, and not after any record', () => {
        expect(offerState(null, ADMIN_CRASH_COURSE)).toBe('loading');
        expect(offerState({}, ADMIN_CRASH_COURSE)).toBe('offer');
        expect(offerState({ 'table:certificates': {} }, ADMIN_CRASH_COURSE)).toBe('offer');
        for (const state of ['dismissed', 'started', 'completed'] as const) {
            expect(offerState({ 'tour:admin-crash-course': tourRecord(state, new Date()) }, ADMIN_CRASH_COURSE)).toBe('seen');
        }
        // One side's record says nothing about the other side's course.
        expect(offerState({ 'tour:admin-crash-course': tourRecord('dismissed', new Date()) }, SELF_CRASH_COURSE)).toBe('offer');
    });

    it('offers in one sign-in only: the first in which it is shown, through a reload, and never after', () => {
        const signIn = '2026-12-18T08:00:00Z';
        const offered = { 'tour:admin-crash-course': tourRecord('offered', new Date(), signIn) };
        expect(tourRecord('offered', new Date('2026-12-18T09:00:00Z'), signIn)).toEqual({ state: 'offered', at: '2026-12-18T09:00:00.000Z', signIn });
        expect(offerState(offered, ADMIN_CRASH_COURSE, signIn)).toBe('offer');
        expect(offerState(offered, ADMIN_CRASH_COURSE, '2026-12-19T08:00:00Z')).toBe('seen');
        // Without the sign-in it was shown in, it is not shown again.
        expect(offerState(offered, ADMIN_CRASH_COURSE, null)).toBe('seen');
        expect(offerState({ 'tour:admin-crash-course': tourRecord('offered', new Date(), null) }, ADMIN_CRASH_COURSE, null)).toBe('seen');
    });

    it('records the offer when the card is shown, with the sign-in it belongs to', () => {
        const offer = read('components/tour/TourOffer.tsx');
        expect(offer).toContain('useEffect(() => { if (offered) markOffered(tourId); }, [offered, tourId, markOffered]);');
        const provider = read('components/tour/TourProvider.tsx');
        expect(provider).toContain("apiGet<{ lastLoginAt?: string | null }>('/api/v1/account'");
        expect(provider).toContain("remember(tourId, 'offered')");
    });

    it('does not offer what could not be dismissed for good', () => {
        expect(offerState('unavailable', ADMIN_CRASH_COURSE)).toBe('seen');
    });

    it('is a card that only offers: it starts nothing by itself, in the informational tone', () => {
        const offer = read('components/tour/TourOffer.tsx');
        expect(offer).toContain('bg-info-soft border border-info/40');
        expect(offer).toContain('text-info');
        // The only call that starts the course is in a click handler.
        expect(offer.match(/start\(/g)).toHaveLength(1);
        expect(offer).toContain('onClick={(e) => { start(tourId, e.currentTarget); }}');
    });
});

describe('the overlay and focus', () => {
    const overlay = read('components/tour/TourOverlay.tsx');
    const code = overlay.slice(overlay.indexOf('const TourOverlay'));

    it('moves focus when a stop opens or closes and when the tour closes, and at no other time', () => {
        expect(code).toContain(`    useEffect(() => {
        if (stopKey) cardRef.current?.focus();
        else layerRef.current?.focus();
    }, [stopKey]);`);
        // Every other .focus() is in the cleanup that runs when the tour closes, or in a key handler.
        const focusEffects = code.split('useEffect(').slice(1).filter((body) => /\.focus\(\)/.test(body.slice(0, body.indexOf('\n    }, ['))));
        const deps = focusEffects.map((body) => /\n    \}, \[(.*)\]\);/.exec(body)![1]);
        expect(deps).toEqual(['stopKey', 'openerRef', '']);
    });

    it('reads the callbacks it was given through refs, so no effect depends on one', () => {
        expect(code).toContain('onCloseRef.current = onClose;');
        expect(code).toContain('onTargetLostRef.current = onTargetLost;');
        for (const match of code.matchAll(/\n    \}, \[(.*)\]\);/g)) {
            expect(match[1]).not.toMatch(/on[A-Z]/);
        }
    });

    it('is a labelled, described modal dialog, new for each stop, with real buttons', () => {
        expect(code).toContain('<div key={stopKey} ref={cardRef} tabIndex={-1} role="dialog" aria-modal="true"');
        expect(code).toContain('aria-labelledby={titleId} aria-describedby={textId}');
        expect(code).toContain('<h2 id={titleId}');
        expect(code).toContain('<p id={textId}');
        expect(code.match(/<button type="button"/g)).toHaveLength(4);
        expect(code).toContain("{last ? 'Done' : 'Next'}");
    });

    it('offers Elaborate only on a stop with parts on the page, and a way back from a part', () => {
        expect(code).toContain('{canElaborate && <button type="button" onClick={onElaborate} className={actionButton}>Elaborate</button>}');
        expect(code).toContain("{inPart ? 'Back to section' : 'Close'}");
        const provider = read('components/tour/TourProvider.tsx');
        expect(provider).toContain('canElaborate={run.shown && part === null && run.parts.length > 0}');
        // A part that is not on the page when its stop is shown is left out.
        expect(provider).toContain('(stop.parts ?? []).filter((p) => findTarget(p.target, el) !== null)');
        // Close and Escape lead out of the parts first, and only then out of the tour.
        expect(provider).toContain('if (current && current.shown && current.part !== null) { showPart(current, null, 1); return; }');
    });

    it('closes on Escape and keeps Tab within the card', () => {
        expect(code).toContain("if (e.key === 'Escape') {");
        expect(code).toContain('onCloseRef.current();');
        expect(code).toContain("if (e.key !== 'Tab') return;");
        expect(code).toContain("document.addEventListener('keydown', onKey, true);");
    });

    it('honors a request for less motion', () => {
        const css = read('index.css');
        expect(css).toContain('@media (prefers-reduced-motion: reduce) { .tour-highlight { transition: none; } }');
        expect(read('components/tour/TourProvider.tsx')).toContain("behavior: 'instant' as ScrollBehavior");
    });

    it('follows the dark-mode hover rule', () => {
        for (const file of ['TourProvider.tsx', 'TourOverlay.tsx', 'TourOffer.tsx', 'WalkthroughButton.tsx']) {
            expect(read(`components/tour/${file}`), file).not.toContain('dark:hover:text-gray-900');
        }
    });
});

describe('a tour points and never acts', () => {
    it('has nothing in it that clicks, submits or dispatches on the page', () => {
        for (const file of ['TourProvider.tsx', 'TourOverlay.tsx', 'TourOffer.tsx', 'WalkthroughButton.tsx']) {
            const source = read(`components/tour/${file}`);
            expect(source, file).not.toMatch(/\.click\(\)|\.submit\(\)|dispatchEvent|requestSubmit/);
            expect(source, file).not.toMatch(/apiPost|apiDelete|WithMfa|requireStepUp/);
        }
    });

    it('writes one thing only: the record of the tour', () => {
        const provider = read('components/tour/TourProvider.tsx');
        expect(provider.match(/apiPut\(/g)).toHaveLength(1);
    });
});
