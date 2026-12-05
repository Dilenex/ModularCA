import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    NO_SPACE, RELATION_LONG, RELATION_SHORT, blockerOf, cannotRunCount, caSummary, curveEmphasis, curvePath, curveStyle, filterCas, groupScrollTop, groupSize, inSpace,
    isBoxInView, isGroupStart, nextOrderBy, orderForProtocol, pageScrollTop, pinsSelected, positionLine, relationState, relationsOf,
    selectionAnnouncement, spaceOptions, systemServes, toMapCa, usageCount, usageLine, viewWindow, withSelected,
    type MapCa, type RelationState,
} from '@adminui/pages/protocolMapModel';

/**
 * The map on the Protocol Configuration page: which CA runs which protocol.
 *
 * The first half covers the pure module the map draws from. The second half reads the component's
 * source, because this project has no browser: it can say that the nodes are buttons, that the
 * drawing is hidden from assistive technology, that a state is told by line style and by words,
 * that nothing listens for the wheel, and that the narrow layout is a list. It cannot say where a
 * curve ends on the screen, whether the column snaps as intended, or how any of it looks.
 */

const ROOT = resolve(__dirname, '../../../..');
// Line endings are normalized: a checkout on Windows has CRLF.
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');
const words = (text: string): number => text.trim().split(/\s+/).length;

const PROTOCOLS = ['EST', 'SCEP', 'CMP', 'ACME', 'OCSP', 'MSAE'] as const;
const ALL_ON = [...PROTOCOLS];

const ca = (id: string, enabled: string[], extra: Partial<MapCa> = {}): MapCa => ({
    id, name: `CA ${id}`, spaceId: 's1', spaceName: 'Space One',
    rows: enabled.map((protocol) => ({ protocol, enabled: true })),
    ...extra,
});

describe('the state of one CA and one protocol', () => {
    it('is served when the CA has it enabled and the instance has it switched on', () => {
        expect(relationState([{ protocol: 'ACME', enabled: true }], 'ACME', ALL_ON)).toBe('served');
    });

    it('is not served when the CA has it enabled and the instance has it switched off', () => {
        expect(relationState([{ protocol: 'SCEP', enabled: true }], 'SCEP', ['ACME'])).toBe('notServed');
    });

    it('is off for a row that is disabled, and for no row at all while the protocol is on', () => {
        expect(relationState([{ protocol: 'EST', enabled: false }], 'EST', ALL_ON)).toBe('off');
        expect(relationState([], 'EST', ALL_ON)).toBe('off');
        expect(relationState([{ protocol: 'EST', enabled: false }], 'EST', ['ACME'])).toBe('off');
    });

    it('is unreported, never "off", for no row while the protocol is off instance-wide: the server leaves such rows out', () => {
        expect(relationState([], 'SCEP', ['ACME'])).toBe('unreported');
    });

    it('treats a list of instance protocols that could not be read as hiding nothing', () => {
        expect(systemServes('SCEP', null)).toBe(true);
        expect(relationState([{ protocol: 'SCEP', enabled: true }], 'SCEP', null)).toBe('served');
        expect(relationState([], 'SCEP', null)).toBe('off');
    });

    it('matches a protocol name whatever its case', () => {
        expect(relationState([{ protocol: 'acme', enabled: true }], 'ACME', ALL_ON)).toBe('served');
        expect(systemServes('acme', ['ACME'])).toBe(true);
    });

    it('cannot run, never served, when the server gives a reason; off instance-wide still says not served', () => {
        const noAuth = { reason: 'EstNoAuthentication', message: 'EST on this CA has neither method on.' };
        const rows = [{ protocol: 'EST', enabled: true, blockers: [noAuth] }];
        expect(relationState(rows, 'EST', ALL_ON)).toBe('cannotRun');
        expect(relationState(rows, 'EST', ['ACME'])).toBe('notServed');
        expect(relationState([{ protocol: 'EST', enabled: false, blockers: [noAuth] }], 'EST', ALL_ON)).toBe('off');
        expect(relationState([{ protocol: 'EST', enabled: true, blockers: [] }], 'EST', ALL_ON)).toBe('served');
        expect(blockerOf(rows, 'est')).toEqual(noAuth);
        expect(blockerOf(rows, 'ACME')).toBeNull();
    });

    it('counts the CAs that cannot run a protocol among those that use it', () => {
        const stuck = ca('2', []);
        stuck.rows = [{ protocol: 'SCEP', enabled: true, blockers: [{ reason: 'ScepRequiresRsaKey', message: 'x' }] }];
        const cas = [ca('1', ['SCEP']), stuck];
        expect(usageCount(cas, 'SCEP', ALL_ON)).toBe(2);
        expect(cannotRunCount(cas, 'SCEP', ALL_ON)).toBe(1);
        expect(cannotRunCount(cas, 'SCEP', ['ACME'])).toBe(0);
    });
});

describe('how a state is drawn and said', () => {
    it('draws a solid curve when served, a dotted one when unable to run, a dashed one when not served, and none otherwise', () => {
        expect(curveStyle('served')).toEqual({ dash: null });
        expect(curveStyle('cannotRun')?.dash).toMatch(/^\d+ \d+$/);
        expect(curveStyle('notServed')?.dash).toMatch(/^\d+ \d+$/);
        expect(curveStyle('cannotRun')?.dash).not.toBe(curveStyle('notServed')?.dash);
        expect(curveStyle('off')).toBeNull();
        expect(curveStyle('unreported')).toBeNull();
    });

    it('has different words for every state, short and long', () => {
        const states: RelationState[] = ['served', 'cannotRun', 'notServed', 'off', 'unreported'];
        expect(new Set(states.map((s) => RELATION_SHORT[s])).size).toBe(5);
        expect(new Set(states.map((s) => RELATION_LONG[s])).size).toBe(5);
        expect(RELATION_SHORT.notServed).toBe('Not served');
        expect(RELATION_SHORT.cannotRun).toBe('Cannot run');
        expect(RELATION_LONG.notServed).toContain('switched off instance-wide');
    });

    it('says a protocol that cannot run in the CA\'s sentence, and its reason when it is selected', () => {
        const stuck = ca('9', ['ACME']);
        stuck.rows.push({ protocol: 'EST', enabled: true, blockers: [{ reason: 'EstNoAuthentication', message: 'Turn one on.' }] });
        expect(caSummary(stuck, ['EST', 'ACME'], ALL_ON)).toBe('Enabled and served: ACME. Enabled but cannot run on this CA: EST.');
        expect(selectionAnnouncement({ ca: stuck, protocol: 'EST', protocols: PROTOCOLS, systemProtocols: ALL_ON, listed: [stuck] }))
            .toBe('EST settings for CA 9 are open below. It cannot run there: Turn one on.');
        expect(selectionAnnouncement({ ca: stuck, protocol: 'ACME', protocols: PROTOCOLS, systemProtocols: ALL_ON, listed: [stuck] }))
            .toBe('ACME settings for CA 9 are open below.');
        expect(selectionAnnouncement({ ca: null, protocol: 'EST', protocols: PROTOCOLS, systemProtocols: ALL_ON, listed: [stuck] }))
            .toContain('1 of 1 CA uses EST. 1 of them cannot run it.');
    });

    it('says a CA\'s protocols and their states in one sentence per state', () => {
        const one = ca('1', ['ACME', 'EST', 'SCEP']);
        expect(caSummary(one, PROTOCOLS, ['EST', 'CMP', 'ACME', 'OCSP'])).toBe(
            'Enabled and served: EST, ACME. Enabled but not served, switched off instance-wide: SCEP. '
            + 'Not enabled: CMP, OCSP. Not reported while switched off instance-wide: MSAE.');
        expect(caSummary(ca('2', []), PROTOCOLS, ALL_ON)).toBe('Not enabled: EST, SCEP, CMP, ACME, OCSP, MSAE.');
    });

    it('lists each protocol with its state in the order given', () => {
        expect(relationsOf(ca('1', ['ACME']), ['ACME', 'EST'], ALL_ON)).toEqual([
            { protocol: 'ACME', state: 'served' }, { protocol: 'EST', state: 'off' },
        ]);
    });
});

describe('a CA of the hierarchy as the map reads it', () => {
    const raw = {
        id: 'a', name: 'Issuing A', spaceId: 's1', spaceName: 'Space One',
        protocolConfigs: [{ protocol: 'acme', enabled: true }, { protocol: 'EST', enabled: false }],
    };

    it('takes its protocols from the hierarchy, in upper case', () => {
        expect(toMapCa(raw)).toEqual({
            id: 'a', name: 'Issuing A', spaceId: 's1', spaceName: 'Space One',
            rows: [{ protocol: 'ACME', enabled: true }, { protocol: 'EST', enabled: false }],
        });
    });

    it('prefers rows loaded since, so a save shows in the map', () => {
        expect(toMapCa(raw, [{ protocol: 'EST', enabled: true }]).rows).toEqual([{ protocol: 'EST', enabled: true }]);
        expect(toMapCa(raw, []).rows).toEqual([]);
        expect(toMapCa(raw, null).rows).toHaveLength(2);
    });

    it('carries the server\'s reasons a protocol cannot run, and nothing for a row without any', () => {
        const advisory = { reason: 'ProtocolProfilesNotAssigned', message: 'ACME on this CA has no profile.' };
        const withReasons = { ...raw, protocolConfigs: [{ protocol: 'ACME', enabled: true, advisories: [advisory, { reason: 1 }] }, { protocol: 'EST', enabled: true, advisories: [] }] };
        expect(toMapCa(withReasons).rows).toEqual([
            { protocol: 'ACME', enabled: true, blockers: [advisory] },
            { protocol: 'EST', enabled: true },
        ]);
        expect(relationState(toMapCa(withReasons).rows, 'ACME', ALL_ON)).toBe('cannotRun');
    });

    it('survives a CA with nothing on it', () => {
        expect(toMapCa({ certificateId: 'c' })).toEqual({ id: 'c', name: 'c', spaceId: null, spaceName: '', rows: [] });
    });
});

describe('the CA column', () => {
    const cas = [
        ca('1', ['ACME']),
        ca('2', ['SCEP'], { spaceId: 's2', spaceName: 'Beta' }),
        ca('3', ['SCEP', 'ACME'], { spaceId: null, spaceName: '' }),
        ca('4', [], { name: 'Devices issuing' }),
    ];

    it('offers each space once, by name, and says whether a CA has none', () => {
        expect(spaceOptions(cas)).toEqual({ spaces: [{ id: 's2', name: 'Beta' }, { id: 's1', name: 'Space One' }], hasUnspaced: true });
        expect(spaceOptions([cas[0]]).hasUnspaced).toBe(false);
    });

    it('narrows to one space, to the CAs of no space, or not at all', () => {
        expect(filterCas(cas, 's1', '').map((c) => c.id)).toEqual(['1', '4']);
        expect(filterCas(cas, NO_SPACE, '').map((c) => c.id)).toEqual(['3']);
        expect(filterCas(cas, '', '').map((c) => c.id)).toEqual(['1', '2', '3', '4']);
        expect(inSpace(cas[1], 's1')).toBe(false);
    });

    it('filters by the CA\'s name or its space\'s name, whatever the case', () => {
        expect(filterCas(cas, '', ' devices ').map((c) => c.id)).toEqual(['4']);
        expect(filterCas(cas, '', 'beta').map((c) => c.id)).toEqual(['2']);
        expect(filterCas(cas, 's1', 'beta')).toEqual([]);
    });

    it('puts the CAs that have the selected protocol first, each part in its own order', () => {
        expect(orderForProtocol(cas, 'SCEP', ALL_ON).map((c) => c.id)).toEqual(['2', '3', '1', '4']);
        expect(orderForProtocol(cas, null, ALL_ON)).toBe(cas);
        expect(usageCount(cas, 'SCEP', ALL_ON)).toBe(2);
    });

    it('counts a CA that has the protocol enabled while it is off instance-wide as using it', () => {
        expect(usageCount(cas, 'SCEP', ['ACME'])).toBe(2);
        expect(orderForProtocol(cas, 'SCEP', ['ACME']).map((c) => c.id)).toEqual(['2', '3', '1', '4']);
    });

    it('says how many use the protocol', () => {
        expect(usageLine(12, 40, 'SCEP', true)).toBe('12 of 40 CAs use SCEP; they are listed first.');
        expect(usageLine(1, 40, 'SCEP', true)).toBe('1 of 40 CAs uses SCEP; they are listed first.');
        expect(usageLine(3, 3, 'ACME', true)).toBe('3 of 3 CAs use ACME.');
        expect(usageLine(0, 5, 'CMP', true)).toBe('None of the 5 CAs listed uses CMP.');
        expect(usageLine(0, 0, 'CMP', true)).toBe('No CA is listed, so none uses CMP.');
    });

    it('says so when the protocol is off instance-wide, in words', () => {
        expect(usageLine(0, 5, 'SCEP', false)).toContain('switched off instance-wide');
        expect(usageLine(0, 5, 'SCEP', false)).toContain('not reported');
        expect(usageLine(2, 5, 'SCEP', false)).toBe('2 of 5 CAs have SCEP enabled, but it is switched off instance-wide and not served.');
    });

    it('orders by the protocol picked first, keeps that order when a CA is then picked, and drops it for another protocol', () => {
        expect(nextOrderBy(null, '', 'SCEP')).toBe('SCEP');
        expect(nextOrderBy('SCEP', 'ca', 'SCEP')).toBe('SCEP');
        expect(nextOrderBy('SCEP', 'ca', 'ACME')).toBeNull();
        expect(nextOrderBy(null, 'ca', 'SCEP')).toBeNull();
        expect(nextOrderBy('SCEP', 'ca', null)).toBeNull();
        expect(nextOrderBy('SCEP', '', 'ACME')).toBe('ACME');
    });

    it('repeats the selected CA above the column only while its own row is out of view', () => {
        expect(pinsSelected('3', ['1', '2', '3'], true)).toBe(false); // selected where it stands
        expect(pinsSelected('3', ['5', '6'], true)).toBe(true); // the column moved to another group
        expect(pinsSelected('3', [], true)).toBe(true); // a filter left it out
        expect(pinsSelected('', ['1'], true)).toBe(false);
        expect(pinsSelected('3', [], false)).toBe(false); // nothing measured yet
    });

    it('keeps a selected CA the filters left out in the narrow list', () => {
        const filtered = filterCas(cas, 's2', '');
        expect(withSelected(filtered, cas[0]).map((c) => c.id)).toEqual(['1', '2']);
        expect(withSelected(filtered, cas[1])).toBe(filtered);
        expect(withSelected(filtered, null)).toBe(filtered);
    });
});

describe('paging the CA column by groups', () => {
    const ROW = 44;
    const VIEW = 352; // eight rows

    it('sizes a group by how many rows fit, and never below one', () => {
        expect(groupSize(VIEW, ROW)).toBe(8);
        expect(groupSize(351.6, ROW)).toBe(8); // a sub-pixel short of eight rows is still eight
        expect(groupSize(300, ROW)).toBe(6);
        expect(groupSize(10, ROW)).toBe(1);
        expect(groupSize(0, 0)).toBe(1);
    });

    it('snaps at the first row of each group', () => {
        expect([0, 1, 7, 8, 16].map((i) => isGroupStart(i, 8))).toEqual([true, false, false, true, true]);
    });

    it('says which rows are in view', () => {
        expect(positionLine(viewWindow(8 * ROW, ROW, VIEW, 40), 40)).toBe('CAs 9–16 of 40');
        expect(positionLine(viewWindow(0, ROW, VIEW, 40), 40)).toBe('CAs 1–8 of 40');
        expect(positionLine(viewWindow(0, ROW, VIEW, 3), 3)).toBe('CAs 1–3 of 3');
        expect(positionLine(viewWindow(0, ROW, VIEW, 1), 1)).toBe('CA 1 of 1');
        expect(positionLine(viewWindow(0, ROW, VIEW, 0), 0)).toBe('No CAs');
    });

    it('reads the clamped end of a list whose last group is short', () => {
        // 43 rows: the browser stops at row 36, where the last eight are in view.
        expect(viewWindow(35 * ROW, ROW, VIEW, 43)).toEqual({ first: 36, last: 43 });
        // An overshoot while the column settles is not reported past the end.
        expect(viewWindow(99 * ROW, ROW, VIEW, 43)).toEqual({ first: 36, last: 43 });
    });

    it('moves by a group with the previous and next buttons, and has nowhere to go at either end', () => {
        expect(pageScrollTop(0, ROW, VIEW, 40, 1)).toBe(8 * ROW);
        expect(pageScrollTop(8 * ROW, ROW, VIEW, 40, -1)).toBe(0);
        expect(pageScrollTop(0, ROW, VIEW, 40, -1)).toBeNull();
        expect(pageScrollTop(32 * ROW, ROW, VIEW, 40, 1)).toBeNull();
        expect(pageScrollTop(0, ROW, VIEW, 5, 1)).toBeNull();
        expect(pageScrollTop(0, 0, 0, 40, 1)).toBeNull();
    });

    it('stops the last move at the end of the list, and comes back to a group start from there', () => {
        expect(pageScrollTop(32 * ROW, ROW, VIEW, 43, 1)).toBe(35 * ROW);
        expect(pageScrollTop(35 * ROW, ROW, VIEW, 43, 1)).toBeNull();
        expect(pageScrollTop(35 * ROW, ROW, VIEW, 43, -1)).toBe(32 * ROW);
        expect(pageScrollTop(32 * ROW, ROW, VIEW, 43, -1)).toBe(24 * ROW);
    });

    it('shows the whole group of a row reached with the keyboard', () => {
        expect(groupScrollTop(0, 8, ROW)).toBe(0);
        expect(groupScrollTop(7, 8, ROW)).toBe(0);
        expect(groupScrollTop(8, 8, ROW)).toBe(8 * ROW);
        expect(groupScrollTop(19, 8, ROW)).toBe(16 * ROW);
    });
});

describe('the curves', () => {
    const view = { top: 44, left: 0, width: 300, height: 352 };

    it('are drawn to a CA whose middle is inside the column, and to no other', () => {
        expect(isBoxInView({ top: 44, left: 0, width: 300, height: 40 }, view)).toBe(true);
        expect(isBoxInView({ top: 370, left: 0, width: 300, height: 40 }, view)).toBe(true); // its middle, at 390, is above the column's end at 396
        expect(isBoxInView({ top: 380, left: 0, width: 300, height: 40 }, view)).toBe(false);
        expect(isBoxInView({ top: 10, left: 0, width: 300, height: 40 }, view)).toBe(false);
        expect(isBoxInView({ top: 350, left: 0, width: 300, height: 40 }, view)).toBe(true);
    });

    it('run from the middle of the CA\'s right edge to the middle of the protocol\'s left edge, level at both ends', () => {
        const d = curvePath({ top: 10, left: 0, width: 100, height: 40 }, { top: 200, left: 300, width: 80, height: 60 });
        expect(d).toBe('M 100 30 C 200 30, 200 230, 300 230');
    });

    it('keep a bend when the columns are close together', () => {
        expect(curvePath({ top: 0, left: 0, width: 100, height: 20 }, { top: 0, left: 120, width: 50, height: 20 })).toBe('M 100 10 C 124 10, 96 10, 120 10');
    });

    it('are faint with nothing selected, strong for the selected CA, and faded beside it', () => {
        expect(curveEmphasis('', null, 'a', 'ACME')).toBe('overview');
        expect(curveEmphasis('a', null, 'a', 'ACME')).toBe('strong');
        expect(curveEmphasis('a', null, 'b', 'ACME')).toBe('faded');
        expect(curveEmphasis('a', 'SCEP', 'a', 'ACME')).toBe('strong');
    });

    it('are strong for a protocol selected with no CA', () => {
        expect(curveEmphasis('', 'SCEP', 'a', 'SCEP')).toBe('strong');
        expect(curveEmphasis('', 'SCEP', 'a', 'ACME')).toBe('faded');
    });
});

describe('what is announced when the selection changes', () => {
    const one = ca('1', ['ACME']);
    const listed = [one, ca('2', ['SCEP']), ca('3', [])];
    const args = { protocols: PROTOCOLS, systemProtocols: ALL_ON as string[] | null, listed };

    it('names the CA and says its protocols', () => {
        const said = selectionAnnouncement({ ...args, ca: one, protocol: null });
        expect(said).toContain('CA 1 selected.');
        expect(said).toContain('Enabled and served: ACME.');
        expect(said).toContain('Select a protocol');
    });

    it('names the protocol and how many CAs use it', () => {
        expect(selectionAnnouncement({ ...args, ca: null, protocol: 'SCEP' })).toBe(
            "SCEP selected. 1 of 3 CAs uses SCEP; they are listed first. Its defaults for new CAs are below; select a CA to open that CA's SCEP settings.");
    });

    it('says the settings are open, or why they are not', () => {
        expect(selectionAnnouncement({ ...args, ca: one, protocol: 'ACME' })).toBe('ACME settings for CA 1 are open below.');
        expect(selectionAnnouncement({ ...args, systemProtocols: ['EST'], ca: one, protocol: 'ACME' })).toContain('switched off instance-wide');
    });

    it('says when nothing is selected', () => {
        expect(selectionAnnouncement({ ...args, ca: null, protocol: null })).toMatch(/^Nothing is selected/);
    });
});

/* ─── The component, as far as its source can say ─── */

/** The opening tags of an element in JSX source, each whole: `>` inside an attribute's braces does not end one. */
function openingTags(source: string, name: string): string[] {
    const out: string[] = [];
    const start = new RegExp(`<${name}(?=[\\s/>])`, 'g');
    for (let m = start.exec(source); m; m = start.exec(source)) {
        let depth = 0;
        let quote: string | null = null;
        let i = m.index;
        for (; i < source.length; i++) {
            const ch = source[i];
            if (quote) { if (ch === quote) quote = null; continue; }
            if (depth === 0 && (ch === '"' || ch === '\'')) { quote = ch; continue; }
            if (ch === '{') depth++;
            else if (ch === '}') depth--;
            else if (ch === '>' && depth === 0) break;
        }
        out.push(source.slice(m.index, i + 1));
    }
    return out;
}

describe('the map component', () => {
    const map = read('modularca.adminui/src/pages/ProtocolMap.tsx');
    const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');
    const diagram = map.slice(map.indexOf('const ProtocolDiagram'), map.indexOf('const CHIP_CLASS'));
    const list = map.slice(map.indexOf('const CHIP_CLASS'));
    const buttons = openingTags(map, 'button');

    it('has the two halves this test reads', () => {
        expect(diagram.length).toBeGreaterThan(1000);
        expect(list.length).toBeGreaterThan(500);
    });

    it('hides every drawing from assistive technology', () => {
        const svgs = openingTags(map, 'svg');
        expect(svgs.length).toBeGreaterThanOrEqual(3); // the curves, and the legend's two line samples
        for (const svg of svgs) {
            expect(svg).toContain('aria-hidden="true"');
            expect(svg).toContain('focusable="false"');
        }
        // The curves take no click from the nodes beside them.
        expect(svgs[0]).toContain('pointer-events-none');
    });

    it('makes every CA a button that says whether it is selected, and its protocols in words', () => {
        const caButtons = buttons.filter((tag) => tag.includes('data-map-ca={ca.id}'));
        expect(caButtons).toHaveLength(1); // one definition serves the rows and the copy above them
        expect(caButtons[0]).toContain('type="button"');
        expect(caButtons[0]).toContain('aria-pressed={selected}');
        // The words are inside the button, visually hidden, in both layouts.
        expect(diagram).toContain('<span className="sr-only">{caSummary(ca, protocols, systemProtocols)}</span>');
        expect(list).toContain('<span className="sr-only">{caSummary(ca, protocols, systemProtocols)}</span>');
    });

    it('makes every protocol a button that says whether it is selected', () => {
        const protocolButtons = buttons.filter((tag) => tag.includes('data-map-protocol={protocol}'));
        expect(protocolButtons).toHaveLength(1);
        expect(protocolButtons[0]).toContain('type="button"');
        expect(protocolButtons[0]).toContain('aria-pressed={selected}');
    });

    it('gives every button a type, and removes no focus outline', () => {
        expect(buttons.length).toBeGreaterThanOrEqual(7);
        for (const tag of buttons) expect(tag).toContain('type="button"');
        expect(map).not.toMatch(/outline-none|outline-0|focus:outline/);
    });

    it('announces the selection politely, in a line that is also on screen', () => {
        expect(map).toContain('<p role="status" aria-live="polite" className="text-sm text-ink">{status}</p>');
    });

    it('tells the served and the not-served curve apart by a dash, not only by color', () => {
        expect(diagram).toContain('strokeDasharray={style.dash ?? undefined}');
        // The legend shows each line style beside its words, and says what no curve means.
        expect(diagram).toContain('Solid: enabled and served');
        expect(diagram).toContain('Dashed: enabled for the CA, off instance-wide, not served');
        expect(diagram).toContain('No curve: not enabled');
        expect(diagram).toMatch(/strokeDasharray="6 5"[^>]*\/><\/svg>\s*Dashed:/);
    });

    it('puts a warning mark and words on a protocol that is off instance-wide', () => {
        expect(diagram).toContain('{!servedHere && <WarnMark />}');
        expect(diagram).toContain("'Off instance-wide'");
        expect(diagram).toContain("'Enabled here, off instance-wide'");
        // The mark is never the only sign: it is hidden from a screen reader, and words follow it.
        expect(map).toMatch(/const WarnMark[\s\S]{0,120}aria-hidden="true"/);
    });

    it('draws a protocol that cannot run dotted, in the critical color, with a mark and words', () => {
        expect(diagram).toContain("state === 'cannotRun' ? 'var(--crit)'");
        expect(diagram).toMatch(/stroke="var\(--crit\)"[^>]*strokeDasharray="1 4"[^>]*\/><\/svg>\s*Dotted: enabled, but cannot run on that CA/);
        expect(diagram).toContain('{cannotRun > 0 && <><CritMark /><span className="text-crit">{cannotRun} cannot run</span></>}');
        expect(list).toContain("{state === 'cannotRun' && <CritMark />}");
        expect(map).toMatch(/const CritMark[\s\S]{0,160}aria-hidden="true"/);
    });

    it('tells the states of a chip apart by its border style and its words', () => {
        expect(list).toMatch(/served: 'border-solid /);
        expect(list).toMatch(/cannotRun: 'border-dotted border-crit /);
        expect(list).toMatch(/notServed: 'border-dashed /);
        expect(list).toContain('{protocol}: {RELATION_SHORT[state]}');
    });

    it('scrolls the CA column natively, snapping to groups, and listens for no wheel', () => {
        const scroller = openingTags(diagram, 'div').find((tag) => tag.includes('ref={scrollerRef}'));
        expect(scroller).toBeDefined();
        for (const utility of ['overflow-y-auto', 'snap-y', 'snap-mandatory']) expect(scroller).toContain(utility);
        expect(scroller).toContain('onScroll={onColumnScroll}');
        expect(diagram).toContain("isGroupStart(index, perGroup) ? 'snap-start' : ''");
        for (const source of [map, page]) {
            expect(source).not.toMatch(/onWheel|['"`]wheel['"`]|['"`]mousewheel['"`]|onTouchMove|['"`]touchmove['"`]/);
            expect(source).not.toContain('preventDefault');
        }
    });

    it('measures again on scroll and on resize, through a function that never changes', () => {
        expect(diagram).toMatch(/const measure = useCallback\(\(\) => \{[\s\S]*?\}, \[\]\);/);
        expect(diagram).toContain('new ResizeObserver(() => measure())');
        expect(diagram).toContain('frame.current = requestAnimationFrame(measure);');
        expect(diagram).toContain('getBoundingClientRect()');
    });

    it('caps the width of the drawing, so the curves stay short on a very wide window', () => {
        expect(diagram).toContain('<div ref={mapRef} className="relative flex items-stretch max-w-[73.5rem]">');
    });

    it('has previous and next buttons beside the position line, each with a name', () => {
        expect(diagram).toContain('{positionLine(view, ordered.length)}');
        expect(buttons.some((tag) => tag.includes('aria-label="Previous group of CAs"') && tag.includes('disabled={previousTop === null}'))).toBe(true);
        expect(buttons.some((tag) => tag.includes('aria-label="Next group of CAs"') && tag.includes('disabled={nextTop === null}'))).toBe(true);
        // Before the columns, so focus goes pager, CAs, protocols, then the settings.
        expect(diagram.indexOf('aria-label="Next group of CAs"')).toBeLessThan(diagram.indexOf('ref={mapRef}'));
        expect(diagram.indexOf('aria-label="Certificate authorities"')).toBeLessThan(diagram.indexOf('aria-label="Protocols"'));
    });

    it('renders the list and not the drawing on a narrow screen', () => {
        expect(map).toContain('{narrow ? <ProtocolList {...props} /> : <ProtocolDiagram {...props} />}');
        expect(map).toContain("import { useNarrowScreen } from '@shared/hooks/useNarrowScreen';");
        expect(list).not.toContain('<svg');
        expect(list).not.toContain('curvePath');
        expect(list).toContain('<ul data-protocol-list=""');
        expect(diagram).toContain('<svg');
        // The settings open inside the selected CA's row there, and nowhere else.
        expect(list).toContain('{selected && <div className="space-y-3 pt-1">{settings}</div>}');
        expect(map).toContain('{!(narrow && (selectedCa || selectedProtocol)) && props.settings}');
    });

    it('has a row of protocols on a narrow screen that opens a protocol\'s defaults for new CAs', () => {
        expect(list).toContain('<div data-protocol-defaults-row=""');
        expect(list).toContain('<ul aria-labelledby="protocol-defaults-row-label"');
        // Pressing one selects the protocol with no CA, and pressing it again closes it.
        expect(list).toMatch(/const pressProtocol = \(protocol: string\) => \{\s*if \(defaultsOpen\(protocol\)\) \{ onSelectProtocol\(null\); return; \}\s*if \(selectedCa\) onSelectCa\(''\);\s*onSelectProtocol\(protocol\);/);
        expect(list).toContain('aria-pressed={defaultsOpen(protocol)}');
        // The defaults open under the row, above the CAs, and the row is there with no CA listed.
        expect(list).toContain('{!selectedCa && selectedProtocol && <div className="space-y-3 pt-1">{settings}</div>}');
        expect(list.indexOf('data-protocol-defaults-row')).toBeLessThan(list.indexOf('No CA matches the space and filter.'));
        // The CAs that use the protocol come first there too, as the status line says.
        expect(list).toContain('const rows = withSelected(orderForProtocol(cas, wantedOrder, systemProtocols), selectedCa);');
        expect(list).toContain("const wantedOrder = nextOrderBy(orderBy, selectedCa?.id ?? '', selectedProtocol);");
        // A touch target of 44 px, and words for a protocol that is off instance-wide.
        expect(list).toContain('min-h-11 px-3');
        expect(list).toContain("served ? `${count} ${plural(count)}` : 'Off instance-wide'");
    });

    it('leaves a selected CA where it is, grown a little, and never reorders the column for it', () => {
        // Every CA is a row, the selected one too, in the order the protocol gives.
        expect(diagram).toContain('const ordered = orderForProtocol(cas, wantedOrder, systemProtocols);');
        expect(diagram).toContain('{ordered.map((ca, index) => (');
        expect(map).toContain("const nodePopped = 'relative z-10 scale-105 shadow-md';");
        expect(diagram).toContain("${selected && index !== null ? nodePopped : ''}");
        // The row and its neighbors have room to grow into, so nothing is clipped by the column.
        expect(diagram).toContain('data-map-row={ca.id} className={`h-11 px-2.5 py-1 ');
    });

    it('repeats the selected CA above the column only while its row is out of view, in a place that is always kept', () => {
        expect(diagram).toContain("const pinned = selectedCa && pinsSelected(selectedCaId, geometry.inView, geometry.key !== '') ? selectedCa : null;");
        expect(diagram).toContain("'[data-map-ca]:not([data-map-pinned])'");
        expect(diagram).toContain('{pinned && <div key={pinned.id} className="protocol-map-pin h-full">{caButton(pinned, null)}</div>}');
        // Pressing the copy deselects, and focus follows the CA to its row.
        expect(diagram).toContain('if (fromPin) refocus.current = ca.id;');
    });

    it('keeps the curves on nodes that are moving, and slides the rows of a reordered column', () => {
        expect(diagram).toMatch(/const follow = useCallback\(\(\) => \{[\s\S]*?\}, \[measure\]\);/);
        expect(diagram).toContain('useEffect(() => { follow(); }, [selectedCaId, pinnedId, follow]);');
        expect(diagram).toContain("row.animate([{ transform: `translateY(${from - to}px)` }, { transform: 'none' }], { duration: REORDER_MS, easing: 'ease-out' });");
    });

    it('drops its motion for a reader who asked for less', () => {
        const css = read('modularca.adminui/src/index.css');
        expect(css).toMatch(/@media \(prefers-reduced-motion: reduce\) \{\s*\.protocol-map-curve \{ transition: none; \}\s*\.protocol-map-scroll \{ scroll-behavior: auto; \}\s*\.protocol-map-pin \{ animation: none; \}\s*\}/);
        expect(map).not.toMatch(/(?<!motion-safe:)transition-/);
        expect(map).toContain("motion-safe:transition motion-safe:duration-200'");
        expect(map).not.toContain("behavior: 'smooth'");
        // The rows of a reordered column are not slid for such a reader.
        expect(diagram).toMatch(/if \(!lessMotion\(\)\) \{\s*for \(const row of rows\)/);
    });

    it('keeps each explanation to 20 to 40 words, in American English', () => {
        const explanations = [...map.matchAll(/'((?:Each curve|Each CA lists)[^']*)'/g)].map((m) => m[1]);
        expect(explanations).toHaveLength(2);
        const notice = page.match(/detail: `(No CA serves [^`]*)`/);
        expect(notice).not.toBeNull();
        for (const text of [...explanations, notice![1]]) {
            expect(words(text), text).toBeGreaterThanOrEqual(20);
            expect(words(text), text).toBeLessThanOrEqual(40);
        }
        expect(map + page).not.toMatch(/Modular CA|\b(enrolment|behaviour|licence|colour|centre|emphasise|neighbour)/i);
        expect(map).not.toContain('dark:hover:text-gray-900');
    });
});

describe('the page around the map', () => {
    const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');

    it('saves exactly as before: the same call, the same second-factor check, the same reload', () => {
        // The answer is read only for the advisories a save returns (MSAE under PQC Only).
        expect(page).toContain('const saved = await apiPutWithMfa<any>(`/api/v1/admin/protocol-configs/${caId}/${protocol}`, updates, requireStepUp, StepUpOps.UpdateProtocolConfig, caId);');
        expect(page).toContain('const caId = saveTarget(configState, formCaId);');
        expect(page.split('apiPut').length - 1).toBe(3); // the import of two names, and the one call
        // The defaults of a protocol selected alone are saved by their own component, to their own endpoint.
        expect(page).not.toContain('protocol-defaults');
    });

    it('reads every CA\'s protocols from the hierarchy it already loads, with no request per CA for the map', () => {
        expect(page.split('apiGet<any>(').length - 1).toBe(6);
        expect(page).toContain('const mapCas = allCasFlat.map((ca) => toMapCa(ca, freshRows[caIdOf(ca)]));');
    });

    it('keeps the CA dropdown, on the same selection as the map, with a Space dropdown and a filter', () => {
        const selects = openingTags(page, 'select');
        const caSelect = selects.find((tag) => tag.includes('id="protocol-ca"'));
        expect(caSelect).toContain('value={selectedCaId}');
        expect(caSelect).toContain('onChange={(e) => selectCa(e.target.value)}');
        expect(page).toContain('onSelectCa={selectCa}');
        expect(selects.find((tag) => tag.includes('id="protocol-space"'))).toContain('onChange={(e) => chooseSpace(e.target.value)}');
        expect(openingTags(page, 'input').find((tag) => tag.includes('id="protocol-ca-filter"'))).toContain('type="search"');
        for (const id of ['protocol-space', 'protocol-ca', 'protocol-ca-filter']) expect(page).toContain(`<label htmlFor="${id}"`);
        // The controls come before the map in the page, and so in focus order.
        expect(page.indexOf('id="protocol-ca-filter"')).toBeLessThan(page.indexOf('<ProtocolMap'));
    });

    it('follows the top-bar scope: a CA selects it, a space sets the Space dropdown', () => {
        expect(page).toContain("if (scopeCaId) { dispatchConfig({ type: 'select', caId: scopeCaId }); setExpandedProtocol(null); }");
        expect(page).toContain("useEffect(() => { setSpaceFilter(scopeSpaceId ?? ''); }, [scopeSpaceId]);");
    });

    it('lets the heading of a protocol card wrap on a narrow screen, with each warning kept whole', () => {
        expect(page).toContain('className="w-full px-4 py-3 flex flex-wrap items-center gap-x-3 gap-y-1 text-left hover:bg-hover bg-sunken transition-colors"');
        // Critical while the protocol is on, a warning before.
        expect(page).toContain("<span className={`text-xs font-medium whitespace-nowrap ${config?.enabled ? 'text-crit' : 'text-warn'}`}>Cannot run on this CA</span>");
        expect(page).toContain("severity={config?.enabled ? 'error' : 'warning'}");
        expect(page).toContain('<span className="text-xs text-ink-muted ml-auto min-w-0 truncate">Signing: {config.signingProfileName}</span>');
    });

    it('opens on the overview: no CA is selected for the reader', () => {
        expect(page).not.toContain('selectDefault');
        expect(page).toContain("'No CA selected'");
    });

    it('shows no card for a protocol that is off instance-wide, and says why', () => {
        expect(page).toContain('{selectedCaId && expandedProtocol && hiddenProtocols.includes(expandedProtocol) && (');
        expect(page).toContain('{protocolConfigs && configState.loaded && visibleProtocols.map((protocol) => {');
    });
});
