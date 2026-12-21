import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { cardSteps, placeCardLayout, planCardLayout, type CardPlan, type CardSpec } from '@shared/cardLayout';
import {
    EARLIER_UPDATE_COLUMNS, SOFTWARE_UPDATE_ASKS, SOFTWARE_UPDATE_CARD_CLASS, softwareUpdateCards, type SoftwareUpdateFacts,
} from '@adminui/pages/softwareUpdateLayout';

/**
 * Round 23: the Software Update page fits its content (no stretched card, Earlier Updates at the
 * step its table needs) and the Settings Sessions line leads with the idle timeout. Content widths:
 * 752, 1296, 1648 and 2288 px are 1024, 1568, 1920 and 2560 px windows; 1978 px is the 2,250 px
 * window the page was looked at in.
 */

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const listed = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false, mediumOrder: 'listed' });
/** Each section as `zone: column | column`, each column its lines, each line its card ids joined by "+". */
const shape = (p: CardPlan) => p.sections.map((s) => `${s.zone}: ${s.columns.map((c) => c.lines.map((l) => l.map((x) => x.id).join('+')).join(', ')).join(' | ')}`);
const widthOf = (p: CardPlan, id: string) => p.cards.find((c) => c.id === id)!.width;

/** The width from which Earlier Updates fits half the page, and three medium cards a third. */
const JOIN_PX = 1952;

describe('Software Update fits its content', () => {
    const facts: SoftwareUpdateFacts = { follow: false, staged: false, lastUpdate: true, followedLog: false, earlier: true };

    it('stood This Instance, Upload a Package and Last Update in three columns at 1978 before, Earlier Updates full width under them', () => {
        const before: CardSpec[] = [
            { id: 'instance', ask: 560 }, { id: 'upload', ask: 520 }, { id: 'last', ask: 560 }, { id: 'earlier', ask: 1060, table: true, trailing: true },
        ];
        expect(shape(listed(before, 1978))).toEqual(['mixed: instance | upload | last', 'mixed: earlier']);
        expect(widthOf(listed(before, 1978), 'earlier')).toBe(1978);
    });

    it('starts three columns and fits Earlier Updates in half the page at the same width, 1,952 px', () => {
        const columns = Object.values(EARLIER_UPDATE_COLUMNS).reduce((a, b) => a + b, 0);
        expect(SOFTWARE_UPDATE_ASKS.earlier).toBe(columns + 50);
        expect(cardSteps(JOIN_PX).half).toBe(SOFTWARE_UPDATE_ASKS.earlier);
        expect(cardSteps(JOIN_PX).third).toBe(SOFTWARE_UPDATE_ASKS.instance);
        expect(Math.max(...Object.values(SOFTWARE_UPDATE_ASKS).filter((a) => a <= 760))).toBe(SOFTWARE_UPDATE_ASKS.instance);
    });

    it('never stands three columns while Earlier Updates is shown, and gives it the page below 1,952 px and half of it from there', () => {
        for (let mask = 0; mask < 16; mask++) {
            const f: SoftwareUpdateFacts = { follow: !!(mask & 1), staged: !!(mask & 2), lastUpdate: !!(mask & 4), followedLog: !!(mask & 8), earlier: true };
            const cards = softwareUpdateCards(f);
            for (let C = 720; C <= 2600; C += 1) {
                const p = listed(cards, C);
                const name = `${JSON.stringify(f)} at ${C}`;
                expect(p.sections.every((s) => s.columns.length <= 2), name).toBe(true);
                expect(widthOf(p, 'earlier'), name).toBeCloseTo(C >= JOIN_PX ? cardSteps(C).half : C, 6);
                for (const c of cards) expect(widthOf(p, c.id), `${c.id}, ${name}`).toBeGreaterThanOrEqual(Math.min(c.ask, C) - 1e-6);
            }
        }
    });

    it('at the four windows and at 1978: one column, then two, Earlier Updates under them and then in the left one', () => {
        const cards = softwareUpdateCards(facts);
        const expected: Record<number, string[]> = {
            752: ['mixed: instance', 'mixed: upload', 'mixed: last', 'mixed: earlier'],
            1296: ['mixed: instance | upload, last', 'mixed: earlier'],
            1648: ['mixed: instance | upload, last', 'mixed: earlier'],
            1978: ['mixed: instance, earlier | upload, last'],
            2288: ['mixed: instance, earlier | upload, last'],
        };
        for (const [C, sections] of Object.entries(expected)) expect(shape(listed(cards, Number(C))), C).toEqual(sections);
        expect(widthOf(listed(cards, 1978), 'earlier')).toBe(cardSteps(1978).half);
    });

    it('keeps every card as tall as its content: the room a short column leaves is under it, not inside a card', () => {
        for (let mask = 0; mask < 32; mask++) {
            const f: SoftwareUpdateFacts = { follow: !!(mask & 1), staged: !!(mask & 2), lastUpdate: !!(mask & 4), followedLog: !!(mask & 8), earlier: !!(mask & 16) };
            const cards = softwareUpdateCards(f);
            expect(cards.every((c) => c.noStretch), JSON.stringify(f)).toBe(true);
            for (const C of [752, 1296, 1648, 1978, 2288]) {
                const placed = placeCardLayout(listed(cards, C), Object.fromEntries(cards.map((c) => [c.id, c.height])));
                expect(placed.cards.every((c) => c.height === undefined), `${JSON.stringify(f)} at ${C}`).toBe(true);
            }
        }
        // The engine keeps the cards to their height; the page carries no workaround of its own.
        expect(SOFTWARE_UPDATE_CARD_CLASS).not.toContain('self-');
        const page = source('modularca.adminui/src/pages/SoftwareUpdate.tsx');
        const ids = ['instance', 'follow', 'staged', 'upload', 'last', 'log', 'earlier'];
        expect(page.split('className={`${SOFTWARE_UPDATE_CARD_CLASS}').length - 1).toBe(ids.length);
        expect(page).not.toContain('"bg-raised border border-line rounded-lg p-6');
    });

    it('lets the table take the card\'s width, and gives a refused or failed run\'s result a row of its own', () => {
        const page = source('modularca.adminui/src/pages/SoftwareUpdate.tsx');
        expect(page).toContain('<table className="w-full text-sm text-left">');
        expect(page).toContain('<td colSpan={5} className="pb-1.5 pr-4 text-xs text-ink-muted"><span className="sr-only">Result: </span>{why}</td>');
        expect(page).not.toContain('max-w-xs');
        expect(page).toContain("<tr className={i > 0 ? 'align-top border-t border-line' : 'align-top'}>");
    });
});

describe('Settings > Sessions: the collapsed line', () => {
    it('is worded from what is stored, so it changes when a value is saved and not while it is typed', () => {
        const page = source('modularca.adminui/src/pages/Settings.tsx');
        expect(page).toContain("description={sessionsSummary(savedValue('securityPolicy'), savedConfig()?.tokens?.refreshTokenDays, jwtIpBindingMode(savedConfig()?.security?.bindJwtToIp))} />");
        expect(page).not.toContain('access token 7m (fixed)');
        // A save stores the answer as the snapshot the line reads, then renders.
        expect(page).toContain("setSecurityPolicy((current: any) => rebaseFields(current, base, stored, SECURITY_POLICY_CARDS[card]));\n        snap('securityPolicy', stored);");
        expect(page).toContain("setConfig((current: any) => rebaseConfig(current, base, c, scope));\n                snap('config', c);");
    });
});
