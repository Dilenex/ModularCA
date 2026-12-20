import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    CARD_GAP_PX, CARD_STRETCH_MAX_PX, CARD_STRETCH_SHARE, cardSteps, placeCardLayout, planCardLayout, settleCardLayout,
    type CardHeights, type CardPlan, type CardSettlement, type CardSpec,
} from '@shared/cardLayout';
import { EARLIER_UPDATE_COLUMNS, SOFTWARE_UPDATE_ASKS, softwareUpdateCards, type SoftwareUpdateFacts } from '@adminui/pages/softwareUpdateLayout';
import { groupCards, spaceCards, userCards } from '@adminui/pages/detailPageLayout';
import { caTabCards } from '@adminui/pages/caDetailLayout';
import { certInventoryCards } from '@adminui/pages/certInventoryLayout';
import { backupCards } from '@adminui/pages/backupLayout';
import { whitelistsCards } from '@adminui/pages/whitelistsLayout';
import { webTlsCards } from '@adminui/pages/webTlsLayout';
import { msaeSetupCards } from '@adminui/pages/windowsAutoenrollmentLayout';
import { requestFormCards } from '@adminui/pages/requestCertificateLayout';
import { spacesPolicyCards } from '@adminui/pages/spacesPolicyLayout';
import { CARD_FRAME_PX, CARD_HEADER_PX, RESERVED_ROWS, TILE_IDS, dashboardCards, reservedBodyPx } from '@adminui/pages/dashboardLayout';

/**
 * Round 19 of the Synergy layout: the layout findings from the look at 0.4.7-dev.1.16, at the
 * content widths of 1024, 1568, 1920 and 2560 px windows (never the one-column phone plan). The
 * user page and the other pages with a side column are settled as CardLayout settles them: from a
 * plan of no heights, then on heights measured at each plan's widths.
 */

const WIDTHS = [752, 1296, 1648, 2288] as const;
const g = CARD_GAP_PX;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
/** Each section as `zone: column | column`, each column its lines, each line its card ids joined by "+". */
const shape = (p: CardPlan) => p.sections.map((s) => `${s.zone}: ${s.columns.map((c) => c.lines.map((l) => l.map((x) => x.id).join('+')).join(', ')).join(' | ')}`);
const widthOf = (p: CardPlan, id: string) => p.cards.find((c) => c.id === id)!.width;

/** No card below its ask, every card inside the page. */
function checkAsks(cards: readonly CardSpec[], p: CardPlan) {
    for (const c of cards) {
        const placed = p.cards.find((k) => k.id === c.id)!;
        expect(placed.width, `${c.id} at ${p.width}`).toBeGreaterThanOrEqual(Math.min(c.ask, p.width) - 1e-6);
        expect(placed.x + placed.width, `${c.id} at ${p.width}`).toBeLessThanOrEqual(p.width + 1e-6);
    }
}

/** Settles as CardLayout does: the first plan from no heights, then the heights `measure` gives at each plan's widths. */
function settle(cards: readonly CardSpec[], C: number, measure: (id: string, width: number) => number, mediumOrder?: 'listed'): CardSettlement {
    const at = (plan: CardPlan): CardHeights => Object.fromEntries(plan.cards.map((c) => [c.id, measure(c.id, c.width)]));
    return settleCardLayout(cards.map((c) => ({ ...c, height: undefined })), C, at, { narrow: false, mediumOrder });
}

/**
 * What a settled page must hold: no card stretched past what its section allows (48 px in a block,
 * max(48 px, 30%) in columns), and no single card after a block ending on an edge of its own: it is
 * as wide as the block's wide cards or as the page.
 */
function checkSettled(s: CardSettlement, name: string) {
    const { plan, placement, heights } = s;
    for (const section of placement.sections) for (const col of section.columns) for (const line of col.lines) for (const id of line.ids) {
        const card = placement.cards.find((c) => c.id === id)!;
        if (card.height === undefined) continue;
        const limit = section.kind === 'block' ? CARD_STRETCH_MAX_PX : Math.max(CARD_STRETCH_MAX_PX, CARD_STRETCH_SHARE * heights[id]);
        expect(card.height - heights[id], `${name}: ${id} at ${plan.width}`).toBeLessThanOrEqual(limit + 1e-6);
    }
    plan.sections.forEach((section, i) => {
        const before = plan.sections[i - 1];
        const slots = section.columns.flatMap((c) => c.lines.flat());
        if (!before || before.kind !== 'block' || section.zone === 'bottom' || slots.length !== 1) return;
        expect([before.columns[0].width, plan.width].some((w) => Math.abs(w - slots[0].width) < 0.5), `${name}: ${slots[0].id} alone at ${plan.width}`).toBe(true);
    });
}

describe('1. Software Update: Earlier Updates asks for its columns', () => {
    const facts: SoftwareUpdateFacts = { follow: false, staged: false, lastUpdate: true, followedLog: false, earlier: true };
    const listed = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false, mediumOrder: 'listed' });

    it('declares the ask from its columns and the card\'s frame, a wide table that keeps its listed place', () => {
        const columns = Object.values(EARLIER_UPDATE_COLUMNS).reduce((a, b) => a + b, 0);
        expect(SOFTWARE_UPDATE_ASKS.earlier).toBe(columns + 50);
        const earlier = softwareUpdateCards(facts).find((c) => c.id === 'earlier')!;
        expect(earlier).toMatchObject({ ask: SOFTWARE_UPDATE_ASKS.earlier, table: true, trailing: true });
    });

    it('two columns at 2288 (This Instance and Earlier Updates | Upload a Package and Last Update); under them as wide below', () => {
        const cards = softwareUpdateCards(facts);
        const shapes: Record<number, string[]> = {
            752: ['mixed: instance', 'mixed: upload', 'mixed: last', 'mixed: earlier'],
            1296: ['mixed: instance | upload, last', 'mixed: earlier'],
            1648: ['mixed: instance | upload, last', 'mixed: earlier'],
            2288: ['mixed: instance, earlier | upload, last'],
        };
        for (const C of WIDTHS) {
            const p = listed(cards, C);
            expect(shape(p), String(C)).toEqual(shapes[C]);
            checkAsks(cards, p);
            // Earlier Updates never sits in less than its columns need, and is never narrower than the cards above it.
            expect(widthOf(p, 'earlier'), String(C)).toBeGreaterThanOrEqual(Math.min(SOFTWARE_UPDATE_ASKS.earlier, C));
        }
        expect(widthOf(listed(cards, 2288), 'earlier')).toBe(cardSteps(2288).half);
        // Read in listed order: This Instance, Upload a Package, Last Update, Earlier Updates.
        const placed = placeCardLayout(listed(cards, 2288), Object.fromEntries(cards.map((c) => [c.id, c.height])));
        expect(placed.order).toEqual(['instance', 'upload', 'last', 'earlier']);
    });

    it('gives each column its least width, and keeps the short cells on one line', () => {
        const page = source('modularca.adminui/src/pages/SoftwareUpdate.tsx');
        for (const key of Object.keys(EARLIER_UPDATE_COLUMNS)) expect(page).toContain(`style={{ minWidth: EARLIER_UPDATE_COLUMNS.${key} }}`);
        expect(page).toContain('<span className="whitespace-nowrap"><StatusBadge status={badge.tone} label={badge.label} /></span>');
        expect(page).toContain('<td className="py-1.5 pr-4 whitespace-nowrap text-ink">{run.fromVersion || \'unknown\'} to {run.toVersion || \'unknown\'}</td>');
        expect(page).toContain('<td className="py-1.5 pr-4 whitespace-nowrap text-ink">{formatDate(run.finishedAt)}</td>');
    });
});

describe('2. the user page settles on measured heights', () => {
    const cards = userCards({ mode: 'view', certificates: true, ssh: true, delete: true });
    /** The heights seen at 2288: Account 380 and Sign-in 430 beside Groups 300, X.509 80 and SSH 110; What this account can do is long, shorter the wider it is. */
    const seen = (id: string, width: number): number => ({
        account: 380, signIn: 430, groups: 300, requests: 80, ssh: 110, badges: 200, delete: 130,
        access: width < 800 ? 700 : width < 1200 ? 640 : 450,
    } as Record<string, number>)[id];

    it('puts the next short card under the tables instead of stretching them, passing over a card too tall to help', () => {
        const s = settle(cards, 2288, seen);
        expect(shape(s.plan)[0]).toBe('wide: groups, requests, ssh, badges | account, signIn');
        // The side column (826) and the tables with Badges under them (738) end together: 22 px a line.
        const ssh = s.placement.cards.find((c) => c.id === 'ssh')!;
        expect(ssh.height! - 110).toBeCloseTo((826 - 738) / 4, 6);
        checkSettled(s, 'user');
        checkAsks(cards, s.plan);
    });

    it('without Delete account, nothing is left alone: What this account can do, measured under the tables, fits there', () => {
        const noDelete = userCards({ mode: 'view', certificates: true, ssh: true, delete: false });
        const s = settle(noDelete, 2288, seen);
        // At two thirds it is 450 px: the tables with it (988) and the side column with Badges (1042) end 54 px apart.
        expect(shape(s.plan)).toEqual(['wide: groups, requests, ssh, access | account, signIn, badges']);
        checkSettled(s, 'user without delete');
    });

    it('a card left alone that is too tall for either column goes under the block, as wide as the tables', () => {
        const noDelete = userCards({ mode: 'view', certificates: true, ssh: true, delete: false });
        const s = settle(noDelete, 2288, (id, w) => (id === 'access' ? 900 : seen(id, w)));
        expect(shape(s.plan)).toEqual(['wide: groups, requests, ssh, badges | account, signIn', 'mixed: access']);
        expect(widthOf(s.plan, 'access')).toBe(cardSteps(2288).twoThirds);
        checkSettled(s, 'user, very long access');
    });

    it('with a short What this account can do, that card goes under the tables first, in listed order', () => {
        const s = settle(cards, 2288, (id, w) => (id === 'access' ? 300 : seen(id, w)));
        expect(shape(s.plan)[0]).toBe('wide: groups, requests, ssh, access | account, signIn');
        checkSettled(s, 'user, short access');
    });

    it('re-measures a stretched card whose content changes, which its wrapper\'s min-height hides from the resize observer', () => {
        const layout = source('shared/common/src/components/CardLayout.tsx');
        expect(layout).toContain('const content = new MutationObserver((records) => { if (records.some((r) => insideStretchedCard(r.target))) schedule(); });');
        expect(layout).toContain("return !!wrapper && wrapper.style.minHeight !== '';");
        expect(layout).toContain('content.disconnect();');
    });
});

describe('2. every page with a side column, on plausible measured heights', () => {
    const CA = { lifetime: true, certificate: true, ssh: false, ocsp: true, id: true, certView: true, certRevoke: true };
    const pages: Record<string, CardSpec[]> = {
        'CA Services': caTabCards('services', CA),
        Space: spaceCards({ mode: 'view' }),
        'Space (edit)': spaceCards({ mode: 'edit' }),
        Group: groupCards({ mode: 'view' }),
        User: userCards({ mode: 'view', certificates: true, ssh: true, delete: true }),
        'Certificate Inventory': certInventoryCards({ health: true, keySizes: false }),
        'Certificate Inventory (key sizes)': certInventoryCards({ health: true, keySizes: true }),
        Backup: backupCards(),
        'IP Access Lists': whitelistsCards(true),
        'Web TLS': webTlsCards(),
        'Windows Autoenrollment': msaeSetupCards({ readiness: true, recent: true }),
        'Request Certificate': requestFormCards({ fields: true, validity: true }),
        'Spaces Policy': spacesPolicyCards({ totals: true, instance: true }),
    };
    let seed = 19;
    const next = () => { seed = (seed * 1103515245 + 12345) % 2147483648; return seed / 2147483648; };

    it('stretches no card past its limit and leaves no card alone on an edge of its own after a block', () => {
        for (const [name, cards] of Object.entries(pages)) for (const C of WIDTHS) for (let k = 0; k < 40; k++) {
            // The declared estimate (or 250 px) scaled by 0.4 to 2.6, the first time as declared.
            const h = Object.fromEntries(cards.map((c) => [c.id, Math.round((c.height ?? 250) * (k === 0 ? 1 : 0.4 + 2.2 * next()))]));
            const s = settle(cards, C, (id) => h[id]);
            checkSettled(s, name);
            checkAsks(cards, s.plan);
        }
    });
});

describe('3. Certificate Inventory: no chart card alone under the tables', () => {
    const cards = certInventoryCards({ health: true, keySizes: false });
    const tables = { 'recently-issued': 420, 'recently-revoked': 420 } as Record<string, number>;

    it('puts Algorithm Distribution last in the side column while that is the shorter column', () => {
        const s = settle(cards, 2288, (id) => tables[id] ?? ({ health: 380, 'per-ca': 330, algorithms: 320 } as Record<string, number>)[id]);
        expect(shape(s.plan)).toEqual(['wide: recently-issued, recently-revoked | health, per-ca, algorithms']);
        checkSettled(s, 'inventory');
    });

    it('puts it under the tables, as wide as they are, when the side column is the longer one', () => {
        const s = settle(cards, 2288, (id) => tables[id] ?? ({ health: 500, 'per-ca': 420, algorithms: 200 } as Record<string, number>)[id]);
        expect(shape(s.plan)).toEqual(['wide: recently-issued, recently-revoked, algorithms | health, per-ca']);
        expect(widthOf(s.plan, 'algorithms')).toBe(cardSteps(2288).twoThirds);
        checkSettled(s, 'inventory');
    });
});

describe('4. Post-Quantum Readiness: each table\'s main column takes the frame\'s spare room', () => {
    it('makes the card\'s title column flexible from the width it had, and keeps every other column\'s width', () => {
        const page = source('modularca.adminui/src/pages/PostQuantumReadiness.tsx');
        const columns = page.split('\n').filter((l) => /\{ key: '[^']+', header: /.test(l));
        const flexible = columns.filter((l) => l.includes('flex: true'));
        expect(flexible).toHaveLength((page.match(/<DataTable</g) ?? []).length);
        for (const line of flexible) {
            expect(line, line).toContain("card: 'title'");
            expect(line, line).toMatch(/flex: true, minWidth: \d{3},/);
            expect(line, line).not.toContain('defaultWidth');
        }
        for (const line of columns.filter((l) => !l.includes('flex: true'))) expect(line, line).toContain('grow: false');
    });
});

describe('6. the Dashboard\'s columns end together by construction', () => {
    it('reserves three rows for CA Overview and Recent Certificates, four for Pending Certificate Requests', () => {
        expect(RESERVED_ROWS).toEqual({ activity: 8, attention: 4, cas: 3, certificates: 3, requests: 4 });
        const all = dashboardCards({ tops: [], tiles: [], activity: true, requests: true });
        expect(Object.fromEntries(all.map((c) => [c.id, c.height]))).toEqual({ attention: 308, activity: 399, cas: 179, certificates: 179, requests: 223 });
        expect(all.find((c) => c.id === 'cas')!.height).toBe(CARD_FRAME_PX + CARD_HEADER_PX + reservedBodyPx('cas'));
        // The pair stacked is about as tall as Recent Activity.
        expect(2 * 179 + g).toBe(374);
    });

    it('ends every column of the list cards together at 1296, 1648 and 2288, with or without pending requests', () => {
        for (const requests of [false, true]) for (const tiles of [[...TILE_IDS], TILE_IDS.slice(0, 3)]) for (const C of [1296, 1648, 2288]) {
            const cards = dashboardCards({ tops: ['health'], tiles, activity: true, requests });
            const plan = planCardLayout(cards, C, { narrow: false });
            const placed = placeCardLayout(plan, Object.fromEntries(cards.map((c) => [c.id, c.height])));
            for (const section of placed.sections) {
                const ends = section.columns.map((col) => { const last = col.lines[col.lines.length - 1]; return last.y + last.height; });
                expect(Math.max(...ends) - Math.min(...ends), `requests ${requests}, ${tiles.length} tiles, ${C}`).toBeLessThan(0.5);
            }
        }
    });

    it('at 2288: three columns, Recent Activity the longest, the other two squared off to it', () => {
        const cards = dashboardCards({ tops: ['health'], tiles: [...TILE_IDS], activity: true, requests: false });
        const plan = planCardLayout(cards, 2288, { narrow: false });
        expect(shape(plan)[2]).toBe('mixed: activity | attention | cas, certificates');
        const placed = placeCardLayout(plan, Object.fromEntries(cards.map((c) => [c.id, c.height])));
        expect(placed.cards.find((c) => c.id === 'activity')!.height).toBeUndefined();
        expect(placed.cards.find((c) => c.id === 'attention')!.height! - 308).toBeCloseTo(91, 6);
    });
});
