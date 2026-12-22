import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { cardCenterOffset, cardSteps, planCardLayout, type CardPlan, type CardSpec } from '@shared/cardLayout';
import {
    INVENTORY_ASKS, ISSUED_TABLE_ASK, PER_CA_TABLE_ASK, REVOKED_TABLE_ASK, certInventoryCards,
} from '@adminui/pages/certInventoryLayout';
import { postQuantumCards } from '@adminui/pages/postQuantumLayout';
import { complianceCards, findingsTableAsk } from '@adminui/pages/complianceLayout';
import { CALENDAR_ASK, expiryCalendarCards } from '@adminui/pages/expiryCalendarLayout';
import { REQUEST_ASKS, requestFormCards, sshSignCards } from '@adminui/pages/requestCertificateLayout';
import { MSAE_ASKS, TEMPLATES_TABLE_ASK, msaeSetupCards, msaeTemplatesCards } from '@adminui/pages/windowsAutoenrollmentLayout';
import { ACCOUNTS_TABLE_ASK, ACME_SETTINGS_ASK, acmeTabCards, keysTableAsk } from '@adminui/pages/acmePage';
import { WEB_TLS_ASKS, webTlsCards } from '@adminui/pages/webTlsLayout';
import { PROTOCOL_PANEL_ASK, protocolConfigCards, protocolTableAsk } from '@adminui/pages/protocolConfigLayout';
import { ADDRESS_TEST_ASK, rulesTableAsk, whitelistsCards } from '@adminui/pages/whitelistsLayout';

/**
 * The report pages and the multi-part working pages on the Synergy layout: Certificate Inventory,
 * Post-Quantum Readiness, Compliance, Expiry Calendar, Request Certificate, Windows Autoenrollment,
 * ACME, Web TLS Certificate, Protocol Configuration and IP Access Lists. Each page declares its
 * cards as data; these tests plan them at the content widths of 1024, 1568, 1920 and 2560 px
 * windows, as CardLayout does there (never the one-column phone plan), and check the zones, the
 * cards side by side, the centering and that no card is narrower than its ask.
 */

const WIDTHS = [752, 1296, 1648, 2288] as const;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const plan = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false });
/** Each section as `zone: column | column`, each column its lines, each line its card ids joined by "+". */
const shape = (p: CardPlan) => p.sections.map((s) => `${s.zone}: ${s.columns.map((c) => c.lines.map((l) => l.map((x) => x.id).join('+')).join(', ')).join(' | ')}`);
const widthOf = (p: CardPlan, id: string) => p.cards.find((c) => c.id === id)!.width;

/** No card below its ask, every card inside the page. */
function checkAsks(cards: readonly CardSpec[], p: CardPlan) {
    for (const c of cards) {
        const placed = p.cards.find((k) => k.id === c.id)!;
        expect(placed.width, c.id).toBeGreaterThanOrEqual(Math.min(c.ask, p.width) - 1e-6);
        expect(placed.x + placed.width, c.id).toBeLessThanOrEqual(p.width + 1e-6);
    }
}

/** Plans `cards` at each width, checks the asks, and returns the shapes by width. */
function shapes(cards: readonly CardSpec[]): Record<number, string[]> {
    const out: Record<number, string[]> = {};
    for (const C of WIDTHS) {
        const p = plan(cards, C);
        checkAsks(cards, p);
        out[C] = shape(p);
    }
    return out;
}

describe('Certificate Inventory', () => {
    const cards = certInventoryCards({ health: true, keySizes: true });

    it('declares Health Scores and the two charts medium, Per-CA Breakdown a medium table and the two Recently tables wide; the counts are not cards', () => {
        expect(cards.map((c) => [c.id, c.ask, !!c.table])).toEqual([
            ['health', 560, false], ['algorithms', 560, false], ['key-sizes', 560, false],
            ['per-ca', 622, true], ['recently-issued', 794, true], ['recently-revoked', 794, true],
        ]);
        expect(INVENTORY_ASKS).toEqual({ health: 560, chart: 560 });
        expect([PER_CA_TABLE_ASK, ISSUED_TABLE_ASK, REVOKED_TABLE_ASK]).toEqual([622, 794, 794]);
        expect(PER_CA_TABLE_ASK).toBeLessThanOrEqual(cardSteps(1296).half - 17);
        // Health Scores waits for its data; Key Size Distribution only when some key has a size.
        expect(certInventoryCards({ health: false, keySizes: false }).map((c) => c.id)).not.toContain('health');
        expect(certInventoryCards({ health: false, keySizes: false }).map((c) => c.id)).not.toContain('key-sizes');
    });

    it('stacks the Recently tables at one width, full where nothing goes beside them, two thirds beside the summaries at 2288', () => {
        const s = shapes(cards);
        expect(s[752]).toEqual(['wide: recently-issued', 'wide: recently-revoked', 'mixed: per-ca', 'mixed: algorithms', 'mixed: key-sizes', 'mixed: health']);
        for (const C of [1296, 1648]) {
            expect(s[C], String(C)).toEqual(['wide: recently-issued', 'wide: recently-revoked', 'mixed: per-ca, health | algorithms, key-sizes']);
            expect(widthOf(plan(cards, C), 'recently-issued')).toBe(C);
            expect(widthOf(plan(cards, C), 'recently-revoked')).toBe(C);
        }
        // Health Scores would be alone under the tables: it goes last in the shorter column, the side column.
        expect(s[2288]).toEqual(['wide: recently-issued, recently-revoked | per-ca, algorithms, key-sizes, health']);
    });

    it('puts the counts at the top with the title, one grid as wide as the header, as Compliance and the Expiry Calendar do', () => {
        const page = source('modularca.adminui/src/pages/CertInventory.tsx');
        const header = page.slice(page.indexOf('<CardLayout header={(<>'), page.indexOf('</>)} cards={cards} />'));
        expect(header).toContain('<h1 className="text-xl font-semibold text-ink">Certificate Inventory</h1>');
        expect(header).toContain('<CounterGrid count={tiles.length}>');
        for (const file of ['Compliance.tsx', 'ExpiryCalendar.tsx', 'PostQuantumReadiness.tsx']) expect(source(`modularca.adminui/src/pages/${file}`), file).toContain('<CounterGrid count={');
        const grid = source('modularca.adminui/src/components/CounterGrid.tsx');
        expect(grid).toContain("5: 'grid-cols-2 @[40rem]:grid-cols-3 @[66rem]:grid-cols-5'");
    });

    it('renders through CardLayout without the old fixed-width wrappers, the columns from the layout module', () => {
        const page = source('modularca.adminui/src/pages/CertInventory.tsx');
        expect(page).toContain('<CardLayout');
        expect(page).not.toContain('BLOCK_WIDTH');
        expect(page).not.toContain('min-[1840px]');
        expect(page).toContain('...PER_CA_COLUMN_SIZES.ca');
        expect(page).toContain('...ISSUED_COLUMN_SIZES.subject');
        expect(page).toContain('...REVOKED_COLUMN_SIZES.revoked');
    });
});

describe('Post-Quantum Readiness', () => {
    const topics = ['pqc-only', 'cas', 'certificates', 'policy', 'stored-keys', 'instance-keys', 'ssh', 'protocols', 'counted'];

    it('is one column of one width in the page\'s order: the smallest step that holds the widest table, centered', () => {
        // The widest table shown: PQC Only's stopped CAs (1,362), or without it the certificates table with the date column (about 1,290).
        for (const ask of [1362, 1292, 964]) {
            const cards = postQuantumCards(topics, ask);
            for (const C of WIDTHS) {
                const p = plan(cards, C);
                expect(shape(p), `${ask} at ${C}`).toEqual(topics.map((id) => `wide: ${id}`));
                const S = cardSteps(C);
                const step = [S.half, S.twoThirds, S.threeQuarters, C].find((w) => w >= Math.min(ask, C) - 1e-6)!;
                const widths = new Set(p.cards.map((c) => Math.round(c.width * 100) / 100));
                expect([...widths], `${ask} at ${C}`).toEqual([Math.round(step * 100) / 100]);
                expect(cardCenterOffset(p)).toBe(Math.floor((C - step) / 2));
                checkAsks(cards, p);
            }
        }
        // No table scrolls at 1296 that did not: the column is the full width there whenever the widest table is over 968.
        expect(widthOf(plan(postQuantumCards(topics, 1362), 1296), 'cas')).toBe(1296);
    });

    it('puts the verdict, the notices and the figures in the header, with the title, and each table across its card', () => {
        const page = source('modularca.adminui/src/pages/PostQuantumReadiness.tsx');
        expect(source('modularca.adminui/src/pages/postQuantumLayout.ts')).toContain("export const PQ_HEADER_BLOCKS: readonly string[] = ['next-steps', 'loading', 'scoped', 'figures'];");
        expect(page).not.toContain('BLOCK_WIDTH');
        expect(page).not.toContain('max-w-5xl');
        expect(page.split('width="full"').length - 1).toBe(10);
        expect(page).toContain('{top.map(([id, node]) => <React.Fragment key={id}>{node}</React.Fragment>)}');
    });

    it('builds its topics in the order they read, and keeps the anchors the verdict links to', () => {
        const page = source('modularca.adminui/src/pages/PostQuantumReadiness.tsx');
        const at = (id: string) => page.indexOf(`['${id}',`);
        const order = ['next-steps', 'loading', 'scoped', 'figures', 'pqc-only', 'cas', 'certificates', 'policy', 'stored-keys', 'instance-keys', 'ssh', 'protocols', 'counted'];
        for (let i = 1; i < order.length; i++) expect(at(order[i]), order[i]).toBeGreaterThan(at(order[i - 1]));
        expect(page).toContain('id={PQ_ANCHORS.protocols}');
        expect(page).toContain('id={PQ_ANCHORS.nextSteps}');
        expect(page).toContain('<CardLayout');
    });
});

describe('Compliance', () => {
    it('asks for the findings columns of each state', () => {
        expect(findingsTableAsk('open', true)).toBe(1164);
        expect(findingsTableAsk('open', false)).toBe(1054);
        expect(findingsTableAsk('accepted', true)).toBe(1314);
        expect(findingsTableAsk('closed', true)).toBe(1244);
    });

    it('is one table card, the smallest step that holds it, centered with its header', () => {
        const cards = complianceCards('open', true);
        const s = shapes(cards);
        for (const C of WIDTHS) expect(s[C]).toEqual(['wide: findings']);
        const S = (C: number) => cardSteps(C);
        expect(widthOf(plan(cards, 1296), 'findings')).toBe(1296);
        expect(widthOf(plan(cards, 1648), 'findings')).toBeCloseTo(S(1648).threeQuarters);
        expect(widthOf(plan(cards, 2288), 'findings')).toBeCloseTo(S(2288).twoThirds);
        expect(cardCenterOffset(plan(cards, 1648))).toBe(208);
    });

    it('puts the counts, the scan line and the heading in the header, and the filter row and scope line in the table card', () => {
        const page = source('modularca.adminui/src/pages/Compliance.tsx');
        const header = page.slice(page.indexOf('<CardLayout header={(<>'), page.indexOf('</>)} cards={complianceCards('));
        expect(header).toContain('label="Critical"');
        expect(header).toContain('scanLine.text');
        const card = page.slice(page.indexOf('</>)} cards={complianceCards('), page.indexOf('{/* Accept: a reason'));
        expect(card).toContain('above={(');
        expect(card).toContain('inScopeSentence(summary)');
        expect(card).toContain('width="full"');
    });
});

describe('Expiry Calendar', () => {
    it('is one wide card, the calendar with the bars at its right, full width at every width', () => {
        const cards = expiryCalendarCards(true);
        expect(cards).toEqual([{ id: 'calendar', ask: CALENDAR_ASK }]);
        expect(CALENDAR_ASK).toBeGreaterThan(760);
        const s = shapes(cards);
        for (const C of WIDTHS) {
            expect(s[C]).toEqual(['wide: calendar']);
            expect(widthOf(plan(cards, C), 'calendar')).toBe(C);
        }
        expect(expiryCalendarCards(false)).toEqual([]);
    });

    it('keeps the counts in the header, one grid as wide as it, and the bars beside the calendar in the card', () => {
        const page = source('modularca.adminui/src/pages/ExpiryCalendar.tsx');
        const header = page.slice(page.indexOf('<CardLayout headerClassName="space-y-4" header={(<>'), page.indexOf('cards={expiryCalendarCards('));
        expect(header).toContain('expiry-tiles-title');
        expect(header).toContain('<CounterGrid count={tiles.length}>');
        expect(header).not.toContain('max-w-4xl');
        const card = page.slice(page.indexOf('cards={expiryCalendarCards('));
        expect(card).toContain('<MonthGrid');
        expect(card).toContain('expiry-bars-title');
        expect(card).toContain('lg:[grid-template-columns:var(--expiry-columns)]');
    });
});

describe('Request Certificate', () => {
    const cards = requestFormCards({ fields: true, validity: true });

    it('declares every step wide with one ask, the explainer medium, and the Request button static at the bottom', () => {
        expect(cards.map((c) => [c.id, c.ask, c.static ?? ''])).toEqual([
            ['step-profiles', REQUEST_ASKS.step, ''], ['allowed', REQUEST_ASKS.allowed, ''], ['step-key', REQUEST_ASKS.step, ''],
            ['step-fields', REQUEST_ASKS.step, ''], ['step-validity', REQUEST_ASKS.step, ''], ['submit', 0, 'bottom'],
        ]);
        expect(requestFormCards({ fields: false, validity: true }).map((c) => c.id)).toEqual(['step-profiles', 'allowed', 'step-key', 'step-validity', 'submit']);
    });

    it('keeps the steps in order in one column, the explainer beside Step 1 from 1296 and after the steps at 752, the button last', () => {
        const s = shapes(cards);
        expect(s[752]).toEqual(['wide: step-profiles', 'wide: step-key', 'wide: step-fields', 'wide: step-validity', 'mixed: allowed', 'bottom: submit']);
        for (const C of [1296, 1648, 2288]) {
            expect(s[C], String(C)).toEqual(['wide: step-profiles, step-key, step-fields, step-validity | allowed', 'bottom: submit']);
            const p = plan(cards, C), S = cardSteps(C);
            expect(widthOf(p, 'step-key')).toBeCloseTo(S.twoThirds);
            expect(widthOf(p, 'allowed')).toBeCloseTo(S.third);
        }
    });

    it('SSH: the Sign key form is one medium card, half wide and centered from 1296', () => {
        const ssh = sshSignCards(true);
        const s = shapes(ssh);
        expect(s[752]).toEqual(['mixed: ssh-sign']);
        for (const C of [1296, 1648, 2288]) {
            const p = plan(ssh, C);
            expect(widthOf(p, 'ssh-sign')).toBeCloseTo(cardSteps(C).half);
            expect(cardCenterOffset(p)).toBeGreaterThan(0);
        }
        expect(sshSignCards(false)).toEqual([]);
    });

    it('puts the shared form on the layout on the admin and self-service pages, and keeps every walkthrough target', () => {
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).toContain('if (header !== undefined) {');
        expect(form).toContain('requestFormCards({ fields: showFields, validity: showValidityWindow })');
        for (const target of ['request-profiles', 'request-allowed', 'request-key', 'request-submit', 'request-field-ca', 'request-key-generate'])
            expect(form, target).toContain(`data-tour="${target}"`);
        expect(source('modularca.adminui/src/pages/IssueCertificate.tsx')).toContain('header={header}');
        expect(source('modularca.adminui/src/pages/self/RequestCertificate.tsx')).toContain('header={header}');
    });
});

describe('Windows Autoenrollment', () => {
    it('Setup: the checklist and recent enrollments in one column, what clients are given beside them from 1296', () => {
        const cards = msaeSetupCards({ readiness: true, recent: true });
        expect(cards.map((c) => [c.id, c.ask])).toEqual([['checklist', MSAE_ASKS.checklist], ['client', MSAE_ASKS.client], ['recent', MSAE_ASKS.recent]]);
        const s = shapes(cards);
        expect(s[752]).toEqual(['wide: checklist', 'wide: recent', 'mixed: client']);
        for (const C of [1296, 1648, 2288]) expect(s[C], String(C)).toEqual(['wide: checklist, recent | client']);
        expect(msaeSetupCards({ readiness: false, recent: true })).toEqual([]);
        expect(msaeSetupCards({ readiness: true, recent: false }).map((c) => c.id)).toEqual(['checklist', 'client']);
    });

    it('Templates: one table card, the smallest step that holds it, centered', () => {
        expect(TEMPLATES_TABLE_ASK).toBe(1074);
        const cards = msaeTemplatesCards();
        const s = shapes(cards);
        for (const C of WIDTHS) expect(s[C]).toEqual(['wide: templates']);
        expect(widthOf(plan(cards, 1648), 'templates')).toBeCloseTo(cardSteps(1648).twoThirds);
        expect(widthOf(plan(cards, 2288), 'templates')).toBeCloseTo(cardSteps(2288).half);
        expect(cardCenterOffset(plan(cards, 2288))).toBe(576);
    });

    it('drops the fixed narrow column', () => {
        expect(source('modularca.adminui/src/pages/MsaeSetup.tsx')).not.toContain('max-w-4xl space-y-5');
    });
});

describe('ACME', () => {
    it('asks for each table\'s columns', () => {
        expect(ACCOUNTS_TABLE_ASK).toBe(1270);
        expect(keysTableAsk(true)).toBe(1130);
        expect(keysTableAsk(false)).toBe(1094);
    });

    it('each tab is one card: the tables the smallest step that holds them, Settings half wide from 1296, all centered with the header', () => {
        const accounts = acmeTabCards('accounts', true), keys = acmeTabCards('keys', true), settings = acmeTabCards('settings', true);
        for (const C of WIDTHS) {
            expect(shapes(accounts)[C]).toEqual(['wide: accounts']);
            expect(shapes(keys)[C]).toEqual(['wide: keys']);
            expect(shapes(settings)[C]).toEqual(['mixed: settings']);
        }
        expect(widthOf(plan(accounts, 1648), 'accounts')).toBe(1648);
        expect(widthOf(plan(accounts, 2288), 'accounts')).toBeCloseTo(cardSteps(2288).twoThirds);
        expect(widthOf(plan(keys, 1648), 'keys')).toBeCloseTo(cardSteps(1648).threeQuarters);
        expect(ACME_SETTINGS_ASK).toBeLessThanOrEqual(cardSteps(1296).half - 20);
        expect(widthOf(plan(settings, 1296), 'settings')).toBeCloseTo(cardSteps(1296).half);
        expect(cardCenterOffset(plan(settings, 1296))).toBe(328);
    });

    it('puts the client address and the tabs in the header of every tab', () => {
        const page = source('modularca.adminui/src/pages/AcmeManagement.tsx');
        const header = page.slice(page.indexOf('    const header = (<>'), page.indexOf('    </>);', page.indexOf('    const header = (<>')));
        expect(header).toContain('<ClientAddress');
        expect(header).toContain('role="tablist"');
        expect(page.match(/<CardLayout header=/g)?.length).toBe(3);
    });
});

describe('Web TLS Certificate', () => {
    it('the current certificate wide, the reissue card beside it from 1296 and under it at 752', () => {
        const cards = webTlsCards();
        expect(cards.map((c) => [c.id, c.ask])).toEqual([['current', WEB_TLS_ASKS.current], ['reissue', WEB_TLS_ASKS.reissue]]);
        const s = shapes(cards);
        expect(s[752]).toEqual(['wide: current', 'mixed: reissue']);
        for (const C of [1296, 1648, 2288]) {
            expect(s[C], String(C)).toEqual(['wide: current | reissue']);
            expect(widthOf(plan(cards, C), 'reissue')).toBeCloseTo(cardSteps(C).third);
        }
    });
});

describe('Protocol Configuration', () => {
    it('asks for the table\'s columns, one column to a protocol shown', () => {
        expect(protocolTableAsk(6)).toBe(1082);
        expect(protocolTableAsk(4)).toBe(842);
    });

    it('alone, the table is the smallest step that holds it, centered', () => {
        const cards = protocolConfigCards({ protocols: 6, panel: false });
        for (const C of WIDTHS) expect(shapes(cards)[C]).toEqual(['wide: table']);
        expect(cardCenterOffset(plan(cards, 2288))).toBe(576);
    });

    it('with the panel open: the panel after the table at half width to 1296, beside it from 1648', () => {
        const cards = protocolConfigCards({ protocols: 6, panel: true });
        const s = shapes(cards);
        expect(s[752]).toEqual(['wide: table', 'mixed: panel']);
        expect(s[1296]).toEqual(['wide: table', 'mixed: panel']);
        expect(widthOf(plan(cards, 1296), 'panel')).toBeCloseTo(cardSteps(1296).half);
        for (const C of [1648, 2288]) expect(s[C], String(C)).toEqual(['wide: table | panel']);
        expect(PROTOCOL_PANEL_ASK).toBeLessThanOrEqual(cardSteps(1648).third - 18);
    });

    it('lets the card decide the panel\'s width', () => {
        expect(source('modularca.adminui/src/pages/ProtocolConfig.tsx')).not.toContain('className="lg:w-1/2 bg-raised');
        expect(source('modularca.adminui/src/pages/ProtocolDefaults.tsx')).not.toContain('lg:w-1/2');
    });
});

describe('IP Access Lists', () => {
    it('asks for the rules columns, with the CA column when a rule names a CA', () => {
        expect(rulesTableAsk(false)).toBe(1160);
        expect(rulesTableAsk(true)).toBe(1310);
    });

    it('the rules table first, the test box after it to 1648 and beside it at 2288', () => {
        const cards = whitelistsCards(false);
        expect(cards.find((c) => c.id === 'test')!.ask).toBe(ADDRESS_TEST_ASK);
        const s = shapes(cards);
        expect(s[752]).toEqual(['wide: rules', 'mixed: test']);
        expect(s[1296]).toEqual(['wide: rules', 'mixed: test']);
        expect(s[1648]).toEqual(['wide: rules', 'mixed: test']);
        expect(s[2288]).toEqual(['wide: rules | test']);
        expect(widthOf(plan(cards, 1296), 'test')).toBeCloseTo(cardSteps(1296).half);
        expect(cardCenterOffset(plan(cards, 1648))).toBe(208);
    });

    it('keeps the master switch in the header and every walkthrough target', () => {
        const page = source('modularca.adminui/src/pages/Whitelists.tsx');
        const header = page.slice(page.indexOf('<CardLayout header={(<>'), page.indexOf('cards={whitelistsCards('));
        expect(header).toContain('data-tour="ip-access-switch"');
        for (const target of ['ip-access-precedence', 'ip-access-banner', 'ip-access-switch', 'ip-access-rules']) expect(page, target).toContain(`data-tour="${target}"`);
        expect(source('modularca.adminui/src/components/IpAccessTestBox.tsx')).toContain('data-tour="ip-access-test"');
    });
});
