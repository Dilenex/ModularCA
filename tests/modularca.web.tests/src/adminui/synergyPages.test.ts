import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { cardBlock, cardCenterOffset, cardSteps, placeCardLayout, planCardLayout, tablePageCards, type CardPlan, type CardSpec } from '@shared/cardLayout';
import {
    ATTENTION_FOOTER_PX, ATTENTION_ROW_PX, CARD_FRAME_PX, CARD_HEADER_PX, DASHBOARD_ASKS, LIST_ROW_PX, RESERVED_ROWS, TILE_IDS, dashboardCards, reservedBodyPx,
} from '@adminui/pages/dashboardLayout';
import { SSH_TABLE_ASK, X509_TABLE_ASK, certificatesBlockSets, sshCards, x509Cards } from '@adminui/pages/certificatesLayout';
import { HEALTH_ASKS, systemHealthCards } from '@adminui/pages/systemHealthLayout';
import { AUDIT_GENERAL_TABLE_ASK, GROUPS_TABLE_ASK, ROLES_TABLE_ASK } from '@adminui/pages/listPageLayout';

/**
 * The Dashboard, Leaf Certificates and System Health on the Synergy layout. Each page declares its
 * cards as data; these tests plan them at the content widths of 1024, 1568, 1920 and 2560 px
 * windows (less the 224 px menu and 24 px of page padding each side), as CardLayout does there:
 * those windows are not phones, so the plan is never the one-column phone plan. A page whose
 * cards end short of the page is centered: every card moves right by `cardCenterOffset`.
 */

const WIDTHS = [752, 1296, 1648, 2288] as const;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const plan = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false });
/** Each section as `zone: column | column`, each column its lines, each line its card ids joined by "+". */
const shape = (p: CardPlan) => p.sections.map((s) => `${s.zone}: ${s.columns.map((c) => c.lines.map((l) => l.map((x) => x.id).join('+')).join(', ')).join(' | ')}`);
const widthOf = (p: CardPlan, id: string) => p.cards.find((c) => c.id === id)!.width;

/** No card below its ask, every card inside the page, kinds from the ask alone. */
function checkAsks(cards: readonly CardSpec[], p: CardPlan) {
    for (const c of cards) {
        const placed = p.cards.find((k) => k.id === c.id)!;
        expect(placed.width, c.id).toBeGreaterThanOrEqual(Math.min(c.ask, p.width) - 1e-6);
        expect(placed.x + placed.width, c.id).toBeLessThanOrEqual(p.width + 1e-6);
    }
}

describe('the Dashboard', () => {
    const cards = dashboardCards({ tops: ['health'], tiles: [...TILE_IDS], activity: true, requests: false });

    it('declares static notices and the health strip, seven small tiles of one height, and four medium list cards with reserved heights', () => {
        const all = dashboardCards({ tops: ['offer', 'start', 'outgrown', 'administrators', 'health'], tiles: [...TILE_IDS], activity: true, requests: true });
        expect(all.filter((c) => c.static === 'top').map((c) => c.id)).toEqual(['offer', 'start', 'outgrown', 'administrators', 'health']);
        expect(all.filter((c) => c.id.startsWith('tile-')).every((c) => c.ask === DASHBOARD_ASKS.tile && c.ask <= 330 && c.height === all[5].height)).toBe(true);
        expect(all.filter((c) => !c.static && !c.id.startsWith('tile-')).map((c) => [c.id, c.ask, c.rows])).toEqual([
            ['attention', 560, 4], ['activity', 560, 8], ['cas', 440, 3], ['certificates', 440, 3], ['requests', 480, 4],
        ]);
        expect(reservedBodyPx('activity')).toBe(8 * LIST_ROW_PX);
        expect(reservedBodyPx('attention')).toBe(4 * ATTENTION_ROW_PX + ATTENTION_FOOTER_PX);
        expect(all.find((c) => c.id === 'activity')!.height).toBe(CARD_FRAME_PX + CARD_HEADER_PX + 8 * LIST_ROW_PX);
        expect(RESERVED_ROWS).toEqual({ activity: 8, attention: 4, cas: 3, certificates: 3, requests: 4 });
    });

    it('at 752: the tiles two across, then each list card full width, tallest first', () => {
        const p = plan(cards, 752);
        expect(shape(p)).toEqual([
            'top: health',
            'mixed: tile-expiring+tile-expired', 'mixed: tile-pending+tile-total', 'mixed: tile-active+tile-revoked', 'mixed: tile-groups',
            'mixed: activity', 'mixed: attention', 'mixed: cas', 'mixed: certificates',
        ]);
        expect(widthOf(p, 'tile-expiring')).toBe(cardSteps(752).half);
        expect(widthOf(p, 'attention')).toBe(752);
        checkAsks(cards, p);
    });

    it('at 1296: six tiles left of Recent Activity, the seventh under them, CA Overview and Recent Certificates left and Needs attention right', () => {
        const C = 1296;
        const p = plan(cards, C);
        expect(shape(p)).toEqual([
            'top: health',
            'mixed: tile-expiring+tile-expired, tile-pending+tile-total, tile-active+tile-revoked, tile-groups, cas, certificates | activity, attention',
        ]);
        const S = cardSteps(C);
        expect(widthOf(p, 'tile-groups')).toBe(S.quarter);
        for (const id of ['activity', 'attention', 'cas', 'certificates']) expect(widthOf(p, id)).toBe(S.half);
        checkAsks(cards, p);
        // Placed with the reserved heights, the left column is squared off to the right and every tile shares one height.
        const placed = placeCardLayout(p, Object.fromEntries(cards.map((c) => [c.id, c.height])));
        const tileHeights = new Set(placed.cards.filter((c) => c.id.startsWith('tile-')).map((c) => Math.round(c.height ?? 104)));
        expect(tileHeights.size).toBe(1);
        expect(placed.order.slice(0, 4)).toEqual(['health', 'tile-expiring', 'tile-expired', 'activity']);
    });

    for (const C of [1648, 2288]) {
        it(`at ${C}: the seven tiles in one row, then the list cards`, () => {
            const p = plan(cards, C);
            expect(shape(p)[1]).toBe('mixed: tile-expiring+tile-expired+tile-pending+tile-total+tile-active+tile-revoked+tile-groups');
            for (const id of TILE_IDS) expect(widthOf(p, id)).toBeCloseTo((C - 6 * 16) / 7, 6);
            checkAsks(cards, p);
        });
    }

    it('at 1648: the list cards in two columns that end together', () => {
        const p = plan(cards, 1648);
        expect(shape(p)[2]).toBe('mixed: activity, certificates | attention, cas');
        const placed = placeCardLayout(p, Object.fromEntries(cards.map((c) => [c.id, c.height])));
        const ends = placed.sections[2].columns.map((col) => { const last = col.lines[col.lines.length - 1]; return last.y + last.height; });
        expect(Math.abs(ends[0] - ends[1])).toBeLessThan(0.01);
    });

    it('at 2288: the list cards in three third-wide columns, in their order', () => {
        const p = plan(cards, 2288);
        expect(shape(p)[2]).toBe('mixed: activity | attention | cas, certificates');
        expect(widthOf(p, 'activity')).toBeCloseTo(cardSteps(2288).third, 6);
        checkAsks(cards, p);
        // With the reserved heights Recent Activity (399) is the longest column; Needs attention (308) ends 91 px short,
        // within its allowance (30% of its height, 92), and the third column (374) 25 px short: all three end together.
        const placed = placeCardLayout(p, Object.fromEntries(cards.map((c) => [c.id, c.height])));
        expect(placed.cards.find((c) => c.id === 'activity')!.height).toBeUndefined();
        const ends = placed.sections[2].columns.map((col) => { const last = col.lines[col.lines.length - 1]; return last.y + last.height; });
        expect(Math.max(...ends) - Math.min(...ends)).toBeLessThan(0.01);
    });

    it('keeps the listed order of its cards in one column on a phone', () => {
        const p = planCardLayout(cards, 500);
        expect(p.narrow).toBe(true);
        expect(p.cards.map((c) => c.id)).toEqual(['health', ...TILE_IDS, 'attention', 'activity', 'cas', 'certificates']);
    });

    it('renders through CardLayout, and keeps every walkthrough target', () => {
        const page = source('modularca.adminui/src/pages/Dashboard.tsx');
        expect(page).toContain('<CardLayout header={(\n                <TourHeading title="Dashboard"');
        expect(page).toContain(')} cards={layoutCards} />');
        for (const target of ['dashboard-health', 'dashboard-stats', 'dashboard-attention', 'dashboard-cas', 'dashboard-activity']) expect(page).toContain(`data-tour="${target}"`);
        expect(page).not.toContain('max-h-96 overflow-y-auto');
        expect(page).toContain('style={{ minHeight: reservedBodyPx(\'attention\') }}');
        expect(page).toContain('style={{ minHeight: reservedBodyPx(\'cas\') }}');
        expect(source('modularca.adminui/src/components/cards/DataCard.tsx')).toContain('minHeight: reserveRows * LIST_ROW_PX');
    });
});

describe('Leaf Certificates', () => {
    it('asks for its columns at their defaults', () => {
        expect(X509_TABLE_ASK).toBe(1170);
        expect(SSH_TABLE_ASK).toBe(1330);
    });

    it('X.509: one table on an empty page takes the smallest of half, two thirds, three quarters and full that holds it', () => {
        const cards = x509Cards();
        const expected: Record<number, number> = { 752: 752, 1296: 1296, 1648: cardSteps(1648).threeQuarters, 2288: cardSteps(2288).twoThirds };
        for (const C of WIDTHS) {
            const p = plan(cards, C);
            expect(p.empty).toBe(true);
            expect(shape(p)).toEqual(['wide: certificates']);
            expect(widthOf(p, 'certificates')).toBeCloseTo(expected[C], 6);
            checkAsks(cards, p);
        }
    });

    it('X.509: the table, and the heading and tabs with it, are centered where the table is narrower than the page', () => {
        const offsets = WIDTHS.map((C) => cardCenterOffset(plan(x509Cards(), C)));
        expect(offsets).toEqual([0, 0, 208, 384]);
        const placed = placeCardLayout(plan(x509Cards(), 2288), { certificates: 600 });
        expect(placed.cards[0].x).toBe(384);
        expect(placed.extent.left).toBe(384);
    });

    it('SSH: one table card sized like the X.509 table, the PQC Only notice and the find box in the header over it', () => {
        const cards = sshCards();
        const expected: Record<number, number> = { 752: 752, 1296: 1296, 1648: 1648, 2288: cardSteps(2288).twoThirds };
        for (const C of WIDTHS) {
            const p = plan(cards, C);
            expect(shape(p)).toEqual(['wide: ssh-certificates']);
            expect(widthOf(p, 'ssh-certificates')).toBeCloseTo(expected[C], 6);
            checkAsks(cards, p);
        }
        const ssh = source('modularca.adminui/src/pages/SshCertificates.tsx');
        expect(ssh).toContain('{sshBlockedByPqcOnly(pqcOnly) && <InlineNotice notice={PQC_ONLY_W12} severity="warning" />}\n                <SshLogLineLookup />\n            </>)} blockSets={blockSets} cards={sshCards()');
    });

    it('keeps one block for both tabs: the heading and tabs do not move when the tab changes', () => {
        const sets = certificatesBlockSets({ x509: true, ssh: true });
        for (const C of WIDTHS) {
            const block = cardBlock(sets, C, { narrow: false });
            const a = placeCardLayout(plan(x509Cards(), C), { certificates: 600 }, block);
            const b = placeCardLayout(plan(sshCards(), C), { 'ssh-certificates': 600 }, block);
            expect(a.extent, String(C)).toEqual(b.extent);
            expect(a.cards[0].x).toBe(a.extent.left);
        }
        // At 1648 the SSH table is full width, so the X.509 table starts at the left edge with the heading.
        expect(cardBlock(sets, 1648, { narrow: false }).offset).toBe(0);
        expect(cardBlock(sets, 2288, { narrow: false }).offset).toBe(Math.floor((2288 - cardSteps(2288).twoThirds) / 2));
        expect(certificatesBlockSets({ x509: true, ssh: false })).toEqual([x509Cards()]);
    });

    it('puts the filter row inside the table card, and shows the serial copy icon on hover and on focus', () => {
        const page = source('modularca.adminui/src/pages/Certificates.tsx');
        expect(page).toContain('<CardLayout header={header} blockSets={blockSets} cards={x509Cards().map(');
        expect(page).toContain("{active === 'X.509' && <X509Certificates header={header} blockSets={blockSets} />}");
        expect(page).toContain('<div data-tour="certificates-table">\n            <DataTable<any>\n                width="full"\n                above={(');
        expect(page).toContain('focus-visible:opacity-100 max-md:opacity-100 group-hover/row:opacity-100');
        expect(page).toContain('aria-label={copied ? \'Serial copied\' : `Copy serial ${full}`}');
        expect(page).not.toContain("{copied ? 'copied' : 'copy'}");
        expect(source('shared/common/src/components/DataTable.tsx')).toContain('className={`group/row grid items-center');
        const ssh = source('modularca.adminui/src/pages/SshCertificates.tsx');
        expect(ssh).toContain('cards={sshCards().map(');
    });

    it('links the quick view\'s service line to the CA\'s page', () => {
        const page = source('modularca.adminui/src/pages/Certificates.tsx');
        expect(page).toContain('<Link to={caServicePageHref(c.caServiceUse)} className="text-accent-ink hover:underline">{c.caServiceUse.caName}</Link>');
    });
});

describe('System Health', () => {
    const cards = systemHealthCards({ modeTop: false, findings: ['backups'], healthy: true });

    it('keeps the attention list, the findings and the Healthy row static above, System Status and Protocol Activity medium, and the mode below', () => {
        expect(cards.map((c) => [c.id, c.static ?? (c.ask <= 760 ? 'medium' : 'wide')])).toEqual([
            ['attention', 'top'], ['finding-backups', 'top'], ['healthy', 'top'], ['status', 'medium'], ['activity', 'medium'], ['mode', 'bottom'],
        ]);
        expect(HEALTH_ASKS).toEqual({ status: 440, activity: 480 });
        expect(systemHealthCards({ modeTop: true, findings: [], healthy: false }).map((c) => c.id)).toEqual(['attention', 'mode', 'status', 'activity']);
    });

    it('puts System Status and Protocol Activity side by side from 1296, one under the other at 752', () => {
        expect(shape(plan(cards, 752))).toEqual(['top: attention', 'top: finding-backups', 'top: healthy', 'mixed: status', 'mixed: activity', 'bottom: mode']);
        for (const C of [1296, 1648, 2288]) {
            const p = plan(cards, C);
            expect(shape(p)).toEqual(['top: attention', 'top: finding-backups', 'top: healthy', 'mixed: status | activity', 'bottom: mode']);
            expect(widthOf(p, 'status')).toBe(cardSteps(C).half);
            checkAsks(cards, p);
            expect(cardCenterOffset(p)).toBe(0);
        }
    });

    it('writes the time with the console\'s date and time formatter, and keeps every walkthrough target', () => {
        const page = source('modularca.adminui/src/pages/SystemHealth.tsx');
        expect(page).toContain('<DetailField label="Current Time" value={consoleDateTime(new Date(now))} />');
        expect(page).not.toContain('toLocaleString()');
        expect(page).not.toContain('toLocaleTimeString()');
        for (const target of ['health-attention', 'health-mode', 'health-checks', 'health-ocsp', 'health-baseline', 'health-dr']) expect(page).toContain(`data-tour="${target}"`);
        expect(page).toContain('<CardLayout header={<TourHeading title="System Health" tourId="admin-health" />}');
    });
});

describe('single-table list pages', () => {
    /** The step a width is, by name. */
    const stepOf = (w: number, C: number) => {
        const S = cardSteps(C);
        return (['half', 'twoThirds', 'threeQuarters', 'full'] as const).find((k) => Math.abs(S[k] - w) < 1e-6)!;
    };
    const table = (ask: number) => WIDTHS.map((C) => {
        const p = plan(tablePageCards(ask), C);
        return [stepOf(widthOf(p, 'table'), C), cardCenterOffset(p)];
    });

    it('asks for their columns at their defaults', () => {
        expect([ROLES_TABLE_ASK, GROUPS_TABLE_ASK, AUDIT_GENERAL_TABLE_ASK]).toEqual([950, 820, 1150]);
    });

    it('take the smallest of half, two thirds, three quarters and full that holds the table, and are centered', () => {
        // [step, left offset] at 752, 1296, 1648 and 2288.
        expect(table(ROLES_TABLE_ASK)).toEqual([['full', 0], ['threeQuarters', 164], ['twoThirds', 277], ['half', 576]]);
        expect(table(GROUPS_TABLE_ASK)).toEqual([['full', 0], ['twoThirds', 218], ['twoThirds', 277], ['half', 576]]);
        expect(table(AUDIT_GENERAL_TABLE_ASK)).toEqual([['full', 0], ['full', 0], ['threeQuarters', 208], ['twoThirds', 384]]);
    });

    const pages = [
        'CertificateRequests', 'Users', 'GroupManagement', 'RoleManagement', 'CaManagement', 'EnrollmentManagement', 'AuditLogs',
        'Ceremonies', 'ProfileManagement', 'RequestProfiles', 'NotificationManagement', 'Distribution', 'LdapPublishers', 'SshCertificates',
    ];
    it('render their table through TablePage at the card\'s full width, with the heading in its header', () => {
        for (const name of pages) {
            const page = source(`modularca.adminui/src/pages/${name}.tsx`);
            expect(page, name).toContain('<TablePage ');
            const tables = page.split('<TablePage ').length - 1;
            expect(page.split('</TablePage>').length - 1, name).toBe(tables);
            expect(page.split(/<DataTable<[^>]+>\s*\n\s*width="full"/).length - 1, name).toBeGreaterThanOrEqual(tables);
        }
        for (const name of ['DeletedAccountsPanel', 'ServiceIdentitiesPanel']) expect(source(`modularca.adminui/src/components/${name}.tsx`), name).toContain('<TablePage ');
        expect(source('modularca.adminui/src/pages/RoleManagement.tsx')).toContain('<TablePage ask={tableAskWidth(columns, { open: true, tick: true })} header={(<>\n            <h1 className="text-xl font-semibold text-ink">Roles</h1>');
        expect(source('modularca.adminui/src/pages/CaManagement.tsx')).toContain('<div data-tour="authorities-table">\n            <DataTable<any>\n                width="full"');
    });

    it('keep their columns\' widths in one place, so the ask cannot drift from the table', () => {
        expect(source('modularca.adminui/src/pages/RoleManagement.tsx')).toContain("...ROLE_COLUMN_SIZES.gives");
        expect(source('modularca.adminui/src/pages/GroupManagement.tsx')).toContain("...GROUP_COLUMN_SIZES.displayName");
        expect(source('modularca.adminui/src/pages/AuditLogs.tsx')).toContain("...AUDIT_GENERAL_COLUMN_SIZES.actionType");
    });
});

describe('CardLayout on these pages', () => {
    it('lays out for a phone by the window, as DataTable does, not by the width beside the menu', () => {
        const layout = source('shared/common/src/components/CardLayout.tsx');
        expect(layout).toContain('const narrow = useNarrowScreen();');
        expect(layout).toContain('{ previous: current.current?.plan, narrow: false, mediumOrder, block }');
        expect(planCardLayout(x509Cards(), 752).narrow).toBe(true);
        expect(planCardLayout(x509Cards(), 752, { narrow: false }).narrow).toBe(false);
    });
});
