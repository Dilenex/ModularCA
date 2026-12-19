import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
    CARD_STRETCH_MAX_PX, CARD_STRETCH_SHARE, cardBlock, cardKind, cardSteps, placeCardLayout, planCardLayout, tablePageCards,
    type CardBlock, type CardPlacement, type CardSpec,
} from '@shared/cardLayout';
import { caBlockSets, caTabCards, type CaLayoutFacts } from '@adminui/pages/caDetailLayout';
import { AUDIT_TABS, USERS_BLOCK_SETS, USERS_TAB_ASKS, auditTabAsk } from '@adminui/pages/listPageLayout';
import { profileCards, userCards } from '@adminui/pages/detailPageLayout';
import { profilesBlockSets } from '@adminui/pages/profilesLayout';
import { distributionBlockSets } from '@adminui/pages/distributionLayout';
import { acmeBlockSets } from '@adminui/pages/acmePage';
import { schedulesBlockSets } from '@adminui/pages/schedulesLayout';
import { notificationBlockSets } from '@adminui/pages/notificationsLayout';
import { requestCertificateBlockSets } from '@adminui/pages/requestCertificateLayout';
import { msaeBlockSets } from '@adminui/pages/windowsAutoenrollmentLayout';
import { monthCells, monthWeekCells } from '@adminui/pages/expiryCalendarView';

/**
 * Round 14 of the Synergy layout: the fourteen findings from the first look at 0.4.7-dev.1.15.
 * The plans are made at the content widths of 1024, 1568, 1920 and 2560 px windows, as CardLayout
 * makes them there (never the one-column phone plan).
 */

const WIDTHS = [752, 1296, 1648, 2288] as const;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const heightsOf = (cards: readonly CardSpec[]) => Object.fromEntries(cards.map((c) => [c.id, c.height ?? 200]));
/** Where the header sits over a set of cards placed in the page's block: its left edge and width. */
const headerOf = (cards: readonly CardSpec[], C: number, block: CardBlock): [number, number] => {
    const p: CardPlacement = placeCardLayout(planCardLayout(cards, C, { narrow: false }), heightsOf(cards), block);
    return [p.extent.left, p.extent.right - p.extent.left];
};
/** The header's place on every set of a page, at every width: one place a width. */
function expectStill(sets: readonly (readonly CardSpec[])[], name: string) {
    for (const C of WIDTHS) {
        const block = cardBlock(sets, C, { narrow: false });
        const places = sets.filter((s) => s.length).map((s) => headerOf(s, C, block));
        for (const place of places) expect(place, `${name} at ${C}`).toEqual(places[0]);
        // A narrower set starts at the block's left edge, under the title.
        for (const s of sets.filter((x) => x.length)) {
            const p = placeCardLayout(planCardLayout(s, C, { narrow: false }), heightsOf(s), block);
            expect(Math.min(...p.cards.map((c) => c.x)), `${name} at ${C}`).toBe(p.extent.left);
        }
    }
}

const CA: CaLayoutFacts = { lifetime: true, certificate: true, ssh: false, ocsp: true, id: true, certView: true, certRevoke: true };

describe('1. the header does not move when the tab or the mode changes', () => {
    it('the CA page: one block for the four tabs', () => {
        expectStill(caBlockSets(CA), 'CA page');
        // The Overview spans the page from 1296, so the Keys & Renewal tables start at its left edge there.
        expect(cardBlock(caBlockSets(CA), 1648, { narrow: false }).offset).toBe(0);
        // Without a certificate the Keys tab has no cards: the header keeps the block's place all the same.
        const bare = { ...CA, certificate: false };
        expect(caTabCards('keys', bare)).toEqual([]);
        const block = cardBlock(caBlockSets(bare), 2288, { narrow: false });
        expect(headerOf([], 2288, block)).toEqual(headerOf(caTabCards('overview', bare), 2288, block));
    });

    it('Audit Logs: one block for the seven tabs, whatever their columns', () => {
        const sets = AUDIT_TABS.map((t) => tablePageCards(auditTabAsk(t)));
        expect(new Set(AUDIT_TABS.map(auditTabAsk)).size).toBeGreaterThan(2);
        expectStill(sets, 'Audit Logs');
    });

    it('Users: one block for People, Service identities and Deleted', () => {
        expect(USERS_TAB_ASKS.deleted).toBeLessThan(USERS_TAB_ASKS.people);
        expectStill(USERS_BLOCK_SETS, 'Users');
    });

    it('every other tabbed page, from its declarations', () => {
        expectStill(profilesBlockSets(), 'Profiles');
        expectStill(distributionBlockSets(true), 'CA Distribution');
        expectStill(acmeBlockSets(true), 'ACME');
        expectStill(schedulesBlockSets(), 'Schedules');
        expectStill(notificationBlockSets({ tableAsk: 1100, admin: true }), 'Notifications');
        expectStill(requestCertificateBlockSets({ x509: true, ssh: true }), 'Request Certificate');
        expectStill(msaeBlockSets({ recent: true }), 'Windows Autoenrollment');
    });

    it('a record page: view and edit are one block (a certificate profile and a user)', () => {
        expectStill([profileCards({ kind: 'cert', mode: 'view', inheritance: true }), profileCards({ kind: 'cert', mode: 'edit' })], 'certificate profile');
        expectStill([userCards({ mode: 'view', certificates: true, ssh: true, delete: true }), userCards({ mode: 'edit', certificates: true, ssh: true, delete: true })], 'user');
        // The profile's form alone would be half wide and centered at 2288; in the block it starts at the left edge, with the title.
        const block = cardBlock([profileCards({ kind: 'cert', mode: 'view', inheritance: true }), profileCards({ kind: 'cert', mode: 'edit' })], 2288, { narrow: false });
        expect(block.offset).toBe(0);
    });

    it('is built into the shell and every tabbed page', () => {
        const shell = source('modularca.adminui/src/components/DetailPage.tsx');
        expect(shell).toContain("...setsOf(children(activeMode === 'edit' ? 'view' : 'edit', { setMode: setModeSafe }))");
        expect(source('shared/common/src/components/TablePage.tsx')).toContain('blockSets={blockSets}');
        const pages = ['CaDetail', 'AuditLogs', 'Users', 'ProfileManagement', 'RequestProfiles', 'CaManagement', 'Distribution', 'LdapPublishers', 'Schedules',
            'NotificationManagement', 'Certificates', 'SshCertificates', 'AcmeManagement', 'MsaeSetup', 'WindowsTemplates', 'IssueCertificate'];
        for (const name of pages) expect(source(`modularca.adminui/src/pages/${name}.tsx`), name).toMatch(/blockSets[=:]/);
        for (const name of ['ServiceIdentitiesPanel', 'DeletedAccountsPanel', 'CertificateRequestForm'])
            expect(source(`modularca.adminui/src/components/${name}.tsx`), name).toContain('blockSets={');
    });
});

describe('4. a summary card in a header spans it', () => {
    it('the CA page\'s summary and ACME\'s client address are as wide as the block, contents packed left', () => {
        const ca = source('modularca.adminui/src/pages/CaDetail.tsx');
        expect(ca).not.toContain('data-tour="ca-summary" className="max-w-4xl"');
        expect(ca).toContain('@[58rem]:grid-cols-2 @[88rem]:grid-cols-3 @[118rem]:grid-cols-4');
        const acme = source('modularca.adminui/src/pages/AcmeManagement.tsx');
        expect(acme).toContain('<section className={cardClass} aria-labelledby="acme-client-address">');
    });
});

describe('6. a notice in a header spans the header', () => {
    it('carries no width cap of its own', () => {
        expect(source('modularca.adminui/src/pages/RoleManagement.tsx')).toContain('<InlineNotice severity="info" notice={ROLES_EXPLAINED} />');
        expect(source('modularca.adminui/src/pages/RoleDetail.tsx')).not.toContain('<InlineNotice severity="info" className="max-w-3xl"');
        expect(source('modularca.adminui/src/pages/Distribution.tsx')).not.toContain('severity="warning" className="max-w-3xl"');
        expect(source('modularca.adminui/src/pages/Ceremonies.tsx')).not.toContain('className={`max-w-3xl flex flex-wrap items-start gap-3');
        expect(source('modularca.adminui/src/pages/ExpiryCalendar.tsx')).not.toContain('<div className="max-w-4xl"><InlineNotice');
        expect(source('shared/common/src/components/InlineNotice.tsx')).not.toMatch(/max-w-/);
    });
});

describe('9. the user page', () => {
    const cards = userCards({ mode: 'view', certificates: true, ssh: true, delete: true });

    it('puts Account and Sign-in first: beside the tables at 2288, before them below', () => {
        for (const C of [752, 1296, 1648]) {
            const p = planCardLayout(cards, C, { narrow: false });
            expect(p.cards.slice(0, 2).map((c) => c.id), String(C)).toEqual(['account', 'signIn']);
            expect(p.sections[0].zone).toBe('lead');
        }
        const wide = planCardLayout(cards, 2288, { narrow: false });
        expect(wide.sections[0].columns[1].lines.slice(0, 2).map((l) => l[0].id)).toEqual(['account', 'signIn']);
    });

    it('leaves no small card alone on a line, and stretches no card past the squaring limit', () => {
        for (const C of WIDTHS) {
            const p = planCardLayout(cards, C, { narrow: false });
            for (const s of p.sections) for (const col of s.columns) for (const line of col.lines) {
                if (line.length !== 1 || cardKind(cards.find((c) => c.id === line[0].id)!.ask) !== 'small') continue;
                // A small card alone on its line fills its column (it is last in it), never a quarter with blank beside it.
                expect(line[0].width, `${line[0].id} at ${C}`).toBeCloseTo(col.width, 6);
            }
            const placed = placeCardLayout(p, heightsOf(cards));
            for (const c of placed.cards) {
                if (c.height === undefined) continue;
                const own = cards.find((k) => k.id === c.id)!.height!;
                expect(c.height - own, `${c.id} at ${C}`).toBeLessThanOrEqual(Math.max(CARD_STRETCH_MAX_PX, CARD_STRETCH_SHARE * own) + 1e-6);
            }
        }
    });

    it('ends the page on the block\'s edges, at most two widths a row group', () => {
        for (const C of WIDTHS) {
            const p = planCardLayout(cards, C, { narrow: false });
            for (const s of p.sections) {
                const widths = new Set(s.columns.flatMap((col) => col.lines.flatMap((l) => l.map((x) => Math.round(x.width)))));
                expect(widths.size, `${s.zone} at ${C}`).toBeLessThanOrEqual(2);
            }
            const last = p.sections[p.sections.length - 1];
            const right = Math.max(...last.columns.map((col) => col.x + col.width));
            expect(right, String(C)).toBeCloseTo(C, 6);
        }
    });
});

describe('10. the group page', () => {
    it('closes the SSH login names card with its paragraphs, inside it', () => {
        const ssh = source('modularca.adminui/src/components/SshLoginNameGrants.tsx');
        const card = ssh.slice(ssh.indexOf('<DetailSection title="SSH login names">\n        <div className="space-y-2">'));
        const end = card.indexOf('</DetailSection>');
        expect(card.indexOf('tableId="group-ssh-login-names"')).toBeLessThan(end);
        expect(card.indexOf('What the members of {groupName} may ask an SSH certificate for')).toBeLessThan(end);
        expect(card.indexOf('{LIVE_FOOTNOTE}')).toBeLessThan(end);
    });
});

describe('11 and 12. the Expiry Calendar\'s month grid', () => {
    it('draws every week of the month as seven cells, the days outside it as quiet frames, blanks after the last week', () => {
        // December 2026 starts on a Tuesday and ends on a Thursday: five weeks.
        const dec = monthWeekCells({ year: 2026, month: 12 });
        expect(dec).toHaveLength(42);
        expect(dec.slice(0, 3)).toEqual([{ kind: 'outside' }, { kind: 'outside' }, { kind: 'day', day: 1 }]);
        expect(dec.slice(32, 35)).toEqual([{ kind: 'day', day: 31 }, { kind: 'outside' }, { kind: 'outside' }]);
        expect(dec.slice(35).every((c) => c.kind === 'blank')).toBe(true);
        // February 2026 starts on a Sunday and fills four weeks exactly: no outside cells.
        const feb = monthWeekCells({ year: 2026, month: 2 });
        expect(feb.filter((c) => c.kind === 'outside')).toHaveLength(0);
        expect(feb.filter((c) => c.kind === 'blank')).toHaveLength(14);
        // The days are where monthCells puts them, so the reading and keyboard order are as before.
        for (const m of [{ year: 2026, month: 12 }, { year: 2027, month: 3 }])
            expect(monthWeekCells(m).map((c) => (c.kind === 'day' ? c.day : null))).toEqual(monthCells(m));
    });

    it('draws an outside cell as a frame only, not a stop, and gives a day number the muted text', () => {
        const page = source('modularca.adminui/src/pages/ExpiryCalendar.tsx');
        expect(page).toContain("if (cell.kind === 'outside') return <div key={`o${i}`} aria-hidden=\"true\" className=\"rounded border border-line/60 bg-sunken/60\" />;");
        expect(page).toContain("`px-0.5 ${has ? 'text-ink' : 'text-ink-muted'}`");
        expect(page).not.toContain('text-ink-faint');
    });
});

describe('13 and 14. surfaces', () => {
    it('lays the Dashboard\'s CA Overview rows on the card\'s surface, as the other list cards', () => {
        expect(source('modularca.adminui/src/pages/Dashboard.tsx')).toContain('className="flex items-center justify-between gap-3 px-4 h-11 border-b border-line hover:bg-hover transition-colors"');
    });

    it('lays the settings sections\' headers on the card surface', () => {
        const fields = source('modularca.adminui/src/components/SettingsFields.tsx');
        expect(fields).toContain('<button onClick={onToggle} className="w-full px-4 py-3 flex items-center gap-2 text-left hover:bg-hover transition-colors">');
        expect(fields).toContain("export const cardClass = 'bg-raised border border-line rounded-lg overflow-hidden';");
    });
});

describe('the steps at the four widths', () => {
    it('are the ones the plans use', () => {
        expect(WIDTHS.map((C) => Math.round(cardSteps(C).twoThirds))).toEqual([496, 859, 1093, 1520]);
    });
});
