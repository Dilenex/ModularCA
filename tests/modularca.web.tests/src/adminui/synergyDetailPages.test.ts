import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { cardCenterOffset, cardKind, cardSteps, planCardLayout, type CardPlan, type CardSpec } from '@shared/cardLayout';
import {
    DETAIL_ASKS, DN_RULE_COLUMN_SIZES, GROUP_MEMBER_COLUMN_SIZES, SECTION_FRAME_PX, USER_GROUP_COLUMN_SIZES, USER_REQUEST_COLUMN_SIZES,
    auditLogCards, certificateCards, certificateRequestCards, crlScheduleCards, groupCards, ldapPublisherCards, mySshCertificateCards,
    profileCards, roleCards, schedulerJobCards, spaceCards, sshCaKeyCards, sshCertificateCards, userCards, whitelistCards, windowsTemplateCards,
} from '@adminui/pages/detailPageLayout';
import { CA_ASKS, CA_TAB_CARD_IDS, PROTOCOL_COLUMN_SIZES, caTabCards, type CaLayoutFacts } from '@adminui/pages/caDetailLayout';
import { tableAskWidth } from '@shared/tableTracks';

/**
 * The CA page and every record page on the Synergy layout. Each page declares its cards as data
 * (detailPageLayout.ts, caDetailLayout.ts); these tests plan them at the content widths of 1024,
 * 1568, 1920 and 2560 px windows (less the 224 px menu and 24 px of page padding each side), as
 * CardLayout does there: never the one-column phone plan.
 */

const WIDTHS = [752, 1296, 1648, 2288] as const;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../modularca.adminui/src/${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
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

/** A CA with everything: a certificate, a lifetime, OCSP, and a reader who may view and revoke. */
const CA: CaLayoutFacts = { lifetime: true, certificate: true, ssh: false, ocsp: true, id: true, certView: true, certRevoke: true };

const CASES: { name: string; cards: CardSpec[]; shapes: Record<(typeof WIDTHS)[number], string[]> }[] = [
    {
        name: 'an audit entry',
        cards: auditLogCards(),
        shapes: {
            752: ['mixed: entry'],
            1296: ['mixed: entry'],
            1648: ['mixed: entry'],
            2288: ['mixed: entry'],
        },
    },
    {
        name: 'a certificate',
        cards: certificateCards({ found: true }),
        shapes: {
            752: ['mixed: certificate', 'mixed: extensions', 'mixed: acl'],
            1296: ['mixed: certificate | extensions, acl'],
            1648: ['mixed: certificate | extensions, acl'],
            2288: ['mixed: certificate | extensions | acl'],
        },
    },
    {
        name: 'a certificate request',
        cards: certificateRequestCards({ privateKey: true }),
        shapes: {
            752: ['mixed: request', 'mixed: history', 'mixed: privateKey'],
            1296: ['mixed: request | history, privateKey'],
            1648: ['mixed: request | history, privateKey'],
            2288: ['mixed: request | history | privateKey'],
        },
    },
    {
        name: 'a certificate profile in view',
        cards: profileCards({ kind: 'cert', mode: 'view', inheritance: true }),
        shapes: {
            752: ['mixed: profile', 'mixed: usedBy', 'bottom: inheritance'],
            1296: ['mixed: profile | usedBy', 'bottom: inheritance'],
            1648: ['mixed: profile | usedBy', 'bottom: inheritance'],
            2288: ['mixed: profile | usedBy', 'bottom: inheritance'],
        },
    },
    {
        name: 'a profile in edit',
        cards: profileCards({ kind: 'cert', mode: 'edit' }),
        shapes: {
            752: ['mixed: form'],
            1296: ['mixed: form'],
            1648: ['mixed: form'],
            2288: ['mixed: form'],
        },
    },
    {
        name: 'a request profile',
        cards: profileCards({ kind: 'request', mode: 'view', inheritance: false }),
        shapes: {
            752: ['wide: dnRules', 'mixed: profile', 'mixed: usedBy', 'mixed: sanRules'],
            1296: ['wide: dnRules', 'mixed: sanRules+profile', 'mixed: usedBy'],
            1648: ['wide: dnRules | sanRules', 'mixed: profile | usedBy'],
            2288: ['wide: dnRules | profile', 'mixed: usedBy | sanRules'],
        },
    },
    {
        name: 'an SSH CA key',
        cards: sshCaKeyCards({ userCa: true, krl: true }),
        shapes: {
            752: ['wide: loginNames', 'mixed: key', 'mixed: storage', 'mixed: krl', 'mixed: review', 'mixed: integration'],
            1296: ['wide: loginNames', 'mixed: key, krl | storage, review, integration'],
            1648: ['wide: loginNames', 'mixed: key, krl | storage, review, integration'],
            2288: ['wide: loginNames | key', 'mixed: storage | krl | review, integration'],
        },
    },
    {
        name: 'an SSH user certificate',
        cards: sshCertificateCards({ user: true }),
        shapes: {
            752: ['mixed: certificate', 'mixed: loginNames'],
            1296: ['mixed: certificate | loginNames'],
            1648: ['mixed: certificate | loginNames'],
            2288: ['mixed: certificate | loginNames'],
        },
    },
    {
        name: 'a CRL schedule',
        cards: crlScheduleCards({ mode: 'view' }),
        shapes: {
            752: ['mixed: schedule', 'mixed: current'],
            1296: ['mixed: schedule | current'],
            1648: ['mixed: schedule | current'],
            2288: ['mixed: schedule | current'],
        },
    },
    {
        name: 'a user',
        cards: userCards({ mode: 'view', certificates: true, ssh: true, delete: true }),
        shapes: {
            752: ['lead: account', 'lead: signIn', 'wide: groups', 'wide: requests', 'wide: ssh', 'mixed: access', 'mixed: badges', 'mixed: delete'],
            1296: ['lead: account+signIn', 'wide: groups', 'wide: requests', 'wide: ssh', 'mixed: access | badges, delete'],
            1648: ['lead: account+signIn', 'wide: groups, requests, ssh | delete', 'mixed: access | badges'],
            2288: ['wide: groups, requests, ssh | account, signIn, access', 'mixed: badges | delete'],
        },
    },
    {
        name: 'a group',
        cards: groupCards({ mode: 'view' }),
        shapes: {
            752: ['wide: members', 'wide: ssh', 'mixed: access', 'mixed: group'],
            1296: ['wide: members', 'wide: ssh', 'mixed: access | group'],
            1648: ['wide: members', 'wide: ssh', 'mixed: access | group'],
            2288: ['wide: members, ssh | access, group'],
        },
    },
    {
        name: 'a role',
        cards: roleCards({ mode: 'view' }),
        shapes: {
            752: ['mixed: gives', 'mixed: heldBy', 'mixed: role'],
            1296: ['mixed: gives | heldBy, role'],
            1648: ['mixed: gives | heldBy, role'],
            2288: ['mixed: gives | heldBy | role'],
        },
    },
    {
        name: 'a space',
        cards: spaceCards({ mode: 'view' }),
        shapes: {
            752: ['wide: quotas', 'wide: realms', 'mixed: ceilings', 'mixed: pqc', 'mixed: ceremonies', 'mixed: quorum'],
            1296: ['wide: quotas', 'wide: realms', 'mixed: ceilings, quorum | pqc, ceremonies'],
            1648: ['wide: quotas', 'wide: realms', 'mixed: ceilings, quorum | pqc, ceremonies'],
            2288: ['wide: quotas, realms | ceilings, pqc', 'mixed: ceremonies | quorum'],
        },
    },
    {
        name: 'the Overview tab of a CA',
        cards: caTabCards('overview', CA),
        shapes: {
            752: ['mixed: certificate', 'mixed: lifetime', 'mixed: urls'],
            1296: ['mixed: certificate | lifetime, urls'],
            1648: ['mixed: certificate | lifetime | urls'],
            2288: ['mixed: certificate | lifetime | urls'],
        },
    },
    {
        name: 'the Keys & Renewal tab of a CA',
        cards: caTabCards('keys', CA),
        shapes: {
            752: ['wide: renewal', 'wide: keys'],
            1296: ['wide: renewal', 'wide: keys'],
            1648: ['wide: renewal', 'wide: keys'],
            2288: ['wide: renewal', 'wide: keys'],
        },
    },
    {
        name: 'the Services tab of a CA',
        cards: caTabCards('services', CA),
        shapes: {
            752: ['wide: protocols', 'wide: services', 'mixed: ocsp'],
            1296: ['wide: protocols', 'wide: services', 'mixed: ocsp'],
            1648: ['wide: protocols', 'wide: services', 'mixed: ocsp'],
            2288: ['wide: protocols, services | ocsp'],
        },
    },
    {
        name: 'the Issued Certificates tab of a CA',
        cards: caTabCards('issued', CA),
        shapes: {
            752: ['wide: issued', 'wide: bulk', 'wide: notHeld'],
            1296: ['wide: issued', 'wide: bulk', 'wide: notHeld'],
            1648: ['wide: issued', 'wide: bulk', 'wide: notHeld'],
            2288: ['wide: issued', 'wide: bulk', 'wide: notHeld'],
        },
    },
];

describe('the record pages and the CA page', () => {
    for (const c of CASES) {
        for (const C of WIDTHS) {
            it(`${c.name}, at ${C}: ${c.shapes[C].join('; ')}`, () => {
                const p = plan(c.cards, C);
                expect(shape(p)).toEqual(c.shapes[C]);
                checkAsks(c.cards, p);
            });
        }
    }
});

describe('the asks', () => {
    it('come from what each section holds, and clear the steps they must fit by about 20 px', () => {
        expect(DETAIL_ASKS).toEqual({ fields: 500, usedBy: 400, note: 290, prose: 560, form: 600, pairForm: 620, wideForm: 710, longForm: 720 });
        expect(Object.values(DETAIL_ASKS).filter((a) => a !== DETAIL_ASKS.note).every((a) => cardKind(a) === 'medium')).toBe(true);
        expect(cardKind(DETAIL_ASKS.note)).toBe('small');
        expect(cardSteps(1648).third - DETAIL_ASKS.fields).toBeGreaterThanOrEqual(20);
        expect(cardSteps(1296).half - DETAIL_ASKS.pairForm).toBeGreaterThanOrEqual(20);
        expect(cardSteps(1296).third - DETAIL_ASKS.usedBy).toBeGreaterThanOrEqual(20);
        expect(cardSteps(1296).quarter - DETAIL_ASKS.note).toBeGreaterThanOrEqual(20);
    });

    it('take a table card\'s ask from the columns its page spreads, and the section\'s frame', () => {
        expect(groupCards({ mode: 'view' }).find((c) => c.id === 'members')!.ask).toBe(tableAskWidth(Object.values(GROUP_MEMBER_COLUMN_SIZES), { tick: true }) + SECTION_FRAME_PX);
        expect(userCards({ mode: 'view', certificates: true, ssh: false, delete: false }).find((c) => c.id === 'groups')!.ask).toBe(tableAskWidth(Object.values(USER_GROUP_COLUMN_SIZES), { tick: true }) + SECTION_FRAME_PX);
        // The X.509 certificates and requests table has its own frame.
        expect(userCards({ mode: 'view', certificates: true, ssh: false, delete: false }).find((c) => c.id === 'requests')!.ask).toBe(tableAskWidth(Object.values(USER_REQUEST_COLUMN_SIZES)));
        expect(profileCards({ kind: 'request', mode: 'view' }).find((c) => c.id === 'dnRules')!.ask).toBe(tableAskWidth(Object.values(DN_RULE_COLUMN_SIZES)) + SECTION_FRAME_PX);
        expect(CA_ASKS.protocols).toBe(tableAskWidth(Object.values(PROTOCOL_COLUMN_SIZES)) + SECTION_FRAME_PX);
        for (const [page, sizes] of [['UserDetail.tsx', 'USER_GROUP_COLUMN_SIZES'], ['UserDetail.tsx', 'USER_REQUEST_COLUMN_SIZES'], ['GroupDetail.tsx', 'GROUP_MEMBER_COLUMN_SIZES'], ['RequestProfileDetail.tsx', 'DN_RULE_COLUMN_SIZES'], ['CaDetail.tsx', 'PROTOCOL_COLUMN_SIZES']])
            expect(source(`pages/${page}`), `${page} ${sizes}`).toContain(`...${sizes}.`);
    });
});

describe('pages of one card', () => {
    const singles: [string, CardSpec[]][] = [
        ['an audit entry', auditLogCards()],
        ['an LDAP publisher', ldapPublisherCards({ mode: 'view' })],
        ['an LDAP publisher in edit', ldapPublisherCards({ mode: 'edit' })],
        ['a Windows template', windowsTemplateCards({ mode: 'view' })],
        ['a Windows template in edit', windowsTemplateCards({ mode: 'edit' })],
        ['an IP access rule', whitelistCards({ mode: 'view' })],
        ['a scheduler job', schedulerJobCards({ mode: 'view' })],
        ['a scheduler job in edit', schedulerJobCards({ mode: 'edit' })],
        ['a CRL schedule in edit', crlScheduleCards({ mode: 'edit' })],
        ['my SSH certificate', mySshCertificateCards()],
    ];
    for (const [name, cards] of singles) {
        it(`${name}: full width at 752, half from 1296 and centered with its header`, () => {
            expect(cards).toHaveLength(1);
            expect(cardKind(cards[0].ask)).toBe('medium');
            expect(widthOf(plan(cards, 752), cards[0].id)).toBe(752);
            expect(cardCenterOffset(plan(cards, 752))).toBe(0);
            for (const C of [1296, 1648, 2288]) {
                const p = plan(cards, C);
                expect(widthOf(p, cards[0].id)).toBe(cardSteps(C).half);
                expect(cardCenterOffset(p)).toBe(Math.floor((C - cardSteps(C).half) / 2));
            }
        });
    }

    it('a long form (an IP access rule, a profile) is full width where half would not hold it, and centered from 1648', () => {
        for (const cards of [whitelistCards({ mode: 'edit' }), profileCards({ kind: 'signing', mode: 'edit' })]) {
            expect(widthOf(plan(cards, 1296), 'form')).toBe(1296);
            expect(cardCenterOffset(plan(cards, 1296))).toBe(0);
            expect(cardCenterOffset(plan(cards, 1648))).toBe(Math.floor((1648 - cardSteps(1648).half) / 2));
        }
    });

    it('a certificate that could not be found has no cards: the notice is in the header', () => {
        expect(certificateCards({ found: false })).toEqual([]);
    });
});

describe('the CA page', () => {
    it('keeps the Keys & Renewal tables at the smallest step that holds them, centered with the header', () => {
        const cards = caTabCards('keys', CA);
        expect(widthOf(plan(cards, 1648), 'renewal')).toBe(cardSteps(1648).twoThirds);
        expect(cardCenterOffset(plan(cards, 1648))).toBe(Math.floor((1648 - cardSteps(1648).twoThirds) / 2));
        expect(widthOf(plan(cards, 2288), 'keys')).toBe(cardSteps(2288).half);
        expect(cardCenterOffset(plan(cards, 752))).toBe(0);
    });

    it('puts the Overview sections in three columns where a third holds them', () => {
        for (const C of [1648, 2288]) for (const id of ['lifetime', 'certificate', 'urls']) expect(widthOf(plan(caTabCards('overview', CA), C), id)).toBe(cardSteps(C).third);
    });

    it('shows the counts first on the Issued Certificates tab, and only the sections the reader may see', () => {
        expect(caTabCards('issued', CA)[0]).toMatchObject({ id: 'issued' });
        expect(caTabCards('issued', CA)[0].static).toBeUndefined();
        // One width for the counts and the two tables: the step that holds the wider table, as the tab holds nothing else.
        for (const C of [1648, 2288]) {
            const widths = new Set(caTabCards('issued', CA).map((c) => widthOf(plan(caTabCards('issued', CA), C), c.id)));
            expect([...widths], `${C}`).toEqual([C === 1648 ? cardSteps(1648).threeQuarters : cardSteps(2288).twoThirds]);
        }
        expect(caTabCards('issued', { ...CA, certView: false, certRevoke: false }).map((c) => c.id)).toEqual(['bulk']);
        expect(caTabCards('keys', { ...CA, certificate: false })).toEqual([]);
        expect(caTabCards('services', { ...CA, ssh: true, ocsp: false }).map((c) => c.id)).toEqual(['protocols']);
        for (const tab of Object.keys(CA_TAB_CARD_IDS) as (keyof typeof CA_TAB_CARD_IDS)[])
            expect(caTabCards(tab, CA).map((c) => c.id)).toEqual(CA_TAB_CARD_IDS[tab]);
    });

    it('keeps every tab\'s sections mounted through a change of tab, and the walkthrough\'s targets', () => {
        const page = source('pages/CaDetail.tsx');
        expect(page).toContain('<ParkedContent element={parking} pieces={sections} />');
        expect(page).toContain('content: <ParkedSlot element={parking(c.id)} />');
        expect(page).not.toContain('hidden={tab');
        for (const target of ['ca-summary', 'ca-tabs', 'ca-tab-overview', 'ca-tab-keys', 'ca-tab-services', 'ca-tab-issued', 'ca-lifetime', 'ca-certificate', 'ca-renewal', 'ca-infrastructure', 'ca-issued'])
            expect(page.split(`data-tour="${target}"`).length - 1, target).toBe(1);
        const aboveTabs = page.slice(page.indexOf('data-tour="ca-summary"'), page.indexOf('data-tour="ca-tabs"'));
        expect(aboveTabs).not.toContain('OCSP is refusing requests');
    });
});

describe('the detail page shell', () => {
    const shell = source('components/DetailPage.tsx');
    const pages = [
        'AuditLogDetail', 'CaDetail', 'CertificateDetail', 'CertificateRequestDetail', 'CertProfileDetail', 'SigningProfileDetail', 'RequestProfileDetail',
        'SshCertProfileDetail', 'SshSigningProfileDetail', 'SshRequestProfileDetail', 'SshCaKeyDetail', 'SshCertDetail', 'CrlScheduleDetail',
        'LdapPublisherDetail', 'WindowsTemplateDetail', 'UserDetail', 'GroupDetail', 'RoleDetail', 'SpaceDetail', 'WhitelistDetail', 'SchedulerJobDetail',
    ];

    it('lays out the body\'s cards with CardLayout, the breadcrumb, title row and notices in its header', () => {
        expect(shell).toContain('<CardLayout header={header} cards={body.cards} blockSets={blockSets} />');
        expect(shell).toMatch(/const header = \(<>[\s\S]*‹ Back[\s\S]*<h1 className="text-xl font-semibold text-ink">\{title\}<\/h1>[\s\S]*\{body\.notices\}\s*<\/>\);/);
        expect(shell).toContain('{body.dialogs}');
        expect(shell).toContain('<div className="p-4 @container">{children}</div>');
    });

    it('carries every record page, each taking its cards from its layout module', () => {
        for (const name of pages) {
            const page = source(`pages/${name}.tsx`);
            expect(page, name).toMatch(/cards: (detailCards\(|caTabCards\(|certificateCards\()/);
            expect(page, name).not.toMatch(/\{\(\w*\) => \(<>/);
        }
        expect(source('pages/self/MySshCertificate.tsx')).toContain('cards: detailCards(mySshCertificateCards(), {');
    });

    it('lets a field grid in a section go by the card\'s width, not the window\'s', () => {
        for (const name of pages) {
            const page = source(`pages/${name}.tsx`);
            const viewportGrids = (page.match(/(?:sm|md|lg):grid-cols-\d/g) ?? []).length;
            expect(viewportGrids, name).toBe(0);
        }
    });
});
