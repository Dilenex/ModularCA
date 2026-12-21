import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { cardCenterOffset, cardSteps, planCardLayout, type CardPlan, type CardSpec } from '@shared/cardLayout';
import { SPACES_POLICY_ASKS, SPACES_TABLE_ASK, spacesPolicyCards } from '@adminui/pages/spacesPolicyLayout';
import { BACKUP_ENCRYPTION_ASK, BACKUP_TABLE_ASK, backupCards } from '@adminui/pages/backupLayout';
import { SCHEDULER_SETTINGS_ASK, SCHEDULES_TABLE_ASKS, schedulesJobsCards, schedulesSettingsCards } from '@adminui/pages/schedulesLayout';
import { SOFTWARE_UPDATE_ASKS, softwareUpdateCards, type SoftwareUpdateFacts } from '@adminui/pages/softwareUpdateLayout';
import { NOTIFICATION_FORM_ASK, notificationAlertCards, notificationDeliveryCards, notificationEventsCards } from '@adminui/pages/notificationsLayout';
import { ACCOUNT_CARD_ASK, accountCards } from '@shared-auth/pages/accountLayout';

/**
 * The administration pages on the Synergy layout: Spaces Policy, Backup & Restore, Schedules,
 * Software Update, Notifications, Settings and My Account. Each page declares its cards as data;
 * these tests plan them at the content widths of 1024, 1568, 1920 and 2560 px windows, as
 * CardLayout does there (never the one-column phone plan).
 */

const WIDTHS = [752, 1296, 1648, 2288] as const;
const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');
const plan = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false });
/** Each section as `zone: column | column`, each column its lines, each line its card ids joined by "+". */
const shape = (p: CardPlan) => p.sections.map((s) => `${s.zone}: ${s.columns.map((c) => c.lines.map((l) => l.map((x) => x.id).join('+')).join(', ')).join(' | ')}`);
const widthOf = (p: CardPlan, id: string) => p.cards.find((c) => c.id === id)!.width;
const S = Object.fromEntries(WIDTHS.map((C) => [C, cardSteps(C)])) as Record<number, ReturnType<typeof cardSteps>>;

/** No card below its ask, every card inside the page. */
function checkAsks(cards: readonly CardSpec[], p: CardPlan) {
    for (const c of cards) {
        const placed = p.cards.find((k) => k.id === c.id)!;
        expect(placed.width, c.id).toBeGreaterThanOrEqual(Math.min(c.ask, p.width) - 1e-6);
        expect(placed.x + placed.width, c.id).toBeLessThanOrEqual(p.width + 1e-6);
    }
}

type Expected = { shape: string[]; widths: Record<string, number>; offset: number };

/** Plans `cards` at every width against the expected sections, widths and centering offset. */
function checkPage(cards: readonly CardSpec[], expected: Record<number, Expected>) {
    for (const C of WIDTHS) {
        const p = plan(cards, C);
        expect(shape(p), `${C}`).toEqual(expected[C].shape);
        for (const [id, w] of Object.entries(expected[C].widths)) expect(widthOf(p, id), `${id} at ${C}`).toBeCloseTo(w, 6);
        expect(cardCenterOffset(p), `offset at ${C}`).toBe(expected[C].offset);
        checkAsks(cards, p);
    }
}

/** One medium card alone: full width at 752, half from 1296, centered with the heading. */
const lone = (id: string): Record<number, Expected> => ({
    752: { shape: [`mixed: ${id}`], widths: { [id]: 752 }, offset: 0 },
    1296: { shape: [`mixed: ${id}`], widths: { [id]: S[1296].half }, offset: 328 },
    1648: { shape: [`mixed: ${id}`], widths: { [id]: S[1648].half }, offset: 416 },
    2288: { shape: [`mixed: ${id}`], widths: { [id]: S[2288].half }, offset: 576 },
});

describe('Spaces Policy', () => {
    const cards = spacesPolicyCards({ totals: true, instance: true });

    it('declares the counters static above, three wide cards and the quorum medium', () => {
        expect(cards.map((c) => [c.id, c.static ?? (c.ask > 760 ? 'wide' : 'medium'), c.ask])).toEqual([
            ['counters', 'top', 0], ['spaces', 'wide', 1080], ['instance', 'wide', 860], ['realms', 'wide', 1300], ['quorum', 'medium', 560],
        ]);
        expect(SPACES_TABLE_ASK).toBe(1080);
        expect(SPACES_POLICY_ASKS).toEqual({ instance: 860, realms: 1300, quorum: 560 });
        expect(spacesPolicyCards({ totals: false, instance: false }).map((c) => c.id)).toEqual(['spaces', 'quorum']);
    });

    it('stacks the wide cards full width, and sets the quorum beside them only where a third holds it', () => {
        const stack = ['top: counters', 'wide: spaces', 'wide: instance', 'wide: realms', 'mixed: quorum'];
        checkPage(cards, {
            752: { shape: stack, widths: { spaces: 752, instance: 752, realms: 752, quorum: 752 }, offset: 0 },
            1296: { shape: stack, widths: { spaces: 1296, instance: 1296, realms: 1296, quorum: S[1296].half }, offset: 0 },
            1648: { shape: stack, widths: { spaces: 1648, instance: 1648, realms: 1648, quorum: S[1648].half }, offset: 0 },
            2288: {
                shape: ['top: counters', 'wide: spaces, instance, realms | quorum'],
                widths: { counters: 2288, spaces: S[2288].twoThirds, instance: S[2288].twoThirds, realms: S[2288].twoThirds, quorum: S[2288].third }, offset: 0,
            },
        });
    });

    it('renders through CardLayout, with the new-space form inside the table card', () => {
        const page = source('modularca.adminui/src/pages/SpacesAndQuotas.tsx');
        expect(page).toContain('<CardLayout header={(');
        expect(page).toContain('cards={spacesPolicyCards({ totals: !!totals, instance: !!instance }).map((c) => ({ ...c, content: nodes[c.id] }))} />');
        expect(page).toContain('width="full"\n                above={newSpaceForm || undefined}');
        expect(page).toContain('<div id={INSTANCE_REALMS_ANCHOR} className="scroll-mt-4');
    });
});

describe('Backup & Restore', () => {
    const cards = backupCards();

    it('declares Create Backup static above, the history wide, Backup Encryption medium, and the opening sections static below', () => {
        expect(cards.map((c) => [c.id, c.static ?? (c.ask > 760 ? 'wide' : 'medium')])).toEqual([
            ['create', 'top'], ['history', 'wide'], ['encryption', 'medium'], ['restore', 'bottom'], ['settings', 'bottom'], ['commandLine', 'bottom'],
        ]);
        expect(BACKUP_TABLE_ASK).toBe(1032);
        expect(BACKUP_ENCRYPTION_ASK).toBe(510);
    });

    it('puts Backup Encryption beside the history where a third holds it, under it elsewhere', () => {
        const bottoms = ['bottom: restore', 'bottom: settings', 'bottom: commandLine'];
        checkPage(cards, {
            752: { shape: ['top: create', 'wide: history', 'mixed: encryption', ...bottoms], widths: { history: 752, encryption: 752 }, offset: 0 },
            1296: { shape: ['top: create', 'wide: history', 'mixed: encryption', ...bottoms], widths: { history: 1296, encryption: S[1296].half }, offset: 0 },
            1648: { shape: ['top: create', 'wide: history | encryption', ...bottoms], widths: { history: S[1648].twoThirds, encryption: S[1648].third }, offset: 0 },
            2288: { shape: ['top: create', 'wide: history | encryption', ...bottoms], widths: { history: S[2288].twoThirds, encryption: S[2288].third }, offset: 0 },
        });
    });

    it('renders through CardLayout, with the last-backup line and its warning under the heading', () => {
        const page = source('modularca.adminui/src/pages/BackupRestore.tsx');
        expect(page).toContain('<h1 className="text-xl font-semibold text-ink">Backup & Restore</h1>\n                <BackupStatusSection backups={backups} loading={loading} />');
        expect(page).toContain('cards={backupCards().map((c) => ({ ...c, content: nodes[c.id] }))} />');
        expect(page).toContain('<DataTable<BackupEntry>\n                width="full"');
    });
});

describe('Schedules', () => {
    it('keeps each Jobs table wide and alone on its line, one width: full to 1648, three quarters at 2288', () => {
        expect(SCHEDULES_TABLE_ASKS).toEqual({ jobs: 1630, crl: 1490, ldap: 1510 });
        const full = (C: number): Expected => ({ shape: ['wide: jobs', 'wide: crl', 'wide: ldap'], widths: { jobs: C, crl: C, ldap: C }, offset: 0 });
        const q = cardSteps(2288).threeQuarters;
        checkPage(schedulesJobsCards(), { 752: full(752), 1296: full(1296), 1648: full(1648), 2288: { shape: ['wide: jobs', 'wide: crl', 'wide: ldap'], widths: { jobs: q, crl: q, ldap: q }, offset: Math.floor((2288 - q) / 2) } });
    });

    it('centers the Settings tab\'s one medium card with the heading and tabs', () => {
        expect(SCHEDULER_SETTINGS_ASK).toBe(600);
        checkPage(schedulesSettingsCards(), lone('settings'));
    });

    it('keeps both tabs mounted, each its own card layout', () => {
        const page = source('modularca.adminui/src/pages/Schedules.tsx');
        expect(page).toContain('<div hidden={tab !== \'jobs\'} className="space-y-6">\n                <CardLayout headerClassName="space-y-6" header={header(');
        expect(page).toContain('<div hidden={tab !== \'settings\'} className="space-y-6">\n                <CardLayout headerClassName="space-y-6" header={header()}');
        expect(page).toContain('<SchedulesSection table="crl"');
        expect(page).toContain('<SchedulesSection table="ldap"');
        expect(page.split('width="full"').length - 1).toBe(3);
    });
});

describe('Software Update', () => {
    const facts: SoftwareUpdateFacts = { follow: false, staged: false, lastUpdate: true, followedLog: false, earlier: true };
    const listed = (cards: readonly CardSpec[], C: number) => planCardLayout(cards, C, { narrow: false, mediumOrder: 'listed' });

    it('declares the medium cards about 600 px, Earlier Updates wide and trailing (its columns and frame), the followed installer output static below', () => {
        expect(SOFTWARE_UPDATE_ASKS).toEqual({ instance: 640, follow: 560, staged: 560, upload: 520, last: 560, earlier: 968 });
        const all = softwareUpdateCards({ follow: true, staged: true, lastUpdate: true, followedLog: true, earlier: true });
        expect(all.map((c) => [c.id, c.static ?? (c.trailing ? 'trailing' : 'medium')])).toEqual([
            ['instance', 'medium'], ['follow', 'medium'], ['staged', 'medium'], ['upload', 'medium'], ['last', 'medium'], ['log', 'bottom'], ['earlier', 'trailing'],
        ]);
        // Earlier Updates fits half of a 2,288 px page, not half of a 1,648 px one; This Instance fits half of a 1,296 px one.
        expect(cardSteps(2288).half - SOFTWARE_UPDATE_ASKS.earlier).toBeGreaterThanOrEqual(20);
        expect(SOFTWARE_UPDATE_ASKS.earlier).toBeGreaterThan(cardSteps(1648).half);
        expect(SOFTWARE_UPDATE_ASKS.instance).toBeLessThanOrEqual(cardSteps(1296).half);
    });

    it('sets the cards in two columns from 1296, Earlier Updates under them as wide until it fits beside them at 2288, in listed order', () => {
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
            if (C > 752) for (const c of p.cards.filter((k) => k.id !== 'earlier')) expect(c.width, `${C} ${c.id}`).toBeLessThan(C / 2 + 1);
        }
        expect(widthOf(listed(cards, 1648), 'earlier')).toBe(1648);
        expect(widthOf(listed(cards, 2288), 'earlier')).toBe(S[2288].half);
    });

    it('with a staged package: two columns, Earlier Updates under them to 1648 and beside them at 2288', () => {
        const cards = softwareUpdateCards({ ...facts, staged: true });
        expect(shape(listed(cards, 1296))).toEqual(['mixed: instance, last | staged, upload', 'mixed: earlier']);
        expect(shape(listed(cards, 2288))).toEqual(['mixed: instance, last | staged, upload, earlier']);
    });

    it('renders through CardLayout, and no card keeps the old half-width column', () => {
        const page = source('modularca.adminui/src/pages/SoftwareUpdate.tsx');
        expect(page).toContain('cards={cards.map((c) => ({ ...c, content: nodes[c.id] }))} mediumOrder="listed" />');
        expect(page).not.toContain('lg:w-1/2');
    });
});

describe('Notifications', () => {
    it('Events: one table card, as a list page', () => {
        checkPage(notificationEventsCards(940), {
            752: { shape: ['wide: events'], widths: { events: 752 }, offset: 0 },
            1296: { shape: ['wide: events'], widths: { events: S[1296].threeQuarters }, offset: 164 },
            1648: { shape: ['wide: events'], widths: { events: S[1648].twoThirds }, offset: 277 },
            2288: { shape: ['wide: events'], widths: { events: S[2288].half }, offset: 576 },
        });
    });

    it('Delivery: Email and Webhooks side by side from 1296; the read-only pair the same; nothing before the configuration loads', () => {
        expect(NOTIFICATION_FORM_ASK).toBe(600);
        const row = (C: number): Expected => ({ shape: ['mixed: email | webhooks'], widths: { email: S[C].half, webhooks: S[C].half }, offset: 0 });
        checkPage(notificationDeliveryCards({ admin: true, loaded: true }), {
            752: { shape: ['mixed: email', 'mixed: webhooks'], widths: { email: 752, webhooks: 752 }, offset: 0 },
            1296: row(1296), 1648: row(1648), 2288: row(2288),
        });
        expect(notificationDeliveryCards({ admin: false, loaded: false }).map((c) => [c.id, c.ask])).toEqual([['email-read', 600], ['webhooks-read', 600]]);
        expect(notificationDeliveryCards({ admin: true, loaded: false })).toEqual([]);
    });

    it('Security alerts: one medium card, centered with the heading', () => {
        checkPage(notificationAlertCards({ loaded: true }), lone('alerts'));
        expect(notificationAlertCards({ loaded: false })).toEqual([]);
    });

    it('keeps Events on TablePage, lays the other tabs out as cards, and caps no form card', () => {
        const page = source('modularca.adminui/src/pages/NotificationManagement.tsx');
        expect(page).toContain("{tab === 'events' ? eventsTable : <CardLayout header={header} cards={cards} mediumOrder=\"listed\" blockSets={blockSets} />}");
        expect(page).toContain('<TablePage id={NOTIFICATION_EVENTS_CARD_ID} ask={tableAskWidth(columns, { open: true, tick: true })} header={header} blockSets={blockSets}>');
        const delivery = source('modularca.adminui/src/pages/NotificationDelivery.tsx');
        expect(delivery).not.toContain('max-w-4xl');
        expect(delivery).toContain("'email-read': <ReadOnlyEmailCard delivery={delivery} />");
    });
});

describe('Settings', () => {
    it('keeps its stack of collapsible sections in one static card under the heading and tabs', () => {
        const page = source('modularca.adminui/src/pages/Settings.tsx');
        expect(page).toContain("id: 'settings', ask: 0, static: 'top',\n                content: activeTab === 'Features' ? <FeatureFlagsTab /> : <ConfigTab tab={activeTab} />,");
        const cards: CardSpec[] = [{ id: 'settings', ask: 0, static: 'top' }];
        for (const C of WIDTHS) {
            const p = plan(cards, C);
            expect(shape(p)).toEqual(['top: settings']);
            expect(cardCenterOffset(p)).toBe(0);
        }
    });
});

describe('My Account', () => {
    it('shows each tab as one card of the same ask, centered with the heading and tabs', () => {
        expect(ACCOUNT_CARD_ASK).toBe(600);
        for (const tab of ['general', 'security', 'badges'] as const) checkPage(accountCards(tab), lone(tab));
    });

    it('renders through CardLayout on both sides of the console, with no width cap of its own', () => {
        const page = source('shared/authenticated/src/pages/AccountDetail.tsx');
        expect(page).toContain('cards={accountCards(tab).map((c) => ({ ...c, content: content[tab] }))} />');
        expect(page).not.toContain('max-w-3xl');
        expect(page).toContain('<MySecurity embedded />');
    });
});
