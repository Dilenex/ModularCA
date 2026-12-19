/*
 * The Schedules page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them, on
 * both tabs. Data only, so the web tests can plan the page at any width without a browser.
 */
import type { CardSpec } from '@shared/cardLayout';

/**
 * The asks of the Jobs tab's tables: `tableAskWidth` of their columns in Schedules.tsx at their
 * defaults, with the open and tick columns. Any ask above 760 px gives the same plan (each table
 * is wide and alone on its line), so a column change that keeps a table above that needs nothing
 * here.
 */
export const SCHEDULES_TABLE_ASKS = { jobs: 1630, crl: 1490, ldap: 1510 } as const;

/**
 * The width, in px, the scheduler settings card asks for: its two columns of fields, each about
 * 280 px for a label and the hint under it, the gap and padding.
 */
export const SCHEDULER_SETTINGS_ASK = 600;

/** The Jobs tab: System Jobs, CRL Schedules and LDAP Publishers, each a wide table card. */
export function schedulesJobsCards(): CardSpec[] {
    return [
        { id: 'jobs', ask: SCHEDULES_TABLE_ASKS.jobs, table: true },
        { id: 'crl', ask: SCHEDULES_TABLE_ASKS.crl, table: true },
        { id: 'ldap', ask: SCHEDULES_TABLE_ASKS.ldap, table: true },
    ];
}

/** The Settings tab: the scheduler's settings form, one medium card. */
export function schedulesSettingsCards(): CardSpec[] {
    return [{ id: 'settings', ask: SCHEDULER_SETTINGS_ASK }];
}

/** Both tabs' cards, for the one block the page keeps on either tab. */
export const schedulesBlockSets = (): CardSpec[][] => [schedulesJobsCards(), schedulesSettingsCards()];
