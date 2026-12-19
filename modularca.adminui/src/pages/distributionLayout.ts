/*
 * CA Distribution's tables as the Synergy layout (shared/common/src/cardLayout.ts) sees them, on
 * each tab: one table card a tab. Data only, so the web tests can plan the page without a browser.
 * Distribution.tsx and LdapPublishers.tsx spread these widths into their columns, so a tab's ask
 * cannot drift from its table.
 */
import { tablePageCards, type CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the CRL tab's table, by column key. */
export const CRL_COLUMN_SIZES = {
    ca: { defaultWidth: 250, minWidth: 140, grow: false },
    schedule: { defaultWidth: 90, grow: false },
    number: { defaultWidth: 80, grow: false },
    entries: { defaultWidth: 90, grow: false },
    published: { dateTime: true, defaultWidth: 160, grow: false },
    validUntil: { dateTime: true, defaultWidth: 160, grow: false },
    nextRun: { dateTime: true, defaultWidth: 160, grow: false },
    interval: { defaultWidth: 150, grow: false },
    download: { defaultWidth: 110, grow: false },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of the LDAP tab's table, by column key. */
export const LDAP_COLUMN_SIZES = {
    name: { defaultWidth: 170, minWidth: 130 },
    ca: { defaultWidth: 180 },
    status: { defaultWidth: 100 },
    host: { defaultWidth: 180 },
    publishes: { defaultWidth: 180 },
    update: { defaultWidth: 110 },
    lastUpdated: { dateTime: true, defaultWidth: 160 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of the Service URLs tab's table, by column key. */
export const SERVICE_URL_COLUMN_SIZES = {
    ca: { defaultWidth: 220, minWidth: 140 },
    base: { defaultWidth: 280 },
    cdp: { defaultWidth: 300 },
    edit: { defaultWidth: 80 },
} as const satisfies Record<string, TrackColumn>;

/** Each tab's table ask: the CRL and LDAP rows open and can be ticked, the Service URLs rows open. */
export const DISTRIBUTION_TAB_ASKS = {
    crl: tableAskWidth(Object.values(CRL_COLUMN_SIZES), { open: true, tick: true }),
    ldap: tableAskWidth(Object.values(LDAP_COLUMN_SIZES), { open: true, tick: true }),
    serviceurls: tableAskWidth(Object.values(SERVICE_URL_COLUMN_SIZES), { open: true }),
} as const;

/** The tabs' table cards, for the one block the page keeps on every tab; LDAP and Service URLs for a system administrator only. */
export function distributionBlockSets(admin: boolean): CardSpec[][] {
    return [
        tablePageCards(DISTRIBUTION_TAB_ASKS.crl),
        ...(admin ? [tablePageCards(DISTRIBUTION_TAB_ASKS.ldap), tablePageCards(DISTRIBUTION_TAB_ASKS.serviceurls)] : []),
    ];
}
