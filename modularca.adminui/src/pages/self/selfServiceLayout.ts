/*
 * The self-service pages' cards as the Synergy layout (shared/common/src/cardLayout.ts) sees
 * them: Dashboard, My Certificates, My Requests, Trusted CAs and ACME. Data only, so the web
 * tests can plan the pages at any width without a browser. The column widths here are the ones
 * the tables use: each page spreads them into its column definitions, so a table's ask cannot
 * drift from its columns. Request Certificate uses requestCertificateLayout.ts, as the
 * management page does.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of My Certificates' X.509 table, by column key. */
export const MY_CERT_COLUMN_SIZES = {
    status: { defaultWidth: 110 },
    subject: { defaultWidth: 280 },
    algorithm: { defaultWidth: 150 },
    expires: { dateTime: true, defaultWidth: 210, minWidth: 120 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of My Certificates' SSH table, by column key. */
export const MY_SSH_COLUMN_SIZES = {
    status: { defaultWidth: 110 },
    serial: { defaultWidth: 110 },
    sshCa: { defaultWidth: 180 },
    loginNames: { defaultWidth: 240 },
    validBefore: { dateTime: true, defaultWidth: 200 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of the My Requests table, by column key. */
export const MY_REQUEST_COLUMN_SIZES = {
    status: { defaultWidth: 170 },
    subject: { defaultWidth: 280 },
    issued: { defaultWidth: 180 },
    key: { defaultWidth: 150 },
    submitted: { dateTime: true, defaultWidth: 200 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of the Trusted CAs table, by column key. */
export const TRUSTED_CA_COLUMN_SIZES = {
    status: { defaultWidth: 110 },
    type: { defaultWidth: 120 },
    name: { defaultWidth: 280 },
    sha256: { defaultWidth: 260 },
    expires: { dateTime: true, defaultWidth: 210 },
} as const satisfies Record<string, TrackColumn>;

/** My Certificates' X.509 table's ask: its columns at their defaults; rows open. */
export const MY_CERT_TABLE_ASK = tableAskWidth(Object.values(MY_CERT_COLUMN_SIZES), { open: true });
/** My Certificates' SSH table's ask: its columns at their defaults; rows open. */
export const MY_SSH_TABLE_ASK = tableAskWidth(Object.values(MY_SSH_COLUMN_SIZES), { open: true });
/** The My Requests table's ask: its columns at their defaults; rows open. */
export const MY_REQUESTS_TABLE_ASK = tableAskWidth(Object.values(MY_REQUEST_COLUMN_SIZES), { open: true });
/** The Trusted CAs table's ask: its columns at their defaults; rows open. */
export const TRUSTED_CAS_TABLE_ASK = tableAskWidth(Object.values(TRUSTED_CA_COLUMN_SIZES), { open: true });

/**
 * The ask My Certificates, My Requests and Trusted CAs share: the widest of their tables', so the
 * sibling pages take one width step and moving between them does not resize the table.
 */
export const SELF_TABLE_ASK = Math.max(MY_CERT_TABLE_ASK, MY_SSH_TABLE_ASK, MY_REQUESTS_TABLE_ASK, TRUSTED_CAS_TABLE_ASK);

/** My Certificates, X.509 tab: one table card, its filter row inside it. */
export function myX509Cards(): CardSpec[] {
    return [{ id: 'my-certificates', ask: SELF_TABLE_ASK, table: true }];
}

/** My Certificates, SSH tab: one table card. */
export function mySshCards(): CardSpec[] {
    return [{ id: 'my-ssh-certificates', ask: SELF_TABLE_ASK, table: true }];
}

/** The cards of the tabs the reader has, for the one block My Certificates keeps on either tab. */
export const myCertificatesBlockSets = (tabs: { x509: boolean; ssh: boolean }): CardSpec[][] =>
    [...(tabs.x509 ? [myX509Cards()] : []), ...(tabs.ssh ? [mySshCards()] : [])];

/**
 * The width, in px, each Dashboard card asks for.
 * - expiring: "Expires in 12 days", "Not replaced", a subject of about 220 and the date.
 * - requests: the status badge, a subject of about 240 and the date and time.
 */
export const SELF_DASHBOARD_ASKS = { expiring: 560, requests: 520 } as const;

/**
 * The count tiles, in the order they are listed. They are the page's counters, in its header
 * (CounterGrid), as Certificate Inventory shows its counters: all three in one row, or one under
 * another where the header is narrow, never two and a lone one.
 */
export const SELF_TILE_IDS = ['tile-active', 'tile-expiring', 'tile-revoked'] as const;

/** What decides which cards the self-service Dashboard shows. */
export interface SelfDashboardFacts {
    /** Expiring Soon: only while one of the reader's certificates is in its expiry warning. */
    expiring: boolean;
}

/** The self-service Dashboard's cards: Expiring Soon while there is one, and Recent Requests. The count tiles are in the header. */
export function selfDashboardCards(facts: SelfDashboardFacts): CardSpec[] {
    return [
        ...(facts.expiring ? [{ id: 'expiring', ask: SELF_DASHBOARD_ASKS.expiring }] : []),
        { id: 'requests', ask: SELF_DASHBOARD_ASKS.requests },
    ];
}

/**
 * The width, in px, each ACME card asks for.
 * - directory: the CA picker and a directory URL of about 70 characters in mono.
 * - endpoints: an endpoint name and its URL.
 * - clients: the certbot command, the longest line of the three examples.
 */
export const SELF_ACME_ASKS = { directory: 620, endpoints: 620, clients: 620 } as const;

/** The ACME page's cards once a CA is shown: the directory, its endpoints and the client examples. */
export function selfAcmeCards(caShown: boolean): CardSpec[] {
    return caShown
        ? [
            { id: 'directory', ask: SELF_ACME_ASKS.directory },
            { id: 'endpoints', ask: SELF_ACME_ASKS.endpoints },
            { id: 'clients', ask: SELF_ACME_ASKS.clients },
        ]
        : [];
}
