/*
 * The Leaf Certificates page's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees
 * them, on both tabs. Data only, so the web tests can plan the page at any width without a
 * browser. The column widths here are the ones the tables use: Certificates.tsx and
 * SshCertificates.tsx spread them into their column definitions, so a table's ask cannot drift
 * from its columns.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** The width settings of the X.509 table's columns, by column key. */
export const X509_COLUMN_SIZES = {
    status: { defaultWidth: 100 },
    subject: { defaultWidth: 280, minWidth: 160 },
    serial: { defaultWidth: 170 },
    issuer: { defaultWidth: 200, minWidth: 120 },
    keyAlg: { defaultWidth: 110 },
    notAfter: { dateTime: true, defaultWidth: 240, minWidth: 140 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of the SSH table's columns, by column key. */
export const SSH_COLUMN_SIZES = {
    status: { defaultWidth: 110 },
    type: { defaultWidth: 90 },
    serial: { defaultWidth: 110 },
    sshCa: { defaultWidth: 170, minWidth: 120 },
    issuedTo: { defaultWidth: 180, minWidth: 130 },
    loginNames: { defaultWidth: 220 },
    validBefore: { dateTime: true, defaultWidth: 180 },
    issuedBy: { defaultWidth: 190 },
} as const satisfies Record<string, TrackColumn>;

/** The X.509 table's ask: its columns at their defaults, rows open a quick view and can be ticked. 1,170 px. */
export const X509_TABLE_ASK = tableAskWidth(Object.values(X509_COLUMN_SIZES), { open: true, tick: true });
/** The SSH table's ask: its columns at their defaults, rows open a quick view and can be ticked. 1,330 px. */
export const SSH_TABLE_ASK = tableAskWidth(Object.values(SSH_COLUMN_SIZES), { open: true, tick: true });

/** The X.509 tab: one table card, with the filter row inside it. The page is empty, so the table takes the smallest of half, two thirds, three quarters and full that holds it. */
export function x509Cards(): CardSpec[] {
    return [{ id: 'certificates', ask: X509_TABLE_ASK, table: true }];
}

/**
 * The SSH tab: the table card. The PQC Only notice and the find-by-log-line box are the tab's
 * header, over the table and as wide as it, with the heading and tabs.
 */
export function sshCards(): CardSpec[] {
    return [{ id: 'ssh-certificates', ask: SSH_TABLE_ASK, table: true }];
}

/** The cards of the tabs the reader has, for the one block the page keeps on either tab. */
export const certificatesBlockSets = (tabs: { x509: boolean; ssh: boolean }): CardSpec[][] =>
    [...(tabs.x509 ? [x509Cards()] : []), ...(tabs.ssh ? [sshCards()] : [])];
