/*
 * Column widths of three single-table list pages (Roles, Groups and the General audit log), so the
 * web tests can plan those pages on the card layout without a browser. The pages spread these into
 * their column definitions and take their ask from the same columns (tableAskWidth), so an ask
 * here cannot drift from the table. Every other list page takes its ask from its columns in place.
 */
import { tablePageCards, type CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

type Sizes = Record<string, TrackColumn & { defaultHidden?: boolean }>;

/** The width settings of the Roles table's columns, by column key. */
export const ROLE_COLUMN_SIZES = {
    name: { defaultWidth: 200, minWidth: 140 },
    gives: { defaultWidth: 420 },
    held: { defaultWidth: 170 },
    kind: { defaultWidth: 90 },
    description: { defaultWidth: 260, defaultHidden: true },
} as const satisfies Sizes;

/** The width settings of the Groups table's columns, by column key. */
export const GROUP_COLUMN_SIZES = {
    displayName: { defaultWidth: 230, minWidth: 160 },
    appliesTo: { defaultWidth: 220 },
    template: { defaultWidth: 120 },
    kind: { defaultWidth: 90 },
    members: { defaultWidth: 90 },
    name: { defaultWidth: 200, defaultHidden: true },
} as const satisfies Sizes;

/** The width settings of the General audit log's columns, by column key. */
export const AUDIT_GENERAL_COLUMN_SIZES = {
    timestamp: { dateTime: true, defaultWidth: 190, minWidth: 160 },
    success: { defaultWidth: 90 },
    actorUsername: { defaultWidth: 150 },
    actionType: { defaultWidth: 280 },
    target: { defaultWidth: 240 },
    sourceIp: { defaultWidth: 130 },
} as const satisfies Sizes;

/** The Roles table's ask: rows open a quick view and can be ticked. 950 px. */
export const ROLES_TABLE_ASK = tableAskWidth(Object.values(ROLE_COLUMN_SIZES), { open: true, tick: true });
/** The Groups table's ask for a system administrator, who can tick rows: 820 px. */
export const GROUPS_TABLE_ASK = tableAskWidth(Object.values(GROUP_COLUMN_SIZES), { open: true, tick: true });
/** The General audit log's ask: rows open a quick view and can be ticked. 1,150 px. */
export const AUDIT_GENERAL_TABLE_ASK = tableAskWidth(Object.values(AUDIT_GENERAL_COLUMN_SIZES), { open: true, tick: true });

/** The width settings of the protocol audit logs' columns (EST, SCEP, CMP, ACME, MSAE), by column key; the time is the General log's. */
export const AUDIT_PROTOCOL_COLUMN_SIZES = {
    status: { defaultWidth: 90 },
    operation: { defaultWidth: 170 },
    subjectDN: { defaultWidth: 220 },
    identifiers: { defaultWidth: 240 },
    serial: { defaultWidth: 140 },
    caLabel: { defaultWidth: 120 },
    callerPrincipal: { defaultWidth: 220 },
    realm: { defaultWidth: 180 },
    authMethod: { defaultWidth: 110 },
    why: { defaultWidth: 210 },
} as const satisfies Sizes;

/** The width settings of the request audit log's columns, by column key; the time is the General log's. */
export const AUDIT_NETWORK_COLUMN_SIZES = {
    status: { defaultWidth: 100 },
    sourceIp: { defaultWidth: 130 },
    method: { defaultWidth: 90 },
    path: { defaultWidth: 220 },
    protocol: { defaultWidth: 100 },
    caLabel: { defaultWidth: 120 },
} as const satisfies Sizes;

/** The audit log's tabs, in their order. */
export const AUDIT_TABS = ['General', 'EST', 'SCEP', 'CMP', 'ACME', 'MSAE', 'Network'] as const;

/** The columns an audit tab shows at their defaults, in its order: what its ask is taken from (AuditLogs.tsx builds the same columns from these sizes). */
export function auditTabColumnSizes(tab: (typeof AUDIT_TABS)[number]): TrackColumn[] {
    const g = AUDIT_GENERAL_COLUMN_SIZES, p = AUDIT_PROTOCOL_COLUMN_SIZES, n = AUDIT_NETWORK_COLUMN_SIZES;
    if (tab === 'General') return Object.values(g);
    if (tab === 'Network') return [g.timestamp, n.status, n.sourceIp, n.method, n.path, n.protocol, n.caLabel];
    return [g.timestamp, p.status, p.operation, tab === 'ACME' ? p.identifiers : p.subjectDN, p.serial, p.caLabel,
        ...(tab === 'MSAE' ? [p.callerPrincipal, p.realm, p.authMethod, p.why] : [])];
}

/** An audit tab's table ask: rows open a quick view and can be ticked. */
export const auditTabAsk = (tab: (typeof AUDIT_TABS)[number]): number => tableAskWidth(auditTabColumnSizes(tab), { open: true, tick: true });

/** The width settings of the Users page's People table, by column key. */
export const USER_COLUMN_SIZES = {
    status: { defaultWidth: 110 },
    username: { defaultWidth: 160, minWidth: 120 },
    fullName: { defaultWidth: 170, grow: false },
    email: { defaultWidth: 200, grow: false },
    groups: { defaultWidth: 100 },
    mfa: { defaultWidth: 110 },
    passwordSource: { defaultWidth: 130, defaultHidden: true },
    passwordExpires: { dateTime: true, defaultWidth: 160 },
    lastLogin: { defaultWidth: 140, dateTime: true },
} as const satisfies Sizes;

/** The width settings of the Users page's Service identities table, by column key. */
export const SERVICE_IDENTITY_COLUMN_SIZES = {
    username: { defaultWidth: 200, minWidth: 140 },
    displayName: { defaultWidth: 180 },
    scope: { defaultWidth: 200 },
    groups: { defaultWidth: 260 },
    status: { defaultWidth: 100 },
    created: { dateTime: true, defaultWidth: 160 },
} as const satisfies Sizes;

/** The width settings of the Users page's Deleted table, by column key. */
export const DELETED_ACCOUNT_COLUMN_SIZES = {
    username: { defaultWidth: 260, minWidth: 140 },
    displayName: { defaultWidth: 240 },
    deletedAt: { dateTime: true, defaultWidth: 200 },
    history: { defaultWidth: 220 },
} as const satisfies Sizes;

/** The asks of the Users page's three tabs: People and Service identities open a quick view; Deleted does not. */
export const USERS_TAB_ASKS = {
    people: tableAskWidth(Object.values(USER_COLUMN_SIZES), { open: true }),
    service: tableAskWidth(Object.values(SERVICE_IDENTITY_COLUMN_SIZES), { open: true }),
    deleted: tableAskWidth(Object.values(DELETED_ACCOUNT_COLUMN_SIZES)),
} as const;

/** The Users page's tabs as card sets, for the one block the page keeps on every tab. */
export const USERS_BLOCK_SETS: readonly CardSpec[][] = [tablePageCards(USERS_TAB_ASKS.people), tablePageCards(USERS_TAB_ASKS.service), tablePageCards(USERS_TAB_ASKS.deleted)];

/** The width settings of the Authorities page's X.509 table, by column key. */
export const CA_COLUMN_SIZES = {
    type: { defaultWidth: 130 },
    name: { defaultWidth: 240, minWidth: 160 },
    space: { defaultWidth: 140 },
    key: { defaultWidth: 170 },
    status: { defaultWidth: 110 },
    ocsp: { defaultWidth: 110 },
    children: { defaultWidth: 90 },
    expires: { dateTime: true, defaultWidth: 160 },
} as const satisfies Sizes;

/** The width settings of the Authorities page's SSH CA keys table, by column key. */
export const SSH_CA_KEY_COLUMN_SIZES = {
    name: { defaultWidth: 200, minWidth: 140 },
    status: { defaultWidth: 130 },
    storage: { defaultWidth: 160 },
    algorithm: { defaultWidth: 150 },
    role: { defaultWidth: 120 },
    created: { dateTime: true, defaultWidth: 160 },
    reviewBy: { defaultWidth: 220 },
} as const satisfies Sizes;

/** The Authorities page's tabs as card sets (rows open and can be ticked on both), for the reader's tabs: one block on either tab. */
export function authoritiesBlockSets(tabs: { x509: boolean; ssh: boolean }): CardSpec[][] {
    return [
        ...(tabs.x509 ? [tablePageCards(tableAskWidth(Object.values(CA_COLUMN_SIZES), { open: true, tick: true }))] : []),
        ...(tabs.ssh ? [tablePageCards(tableAskWidth(Object.values(SSH_CA_KEY_COLUMN_SIZES), { open: true, tick: true }))] : []),
    ];
}
