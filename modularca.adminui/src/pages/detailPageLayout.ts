/*
 * The record pages' cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them: each
 * section's ask, whether it is static or a table, and a height estimate for the first plan. Data
 * only, so the web tests can plan every record page at any width without a browser. Each page
 * renders its sections through DetailPage, which lays them out with CardLayout, and takes its
 * cards from the function here that names it. The CA page has its own module (caDetailLayout.ts).
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';

/** A record page's card: its spec for the engine and its height estimate. */
export interface DetailCard extends CardSpec {
    height: number;
}

/** What a DetailSection puts around its content: 16 px of padding each side and a 1 px border. */
export const SECTION_FRAME_PX = 34;

/**
 * The width, in px, each kind of section asks for.
 * - fields: a list of label/value fields, one pair a row: the 160 px label column, a 12 px gap, a
 *   value of about 290 px (a date and time, a line of a DN) and the frame. Given twice that, a
 *   field grid shows two pairs a row (DetailSection's body is a container).
 * - usedBy: a profile's Used By list: the 144 px kind column and a name of about 220 px.
 * - note: a sentence or two and a button; it clears a quarter of a 1296 px page by 22 px.
 * - prose: paragraphs and lists that read best at about 75 characters a line.
 * - form: one field a row, up to 576 px wide (max-w-xl), and the frame.
 * - pairForm: two fields a row of about 290 px each, or a list of about 580 px: it clears half of
 *   a 1296 px page by 20 px, so a scroll bar does not drop it to one a row.
 * - wideForm: one field a row up to 672 px wide (max-w-2xl), and the frame.
 * - longForm: a profile's form: two columns of fields, and blocks of about 650 px.
 */
export const DETAIL_ASKS = {
    fields: 500,
    usedBy: 400,
    note: 290,
    prose: 560,
    form: 600,
    pairForm: 620,
    wideForm: 710,
    longForm: 720,
} as const;

/** The ask of a table card: the table's columns at their defaults, and the frame when it sits in a DetailSection. */
export function tableCardAsk(columns: readonly (TrackColumn & { defaultHidden?: boolean })[], options: { open?: boolean; tick?: boolean; framed?: boolean } = {}): number {
    return tableAskWidth(columns, options) + (options.framed === false ? 0 : SECTION_FRAME_PX);
}

/** The estimated height of a section of `rows` label/value fields under its title. */
export const fieldsHeight = (rows: number): number => 82 + 30 * rows;
/** The estimated height of a table section with `rows` rows, its toolbar and its title. */
export const tableHeight = (rows: number): number => 150 + 41 * rows;

const card = (id: string, ask: number, height: number, extra: Partial<CardSpec> = {}): DetailCard => ({ id, ask, height, ...extra });

/* ── tables whose columns are defined in their page ─────────────────────── */

/** The width settings of a user page's Groups table, by column key. */
export const USER_GROUP_COLUMN_SIZES = {
    group: { defaultWidth: 220 },
    appliesTo: { defaultWidth: 220 },
    role: { defaultWidth: 130 },
    extra: { defaultWidth: 180 },
    kind: { defaultWidth: 90 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of a user page's X.509 certificates and requests table, by column key. */
export const USER_REQUEST_COLUMN_SIZES = {
    subject: { defaultWidth: 240 },
    status: { defaultWidth: 110 },
    certificate: { defaultWidth: 200 },
    ca: { defaultWidth: 160 },
    submitted: { defaultWidth: 140, dateTime: true },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of a group page's Members table, by column key. */
export const GROUP_MEMBER_COLUMN_SIZES = {
    username: { defaultWidth: 160 },
    name: { defaultWidth: 200 },
    email: { defaultWidth: 220 },
    status: { defaultWidth: 110 },
    lastLogin: { defaultWidth: 140, dateTime: true },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of a request profile's Subject DN Rules table, by column key. */
export const DN_RULE_COLUMN_SIZES = {
    field: { defaultWidth: 120 },
    requirement: { defaultWidth: 150 },
    fixed: { defaultWidth: 240 },
    regex: { defaultWidth: 280, minWidth: 160 },
    maxLength: { defaultWidth: 130 },
    default: { defaultWidth: 140 },
} as const satisfies Record<string, TrackColumn>;

/* ── tables inside shared parts of these pages ──────────────────────────── */

/** An SSH CA key's Login names table (SshKeyLoginNames): login name, granted to, longest certificate, grant ends, granted by, note; rows can be ticked. */
export const SSH_KEY_LOGIN_NAMES_ASK = tableAskWidth([160, 280, 160, 220, 150, 240].map((defaultWidth) => ({ defaultWidth })), { tick: true }) + SECTION_FRAME_PX;
/** A user's SSH section (SshUserLoginNames): its wider table, the login names with where each comes from. */
export const SSH_USER_LOGIN_NAMES_ASK = tableAskWidth([180, 150, 300, 180, 220].map((defaultWidth) => ({ defaultWidth })), { tick: true }) + SECTION_FRAME_PX;
/** A group's SSH login names table (SshGroupLoginNames); rows can be ticked. */
export const SSH_GROUP_LOGIN_NAMES_ASK = tableAskWidth([180, 160, 160, 220, 150, 240].map((defaultWidth) => ({ defaultWidth })), { tick: true }) + SECTION_FRAME_PX;
/** A space's Kerberos realms table (KerberosRealmsPanel), which has its own frame. */
export const KERBEROS_REALMS_ASK = tableAskWidth([{ defaultWidth: 220 }, { defaultWidth: 180 }, { defaultWidth: 200 }, { defaultWidth: 140 }, { defaultWidth: 200 }, { defaultWidth: 160, dateTime: true }, { defaultWidth: 100 }], { open: true });
/** A space's Per-CA Issuance Quotas grid (CaQuotaRow) at its widest: 16rem, 3 x 5rem, 9.5rem, 5rem and 6.5rem, six 12 px gaps, padding and border. */
export const SPACE_QUOTAS_ASK = 256 + 3 * 80 + 152 + 80 + 104 + 6 * 12 + 24 + 2;

/* ── the pages ──────────────────────────────────────────────────────────── */

/** An audit entry: one card of fields. */
export function auditLogCards(): DetailCard[] {
    return [card('entry', DETAIL_ASKS.fields, fieldsHeight(12))];
}

/** A certificate: the certificate, its extensions and its access list; none when it could not be found (the notice is in the header). */
export function certificateCards(facts: { found: boolean }): DetailCard[] {
    if (!facts.found) return [];
    return [
        card('certificate', DETAIL_ASKS.fields, fieldsHeight(12)),
        card('extensions', DETAIL_ASKS.fields, fieldsHeight(8)),
        card('acl', DETAIL_ASKS.prose, 260),
    ];
}

/** A certificate request: the request, the held private key while there is one, and the action history with the approval form. */
export function certificateRequestCards(facts: { privateKey: boolean }): DetailCard[] {
    return [
        card('request', DETAIL_ASKS.fields, fieldsHeight(13)),
        ...(facts.privateKey ? [card('privateKey', DETAIL_ASKS.fields, 180)] : []),
        card('history', DETAIL_ASKS.form, 240),
    ];
}

/** Which profile page, for the sections only some of them have. */
export type ProfilePageKind = 'cert' | 'signing' | 'request' | 'ssh-cert' | 'ssh-signing' | 'ssh-request';

/**
 * A profile page. In edit, one form card. In view: Used By, the profile's fields, for a request
 * profile its Subject DN Rules (a table) and SAN Rules (small), and for a certificate or request
 * profile that inherits, Inheritance, static at the bottom: Resolved Profile opens it to several
 * times its height, which at the bottom moves no other card.
 */
export function profileCards(facts: { kind: ProfilePageKind; mode: 'view' | 'edit'; inheritance?: boolean }): DetailCard[] {
    if (facts.mode === 'edit') return [card('form', DETAIL_ASKS.longForm, 900)];
    const request = facts.kind === 'request';
    return [
        card('usedBy', DETAIL_ASKS.usedBy, 140),
        card('profile', DETAIL_ASKS.fields, fieldsHeight(request ? 10 : 14)),
        ...(request ? [card('dnRules', tableCardAsk(Object.values(DN_RULE_COLUMN_SIZES)), tableHeight(4), { table: true }), card('sanRules', 320, 150)] : []),
        ...(facts.inheritance && (facts.kind === 'cert' || request) ? [card('inheritance', 0, 110, { static: 'bottom' })] : []),
    ];
}

/** An SSH CA key: the key, its review, its storage, its login names (a table on a user CA), its KRL when served, and how to use it. */
export function sshCaKeyCards(facts: { userCa: boolean; krl: boolean }): DetailCard[] {
    return [
        card('key', DETAIL_ASKS.fields, fieldsHeight(5)),
        card('review', DETAIL_ASKS.fields, 180),
        card('storage', DETAIL_ASKS.fields, fieldsHeight(5)),
        facts.userCa
            ? card('loginNames', SSH_KEY_LOGIN_NAMES_ASK, tableHeight(3), { table: true })
            : card('loginNames', DETAIL_ASKS.prose, 110),
        ...(facts.krl ? [card('krl', DETAIL_ASKS.fields, fieldsHeight(5))] : []),
        card('integration', DETAIL_ASKS.prose, 150),
    ];
}

/** An SSH certificate: the certificate, and for a user certificate its login names with the reason for each. */
export function sshCertificateCards(facts: { user: boolean }): DetailCard[] {
    return [
        card('certificate', DETAIL_ASKS.fields, fieldsHeight(12)),
        ...(facts.user ? [card('loginNames', DETAIL_ASKS.pairForm, 220)] : []),
    ];
}

/** The signed-in user's own SSH certificate: one card of fields. */
export function mySshCertificateCards(): DetailCard[] {
    return [card('certificate', DETAIL_ASKS.fields, fieldsHeight(10))];
}

/** A CRL schedule: its CA's current CRL and the schedule, or in edit the form. */
export function crlScheduleCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return facts.mode === 'edit'
        ? [card('form', DETAIL_ASKS.form, 380)]
        : [card('current', DETAIL_ASKS.fields, fieldsHeight(5)), card('schedule', DETAIL_ASKS.fields, fieldsHeight(6))];
}

/** An LDAP publisher: its fields, or in edit the form, two fields a row. */
export function ldapPublisherCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [facts.mode === 'edit' ? card('form', DETAIL_ASKS.pairForm, 420) : card('publisher', DETAIL_ASKS.fields, fieldsHeight(11))];
}

/** A Windows template: its fields, or in edit the form. */
export function windowsTemplateCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [facts.mode === 'edit' ? card('form', DETAIL_ASKS.form, 720) : card('template', DETAIL_ASKS.fields, fieldsHeight(11))];
}

/** An IP access rule: its details with its addresses, or in edit the form. */
export function whitelistCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [facts.mode === 'edit' ? card('form', DETAIL_ASKS.wideForm, 460) : card('details', DETAIL_ASKS.fields, fieldsHeight(12))];
}

/** A scheduler job: its fields, or in edit the form. */
export function schedulerJobCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [facts.mode === 'edit' ? card('form', DETAIL_ASKS.form, 360) : card('job', DETAIL_ASKS.fields, fieldsHeight(11))];
}

/**
 * A user: the account (in edit, its form) and sign-in first (lead: beside the tables, or before
 * them where they cannot go beside), groups (a table), what the account can do,
 * its X.509 certificates and requests (a table, with its own frame) for who may see them, its SSH
 * login names and certificates for who manages users, badges, and Delete account for who may.
 */
export function userCards(facts: { mode: 'view' | 'edit'; certificates: boolean; ssh: boolean; delete: boolean }): DetailCard[] {
    return [
        facts.mode === 'edit' ? card('accountForm', DETAIL_ASKS.pairForm, 330, { lead: true }) : card('account', DETAIL_ASKS.fields, fieldsHeight(6) + 50, { lead: true }),
        card('signIn', DETAIL_ASKS.fields, fieldsHeight(8), { lead: true }),
        card('groups', tableCardAsk(Object.values(USER_GROUP_COLUMN_SIZES), { tick: true }), tableHeight(3), { table: true }),
        card('access', DETAIL_ASKS.prose, 320),
        ...(facts.certificates ? [card('requests', tableCardAsk(Object.values(USER_REQUEST_COLUMN_SIZES), { framed: false }), tableHeight(3), { table: true })] : []),
        ...(facts.ssh ? [card('ssh', SSH_USER_LOGIN_NAMES_ASK, tableHeight(4), { table: true })] : []),
        card('badges', DETAIL_ASKS.prose, 200),
        ...(facts.delete ? [card('delete', DETAIL_ASKS.note, 130)] : []),
    ];
}

/** A group: the group (in edit, its form), what members can do, its members (a table) and its SSH login names (a table). */
export function groupCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [
        facts.mode === 'edit' ? card('groupForm', DETAIL_ASKS.pairForm, 200) : card('group', DETAIL_ASKS.fields, fieldsHeight(5)),
        card('access', DETAIL_ASKS.prose, 320),
        card('members', tableCardAsk(Object.values(GROUP_MEMBER_COLUMN_SIZES), { tick: true }), tableHeight(5), { table: true }),
        card('ssh', SSH_GROUP_LOGIN_NAMES_ASK, tableHeight(3), { table: true }),
    ];
}

/** A role: the role (in edit, its form), what it gives and who holds it; both lists read well at about 580 px. */
export function roleCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [
        facts.mode === 'edit' ? card('roleForm', DETAIL_ASKS.pairForm, 150) : card('role', DETAIL_ASKS.fields, fieldsHeight(3)),
        card('gives', DETAIL_ASKS.pairForm, 420),
        card('heldBy', DETAIL_ASKS.pairForm, 240),
    ];
}

/**
 * A space: its ceilings (in edit, two fields a row), PQC Only, key ceremonies, the per-CA quotas
 * (a grid as wide as a table), the user approval quorum and the Kerberos realms (a table).
 */
export function spaceCards(facts: { mode: 'view' | 'edit' }): DetailCard[] {
    return [
        card('ceilings', facts.mode === 'edit' ? DETAIL_ASKS.pairForm : DETAIL_ASKS.fields, fieldsHeight(5)),
        card('pqc', DETAIL_ASKS.pairForm, 220),
        card('ceremonies', DETAIL_ASKS.prose, 220),
        card('quotas', SPACE_QUOTAS_ASK, 160, { table: true }),
        card('quorum', DETAIL_ASKS.pairForm, 200),
        card('realms', KERBEROS_REALMS_ASK, tableHeight(2), { table: true }),
    ];
}
