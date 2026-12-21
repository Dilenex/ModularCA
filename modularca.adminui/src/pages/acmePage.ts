/**
 * The ACME page: where clients are pointed, whether each CA's directory answers, the ACME
 * accounts and the account keys (EAB). No React and no DOM here, so it can be tested;
 * AcmeManagement.tsx draws from it.
 *
 * Where the facts come from. `GET /api/v1/admin/acme/directories` gives each CA the caller manages
 * its client address, whether its directory answers (and why not), and whether a new account there
 * needs an external account binding, by the rule new-account enforces and the directory announces,
 * and whether the common clients' RSA and ECDSA keys are refused there; the page never works that
 * out for itself. `GET /api/v1/admin/acme/accounts` gives the accounts of
 * those CAs and `GET /api/v1/admin/acme/eab-keys` the keys, which carry no key material.
 */
import type { CardSpec } from '@shared/cardLayout';
import { tableAskWidth, type TrackColumn } from '@shared/tableTracks';
import { PROTOCOL_CANNOT_RUN } from './protocolAdvisories';

/** Whether a CA's directory answers, and if not, why. */
export type DirectoryState = 'answering' | 'offInstanceWide' | 'offForCa' | 'cannotRun';

/** One CA's ACME directory, as the server reports it. */
export interface AcmeDirectory {
    caId: string;
    caName: string;
    caLabel: string | null;
    spaceName: string | null;
    /** The absolute directory URL clients are pointed at; null for a CA without a label. */
    clientAddress: string | null;
    state: DirectoryState;
    /** Why the directory does not answer, or cannot issue; empty when it answers. */
    reasons: string[];
    /** With `cannotRun`: all that stops orders is a CA that is not issuing, so revocation still works there. */
    notIssuing: boolean;
    /** Whether a new account at this CA needs an external account binding. */
    eabRequired: boolean;
    /** Whether the CA's own setting requires one, apart from the instance's. */
    eabRequiredByCa: boolean;
    /**
     * Why certbot, acme.sh, Caddy and Traefik, which make RSA or ECDSA keys, are refused every
     * order at this CA (PQC Only, or an algorithm policy that forbids those keys); null when they
     * can be issued.
     */
    stockClientsRefused: string | null;
}

/** The directories of the CAs the caller manages, and the instance-wide facts. */
export interface AcmeDirectories {
    protocolEnabledInstanceWide: boolean;
    externalAccountRequiredInstanceWide: boolean;
    directories: AcmeDirectory[];
}

const STATES: readonly DirectoryState[] = ['answering', 'offInstanceWide', 'offForCa', 'cannotRun'];

/** Reads the directories answer, leaving out anything it cannot use. */
export function readDirectories(raw: any): AcmeDirectories {
    const list: any[] = Array.isArray(raw?.directories) ? raw.directories : [];
    return {
        protocolEnabledInstanceWide: raw?.protocolEnabledInstanceWide === true,
        externalAccountRequiredInstanceWide: raw?.externalAccountRequiredInstanceWide === true,
        directories: list
            .filter((d) => d && typeof d.caId === 'string' && STATES.includes(d.state))
            .map((d) => ({
                caId: d.caId,
                caName: String(d.caName || d.caLabel || d.caId),
                caLabel: typeof d.caLabel === 'string' && d.caLabel ? d.caLabel : null,
                spaceName: typeof d.spaceName === 'string' && d.spaceName ? d.spaceName : null,
                clientAddress: typeof d.clientAddress === 'string' && d.clientAddress ? d.clientAddress : null,
                state: d.state as DirectoryState,
                reasons: Array.isArray(d.reasons) ? d.reasons.filter((r: unknown) => typeof r === 'string') : [],
                notIssuing: d.notIssuing === true,
                eabRequired: d.eabRequired === true,
                eabRequiredByCa: d.eabRequiredByCa === true,
                stockClientsRefused: typeof d.stockClientsRefused === 'string' && d.stockClientsRefused ? d.stockClientsRefused : null,
            })),
    };
}

/** The words of each state. */
export const STATE_WORDS: Record<DirectoryState, string> = {
    answering: 'Answering',
    offInstanceWide: 'Off instance-wide',
    offForCa: 'Off for this CA',
    cannotRun: 'Cannot run',
};

/** The words of one directory's state: Not issuing where all that stops its orders is a CA that is not issuing. */
export function stateWords(directory: AcmeDirectory): string {
    return directory.state === 'cannotRun' && directory.notIssuing ? 'Not issuing' : STATE_WORDS[directory.state];
}

/** How each state is drawn: green when it answers, grey when switched off, PROTOCOL_CANNOT_RUN's color when it cannot run. */
export const STATE_BADGE: Record<DirectoryState, 'enabled' | 'disabled' | typeof PROTOCOL_CANNOT_RUN.badge> = {
    answering: 'enabled',
    offInstanceWide: 'disabled',
    offForCa: 'disabled',
    cannotRun: PROTOCOL_CANNOT_RUN.badge,
};

/**
 * A sentence for a directory's state: what a client meets there. A directory whose CA refuses the
 * common clients' keys is not said to issue orders: the page shows why beside it instead.
 */
export function stateSentence(directory: AcmeDirectory): string {
    const why = directory.reasons[0] ?? '';
    switch (directory.state) {
        case 'answering':
            return directory.stockClientsRefused ? 'The directory answers.' : 'The directory answers, and orders are issued.';
        case 'offInstanceWide':
            return 'The directory does not answer: ACME is switched off instance-wide under Settings, Features.';
        case 'offForCa':
            return `The directory does not answer. ${why}`.trim();
        case 'cannotRun':
            return directory.notIssuing
                ? `The directory answers and revocation works, but every new order is refused. ${why}`.trim()
                : `The directory answers, but every order is refused. ${why}`.trim();
    }
}

/** The directories that answer, whether or not their CA issues: those the client-address card lists. */
export function servingDirectories(directories: readonly AcmeDirectory[]): AcmeDirectory[] {
    return directories.filter((d) => d.state === 'answering' || d.state === 'cannotRun');
}

/**
 * Whether the page offers a certbot command for a directory: only where certbot's orders are
 * issued, so a command that cannot work is never shown as if it did.
 */
export function offersCertbot(directory: AcmeDirectory): boolean {
    return directory.state === 'answering' && directory.stockClientsRefused === null && directory.clientAddress !== null;
}

/**
 * The CA the page shows first: the one the top-bar scope names, when it is listed; else the one
 * already shown, when it still is; else the first.
 */
export function pickDirectory(directories: readonly AcmeDirectory[], scopeCaId: string | null, current: string | null): string | null {
    if (scopeCaId && directories.some((d) => d.caId === scopeCaId)) return scopeCaId;
    if (current && directories.some((d) => d.caId === current)) return current;
    return directories[0]?.caId ?? null;
}

/** The CAs whose new accounts need an external account binding, by name. */
export function eabRequiredCaNames(all: AcmeDirectories): string[] {
    return all.directories.filter((d) => d.eabRequired).map((d) => d.caName);
}

/**
 * The instance's account key setting, as the ACME Policies summary says it: on, it requires a key
 * at every CA whatever the CA's own setting; off, it requires nothing itself and each CA's own
 * setting under Protocol Config decides (AcmeCaPolicy.EabRequiredAsync on the server).
 */
export function instanceEabSummary(requiredInstanceWide: boolean): string {
    return requiredInstanceWide ? 'Account keys: required at every CA' : 'Account keys: set for each CA';
}

/**
 * The account key requirement across the CAs shown, in a few words: "Required on 1 CA",
 * "Required on every CA (instance setting)", "Not required on any CA".
 */
export function eabRequirementSummary(all: AcmeDirectories): string {
    if (all.externalAccountRequiredInstanceWide) return 'Required on every CA (instance setting)';
    const count = eabRequiredCaNames(all).length;
    if (count === 0) return 'Not required on any CA';
    return `Required on ${count} CA${count === 1 ? '' : 's'}`;
}

/** The certbot command for a directory, with the account key options when the CA requires a key. */
export function certbotCommand(clientAddress: string, eabRequired: boolean): string {
    const lines = ['certbot certonly', `  --server ${clientAddress}`];
    if (eabRequired) lines.push('  --eab-kid <key-id>', '  --eab-hmac-key <hmac-key>');
    lines.push('  --standalone', '  -d host.example.com');
    return lines.join(' \\\n');
}

/** The ACME tab of Audit Logs, narrowed to one CA when one is given. */
export function auditLink(caId?: string | null): string {
    return caId ? `/audit?tab=ACME&caId=${encodeURIComponent(caId)}` : '/audit?tab=ACME';
}

/* ─── Accounts ─── */

/** An ACME account as the server lists it. */
export interface AcmeAccount {
    id: string;
    status: string;
    contact: string[];
    createdAt: string;
    certificateAuthorityId: string | null;
    caName: string | null;
    caLabel: string | null;
    jwkThumbprint: string;
    eabKeyId: string | null;
    orders: number;
    lastOrderAt: string | null;
}

/** The words of an account's status: RFC 8555 calls a deactivation by the server `revoked`. */
export function accountStatusWords(status: string): string {
    switch ((status || '').toLowerCase()) {
        case 'valid': return 'Valid';
        case 'deactivated': return 'Deactivated by its client';
        case 'revoked': return 'Deactivated by an administrator';
        default: return status || 'Unknown';
    }
}

/** How an account's status is drawn. */
export function accountStatusBadge(status: string): 'active' | 'disabled' | 'revoked' {
    switch ((status || '').toLowerCase()) {
        case 'valid': return 'active';
        case 'revoked': return 'revoked';
        default: return 'disabled';
    }
}

/** Whether an account can still be deactivated: only a valid one. */
export const canDeactivate = (account: AcmeAccount): boolean => (account.status || '').toLowerCase() === 'valid';

/** The confirmation for a deactivation: what it does and what it leaves. */
export function deactivateMessage(account: AcmeAccount): string {
    const where = account.caName ? ` on ${account.caName}` : '';
    return `Deactivate this ACME account${where}? Its client can no longer use it, and its pending orders are canceled. `
        + 'Certificates already issued stay valid. This cannot be undone; the client registers a new account to continue.';
}

/** One page of accounts, as the server answers it. */
export interface AccountsPage {
    items: AcmeAccount[];
    totalCount: number;
}

/** The page sizes the accounts table offers. */
export const ACCOUNT_PAGE_SIZES = [25, 50, 100];

/**
 * The query of one page of accounts: the page, its size, the top-bar scope (a CA, else a space)
 * and the text to find. The server pages, counts and filters, since anyone who reaches a directory
 * can register an account and the list can be long.
 */
export function accountsQuery(q: { page: number; pageSize: number; caId: string | null; spaceId: string | null; search: string }): string {
    const params = new URLSearchParams({ page: String(Math.max(1, q.page)), pageSize: String(q.pageSize) });
    if (q.caId) params.set('caId', q.caId);
    else if (q.spaceId) params.set('spaceId', q.spaceId);
    if (q.search.trim()) params.set('search', q.search.trim());
    return params.toString();
}

/** Reads a page of accounts; an answer without items is an empty page. */
export function readAccountsPage(raw: any): AccountsPage {
    const items: AcmeAccount[] = Array.isArray(raw?.items) ? raw.items : [];
    return { items, totalCount: typeof raw?.totalCount === 'number' ? raw.totalCount : items.length };
}

/** An account's CA as a reader names it. */
export const accountCa = (account: AcmeAccount): string => account.caName || account.caLabel || 'No CA';

/* ─── Account keys (EAB) ─── */

/** An account key as the server lists it: never any key material. */
export interface EabKey {
    id: string;
    keyId: string;
    description: string | null;
    isUsed: boolean;
    usedAt: string | null;
    usedByAccountId: string | null;
    createdAt: string;
    expiresAt: string | null;
    certificateAuthorityId: string | null;
    caName: string | null;
    caLabel: string | null;
}

/** A new key, as the answer to its creation carries it: the HMAC key this once. */
export interface NewEabKey extends EabKey {
    hmacKey: string;
}

/** Reads a key from the server, which may name its members in either case. */
export function readEabKey(raw: any): EabKey {
    const pick = (camel: string) => raw?.[camel] ?? raw?.[camel.charAt(0).toUpperCase() + camel.slice(1)] ?? null;
    return {
        id: String(pick('id') ?? ''),
        keyId: String(pick('keyId') ?? ''),
        description: pick('description'),
        isUsed: pick('isUsed') === true,
        usedAt: pick('usedAt'),
        usedByAccountId: pick('usedByAccountId'),
        createdAt: String(pick('createdAt') ?? ''),
        expiresAt: pick('expiresAt'),
        certificateAuthorityId: pick('certificateAuthorityId'),
        caName: pick('caName'),
        caLabel: pick('caLabel'),
    };
}

export type KeyStatus = 'active' | 'used' | 'expired';

/** Where a key stands: used, past its expiry, or ready to bind an account. */
export function keyStatus(key: EabKey, now: Date): KeyStatus {
    if (key.isUsed) return 'used';
    if (key.expiresAt && new Date(key.expiresAt).getTime() <= now.getTime()) return 'expired';
    return 'active';
}

export const KEY_STATUS_WORDS: Record<KeyStatus, string> = { active: 'Ready', used: 'Used', expired: 'Expired' };
export const KEY_STATUS_BADGE: Record<KeyStatus, 'active' | 'disabled' | 'expired'> = { active: 'active', used: 'disabled', expired: 'expired' };

/** Where a key is accepted: its CA, or every CA for a key created before keys were bound. */
export function keyScope(key: EabKey): string {
    if (!key.certificateAuthorityId) return 'Any CA';
    return key.caName || key.caLabel || 'A CA no longer listed';
}

/** Whether any key listed is accepted at every CA, which the page then explains. */
export const hasUnboundKeys = (keys: readonly EabKey[]): boolean => keys.some((k) => !k.certificateAuthorityId && !k.isUsed);

/** The notice for keys accepted at every CA. */
export const UNBOUND_KEYS_NOTICE = {
    title: 'Some keys are accepted at every CA',
    detail: 'Keys created before keys were bound to a CA keep working at every CA, as before. Each new key is bound to the one CA chosen for it.',
} as const;

/** The days a new key lasts unless the form is changed. */
export const DEFAULT_KEY_DAYS = 30;

/** The date input's value for a day <paramref name="days"/> from <paramref name="now"/>, local time. */
export function dateInputValue(now: Date, days: number): string {
    const d = new Date(now.getTime() + days * 86_400_000);
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/**
 * The expiry a new key's form asks for: the end of the chosen day, local time, as an ISO
 * instant; null for a key with no end (an empty field). A day already over is a problem.
 */
export function expiryFromInput(value: string, now: Date): { expiresAt: string | null; problem: string | null } {
    const v = (value || '').trim();
    if (!v) return { expiresAt: null, problem: null };
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
    if (!m) return { expiresAt: null, problem: 'Enter the expiry as a date.' };
    const end = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]), 23, 59, 59);
    if (Number.isNaN(end.getTime())) return { expiresAt: null, problem: 'Enter the expiry as a date.' };
    if (end.getTime() <= now.getTime()) return { expiresAt: null, problem: 'The expiry has already passed. Choose a later day, or leave it empty for no end.' };
    return { expiresAt: end.toISOString(), problem: null };
}

/** What the new key form lacks before it can be sent, or null. */
export function newKeyProblem(form: { caId: string; expires: string }, now: Date): string | null {
    if (!form.caId) return 'Choose the CA the key is for.';
    return expiryFromInput(form.expires, now).problem;
}

/** The body of the request that creates a key. */
export function newKeyBody(form: { caId: string; expires: string; description: string }, now: Date): Record<string, unknown> {
    return {
        certificateAuthorityId: form.caId,
        expiresAt: expiryFromInput(form.expires, now).expiresAt ?? undefined,
        description: form.description.trim() || undefined,
    };
}

/** The tabs of the page, in order. */
export const ACME_TABS = [
    { key: 'accounts', label: 'Accounts' },
    { key: 'keys', label: 'Account keys (EAB)' },
    { key: 'settings', label: 'Settings' },
] as const;

export type AcmeTab = typeof ACME_TABS[number]['key'];

/** The tab a link asks for, or the first. */
export function tabFromQuery(value: string | null): AcmeTab {
    return ACME_TABS.find((t) => t.key === value)?.key ?? 'accounts';
}

/*
 * The cards of each tab as the Synergy layout (shared/common/src/cardLayout.ts) sees them. The
 * heading, the client address and the tab strip are the header of every tab and move with its
 * cards; the account keys' form and the one-time HMAC key belong to that table and join the
 * header on its tab. AcmeManagement.tsx spreads the column widths into its columns.
 */

/** The width settings of the accounts table's columns, by column key. */
export const ACCOUNT_COLUMN_SIZES = {
    ca: { defaultWidth: 180, minWidth: 120 },
    status: { defaultWidth: 200 },
    contact: { defaultWidth: 200 },
    eab: { defaultWidth: 160 },
    orders: { defaultWidth: 80 },
    lastOrder: { dateTime: true, defaultWidth: 140 },
    created: { dateTime: true, defaultWidth: 140 },
} as const satisfies Record<string, TrackColumn>;

/** The width settings of the account keys table's columns, by column key. */
export const KEY_COLUMN_SIZES = {
    keyId: { defaultWidth: 220, minWidth: 140 },
    ca: { defaultWidth: 160 },
    status: { defaultWidth: 100 },
    expires: { dateTime: true, defaultWidth: 130 },
    description: { defaultWidth: 200 },
    created: { dateTime: true, defaultWidth: 130 },
} as const satisfies Record<string, TrackColumn>;

/** The accounts table's ask: rows open a drawer and can be ticked. 1,270 px. */
export const ACCOUNTS_TABLE_ASK = tableAskWidth(Object.values(ACCOUNT_COLUMN_SIZES), { open: true, tick: true });

/** The account keys table's ask: rows open a drawer, and can be ticked by who manages keys. 1,130 px, 1,094 without ticks. */
export function keysTableAsk(canManage: boolean): number {
    return tableAskWidth(Object.values(KEY_COLUMN_SIZES), { open: true, tick: canManage });
}

/** The Settings tab's card ask: the ACME policies' two switches side by side with their hints, half of a 1,296 px page. */
export const ACME_SETTINGS_ASK = 620;

/** A tab's cards: one table card on Accounts and Account keys (the page is empty, so it takes the smallest step that holds it), the policies card on Settings. */
export function acmeTabCards(tab: AcmeTab, canManageKeys: boolean): CardSpec[] {
    if (tab === 'accounts') return [{ id: 'accounts', ask: ACCOUNTS_TABLE_ASK, table: true }];
    if (tab === 'keys') return [{ id: 'keys', ask: keysTableAsk(canManageKeys), table: true }];
    return [{ id: 'settings', ask: ACME_SETTINGS_ASK }];
}

/** Every tab's cards, for the one block the page keeps on every tab. */
export function acmeBlockSets(canManageKeys: boolean): CardSpec[][] {
    return ACME_TABS.map((t) => acmeTabCards(t.key, canManageKeys));
}
