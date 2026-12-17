/**
 * Pure helpers of the Audit Logs page: timestamps, target text, date ranges, the routine rows,
 * the actor, the integrity line and the CSV export. No React, so the web tests cover them.
 */

/* ── timestamps ─────────────────────────────────────────────────────────── */

/** A timestamp in the browser's time zone, to the second; "-" when there is none. */
export function formatTimestamp(iso: string | null | undefined): string {
    if (!iso) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

/** The same instant in UTC, for a hover title: "2026-12-15 13:45:12 UTC". */
export function utcTitle(iso: string | null | undefined): string | undefined {
    if (!iso) return undefined;
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return undefined;
    return `${d.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
}

/* ── target ─────────────────────────────────────────────────────────────── */

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const LONG_HEX = /^(?:[0-9a-f]{2}:){11,}[0-9a-f]{2}$|^[0-9a-f]{25,}$/i;

/**
 * A target id as the table shows it: a GUID as its first eight characters, a long hex value
 * (25 digits or more, or twelve colon-separated octets or more) as its first eight characters
 * and its last two octets; anything else (a version, a name, a short serial) whole.
 */
export function shortTargetId(id: string | null | undefined): string {
    if (id == null) return '';
    const s = String(id);
    if (GUID.test(s)) return `${s.slice(0, 8)}…`;
    if (LONG_HEX.test(s)) return `${s.slice(0, 8)}…${s.slice(s.includes(':') ? -5 : -4)}`;
    return s;
}

/** The fields of a general audit row the target column reads. */
export interface TargetRow {
    targetEntityType?: string | null;
    targetEntityId?: string | null;
    detailsJson?: string | null;
}

const objectOf = (json: string | null | undefined): Record<string, unknown> | null => {
    if (!json) return null;
    try {
        const parsed = JSON.parse(json);
        return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
    } catch {
        return null;
    }
};

const field = (obj: Record<string, unknown>, name: string): unknown =>
    obj[name] ?? obj[name.charAt(0).toUpperCase() + name.slice(1)];

/**
 * The settings a settings-store record names, from its details: each change's `key` (a saved
 * change), else `keys` (a change that was not saved). The store records names only, never a
 * secret's value. Null when the row is not a settings record or names none.
 */
export function settingNamesOf(row: TargetRow): string[] | null {
    if (row.targetEntityType !== 'Settings') return null;
    const details = objectOf(row.detailsJson);
    if (!details) return null;
    const changes = field(details, 'changes');
    const keys = Array.isArray(changes)
        ? changes.map((c) => (c && typeof c === 'object' ? field(c as Record<string, unknown>, 'key') : null))
        : field(details, 'keys');
    if (!Array.isArray(keys)) return null;
    const names = keys.filter((k): k is string => typeof k === 'string' && k.length > 0);
    return names.length > 0 ? names : null;
}

/** How many setting names the table shows before "and N more". */
export const SHOWN_SETTING_NAMES = 3;

/** The target in full: "Type #id", "Type", or "", with the names of the settings a settings record changed. */
export function targetText(row: TargetRow): string {
    const type = row.targetEntityType || '';
    const base = row.targetEntityId ? `${type}${type ? ' ' : ''}#${row.targetEntityId}` : type;
    const names = settingNamesOf(row);
    return names ? `${base}: ${names.join(', ')}` : base;
}

/**
 * The target as the table shows it, with long opaque ids shortened. A settings record says which
 * settings changed ("Settings: email.smtpHost, email.fromAddress") in place of its revision number.
 */
export function targetDisplay(row: TargetRow): string {
    const names = settingNamesOf(row);
    if (names) {
        const shown = names.slice(0, SHOWN_SETTING_NAMES).join(', ');
        const more = names.length - SHOWN_SETTING_NAMES;
        return `Settings: ${shown}${more > 0 ? ` and ${more} more` : ''}`;
    }
    const type = row.targetEntityType || '';
    return row.targetEntityId ? `${type}${type ? ' ' : ''}#${shortTargetId(row.targetEntityId)}` : type;
}

/* ── date range ─────────────────────────────────────────────────────────── */

export type QuickRange = '1h' | '24h' | '7d' | '30d';

export const QUICK_RANGES: readonly { key: QuickRange; label: string; ms: number }[] = [
    { key: '1h', label: 'Last hour', ms: 3600_000 },
    { key: '24h', label: '24 hours', ms: 24 * 3600_000 },
    { key: '7d', label: '7 days', ms: 7 * 24 * 3600_000 },
    { key: '30d', label: '30 days', ms: 30 * 24 * 3600_000 },
];

const pad = (n: number) => String(n).padStart(2, '0');

/** A date as a `datetime-local` input holds it, in the browser's time zone, to the minute. */
export function toLocalInput(d: Date): string {
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** The From value of a quick range ending now; To is left empty, meaning now and on. */
export function quickRangeFrom(range: QuickRange, now: Date): string {
    const ms = QUICK_RANGES.find((r) => r.key === range)!.ms;
    return toLocalInput(new Date(now.getTime() - ms));
}

/** The quick range that `from` (with no To) was set from at about `now`, or null. Allows a minute of drift per hour. */
export function activeQuickRange(from: string, to: string, now: Date): QuickRange | null {
    if (!from || to) return null;
    const start = parseLocal(from, 'from');
    if (!start) return null;
    const span = now.getTime() - start.getTime();
    const hit = QUICK_RANGES.find((r) => Math.abs(span - r.ms) <= Math.max(120_000, r.ms / 60));
    return hit?.key ?? null;
}

const DATE_ONLY = /^(\d{4})-(\d{2})-(\d{2})$/;
const DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?$/;

/**
 * A From or To value (a date from an older link, or a local date and time) as the instant it
 * means. A date alone is the start of that day for From and its end for To; a time to the minute
 * is that minute's start for From and its end for To, so a To value includes what it names.
 */
export function parseLocal(value: string, edge: 'from' | 'to'): Date | null {
    let m = DATE_ONLY.exec(value);
    if (m) {
        const [y, mo, d] = [+m[1], +m[2] - 1, +m[3]];
        return edge === 'from' ? new Date(y, mo, d, 0, 0, 0, 0) : new Date(y, mo, d, 23, 59, 59, 999);
    }
    m = DATE_TIME.exec(value);
    if (m) {
        const [y, mo, d, h, mi] = [+m[1], +m[2] - 1, +m[3], +m[4], +m[5]];
        if (m[6] != null) return new Date(y, mo, d, h, mi, +m[6], edge === 'from' ? 0 : 999);
        return edge === 'from' ? new Date(y, mo, d, h, mi, 0, 0) : new Date(y, mo, d, h, mi, 59, 999);
    }
    return null;
}

/** The filters behind More filters, as the page holds them. */
export interface MoreFilterState {
    /** The CA filter, counted only while the scope does not pin it. */
    caId: string;
    scopeLocked: boolean;
    from: string;
    to: string;
    /** Whether From was set by a quick range button, which is shown outside. */
    quickRange: boolean;
    general: boolean;
    outcome: string;
    target: string;
    serial: string;
}

/**
 * How many filters are set under More filters, for its button: the CA (unless the scope pins
 * it), From unless a quick range set it, To, and on the General tab the outcome, the target and
 * the revoked serial. Range, Action and User are outside and not counted.
 */
export function moreFiltersCount(s: MoreFilterState): number {
    let n = 0;
    if (!s.scopeLocked && s.caId) n++;
    if (s.from && !s.quickRange) n++;
    if (s.to) n++;
    if (s.general) {
        if (s.outcome) n++;
        if (s.target.trim()) n++;
        if (s.serial.trim()) n++;
    }
    return n;
}

/** The More filters button's text: "More filters", with the count of those set there. */
export const moreFiltersLabel = (open: boolean, count: number): string =>
    `${open ? 'Fewer filters' : 'More filters'}${count > 0 ? ` (${count})` : ''}`;

/** The query value for a From or To field: an ISO instant, or undefined when empty or unreadable. */
export function rangeParam(value: string, edge: 'from' | 'to'): string | undefined {
    if (!value) return undefined;
    return parseLocal(value, edge)?.toISOString();
}

/** A stored From or To value as the `datetime-local` input shows it (a date alone becomes that day's start or end). */
export function toInputValue(value: string, edge: 'from' | 'to'): string {
    if (!value || !DATE_ONLY.test(value)) return value;
    return `${value}T${edge === 'from' ? '00:00' : '23:59'}`;
}

/* ── routine rows ───────────────────────────────────────────────────────── */

/** A rule from GET /api/v1/admin/audit/routine. */
export interface RoutineRule {
    actionType: string;
    actorUsername?: string | null;
    targetEntityId?: string | null;
    description?: string;
}

/** Whether a row is routine by the server's rules: it succeeded and matches one. Mirrors AuditRoutine on the server. */
export function isRoutineRow(row: { actionType?: string; actorUsername?: string | null; targetEntityId?: string | null; success?: boolean }, rules: readonly RoutineRule[]): boolean {
    if (!row.success) return false;
    return rules.some((r) => r.actionType === row.actionType
        && (r.actorUsername == null || r.actorUsername === row.actorUsername)
        && (r.targetEntityId == null || r.targetEntityId === row.targetEntityId));
}

/** The actions some rule names. */
export function routineActions(rules: readonly RoutineRule[]): ReadonlySet<string> {
    return new Set(rules.map((r) => r.actionType));
}

/**
 * Whether the list should leave routine rows out: the reader chose to hide them, and the Action
 * filter does not name a routine action (asking for one and hiding it would show nothing).
 */
export function hidesRoutine(hideRoutine: boolean, actionType: string, rules: readonly RoutineRule[]): boolean {
    return hideRoutine && !(actionType && routineActions(rules).has(actionType));
}

/* ── actor ──────────────────────────────────────────────────────────────── */

export interface ActorView {
    /** What the cell shows. */
    label: string;
    /** The user's id when the row names an account, for a link to its page. */
    userId: string | null;
}

/**
 * The actor of a general audit row. A row with a username shows it, linked to the account when
 * it carries the account's id. A row with only an id (an action that did not load the account
 * before writing) shows the id's start rather than "system". A row with neither is the system's.
 */
export function actorView(row: { actorUsername?: string | null; actorUserId?: string | null }): ActorView {
    const id = row.actorUserId || null;
    if (row.actorUsername) return { label: row.actorUsername, userId: id };
    if (id) return { label: `user ${String(id).slice(0, 8)}…`, userId: id };
    return { label: 'system', userId: null };
}

/* ── integrity line ─────────────────────────────────────────────────────── */

/** One chain's report from GET /api/v1/admin/audit/verify/chains. */
export interface ChainReport {
    chain: 'instance' | 'retired' | string;
    spaceName?: string | null;
    chainId?: string | null;
    integrity: 'Valid' | 'PartiallyVerifiable' | 'PartiallyChecked' | 'TAMPERED' | string;
    recordsVerified: number;
    unverifiableRecords: number;
    totalRecords: number;
    recordsNotExamined: number;
    epochs: number;
    pruned: boolean;
    sealed?: boolean;
    tailState?: string | null;
    tailIssue?: string | null;
    /** Every break found; `breaks` lists only the first ones (the server lists up to 100). */
    breakCount: number;
    breaks?: { recordId: string; timestamp: string; issue: string }[];
    lastRecord?: string | null;
}

export type IntegrityTone = 'info' | 'warn' | 'crit';

export interface IntegritySummary {
    tone: IntegrityTone;
    text: string;
}

const count = (n: number) => n.toLocaleString('en-US');
const plural = (n: number, one: string, many: string) => `${count(n)} ${n === 1 ? one : many}`;

/** A chain's name in the details: "Instance chain" or "Retired chain <space>". */
export function chainName(c: ChainReport): string {
    return c.chain === 'instance' ? 'Instance chain' : `Retired chain ${c.spaceName || c.chainId || ''}`.trim();
}

/** One line of the details for a chain. */
export function chainLine(c: ChainReport): string {
    const parts = [
        c.integrity,
        `${count(c.recordsVerified)} of ${count(c.totalRecords)} records recomputed`,
    ];
    if (c.unverifiableRecords > 0) parts.push(`${count(c.unverifiableRecords)} checked by link only`);
    if (c.recordsNotExamined > 0) parts.push(`${count(c.recordsNotExamined)} not examined`);
    if (c.breakCount > 0) parts.push(plural(c.breakCount, 'break', 'breaks'));
    if (c.epochs > 0) parts.push(plural(c.epochs, 'epoch', 'epochs') + (c.pruned ? ', pruned' : ''));
    if (c.tailState) parts.push(`tail ${c.tailState}`);
    return `${chainName(c)}: ${parts.join(', ')}`;
}

/**
 * The line under a chain's listed breaks when it has more than the `shown` the details list, or
 * null. `breakCount` counts every break; the server lists only the first ones in `breaks`.
 */
export function moreBreaksLine(c: ChainReport, shown: number): string | null {
    const listed = c.breaks?.length ?? 0;
    const more = c.breakCount - Math.min(shown, listed);
    if (more <= 0) return null;
    const tail = listed < c.breakCount ? `; the API lists the first ${count(listed)}` : '';
    return `${plural(more, 'more break', 'more breaks')} in ${chainName(c)}${tail}.`;
}

/**
 * The integrity line for a verification of every chain. A break in any chain is critical. The
 * instance chain checked only in part (an API caller's limit stopped the walk; the console sends
 * none) is a warning, because the newest records were not examined. A full check with no break is
 * information, with the time of the last record it covered.
 */
export function integritySummary(chains: readonly ChainReport[], checkedAt: string): IntegritySummary {
    const at = formatTimestamp(checkedAt);
    const broken = chains.filter((c) => c.integrity === 'TAMPERED');
    if (broken.length > 0) {
        const breaks = broken.reduce((n, c) => n + c.breakCount, 0);
        const what = breaks > 0 ? plural(breaks, 'break', 'breaks') : 'a missing or altered tail';
        return {
            tone: 'crit',
            text: `Audit chain break reported: ${what} in ${broken.map(chainName).join(', ')}. Open the details, and treat records around the break as untrusted until it is explained. Checked ${at}.`,
        };
    }
    const instance = chains.find((c) => c.chain === 'instance') ?? chains[0];
    if (!instance) return { tone: 'warn', text: `Audit chain verification returned no chain, so nothing was checked. Try again, and see the server log if it repeats. Checked ${at}.` };
    if (instance.totalRecords === 0) return { tone: 'info', text: `Audit chain holds no hashed records yet, so there is nothing to verify and no break. Checked ${at}.` };
    if (instance.integrity === 'PartiallyChecked') {
        return {
            tone: 'warn',
            text: `Audit chain checked in part: the oldest ${count(instance.recordsVerified + instance.unverifiableRecords)} of ${count(instance.totalRecords)} records, no breaks among them. ${plural(instance.recordsNotExamined, 'newer record was', 'newer records were')} not examined. Checked ${at}.`,
        };
    }
    const through = formatTimestamp(instance.lastRecord ?? null);
    const early = instance.unverifiableRecords > 0
        ? ` ${plural(instance.unverifiableRecords, 'early record predates', 'early records predate')} versioned hashes and is checked by link only.`
        : '';
    return { tone: 'info', text: `Audit chain verified through ${through}, no breaks.${early} Checked ${at}.` };
}

/** The line's tone before a result: `neutral` is a quiet line with no box. */
export type IntegrityLineTone = IntegrityTone | 'neutral';

/**
 * The integrity line while there is no result to show. Not yet verified and verifying are not
 * problems, so they are a quiet neutral line; a verification that did not finish is a warning.
 */
export function integrityPendingLine(state: { kind: 'idle' } | { kind: 'running' } | { kind: 'error'; message: string }): { tone: IntegrityLineTone; text: string } {
    if (state.kind === 'running')
        return { tone: 'neutral', text: 'Verifying the audit chain: every record is read and its hash recomputed, which can take a while on a large log. The table keeps working meanwhile.' };
    if (state.kind === 'error')
        return { tone: 'warn', text: `Audit chain verification did not finish: ${state.message} Nothing was changed; try again, and check the server log if it repeats.` };
    return { tone: 'neutral', text: 'Audit chain not verified in this session. Verifying reads every record of every chain and recomputes its hash, so it runs only when you ask.' };
}

/* ── CSV ────────────────────────────────────────────────────────────────── */

/** One CSV cell: quoted when needed, with a leading formula character neutralized (as the table's own export does). */
export function csvCell(v: unknown): string {
    if (typeof v === 'number') return String(v);
    let s = v == null ? '' : String(v);
    if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** The columns of a General audit export: every field an auditor matches on, timestamps in UTC. */
export const GENERAL_EXPORT_COLUMNS: readonly { header: string; value: (row: any) => unknown }[] = [
    { header: 'Id', value: (r) => r.id },
    { header: 'Timestamp (UTC)', value: (r) => (r.timestamp ? new Date(r.timestamp).toISOString() : '') },
    { header: 'Outcome', value: (r) => (r.success ? 'OK' : 'FAIL') },
    { header: 'Actor', value: (r) => r.actorUsername ?? '' },
    { header: 'Actor user id', value: (r) => r.actorUserId ?? '' },
    { header: 'Action', value: (r) => r.actionType ?? '' },
    { header: 'Target type', value: (r) => r.targetEntityType ?? '' },
    { header: 'Target id', value: (r) => r.targetEntityId ?? '' },
    { header: 'Source IP', value: (r) => r.sourceIp ?? '' },
    { header: 'Error', value: (r) => r.errorMessage ?? '' },
    { header: 'Space id', value: (r) => r.spaceId ?? '' },
    { header: 'Details', value: (r) => r.detailsJson ?? '' },
];

/** The CSV text of a General audit export, with a byte-order mark for spreadsheets. */
export function generalCsv(rows: readonly any[]): string {
    const lines = [GENERAL_EXPORT_COLUMNS.map((c) => csvCell(c.header)).join(',')];
    for (const r of rows) lines.push(GENERAL_EXPORT_COLUMNS.map((c) => csvCell(c.value(r))).join(','));
    return '﻿' + lines.join('\r\n');
}
