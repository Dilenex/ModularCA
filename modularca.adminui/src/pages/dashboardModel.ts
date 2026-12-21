/*
 * The Dashboard's own decisions, apart from "Needs attention" (dashboardAttention.ts): the
 * database line, which CAs and certificates its lists leave out, the counts shown as tiles, the
 * rows of Recent Activity, and the "Start here" row of a nearly empty instance. Where the cards
 * go is dashboardLayout.ts. No React here, so the web tests cover it.
 */
import type { LifecycleHealthItem } from './certLifecycle';
import { isSystemSigningCa } from './caKeys';
import { CERT_VIEW, GROUP_MANAGE, type Gate } from '../gates';
import { INSTANCE_CEREMONY_SETTINGS_PATH, spaceCeremonySettingsPath } from './ceremonyRefusal';

/**
 * The database line of the System Health strip, from the readiness answer's own database check
 * (`checks.database` of `/health/ready`). Null when there is no answer to read it from, such as
 * for a viewer `/health/ready` refuses: the line then is not shown, never assumed.
 */
export function databaseLine(readyBody: unknown): LifecycleHealthItem | null {
    const check = (readyBody as any)?.checks?.database;
    const status = typeof check?.status === 'string' ? check.status.toLowerCase() : null;
    if (!status) return null;
    if (status === 'healthy') return { key: 'database', label: 'Database', tone: 'ok', detail: 'Connected', to: '' };
    if (status === 'degraded') return { key: 'database', label: 'Database', tone: 'warn', detail: 'Answers slowly', to: '/health#health-checks' };
    return { key: 'database', label: 'Database', tone: 'crit', detail: 'Does not answer', to: '/health#health-checks' };
}

/** The CAs CA Overview lists: not the system signing CA, which signs the keystore and issues nothing. */
export function overviewCas<T extends { label?: string | null }>(cas: readonly T[]): T[] {
    return cas.filter((ca) => !isSystemSigningCa(ca));
}

/**
 * The certificates Recent Certificates lists: not a CA's own OCSP responder, timestamp or CMP
 * signer certificate, which the certificate list marks with `caServiceUse`.
 */
export function withoutServiceCertificates<T extends { caServiceUse?: unknown }>(certs: readonly T[]): T[] {
    return certs.filter((c) => !c.caServiceUse);
}

/**
 * The gate of the page each tile leads to, which a viewer must pass for the tile to show: the
 * certificate counts open Leaf Certificates' X.509 list (and Pending Requests the Certificate
 * Requests page), both `cert.view` in the scope; Groups opens Groups, `group.manage`.
 */
export const TILE_GATES = { certificates: CERT_VIEW, requests: CERT_VIEW, groups: GROUP_MANAGE } as const;

/**
 * The counts shown as tiles after Expiring, Expired and Pending Requests, each with the gate of
 * the page it links to; the page shows only those whose gate the viewer passes. Numbers that are
 * not a status are not colored.
 */
export function countsLine(c: { total?: number | null; active?: number | null; revoked?: number | null; groups?: number | null }): { key: string; label: string; value: number | null; to: string; gate: Gate }[] {
    return [
        { key: 'total', label: 'Certificates', value: c.total ?? null, to: '/certificates?status=all', gate: TILE_GATES.certificates },
        { key: 'active', label: 'Active', value: c.active ?? null, to: '/certificates?status=active', gate: TILE_GATES.certificates },
        { key: 'revoked', label: 'Revoked', value: c.revoked ?? null, to: '/certificates?status=revoked', gate: TILE_GATES.certificates },
        { key: 'groups', label: 'Groups', value: c.groups ?? null, to: '/groups', gate: TILE_GATES.groups },
    ];
}

/** An audit row as Recent Activity reads it. */
export interface ActivityRow {
    id?: string | number;
    actionType?: string | null;
    actorUserId?: string | null;
    actorUsername?: string | null;
    targetEntityType?: string | null;
    targetEntityId?: string | null;
    success?: boolean;
    timestamp?: string | null;
}

/** A row of Recent Activity: the newest of a run of rows with the same actor and action, and how many there were. */
export type CollapsedActivity<T extends ActivityRow> = T & { repeatCount: number };

/**
 * Whether two audit rows are the same event for Recent Activity: the same action by the same
 * actor (account and name), with the same result. The target is not compared: "Keystore loaded"
 * at a start is one row per keystore, each naming its own keystore, which is why runs of it were
 * never folded while the target counted. A failure is never folded into a success.
 */
const sameEvent = (a: ActivityRow, b: ActivityRow): boolean =>
    a.actionType === b.actionType && (a.actorUserId ?? null) === (b.actorUserId ?? null)
    && (a.actorUsername ?? null) === (b.actorUsername ?? null) && a.success === b.success;

/**
 * Recent Activity's rows, newest first as the audit log gives them, with each run of consecutive
 * rows by the same actor with the same action and result shown as its newest row and a count
 * ("Keystore loaded x3"), so the rows written at every start, or one person's run of the same
 * action, do not fill the card. Display only: the audit log keeps every row.
 */
export function collapseRepeatedRuns<T extends ActivityRow>(rows: readonly T[]): CollapsedActivity<T>[] {
    const out: CollapsedActivity<T>[] = [];
    for (const row of rows) {
        const last = out[out.length - 1];
        if (last && sameEvent(last, row)) last.repeatCount++;
        else out.push({ ...row, repeatCount: 1 });
    }
    return out;
}

/** The Dashboard's read of the instance's administrators (`/api/v1/admin/security-policy/administrators`), as far as it reads it. */
export interface AdministratorsState {
    systemSuperCount: number;
    selfApprovalAllowed: boolean;
    /** The instance's own key-ceremony switch. */
    keyCeremonyRequired: boolean;
    /** `selfApprovalOutgrown` or `ceremoniesOutgrown`. */
    outgrown: boolean;
    /** More than one system-super, and self-approval is allowed. */
    selfApprovalOutgrown?: boolean;
    /** More than one account can manage CAs (`caManagerCount`), and ceremonies are off in some scope. */
    ceremoniesOutgrown?: boolean;
    /**
     * Distinct live accounts that are system super-administrators or administrators, or hold
     * ca.manage reaching a scope whose switch is off (a space's administrator included).
     */
    caManagerCount?: number;
    /** The instance's switch is off. */
    instanceCeremoniesOff?: boolean;
    /** The spaces whose switch is off, with or without CAs, by name. */
    spacesWithCeremoniesOff?: { id: string; name: string; caCount?: number }[];
    /** Accounts holding a system-admin or system-super tier that can act: an upper bound on approvers. */
    privilegedAdministrators?: number;
    /** The approvals a change to an instance-wide privileged account needs. */
    userQuorum?: number;
    /** Two or more such accounts. */
    moreThanOneAdministrator?: boolean;
}

/** Where the outgrown notice sends the viewer: one link per setting that is still single-administrator. */
export interface OutgrownLink {
    key: string;
    label: string;
    to: string;
}

/** The amber outgrown notice: one sentence, and a link to each place to change. */
export interface OutgrownNotice {
    text: string;
    links: OutgrownLink[];
}

/** Where self-approval is turned off: the Security tab of Settings. */
export const SELF_APPROVAL_SETTINGS_PATH = '/settings?tab=Security';

/** Spaces Policy, where every space's switch is listed. */
export const SPACES_POLICY_PATH = '/spaces';

/** The most spaces the outgrown notice links one by one; the rest are one link to Spaces Policy. */
export const OUTGROWN_SPACE_LINKS = 5;

const OUTGROWN_OPENER = 'More than one person can now manage CAs on this instance, but it is still set up for one:';

/** What the notice says when the server reports outgrown but names nothing the console knows. */
export const OUTGROWN_GENERIC = 'More than one person can now manage CAs on this instance, but some of its settings are still '
    + 'those of a single administrator: review self-approval in Settings and key ceremonies on Spaces Policy.';

/** What the Dashboard says when the check could not be made. */
export const OUTGROWN_CHECK_FAILED = 'The Dashboard could not check whether this instance is still set up for a single '
    + 'administrator. Reload the page to try again.';

/**
 * Whether a successful read of the administrators endpoint can be used: its body says `outgrown`
 * as a boolean. Anything else (an empty body, a proxy's page) is a failed read, so it is never
 * taken for "nothing to warn about".
 */
export function administratorsReadUsable(body: unknown): body is AdministratorsState {
    return !!body && typeof body === 'object' && typeof (body as { outgrown?: unknown }).outgrown === 'boolean';
}

/**
 * Whether a failed read of the administrators endpoint should be said: anything but a 403, which
 * is the answer to a viewer who is not a system administrator and so has nothing to be told.
 */
export function administratorsReadFailed(err: unknown): boolean {
    return (err as { status?: unknown } | null)?.status !== 403;
}

/**
 * The amber notice for an instance where more than one person can manage CAs that is still set
 * up for one. It names what is off: self-approval (while there are several system-supers), and key
 * ceremonies for the instance, for one space by name in quotes, or for a number of spaces (while
 * more than one account can manage CAs in an off scope, a space's administrator included, so the
 * sentence never claims the second person administers the instance). It links to each place: Settings, the Instance card of
 * Spaces Policy, and each space's page, the first five spaces by name and the rest as one link to
 * Spaces Policy. Scopes are independent, so it stays while any scope has ceremonies off. When the
 * server says outgrown but names nothing the console knows, a generic sentence with links to
 * Settings and Spaces Policy. Null only when the server says it is not outgrown. An older server,
 * which reports only the instance's switch, is read as before.
 */
export function outgrownNotice(a: AdministratorsState | null): OutgrownNotice | null {
    if (!a?.outgrown) return null;
    const halves = typeof a.selfApprovalOutgrown === 'boolean' || typeof a.ceremoniesOutgrown === 'boolean';
    const selfApproval = halves ? a.selfApprovalOutgrown === true : a.selfApprovalAllowed === true;
    const ceremonies = halves ? a.ceremoniesOutgrown === true : true;
    const instanceOff = ceremonies && (typeof a.instanceCeremoniesOff === 'boolean' ? a.instanceCeremoniesOff : a.keyCeremonyRequired === false);
    const spaces = ceremonies && Array.isArray(a.spacesWithCeremoniesOff)
        ? a.spacesWithCeremoniesOff.filter((s) => s && typeof s.id === 'string' && s.id)
        : [];
    const spaceName = (s: { id: string; name: string }) => `“${s.name || s.id}”`;

    const scopes: string[] = [];
    if (instanceOff) scopes.push('the instance');
    if (spaces.length === 1) scopes.push(`space ${spaceName(spaces[0])}`);
    else if (spaces.length > 1) scopes.push(`${spaces.length} spaces`);
    const parts: string[] = [];
    if (selfApproval) parts.push('system super-administrators may approve their own certificate requests');
    if (scopes.length > 0) parts.push(`key ceremonies are off for ${scopes.join(' and ')}`);
    if (parts.length === 0)
        return {
            text: OUTGROWN_GENERIC,
            links: [
                { key: 'self-approval', label: 'Self-approval in Settings', to: SELF_APPROVAL_SETTINGS_PATH },
                { key: 'spaces-policy', label: 'Key ceremonies on Spaces Policy', to: SPACES_POLICY_PATH },
            ],
        };

    const links: OutgrownLink[] = [];
    if (selfApproval) links.push({ key: 'self-approval', label: 'Self-approval in Settings', to: SELF_APPROVAL_SETTINGS_PATH });
    if (instanceOff) links.push({ key: 'instance', label: 'Instance key ceremonies on Spaces Policy', to: INSTANCE_CEREMONY_SETTINGS_PATH });
    for (const s of spaces.slice(0, OUTGROWN_SPACE_LINKS))
        links.push({ key: `space:${s.id}`, label: `Space ${spaceName(s)}`, to: spaceCeremonySettingsPath(s.id) });
    const more = spaces.length - OUTGROWN_SPACE_LINKS;
    if (more > 0)
        links.push({ key: 'more-spaces', label: `and ${more} more on Spaces Policy`, to: SPACES_POLICY_PATH });
    return { text: `${OUTGROWN_OPENER} ${parts.join(', and ')}.`, links };
}

/**
 * The cyan notice for an instance that has left the single-administrator state: two or more
 * accounts hold an administrator tier. It claims no outcome for a given change, which depends on
 * who the change is about: a non-super's change needs another eligible administrator's approval
 * and is refused when there is none besides the account being changed. Null otherwise, or when
 * the read did not say.
 */
export function multipleAdministratorsNotice(a: AdministratorsState | null): { title: string; detail: string } | null {
    if (!a?.moreThanOneAdministrator) return null;
    return {
        title: 'More than one administrator',
        detail: 'A privileged-account change by an administrator who is not a system super-administrator needs another eligible administrator\'s approval, and is refused when no eligible approver other than the account being changed exists.',
    };
}

/** The account preference (`/api/v1/me/preferences`) that keeps the dismissal of the more-than-one-administrator notice. */
export const MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY = 'notice:more-than-one-administrator';

/** What a dismissal of that notice records: the administrator count it was dismissed at, and when. */
export interface MultipleAdministratorsDismissal {
    count: number;
    at: string;
}

/** The record to store when the notice is dismissed at `count` administrators. */
export function multipleAdministratorsDismissal(count: number, now: Date): MultipleAdministratorsDismissal {
    return { count, at: now.toISOString() };
}

/** A stored dismissal, or null when there is none or it cannot be read. */
export function readMultipleAdministratorsDismissal(preferences: Record<string, unknown> | null | undefined): MultipleAdministratorsDismissal | null {
    const value = preferences?.[MULTIPLE_ADMINISTRATORS_DISMISSAL_KEY] as Partial<MultipleAdministratorsDismissal> | null | undefined;
    return value && typeof value.count === 'number' ? { count: value.count, at: typeof value.at === 'string' ? value.at : '' } : null;
}

/**
 * Whether the more-than-one-administrator notice shows: there are two or more administrators,
 * and the account has not dismissed it at this same count. A dismissal at another count (an
 * administrator added or removed since, leaving two or more) shows it once more; one
 * administrator never shows it. `undefined` while the account's preferences are being read, so
 * a dismissed notice never flashes.
 */
export function showMultipleAdministratorsNotice(a: AdministratorsState | null, dismissal: MultipleAdministratorsDismissal | null | undefined): boolean {
    const count = a?.privilegedAdministrators;
    if (!a?.moreThanOneAdministrator || typeof count !== 'number' || count < 2 || dismissal === undefined) return false;
    return dismissal === null || dismissal.count !== count;
}

/** What the caller may do, for the "Start here" row. */
export interface StartHereRights {
    createCa: boolean;
    requestCertificate: boolean;
    manageProtocols: boolean;
    manageUsers: boolean;
}

export interface StartHereItem {
    key: string;
    label: string;
    to: string;
}

/**
 * The "Start here" row, shown only while the scope is nearly empty: it has no CA other than the
 * system signing CA, or no certificate has been issued in it yet. Each step is offered only to
 * whoever may take it, and requesting a certificate or turning on a protocol only once there is a
 * CA. Empty when the scope is not nearly empty, while either fact is still loading, or when the
 * caller may take none of the steps.
 */
export function startHere(facts: { cas: number | null; certificates: number | null }, may: StartHereRights): StartHereItem[] {
    if (facts.cas === null || facts.certificates === null) return [];
    if (facts.cas > 0 && facts.certificates > 0) return [];
    const items: StartHereItem[] = [];
    if (facts.cas === 0 && may.createCa) items.push({ key: 'ca', label: 'Create a CA', to: '/authorities/manage' });
    if (facts.cas > 0 && may.requestCertificate) items.push({ key: 'request', label: 'Request a certificate', to: '/certificates/request' });
    if (facts.cas > 0 && may.manageProtocols) items.push({ key: 'protocols', label: 'Set up enrollment protocols', to: '/authorities/protocols' });
    if (may.manageUsers) items.push({ key: 'users', label: 'Add administrators', to: '/users' });
    return items;
}

/**
 * The amber sign-in warning about enrollment tokens made before 0.5.0 without a CA: they no
 * longer work and are refused as expired tokens are. Shown to whoever may manage enrollment
 * tokens while any of them would otherwise still work (`count` from
 * `GET /api/v1/admin/enrollment-tokens/ended-without-ca`); it goes away once they are revoked,
 * expire or are used up. Null for no count or none.
 */
export function caLessTokensWarning(count: unknown): string | null {
    if (typeof count !== 'number' || !Number.isFinite(count) || count < 1) return null;
    const n = Math.floor(count);
    return `${n} enrollment ${n === 1 ? 'token was' : 'tokens were'} made before 0.5.0 without a CA and no longer ${n === 1 ? 'works' : 'work'}: `
        + `${n === 1 ? 'it is' : 'they are'} refused as expired. Revoke ${n === 1 ? 'it' : 'them'} and give holders new tokens that name a CA.`;
}
