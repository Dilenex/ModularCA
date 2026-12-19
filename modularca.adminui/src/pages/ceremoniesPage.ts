/**
 * The Ceremonies page: the names, statuses and next steps it shows, the query of one page of the
 * list, and what it says when key ceremonies are off for the scope in the top bar. No React and no
 * requests here, so the web tests cover it; Ceremonies.tsx draws from it.
 *
 * Where the facts come from. `GET /api/v1/admin/ceremonies` pages, filters and counts on the
 * server, over the ceremonies the caller may see, and says per row whether the caller may approve
 * or execute it and whether a pending one can still reach its quorum, and which kinds the caller
 * could ever see and approve (`viewer`). `GET
 * /api/v1/admin/ceremonies/requirement[/{spaceId}]` says whether key ceremonies are required in a
 * scope, and to a system administrator how many others could approve one and a change to an
 * instance-wide privileged account, and whether the caller is a system-super.
 */
import type { Notice } from '@shared/notifications/notice';
import { INSTANCE_CEREMONY_SETTINGS_PATH, spaceCeremonySettingsPath } from './ceremonyRefusal';

export type CeremonyStatus = 'Pending' | 'Approved' | 'Rejected' | 'Executed' | 'Expired' | 'Cancelled';

/** The three kinds of ceremony the list filters on, as the server names them. */
export type CeremonyFamily = 'CaCreation' | 'PolicyChange' | 'ControlledUserChange';

/** The list's views: what needs the caller's action, what is pending, or everything. */
export type CeremonyView = 'mine' | 'pending' | 'all';

/** One row of the list, as far as the page reads it. */
export interface CeremonyRow {
    id: string;
    operationType?: string | null;
    ceremonyType?: string | null;
    description?: string | null;
    status: CeremonyStatus | string;
    requiredApprovals?: number | null;
    currentApprovals?: number | null;
    initiatedByUserId?: string | null;
    initiatedByUsername?: string | null;
    createdAt?: string | null;
    expiresAt?: string | null;
    executedAt?: string | null;
    approvalsJson?: string | null;
    canApprove?: boolean;
    canExecute?: boolean;
    approvalRefusal?: string | null;
    quorumReachable?: boolean | null;
    approvalsStillNeeded?: number | null;
    eligibleApprovers?: number | null;
}

/** The counts the server gives with every page, over every ceremony the caller may see. */
export interface CeremonyCounts {
    needsMyAction: number;
    pending: number;
    all: number;
}

/**
 * The kinds of ceremony the caller could ever see and ever approve, from their own grants, as the
 * server decides them per ceremony: an operator approves no security-settings or privileged-account
 * change, and a grant of ca.approve on one CA approves that CA's ceremonies only.
 */
export interface CeremonyViewer {
    families: CeremonyFamily[];
    approves: CeremonyFamily[];
    /** The display names of the CAs whose ceremonies the caller approves through a grant on that CA alone. */
    cas: string[];
    /** How far the privileged-account changes the caller approves reach; null when they approve none. */
    reach: 'admin' | 'manager' | 'mixed' | null;
}

/** One page of the list; `viewer` is null from a server that does not say (every kind is offered then). */
export interface CeremoniesPage {
    items: CeremonyRow[];
    totalCount: number;
    counts: CeremonyCounts;
    viewer: CeremonyViewer | null;
}

/** The page sizes the table offers. */
export const CEREMONY_PAGE_SIZES = [25, 50, 100];

/** The family of a ceremony, read the way the server files it. */
export function ceremonyFamily(c: Pick<CeremonyRow, 'ceremonyType' | 'operationType'> | null | undefined): CeremonyFamily {
    const kinds = [c?.ceremonyType, c?.operationType];
    if (kinds.some((k) => k === 'SpacePolicyChange' || k === 'InstancePolicyChange')) return 'PolicyChange';
    if (kinds.some((k) => k === 'ControlledUserChange')) return 'ControlledUserChange';
    return 'CaCreation';
}

/** What each family is called on the page. */
export const FAMILY_LABELS: Record<CeremonyFamily, string> = {
    CaCreation: 'CA',
    PolicyChange: 'Security settings',
    ControlledUserChange: 'Privileged accounts',
};

/** The type filter's choices, in order. */
export const FAMILY_OPTIONS: { value: 'all' | CeremonyFamily; label: string }[] = [
    { value: 'all', label: 'All types' },
    { value: 'CaCreation', label: FAMILY_LABELS.CaCreation },
    { value: 'PolicyChange', label: FAMILY_LABELS.PolicyChange },
    { value: 'ControlledUserChange', label: FAMILY_LABELS.ControlledUserChange },
];

/** The type filter's choices for one viewer: All, then only the kinds they could ever see (every kind when the server does not say). */
export function familyOptions(viewer: CeremonyViewer | null): { value: 'all' | CeremonyFamily; label: string }[] {
    return viewer ? FAMILY_OPTIONS.filter((o) => o.value === 'all' || viewer.families.includes(o.value)) : FAMILY_OPTIONS;
}

/** The tone keys of the shared StatusBadge: blue waiting, amber needs attention, green done, red refused, gray closed. */
export type BadgeTone = 'pending' | 'held' | 'active' | 'revoked' | 'disabled';

/**
 * A ceremony status's badge. Pending waits for approvals (blue); Approved needs someone to
 * execute it before it expires (amber); Executed is done (green); Rejected was refused (red);
 * Expired and Canceled are closed with nothing done (gray).
 */
export function ceremonyStatusBadge(status: string): { tone: BadgeTone; label: string } {
    switch (status) {
        case 'Pending': return { tone: 'pending', label: 'Pending' };
        case 'Approved': return { tone: 'held', label: 'Approved' };
        case 'Executed': return { tone: 'active', label: 'Executed' };
        case 'Rejected': return { tone: 'revoked', label: 'Rejected' };
        case 'Cancelled':
        case 'Canceled': return { tone: 'disabled', label: 'Canceled' };
        case 'Expired': return { tone: 'disabled', label: 'Expired' };
        default: return { tone: 'disabled', label: status || 'Unknown' };
    }
}

/** Whether a ceremony can still change: pending or approved. Only then does its expiry matter. */
export const isOpenCeremony = (status: string): boolean => status === 'Pending' || status === 'Approved';

const OPERATION_NAMES: Record<string, string> = {
    CreateRootCA: 'Create a root CA',
    CreateIntermediateCA: 'Create an intermediate CA',
    RevokeCa: 'Revoke a CA',
    RenewCaCertificate: 'Renew a CA certificate',
    RekeyCa: 'Re-key a CA',
    RetireCaKey: 'Retire a CA key',
    CrossCertifyCa: 'Cross-certify two roots',
    CreateSshCa: 'Create an SSH CA',
    DeleteSshCa: 'Delete an SSH CA',
    SpacePolicyChange: "Change a space's security settings",
    InstancePolicyChange: "Change the instance's security settings",
};

const CONTROLLED_CHANGES: Record<string, string> = {
    GrantCapability: 'Promote: grant a capability',
    AssignRole: 'Promote: assign a role',
    AddGroupMember: 'Promote: add to a group',
    RevokeCapability: 'Demote: revoke a capability',
    UnassignRole: 'Demote: unassign a role',
    RemoveGroupMember: 'Demote: remove from a group',
    DeleteUser: 'Delete a privileged account',
    ResetPassword: "Reset a privileged account's password",
    ResetMfa: "Reset a privileged account's MFA",
    UpdateIdentity: 'Change a privileged account',
};

/** The words for a controlled-user change, by its change type; the type itself when unknown. */
export function controlledChangeLabel(changeType: string | null | undefined): string {
    return (changeType && CONTROLLED_CHANGES[changeType]) || changeType || 'Change a privileged account';
}

/**
 * A short name for what a ceremony does, for the drawer's title: never the description, which
 * can be long and can start with warnings. A controlled-user change is named by its change type
 * when the caller has its parameters.
 */
export function operationName(c: Pick<CeremonyRow, 'operationType' | 'ceremonyType'>, changeType?: string | null): string {
    if (ceremonyFamily(c) === 'ControlledUserChange') return controlledChangeLabel(changeType);
    const op = c.operationType || '';
    return OPERATION_NAMES[op] ?? (op ? op.replace(/([a-z])([A-Z])/g, '$1 $2') : 'Ceremony');
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * What a ceremony waits on, for its row: approvals, someone to execute it, or nothing. `warn`
 * marks a pending ceremony nobody can finish approving, which stays pending until it expires.
 * Null for a closed ceremony; its status says it all.
 */
export function waitingOn(c: CeremonyRow): { text: string; warn: boolean } | null {
    if (c.status === 'Pending') {
        if (c.quorumReachable === false) {
            const eligible = Math.max(0, c.eligibleApprovers ?? 0);
            return eligible === 0
                ? { text: 'Nobody can approve this', warn: true }
                : { text: `Too few can approve: ${plural(eligible, 'approver', 'approvers')} left`, warn: true };
        }
        const needed = Math.max(1, c.approvalsStillNeeded ?? ((c.requiredApprovals ?? 1) - (c.currentApprovals ?? 0)));
        return { text: c.canApprove ? 'Waiting for your approval' : `Waiting for ${needed} more ${needed === 1 ? 'approver' : 'approvers'}`, warn: false };
    }
    if (c.status === 'Approved')
        return { text: c.canExecute ? 'Approved: you can execute it' : 'Approved: waiting to be executed', warn: false };
    return null;
}

/**
 * Why Execute is a step of its own, for an approved ceremony's drawer: approval changes nothing,
 * and the ceremony expires if nobody executes it in time.
 */
export function executeStepText(c: CeremonyRow, formatDate: (iso: string | null) => string): string {
    const by = c.expiresAt ? ` by ${formatDate(c.expiresAt)}` : '';
    return `Approved, and nothing has changed yet. Executing is a separate step: its initiator or an approver runs it${by}, or the ceremony expires and a new one is needed.`;
}

/** The query of one page of the list. */
export function ceremoniesQuery(q: { page: number; pageSize: number; view: CeremonyView; family: 'all' | CeremonyFamily }): string {
    const params = new URLSearchParams({ page: String(Math.max(1, q.page)), pageSize: String(q.pageSize), view: q.view });
    if (q.family !== 'all') params.set('family', q.family);
    return params.toString();
}

const count = (v: unknown): number => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? Math.floor(v) : 0);

const FAMILIES: CeremonyFamily[] = ['CaCreation', 'PolicyChange', 'ControlledUserChange'];
const families = (v: unknown): CeremonyFamily[] => FAMILIES.filter((f) => Array.isArray(v) && v.includes(f));

/** The viewer's kinds as the list reports them, or null when it does not. */
export function readCeremonyViewer(raw: any): CeremonyViewer | null {
    const v = raw?.viewer;
    if (!v || !Array.isArray(v.families) || !Array.isArray(v.approves)) return null;
    return {
        families: families(v.families),
        approves: families(v.approves),
        cas: Array.isArray(v.cas) ? v.cas.filter((c: unknown): c is string => typeof c === 'string' && c.length > 0) : [],
        reach: v.reach === 'admin' || v.reach === 'manager' || v.reach === 'mixed' ? v.reach : null,
    };
}

/** Reads one page of the list; a bare array (a server before paging) is one page of everything. */
export function readCeremoniesPage(raw: any): CeremoniesPage {
    if (Array.isArray(raw)) {
        const items = raw as CeremonyRow[];
        return { items, totalCount: items.length, counts: { needsMyAction: 0, pending: items.filter((c) => c.status === 'Pending').length, all: items.length }, viewer: null };
    }
    const items: CeremonyRow[] = Array.isArray(raw?.items) ? raw.items : [];
    return {
        items,
        totalCount: typeof raw?.totalCount === 'number' ? raw.totalCount : items.length,
        counts: { needsMyAction: count(raw?.counts?.needsMyAction), pending: count(raw?.counts?.pending), all: count(raw?.counts?.all) },
        viewer: readCeremonyViewer(raw),
    };
}

/** What an empty table says, by view. */
export function emptyText(view: CeremonyView): string {
    if (view === 'mine') return 'Nothing needs your action right now.';
    if (view === 'pending') return 'No ceremony is pending.';
    return 'No ceremonies match.';
}

/** The scope a requirement is read for, from the top bar: a space, the space of a CA, or the instance. */
export function requirementSpaceId(scope: { kind: string; spaceId?: string | null }): string | null {
    return (scope.kind === 'space' || scope.kind === 'ca') ? scope.spaceId ?? null : null;
}

/** Where the requirement of a scope is read. */
export function requirementPath(spaceId: string | null): string {
    return spaceId ? `/api/v1/admin/ceremonies/requirement/${encodeURIComponent(spaceId)}` : '/api/v1/admin/ceremonies/requirement';
}

/** A scope's key-ceremony requirement, as the server reports it. */
export interface CeremonyRequirement {
    scope: 'instance' | 'space';
    spaceId: string | null;
    spaceName: string | null;
    requireKeyCeremony: boolean;
    requiredApprovals: number;
    /** Accounts other than the caller that could approve; null unless the caller is a system administrator. */
    eligibleApprovers: number | null;
    /** Whether the caller may change the requirement: a system administrator. */
    canChange: boolean;
    /** Whether the caller is system-super under the badge they wear; null unless a system administrator. */
    callerIsSuper?: boolean | null;
    /** Other accounts holding a system-admin or system-super tier: an upper bound on who could approve a change to a system administrator, not a decision for any one change; null unless a system administrator. */
    privilegedApprovers?: number | null;
    /** The approvals such a change needs (the instance's user quorum); null unless a system administrator. */
    privilegedRequiredApprovals?: number | null;
}

/** The notice about a scope's requirement, with the link to where it is set for one who may change it. */
export interface RequirementNotice {
    notice: Notice;
    link: { to: string; label: string } | null;
}

/**
 * The one sentence for the single-administrator case, when fewer other administrators than the
 * quorum hold a system-admin tier (an upper bound, `privilegedApprovers`). A system-super's
 * change always applies at once. Anyone else's needs an approver, other than them and the account
 * changed, who outranks or equals that account, so whether it is refused depends on who it is
 * about: the sentence says it may be, never that it is. Null when enough could approve, or when the
 * caller is not told (not a system administrator).
 */
export function privilegedAccountsSentence(req: CeremonyRequirement | null): string | null {
    if (!req || typeof req.privilegedApprovers !== 'number') return null;
    if (req.privilegedApprovers >= Math.max(1, req.privilegedRequiredApprovals ?? 1)) return null;
    return req.callerIsSuper
        ? 'Your privileged-account changes apply at once, with no ceremony: you are a system super-administrator.'
        : 'Your privileged-account changes need an approver, besides you and the account changed, who outranks or equals it, so they may be refused.';
}

/** What starts a ceremony by itself, for the notice above an empty list. */
const STARTS_BY_ITSELF = 'One starts when an action needs a second person: creating, revoking or deleting a CA, or changing security settings or a privileged account.';
/** The same, shorter, beside the single-administrator sentence. */
const STARTS_BY_ITSELF_SHORT = 'A CA change, a security-settings change or a privileged-account change starts one.';

/**
 * What a viewer could be asked to approve of one kind, as the notice names it: their CAs by name,
 * how far their account approvals reach. With `alone` (the only kind they approve), the CA
 * ceremonies are spelled out, so the notice stays within 20 to 40 words either way.
 */
function asked(family: CeremonyFamily, viewer: CeremonyViewer, alone = false): string {
    switch (family) {
        case 'CaCreation': {
            if (viewer.cas.length === 0)
                return alone ? 'key ceremonies for the CAs here, such as creating, renewing, re-keying or revoking one' : 'a CA change';
            const it = viewer.cas.length === 1 ? 'it' : 'them';
            return alone
                ? `key ceremonies for ${either(viewer.cas)}, such as renewing, re-keying or revoking ${it} or creating a CA under ${it}`
                : `key ceremonies for ${either(viewer.cas)}`;
        }
        case 'PolicyChange': return 'a security-settings change';
        case 'ControlledUserChange':
            return viewer.reach === 'manager' ? "a change to another account's manager or operator role where you are a manager"
                : viewer.reach === 'mixed' ? "a change to another account's role that your own covers"
                : "a change to another account's role, up to your own";
    }
}

const either = (parts: string[]): string => (parts.length < 2 ? parts.join('') : `${parts.slice(0, -1).join(', ')} or ${parts[parts.length - 1]}`);

/**
 * The notice for a viewer who may not change the requirement (not a system administrator), built
 * from what they could ever approve (`viewer.approves`) and, when they approve CA ceremonies,
 * whether key ceremonies are on in the scope (`req`, null when the viewer is not told):
 * - off: nothing about the scope's CAs needs their approval while they are off, and what still
 *   may (shown whatever the list holds, as the administrator's is);
 * - on, or a viewer who approves no CA ceremony: what they may be asked to approve, only while
 *   the list is empty.
 * No action: the settings are a system administrator's.
 */
export function viewerNotice(req: CeremonyRequirement | null, viewer: CeremonyViewer, listEmpty = false): RequirementNotice | null {
    const join = (...parts: (string | null)[]) => parts.filter(Boolean).join(' ');
    const approvesCa = viewer.approves.includes('CaCreation');
    const where = !req ? null : req.scope === 'instance' ? 'the instance' : `space ${req.spaceName || req.spaceId}`;
    if (approvesCa && req && !req.requireKeyCeremony) {
        const others = viewer.approves.filter((f) => f !== 'CaCreation').map((f) => asked(f, viewer));
        return {
            notice: {
                severity: 'info',
                title: `Key ceremonies are off for ${where}`,
                detail: join('No change to its CAs needs your approval while they are off.',
                    others.length > 0 ? `You may still be asked to approve ${either(others)}.` : 'A system administrator can change this.'),
            },
            link: null,
        };
    }
    if (!listEmpty) return null;
    if (viewer.approves.length === 0) {
        return {
            notice: {
                severity: 'info', title: 'Ceremonies start by themselves',
                detail: "You are not asked to approve any ceremony here. A CA's key ceremonies are approved by its operators when it belongs to a space, and account changes by an administrator or manager.",
            },
            link: null,
        };
    }
    const askedFor = `You may be asked to approve ${either(viewer.approves.map((f) => asked(f, viewer, viewer.approves.length === 1)))}.`;
    if (approvesCa && req?.requireKeyCeremony)
        return { notice: { severity: 'info', title: `Key ceremonies are on for ${where}`, detail: askedFor }, link: null };
    return {
        notice: { severity: 'info', title: 'Ceremonies start by themselves', detail: join(approvesCa ? null : 'You approve no CA ceremony.', askedFor) },
        link: null,
    };
}

/**
 * The one notice above the list, at most, with its action (the scope's key ceremony settings, for
 * one who may change them). A viewer who may not change the requirement, when the list says what
 * they could approve, gets {@link viewerNotice} instead. For the others:
 * - key ceremonies off for the scope in the top bar: cyan, what no longer starts a ceremony and
 *   what still does for the caller (nothing, for a system-super, whose own changes apply at once);
 * - on, but too few others could approve one: amber;
 * - otherwise cyan, what starts a ceremony, when the list is empty or the single-administrator
 *   sentence ({@link privilegedAccountsSentence}) applies.
 * The single-administrator sentence joins whichever is shown. Null when there is nothing to say.
 */
export function requirementNotice(req: CeremonyRequirement | null, listEmpty = false, viewer: CeremonyViewer | null = null): RequirementNotice | null {
    if (viewer && !req?.canChange) return viewerNotice(req, viewer, listEmpty);
    const single = privilegedAccountsSentence(req);
    const link = req?.canChange
        ? { to: req.scope === 'space' && req.spaceId ? spaceCeremonySettingsPath(req.spaceId) : INSTANCE_CEREMONY_SETTINGS_PATH, label: 'Key ceremony settings' }
        : null;
    const join = (...parts: (string | null)[]) => parts.filter(Boolean).join(' ');
    if (req) {
        const where = req.scope === 'instance' ? 'the instance' : `space ${req.spaceName || req.spaceId}`;
        const who = req.canChange ? null : 'A system administrator can change this.';
        if (!req.requireKeyCeremony) {
            const others = single ?? (req.callerIsSuper
                ? 'Your own changes to security settings and privileged accounts apply at once too: you are a system super-administrator.'
                : 'Changing security settings or a privileged account still starts one.');
            return {
                notice: {
                    severity: 'info',
                    title: `Key ceremonies are off for ${where}`,
                    detail: join('Creating, revoking or deleting one of its CAs starts no ceremony.', others, who),
                },
                link,
            };
        }
        const eligible = req.eligibleApprovers;
        const required = Math.max(1, req.requiredApprovals);
        if (typeof eligible === 'number' && eligible < required) {
            // The single-administrator sentence in short, so the notice stays within 40 words.
            const privileged = !single ? null : req.callerIsSuper
                ? 'Your own privileged-account changes apply at once.'
                : 'Your privileged-account changes may be refused too.';
            const detail = eligible === 0
                ? join(single
                    ? 'No other administrator can approve one, so a CA change there is refused.'
                    : 'No other administrator can approve one, so a CA change there is refused until a second administrator exists or the requirement is turned off.', privileged)
                : join(`One needs ${required} approvals and only ${eligible} other ${eligible === 1 ? 'administrator' : 'administrators'} can approve, so a CA change there is refused until more can.`, privileged);
            return {
                notice: { severity: 'warning', title: `Key ceremonies are on for ${where}, but cannot be approved`, detail },
                link,
            };
        }
    }
    if (!listEmpty && !single) return null;
    return {
        notice: { severity: 'info', title: 'Ceremonies start by themselves', detail: single ? join(STARTS_BY_ITSELF_SHORT, single) : STARTS_BY_ITSELF },
        link,
    };
}
