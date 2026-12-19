/**
 * What a batch of membership changes came to, in words: the counts for the toast, and one line
 * per change that did not apply with its reason. Both membership routes answer with per-item
 * results; this reads either. No React, so the web tests cover it.
 */

/** One item of a batch answer: a user (group side) or a group (user side). */
export interface MemberChangeResult {
    userId?: string;
    groupId?: string;
    username?: string | null;
    action?: string;
    status: string;
    error?: string | null;
}

/** A batch answer from either route. */
export interface MemberBatchAnswer {
    added?: number;
    removed?: number;
    ceremonies?: number;
    results?: MemberChangeResult[];
}

const REASONS: Readonly<Record<string, string>> = {
    already_member: 'already a member',
    not_found: 'not found, or not one you can see',
    denied: 'you may not change this group\'s members',
    last_user: 'the last user who can administer its scope',
    failed: 'the server could not apply it',
};

/** Why one change did not apply, or null for one that did (added, removed, or a ceremony). */
export function changeReason(r: MemberChangeResult): string | null {
    if (r.status === 'added' || r.status === 'removed' || r.status === 'ceremony') return null;
    return r.error || REASONS[r.status] || r.status;
}

/**
 * The toast and the lines under it. `nameOf` names the item a result is for (a user or a group).
 * The tone is info when a ceremony was opened, warning when something did not apply, success
 * otherwise.
 */
export function memberBatchSummary(answer: MemberBatchAnswer | null | undefined, nameOf: (r: MemberChangeResult) => string):
    { tone: 'success' | 'info' | 'warning'; text: string; lines: string[] } {
    const added = answer?.added ?? 0, removed = answer?.removed ?? 0, ceremonies = answer?.ceremonies ?? 0;
    const lines = (answer?.results ?? [])
        .map((r) => ({ r, why: changeReason(r) }))
        .filter((x) => x.why != null)
        .map((x) => `${nameOf(x.r)}: ${x.why}`);
    const parts = [
        added ? `${added} added` : '',
        removed ? `${removed} removed` : '',
        ceremonies ? `${ceremonies} ceremon${ceremonies === 1 ? 'y' : 'ies'} opened for approval` : '',
        lines.length ? `${lines.length} not changed` : '',
    ].filter(Boolean);
    const text = parts.join(' · ') || 'Nothing changed';
    const tone = lines.length > 0 ? 'warning' : ceremonies > 0 ? 'info' : 'success';
    return { tone, text, lines };
}

/** The most accounts, or groups, one membership request may change; the server refuses more. */
export const MEMBERSHIP_BATCH_LIMIT = 200;

/** Why a batch of `count` cannot be sent, or null. */
export function batchTooLarge(count: number): string | null {
    return count > MEMBERSHIP_BATCH_LIMIT ? `Choose at most ${MEMBERSHIP_BATCH_LIMIT} at a time; ${count} are chosen.` : null;
}
