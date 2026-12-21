/**
 * Validation for the controlled-user quorum inputs. Free of React so the web tests cover it.
 */

/** What a quorum value is checked against. */
export interface QuorumRules {
    /** Whether blank (inherit the parent's value) is allowed. */
    allowInherit: boolean;
    /** The ceiling: a CA may require fewer approvals than its parent scope, never more. */
    max?: number | null;
    /** Names the ceiling in the message, e.g. "the instance's quorum". */
    maxLabel?: string;
    /** The server's `limit`: how many accounts could approve such a change today. */
    limit?: number | null;
    /** The value stored now; a stored value above `limit` is kept until it changes. */
    stored?: number | null;
}

/** Under a quorum editor with a value above its limit; Save stays off until it is fixed. */
export const QUORUM_OVER_LIMIT = 'A highlighted quorum is higher than the number of accounts that could approve such a change today. '
    + 'Lower it, or add another administrator first, then save. Each row shows its limit.';

/** The field hint naming the server's limit. */
export function quorumLimitHint(limit: number): string {
    return `At most ${limit}: the accounts that could approve such a change today.`;
}

/** Why `value` cannot be saved, or `null` when it can. */
export function quorumProblem(value: string, rules: QuorumRules): string | null {
    const v = value.trim();
    if (v === '') return rules.allowInherit ? null : 'Enter a quorum.';
    if (!/^\d+$/.test(v)) return 'Enter a whole number.';
    const n = parseInt(v, 10);
    if (n < 1) return 'The quorum is at least 1 approver other than the initiator.';
    if (rules.max != null && n > rules.max) return `Can't exceed ${rules.maxLabel ?? 'the parent quorum'} (${rules.max}).`;
    if (rules.limit != null && n > rules.limit && n !== rules.stored) {
        return `At most ${rules.limit}: that is how many accounts could approve such a change today. Add another administrator first to raise it.`;
    }
    return null;
}
