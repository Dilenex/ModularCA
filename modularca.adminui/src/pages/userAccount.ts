import { lockedOut } from './userFilters';

/**
 * The words and choices of the Users pages: an account's name, second factor, password expiry,
 * the account actions shown for its state and what each confirms, the password rules, and a
 * temporary password for a new account. What the caller may do is the server's answer
 * (`actions` on the single-account read); this only words it. No React, so the web tests cover it.
 */

/** The fields of an account this module reads. */
export interface AccountRow {
    username?: string;
    firstName?: string | null;
    lastName?: string | null;
    displayName?: string | null;
    isActive?: boolean;
    isLocked?: boolean;
    lockoutEndUtc?: string | null;
    mfaEnrolledAt?: string | null;
    /** False when the server withheld the sign-in facts from this caller. */
    signInFactsShown?: boolean;
    passwordNeverExpires?: boolean;
    passwordExpiration?: string | null;
}

/** The account's full name: first and last, else the display name, else a dash. */
export function fullName(u: AccountRow): string {
    const parts = [u.firstName, u.lastName].map((p) => (p ?? '').trim()).filter(Boolean);
    return parts.length > 0 ? parts.join(' ') : (u.displayName?.trim() || '-');
}

/** A group member's full name, or a dash: never the username again, which has its own column. */
export function memberNameText(m: AccountRow): string {
    const name = fullName(m);
    return name === m.username ? '-' : name;
}

/** The Users list's Groups column: how many groups an account is in ("3 groups"), a dash for none; the quick view lists them. */
export const groupCountText = (n: number): string => (n === 0 ? '-' : `${n} group${n === 1 ? '' : 's'}`);

/** Whether the account has a second factor; a dash when the server withheld it. */
export const mfaText = (u: AccountRow): string => (u.signInFactsShown === false ? '-' : u.mfaEnrolledAt ? 'Enrolled' : 'Not enrolled');

/** When the password expires: "Never", "Expired", or the date as `dateText` writes it. */
export function passwordExpiryText(u: AccountRow, now: Date, dateText: (d: string) => string): string {
    if (u.passwordNeverExpires || !u.passwordExpiration) return 'Never';
    return new Date(u.passwordExpiration).getTime() <= now.getTime() ? 'Expired' : dateText(u.passwordExpiration);
}

/** The account actions. */
export type AccountActionKind = 'unlock' | 'enable' | 'disable' | 'resetPassword' | 'resetMfa' | 'delete';

/**
 * The actions an account's state calls for, in the order the page lists them: Unlock while it is
 * locked or locked out (never where the server withheld the sign-in facts), Enable or Disable by
 * whether it is active, then the resets, Delete last.
 */
export function actionsForState(u: AccountRow, now: Date): AccountActionKind[] {
    const out: AccountActionKind[] = [];
    if (u.signInFactsShown !== false && (u.isLocked || lockedOut(u, now))) out.push('unlock');
    out.push(u.isActive === false ? 'enable' : 'disable');
    out.push('resetPassword', 'resetMfa', 'delete');
    return out;
}

/** Each action's button label. */
export const ACTION_LABELS: Readonly<Record<AccountActionKind, string>> = {
    unlock: 'Unlock',
    enable: 'Enable',
    disable: 'Disable',
    resetPassword: 'Reset password',
    resetMfa: 'Reset MFA',
    delete: 'Delete account',
};

/** The sentence a privileged account's change confirms with: it is approved by someone else. */
export const CEREMONY_LINE = 'This account is privileged, so this opens a ceremony that another administrator must approve before it applies.';

/** What confirming an action does to `username`, in a sentence or two. */
export function actionConfirmText(kind: AccountActionKind, username: string): string {
    switch (kind) {
        case 'unlock': return `Unlock ${username}? They can sign in again, and the count of failed sign-ins starts afresh.`;
        case 'enable': return `Enable ${username}? They can sign in again.`;
        case 'disable': return `Disable ${username}? They cannot sign in, their sessions end and their live SSH certificates are revoked.`;
        case 'resetPassword': return `Reset the password of ${username}? A temporary password is shown once, their sessions end, and they must change it at next sign-in.`;
        case 'resetMfa': return `Remove the authenticator apps and security keys of ${username}? They enroll again at next sign-in. Client certificates stay.`;
        case 'delete': return `Delete ${username}? Their live SSH certificates are revoked. If requests or approvals name them, the account is kept under Deleted and its username cannot be reused.`;
    }
}

/** The stored password policy, the fields this module reads. */
export interface PasswordRules {
    minLength?: number;
    maxLength?: number;
    minUppercase?: number;
    minLowercase?: number;
    minDigits?: number;
    minSpecial?: number;
    requireUppercase?: boolean;
    requireLowercase?: boolean;
    requireDigit?: boolean;
    requireSymbol?: boolean;
    useBundledBlocklist?: boolean;
}

/** The password policy in a sentence: "At least 15 characters, with 1 digit. Common passwords are refused." */
export function passwordRulesText(p: PasswordRules | null | undefined): string {
    if (!p) return 'The password must meet the instance\'s password policy; a refusal names the rule it misses.';
    const needs: string[] = [];
    const count = (n: number | undefined, required: boolean | undefined, word: string) => {
        const k = Math.max(n ?? 0, required ? 1 : 0);
        if (k > 0) needs.push(`${k} ${word}${k === 1 ? '' : 's'}`);
    };
    count(p.minUppercase, p.requireUppercase, 'uppercase letter');
    count(p.minLowercase, p.requireLowercase, 'lowercase letter');
    count(p.minDigits, p.requireDigit, 'digit');
    count(p.minSpecial, p.requireSymbol, 'symbol');
    const length = `At least ${p.minLength ?? 8} characters${p.maxLength ? `, at most ${p.maxLength}` : ''}`;
    return `${length}${needs.length ? `, with ${needs.join(', ')}` : ''}.${p.useBundledBlocklist ? ' Common passwords are refused.' : ''}`;
}

const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!#$%*+-=?@^_';

/**
 * A temporary password for a new account that meets `rules`: at least 20 characters and the
 * policy's minimum, with at least two of each kind or the policy's count where it asks for more,
 * from an alphabet without look-alike characters. `random` returns a uniform integer below its
 * bound; the page passes `cryptoRandom`.
 */
export function generateTemporaryPassword(rules: PasswordRules | null | undefined, random: (bound: number) => number): string {
    const kinds: Array<[string, number]> = [
        [UPPER, Math.max(2, rules?.minUppercase ?? 0)],
        [LOWER, Math.max(2, rules?.minLowercase ?? 0)],
        [DIGITS, Math.max(2, rules?.minDigits ?? 0)],
        [SYMBOLS, Math.max(2, rules?.minSpecial ?? 0)],
    ];
    const required = kinds.reduce((n, [, k]) => n + k, 0);
    const n = Math.max(20, rules?.minLength ?? 0, required);
    const all = UPPER + LOWER + DIGITS + SYMBOLS;
    const chars: string[] = [];
    for (const [set, k] of kinds) for (let i = 0; i < k; i++) chars.push(set[random(set.length)]);
    while (chars.length < n) chars.push(all[random(all.length)]);
    for (let i = chars.length - 1; i > 0; i--) {
        const j = random(i + 1);
        [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
}

/** A uniform integer below `bound` from the browser's cryptographic generator. */
export function cryptoRandom(bound: number): number {
    const limit = Math.floor(0x100000000 / bound) * bound;
    const buf = new Uint32Array(1);
    for (;;) {
        crypto.getRandomValues(buf);
        if (buf[0] < limit) return buf[0] % bound;
    }
}

/** The editable fields of an account. */
export interface AccountEditForm {
    username: string;
    email: string;
    firstName: string;
    lastName: string;
    passwordNeverExpires: boolean;
    passwordSource: string;
}

/**
 * The update the account page sends: only the fields that changed, trimmed, so a save that
 * changes a name is not taken for an identity change, and nothing unchanged is written.
 */
export function accountEditBody(before: AccountEditForm, after: AccountEditForm): Partial<AccountEditForm> {
    const body: Partial<AccountEditForm> = {};
    for (const k of ['username', 'email', 'firstName', 'lastName'] as const) {
        const v = after[k].trim();
        if (v !== before[k].trim()) body[k] = v;
    }
    if (after.passwordNeverExpires !== before.passwordNeverExpires) body.passwordNeverExpires = after.passwordNeverExpires;
    if (after.passwordSource !== before.passwordSource) body.passwordSource = after.passwordSource;
    return body;
}
