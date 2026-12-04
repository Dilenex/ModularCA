/**
 * Algorithm Sunset Rules (Settings › Certificate Policy) as rows of an algorithm, the certificates
 * it applies to and a date. Pure, so tests/modularca.web.tests covers it.
 *
 * Stored as `[SCOPE:]ALG:YYYY-MM-DD` strings; SCOPE is `CA` or `EndEntity`, and a rule with none
 * applies to every certificate, as every rule did before scopes existed. The server splits each at its last colon and compares
 * ALG, ignoring case, with the request's key algorithm and size joined by a hyphen (`RSA-2048`,
 * `ECDSA-P-256`), its key algorithm alone (`RSA`, `Ed25519`, `ML-DSA-65`, a Composite ML-DSA name
 * such as the ones the CA form offers), or its signature algorithm (`SHA1withRSA`). From the date on, issuance is refused; in the 90 days before, it
 * warns. The save-time check is ConfigInputRules.AlgorithmSunsetRuleError; shared cases:
 * tests/modularca.web.tests/src/adminui/sunset-rule-cases.json.
 */
import type { RowTableColumn, TableRow } from '@shared/components/rowTable';
import { filledRows } from '@shared/components/rowTable';
import { isCompositeMlDsa } from '@shared/compositeMlDsa';
import {
    POLICY_RULE_SCOPES, POLICY_RULE_SCOPE_ALL, POLICY_SIGNATURE_ALGORITHMS, type PolicyRuleScope,
    policyAlgorithmLabel, scopedAlgorithm, splitScopedAlgorithm,
} from './settingsLists';

export interface SunsetRow extends TableRow {
    algorithm: string;
    /** '' for every certificate, `CA` or `EndEntity`. */
    scope: string;
    date: string;
}

/** A row's scope as the server reads it: anything that is not one of the two scopes is all certificates. */
const scopeOf = (row: Pick<SunsetRow, 'scope'>): PolicyRuleScope =>
    POLICY_RULE_SCOPES.find((s) => s.value === row.scope)?.value ?? '';

/** Key algorithm and size pairs, then key algorithms, then signature algorithms, as the server names them. */
export const SUNSET_ALGORITHM_SUGGESTIONS: readonly string[] = [
    'RSA-1024', 'RSA-2048', 'RSA-3072', 'RSA-4096', 'ECDSA-P-256', 'ECDSA-P-384', 'ECDSA-P-521',
    'RSA', 'ECDSA', 'DSA', 'Ed25519', 'Ed448',
    ...POLICY_SIGNATURE_ALGORITHMS.filter((a) => !['Ed25519', 'Ed448'].includes(a)),
];

const KNOWN = new Set(SUNSET_ALGORITHM_SUGGESTIONS.map((s) => s.toLowerCase()));

/** The algorithm part: one word, no spaces or colons. */
export const validateSunsetAlgorithm = (raw: string): string | null => {
    const v = raw.trim();
    if (!v) return 'Enter an algorithm such as RSA-2048.';
    if (/[\s:\u0000-\u001f\u007f]/.test(v)) return 'One word with no spaces or colons, such as RSA-2048, ECDSA-P-256 or SHA1withRSA.';
    return null;
};

/** An algorithm spelling the server never produces matches nothing; a warning, since an unlisted OID or curve may be meant. */
export const sunsetAlgorithmWarning = (raw: string): string | null => {
    const v = raw.trim();
    if (!v || KNOWN.has(v.toLowerCase()) || /^RSA-\d+$/i.test(v) || /^\d+(\.\d+)+$/.test(v) || /^(ML-DSA|SLH-DSA)-/i.test(v)) return null;
    // A Composite ML-DSA key is named whole, and its signature carries the same name: any of RFC 10073's algorithms is one the server compares with.
    if (isCompositeMlDsa(v) && !/^id-/i.test(v)) return null;
    return `"${v}" is not a name the server compares with; it matches only a key algorithm, an algorithm-size pair such as RSA-2048, or a signature algorithm such as SHA256withRSA.`;
};

/** The date part: YYYY-MM-DD and a real calendar date. */
export const validateSunsetDate = (raw: string): string | null => {
    const v = raw.trim();
    if (!v) return 'Enter the sunset date.';
    const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
    if (!m) return `"${v}" is not a date written YYYY-MM-DD.`;
    const [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
    const date = new Date(0);
    date.setUTCFullYear(y, mo - 1, d);
    if (y < 1 || date.getUTCFullYear() !== y || date.getUTCMonth() !== mo - 1 || date.getUTCDate() !== d) return `"${v}" is not a real date.`;
    return null;
};

/** One whole stored rule, as ConfigInputRules.AlgorithmSunsetRuleError judges it. */
export const sunsetRuleError = (rule: string): string | null => {
    if (!rule.trim()) return 'An algorithm sunset rule is empty.';
    const colon = rule.lastIndexOf(':');
    if (colon <= 0 || colon >= rule.length - 1) return `Sunset rule "${rule}" must be ALGORITHM:YYYY-MM-DD, e.g. RSA-2048:2030-01-01.`;
    const head = rule.slice(0, colon);
    return validateSunsetAlgorithm(splitScopedAlgorithm(head)?.algorithm ?? head) ?? validateSunsetDate(rule.slice(colon + 1));
};

/**
 * Rows from the stored rules, split at the last colon as the server splits them, and what stands
 * before it into a scope and an algorithm. A head that is not `[SCOPE:]ALG` stays whole in the
 * algorithm cell, where its colon is marked.
 */
export const sunsetRowsFromList = (list: readonly string[]): SunsetRow[] =>
    list.filter((r) => r.trim()).map((rule) => {
        const colon = rule.lastIndexOf(':');
        const head = (colon < 0 ? rule : rule.slice(0, colon)).trim();
        // A rule with no date and a scope ("CA:RSA") reads as the algorithm "CA" missing its date, as it always would have.
        const scoped = colon < 0 ? null : splitScopedAlgorithm(head);
        return { algorithm: scoped?.algorithm ?? head, scope: scoped?.scope ?? '', date: colon < 0 ? '' : rule.slice(colon + 1).trim() };
    });

export const SUNSET_COLUMNS: readonly RowTableColumn<SunsetRow>[] = [
    {
        key: 'algorithm', label: 'Algorithm', kind: 'text', required: true, mono: true, placeholder: 'RSA-2048',
        suggestions: SUNSET_ALGORITHM_SUGGESTIONS.map((value) => ({ value, label: policyAlgorithmLabel(value) })),
        validate: (v) => validateSunsetAlgorithm(v), warn: (v) => sunsetAlgorithmWarning(v),
    },
    { key: 'scope', label: 'Applies to', kind: 'select', width: '13rem', placeholder: POLICY_RULE_SCOPE_ALL, options: POLICY_RULE_SCOPES },
    { key: 'date', label: 'Sunset date', kind: 'date', required: true, width: '11rem', validate: (v) => validateSunsetDate(v) },
];

/** The rules to store: `[SCOPE:]ALG:YYYY-MM-DD` per filled row. */
export const sunsetRowsToList = (rows: readonly SunsetRow[]): string[] =>
    filledRows(rows, SUNSET_COLUMNS).map((r) => `${scopedAlgorithm(scopeOf(r), r.algorithm)}:${r.date.trim()}`);
