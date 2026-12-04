import { listFromValue } from '@shared/components/chipList';
import { CONSOLE_COMPOSITE_ALGORITHMS, compositeDescription, isCompositeMlDsa } from '@shared/compositeMlDsa';

/*
 * Pure helpers for the list-valued fields on the Settings page. No React here, so they are
 * covered by tests/modularca.web.tests.
 */

/**
 * Signature algorithm names the issuance policy compares against (case-insensitive, whole name).
 *
 * CertPolicyService matches Forbidden Algorithms against the CSR's signature algorithm as
 * CertificateUtil names it: `SHA256withRSA`, `SHA1withRSA` and so on. An algorithm it has no name
 * for is reported by OID, so MD5withRSA can only be matched as 1.2.840.113549.1.1.4. A Composite
 * ML-DSA key signs under its own name, which is also its key algorithm name; the six a CA is
 * offered are suggested, and any other composite name can be typed.
 */
export const POLICY_SIGNATURE_ALGORITHMS = [
    'SHA1withRSA', 'SHA1withDSA',
    'SHA256withRSA', 'SHA384withRSA', 'SHA512withRSA', 'SHA256withRSAandMGF1',
    'SHA256withECDSA', 'SHA384withECDSA', 'SHA512withECDSA',
    'Ed25519', 'Ed448', 'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87',
    ...CONSOLE_COMPOSITE_ALGORITHMS,
];

/** A suggestion as the list shows it: a composite name with what it is made of, any other name as it is. */
export const policyAlgorithmLabel = (value: string): string =>
    isCompositeMlDsa(value) ? `${value} (${compositeDescription(value)})` : value;

/**
 * The certificates a rule of the algorithm policy applies to, as the rule is written: nothing for
 * all of them, `CA` or `EndEntity` before a colon for one kind (AlgorithmRuleScopes on the server).
 */
export type PolicyRuleScope = '' | 'CA' | 'EndEntity';

/** The two scopes a rule can be limited to, as an editor offers them. */
export const POLICY_RULE_SCOPES: readonly { value: Exclude<PolicyRuleScope, ''>; label: string }[] = [
    { value: 'CA', label: 'CA certificates' },
    { value: 'EndEntity', label: 'End-entity certificates' },
];

/** What the empty choice of a scope selector says. */
export const POLICY_RULE_SCOPE_ALL = 'All certificates';

/**
 * Splits `[SCOPE:]ALGORITHM` as the server does (AlgorithmRuleScopes.TrySplit): the scope read
 * without regard to case. Null when the algorithm is blank, when what stands before the first
 * colon is not a scope, or when a second colon follows.
 */
export function splitScopedAlgorithm(text: string): { scope: PolicyRuleScope; algorithm: string } | null {
    const trimmed = text.trim();
    const colon = trimmed.indexOf(':');
    if (colon < 0) return trimmed ? { scope: '', algorithm: trimmed } : null;
    const word = trimmed.slice(0, colon).trim().toLowerCase();
    const scope = POLICY_RULE_SCOPES.find((s) => s.value.toLowerCase() === word)?.value;
    const algorithm = trimmed.slice(colon + 1).trim();
    return scope && algorithm && !algorithm.includes(':') ? { scope, algorithm } : null;
}

/** `[SCOPE:]ALGORITHM` as it is stored. */
export const scopedAlgorithm = (scope: PolicyRuleScope, algorithm: string): string => (scope ? `${scope}:${algorithm.trim()}` : algorithm.trim());

/**
 * One entry of Forbidden Algorithms, as ConfigInputRules.ForbiddenAlgorithmsError judges it: a
 * colon may only follow a scope. An entry with no colon is taken as it is.
 */
export const validateForbiddenAlgorithm = (entry: string): string | null =>
    entry.includes(':') && !splitScopedAlgorithm(entry) ? 'A colon may only follow a scope, as in CA:RSA or EndEntity:RSA.' : null;

/** Under Forbidden Algorithms. */
export const FORBIDDEN_ALGORITHMS_HINT =
    'A request whose signature algorithm or key has exactly one of these names is refused at issuance (case does not matter). Use the '
    + 'full name: a signature algorithm such as SHA1withRSA, a key algorithm such as RSA, or a key and size such as RSA-2048 or '
    + 'ECDSA-P-256; a fragment like SHA1 matches nothing. CA: or EndEntity: before a name limits it to CA certificates or to '
    + 'end-entity certificates. An algorithm the server has no name for is matched by its OID, e.g. 1.2.840.113549.1.1.4 for MD5withRSA.';

/**
 * Fragments the compliance scan looks for (case-insensitive, anywhere in the name) in an issued
 * certificate's signature algorithm as BouncyCastle names it, e.g. `SHA-1withRSA`, `MD5withRSA`.
 * The scan ignores hyphens on both sides, so `SHA1` and `SHA-1` both match.
 */
export const DEPRECATED_ALGORITHM_SUGGESTIONS = ['SHA1', 'MD5', 'MD2', 'SHA1withRSA', 'SHA1withECDSA', 'SHA1withDSA'];

/** The warning-day marks as chips, read from the property GET returns. */
export const warningDaysFromConfig = (section: unknown): string[] =>
    listFromValue((section as { warningDaysBeforeExpiry?: unknown } | null | undefined)?.warningDaysBeforeExpiry);

/** Mirrors CertExpiryNotificationUpdateRequest in AdminConfigController.cs. */
export interface CertExpiryNotificationBody {
    enabled: boolean;
    warningDays: number[];
    /** Sent empty: the schedule is edited on the job page, and the server ignores an empty one. */
    schedule: string;
}

/**
 * The PUT body for the expiry-notification card. GET returns the marks as
 * `warningDaysBeforeExpiry`, while PUT reads `WarningDays` as `List<int>`, so the chips are sent
 * as numbers under the PUT name.
 */
export const certExpiryNotificationBody = (section: { enabled?: boolean } | null | undefined, days: string[]): CertExpiryNotificationBody => ({
    enabled: !!section?.enabled,
    warningDays: days.map((d) => Number(d)),
    schedule: '',
});

/** JwtIpBindingMode on the server, in its order. */
export const JWT_IP_BINDING_MODES = ['Off', 'Exact', 'Subnet24'] as const;

/**
 * The JWT IP binding mode by name. The server sends the name and older builds sent the number;
 * anything else reads as Off, which is the server's default.
 */
export function jwtIpBindingMode(value: unknown): typeof JWT_IP_BINDING_MODES[number] {
    if (typeof value === 'number') return JWT_IP_BINDING_MODES[value] ?? 'Off';
    const name = String(value ?? '').toLowerCase();
    return JWT_IP_BINDING_MODES.find((mode) => mode.toLowerCase() === name) ?? 'Off';
}
