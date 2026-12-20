/*
 * What one Save on the Settings page writes, for the cards that share one row or one section.
 * The security policy (PUT /api/v1/admin/security-policy) is one row edited by several cards; the
 * endpoint applies only the fields a request carries, so each card sends its own fields and no
 * other. After a save, the card's fields take the stored values and every other card keeps its
 * unsaved edits. No JSX here, so tests/modularca.web.tests covers it.
 */

type Row = Record<string, unknown>;

/** The security-policy fields each card of the Settings page edits and saves. A field is on one card only. */
export const SECURITY_POLICY_CARDS = {
    /** Security tab, Login Protection: Account Lockout. */
    lockout: ['maxFailedLoginAttempts', 'lockoutMinutes', 'loginResponseDelayMs'],
    /** Security tab, Login Banner. */
    loginBanner: ['loginBannerTitle', 'loginBanner'],
    /** Security tab, mTLS: Revocation Check. */
    revocationCheck: ['requireMtlsOcspCheck'],
    /** Security tab, Sessions: Session Limits. */
    sessionLimits: ['sessionIdleTimeoutMinutes', 'maxConcurrentSessions', 'maxSessionLifetimeHours'],
    /** Security tab, Step-up and MFA. */
    stepUp: [
        'stepUpTokenTtlSeconds', 'mfaSessionTtlSeconds', 'webAuthnChallengeTtlSeconds', 'requireWebAuthnUserVerification',
        'stepUpFailureThreshold', 'stepUpFailureWindowSeconds',
    ],
    /** Security tab, Self-approval. */
    selfApproval: ['allowSystemSuperSelfApproval'],
    /** Certificates tab, OCSP responder. */
    ocspResponder: [
        'allowCaDirectSigning', 'requireNoCheckExtension', 'requireSignedRequests', 'defaultGoodResponseTtlMinutes',
        'defaultRevokedResponseTtlMinutes', 'maxSingleRequestsPerRequest',
    ],
} as const satisfies Record<string, readonly string[]>;

/** A card of the Settings page that saves part of the security policy. */
export type SecurityPolicyCard = keyof typeof SECURITY_POLICY_CARDS;

/** The cards, in page order. */
export const SECURITY_POLICY_CARD_NAMES = Object.keys(SECURITY_POLICY_CARDS) as SecurityPolicyCard[];

/** The card that edits a security-policy field, or null when no card does. */
export function securityPolicyCardOf(field: string): SecurityPolicyCard | null {
    return SECURITY_POLICY_CARD_NAMES.find((card) => (SECURITY_POLICY_CARDS[card] as readonly string[]).includes(field)) ?? null;
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * The stored idle timeout a save puts into force in this browser at once (the client's
 * `applyIdleTimeout`), or undefined when the save was not of Session Limits. `stored` is the row
 * the server answered with, so the value is what it stored, not what was typed.
 */
export function idleTimeoutToApply(card: SecurityPolicyCard, stored: Row | null | undefined): unknown {
    return card === 'sessionLimits' ? stored?.sessionIdleTimeoutMinutes : undefined;
}

/** The body of a card's Save: that card's fields as they stand, and nothing else. */
export function securityPolicyBody(card: SecurityPolicyCard, policy: Row): Row {
    const body: Row = {};
    for (const field of SECURITY_POLICY_CARDS[card]) {
        if (policy[field] !== undefined) body[field] = policy[field];
    }
    return body;
}

/** Whether a card has unsaved edits: one of its fields differs from the stored row. False until both are known. */
export function securityPolicyCardDirty(card: SecurityPolicyCard, policy: Row | null | undefined, stored: Row | null | undefined): boolean {
    if (!policy || !stored) return false;
    return SECURITY_POLICY_CARDS[card].some((field) => !same(policy[field], stored[field]));
}

/**
 * Whether a save asks for the disable-ceremony-requirement step-up rather than the usual one: a
 * system super-administrator sending `requireKeyCeremony: false` while the stored row requires
 * ceremonies (KC-07). Only a body that carries the field can.
 */
export function disablesCeremonyRequirement(body: Row, stored: Row | null | undefined, isSuper: boolean): boolean {
    return isSuper && body.requireKeyCeremony === false && stored?.requireKeyCeremony !== false;
}

/**
 * The form after the server answered: `fresh` is what is stored now and `base` what was stored
 * before. Fields in `taken` (a card just saved, or `'all'`) take the stored value, and so does
 * every field nobody edited. A field edited and not yet saved keeps the edit.
 */
export function rebaseFields(local: Row | null | undefined, base: Row | null | undefined, fresh: Row, taken: readonly string[] | 'all'): Row {
    if (!local || taken === 'all') return fresh;
    const result: Row = {};
    for (const key of new Set([...Object.keys(fresh), ...Object.keys(local)])) {
        const keep = !taken.includes(key) && !same(local[key], base?.[key]);
        const value = keep ? local[key] : fresh[key];
        if (value !== undefined) result[key] = value;
    }
    return result;
}

/* --- Protocol rate limits --- */

/** One row of `GET /api/v1/admin/rate-limit-policy`, as the card edits it. */
export interface RateLimitRow {
    protocol: string;
    maxRequests: unknown;
    windowMinutes: unknown;
}

/**
 * The body of the Rate Limiting card's Save: only the protocols whose values differ from the
 * stored ones. The endpoint leaves a protocol the body does not name as it is.
 */
export function changedRateLimits(rows: readonly RateLimitRow[], stored: readonly RateLimitRow[] | null | undefined): Record<string, { maxRequests: unknown; windowMinutes: unknown }> {
    const before = new Map((stored ?? []).map((r) => [r.protocol, r]));
    const body: Record<string, { maxRequests: unknown; windowMinutes: unknown }> = {};
    for (const row of rows) {
        const old = before.get(row.protocol);
        if (old && same(old.maxRequests, row.maxRequests) && same(old.windowMinutes, row.windowMinutes)) continue;
        body[row.protocol] = { maxRequests: row.maxRequests, windowMinutes: row.windowMinutes };
    }
    return body;
}

/* --- Config sections (PUT /api/v1/admin/config/...) --- */

/** Which part of `GET /api/v1/admin/config` a section Save wrote: one section, all of it or some of its fields. */
export interface ConfigSaveScope {
    section: string;
    fields: readonly string[] | 'all';
}

/** The section of `GET /api/v1/admin/config` each config endpoint the Settings page saves to writes. */
export const CONFIG_ENDPOINT_SECTIONS: Record<string, string> = {
    https: 'https',
    http: 'http',
    metrics: 'metrics',
    security: 'security',
    'ldap-auth': 'ldapAuth',
    mtls: 'mtls',
    tokens: 'tokens',
    'certificate-policy': 'certPolicy',
    'default-key-family': 'certPolicy',
    'auto-renewal': 'autoRenewal',
    'cert-expiry-notifications': 'certExpiryNotification',
    'ca-lifecycle': 'caLifecycle',
    'compliance-scan': 'complianceScan',
    tsa: 'tsa',
    'cert-manager': 'certManager',
    'integration-api': 'integrationApi',
    'policy-sync': 'policySync',
    logging: 'logging',
    syslog: 'logging',
    'network-audit': 'networkAudit',
};

/** The endpoints that write only the fields a body carries; a card sends its own fields and no other. */
export const PARTIAL_CONFIG_ENDPOINTS: readonly string[] = ['security', 'http', 'https', 'logging'];

/**
 * The fields of a config section each card of the Settings page edits and sends, where two cards
 * share one section or a section holds more than the card shows.
 */
export const CONFIG_CARD_FIELDS = {
    /** General tab, HTTP. */
    http: ['port', 'publicPort', 'corsOrigins', 'enableCors', 'swaggerEnabled'],
    /** Security tab, Reverse Proxy: the trusted proxies, in the http section. */
    trustedProxies: ['trustedProxyCidrs'],
    /** General tab, Public Domain, in the https section; the rest of it is read-only here. */
    publicDomain: ['publicDomain', 'publicPort'],
    /** Logging tab, Application log; the syslog, Event Log and network parts of the section are not its own. */
    appLog: ['minLevel', 'consoleFormat', 'filePath', 'retentionDays', 'maxFileSizeMb'],
} as const satisfies Record<string, readonly string[]>;

/** A card that sends part of a config section. */
export type ConfigCard = keyof typeof CONFIG_CARD_FIELDS;

/** The body of a card's Save: that card's fields of `section` as they stand, and nothing else. */
export function configCardBody(card: ConfigCard, section: Row | null | undefined): Row {
    const body: Row = {};
    for (const field of CONFIG_CARD_FIELDS[card]) {
        if (section?.[field] !== undefined) body[field] = section[field];
    }
    return body;
}

/**
 * What a Save to `PUT /api/v1/admin/config/{endpoint}` with `body` wrote. Most endpoints write
 * their whole section. `security`, `http`, `https` and `logging` write only the fields sent;
 * `syslog` writes the syslog part of the logging section; the certificate policy and the default
 * key family share a section and each writes its own part. Null for an endpoint not listed.
 */
export function configSaveScope(endpoint: string, body: Row | null | undefined): ConfigSaveScope | null {
    const section = CONFIG_ENDPOINT_SECTIONS[endpoint];
    if (!section) return null;
    if (PARTIAL_CONFIG_ENDPOINTS.includes(endpoint)) return { section, fields: Object.keys(body ?? {}) };
    if (endpoint === 'syslog') return { section, fields: ['syslog'] };
    if (endpoint === 'default-key-family') return { section, fields: ['defaultKeyFamily'] };
    if (endpoint === 'certificate-policy') return { section, fields: Object.keys(body ?? {}).filter((f) => f !== 'defaultKeyFamily') };
    return { section, fields: 'all' };
}

const isRow = (v: unknown): v is Row => typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * The config form after a section Save and a reload: what the Save wrote takes the stored value,
 * and the unsaved edits in every other card stay. With no scope the stored config replaces the form.
 */
export function rebaseConfig(local: Row | null | undefined, base: Row | null | undefined, fresh: Row, scope: ConfigSaveScope | null): Row {
    if (!local || !base || !scope) return fresh;
    const result: Row = {};
    for (const key of new Set([...Object.keys(fresh), ...Object.keys(local)])) {
        const mine = local[key];
        const stored = fresh[key];
        let value: unknown;
        if (isRow(stored) && isRow(mine)) {
            value = rebaseFields(mine, isRow(base[key]) ? base[key] as Row : null, stored, key === scope.section ? scope.fields : []);
        } else {
            value = same(mine, base[key]) ? stored : mine;
        }
        if (value !== undefined) result[key] = value;
    }
    return result;
}
