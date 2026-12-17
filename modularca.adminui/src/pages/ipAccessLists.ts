/**
 * Words and pure decisions of the IP Access Lists page (route /whitelists; the API keeps the
 * whitelist name). Tested in tests/modularca.web.tests.
 */

export type AccessScope = 'System' | 'Setup' | 'Auth' | 'Api' | 'ShortUrl' | 'Ca' | 'Protocol' | 'Admin' | 'Public';

export const PAGE_TITLE = 'IP Access Lists';

/** The problem code of a change the server refuses because it would lock the caller out. */
export const SELF_LOCKOUT_CODE = 'IP_ACCESS_SELF_LOCKOUT';

/** How the matcher chooses among rules, in one sentence under the title. */
export const PRECEDENCE_LINE = 'The most specific enabled rule for a request decides alone; a request no enabled rule covers, the Default rule included, is let in.';

/** The full order, most specific first, read from WhitelistService.BuildLookupChain and DerivePathBucket. */
export const PRECEDENCE_STEPS: readonly string[] = [
    'This protocol on this CA.',
    'Any protocol on this CA.',
    'This protocol on every CA.',
    'The area of the path.',
    'The Default rule (Everything else), for every path.',
];

/** The badge on a rule setup created (isSystemDefault): it can be edited and disabled, not deleted. */
export const BUILT_IN_BADGE = 'Built-in';

/** The name setup gives the rule for every path no other rule covers (scope System). */
export const DEFAULT_RULE_NAME = 'Default';

/** Display order of the scopes, and what each covers. */
export const SCOPE_ORDER: AccessScope[] = ['System', 'Setup', 'Admin', 'Auth', 'Public', 'Api', 'ShortUrl', 'Ca', 'Protocol'];

const SCOPE_LABEL: Record<AccessScope, string> = {
    System: 'Everything else',
    Setup: 'Setup wizard',
    Admin: 'Admin console and API',
    Auth: 'Sign-in',
    Public: 'Public portal',
    Api: 'Protocol and integration API',
    ShortUrl: 'Short protocol URLs',
    Ca: 'Every protocol of one CA',
    Protocol: 'One protocol',
};

/** The scope's name as the console shows it. An unknown scope is shown as sent. */
export function scopeLabel(scope: string): string {
    return SCOPE_LABEL[scope as AccessScope] ?? scope;
}

const PROTOCOL_LABEL: Record<string, string> = {
    CA: 'CA certificate downloads',
    CRL: 'CRL downloads',
    TSA: 'Timestamping (TSA)',
    MSAE: 'Windows autoenrollment (MSAE)',
};

/** A protocol rule's protocol in words: "CA certificate downloads" for CA; the name itself for OCSP, ACME and the like. */
export function protocolLabel(protocol: string): string {
    return PROTOCOL_LABEL[protocol.toUpperCase()] ?? protocol;
}

/** The "Applies to" cell: the area a rule covers, with its protocol for a protocol rule ("CA certificate downloads, every CA"). */
export function appliesTo(rule: { scope: string; protocol?: string | null; certificateAuthorityId?: string | null }): string {
    if (rule.scope === 'Protocol' && rule.protocol) return `${protocolLabel(rule.protocol)}, ${rule.certificateAuthorityId ? 'one CA' : 'every CA'}`;
    return scopeLabel(rule.scope);
}

const SIGNING_PROTOCOLS = ['ACME', 'EST', 'SCEP', 'CMP', 'MSAE'];

/**
 * The paths of one protocol, short form first, as WhitelistService.DerivePathBucket reads them;
 * `{label}` is a CA's label. With `oneCa`, only the paths that name a CA: OCSP and timestamping
 * name one only in their `/ca/{label}` form.
 */
function protocolPaths(protocol: string, oneCa = false): string[] {
    const p = protocol.toUpperCase();
    const lower = p.toLowerCase();
    if (SIGNING_PROTOCOLS.includes(p)) return [...(p === 'EST' ? ['/.well-known/est/{label}/'] : []), `/${lower}/{label}/`, `/api/v1/${lower}/{label}/`];
    if (p === 'OCSP' || p === 'TSA') return oneCa ? [`/${lower}/ca/{label}`, `/api/v1/public/${lower}/ca/{label}`] : [`/${lower}`, `/api/v1/public/${lower}`];
    if (p === 'CRL' || p === 'CA') return [`/${lower}/{label}`, `/api/v1/public/${lower}/{label}`];
    return [];
}

const AREA_PATHS: Partial<Record<AccessScope, string[]>> = {
    Setup: ['/setup/', '/api/v1/setup/'],
    Admin: ['/admin/', '/api/v1/admin/', '/docs/'],
    Auth: ['/auth/', '/api/v1/auth/'],
    Public: ['/public/', '/api/v1/public/info', '/ (redirects to the portal)'],
    Api: ['/api/v1/{acme,est,scep,cmp,msae}/{label}/', '/api/v1/public/{ocsp,tsa,crl,ca}', '/metrics', '/api/v1/integration/'],
    ShortUrl: ['/{acme,est,scep,cmp,msae}/{label}/', '/.well-known/est/{label}/', '/ocsp', '/tsa', '/crl/{label}', '/ca/{label}'],
    System: ['Every path no other area covers, such as the console\'s own files'],
};

/**
 * The paths a rule covers, for its details, read from WhitelistService.DerivePathBucket. A rule on
 * one CA covers the protocol paths that carry that CA's label. Empty for a scope it does not know.
 */
export function rulePaths(rule: { scope: string; protocol?: string | null; certificateAuthorityId?: string | null }): string[] {
    if (rule.scope === 'Protocol' && rule.protocol) return protocolPaths(rule.protocol, !!rule.certificateAuthorityId);
    if (rule.scope === 'Ca') return [...SIGNING_PROTOCOLS, 'OCSP', 'TSA'].flatMap((p) => protocolPaths(p, true));
    return AREA_PATHS[rule.scope as AccessScope] ?? [];
}

export const ANY_IPV4 = '0.0.0.0/0';
export const ANY_IPV6 = '::/0';

export type CidrSummary =
    | { kind: 'any'; text: string }
    | { kind: 'none'; text: string }
    | { kind: 'list'; shown: string[]; more: number; rest: string[]; text: string };

/**
 * The address list in a few words: "Any address" when both every-address ranges are in it,
 * "Blocks everyone" when it is empty (a matched rule with no address refuses every caller),
 * otherwise the first three entries, how many more, and the rest (shown on hover and focus).
 */
export function cidrSummary(cidrs: readonly string[] | null | undefined, shownCount = 3): CidrSummary {
    const list = (cidrs ?? []).map((c) => c.trim()).filter((c) => c.length > 0);
    if (list.length === 0) return { kind: 'none', text: 'Blocks everyone' };
    if (list.includes(ANY_IPV4) && list.includes(ANY_IPV6)) return { kind: 'any', text: 'Any address' };
    const shown = list.slice(0, shownCount);
    const more = list.length - shown.length;
    return { kind: 'list', shown, more, rest: list.slice(shown.length), text: more > 0 ? `${shown.join(', ')} +${more} more` : shown.join(', ') };
}

/** The areas where a rule open to every address is worth a warning. Sign-in, the portal, CRL, OCSP and CA certificates are meant to be public. */
export const OPEN_WARN_SCOPES: readonly AccessScope[] = ['Admin', 'Setup', 'System'];

export const OPEN_TO_EVERY_ADDRESS = 'Open to every address';

/** A rule as the open-area checks read it. */
export interface AreaRule { scope: string; isEnabled: boolean; cidrs?: readonly string[] | null; certificateAuthorityId?: string | null; protocol?: string | null }

/**
 * True for an enabled rule of the admin console, the setup wizard or Everything else whose list
 * admits any address: the Addresses cell then reads "Open to every address" in amber. This is
 * how an administrator sees an area the 0.4.7 upgrade kept open.
 */
export function warnsOpen(rule: { scope: string; isEnabled: boolean; cidrs?: readonly string[] | null }): boolean {
    return rule.isEnabled && OPEN_WARN_SCOPES.includes(rule.scope as AccessScope) && cidrSummary(rule.cidrs).kind === 'any';
}

const isAreaRule = (rule: AreaRule) => !rule.certificateAuthorityId && !rule.protocol;

/**
 * The watched areas (admin console, setup wizard, Everything else) that every address reaches, as
 * the matcher decides it and as WhitelistService.AreasOpenToEveryAddress logs it at startup: the
 * area's first enabled rule, else the Default rule, admits any address, or no enabled rule covers
 * the area at all.
 */
export function openAreas(rules: readonly AreaRule[]): Set<AccessScope> {
    const first = (scope: string) => rules.find((r) => r.scope === scope && r.isEnabled && isAreaRule(r));
    const open = new Set<AccessScope>();
    for (const scope of OPEN_WARN_SCOPES) {
        const deciding = first(scope) ?? (scope === 'System' ? undefined : first('System'));
        if (!deciding || cidrSummary(deciding.cidrs).kind === 'any') open.add(scope);
    }
    return open;
}

/**
 * True for a row of a watched area that every address reaches whose own Addresses cell does not
 * already say so (a disabled rule, or one that is not the deciding rule): its Status cell then
 * says "Open to every address" in amber.
 */
export function inOpenArea(rule: AreaRule, open: ReadonlySet<AccessScope>): boolean {
    return isAreaRule(rule) && open.has(rule.scope as AccessScope) && !warnsOpen(rule);
}

/** The enforcement state at the top of the page: one quiet line while enforcing, an amber notice while the master switch is off. */
export type EnforcementState =
    | { kind: 'quiet'; text: string }
    | { kind: 'warning'; title: string; detail: string };

/** What the page says of enforcement. */
export function enforcementState(enforcing: boolean): EnforcementState {
    return enforcing
        ? { kind: 'quiet', text: 'Enforcing: each request is checked against the enabled rules below.' }
        : {
            kind: 'warning',
            title: 'Not enforcing: the master switch is off',
            detail: 'No rule below is applied, so every address reaches every endpoint, the admin console included. '
                + 'The rules are kept and apply again once the master switch is turned back on.',
        };
}

/** A rule's status badge. An enabled rule reads as protection only while the master switch is on. */
export function ruleStatus(isEnabled: boolean, enforcing: boolean): { label: string; tone: 'ok' | 'neutral' } {
    if (!isEnabled) return { label: 'Disabled', tone: 'neutral' };
    return enforcing ? { label: 'Enabled', tone: 'ok' } : { label: 'Enabled, not enforced', tone: 'neutral' };
}

export interface LockoutSurface { surface: string; path?: string; deniedBefore?: boolean; deniedAfter?: boolean; ruleName?: string | null }
export interface LockoutAnswer { locksOut: boolean; address?: string | null; enforcingAfter?: boolean; surfaces?: LockoutSurface[] }

/** The surfaces a change newly refuses the caller on, as words: "admin console", "sign-in", or both. */
export function lockedSurfaces(lockout: LockoutAnswer): string {
    const newly = (lockout.surfaces ?? []).filter((s) => s.deniedAfter && !s.deniedBefore).map((s) => s.surface);
    const admin = newly.includes('admin');
    const auth = newly.includes('auth');
    if (admin && auth) return 'the admin console and sign-in';
    if (auth) return 'sign-in';
    return 'the admin console';
}

/** The amber warning, and the message of the "Save anyway" confirmation, for a change that would lock the caller out. */
export function lockoutMessage(lockout: LockoutAnswer): string {
    const address = lockout.address ? `your own address, ${lockout.address},` : 'your own address';
    return `This change would refuse ${address} on ${lockedSurfaces(lockout)}. `
        + 'Saving it can lock you out of this console until the change is undone from the host.';
}

/** True when an error from the API client is the server's self-lock-out refusal. */
export function isLockoutRefusal(err: unknown): boolean {
    const problem = (err as { problem?: { code?: string; status?: number } } | null)?.problem;
    return problem?.status === 409 && problem.code === SELF_LOCKOUT_CODE;
}

/** The lock-out answer carried by the server's refusal, when there is one. */
export function lockoutFromRefusal(err: unknown): LockoutAnswer | null {
    if (!isLockoutRefusal(err)) return null;
    const raw = (err as { problem?: { raw?: { lockout?: LockoutAnswer } } }).problem?.raw;
    return raw?.lockout ?? { locksOut: true };
}

export type AckOutcome<T> = { sent: true; value: T } | { sent: false };

/**
 * Sends a write; when the server refuses it as a self-lock-out, asks the operator through
 * `confirm` and, on "Save anyway", sends it again with the acknowledgement. Any other failure is
 * thrown. `acknowledged` sends the acknowledgement on the first request, for a change already
 * confirmed from a preview.
 */
export async function sendWithLockoutAck<T>(
    send: (acknowledge: boolean) => Promise<T>,
    confirm: (lockout: LockoutAnswer) => Promise<boolean>,
    acknowledged = false,
): Promise<AckOutcome<T>> {
    try {
        return { sent: true, value: await send(acknowledged) };
    } catch (err) {
        const lockout = acknowledged ? null : lockoutFromRefusal(err);
        if (!lockout) throw err;
        if (!(await confirm(lockout))) return { sent: false };
        return { sent: true, value: await send(true) };
    }
}

export interface EvaluationStep { scope: string; certificateAuthorityId?: string | null; protocol?: string | null; matched: boolean; ruleId?: string | null; ruleName?: string | null }
export interface EvaluationAnswer {
    address: string;
    path: string;
    enforcing: boolean;
    exempt: boolean;
    snapshotLoaded?: boolean;
    decision: 'Allow' | 'Deny' | 'NotCovered' | string;
    allowed: boolean;
    pathScope?: string | null;
    pathProtocol?: string | null;
    rule?: EvaluationStep | null;
    ruleHidden?: boolean;
    steps: EvaluationStep[];
}

/** One step of the walk, in words: "OCSP on CA root-ca: rule OCSP" or "Admin console and API: no rule". */
export function stepText(step: EvaluationStep, caName: (id: string | null | undefined) => string): string {
    const what = step.scope === 'Protocol'
        ? `${protocolLabel(step.protocol ?? '')}, ${step.certificateAuthorityId ? `CA ${caName(step.certificateAuthorityId)}` : 'every CA'}`
        : step.scope === 'Ca'
            ? `every protocol of CA ${caName(step.certificateAuthorityId)}`
            : scopeLabel(step.scope);
    if (!step.matched) return `${what}: no enabled rule`;
    return step.ruleName ? `${what}: rule "${step.ruleName}"` : `${what}: a rule outside your scope`;
}

/** What the test box says: allowed or refused, and why. */
export function evaluationText(answer: EvaluationAnswer): { allowed: boolean; headline: string; reason: string } {
    const ruleName = answer.rule?.ruleName ? `"${answer.rule.ruleName}"` : 'outside your scope';
    const byRules = answer.decision === 'Allow'
        ? `rule ${ruleName} decides and the address is in its list`
        : answer.decision === 'Deny'
            ? `rule ${ruleName} decides and the address is not in its list`
            : 'no enabled rule covers this path, the Default rule included, so it is let in';
    let reason: string;
    if (answer.snapshotLoaded === false) reason = 'The rules are not loaded, so only internal addresses (private networks and loopback) are let in until they are.';
    else if (!answer.enforcing) reason = `The master switch is off, so every address is let in. With it on, ${byRules}.`;
    else if (answer.exempt) reason = `An exempt path covers this path, so every address is let in. Without it, ${byRules}.`;
    else reason = `${byRules.charAt(0).toUpperCase()}${byRules.slice(1)}.`;
    return { allowed: answer.allowed, headline: answer.allowed ? 'Allowed' : 'Refused (403)', reason };
}

export interface TestTarget { label: string; path: string }

/** Paths the test box offers, one per area of the matcher, then each signing protocol of each CA with a label. */
export function testTargets(caLabels: readonly string[]): TestTarget[] {
    const general: TestTarget[] = [
        { label: 'Admin console', path: '/admin/' },
        { label: 'Admin API', path: '/api/v1/admin/' },
        { label: 'Sign-in', path: '/api/v1/auth/login' },
        { label: 'Setup wizard', path: '/setup/' },
        { label: 'Public portal', path: '/public/' },
        { label: 'CRL download', path: '/crl/' },
        { label: 'CA certificate download', path: '/ca/' },
        { label: 'OCSP', path: '/ocsp' },
        { label: 'Timestamping (TSA)', path: '/tsa' },
        { label: 'Metrics', path: '/metrics' },
        { label: 'Integration API', path: '/api/v1/integration/' },
        { label: 'Anything else', path: '/index.html' },
    ];
    const perCa = caLabels.flatMap((label) => [
        { label: `ACME on ${label}`, path: `/acme/${label}/directory` },
        { label: `EST on ${label}`, path: `/.well-known/est/${label}/cacerts` },
        { label: `SCEP on ${label}`, path: `/scep/${label}` },
        { label: `CMP on ${label}`, path: `/cmp/${label}` },
    ]);
    return [...general, ...perCa];
}
