/**
 * The protocol catalog, field logic and list helpers behind the Enrollment Credentials page.
 *
 * One form makes every kind of credential: the protocol comes first, and the fields follow from
 * it. A token for the public enrollment page is for one CA and names the signing, certificate and
 * request profiles it issues under, which the form fills from that CA's protocol settings as the
 * server reports them (`GET /api/v1/admin/enrollment-tokens/by-ca/{caId}/defaults`). The server
 * holds a token to the same rules whatever the form sends, so nothing here is the check.
 *
 * Kept as pure data and functions so the branching is testable without rendering the page.
 */
import { type TypedEntry, hasTypedEntryProblems } from '@shared/components/typedEntryList';
import { SAN_RESTRICTION_TYPES, SUBJECT_RESTRICTION_TYPES, restrictionFromRows } from './enrollmentRestriction';
import { can, canAtSpace, consoleCas, spacesOf, type EffectiveCapabilities } from '../authz';
import { scopeLabel, type Scope } from '../scope';
import { isSystemSigningCa } from '../pages/caKeys';

/** How a chosen protocol is created and what it hands back. */
export type EnrollmentKind =
    /** A bearer token. QR additionally shows an enrollment link and QR image. */
    | 'token'
    /** A CMP shared-secret credential: a reference value and a secret, via a different endpoint. */
    | 'cmp';

export interface EnrollmentProtocol {
    /** The value stored and sent. For token kinds it is also the token's Protocol restriction. */
    value: string;
    /** What the operator sees in the selector. */
    label: string;
    kind: EnrollmentKind;
    /** One line under the selector explaining what this produces. */
    description: string;
}

/**
 * The protocols an operator can create a credential for, in the order they appear in the selector.
 *
 * The token kinds are the protocols the server redeems a token under, and no others
 * (EnrollmentTokenService.ConsumedProtocols). EST is not offered because EST reads no token; it
 * authenticates with a client certificate or HTTP Basic. A token stored for EST by an earlier
 * build is still listed, under the protocol recorded.
 */
export const ENROLLMENT_PROTOCOLS: readonly EnrollmentProtocol[] = [
    { value: 'QR', label: 'Public enrollment page (QR)', kind: 'token', description: 'A link and QR code that open a browser page for pasting a CSR. It issues under the profiles it names. No client software needed.' },
    { value: 'SCEP', label: 'SCEP', kind: 'token', description: 'A token the SCEP client sends as its challenge password. It issues under the CA\'s SCEP settings.' },
    { value: 'CMP', label: 'CMP (shared secret)', kind: 'cmp', description: 'A reference value and shared secret for PBMAC-protected CMP. It issues under the CA\'s CMP settings.' },
];

/**
 * The protocols offered, given the ones switched on instance-wide (`enabledProtocols` of
 * `GET /api/v1/admin/protocol-configs/system-protocols`). The public enrollment page has no
 * switch of its own. While the list is not known (null), every protocol is offered and the
 * server refuses what cannot run.
 */
export function offeredProtocols(servedInstanceWide: readonly string[] | null): EnrollmentProtocol[] {
    if (!servedInstanceWide) return [...ENROLLMENT_PROTOCOLS];
    const served = new Set(servedInstanceWide.map(p => p.toUpperCase()));
    return ENROLLMENT_PROTOCOLS.filter(p => p.value === 'QR' || served.has(p.value));
}

/** The catalog entry for a protocol value, or undefined when nothing is selected or it is unknown. */
export function enrollmentProtocolMeta(value: string | null | undefined): EnrollmentProtocol | undefined {
    if (!value) return undefined;
    return ENROLLMENT_PROTOCOLS.find(p => p.value === value);
}

/** The kind for a protocol value, or null when nothing valid is selected. */
export function enrollmentKind(value: string | null | undefined): EnrollmentKind | null {
    return enrollmentProtocolMeta(value)?.kind ?? null;
}

/** Whether the result panel should show the enrollment link and QR image. Only the QR protocol. */
export function showsQrResult(value: string | null | undefined): boolean {
    return value === 'QR';
}

/** Whether a credential of this protocol names the profiles it issues under: the public enrollment page's token. */
export function namesProfiles(value: string | null | undefined): boolean {
    return value === 'QR';
}

/** The units a lifetime is entered in. */
export type DurationUnit = 'hours' | 'days';
export const DURATION_UNITS: readonly { unit: DurationUnit; label: string; hours: number }[] = [
    { unit: 'hours', label: 'Hours', hours: 1 },
    { unit: 'days', label: 'Days', hours: 24 },
];

/** The longest lifetime the server accepts: ten years, in hours. */
export const MAX_LIFETIME_HOURS = 24 * 3653;

/** The longest name the server stores. */
export const NAME_MAX_LENGTH = 100;

export interface EnrollmentFormState {
    protocol: string;
    /** An optional name, to tell the credential apart in the list. */
    name: string;
    /** The lifetime, as a number of `lifetimeUnit`. */
    lifetime: number | '';
    lifetimeUnit: DurationUnit;
    /** No limit on uses; `maxUses` is then not sent. */
    unlimitedUses: boolean;
    maxUses: number | '';
    /** Rows of DNS domains and DN attributes; one restriction string on the wire. */
    subjectRestriction: TypedEntry[];
    /** Rows of DNS domains. */
    sanRestriction: TypedEntry[];
    referenceValue: string;
    signingProfileId: string;
    certProfileId: string;
    requestProfileId: string;
    /** Where the credential is accepted: a {@link TokenScopeOption} value, or empty when not chosen. */
    tokenScope: string;
}

/** The lifetime and uses a protocol starts with: a day and one use for a token, 30 days and no limit for CMP. */
export function protocolStart(protocol: string): Pick<EnrollmentFormState, 'lifetime' | 'lifetimeUnit' | 'unlimitedUses' | 'maxUses'> {
    return enrollmentKind(protocol) === 'cmp'
        ? { lifetime: 30, lifetimeUnit: 'days', unlimitedUses: true, maxUses: 1 }
        : { lifetime: 1, lifetimeUnit: 'days', unlimitedUses: false, maxUses: 1 };
}

/** A blank form. */
export function emptyEnrollmentForm(tokenScope = ''): EnrollmentFormState {
    return {
        protocol: '',
        name: '',
        ...protocolStart(''),
        subjectRestriction: [],
        sanRestriction: [],
        referenceValue: '',
        signingProfileId: '',
        certProfileId: '',
        requestProfileId: '',
        tokenScope,
    };
}

/** The lifetime in hours, or null when it is not a number above zero. */
export function lifetimeHours(lifetime: number | '', unit: DurationUnit): number | null {
    if (lifetime === '' || !Number.isFinite(lifetime) || lifetime <= 0) return null;
    return lifetime * (DURATION_UNITS.find(u => u.unit === unit)?.hours ?? 1);
}

/** A place a credential can be accepted, as the select offers it. */
export interface TokenScopeOption {
    /** `instance`, `space:<id>` or `ca:<id>`. */
    value: string;
    label: string;
    /** The place alone, as a line names it: a CA's display name (no space), or the label. */
    name: string;
    group: 'Instance' | 'Spaces' | 'CAs';
    /** The CAs the credential would be accepted at. */
    caIds: string[];
}

/** A CA as the console names it: its display name, or its label when it has none. */
export const caDisplayName = (ca: { name?: string | null; label?: string | null; id: string }): string => ca.name || ca.label || ca.id;


/**
 * The places a credential can be accepted from the console's current scope, among those the
 * caller may revoke certificates across, which is what the server asks: under all CAs, each CA,
 * and for a SCEP token (`acrossCas`) also the instance's CAs and each space; under a space, its
 * CAs and for SCEP the space; under a CA, that CA. SSH CAs and the System Signing CA take no
 * credential (the server refuses one, MCA-CFG-054). A token for the public enrollment page and a
 * CMP credential are for one CA, since what they issue under belongs to one. A CA is named by its
 * display name, with its space in parentheses.
 */
export function tokenScopeOptions(scope: Scope, caps: EffectiveCapabilities | null | undefined, acrossCas = false): TokenScopeOption[] {
    const cas = consoleCas(caps).filter(ca => !ca.isSshCa && !isSystemSigningCa(ca) && can(caps, 'cert.revoke', ca.id));
    const caOption = (ca: typeof cas[number]): TokenScopeOption => ({
        value: `ca:${ca.id}`, label: ca.spaceId ? `${caDisplayName(ca)} (${ca.spaceName || ca.spaceSlug})` : caDisplayName(ca), name: caDisplayName(ca), group: 'CAs', caIds: [ca.id],
    });
    const spaceOption = (space: { id: string; name: string }): TokenScopeOption => ({
        value: `space:${space.id}`, label: `${space.name}: any of its CAs`, name: `${space.name}: any of its CAs`, group: 'Spaces', caIds: cas.filter(ca => ca.spaceId === space.id).map(ca => ca.id),
    });
    switch (scope.kind) {
        case 'all': {
            if (!acrossCas) return cas.map(caOption);
            const instance: TokenScopeOption[] = can(caps, 'cert.revoke')
                ? [{ value: 'instance', label: 'CAs not in a space', name: 'CAs not in a space', group: 'Instance', caIds: cas.filter(ca => ca.spaceId == null).map(ca => ca.id) }]
                : [];
            const spaces = spacesOf(caps).filter(s => canAtSpace(caps, 'cert.revoke', s.id)).map(spaceOption);
            return [...instance, ...spaces, ...cas.map(caOption)];
        }
        case 'space': {
            const space = acrossCas && canAtSpace(caps, 'cert.revoke', scope.spaceId) ? [spaceOption({ id: scope.spaceId, name: scope.name })] : [];
            return [...space, ...cas.filter(ca => ca.spaceId === scope.spaceId).map(caOption)];
        }
        case 'ca':
            return cas.filter(ca => ca.id === scope.caId).map(caOption);
        case 'mine':
            return [];
    }
}

/**
 * The hint under the plain line that stands for the only place a credential can be made, in place
 * of a one-choice dropdown, as Request Certificate says it of its only CA; then where the
 * credential is accepted.
 */
export function soleScopeHint(scope: Scope, option: TokenScopeOption, oneCa: boolean): string {
    const accepted = oneCa ? 'The credential is accepted at this CA only.' : 'The token is refused at any CA outside this.';
    if (option.group !== 'CAs') return `The only place you can create this credential. ${accepted}`;
    const why = scope.kind === 'ca' ? 'The console is scoped to this CA.'
        : scope.kind === 'space' ? 'The only CA of this space where you can create credentials.'
        : 'The only CA where you can create credentials.';
    return `${why} ${accepted}`;
}

/**
 * Who made a credential, as the list shows it. The server names the creator only to the creator
 * and to a holder of `cert.revoke` at system scope, and withholds it from anyone else on purpose
 * (`createdBy` null): the row was then made by another account.
 */
export function createdByText(row: { createdBy?: string | null }): string {
    return row.createdBy || 'another account';
}

/** The scope the form starts on: the view's own CA, the view's space for a SCEP token, or the only option. */
export function defaultTokenScope(scope: Scope, options: TokenScopeOption[]): string {
    const own = scope.kind === 'space' ? `space:${scope.spaceId}` : scope.kind === 'ca' ? `ca:${scope.caId}` : null;
    if (own && options.some(o => o.value === own)) return own;
    return options.length === 1 ? options[0].value : '';
}

/** The CA a scope value names, or null for a space, the instance or nothing. */
export function caIdOfScope(value: string): string | null {
    return value.startsWith('ca:') ? value.slice('ca:'.length) : null;
}

/** Where a stored token or credential is accepted, by the CA's display name or the space name the caller can see. */
export function tokenAcceptedAt(
    row: { certificateAuthorityId?: string | null; caName?: string | null; spaceId?: string | null },
    cas: { id: string; label: string; name?: string | null }[], spaces: { id: string; name: string }[],
): string {
    if (row.certificateAuthorityId) {
        const ca = cas.find(c => c.id === row.certificateAuthorityId);
        return (ca ? caDisplayName(ca) : null) ?? row.caName ?? `CA ${row.certificateAuthorityId.slice(0, 8)}…`;
    }
    if (row.spaceId) return `${spaces.find(s => s.id === row.spaceId)?.name ?? `Space ${row.spaceId.slice(0, 8)}…`}: any of its CAs`;
    return 'CAs not in a space';
}

/**
 * The console's scope as page text names it: a CA by its display name, where the scope switcher's
 * own label is the CA's internal name.
 */
export function scopeDisplayName(scope: Scope, cas: { id: string; label: string; name?: string | null }[]): string {
    if (scope.kind !== 'ca') return scopeLabel(scope);
    const ca = cas.find(c => c.id === scope.caId);
    return ca ? caDisplayName(ca) : scopeLabel(scope);
}

/** The `scope` and `scopeId` a token scope value sends, or nulls when none is chosen. */
export function tokenScopeRequest(value: string): { scope: 'Instance' | 'Space' | 'Ca' | null; scopeId: string | null } {
    if (value === 'instance') return { scope: 'Instance', scopeId: null };
    if (value.startsWith('space:')) return { scope: 'Space', scopeId: value.slice('space:'.length) };
    if (value.startsWith('ca:')) return { scope: 'Ca', scopeId: value.slice('ca:'.length) };
    return { scope: null, scopeId: null };
}

/** A profile a credential may name, as the server lists it. */
export interface ProfileOption {
    id: string;
    name: string;
    /** For a request profile: its requests wait for approval. */
    requireApproval?: boolean;
}

/** What a new credential at one CA starts with and may name, as the server reports it. */
export interface CaEnrollmentDefaults {
    caId: string;
    caName: string;
    caLabel: string | null;
    /**
     * What a page token starts with. `certProfileFromRequestProfile`: the protocol settings pair
     * their request profile with a certificate profile it does not allow (`settingsCertProfileId`),
     * so the certificate profile is the one the request profile points at.
     */
    page: {
        signingProfileId: string | null; certProfileId: string | null; requestProfileId: string | null; fromProtocol: string | null;
        certProfileFromRequestProfile: boolean; settingsCertProfileId: string | null;
    };
    signingProfiles: ProfileOption[];
    certProfiles: ProfileOption[];
    requestProfiles: ProfileOption[];
    /** The address the enrollment link is built on, or null when the server gave none. */
    enrollmentPageBase: string | null;
    scep: { unavailable: string | null; enabledAtCa: boolean; clientAddress: string | null };
    cmp: {
        signingProfileId: string | null; certProfileName: string | null; requestProfileName: string | null;
        enabledAtCa: boolean; servedInstanceWide: boolean; clientAddress: string | null;
    };
}

const text = (v: unknown): string | null => (typeof v === 'string' && v.length > 0 ? v : null);
const options = (v: unknown): ProfileOption[] => (Array.isArray(v) ? v : [])
    .map((p: any) => ({ id: String(p?.id ?? ''), name: String(p?.name ?? ''), requireApproval: p?.requireApproval === true }))
    .filter(p => p.id);

/** Reads the defaults endpoint's answer, tolerating missing members. */
export function readDefaults(data: any): CaEnrollmentDefaults {
    return {
        caId: String(data?.caId ?? ''),
        caName: String(data?.caName ?? ''),
        caLabel: text(data?.caLabel),
        page: {
            signingProfileId: text(data?.page?.signingProfileId),
            certProfileId: text(data?.page?.certProfileId),
            requestProfileId: text(data?.page?.requestProfileId),
            fromProtocol: text(data?.page?.fromProtocol),
            certProfileFromRequestProfile: data?.page?.certProfileFromRequestProfile === true,
            settingsCertProfileId: text(data?.page?.settingsCertProfileId),
        },
        signingProfiles: options(data?.signingProfiles),
        certProfiles: options(data?.certProfiles),
        requestProfiles: options(data?.requestProfiles),
        enrollmentPageBase: text(data?.enrollmentPageBase),
        scep: { unavailable: text(data?.scep?.unavailable), enabledAtCa: data?.scep?.enabledAtCa === true, clientAddress: text(data?.scep?.clientAddress) },
        cmp: {
            signingProfileId: text(data?.cmp?.signingProfileId),
            certProfileName: text(data?.cmp?.certProfileName),
            requestProfileName: text(data?.cmp?.requestProfileName),
            enabledAtCa: data?.cmp?.enabledAtCa === true,
            servedInstanceWide: data?.cmp?.servedInstanceWide !== false,
            clientAddress: text(data?.cmp?.clientAddress),
        },
    };
}

/** The form with the CA's defaults in place of its profiles: the page's for a token, the CMP signing profile for CMP. */
export function applyDefaults(form: EnrollmentFormState, defaults: CaEnrollmentDefaults | null): EnrollmentFormState {
    if (!defaults) return { ...form, signingProfileId: '', certProfileId: '', requestProfileId: '' };
    if (enrollmentKind(form.protocol) === 'cmp')
        return { ...form, signingProfileId: defaults.cmp.signingProfileId ?? '', certProfileId: '', requestProfileId: '' };
    if (!namesProfiles(form.protocol))
        return { ...form, signingProfileId: '', certProfileId: '', requestProfileId: '' };
    return {
        ...form,
        signingProfileId: defaults.page.signingProfileId ?? '',
        certProfileId: defaults.page.certProfileId ?? '',
        requestProfileId: defaults.page.requestProfileId ?? '',
    };
}

/** Where the page token's profiles were filled from, for the plain hint under them. */
export function defaultsSource(defaults: CaEnrollmentDefaults | null): string {
    if (!defaults) return '';
    if (defaults.page.fromProtocol)
        return `Filled from this CA's ${defaults.page.fromProtocol} settings. The page issues under exactly these, even if those settings change later.`
            + (defaults.page.requestProfileId ? '' : ' Those settings name no request profile that allows this certificate profile: choose one.');
    return 'No protocol setting of this CA names usable signing and certificate profiles: choose them.';
}

/**
 * The warning beside the profiles when the CA's protocol settings pair a request profile with a
 * certificate profile it does not allow, so the form took the one the request profile points at:
 * which two do not go together, and where to fix them. Null when the settings' pair goes together.
 */
export function defaultsMismatch(defaults: CaEnrollmentDefaults | null): { settings: string; certProfile: string; requestProfile: string; filled: string } | null {
    if (!defaults?.page.fromProtocol || !defaults.page.certProfileFromRequestProfile) return null;
    const nameOf = (list: ProfileOption[], id: string | null) => (id ? list.find(p => p.id === id)?.name ?? null : null);
    const requestProfile = nameOf(defaults.requestProfiles, defaults.page.requestProfileId);
    const filled = nameOf(defaults.certProfiles, defaults.page.certProfileId);
    if (!requestProfile || !filled) return null;
    return {
        settings: defaults.page.fromProtocol,
        certProfile: nameOf(defaults.certProfiles, defaults.page.settingsCertProfileId) ?? 'a certificate profile',
        requestProfile,
        filled,
    };
}

/**
 * The words of {@link defaultsMismatch}. For a viewer who may fix the pair (`canFix`: who may open
 * Protocol Config for the CA, `ca.manage` on it), the amber line that names both profiles and
 * ends where the page links "Protocol Config"; for anyone else, only what affects their choice.
 */
export function defaultsMismatchText(m: NonNullable<ReturnType<typeof defaultsMismatch>>, canFix = true): string {
    const certProfile = m.certProfile === 'a certificate profile' ? m.certProfile : `"${m.certProfile}"`;
    if (!canFix)
        return `"${m.filled}" was filled in, because request profile "${m.requestProfile}" does not allow the certificate profile this CA's ${m.settings} settings name.`;
    return `This CA's ${m.settings} settings pair certificate profile ${certProfile} with request profile "${m.requestProfile}", which does not allow it, `
        + `so "${m.filled}" was filled in. Fix the pair under`;
}

/** What a protocol switched off at the CA means for the credential, and, for who may turn it on (`ca.manage` on the CA), where. */
export function protocolOffText(protocol: 'SCEP' | 'CMP', canFix: boolean): string {
    const what = protocol === 'SCEP' ? 'the token' : 'the credential';
    return canFix
        ? ` ${protocol} is off for this CA: turn it on under Protocol Config before ${what} can be used.`
        : ` ${protocol} is off for this CA, so ${what} cannot be used until a CA manager turns it on.`;
}

/** The field of the form a problem belongs to, where the page shows it. */
export type EnrollmentFormField =
    | 'protocol' | 'scope' | 'reference' | 'signing' | 'cert' | 'request' | 'scep' | 'lifetime' | 'uses' | 'name' | 'restrictions';

/**
 * The first thing the form lacks or has wrong, with the field it concerns: `missing` for a
 * choice not made yet (a plain hint by the field), otherwise a value that is wrong (amber).
 */
export interface EnrollmentFormProblem {
    field: EnrollmentFormField;
    message: string;
    missing: boolean;
}

/**
 * The first problem of the form for the selected protocol, with its field, or null when it is
 * ready to submit. Reference-value character rules are delegated to the caller so this file does
 * not duplicate them. `scepUnavailable` is the server's reason SCEP cannot run at the chosen CA.
 */
export function enrollmentFormProblem(
    form: EnrollmentFormState,
    validateReference: (v: string) => string | null,
    scepUnavailable: string | null = null,
): EnrollmentFormProblem | null {
    const missing = (field: EnrollmentFormField, message: string): EnrollmentFormProblem => ({ field, message, missing: true });
    const wrong = (field: EnrollmentFormField, message: string): EnrollmentFormProblem => ({ field, message, missing: false });
    const kind = enrollmentKind(form.protocol);
    if (kind === null) return missing('protocol', 'Choose a protocol.');
    const oneCa = kind === 'cmp' || namesProfiles(form.protocol);
    if (!form.tokenScope) return missing('scope', oneCa ? CA_REASON : TOKEN_SCOPE_REASON);
    if (oneCa && !caIdOfScope(form.tokenScope)) return missing('scope', CA_REASON);

    if (kind === 'cmp') {
        const refError = validateReference(form.referenceValue);
        if (refError) return form.referenceValue.trim() ? wrong('reference', refError) : missing('reference', refError);
        if (!form.signingProfileId) return missing('signing', 'Choose the signing profile; it names the CA the credential is accepted at.');
    }
    if (namesProfiles(form.protocol)) {
        if (!form.signingProfileId) return missing('signing', 'Choose the signing profile.');
        if (!form.certProfileId) return missing('cert', 'Choose the certificate profile.');
        if (!form.requestProfileId) return missing('request', 'Choose the request profile.');
    }
    if (form.protocol === 'SCEP' && scepUnavailable) return wrong('scep', scepUnavailable);

    const hours = lifetimeHours(form.lifetime, form.lifetimeUnit);
    if (hours === null) return wrong('lifetime', 'Enter how long it is valid: a number above zero.');
    if (hours > MAX_LIFETIME_HOURS) return wrong('lifetime', 'It can be valid for at most ten years.');
    if (!form.unlimitedUses && (form.maxUses === '' || form.maxUses < 1)) return wrong('uses', 'Enter how many times it can be used, or turn on Unlimited uses.');
    if (form.name.trim().length > NAME_MAX_LENGTH) return wrong('name', `The name can be at most ${NAME_MAX_LENGTH} characters.`);

    if (kind === 'token' && (
        hasTypedEntryProblems(form.subjectRestriction, SUBJECT_RESTRICTION_TYPES)
        || hasTypedEntryProblems(form.sanRestriction, SAN_RESTRICTION_TYPES, { allowedTypes: ['DNS'] }))) {
        return wrong('restrictions', RESTRICTIONS_REASON);
    }

    return null;
}

/** The message of {@link enrollmentFormProblem}, or null when the form is ready to submit. */
export function validateEnrollmentForm(
    form: EnrollmentFormState,
    validateReference: (v: string) => string | null,
    scepUnavailable: string | null = null,
): string | null {
    return enrollmentFormProblem(form, validateReference, scepUnavailable)?.message ?? null;
}

export const RESTRICTIONS_REASON = 'Fix the restrictions marked above.';
export const TOKEN_SCOPE_REASON = 'Choose where the token is accepted.';
export const CA_REASON = 'Choose the CA.';

/** The uses the server is sent: 0 for no limit. */
function usesOf(form: EnrollmentFormState): number {
    return form.unlimitedUses ? 0 : (form.maxUses === '' ? 1 : form.maxUses);
}

/**
 * The POST body for the bearer-token endpoint. Only called for token-kind protocols. A token for
 * the public enrollment page names its three profiles; a SCEP token names none, since SCEP issues
 * under the CA's SCEP settings.
 */
export function buildTokenRequest(form: EnrollmentFormState): Record<string, unknown> {
    const profiles = namesProfiles(form.protocol)
        ? { signingProfileId: form.signingProfileId || null, certProfileId: form.certProfileId || null, requestProfileId: form.requestProfileId || null }
        : {};
    return {
        ...tokenScopeRequest(form.tokenScope),
        ...profiles,
        name: form.name.trim() || null,
        expiresInHours: lifetimeHours(form.lifetime, form.lifetimeUnit),
        maxUses: usesOf(form),
        subjectRestriction: restrictionFromRows(form.subjectRestriction) || null,
        sanRestriction: restrictionFromRows(form.sanRestriction) || null,
        protocol: form.protocol,
    };
}

/** The POST body for the CMP shared-secret endpoint. Only called for the CMP protocol. */
export function buildCmpRequest(form: EnrollmentFormState): Record<string, unknown> {
    return {
        referenceValue: form.referenceValue.trim(),
        signingProfileId: form.signingProfileId,
        name: form.name.trim() || null,
        expiresInHours: lifetimeHours(form.lifetime, form.lifetimeUnit),
        maxUses: usesOf(form),
    };
}

/* ─── The list ─── */

/** The page sizes the list offers; the server pages, counts and filters. */
export const CREDENTIAL_PAGE_SIZES = [25, 50, 100];

/** The page's own query parameter that lists only the tokens made before 0.5.0 without a CA that would otherwise still work. */
export const ENDED_WITHOUT_CA_PARAM = 'endedWithoutCa';

/** The Enrollment Credentials page filtered to the tokens made before 0.5.0 without a CA that would otherwise still work. */
export const ENDED_WITHOUT_CA_PATH = `/enrollment?${ENDED_WITHOUT_CA_PARAM}=1`;

/** Whether the page's address asks for only the tokens made without a CA. */
export function endedWithoutCaFilter(search: string | URLSearchParams): boolean {
    const params = typeof search === 'string' ? new URLSearchParams(search) : search;
    return params.get(ENDED_WITHOUT_CA_PARAM) === '1';
}

/**
 * The query of one page of credentials, usable or not: the page, its size and the text to find
 * in a name or CMP reference value. With `endedWithoutCa`, only the tokens made before 0.5.0
 * without a CA that are not revoked, past their own expiry or used up. The console's scope is
 * added by the caller.
 */
export function credentialsQuery(q: { page: number; pageSize: number; search: string; endedWithoutCa?: boolean }): string {
    const params = new URLSearchParams({ includeInactive: 'true', page: String(Math.max(1, q.page)), pageSize: String(q.pageSize) });
    if (q.search.trim()) params.set('search', q.search.trim());
    if (q.endedWithoutCa) params.set('endedWithoutCa', 'true');
    return params.toString();
}

/** One page of the list endpoint's answer. */
export function readCredentialsPage(raw: any): { items: any[]; totalCount: number } {
    const items: any[] = Array.isArray(raw?.items) ? raw.items : [];
    return { items, totalCount: typeof raw?.totalCount === 'number' ? raw.totalCount : items.length };
}

/** A row of the list endpoint, as far as these helpers read it. */
export interface CredentialRow {
    id?: string | null;
    name?: string | null;
    status?: string | null;
    /** Why the row is expired when its dates do not say: a token made before 0.5.0 without a CA. */
    statusReason?: string | null;
    usedForCmp?: boolean;
    cmpReferenceValue?: string | null;
    protocol?: string | null;
    namedTarget?: boolean;
    isRevoked?: boolean;
    expiresAt?: string | null;
    maxUses?: number;
    usesRemaining?: number;
}

export type CredentialStatus = 'Active' | 'UsedUp' | 'Expired' | 'Revoked';

/** Where a row stands: the server's word, or the same rule worked out from the row. */
export function credentialStatus(row: CredentialRow, now: Date = new Date()): CredentialStatus {
    if (row.status === 'Active' || row.status === 'UsedUp' || row.status === 'Expired' || row.status === 'Revoked') return row.status;
    if (row.isRevoked) return 'Revoked';
    if (row.expiresAt && new Date(row.expiresAt) < now) return 'Expired';
    if ((row.maxUses ?? 0) > 0 && (row.usesRemaining ?? 0) <= 0) return 'UsedUp';
    return 'Active';
}

/** The badge for each status: green usable, amber expired, red revoked, grey used up. */
export const STATUS_BADGE: Record<CredentialStatus, { status: 'active' | 'expired' | 'revoked' | 'disabled'; label: string }> = {
    Active: { status: 'active', label: 'Active' },
    UsedUp: { status: 'disabled', label: 'Used up' },
    Expired: { status: 'expired', label: 'Expired' },
    Revoked: { status: 'revoked', label: 'Revoked' },
};

/**
 * Whether a row is a token the public enrollment page accepts that was made before 0.4.7: it
 * keeps the earlier resolution there, its own profiles when it names both, else a protocol
 * setting of its CA, until it expires, is used up or is revoked.
 */
export function madeBeforeNamedProfiles(row: CredentialRow): boolean {
    return row.namedTarget === false && !row.usedForCmp && (row.protocol == null || row.protocol === '' || row.protocol.toUpperCase() === 'QR');
}

/** The uses column: how many are left of how many, or Unlimited. */
export function usesText(row: CredentialRow): string {
    const max = row.maxUses ?? 0;
    return max > 0 ? `${Math.max(0, row.usesRemaining ?? 0)} of ${max} left` : 'Unlimited';
}
