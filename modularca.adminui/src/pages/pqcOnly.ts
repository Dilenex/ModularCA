/**
 * PQC Only mode in the console: the texts, where the mode applies, and the rules the forms follow.
 * Free of React so the web tests cover it. The server decides everything here again; these only
 * say beforehand what it will answer.
 */
import type { PqcOnlyImpact, PqcOnlyState } from '@shared/generated';
import { isPqcOnlyAlgorithm, isPqcOnlyCaKey } from '@shared/pqcOnly';
import { ALL_ALGORITHMS, ALL_SIGNATURES, parentAllows, type KeyPolicyDimension, type KeyPolicyLists, type KeyPolicyState } from './profiles/keyPolicy';

export const PQC_ONLY_PATH = '/api/v1/admin/pqc-only';

/** The switch of a scope: the instance's, or one space's. */
export const pqcOnlyPath = (spaceId: string | null): string =>
    spaceId ? `${PQC_ONLY_PATH}/spaces/${encodeURIComponent(spaceId)}` : PQC_ONLY_PATH;

/** The impact preview of a scope. */
export const pqcOnlyPreviewPath = (spaceId: string | null): string => `${pqcOnlyPath(spaceId)}/preview`;

// ── Texts ─────────────────────────────────────────────────────────────────────

/** N1, space card while the space is off. */
export const PQC_ONLY_N1 = 'PQC Only makes this space issue only post-quantum certificates from post-quantum CAs. Certificates issued before it stay valid. TLS key exchange, ACME account keys and passkeys are outside it.';

/** W2, the preview's summary. */
export function pqcOnlyW2(impact: Pick<PqcOnlyImpact, 'classicalCaCount' | 'classicalChainCaCount' | 'profileCount' | 'protocolCount'>, instance: boolean): string {
    const n = (impact.classicalCaCount ?? 0) + (impact.classicalChainCaCount ?? 0);
    return `Turning on PQC Only stops ${n} classical CAs ${instance ? 'on this instance' : 'in this space'} from issuing, leaves ${impact.profileCount ?? 0} profiles `
        + `with no usable key and makes ${impact.protocolCount ?? 0} enabled protocols refuse classical requests. Certificates already issued stay valid until they expire.`;
}

/** N3, a space the instance puts in the mode. */
export const pqcOnlyN3 = (date: string): string =>
    `PQC Only is on for the whole instance since ${date}, so this space is in it and cannot leave it. A system administrator can change the instance setting.`;

/**
 * C4, turning the mode off. The instance's variant and the direct (system-super) variant are
 * worded to stay within 40 words.
 */
export function pqcOnlyC4(instance: boolean, direct: boolean): string {
    const what = instance
        ? 'for the instance: CAs outside PQC Only spaces may issue classical certificates.'
        : 'for this space: its CAs may then issue classical certificates.';
    const how = direct ? 'The change applies at once, is recorded,' : 'The change needs a ceremony, is recorded,';
    return `Turning PQC Only off ends the guarantee ${what} ${how} and the readiness report restarts the 'since' date when it is turned on again.`;
}

/** N5, the CA form in a scope in the mode. */
export const pqcOnlyN5 = (instance: boolean): string =>
    `${instance ? 'The instance is PQC Only.' : 'This space is PQC Only.'} The new CA's key must be ML-DSA, SLH-DSA or Composite ML-DSA, and every CA above it must be post-quantum too.`;

/** W6, the CA form's parent. */
export const pqcOnlyW6 = (name: string): string =>
    `The parent '${name}' or a CA above it has a classical key, so it cannot sign a CA in a PQC Only space. Choose a post-quantum parent, or create a post-quantum root in this space.`;

/** W7, the page of a CA that stops. */
export const pqcOnlyW7 = (onlyChain: boolean): string =>
    `${onlyChain ? 'This CA sits under a CA with a classical key' : 'This CA has a classical key'} and its space is PQC Only, so it issues nothing new. It still publishes CRLs and answers OCSP for the certificates it issued before.`;

/** N8, a profile owned by a scope in the mode. */
export const PQC_ONLY_N8 = 'PQC Only holds the classical algorithms in these lists: they are grayed out and cannot be used, added or changed, and they return when the mode is turned off. An empty list means post-quantum algorithms only.';

/** N9, an instance-wide profile while spaces are in the mode. */
export const pqcOnlyN9 = (names: readonly string[]): string =>
    `Spaces in PQC Only (${names.join(', ')}) read this profile through the mode and use only its post-quantum algorithms. Other spaces use it as written, classical entries included.`;

/** N10, Settings while the instance is off. */
export const PQC_ONLY_N10 = "PQC Only for the instance puts every space and every instance CA in the mode, and spaces cannot opt out. A console TLS certificate with an RSA or ECDSA key is the one exception.";

/** N11, the console certificate in the preview. */
export const PQC_ONLY_N11 = "A console TLS certificate with an RSA or ECDSA key is the one certificate outside the mode, kept for browsers that cannot open a post-quantum one, and is listed here. One with an ML-DSA key needs no exception.";

/** W12, the SSH pages while the instance is in the mode. */
export const PQC_ONLY_W12 = 'PQC Only is on for the instance. No post-quantum SSH key type exists yet, so SSH CAs sign nothing new and none can be created. Existing SSH certificates stay valid until they expire.';

/**
 * Whether the SSH pages show W12 and hold back what the server refuses (MCA-POL-005): only the
 * instance's own mode counts, since SSH CAs are instance CAs and a space in the mode never
 * touches SSH (`PqcOnlyGuard.EnsureSshAsync`).
 */
export const sshBlockedByPqcOnly = (state: PqcOnlyState | null | undefined): boolean => isInPqcOnly(state, null);

/** Beside the SSH CA keys' disabled "+ New" while the instance is in the mode. */
export const PQC_ONLY_SSH_NEW_REASON = 'PQC Only is on for the instance, so no SSH CA can be created.';

/** N15, the space-create form. */
export const PQC_ONLY_N15 = 'Create this space in PQC Only: from the start, its CAs must be post-quantum, sit under post-quantum CAs, and issue only post-quantum certificates. A post-quantum parent or root is needed first.';

/** R1, a request profile whose CA is in the mode. */
export const PQC_ONLY_R1 = "PQC Only applies to this request profile's CA: the certificate profiles it names are read through the mode, so only their post-quantum key algorithms are accepted, and classical requests are refused.";

/** Q1, the request form for a CA in the mode. */
export const PQC_ONLY_Q1 = 'PQC Only applies to this CA: only ML-DSA, SLH-DSA, Composite ML-DSA and ML-KEM keys are accepted. A request with an RSA, ECDSA or EdDSA key is refused, so classical keys are not offered.';

/** Beside a profile editor's classical option that cannot be added. */
export const PQC_ONLY_CANNOT_ADD = 'Not post-quantum: this profile belongs to a PQC Only scope, so classical algorithms cannot be added.';

/** Why a stored classical entry cannot be unticked. */
export const PQC_ONLY_HELD = 'Held by PQC Only: kept in the profile and not used. It returns when the mode is turned off.';

/** Beside a stored classical entry the mode does not use. */
export const PQC_ONLY_NOT_USED = 'not used';

/** Beside the SCEP switch in a scope in the mode. */
export const PQC_ONLY_SCEP_DISABLED = 'SCEP enrolls RSA keys only, and this CA is in a PQC Only scope, so SCEP cannot be turned on here.';

/** What each reason code of the preview stands for, as its checkbox reads. */
export const PQC_ONLY_REASON_LABELS: Readonly<Record<string, string>> = {
    ClassicalCas: 'CAs with classical keys stop issuing and are not renewed',
    ClassicalChainCas: 'Post-quantum CAs under a classical CA stop issuing',
    ProfilesWithoutKey: 'Profiles with no post-quantum key can issue nothing',
    ProtocolsRefuseClassical: 'Enabled protocols refuse requests with classical keys',
    PendingRequests: 'Pending requests with classical keys are refused at issuance',
    CaCeremonies: 'Open CA-creation ceremonies with classical keys fail when executed',
    AutoRenewals: 'Automatic renewals due within 90 days fail',
    SshCas: 'SSH CAs stop signing',
};

export const pqcOnlyReasonLabel = (code: string): string => PQC_ONLY_REASON_LABELS[code] ?? code;

// ── State ─────────────────────────────────────────────────────────────────────

/** When the mode started, as its texts show it: the reader's own day, e.g. "Dec 4, 2026"; the value as given when it is not a date. */
export function pqcOnlyDate(iso: string | null | undefined): string {
    if (!iso) return '-';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
}

/**
 * When the mode started for a scope (null = the instance), the instance's start merged into a
 * space's as the server merges it: the earlier of the two. Null while the scope is off, and for a
 * space the state does not list (the caller cannot see it).
 */
export function pqcOnlySince(state: PqcOnlyState | null | undefined, spaceId: string | null | undefined): string | null {
    if (!state) return null;
    const instance = state.instanceSince ?? null;
    if (!spaceId) return instance;
    const space = state.spaces?.find((s) => s.spaceId === spaceId);
    const own = space?.since ?? space?.ownSince ?? null;
    if (!own) return instance;
    if (!instance) return own;
    return new Date(own).getTime() <= new Date(instance).getTime() ? own : instance;
}

/** Whether a scope (null = the instance) is in the mode. */
export const isInPqcOnly = (state: PqcOnlyState | null | undefined, spaceId: string | null | undefined): boolean =>
    pqcOnlySince(state, spaceId) !== null;

/** The names of the visible spaces in the mode, the instance's mode included, in the state's order. */
export const spacesInPqcOnly = (state: PqcOnlyState | null | undefined): string[] =>
    (state?.spaces ?? []).filter((s) => isInPqcOnly(state, s.spaceId)).map((s) => s.name);

/** The spaces list's PQC Only column: the start date, with "(instance)" when the instance alone puts the space in the mode; "Off" otherwise. */
export function pqcOnlyColumnText(state: PqcOnlyState | null | undefined, spaceId: string): string {
    const since = pqcOnlySince(state, spaceId);
    if (!since) return 'Off';
    const space = state?.spaces?.find((s) => s.spaceId === spaceId);
    const byInstance = space ? space.source === 'instance' || (!space.ownSince && !!state?.instanceSince) : !!state?.instanceSince;
    return `${pqcOnlyDate(since)}${byInstance ? ' (instance)' : ''}`;
}

/**
 * The card's "Set by" line for a scope (null = the instance): who put it in the mode, a space's
 * mode named as inherited when the instance's applies to it. Null while the scope is off.
 */
export function pqcOnlySetBy(state: PqcOnlyState | null | undefined, spaceId: string | null): string | null {
    if (!isInPqcOnly(state, spaceId)) return null;
    if (!spaceId) return 'This instance';
    const own = !!state?.spaces?.find((s) => s.spaceId === spaceId)?.ownSince;
    if (!state?.instanceSince) return 'This space';
    return own ? 'This space, and inherited from the instance' : 'Inherited from the instance';
}

/**
 * Whether the card offers to preview turning the mode on: to someone who may change it, while
 * the scope has no flag of its own and, for a space, the instance's mode does not already cover it.
 */
export function pqcOnlyCanPreview(state: PqcOnlyState | null | undefined, spaceId: string | null): boolean {
    if (!state?.canChange) return false;
    if (!spaceId) return !state.instanceSince;
    const space = state.spaces?.find((s) => s.spaceId === spaceId);
    return !!space && !space.ownSince && !state.instanceSince;
}

// ── Chains ────────────────────────────────────────────────────────────────────

/** What the console knows of a CA for the chain walk. */
export interface PqcChainCa {
    id?: string;
    name?: string;
    parentCaId?: string | null;
    keyAlgorithm?: string | null;
    /** The CA list sets it when the parent is outside the caller's fence. */
    parentHidden?: boolean;
}

/**
 * Whether a CA and every CA above it in `cas` have keys the mode admits for a CA:
 * `postQuantum` when all do, `ownKey` when the CA's own key is classical, `chain` when a CA above
 * it is (`at` names it), and `unknown` when a key or a parent cannot be read from the list.
 */
export type PqcChainVerdict = { kind: 'postQuantum' } | { kind: 'ownKey' } | { kind: 'chain'; at: string } | { kind: 'unknown' };

export function pqcChainVerdict(cas: readonly PqcChainCa[], caId: string): PqcChainVerdict {
    const byId = new Map(cas.filter((c) => c.id).map((c) => [c.id!, c]));
    let current = byId.get(caId);
    if (!current) return { kind: 'unknown' };
    const seen = new Set<string>();
    let first = true;
    while (current) {
        if (seen.has(current.id!)) return { kind: 'unknown' };
        seen.add(current.id!);
        if (!current.keyAlgorithm) return { kind: 'unknown' };
        if (!isPqcOnlyCaKey(current.keyAlgorithm)) return first ? { kind: 'ownKey' } : { kind: 'chain', at: current.name ?? current.id! };
        first = false;
        if (current.parentHidden) return { kind: 'unknown' };
        if (!current.parentCaId) return { kind: 'postQuantum' };
        const parent = byId.get(current.parentCaId);
        if (!parent) return { kind: 'unknown' };
        current = parent;
    }
    return { kind: 'unknown' };
}

/** Whether the CA's own key or one above it is known to be classical. */
export const pqcChainClassical = (cas: readonly PqcChainCa[], caId: string): boolean => {
    const v = pqcChainVerdict(cas, caId);
    return v.kind === 'ownKey' || v.kind === 'chain';
};

// ── The preview and the switch ────────────────────────────────────────────────

/** The reason codes of the preview `acknowledged` does not name, in the preview's order. */
export function missingAcknowledgments(impact: Pick<PqcOnlyImpact, 'reasons'> | null | undefined, acknowledged: readonly string[]): string[] {
    const named = new Set(acknowledged.map((a) => a.trim().toLowerCase()));
    return (impact?.reasons ?? []).filter((r) => !named.has(r.toLowerCase()));
}

/** Whether every reason code of the preview is acknowledged, so turning on can be sent. */
export const allAcknowledged = (impact: Pick<PqcOnlyImpact, 'reasons'> | null | undefined, acknowledged: readonly string[]): boolean =>
    !!impact && missingAcknowledgments(impact, acknowledged).length === 0;

/** Above the preview when turning on was refused because what it would stop changed since the preview was read. */
export const PQC_ONLY_PREVIEW_CHANGED =
    'What turning PQC Only on would stop changed since the preview was read. The preview below is current: acknowledge the items it now lists, then turn PQC Only on again.';

/**
 * The current preview and the reason codes left to acknowledge, from a 409 answer to turning PQC
 * Only on whose preview went stale; null for any other error.
 */
export function stalePreviewOf(err: unknown): { impact: PqcOnlyImpact; missing: string[] } | null {
    const e = err as { status?: number; problem?: { raw?: unknown } } | null | undefined;
    if (e?.status !== 409) return null;
    const raw = e.problem?.raw as { missing?: unknown; impact?: unknown } | undefined;
    const impact = raw?.impact as PqcOnlyImpact | undefined;
    if (!impact || typeof impact !== 'object' || !Array.isArray(impact.reasons) || !Array.isArray(raw?.missing)) return null;
    return { impact, missing: (raw.missing as unknown[]).filter((m): m is string => typeof m === 'string') };
}

/** What stays ticked once the preview is replaced: the codes ticked before that the new preview still lists and the server did not name as missing. */
export function acknowledgedAfterStale(impact: Pick<PqcOnlyImpact, 'reasons'>, missing: readonly string[], acknowledged: readonly string[]): string[] {
    const lost = new Set(missing.map((m) => m.toLowerCase()));
    const listed = new Set(impact.reasons.map((r) => r.toLowerCase()));
    return acknowledged.filter((a) => listed.has(a.toLowerCase()) && !lost.has(a.toLowerCase()));
}

// ── Profiles ──────────────────────────────────────────────────────────────────

/** Where a certificate profile belongs: its bound CA's space, else its own; null is the instance, undefined unknown. */
export function certProfileOwner(
    profile: { certificateAuthorityId?: string | null; spaceId?: string | null },
    cas: ReadonlyArray<{ id?: string; spaceId?: string | null }>,
): string | null | undefined {
    if (profile.certificateAuthorityId) {
        const ca = cas.find((c) => c.id === profile.certificateAuthorityId);
        return ca ? (ca.spaceId ?? null) : undefined;
    }
    return profile.spaceId ?? null;
}

/** Whether a certificate profile is instance-wide: no space and no CA. */
export const isInstanceWideProfile = (profile: { certificateAuthorityId?: string | null; spaceId?: string | null }): boolean =>
    !profile.certificateAuthorityId && !profile.spaceId;

/**
 * What a profile editor makes of one option in a scope in the mode: `allowed` (post-quantum, or
 * the scope is not in the mode), `unused` (classical, already stored: kept and not used), or
 * `blocked` (classical, not stored: the server refuses to add it). Sizes are not algorithms and
 * are never blocked.
 */
export type PqcOptionState = 'allowed' | 'unused' | 'blocked';

export function pqcOptionState(inScope: boolean, stored: readonly string[], value: string): PqcOptionState {
    if (!inScope || isPqcOnlyAlgorithm(value)) return 'allowed';
    return stored.some((s) => s.trim().toLowerCase() === value.trim().toLowerCase()) ? 'unused' : 'blocked';
}

/**
 * Whether the mode holds an option of a profile editor, so it can be neither ticked nor unticked:
 * a classical algorithm or signature, and every size, which only RSA and ECDSA keys have.
 */
export const pqcOnlyHolds = (dim: KeyPolicyDimension, value: string): boolean => dim === 'sizes' || !isPqcOnlyAlgorithm(value);

/**
 * The editor state after a change that replaces every tick (a preset), with the classical entries
 * put back as they were before it. `ceiling` is pqcOnlyCeiling's: an entry it does not admit, as in
 * a profile moving into the scope, is not kept.
 */
export function keepHeld(before: KeyPolicyState, after: KeyPolicyState, ceiling: KeyPolicyLists): KeyPolicyState {
    const merge = (dim: 'algorithms' | 'signatures', catalog: readonly string[]) => catalog.filter((v) => (pqcOnlyHolds(dim, v)
        ? before[dim].includes(v) && parentAllows(ceiling, dim, v)
        : after[dim].includes(v)));
    return {
        ...after,
        algorithms: merge('algorithms', ALL_ALGORITHMS),
        signatures: merge('signatures', ALL_SIGNATURES),
        sizes: before.sizes,
        explicit: { ...after.explicit, sizes: before.explicit.sizes },
    };
}

const NONE = '\u0000none';

/**
 * The ceiling the mode puts on a profile editor's lists, in the shape of a parent's lists: every
 * post-quantum algorithm and signature of the catalog, plus what the profile already stores.
 * Sizes are left unrestricted.
 */
export function pqcOnlyCeiling(stored: KeyPolicyLists): KeyPolicyLists {
    const keep = (catalog: readonly string[], kept: readonly string[]) =>
        [...new Set([...catalog.filter(isPqcOnlyAlgorithm), ...kept.map((v) => v.trim()).filter(Boolean)])];
    return { algorithms: keep(ALL_ALGORITHMS, stored.algorithms), sizes: [], signatures: keep(ALL_SIGNATURES, stored.signatures) };
}

/**
 * Two ceilings as one: a value passes when both pass. An empty list of either is no restriction,
 * as parentAllows reads it; an intersection that leaves nothing holds a value no option matches,
 * so it never reads as unrestricted.
 */
export function combineCeilings(a: KeyPolicyLists | null | undefined, b: KeyPolicyLists | null | undefined): KeyPolicyLists | null {
    if (!a) return b ?? null;
    if (!b) return a;
    const one = (x: string[], y: string[]): string[] => {
        if (x.length === 0) return y;
        if (y.length === 0) return x;
        const lower = new Set(y.map((v) => v.trim().toLowerCase()));
        const both = x.filter((v) => lower.has(v.trim().toLowerCase()));
        return both.length > 0 ? both : [NONE];
    };
    return { algorithms: one(a.algorithms, b.algorithms), sizes: one(a.sizes, b.sizes), signatures: one(a.signatures, b.signatures) };
}

const EMPTY_LISTS: KeyPolicyLists = { algorithms: [], sizes: [], signatures: [] };

/** What a profile editor shows about PQC Only. */
export interface ProfilePqcView {
    /** The profile belongs to a scope in the mode: N8, and the editor's ceiling. */
    inScope: boolean;
    /** The lists counted as already stored: the profile's own while it stays in its scope, none on a create or a move. */
    stored: KeyPolicyLists;
    /** For an instance-wide profile outside the mode, the spaces in it (N9); empty otherwise. */
    spacesReadingThroughMode: string[];
}

/**
 * The PQC Only view of a certificate profile being edited: `current` is the form (its CA binding
 * and the profile's own space, null on a create), `stored` the profile as saved (null on a
 * create). A profile whose owning scope changes is judged as new to the scope it moves into.
 */
export function certProfilePqcView(
    state: PqcOnlyState | null | undefined,
    cas: ReadonlyArray<{ id?: string; spaceId?: string | null }>,
    current: { certificateAuthorityId?: string | null; spaceId?: string | null },
    stored: { certificateAuthorityId?: string | null; spaceId?: string | null; lists: KeyPolicyLists } | null,
): ProfilePqcView {
    const owner = certProfileOwner(current, cas);
    const inScope = owner !== undefined && isInPqcOnly(state, owner);
    const stays = !!stored && certProfileOwner(stored, cas) === owner;
    return {
        inScope,
        stored: stays ? stored!.lists : EMPTY_LISTS,
        spacesReadingThroughMode: !inScope && isInstanceWideProfile(current) ? spacesInPqcOnly(state) : [],
    };
}

/**
 * The PQC Only view of a signing profile: it belongs to the scope of the CA whose certificate it
 * issues from (`issuerId`, a certificate id). One no visible CA owns is not judged.
 */
export function signingProfilePqcView(
    state: PqcOnlyState | null | undefined,
    cas: ReadonlyArray<{ certificateId?: string | null; spaceId?: string | null }>,
    issuerId: string | null | undefined,
    stored: { issuerId?: string | null; algorithms: string[] } | null,
): ProfilePqcView {
    const ownerOf = (certificateId: string | null | undefined): string | null | undefined => {
        const ca = certificateId ? cas.find((c) => c.certificateId === certificateId) : undefined;
        return ca ? (ca.spaceId ?? null) : undefined;
    };
    const owner = ownerOf(issuerId);
    const inScope = owner !== undefined && isInPqcOnly(state, owner);
    const stays = !!stored && ownerOf(stored.issuerId) === owner;
    return {
        inScope,
        stored: stays ? { algorithms: stored!.algorithms, sizes: [], signatures: [] } : EMPTY_LISTS,
        spacesReadingThroughMode: [],
    };
}

/** Under a new profile's key lists in a scope in the mode while they are left empty. */
export const PQC_ONLY_NEW_PROFILE_NEEDS_KEYS = 'A new profile in a PQC Only scope must list its key algorithms. Choose Only these and tick the post-quantum ones.';

/**
 * Whether a request profile's bound CA is in a scope in the mode (R1). An unbound request profile
 * names no CA, so R1 does not describe it and this is false for it.
 */
export function requestProfileInPqcOnly(
    state: PqcOnlyState | null | undefined, cas: ReadonlyArray<{ id?: string; spaceId?: string | null }>, caId: string | null | undefined,
): boolean {
    if (!state) return false;
    if (!caId) return false;
    const ca = cas.find((c) => c.id === caId);
    return !!ca && isInPqcOnly(state, ca.spaceId ?? null);
}
