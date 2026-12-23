/**
 * The CA picker of the certificate request form: which CAs it offers, which one it starts on,
 * and what the three profile pickers hold once a CA is chosen.
 *
 * The issuing CA is the first decision of a request, and it used to be made by accident, inside
 * the signing profile: a requester of two CAs could pair one CA's request profile with the
 * other's signing profile and learn of it on submit. The picker therefore opened empty with
 * several CAs. Since the profiles follow the chosen CA, that pairing cannot happen, and with
 * several CAs the picker starts on the default CA when it is offered: the CA new certificates
 * go to, shown as the first field. Everything here reads the lists the form
 * already loads; the rules are the server's submit check restated over the fields those lists
 * carry (`RequestProfileEnforcement.BindingAdmits` and `CertProfileScope.Admits`), and
 * `SelfServiceProfileListTests` holds the two sides equal for every CA of every kind of caller.
 */

import { caServiceState } from './disableWarnings';

/** A CA a request can be issued from. */
export interface RequestCa {
    id: string;
    name: string;
    /** The CA's space; null for an instance CA. */
    spaceId: string | null;
    /** Set when the CA issues nothing now: disabled itself, or held by its space or a CA above it. */
    outOfService?: 'disabled' | 'not issuing';
}

/** What the form says, and submission is held on, when the chosen CA is not issuing: the server's own words (`CaServiceRule.NotIssuing`). */
export const CA_NOT_ISSUING_NOTICE =
    'This CA is not issuing: it, the space that holds it, or a CA above it is disabled. It still answers revocation and status requests.';

/** A CA as the picker names it: "(default)" on the default CA, "(disabled)" or "(not issuing)" on one that issues nothing. */
export function requestCaLabel(ca: RequestCa, defaultCaId = ''): string {
    return `${ca.name}${ca.id === defaultCaId ? ' (default)' : ''}${ca.outOfService ? ` (${ca.outOfService})` : ''}`;
}

/** A signing profile row of either list, as far as the picker reads it. */
export interface SigningProfileRow {
    id: string;
    name?: string | null;
    isDefault?: boolean;
    /** The live CA the profile issues from; null or absent when it has no issuer. */
    caId?: string | null;
    caName?: string | null;
    caSpaceId?: string | null;
    /** Whether that CA is the default CA for new certificates (flagged default and enabled). */
    caIsDefault?: boolean;
    /** Whether that CA is enabled itself, and whether it issues. The self-service list holds only CAs that issue and leaves both out. */
    caIsEnabled?: boolean | null;
    caIssuing?: boolean | null;
}

/** A request profile row, as far as the picker reads it. */
export interface RequestProfileRow {
    id: string;
    /** The CA the profile is bound to; null or absent when it is unbound. */
    certificateAuthorityId?: string | null;
}

/** A certificate profile with its own scope: no space and no CA is instance-wide. */
export interface ScopedCertProfile {
    id: string;
    name: string;
    spaceId?: string | null;
    certificateAuthorityId?: string | null;
}

/** The console's scope, as far as the picker reads it (`Scope` in `scope.ts` fits). */
export type PickerScope =
    | { kind: 'all' }
    | { kind: 'mine' }
    | { kind: 'space'; spaceId: string }
    | { kind: 'ca'; caId: string };

/** What the three profile pickers hold. */
export interface ProfileSelections {
    caId: string;
    requestProfileId: string;
    signingProfileId: string;
    certProfileId: string;
}

/**
 * The CAs the caller can request from: the CA of each listed signing profile, once each, by
 * name. A signing profile with no issuer names no CA and adds none, so it never reaches the
 * form. `canUse` leaves out a CA whose signing profiles the caller can see and not submit
 * against; the self-service list holds only what can be submitted against and needs none.
 */
export function requestCas(signingProfiles: SigningProfileRow[], canUse?: (caId: string) => boolean): RequestCa[] {
    const seen = new Map<string, RequestCa>();
    for (const p of signingProfiles) {
        if (!p.caId || seen.has(p.caId)) continue;
        if (canUse && !canUse(p.caId)) continue;
        const { status } = caServiceState({ isEnabled: p.caIsEnabled, issuing: p.caIssuing });
        seen.set(p.caId, {
            id: p.caId, name: p.caName || p.caId, spaceId: p.caSpaceId ?? null,
            ...(status === 'enabled' ? {} : { outOfService: status === 'disabled' ? 'disabled' as const : 'not issuing' as const }),
        });
    }
    return [...seen.values()].sort((a, b) => a.name.localeCompare(b.name) || a.id.localeCompare(b.id));
}

/**
 * The CAs the picker offers under the console's scope: that CA under a CA scope, the space's
 * CAs under a space scope, every one under "all CAs" and in self-service.
 */
export function casInScope(cas: RequestCa[], scope: PickerScope): RequestCa[] {
    switch (scope.kind) {
        case 'ca': return cas.filter(c => c.id === scope.caId);
        case 'space': return cas.filter(c => c.spaceId === scope.spaceId);
        default: return cas;
    }
}

/** The default CA as the signing profile rows name it; '' when none says so (or the server predates the flag). */
export function defaultRequestCaId(signingProfiles: SigningProfileRow[]): string {
    return signingProfiles.find(p => p.caIsDefault && p.caId)?.caId ?? '';
}

/**
 * The CA the picker holds after the offered CAs changed (the lists arrived, or the scope
 * switcher moved): the only one when one is offered, which covers a caller with one CA, a
 * console scoped to a CA and a badge that leaves one; otherwise the current choice while it is
 * still offered; otherwise `defaultCaId` when it is offered, so a CA the caller cannot request
 * from or the scope leaves out is never the start; otherwise none. The form passes '' as
 * `defaultCaId` once the requester has used the picker, so their choice, an empty one included,
 * stands.
 */
export function settleCa(current: string, offered: RequestCa[], defaultCaId = ''): string {
    if (offered.length === 1) return offered[0].id;
    if (offered.some(c => c.id === current)) return current;
    return defaultCaId && offered.some(c => c.id === defaultCaId) ? defaultCaId : '';
}

/** The signing profiles of one CA; none while no CA is chosen. */
export function signingProfilesOf<T extends SigningProfileRow>(signingProfiles: T[], caId: string): T[] {
    return caId ? signingProfiles.filter(p => p.caId === caId) : [];
}

/** The CA's signing profile a request starts on: the one flagged default, failing that its first; '' when it has none. */
export function defaultSigningProfileId(signingProfiles: SigningProfileRow[], caId: string): string {
    const own = signingProfilesOf(signingProfiles, caId);
    return (own.find(p => p.isDefault) ?? own[0])?.id ?? '';
}

/** The request profiles that go with one CA: those bound to it and the unbound ones; none while no CA is chosen. */
export function requestProfilesOf<T extends RequestProfileRow>(requestProfiles: T[], caId: string): T[] {
    return caId ? requestProfiles.filter(p => !p.certificateAuthorityId || p.certificateAuthorityId === caId) : [];
}

/**
 * Whether the CA may issue under the certificate profile: an instance-wide profile fits every
 * CA; any other only a CA of its own space (the instance, for no space) and, when it is bound
 * to a CA, only that CA.
 */
export function caAdmitsCertProfile(profile: ScopedCertProfile, ca: RequestCa): boolean {
    const profileSpace = profile.spaceId ?? null;
    const profileCa = profile.certificateAuthorityId ?? null;
    if (profileSpace === null && profileCa === null) return true;
    return profileSpace === ca.spaceId && (profileCa === null || profileCa === ca.id);
}

/** The certificate profiles the CA admits, in their order; none while no CA is chosen. */
export function certProfilesOf<T extends ScopedCertProfile>(certProfiles: T[], ca: RequestCa | null | undefined): T[] {
    return ca ? certProfiles.filter(p => caAdmitsCertProfile(p, ca)) : [];
}

/**
 * What the profile pickers hold right after a CA is chosen, whatever they held before: no
 * request profile, the CA's default signing profile, no certificate profile. Choosing no CA
 * empties all three.
 */
export function selectionsForCa(caId: string, signingProfiles: SigningProfileRow[]): ProfileSelections {
    return { caId, requestProfileId: '', signingProfileId: defaultSigningProfileId(signingProfiles, caId), certProfileId: '' };
}

/**
 * Self-service: the request profiles that go with the CA split into those a request can be made
 * under there, which name at least one certificate profile the CA admits, and those it cannot,
 * which the server refuses on submission. None either way while no CA is chosen.
 */
export function splitUsableRequestProfiles<T extends RequestProfileRow & { certProfiles?: ScopedCertProfile[] }>(
    profiles: T[], ca: RequestCa | null | undefined): { usable: T[]; unusable: T[] } {
    if (!ca) return { usable: [], unusable: [] };
    const usable: T[] = [];
    const unusable: T[] = [];
    for (const p of profiles) (certProfilesOf(p.certProfiles ?? [], ca).length > 0 ? usable : unusable).push(p);
    return { usable, unusable };
}

/**
 * The management console's form: the request profiles that go with the CA split as self-service
 * splits them (splitUsableRequestProfiles), by the server's rule for a request by hand. One that
 * designates certificate profiles (`designatedCertProfileIds`, inheritance applied) takes only
 * those, so it can be used on the CA only when one of them is among `issuable`, the profiles the
 * CA may issue under; one that designates none takes any profile from an operator. Everything is
 * usable while the certificate profile list is not known (`issuable` null). None either way while
 * no CA is chosen.
 */
export function splitDesignatedRequestProfiles<T extends RequestProfileRow & { designatedCertProfileIds?: string[] | null }>(
    profiles: T[], ca: RequestCa | null | undefined, issuable: readonly { id: string }[] | null): { usable: T[]; unusable: T[] } {
    if (!ca) return { usable: [], unusable: [] };
    if (!issuable) return { usable: [...profiles], unusable: [] };
    const ids = new Set(issuable.map((p) => p.id));
    const usable: T[] = [];
    const unusable: T[] = [];
    for (const p of profiles) {
        const designated = p.designatedCertProfileIds ?? [];
        (designated.length === 0 || designated.some((id) => ids.has(id)) ? usable : unusable).push(p);
    }
    return { usable, unusable };
}
