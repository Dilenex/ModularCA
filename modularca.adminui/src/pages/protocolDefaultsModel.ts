/**
 * The defaults a protocol starts with on a new CA (ProtocolDefaults.tsx draws from this): the
 * profiles that may be a default for the scope, the form and what a save sends, and the words.
 * No React and no DOM, so it can be tested.
 */
import { Capabilities } from '@shared/generated';
import { can, canAtSpace, type EffectiveCapabilities } from '../authz';
import { NO_REQUEST_PROFILE } from './protocolSettingsForm';

/**
 * Whether the viewer may read and set the defaults for new CAs of a scope, as the server decides
 * (AdminProtocolDefaultsController): the instance's (`spaceId` null) need a system administrator;
 * a space's, a system administrator or a holder of ca.manage across that space, at system scope
 * or space-wide. Holding ca.manage on one CA of the space is not enough.
 */
export function mayEditProtocolDefaults(caps: EffectiveCapabilities | null | undefined, spaceId: string | null): boolean {
    return can(caps, Capabilities.SystemManage) || (!!spaceId && canAtSpace(caps, Capabilities.CaManage, spaceId));
}

/** One protocol's default, as GET /api/v1/admin/protocol-defaults reports it. */
export interface ProtocolDefault {
    protocol: string;
    enabled: boolean;
    /** The profile a new CA would get: the stored one, or the built-in choice. */
    certProfileId: string | null;
    certProfileName: string | null;
    /** The profile the deciding row names; null when it leaves the choice to the built-in rule. */
    storedCertProfileId: string | null;
    source: 'space' | 'instance' | 'builtIn';
    takesProfile: boolean;
    /**
     * The profile the deciding row names when it can no longer be a default, so a new CA gets
     * the built-in choice instead; the row itself is unchanged. Null or absent otherwise.
     */
    setAsideCertProfileName?: string | null;
    /** The request profile a new CA's protocol holds its requests to; null for none. */
    requestProfileId?: string | null;
    requestProfileName?: string | null;
    /**
     * The request profile the deciding row names when it is bound to a CA now and so cannot be a
     * default, so a new CA gets none; the row itself is unchanged. Null or absent otherwise.
     */
    setAsideRequestProfileName?: string | null;
    /** The profile a new CA would get is the one the request profile designates, not the built-in rule's. */
    certProfileFromRequestProfile?: boolean;
}

/** A certificate profile as the profile list reports it. */
export interface DefaultableProfile {
    id: string;
    name: string;
    isCaProfile?: boolean;
    spaceId?: string | null;
    certificateAuthorityId?: string | null;
    /**
     * The server keeps it for the system's own certificates: found by name, named by a CA for
     * its timestamp signer, OCSP responder or CMP signer, or listing time stamping or OCSP signing.
     */
    isInfrastructure?: boolean;
}


/**
 * The profiles that may be a default for the scope: for end-entity certificates, bound to no
 * CA, not an infrastructure profile (as the server marks it, by role and kind; it refuses one
 * too), and instance-wide or of the space itself. Sorted by name, ignoring case, in a new
 * array: the one given is left as it was.
 */
export function defaultableProfiles<T extends DefaultableProfile>(profiles: readonly T[], spaceId: string | null): T[] {
    return profiles
        .filter((p) => !p.isCaProfile
            && !p.certificateAuthorityId
            && !p.isInfrastructure
            && (!p.spaceId || p.spaceId === spaceId))
        .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

/**
 * The profiles a CA's protocol may issue under, as its card offers them: every profile but an
 * infrastructure one, which the server refuses there too. The order given is kept.
 */
export function issuableCertProfiles<T extends Pick<DefaultableProfile, 'isInfrastructure'>>(profiles: readonly T[]): T[] {
    return profiles.filter((p) => !p.isInfrastructure);
}

/**
 * The amber notice for a stored default whose profile can no longer be one, so new CAs get the
 * built-in choice; null when nothing is set aside. Between 20 and 40 words.
 */
export function setAsideNotice(item: Pick<ProtocolDefault, 'protocol' | 'setAsideCertProfileName'>): { title: string; detail: string } | null {
    const name = item.setAsideCertProfileName;
    if (!name) return null;
    return {
        title: `The stored ${item.protocol} default is not used`,
        detail: `"${name}" is kept for the system's own certificates or no longer fits this scope, so new CAs get the built-in choice instead. Choose another profile, then save.`,
    };
}

/** Where the default shown comes from, in a sentence. */
export function sourceLine(source: ProtocolDefault['source'], spaceName: string | null): string {
    if (source === 'space') return `Set for ${spaceName ?? 'this space'}.`;
    if (source === 'instance') {
        return spaceName
            ? `${spaceName} has none of its own: the instance's default applies.`
            : 'Set for the instance.';
    }
    return 'Nothing is set: the built-in rule applies.';
}

/**
 * The label of the "leave it to the built-in rule" choice, naming the profile a new CA would get:
 * the request profile's default when it leads, else the built-in rule's. `changedLead` is for a
 * form whose request profile differs from the stored one: the name of that request profile's
 * default (null when it has none the scope can use); left out, the server's answer is used.
 */
export function builtInChoiceLabel(item: ProtocolDefault, changedLead?: string | null): string {
    if (changedLead !== undefined)
        return changedLead ? `Built-in choice (${changedLead}, the request profile's default)` : 'Built-in choice';
    if (item.storedCertProfileId || !item.certProfileName) return 'Built-in choice';
    return item.certProfileFromRequestProfile
        ? `Built-in choice (${item.certProfileName}, the request profile's default)`
        : `Built-in choice (${item.certProfileName})`;
}

/** What the remove button says, or null when there is no row of the scope's own to remove. */
export function removeLabel(source: ProtocolDefault['source'], spaceId: string | null): string | null {
    if (spaceId && source === 'space') return "Use the instance's default";
    if (!spaceId && source === 'instance') return 'Use the built-in rule';
    return null;
}

/** A request profile as the request profile list reports it. */
export interface DefaultableRequestProfile {
    id: string;
    name: string;
    certificateAuthorityId?: string | null;
    /** Whether its requests wait for an approver; marked "(approval)" in the picker. */
    requireApproval?: boolean | null;
    /** Its default certificate profile, inheritance applied. */
    effectiveDefaultCertProfileId?: string | null;
    /** The certificate profiles it allows, inheritance applied, default first; empty when it allows any. */
    designatedCertProfileIds?: string[] | null;
}

/**
 * The request profiles that may be a default: the unbound ones, since a CA that does not exist
 * yet is bound to nothing, as the server checks it. Sorted by name, ignoring case, in a new array.
 */
export function defaultableRequestProfiles<T extends DefaultableRequestProfile>(profiles: readonly T[]): T[] {
    return profiles
        .filter((p) => !p.certificateAuthorityId)
        .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

/**
 * The amber notice for a stored default whose request profile is bound to a CA now, so new CAs
 * get none; null when nothing is set aside. Between 20 and 40 words.
 */
export function setAsideRequestNotice(item: Pick<ProtocolDefault, 'protocol' | 'setAsideRequestProfileName'>): { title: string; detail: string } | null {
    const name = item.setAsideRequestProfileName;
    if (!name) return null;
    return {
        title: `The stored ${item.protocol} request profile is not used`,
        detail: `"${name}" is bound to a CA now, and a default can name only an unbound request profile, so new CAs get none. Choose another request profile, or none, then save.`,
    };
}

/** What the defaults form holds; '' for no profile. */
export interface DefaultsForm {
    enabled: boolean;
    certProfileId: string;
    requestProfileId: string;
}

/** The form for a default as the server reports it: the profiles the deciding row itself names. */
export function defaultsFormOf(item: ProtocolDefault): DefaultsForm {
    return { enabled: item.enabled, certProfileId: item.storedCertProfileId ?? '', requestProfileId: item.requestProfileId ?? '' };
}

/** Whether the form differs from what was loaded. */
export function defaultsFormChanged(form: DefaultsForm, loaded: DefaultsForm): boolean {
    return form.enabled !== loaded.enabled || form.certProfileId !== loaded.certProfileId || form.requestProfileId !== loaded.requestProfileId;
}

/**
 * The body of a save for the scope: the switch, and for a protocol that issues, the certificate
 * profile (null for the built-in choice) and the request profile (the all-zero id for none).
 */
export function defaultsBody(spaceId: string | null, form: DefaultsForm, takesProfile: boolean): Record<string, unknown> {
    return takesProfile
        ? { spaceId, enabled: form.enabled, certProfileId: form.certProfileId || null, requestProfileId: form.requestProfileId || NO_REQUEST_PROFILE }
        : { spaceId, enabled: form.enabled };
}
