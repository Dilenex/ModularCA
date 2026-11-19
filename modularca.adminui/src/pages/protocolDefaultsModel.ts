/**
 * The defaults a protocol starts with on a new CA (ProtocolDefaults.tsx draws from this): the
 * scope the Space dropdown names, the profiles that may be a default for it, and the words.
 * No React and no DOM, so it can be tested.
 */
import { NO_SPACE } from './protocolMapModel';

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
}

/** A certificate profile as the profile list reports it. */
export interface DefaultableProfile {
    id: string;
    name: string;
    isCaProfile?: boolean;
    spaceId?: string | null;
    certificateAuthorityId?: string | null;
}

/**
 * The profiles the application finds by name for its own certificates; none may be a default
 * (SystemCertProfiles on the server, which refuses them too).
 */
export const SYSTEM_PROFILE_NAMES: readonly string[] = [
    'TSA Certificate Profile', 'OCSP Responder Certificate Profile', 'CMP Signer Certificate Profile',
    'Web TLS Certificate Profile', 'Main CA Certificate Profile',
];

/**
 * The space whose defaults are shown, from the Space dropdown: null, the instance, for "All
 * spaces" and for "No space" (a CA with no space is an instance CA).
 */
export function defaultsScope(spaceFilter: string): string | null {
    return !spaceFilter || spaceFilter === NO_SPACE ? null : spaceFilter;
}

/**
 * The profiles that may be a default for the scope: for end-entity certificates, bound to no
 * CA, not a system profile, and instance-wide or of the space itself. Sorted by name, ignoring
 * case, in a new array: the one given is left as it was.
 */
export function defaultableProfiles<T extends DefaultableProfile>(profiles: readonly T[], spaceId: string | null): T[] {
    return profiles
        .filter((p) => !p.isCaProfile
            && !p.certificateAuthorityId
            && !SYSTEM_PROFILE_NAMES.includes(p.name)
            && (!p.spaceId || p.spaceId === spaceId))
        .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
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

/** The label of the "leave it to the built-in rule" choice, naming the profile that rule picks now. */
export function builtInChoiceLabel(item: ProtocolDefault): string {
    return !item.storedCertProfileId && item.certProfileName
        ? `Built-in choice (${item.certProfileName})`
        : 'Built-in choice';
}

/** What the remove button says, or null when there is no row of the scope's own to remove. */
export function removeLabel(source: ProtocolDefault['source'], spaceId: string | null): string | null {
    if (spaceId && source === 'space') return "Use the instance's default";
    if (!spaceId && source === 'instance') return 'Use the built-in rule';
    return null;
}
