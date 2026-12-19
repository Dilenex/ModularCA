/**
 * How a request profile is named in a picker, so every page marks the same things the same way:
 * "(approval)" when its requests wait for an approver, "(this CA)" when it is bound to the CA the
 * picker is for. No React and no DOM, so it can be tested.
 */

/** A request profile as a picker needs it. */
export interface LabeledRequestProfile {
    name: string;
    requireApproval?: boolean | null;
}

/**
 * The option text of a request profile: its name, then its markers in one bracket, e.g.
 * "Code Signing (approval)" or "Code Signing (approval, this CA)".
 */
export function requestProfileOptionLabel(profile: LabeledRequestProfile, options: { thisCa?: boolean } = {}): string {
    const marks = [profile.requireApproval ? 'approval' : null, options.thisCa ? 'this CA' : null].filter((m): m is string => !!m);
    return marks.length > 0 ? `${profile.name} (${marks.join(', ')})` : profile.name;
}
