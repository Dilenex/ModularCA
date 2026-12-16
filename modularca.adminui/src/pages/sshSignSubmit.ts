import type { SshSignFor } from './sshProfileType';

/** What the SSH Sign key form knows when it decides whether the key can be signed. */
export interface SshSignSubmitState {
    /** The chosen SSH CA key cannot sign (the notice above the form says why). */
    signBlocked: boolean;
    signFor: SshSignFor;
    /** A user of this console: whether one is chosen, how reading their login names went, and whether they may request. */
    userChosen: boolean;
    userState: 'idle' | 'loading' | 'refused' | 'failed';
    loginNamesRead: boolean;
    mayRequest: boolean;
    /** A service identity: whether a label is typed. */
    serviceLabel: boolean;
    requestProfileChosen: boolean;
    signingProfileChosen: boolean;
    certProfileChosen: boolean;
    publicKey: boolean;
    /** The login names ticked or typed, or the hostnames typed. */
    names: number;
    /** The problems listed above the button. */
    problems: number;
}

/**
 * The first thing the Sign key form still lacks, in the order the form asks for it, as a short
 * sentence for the line beside the Sign button; null when the key can be signed. The button is
 * disabled exactly when this is not null (or signing is in flight), so the line and the button
 * cannot disagree.
 */
export function sshSignBlocker(s: SshSignSubmitState): string | null {
    if (s.signBlocked) return 'The chosen CA key cannot sign. The notice above says why.';
    if (s.signFor === 'user') {
        if (!s.userChosen) return 'Choose a user.';
        if (s.userState === 'loading' || (s.userState === 'idle' && !s.loginNamesRead)) return 'Reading the user\'s login names.';
        if (s.userState === 'failed') return 'The user\'s login names could not be read.';
        if (s.userState === 'refused' || !s.mayRequest) return 'No certificate can be signed for this user.';
    }
    if (s.signFor === 'service' && !s.serviceLabel) return 'Type a label for the service identity.';
    if (!s.requestProfileChosen) return 'Choose a request profile.';
    if (!s.signingProfileChosen) return 'Choose a signing profile.';
    if (!s.certProfileChosen) return 'Choose a certificate profile.';
    if (!s.publicKey) return 'Paste the public key.';
    if (s.names === 0) {
        return s.signFor === 'user' ? 'Tick at least one login name.'
            : s.signFor === 'service' ? 'Type at least one login name.'
            : 'Type at least one hostname.';
    }
    if (s.problems > 0) return 'Fix the problems listed above.';
    return null;
}
