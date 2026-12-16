/** How step 2 of the request form takes the key. */
export type RequestKeyTab = 'paste' | 'upload' | 'generate' | 'kem';

/** What the request form knows when it decides whether the request can be submitted. */
export interface RequestSubmitState {
    caChosen: boolean;
    requestProfileChosen: boolean;
    signingProfileChosen: boolean;
    certProfileChosen: boolean;
    /** Only the designated certificate profiles are offered, and the request profile designates none the CA can issue under. */
    requestProfileLacksCertProfile: boolean;
    tab: RequestKeyTab;
    /** A CSR has been pasted or loaded from a file. */
    hasCsr: boolean;
    /** Generate Key Pair: a key the profiles accept is chosen. */
    keyChosen: boolean;
    /** I Have an ML-KEM Key: the challenge, whether it has expired, and whether a well-formed proof is pasted. */
    kemChallenge: boolean;
    kemExpired: boolean;
    kemProof: boolean;
    hasValidationErrors: boolean;
    /** UPN names that cannot be requested with a server-generated key from here. */
    blockedUpnNames: number;
    /** The validity window's local values; empty when the form shows none or a field is left empty. */
    notBefore: string;
    notAfter: string;
}

/**
 * The first thing the request still lacks, in the order the page asks for it, as a short
 * sentence for the line beside the submit button; null when it can be submitted. The button is
 * disabled exactly when this is not null (or a submission is in flight), so the line and the
 * button cannot disagree.
 */
export function requestSubmitBlocker(s: RequestSubmitState): string | null {
    if (!s.caChosen) return 'Choose a certificate authority.';
    if (!s.requestProfileChosen) return 'Choose a request profile.';
    if (!s.signingProfileChosen) return 'Choose a signing profile.';
    if (s.requestProfileLacksCertProfile) return 'The request profile allows no certificate profile this CA can issue under.';
    if (!s.certProfileChosen) return 'Choose a certificate profile.';
    switch (s.tab) {
        case 'paste': if (!s.hasCsr) return 'Paste a CSR.'; break;
        case 'upload': if (!s.hasCsr) return 'Choose a CSR file.'; break;
        case 'generate': if (!s.keyChosen) return 'Choose a key the profiles accept.'; break;
        case 'kem':
            if (!s.kemChallenge) return 'Get a challenge for your ML-KEM key.';
            if (s.kemExpired) return 'The challenge has expired. Get a new one.';
            if (!s.kemProof) return 'Paste the proof that answers the challenge.';
            break;
    }
    if (s.hasValidationErrors) return 'Fix the certificate fields marked in error.';
    if (s.blockedUpnNames > 0) return 'Remove the UPN name, or paste or upload a CSR that carries it.';
    if (s.notBefore && s.notAfter) {
        const from = new Date(s.notBefore).getTime();
        const to = new Date(s.notAfter).getTime();
        if (!Number.isNaN(from) && !Number.isNaN(to) && to <= from) return 'Not After must be later than Not Before.';
    }
    return null;
}
