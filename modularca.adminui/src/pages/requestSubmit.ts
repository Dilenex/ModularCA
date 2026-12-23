import { CA_NOT_ISSUING_NOTICE } from './requestCaPicker';

/** How step 2 of the request form takes the key. */
export type RequestKeyTab = 'paste' | 'upload' | 'generate' | 'kem';

/** What the request form knows when it decides whether the request can be submitted. */
export interface RequestSubmitState {
    caChosen: boolean;
    /** The chosen CA issues nothing now, so the server would refuse the request. */
    caNotIssuing?: boolean;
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

/** Where in the form the first missing thing is, so the form can say it beside that field. */
export type RequestSubmitField = 'ca' | 'requestProfile' | 'certProfile' | 'signingProfile' | 'key' | 'fields' | 'validity';

/** The first thing the request still lacks, and the field it belongs to. */
export interface RequestSubmitBlock {
    field: RequestSubmitField;
    text: string;
}

/**
 * The first thing the request still lacks, in the order the page asks for it (the CA, which must be issuing, the
 * request profile, which decides the certificate profiles allowed, the certificate profile, the
 * signing profile, then the key, the fields and the validity), with the field it belongs to;
 * null when it can be submitted. The form says it beside that field and, with the step, beside
 * the submit button.
 */
export function requestSubmitBlock(s: RequestSubmitState): RequestSubmitBlock | null {
    const block = (field: RequestSubmitField, text: string): RequestSubmitBlock => ({ field, text });
    if (!s.caChosen) return block('ca', 'Choose a certificate authority.');
    if (s.caNotIssuing) return block('ca', CA_NOT_ISSUING_NOTICE);
    if (!s.requestProfileChosen) return block('requestProfile', 'Choose a request profile.');
    if (s.requestProfileLacksCertProfile) return block('certProfile', 'The request profile allows no certificate profile this CA can issue under. Ask an administrator to set one.');
    if (!s.certProfileChosen) return block('certProfile', 'Choose a certificate profile.');
    if (!s.signingProfileChosen) return block('signingProfile', 'Choose a signing profile.');
    switch (s.tab) {
        case 'paste': if (!s.hasCsr) return block('key', 'Paste a CSR.'); break;
        case 'upload': if (!s.hasCsr) return block('key', 'Choose a CSR file.'); break;
        case 'generate': if (!s.keyChosen) return block('key', 'Choose a key the profiles accept.'); break;
        case 'kem':
            if (!s.kemChallenge) return block('key', 'Get a challenge for your ML-KEM key.');
            if (s.kemExpired) return block('key', 'The challenge has expired. Get a new one.');
            if (!s.kemProof) return block('key', 'Paste the proof that answers the challenge.');
            break;
    }
    if (s.hasValidationErrors) return block('fields', 'Fix the certificate fields marked in error.');
    if (s.blockedUpnNames > 0) return block('fields', 'Remove the UPN name, or paste or upload a CSR that carries it.');
    if (s.notBefore && s.notAfter) {
        const from = new Date(s.notBefore).getTime();
        const to = new Date(s.notAfter).getTime();
        if (!Number.isNaN(from) && !Number.isNaN(to) && to <= from) return block('validity', 'Not After must be later than Not Before.');
    }
    return null;
}

/**
 * The first thing the request still lacks as a short sentence (`requestSubmitBlock`); null when
 * it can be submitted. The button is disabled exactly when this is not null (or a submission is
 * in flight), so the lines and the button cannot disagree.
 */
export function requestSubmitBlocker(s: RequestSubmitState): string | null {
    return requestSubmitBlock(s)?.text ?? null;
}

/**
 * The one-line summary beside the submit button: the step the missing thing is in, then what it
 * is, as "Step 1: Choose a request profile.". The full sentence also sits beside its field.
 *
 * @param block The first thing missing.
 * @param validityStep The number of the validity step, which follows the fields step when that is shown.
 */
export function requestSubmitSummary(block: RequestSubmitBlock, validityStep: number): string {
    const step = block.field === 'key' ? 2 : block.field === 'fields' ? 3 : block.field === 'validity' ? validityStep : 1;
    return `Step ${step}: ${block.text}`;
}
