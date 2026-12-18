/**
 * The settings of one protocol on one CA, as the Protocol Configuration page edits them: the
 * form read from a configuration row, whether it has changed, the body a save sends, and the
 * words of its notices. No React and no DOM, so it can be tested; ProtocolConfig.tsx draws from it.
 */
import { ACME_CHALLENGE_OPTIONS, servedChallengeTypes } from './protocolConfigLoad';
import { takesProfiles } from './protocolTable';

/** The all-zero id: sent as a request profile, it sets none. Null or left out keeps the stored one. */
export const NO_REQUEST_PROFILE = '00000000-0000-0000-0000-000000000000';

/** What the settings form holds. Profile ids are '' for none. */
export interface ProtocolForm {
    enabled: boolean;
    signingProfileId: string;
    certProfileId: string;
    requestProfileId: string;
    estRequireClientCert: boolean;
    estHttpAuthEnabled: boolean;
    scepChallengeRequired: boolean;
    cmpRequireSignature: boolean;
    acmeRequireEab: boolean;
    /** The ticked challenge types, in the order of the boxes. Both are ticked when none is restricted. */
    acmeChallengeTypes: string[];
    acmeAllowPrivateAddressValidation: boolean;
    msaeAllowUsernameToken: boolean;
    msaeAllowKerberos: boolean;
}

/** The form for a protocol with no configuration yet: off, with each setting as the server would store it. */
export function emptyForm(): ProtocolForm {
    return {
        enabled: false, signingProfileId: '', certProfileId: '', requestProfileId: '',
        estRequireClientCert: false, estHttpAuthEnabled: false,
        scepChallengeRequired: true,
        cmpRequireSignature: false,
        acmeRequireEab: false, acmeChallengeTypes: [...ACME_CHALLENGE_OPTIONS], acmeAllowPrivateAddressValidation: false,
        msaeAllowUsernameToken: true, msaeAllowKerberos: false,
    };
}

/**
 * The ticked boxes for a saved "allowed challenge types" value: the served types it names, and
 * both when it names none, which is what the server does with it (no restriction).
 */
export function challengeBoxes(saved: unknown): string[] {
    const named = servedChallengeTypes(saved);
    return named ? named.split(',') : [...ACME_CHALLENGE_OPTIONS];
}

/**
 * The value a save sends for the ticked boxes: '' for both (no restriction), the one name for
 * one, and null for none, which the form refuses to save: the CA would offer no challenge.
 */
export function challengeValue(boxes: readonly string[]): string | null {
    const ticked = ACME_CHALLENGE_OPTIONS.filter((t) => boxes.includes(t));
    if (ticked.length === 0) return null;
    return ticked.length === ACME_CHALLENGE_OPTIONS.length ? '' : ticked.join(',');
}

/** The form for a configuration row as the server reports it; the empty form for none. */
export function formFromConfig(config: any): ProtocolForm {
    if (!config) return emptyForm();
    return {
        enabled: config.enabled === true,
        signingProfileId: config.signingProfileId || '',
        certProfileId: config.certProfileId || '',
        requestProfileId: config.requestProfileId || '',
        estRequireClientCert: config.estRequireClientCert ?? false,
        estHttpAuthEnabled: config.estHttpAuthEnabled ?? false,
        scepChallengeRequired: config.scepChallengeRequired ?? true,
        cmpRequireSignature: config.cmpRequireSignature ?? false,
        acmeRequireEab: config.acmeRequireEab ?? false,
        acmeChallengeTypes: challengeBoxes(config.acmeAllowedChallengeTypes),
        acmeAllowPrivateAddressValidation: config.acmeAllowPrivateAddressValidation ?? false,
        msaeAllowUsernameToken: config.msaeAllowUsernameToken ?? true,
        msaeAllowKerberos: config.msaeAllowKerberos ?? false,
    };
}

/** The fields a protocol's save sends, beyond the switch: the profiles, and its own settings. */
function fieldsOf(protocol: string): (keyof ProtocolForm)[] {
    const profiles: (keyof ProtocolForm)[] = takesProfiles(protocol) ? ['signingProfileId', 'certProfileId', 'requestProfileId'] : [];
    switch (protocol.toUpperCase()) {
        case 'EST': return [...profiles, 'estRequireClientCert', 'estHttpAuthEnabled'];
        case 'SCEP': return [...profiles, 'scepChallengeRequired'];
        case 'CMP': return [...profiles, 'cmpRequireSignature'];
        case 'ACME': return [...profiles, 'acmeRequireEab', 'acmeChallengeTypes', 'acmeAllowPrivateAddressValidation'];
        case 'MSAE': return [...profiles, 'msaeAllowUsernameToken', 'msaeAllowKerberos'];
        default: return profiles;
    }
}

/** Whether the form differs from what was loaded, in anything the protocol's save sends. */
export function formChanged(protocol: string, form: ProtocolForm, loaded: ProtocolForm): boolean {
    return (['enabled', ...fieldsOf(protocol)] as (keyof ProtocolForm)[]).some((key) => {
        const a = form[key];
        const b = loaded[key];
        if (Array.isArray(a) && Array.isArray(b)) return challengeValue(a) !== challengeValue(b);
        return a !== b;
    });
}

/**
 * Why the form cannot be saved as it is, or null: today only ACME with no challenge type
 * ticked, and MSAE with neither authentication method on. The server refuses the latter too.
 */
export function formProblem(protocol: string, form: ProtocolForm): string | null {
    const name = protocol.toUpperCase();
    if (name === 'ACME' && challengeValue(form.acmeChallengeTypes) === null)
        return 'Tick at least one challenge type: with none, the CA would offer no way to prove a name.';
    if (name === 'MSAE' && !form.msaeAllowUsernameToken && !form.msaeAllowKerberos)
        return 'At least one authentication method must stay enabled.';
    return null;
}

/**
 * The body a save sends: the switch, the profiles (null keeps a profile; the request profile is
 * the all-zero id for none), and the protocol's own settings. OCSP sends only its switch.
 */
export function requestBody(protocol: string, form: ProtocolForm): Record<string, unknown> {
    const body: Record<string, unknown> = { enabled: form.enabled };
    if (takesProfiles(protocol)) {
        body.signingProfileId = form.signingProfileId || null;
        body.certProfileId = form.certProfileId || null;
        body.requestProfileId = form.requestProfileId || NO_REQUEST_PROFILE;
    }
    switch (protocol.toUpperCase()) {
        case 'EST':
            body.estRequireClientCert = form.estRequireClientCert;
            body.estHttpAuthEnabled = form.estHttpAuthEnabled;
            break;
        case 'SCEP':
            body.scepChallengeRequired = form.scepChallengeRequired;
            break;
        case 'CMP':
            body.cmpRequireSignature = form.cmpRequireSignature;
            break;
        case 'ACME':
            body.acmeRequireEab = form.acmeRequireEab;
            // Always a string: '' removes a restriction, where null would leave the stored one.
            body.acmeAllowedChallengeTypes = challengeValue(form.acmeChallengeTypes) ?? '';
            body.acmeAllowPrivateAddressValidation = form.acmeAllowPrivateAddressValidation;
            break;
        case 'MSAE':
            body.msaeAllowUsernameToken = form.msaeAllowUsernameToken;
            body.msaeAllowKerberos = form.msaeAllowKerberos;
            break;
    }
    return body;
}

/** A request profile as the request profile list reports it. */
export interface RequestProfileChoice {
    id: string;
    name: string;
    certificateAuthorityId?: string | null;
}

/**
 * The request profiles a CA's protocol may use, as the server checks it: unbound ones, and those
 * bound to the CA. Sorted by name, ignoring case, in a new array.
 */
export function requestProfileChoices<T extends RequestProfileChoice>(profiles: readonly T[], caId: string): T[] {
    return profiles
        .filter((p) => !p.certificateAuthorityId || p.certificateAuthorityId === caId)
        .sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
}

/**
 * The amber notice for a protocol that is switched on with no request profile, saying what it
 * then accepts, as each protocol really behaves; null for OCSP, which issues nothing. `where`
 * names the CA: "this CA" on a CA's settings, "a new CA" on the defaults. Each notice is 20 to
 * 40 words.
 */
export function noRequestProfileNotice(protocol: string, where = 'this CA'): { title: string; detail: string } | null {
    const title = `${protocol.toUpperCase()} has no request profile`;
    switch (protocol.toUpperCase()) {
        case 'ACME':
            return { title, detail: `ACME on ${where} issues any name a client proves it controls, with no name rules and no approval. Choose a request profile to hold its requests to rules and approval.` };
        case 'EST':
            return { title, detail: `EST on ${where} issues the names a client asks for once they match the identity it authenticated with, with no name rules and no approval. Choose a request profile to add them.` };
        case 'SCEP':
            return { title, detail: `SCEP on ${where} accepts any names a client asks for and issues them without approval. Choose a request profile to hold its requests to name rules and approval.` };
        case 'CMP':
            return { title, detail: `CMP on ${where} accepts any names an authenticated client asks for and issues them without approval. Choose a request profile to hold its requests to name rules and approval.` };
        case 'MSAE':
            return { title, detail: 'A Windows request that names no template is issued without name rules or approval. Requests that name a template follow that template\'s request profile instead.' };
        default:
            return null;
    }
}

/** Whether the form shows the no-request-profile notice: the protocol is switched on, issues, and names none. */
export function lacksRequestProfileInForm(protocol: string, form: ProtocolForm): boolean {
    return takesProfiles(protocol) && form.enabled && !form.requestProfileId;
}

/**
 * What the CMP settings say about the CA's CMP signer, as the CA's own page does: nothing while
 * CMP is off or the CA has a signer; a warning when the CA certificate lacks digitalSignature, or
 * cannot be read, since OpenSSL-based clients then reject signed responses; and a plain line
 * when it carries it.
 */
export function cmpSignerNotice(args: { enabled: boolean; signerConfigured: boolean; carriesDigitalSignature: boolean | null | undefined }):
    | { tone: 'warning'; title: string; detail: string }
    | { tone: 'muted'; text: string }
    | null {
    if (!args.enabled || args.signerConfigured) return null;
    if (args.carriesDigitalSignature === true) {
        return {
            tone: 'muted',
            text: 'No CMP signing certificate: signature-protected responses are signed with the CA\'s own key. A CMP signer, issued on the CA\'s page, can be replaced without touching the CA.',
        };
    }
    return {
        tone: 'warning',
        title: 'No CMP signing certificate',
        detail: 'CMP responses are signed with the CA certificate, which OpenSSL-based clients reject. Shared-secret clients are unaffected. Issue a CMP signer on the CA\'s page, under Service Certificates on the Services tab.',
    };
}

/** What the client address field says when the server gives no address. */
export function missingAddressText(protocol: string, configured: boolean): string {
    if (!configured) return 'Shown once the configuration is saved.';
    return protocol.toUpperCase() === 'OCSP'
        ? 'This CA has no public base URL. Set one under CA Distribution, Service URLs.'
        : 'Not known here. Check the public domain under Settings.';
}
