/**
 * The settings of one protocol on one CA, as the Protocol Configuration page edits them: the
 * form read from a configuration row, whether it has changed, the body a save sends, and the
 * words of its notices. No React and no DOM, so it can be tested; ProtocolConfig.tsx draws from it.
 */
import { advisoriesOf, isBlockingAdvisory } from './protocolAdvisories';
import { ACME_CHALLENGE_OPTIONS, servedChallengeTypes } from './protocolConfigLoad';
import { takesProfiles, type CellState } from './protocolTable';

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
    /** Whether its requests wait for an approver; marked "(approval)" in the picker. */
    requireApproval?: boolean | null;
    /** Its default certificate profile, inheritance applied. */
    effectiveDefaultCertProfileId?: string | null;
    /** The certificate profiles it allows, inheritance applied, default first; empty when it allows any. */
    designatedCertProfileIds?: string[] | null;
}

/** A certificate profile as the certificate profile list reports it. */
export interface CertProfileChoice {
    id: string;
    name: string;
}

/**
 * Whether the request profile leads the certificate profile for the protocol: ACME, EST, SCEP and
 * CMP, as the server holds a saved pair to it. MSAE templates name their own pair.
 */
export function requestProfileLeads(protocol: string): boolean {
    return ['ACME', 'EST', 'SCEP', 'CMP'].includes(protocol.toUpperCase());
}

/** The certificate profiles the request profile allows; null when it allows any, or is not known. */
function designatedOf(requestProfile: RequestProfileChoice | null | undefined): string[] | null {
    const ids = requestProfile?.designatedCertProfileIds;
    return Array.isArray(ids) && ids.length > 0 ? ids : null;
}

/**
 * The certificate profiles the picker offers with this request profile chosen: those it allows,
 * or all of them when it allows any, names none, or the protocol does not follow it. The order
 * given is kept.
 */
export function certProfilesFor<T extends CertProfileChoice>(protocol: string, profiles: readonly T[], requestProfile: RequestProfileChoice | null | undefined): T[] {
    const designated = requestProfileLeads(protocol) ? designatedOf(requestProfile) : null;
    return designated ? profiles.filter((p) => designated.includes(p.id)) : [...profiles];
}

/**
 * The certificate profile the form takes when a request profile is chosen: the request profile's
 * default when it is offered, else the first it allows that is offered, else the current one.
 * `offered` is what the picker offers (certProfilesFor). A protocol that does not follow its
 * request profile keeps the current one.
 */
export function leadCertProfile(protocol: string, current: string, requestProfile: RequestProfileChoice | null | undefined, offered: readonly CertProfileChoice[]): string {
    if (!requestProfileLeads(protocol) || !requestProfile) return current;
    const preferred = [requestProfile.effectiveDefaultCertProfileId, ...(designatedOf(requestProfile) ?? [])];
    return preferred.find((id) => !!id && offered.some((p) => p.id === id)) ?? current;
}

/**
 * What a protocol on a CA does with its stored settings, for the words of its notices: `issues`
 * (switched on, nothing stops it), `cannotRun` (switched on, stopped by a blocking advisory),
 * `off` (switched off, or not configured), `default` (a default for new CAs, not a CA's), or
 * `unsaved` (a pair the form holds and has not saved).
 */
export type PairState = 'issues' | 'cannotRun' | 'off' | 'default' | 'unsaved';

/**
 * The state of a protocol's stored configuration row, as the table's cell reads it: off when
 * there is no row or it is switched off, cannotRun when a blocking advisory stops it, else on.
 */
export function configRunState(config: any): CellState {
    if (!config?.enabled) return 'off';
    return advisoriesOf(config).some(isBlockingAdvisory) ? 'cannotRun' : 'on';
}

/** The PairState of a CA's protocol in a given cell state. */
export const pairStateOf = (state: CellState): PairState => (state === 'on' ? 'issues' : state);

/**
 * The words of the amber notice for a protocol set to a certificate profile its request profile
 * does not allow, the one wording the Protocol Configuration panel, Needs attention and System
 * Health share. Every enrollment under such a pair is refused, and saving one is refused (MCA-CFG-022).
 * `lead` names the profile to choose. `whereInTitle` names the CA in the title too, for a list of
 * many CAs. Each notice is 20 to 40 words.
 */
export function pairNoticeWords(args: {
    protocol: string;
    where: string;
    current: string | null;
    requestProfileName: string;
    lead: string | null;
    state?: PairState;
    whereInTitle?: boolean;
}): { title: string; detail: string } {
    const { protocol, where, current, requestProfileName, lead, state = 'issues', whereInTitle = false } = args;
    const name = protocol.toUpperCase();
    const subject = whereInTitle ? `${name} on ${where}` : name;
    const title = state === 'default'
        ? `${subject} defaults to a profile its request profile does not allow`
        : `${subject} is set to a profile its request profile does not allow`;
    const verb = state === 'default' ? 'defaults to' : state === 'unsaved' ? 'would be set to' : 'is set to';
    return {
        title,
        detail: `${name} on ${where} ${verb} ${current ? `"${current}"` : 'a certificate profile'}, which "${requestProfileName}" does not allow. ${pairNow(name, state)} `
            + `Choose ${lead ? `"${lead}"` : 'an allowed profile'} under Certificate Profile, then save.`,
    };
}

/** What the pair does now, in one sentence: every enrollment under it is refused. */
function pairNow(name: string, state: PairState): string {
    if (state === 'unsaved') return 'It cannot be saved, since every enrollment under it would be refused.';
    if (state === 'off') return `${name} is off; once switched on, every enrollment would be refused.`;
    if (state === 'default') return 'New CAs get this pair, and refuse every enrollment under it, until it is changed.';
    return 'Every enrollment is refused until the certificate profile is changed.';
}

/**
 * The amber notice for a pair the request profile does not allow; null when it allows the pair,
 * the protocol does not follow it, or nothing is known. Worded by pairNoticeWords; `state` is
 * `unsaved` while the form holds a pair other than the stored one. `storedRefusal` is the server's sentence for the stored pair
 * (`certProfileNotAllowed`); when the request profile list could not be read and the form still
 * holds that pair, it says the pair is not allowed and `stored` (the stored row's names and its
 * `allowedCertProfileNames`) words the notice. `where` names the CA as noRequestProfileNotice does.
 */
export function requestProfilePairNotice(args: {
    protocol: string;
    certProfileId: string;
    requestProfile: RequestProfileChoice | null | undefined;
    certProfiles: readonly CertProfileChoice[];
    storedRefusal?: string | null;
    stored?: { requestProfileName?: string | null; certProfileName?: string | null; allowedCertProfileNames?: readonly string[] | null };
    where?: string;
    state?: PairState;
}): { title: string; detail: string } | null {
    const { protocol, certProfileId, requestProfile, certProfiles, storedRefusal, stored, where = 'this CA', state = 'issues' } = args;
    if (!requestProfileLeads(protocol) || !certProfileId) return null;
    const nameOf = (id: string | null | undefined) => certProfiles.find((p) => p.id === id)?.name ?? null;
    const current = nameOf(certProfileId);
    if (!requestProfile) {
        if (!storedRefusal || !stored?.requestProfileName) return null;
        return pairNoticeWords({
            protocol, where, current: current ?? stored.certProfileName ?? null, requestProfileName: stored.requestProfileName,
            lead: stored.allowedCertProfileNames?.[0] ?? null, state,
        });
    }
    const designated = designatedOf(requestProfile);
    if (!designated || designated.includes(certProfileId)) return null;
    const lead = nameOf(requestProfile.effectiveDefaultCertProfileId) ?? designated.map(nameOf).find((n): n is string => !!n) ?? null;
    return pairNoticeWords({ protocol, where, current, requestProfileName: requestProfile.name, lead, state });
}

/**
 * The request profiles of a CA's protocol picker in two groups: those designated for the
 * protocol (`designatedIds`, the protocol's default request profile for the CA's scope) first,
 * then every other one the server accepts. Nothing is left out; the order given is kept in each.
 */
export function groupRequestProfiles<T extends Pick<RequestProfileChoice, 'id'>>(profiles: readonly T[], designatedIds: readonly string[]): { designated: T[]; others: T[] } {
    const designated = profiles.filter((p) => designatedIds.includes(p.id));
    return { designated, others: profiles.filter((p) => !designatedIds.includes(p.id)) };
}

/**
 * The hint under a CA's Request Profile picker when it lists a profile under "Designated for":
 * what that group is, in the words the docs use (Profiles and Protocol Config in the admin guide).
 */
export function designatedRequestProfileHint(protocol: string): string {
    return `Designated for ${protocol} is the request profile Defaults for New CAs sets for ${protocol} in this CA's space, else the instance's. Any listed profile may be chosen.`;
}

/**
 * The request profile designated for each protocol, by protocol in upper case, from the answer
 * of GET /api/v1/admin/protocol-defaults: the default a new CA of the scope would get. A
 * protocol with none is left out.
 */
export function designatedRequestProfiles(defaults: any): Record<string, string> {
    const out: Record<string, string> = {};
    for (const d of Array.isArray(defaults?.protocols) ? defaults.protocols : []) {
        if (typeof d?.protocol === 'string' && typeof d?.requestProfileId === 'string' && d.requestProfileId)
            out[d.protocol.toUpperCase()] = d.requestProfileId;
    }
    return out;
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
            return { title, detail: `ACME on ${where} issues any name a client proves it controls, with no name rules and no approval. Choose a request profile, such as Web TLS, to hold its requests to name rules.` };
        case 'EST':
            return { title, detail: `EST on ${where} issues the names a client asks for once they match the identity it authenticated with, with no name rules and no approval. Choose a request profile to add them.` };
        case 'SCEP':
            return { title, detail: `SCEP on ${where} accepts any names a client asks for and issues them without approval. Choose a request profile to hold its requests to name rules and approval.` };
        case 'CMP':
            return { title, detail: `CMP on ${where} accepts any names an authenticated client asks for and issues them without approval. Choose a request profile to hold its requests to name rules.` };
        case 'MSAE':
            return { title, detail: 'A Windows request that names no template is issued without name rules or approval. Requests that name a template follow that template\'s request profile instead.' };
        default:
            return null;
    }
}

/**
 * The amber notice for a request profile that requires approval on a protocol whose clients
 * cannot collect a certificate approved later: ACME and CMP refuse every request under it, and an
 * EST client retries with a new request that waits again. Null for SCEP and MSAE, which poll, and
 * for a profile that requires none. Each notice is 20 to 40 words.
 */
export function approvalNotCollectableNotice(protocol: string, requestProfile: { name: string; requireApproval?: boolean | null } | null): { title: string; detail: string } | null {
    if (!requestProfile?.requireApproval) return null;
    const p = protocol.toUpperCase();
    const title = `${p} cannot wait for approval`;
    switch (p) {
        case 'ACME':
        case 'CMP':
            return { title, detail: `${requestProfile.name} requires approval, so ${p} refuses every request under it: its clients cannot come back for a certificate. Choose a request profile that requires none.` };
        case 'EST':
            return { title, detail: `${requestProfile.name} requires approval. An EST client answered 202 retries with a new request, so it never collects an approved one. Choose a request profile that requires none.` };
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
