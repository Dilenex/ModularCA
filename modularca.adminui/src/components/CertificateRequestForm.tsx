import React, { useState, useEffect, useCallback, useMemo } from 'react';
import { Link } from 'react-router-dom';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { apiGet, apiPost } from '../api/client';
import { DetailField } from '@shared/components/cards/DetailField';
import { validateAgainstProfileClient } from '@shared/validation/profileValidation';
import { looksLikeHostname } from '@shared/hostname';
import { inputClass, labelClass, FieldHint, DateTimeInput } from '@shared/components/forms';
import { REQUEST_FIELD_EXPLANATIONS } from '../fieldExplanations';
import type { ServerKeyOptions, ValidityCeilingPreflight } from '@shared/generated';
import { describeCeiling, exceedsCeiling, suggestedNotAfter, suggestedNotBefore } from '../pages/validityCeiling';
import { requestSubmitBlock, requestSubmitSummary, type RequestSubmitField } from '../pages/requestSubmit';
import { algorithmOptionLabel, choiceSignsNoRequest, chooseAlgorithm, findOption, groupRefusals, keyChoiceHints, offeredAlgorithms, offeredSizes, requestKeySize, settleKeyChoice, type KeyChoice } from '../pages/keyOptions';
import { defaultKeyFamilyOf } from '@shared/keyFamily';
import { PQC_ONLY_Q1 } from '../pages/pqcOnly';
import { compositeDescription } from '@shared/compositeMlDsa';
import { PROTOCOL_PROFILES_GROUP, designatedCertProfileIds, groupLast, offeredCertProfiles, protocolRequestProfileIds, settleCertProfile } from '../pages/requestCertProfiles';
import { requestFormDescription } from '../pages/requestProfileDescription';
import { casInScope, certProfilesOf, defaultRequestCaId, requestCaLabel, requestCas, requestProfilesOf, selectionsForCa, settleCa, signingProfilesOf, splitDesignatedRequestProfiles, splitUsableRequestProfiles } from '../pages/requestCaPicker';
import { BY_HAND_APPROVAL_LINE, ONE_STEP_LINE, issuesInOneStep, oneStepFailure, submitButtonLabel, submittedMessage, type SubmitHow } from '../pages/requestOutcome';
import { useScope } from '../context/ScopeContext';
import { certificateGroup, issuerGroup, keysGroup, namesGroup, type ConstraintGroup } from '../pages/profileConstraints';
import { ConstraintPanel } from './ConstraintPanel';
import { sizeLabel } from '../pages/profiles/keyPolicy';
import { HeldKeyDownload } from './HeldKeyDownload';
import {
    KEM_ANSWER_COMMANDS, KEM_FILES, KEM_KEYGEN_COMMANDS, KEM_OWN_KEY_NOTICE, type KemChallenge,
    challengeExpired, ciphertextBytes, isPrivateKeyPem, kemSubmission, looksLikePublicKey, normalizeProof, offersOwnKemKey, timeLeft,
} from '../pages/kemChallenge';
import { TypedEntryListEditor, type TypedEntryRowStatus } from '@shared/components/TypedEntryListEditor';
import { SAN_TYPES as SAN_TYPE_DEFS } from '@shared/generalNames';
import { dnFieldPlaceholder, dnRuleInWords, errorsShown, fieldsFilledByCsr, isRequiredField, verdictShown, visibleDnFields } from '../pages/requestFieldRules';
import type { CardSpec } from '@shared/cardLayout';
import { requestFormCards, requestResultCards } from '../pages/requestCertificateLayout';
import { CardLayout } from '@shared/components/CardLayout';

/**
 * The certificate request form, rendered by both the admin Issue Certificate page and the user
 * portal's Request Certificate page.
 *
 * The two pages once carried separate copies of this flow, and the copies drifted: the admin one
 * gained the validity-ceiling pre-flight, UPN names and the profile-gated submit button, the user
 * one gained the approval badge and the post-submit links, and each fixed its own share of the
 * shared bugs. One component, parameterised by the endpoints it talks to and the `mode` that
 * names which of the two APIs sits behind them, is the only arrangement under which an
 * improvement made for one page reaches the other.
 *
 * The issuing CA comes first, because it decides which profiles go together: a request profile
 * bound to one CA is refused with another CA's signing profile, and a certificate profile only
 * fits a CA of its own scope. With one CA offered (the caller can use only one, a badge can leave
 * one, or the console's scope names one) that CA is the choice. With several it starts on the
 * default CA when that CA is offered, and opens empty, with the profile pickers disabled,
 * otherwise; once the requester uses the picker, their choice stands. Under a space scope it
 * offers that space's CAs. A CA that is not issuing is marked in the list and holds the submit
 * button back. The CAs are read off the
 * signing profile rows, so a signing profile with no issuer never reaches the form. Choosing a
 * CA empties the three profile pickers and puts the CA's default signing profile in; the
 * filtering is in `pages/requestCaPicker.ts`.
 *
 * The profiles come next, because they decide the rest, in the order they narrow each other: the
 * request profile sets the field rules and the certificate profiles allowed, then the certificate
 * profile, then the signing profile; the certificate and signing profiles together decide which
 * keys are accepted. For a key the CA generates the form asks the server which those are
 * (`keyOptions`) and offers only them. The certificate profiles the system keeps for its own
 * certificates (a CA's OCSP responder, TSA and CMP signer, the console's TLS certificate) are not
 * offered: the server refuses a request under one, which is issued from the CA's page or Web TLS.
 * An operator's request profile picker lists last, under a label, the request profiles a CA's
 * protocols use, which a console request may still name.
 *
 * Each field carries one help: the hint line under it (the texts in fieldExplanations.ts, which the
 * tours share). The key is chosen on underlined tabs with one hint line for the chosen way.
 *
 * `mode` hides exactly what the user API cannot do, nothing more:
 *
 * - The certificate-profile picker lists every profile for an admin. `/api/v1/user` has no
 *   cert-profiles listing, so a user chooses among the ones the request profile designates,
 *   which its listing names in `certProfiles`.
 * - No validity window and no ceiling pre-flight: the user `requests/upload` handler does not
 *   pass `NotBefore`/`NotAfter` to the CSR service, `requests/request-with-key` ignores them, and
 *   there is no `validity-ceiling` endpoint under `/api/v1/user`.
 * - No UPN with a server-generated key: the user `request-with-key` handler builds the CSR with
 *   a local switch that turns any type other than DNS/IP/Email/URI into a DNS name, silently. The
 *   admin handler goes through `SanGeneralNames.Build`, which rejects what it does not know.
 *   A pasted or uploaded CSR is fine either way, because SAN overrides on that path are applied
 *   by the issuance service, which understands UPN.
 *
 * The later steps keep to Step 1's column so the form does not stretch across a wide screen, and
 * on a wide screen the panel of what the profiles allow stays in view beside them; on the card
 * layout (`header`) each step is a card and the panel sits beside Step 1. Not After
 * and Not Before follow the chosen profiles until edited by hand (`suggestedNotAfter`,
 * `suggestedNotBefore`): both are empty until a signing and a certificate profile are chosen. While
 * the submit button is disabled the first thing missing is said beside its field, and in one line
 * with its step beside the button (`requestSubmitBlock`), the same answer that disables it.
 *
 * A certificate field's verdict is shown once the field is left or submission is tried; until
 * then a required field is only marked as required. Fields the request profile forbids are not
 * offered unless a parsed CSR carries one (`pages/requestFieldRules.ts`). The panel's key usages
 * are those the chosen key can perform, as issuance writes them.
 *
 * Validation, client-side and server-side, runs against the profile's EFFECTIVE rules after
 * inheritance, because those are the rules issuance applies; a form that checked the row's own
 * rules disagreed with the CA for every inheriting profile. The user list already returns the
 * effective rules (a user never edits a profile). The admin list returns the raw rows, because
 * the profile editor needs them, so in admin mode the form fetches the selected profile's
 * `/resolved` view and validates against that.
 */

// --- Types ---

export type CertificateRequestMode = 'admin' | 'user';

/** The endpoints the form talks to. Same request and response shapes on both APIs. */
export interface CertificateRequestEndpoints {
    /** GET: request profiles the caller may use. */
    requestProfiles: string;
    /** GET: signing profiles the caller may request against. */
    signingProfiles: string;
    /** GET: certificate profiles for the picker. Admin only; the user API has no such listing. */
    certProfiles?: string;
    /**
     * GET, admin only: the CA hierarchy, whose protocol configurations name the request profiles a
     * protocol uses, which the request profile picker lists last (`protocolRequestProfileIds`).
     */
    authorities?: string;
    /** GET `ServerKeyOptions`: the keys the CA may generate under a signing/cert profile pair. */
    keyOptions: (signingProfileId: string, certProfileId: string) => string;
    /** POST `{ pem }`: parse a PEM CSR into subject, SANs and key details. */
    parseCsr: string;
    /** POST `{ requestProfileId, subject, sans }`: validate fields against a request profile. */
    validateAgainstProfile: string;
    /**
     * POST `IssueWithKeyRequest`: server-generated key pair. The key is held by the CA until the
     * certificate is issued and downloaded as PKCS#12 from `pkcs12`; it is not in the response.
     */
    requestWithKey: string;
    /** POST `{ password }` on a request: the certificate, chain and held key as one `.pfx`. */
    pkcs12: (requestId: string) => string;
    /** POST `{ recipientSerial }` on a request: the held key encrypted to the caller's ML-KEM certificate. */
    keyCms?: (requestId: string) => string;
    /** GET: the caller's certificates a held key may be encrypted to. */
    kemRecipients?: string;
    /** POST `UploadCsrRequest`: an externally generated CSR. */
    upload: string;
    /**
     * POST `{ subjectPublicKeyInfo }`, user only: a challenge encapsulated to the holder's own
     * ML-KEM key. With `kemRequest`, offers "I Have an ML-KEM Key" where the profiles offer ML-KEM.
     */
    kemChallenge?: string;
    /** POST the request for the holder's ML-KEM key with the answer to its challenge. User only. */
    kemRequest?: string;
    /** GET, admin only: the effective validity ceiling for a signing/cert profile pair. */
    validityCeiling?: (signingProfileId: string, certProfileId: string) => string;
    /**
     * GET, admin only: a request profile's effective view after inheritance
     * (`EffectiveRequestProfile`). Left out when the list itself already returns effective rules.
     */
    resolvedRequestProfile?: (requestProfileId: string) => string;
    /**
     * GET, admin only: how a request under these profiles would be approved
     * (`requiresApproval`, `requiredCount`, `othersWhoCanApprove`, `requesterMaySelfApprove`,
     * `canComplete`), so a request nobody could approve is known before it is made.
     */
    approvalOutlook?: (requestProfileId: string, signingProfileId: string, certProfileId: string) => string;
    /**
     * Admin only: `upload` and `requestWithKey` take `?issue=true`, which issues the certificate in
     * the same call when a request made by hand under the request profile needs no approver (the
     * server refuses it otherwise, and withdraws the request when the issuance fails). The form then offers
     * "Issue Certificate" for such a profile. Left out, every submission is a request.
     */
    oneStepIssue?: boolean;
}

/** The answer of `approvalOutlook`. */
interface SubmissionApprovalOutlook {
    requiresApproval: boolean;
    requiredCount: number;
    othersWhoCanApprove: number;
    requesterMaySelfApprove: boolean;
    canComplete: boolean;
}

export interface CertificateRequestFormProps {
    mode: CertificateRequestMode;
    endpoints: CertificateRequestEndpoints;
    /** Where "View requests" on the success panel takes the requester. */
    requestsPath: string;
    /** The form is a tab of a page that draws the heading and the padding itself. */
    embedded?: boolean;
    /**
     * The page's heading and tabs, on a page that puts the form on the card layout (the admin
     * Request Certificate page): each step is then a card (requestCertificateLayout.ts), the panel
     * of what the profiles allow beside Step 1, and the header moves with the cards. Left out, the
     * steps stand in their own two-column grid.
     */
    header?: React.ReactNode;
    /** With `header`: every card set the page shows there, one per tab (CardLayout's `blockSets`). */
    blockSets?: readonly CardSpec[][];
    /**
     * Whether the caller can submit a request against a CA. Passed where the signing profile
     * list holds what the caller may see, which can be more than they may submit against (the
     * admin list). Left out where the list already holds exactly that (the user list). Keep one
     * identity across renders.
     */
    canUseCa?: (caId: string) => boolean;
}

interface SanEntry {
    type: string;
    value: string;
}

interface CsrRequestedExtensions {
    keyUsage: string[];
    extendedKeyUsage: string[];
}

interface ParseCsrResponse {
    subject: Record<string, string>;
    sans: SanEntry[];
    keyAlgorithm: string;
    keySize: string;
    signatureAlgorithm: string;
    requestedExtensions?: CsrRequestedExtensions;
    valid: boolean;
    validationErrors: string[];
}

interface FieldValidationResult {
    field: string;
    status: 'valid' | 'warning' | 'error';
    message: string | null;
}

interface SanValidationResult {
    type: string;
    value: string;
    status: 'valid' | 'warning' | 'error';
    message: string | null;
}

interface ValidateResponse {
    valid: boolean;
    fieldResults: FieldValidationResult[];
    sanResults: SanValidationResult[];
}

interface SubjectDnFieldRule {
    field: string;
    requirement: string;
    fixedValue?: string | null;
    regex?: string | null;
    maxLength?: number | null;
    defaultValue?: string | null;
}

interface SanTypeRule {
    regex?: string | null;
    maxCount: number;
}

interface SanRulesObj {
    allowedTypes: string[];
    required: boolean;
    rules: Record<string, SanTypeRule>;
}

/**
 * A request profile as the form uses it. The admin list returns `RequestProfileDto` with the
 * rules already parsed and the id list as a real array; the user list returns the entity's JSON
 * columns as strings. Both are normalised through the parse helpers below on arrival, so the
 * rest of the form sees one shape.
 */
interface RequestProfile {
    id: string;
    name: string;
    description?: string | null;
    subjectDnRules: SubjectDnFieldRule[];
    sanRules: SanRulesObj;
    allowedCertProfileIds: string[];
    defaultCertProfileId?: string | null;
    /** The CA the profile is bound to; null when it is unbound and goes with every CA. */
    certificateAuthorityId?: string | null;
    /** Only the user list returns this: the designated certificate profiles, default first. */
    certProfiles?: CertProfileChoice[];
    /** Only the admin list returns this: the designated certificate profile ids, inheritance applied, default first; empty when it takes any. */
    designatedCertProfileIds?: string[] | null;
    requireApproval: boolean;
    /**
     * Whether a request made here needs an approver other than the requester: the profile
     * requires approval, or EST, SCEP or CMP uses it. Both lists return it; the resolved view
     * does not, and takes it from the listed row.
     */
    requiresApprovalByHand: boolean;
    /** Only the user list returns this; the admin DTO does not carry it. */
    requiredApprovalCount?: number;
}

interface CertProfileChoice {
    id: string;
    name: string;
    /** The profile's own scope, which decides the CAs that may issue under it. */
    spaceId?: string | null;
    certificateAuthorityId?: string | null;
    /** The system keeps it for its own certificates (TSA, OCSP responder, CMP signer, Web TLS); the admin list says so, and the picker leaves it out. */
    isInfrastructure?: boolean;
}

interface SuccessState {
    message: string;
    requiresApproval: boolean;
    requiredApprovalCount?: number;
    /** The CA holds the generated key for delivery with the certificate. */
    keyHeld?: boolean;
    /** Whether the certificate already exists, so the .pfx can be downloaded here and now. */
    certificateIssued?: boolean;
    /** The issued certificate's serial, when it was issued in the same step. */
    certificateSerial?: string;
    csrPem?: string;
    requestId?: string;
    subject?: string;
}

// --- Constants ---

const DN_FIELDS = ['CN', 'O', 'OU', 'L', 'ST', 'C'];
// UPN is a Microsoft otherName (1.3.6.1.4.1.311.20.2.3) and is how Windows maps a smart-card
// logon certificate to an Active Directory account. Unlike the others it names a principal rather
// than a network endpoint, so a request profile has to list it in allowedTypes before it can be
// used — see RequestProfiles.
const SAN_TYPES = SAN_TYPE_DEFS.map(t => t.value);

/** The explanation each way of supplying the key shows as its hint line (fieldExplanations.ts). */
const KEY_TAB_EXPLANATION = { paste: 'keyPaste', upload: 'keyUpload', generate: 'keyGenerate' } as const;

/** The console's underlined tab, for the ways step 2 takes the key. */
const keyTabClass = (active: boolean) => `px-4 py-2 text-sm font-medium transition-colors border-b-2 ${active
    ? 'text-accent-ink border-accent'
    : 'text-ink-muted border-transparent hover:text-ink'}`;
const CARD = 'bg-raised border border-line rounded-lg overflow-hidden';
const CARD_HEAD = 'px-4 py-3 border-b border-line';
const CARD_TITLE = 'text-sm font-semibold text-ink';
/** Step 1 beside what the profiles allow, and the later steps in the same left column; capped so a wide screen does not stretch the form. */
const STEP_ROW = 'grid grid-cols-1 lg:grid-cols-2 gap-4 sm:gap-6 items-start max-w-7xl';
/** The panel beside the steps: after step 1 on a narrow screen, beside every step on a wide one, where it stays in view. */
const PANEL_CELL = 'lg:col-start-2 lg:row-start-1 lg:row-span-2 lg:self-stretch min-w-0';
const PANEL_STICKY = 'lg:sticky lg:top-4 lg:max-h-[calc(100vh-2rem)] lg:overflow-y-auto';
/** Two fields side by side, except in the half-width column of a narrower wide screen. */
const FIELD_PAIR = 'grid grid-cols-1 md:grid-cols-2 lg:grid-cols-1 xl:grid-cols-2 gap-4';
/** Two fields side by side in a step card of the card layout, by the card's own width, packed left on a wide card. */
const FIELD_PAIR_IN_CARD = 'grid grid-cols-1 @xl:grid-cols-2 gap-4 max-w-4xl';
const FIELD_INPUT = 'flex-1 px-3 py-2 bg-raised border rounded text-sm text-ink placeholder-ink-faint focus:outline-none focus:border-accent';

// --- Helpers ---

/**
 * Lower-camels every object key, recursively. Rules the server seeds at bootstrap are serialised
 * with default System.Text.Json options and stored with PascalCase keys (`Field`, `Requirement`,
 * `FixedValue`, `Regex`, and the SAN rule objects likewise), while rules saved from the console
 * are camelCase; the profile list and the `/resolved` view pass the stored text through as is.
 * Everything here matches on `rule.field`, so a seeded profile showed no hints and reported
 * "No rule defined for this field" for every field it did have a rule for. One shape on arrival,
 * whatever wrote it. The SAN `rules` map is keyed by SAN type (`DNS`, `IP`), which must keep
 * its case, so that one level is left alone.
 */
function lowerCamelKeys(value: any, keepKeysAt: string[] = []): any {
    if (Array.isArray(value)) return value.map(v => lowerCamelKeys(v, keepKeysAt));
    if (!value || typeof value !== 'object') return value;
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value)) {
        const key = k.charAt(0).toLowerCase() + k.slice(1);
        out[key] = keepKeysAt.includes(key) ? keepMapKeys(v) : lowerCamelKeys(v, keepKeysAt);
    }
    return out;
}

/** A map whose keys are data (SAN types): keys kept, values normalised. */
function keepMapKeys(value: any): any {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value)) out[k] = lowerCamelKeys(v);
    return out;
}

function parseRules(raw: any): SubjectDnFieldRule[] {
    if (Array.isArray(raw)) return lowerCamelKeys(raw);
    if (typeof raw === 'string') { try { return lowerCamelKeys(JSON.parse(raw)); } catch { return []; } }
    return [];
}

function parseSanRules(raw: any): SanRulesObj {
    const defaults: SanRulesObj = { allowedTypes: SAN_TYPES, required: false, rules: {} };
    if (!raw) return defaults;
    if (typeof raw === 'string') { try { return { ...defaults, ...lowerCamelKeys(JSON.parse(raw), ['rules']) }; } catch { return defaults; } }
    return { ...defaults, ...lowerCamelKeys(raw, ['rules']) };
}

/**
 * Reads a field that may arrive as a real array or as a JSON array string. Entity columns that
 * store JSON come back as strings; the admin DTO deserialises them first. Returning [] for
 * anything unparseable is safe here: the caller falls back to no explicit profile. Indexing the
 * raw string as an array once sent '[' as a certificate profile id.
 */
function parseIdList(value: unknown): string[] {
    if (Array.isArray(value)) return value.map(String).filter(Boolean);
    if (typeof value !== 'string' || !value.trim()) return [];
    try {
        const parsed = JSON.parse(value);
        return Array.isArray(parsed) ? parsed.map(String).filter(Boolean) : [];
    } catch {
        return [];
    }
}

/**
 * One shape from three sources: the admin list (parsed rules, real arrays), the user list
 * (JSON-string columns, with the effective rules also under `effective*`), and the admin
 * `/resolved` view (JSON-string columns, `sourceProfileId` in place of `id`). The effective
 * rules win wherever the payload names them.
 */
function normaliseRequestProfile(p: any, id?: string): RequestProfile {
    return {
        ...p,
        id: p.id || id || p.sourceProfileId,
        subjectDnRules: parseRules(p.effectiveSubjectDnRules ?? p.subjectDnRules),
        sanRules: parseSanRules(p.effectiveSanRules ?? p.sanRules),
        allowedCertProfileIds: parseIdList(p.allowedCertProfileIds),
        certProfiles: Array.isArray(p.certProfiles) ? p.certProfiles : undefined,
        requireApproval: !!p.requireApproval,
        requiresApprovalByHand: !!(p.requiresApprovalByHand ?? p.requireApproval),
        requiredApprovalCount: typeof p.requiredApprovalCount === 'number' ? p.requiredApprovalCount : undefined,
    };
}

// Hands the CSR to the browser as a file. The private key never comes this way: the CA holds it
// until the certificate is issued and it leaves inside the .pfx.
function downloadText(text: string | Uint8Array<ArrayBuffer>, filename: string, mimeType: string) {
    const url = URL.createObjectURL(new Blob([text], { type: mimeType }));
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
}

function statusIcon(status?: string) {
    switch (status) {
        case 'valid': return <span className="text-ok text-sm ml-2" title="Valid">&#10003;</span>;
        case 'warning': return <span className="text-warn text-sm ml-2" title="Warning">&#9888;</span>;
        case 'error': return <span className="text-crit text-sm ml-2" title="Error">&#10007;</span>;
        default: return null;
    }
}

function statusBorder(status?: string) {
    switch (status) {
        case 'valid': return 'border-ok/40';
        case 'warning': return 'border-warn/40';
        case 'error': return 'border-crit/40';
        default: return 'border-line';
    }
}

function statusText(status: string) {
    return status === 'error' ? 'text-crit'
        : status === 'warning' ? 'text-warn'
        : 'text-ok';
}

// --- Component ---

export const CertificateRequestForm: React.FC<CertificateRequestFormProps> = ({ mode, endpoints, requestsPath, embedded, header, blockSets, canUseCa }) => {
    // The console's scope; in the self-service portal it is always "mine", which narrows nothing.
    const { scope } = useScope();
    // What the user API leaves out; see the header comment for the reason behind each.
    const listsCertProfiles = mode === 'admin' && !!endpoints.certProfiles;
    const showValidityWindow = mode === 'admin';
    const showCeilingPreflight = mode === 'admin' && !!endpoints.validityCeiling;
    const allowUpnWithGeneratedKey = mode === 'admin';

    // CSR input
    const [tab, setTab] = useState<'paste' | 'upload' | 'generate' | 'kem'>('paste');
    // The holder's own ML-KEM key: the pasted public key, the challenge for it, and the answer.
    const [kemPublicKey, setKemPublicKey] = useState('');
    const [kemChallenge, setKemChallenge] = useState<KemChallenge | null>(null);
    const [kemProof, setKemProof] = useState('');
    const [kemBusy, setKemBusy] = useState(false);
    const [kemError, setKemError] = useState<NoticeInput | null>(null);
    const [kemNow, setKemNow] = useState(() => new Date());
    const [csrPem, setCsrPem] = useState('');
    const [fileName, setFileName] = useState('');

    // Parsed CSR data
    const [parsedCsr, setParsedCsr] = useState<ParseCsrResponse | null>(null);
    const [parseError, setParseError] = useState<NoticeInput | null>(null);
    const [parsing, setParsing] = useState(false);

    // Editable fields
    const [subjectFields, setSubjectFields] = useState<Record<string, string>>({});
    const [sanList, setSanList] = useState<SanEntry[]>([]);
    // Which verdicts are on show: the subject fields left (or filled in by a CSR), the SAN list
    // once left, and everything once submission was tried.
    const [touchedFields, setTouchedFields] = useState<Set<string>>(() => new Set());
    const [sansTouched, setSansTouched] = useState(false);
    const [submitAttempted, setSubmitAttempted] = useState(false);

    // Request profile
    const [requestProfiles, setRequestProfiles] = useState<RequestProfile[]>([]);
    const [selectedRequestProfile, setSelectedRequestProfile] = useState('');
    const [validationResult, setValidationResult] = useState<ValidateResponse | null>(null);
    const [validating, setValidating] = useState(false);

    // Issuance options
    const [selectedCa, setSelectedCa] = useState('');
    // True once the requester has used the CA picker; from then on the default CA is not applied.
    const [caPicked, setCaPicked] = useState(false);
    const [signingProfiles, setSigningProfiles] = useState<any[]>([]);
    // False until the signing profile list has answered, so "no CA" is not said while loading.
    const [signingProfilesLoaded, setSigningProfilesLoaded] = useState(false);
    const [certProfiles, setCertProfiles] = useState<any[]>([]);
    const [selectedSigningProfile, setSelectedSigningProfile] = useState('');
    const [selectedCertProfile, setSelectedCertProfile] = useState('');
    const [notBefore, setNotBefore] = useState('');
    const [notAfter, setNotAfter] = useState('');
    // The request profiles a CA's protocols use, listed last (operators only).
    const [protocolProfileIds, setProtocolProfileIds] = useState<Set<string>>(() => new Set());
    // The effective validity ceiling for the selected profile pair, and which layer sets it.
    // Null until the first answer arrives, and again whenever a profile changes — "unknown" must
    // not render as "no ceiling", which would be the one reading that is actively misleading.
    const [ceiling, setCeiling] = useState<ValidityCeilingPreflight | null>(null);

    // Generate key pair: the keys the chosen profiles accept, and the one picked among them.
    const [keyOptions, setKeyOptions] = useState<ServerKeyOptions | null>(null);
    const [keyOptionsError, setKeyOptionsError] = useState<NoticeInput | null>(null);
    const [keyChoice, setKeyChoice] = useState<KeyChoice | null>(null);

    // Submit state
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState<NoticeInput | null>(null);
    const [success, setSuccess] = useState<SuccessState | null>(null);

    // --- Initial data load ---
    useEffect(() => {
        apiGet<any>(endpoints.signingProfiles)
            .then((data) => {
                const items = Array.isArray(data) ? data : (data.items || []);
                // No signing profile is chosen here: it follows the CA (see chooseCa below).
                setSigningProfiles(items);
            })
            .catch(() => {})
            .finally(() => setSigningProfilesLoaded(true));

        if (endpoints.certProfiles) {
            apiGet<any>(endpoints.certProfiles)
                .then((data) => {
                    const items = Array.isArray(data) ? data : (data.items || []);
                    setCertProfiles(items);
                })
                .catch(() => {});
        }

        apiGet<any>(endpoints.requestProfiles)
            .then((data) => {
                const items = Array.isArray(data) ? data : (data.items || []);
                setRequestProfiles(items.map(normaliseRequestProfile));
            })
            .catch(() => {});

        // Only a grouping aid: without the list every request profile is listed as one group.
        if (endpoints.authorities) {
            apiGet<any>(endpoints.authorities, { toast: false })
                .then((data) => setProtocolProfileIds(protocolRequestProfileIds(data)))
                .catch(() => {});
        }
    }, [endpoints.signingProfiles, endpoints.certProfiles, endpoints.requestProfiles, endpoints.authorities]);

    // --- The issuing CA ---
    // The CAs the caller can request from are the CAs of the listed signing profiles; the
    // console's scope narrows them. One offered CA is shown as text and is the choice.
    const usableCas = useMemo(() => requestCas(signingProfiles, canUseCa), [signingProfiles, canUseCa]);
    const offeredCas = useMemo(() => casInScope(usableCas, scope), [usableCas, scope]);
    const defaultCaId = useMemo(() => defaultRequestCaId(signingProfiles), [signingProfiles]);
    const chosenCa = offeredCas.find(c => c.id === selectedCa) ?? null;
    const caSigningProfiles = signingProfilesOf(signingProfiles, chosenCa?.id ?? '');
    const caRequestProfiles = requestProfilesOf(requestProfiles, chosenCa?.id ?? '');

    // The selected profile as the form reasons about it: its effective view when the API offers
    // one and it has arrived, the listed row until then (and where the list is already effective).
    const listedProfile = requestProfiles.find(p => p.id === selectedRequestProfile);
    const [resolvedProfile, setResolvedProfile] = useState<RequestProfile | null>(null);

    useEffect(() => {
        if (!endpoints.resolvedRequestProfile || !selectedRequestProfile) {
            setResolvedProfile(null);
            return;
        }
        let cancelled = false;
        apiGet<any>(endpoints.resolvedRequestProfile(selectedRequestProfile))
            .then((data) => { if (!cancelled) setResolvedProfile(normaliseRequestProfile(data, selectedRequestProfile)); })
            // The row's own rules stand in; the server's validate call, which resolves for
            // itself, still gates submission with the effective ones.
            .catch(() => { if (!cancelled) setResolvedProfile(null); });
        return () => { cancelled = true; };
    }, [endpoints.resolvedRequestProfile, selectedRequestProfile]);

    const selectedProfileObj = resolvedProfile && resolvedProfile.id === selectedRequestProfile
        ? { ...resolvedProfile, requiresApprovalByHand: resolvedProfile.requireApproval || !!listedProfile?.requiresApprovalByHand }
        : listedProfile;
    // A request made here needs an approver other than the requester (requiresApprovalByHand).
    const needsApprover = !!selectedProfileObj?.requiresApprovalByHand;

    // The certificate profiles the picker offers. The server refuses a request that names one
    // the request profile does not designate, so the picker holds the designated ones: for a
    // user always, for an admin when the request profile designates any (every profile when it
    // designates none).
    const designatedCertProfiles = designatedCertProfileIds(selectedProfileObj?.defaultCertProfileId, selectedProfileObj?.allowedCertProfileIds);
    const offersEveryCertProfile = listsCertProfiles && designatedCertProfiles.length === 0;
    // Either way only the ones the chosen CA may issue under, which is the scope check submission
    // makes, and none the system keeps for its own certificates, which submission refuses (the
    // user list leaves those out on the server).
    const certProfileChoices: CertProfileChoice[] = listsCertProfiles
        ? offeredCertProfiles(
            certProfilesOf(certProfiles.map((p: any): CertProfileChoice => ({
                id: p.id, name: p.name || p.id, spaceId: p.spaceId, certificateAuthorityId: p.certificateAuthorityId, isInfrastructure: !!p.isInfrastructure,
            })), chosenCa).filter((p) => !p.isInfrastructure),
            designatedCertProfiles)
        : certProfilesOf(selectedProfileObj?.certProfiles ?? [], chosenCa);
    const effectiveCertProfileId = selectedCertProfile;
    // Both forms list only the request profiles a request can be made under on the chosen CA (the
    // server refuses the others there); the rest are named in a hint. Self-service reads that from
    // each profile's own certificate profiles, the management form from what each designates and
    // the certificate profiles the CA may issue under.
    const caIssuableCertProfiles = listsCertProfiles && certProfiles.length > 0
        ? certProfilesOf(certProfiles.map((p: any): CertProfileChoice => ({
            id: p.id, name: p.name || p.id, spaceId: p.spaceId, certificateAuthorityId: p.certificateAuthorityId, isInfrastructure: !!p.isInfrastructure,
        })), chosenCa).filter((p) => !p.isInfrastructure)
        : null;
    const requestProfileSplit = mode === 'user'
        ? splitUsableRequestProfiles(caRequestProfiles, chosenCa)
        : splitDesignatedRequestProfiles(caRequestProfiles, chosenCa, caIssuableCertProfiles);
    // Offered, and listed last under a label: the request profiles a CA's protocols use, which the server takes.
    const requestProfileGroups = groupLast(requestProfileSplit.usable, (p) => protocolProfileIds.has(p.id));

    // A request profile that designates a certificate profile pre-selects it, and the picker
    // never keeps a choice the list no longer offers.
    useEffect(() => {
        setSelectedCertProfile((current) => settleCertProfile(current, certProfileChoices, designatedCertProfiles, offersEveryCertProfile));
    }, [selectedCa, selectedRequestProfile, certProfiles, selectedProfileObj]); // eslint-disable-line react-hooks/exhaustive-deps

    // The management form issues in one step when a request made by hand under the request profile needs no approver:
    // its CA picker offers only CAs the caller may issue on. Decided on the effective profile once
    // it has arrived where the API offers one.
    const submitHow: SubmitHow = tab === 'generate' ? 'generate' : tab === 'kem' ? 'kem' : 'csr';
    const oneStep = issuesInOneStep({
        offered: mode === 'admin' && !!endpoints.oneStepIssue,
        requestProfileChosen: !!selectedProfileObj && (!endpoints.resolvedRequestProfile || resolvedProfile?.id === selectedRequestProfile),
        requireApproval: selectedProfileObj ? needsApprover : undefined,
        how: submitHow,
    });

    const [approvalOutlook, setApprovalOutlook] = useState<SubmissionApprovalOutlook | null>(null);
    useEffect(() => {
        if (!endpoints.approvalOutlook || !selectedRequestProfile || !selectedSigningProfile || !needsApprover) {
            setApprovalOutlook(null);
            return;
        }
        let cancelled = false;
        apiGet<SubmissionApprovalOutlook>(endpoints.approvalOutlook(selectedRequestProfile, selectedSigningProfile, selectedCertProfile))
            .then((o) => { if (!cancelled) setApprovalOutlook(o); })
            .catch(() => { if (!cancelled) setApprovalOutlook(null); });
        return () => { cancelled = true; };
    }, [endpoints.approvalOutlook, selectedRequestProfile, selectedSigningProfile, selectedCertProfile, needsApprover]);

    // --- Validity ceiling pre-flight ---
    // Re-asked whenever the profile pair changes, because both selections feed the answer: the
    // signing profile determines the issuing CA and therefore the space, and the cert profile
    // supplies the baseline maximum. Deliberately NOT re-asked as notBefore is typed — the server
    // measures the space ceiling from notBefore, but a request per keystroke to move a number by
    // a few hours is not worth it, and the default start is what nearly every request uses.
    useEffect(() => {
        if (!showCeilingPreflight || !selectedSigningProfile || !effectiveCertProfileId) {
            setCeiling(null);
            return;
        }
        setCeiling(null);
        let cancelled = false;
        apiGet<ValidityCeilingPreflight>(endpoints.validityCeiling!(selectedSigningProfile, effectiveCertProfileId))
            .then((data) => { if (!cancelled) setCeiling(data); })
            // Silently unknown rather than an error banner: the pre-flight is an aid, and the
            // server still enforces the real ceiling at issuance either way. An operator who is
            // told nothing is no worse off than they were before this existed; one shown a red
            // failure for an advisory call would reasonably stop trusting the form.
            .catch(() => { if (!cancelled) setCeiling(null); });
        return () => { cancelled = true; };
    }, [showCeilingPreflight, endpoints.validityCeiling, selectedSigningProfile, effectiveCertProfileId]);

    const ceilingNotice = ceiling ? describeCeiling(ceiling) : null;
    const notAfterExceedsCeiling = exceedsCeiling(notAfter, ceiling);

    // --- Keys the profiles accept ---
    // Asked of the server, which runs the checks submission and issuance run, whenever the
    // profile pair changes. The answer feeds the key pickers and, with what the pair imposes
    // on the certificate, the panel beside the profile pickers.
    const keyOptionsWanted = !!selectedSigningProfile && !!effectiveCertProfileId;
    useEffect(() => {
        setKeyOptions(null);
        setKeyOptionsError(null);
        if (!keyOptionsWanted) return;
        let cancelled = false;
        apiGet<ServerKeyOptions>(endpoints.keyOptions(selectedSigningProfile, effectiveCertProfileId))
            .then((data) => {
                if (cancelled) return;
                setKeyOptions(data);
                setKeyChoice((current) => settleKeyChoice(data.options, current, data.preferred));
            })
            .catch((err) => { if (!cancelled) setKeyOptionsError(errorNotice(err, 'Could not check which keys these profiles accept')); });
        return () => { cancelled = true; };
    }, [keyOptionsWanted, endpoints.keyOptions, selectedSigningProfile, effectiveCertProfileId]);

    const keyOptionsLoading = keyOptionsWanted && !keyOptions && !keyOptionsError;

    // Until the operator types a Not After, it follows the profiles and Not Before, and is empty
    // while no profile pair is chosen. The pre-flight names the effective maximum; the key options
    // answer stands in when the pre-flight has not answered.
    const [notAfterEdited, setNotAfterEdited] = useState(false);
    const [notBeforeEdited, setNotBeforeEdited] = useState(false);
    const profileValidityMax: string | null | undefined = !keyOptionsWanted ? undefined
        : ceiling ? (ceiling.certProfileValidityPeriodMax ?? null)
        : keyOptions?.constraints ? (keyOptions.constraints.validityPeriodMax ?? null)
        : undefined;
    // The profile's default validity starts Not After, as issuance gives it to a request with none.
    const profileValidityDefault: string | null = ceiling ? (ceiling.certProfileValidityPeriodDefault ?? null)
        : (keyOptions?.constraints?.validityPeriodDefault ?? null);
    // <input type="datetime-local"> reads its value as LOCAL time, so Not Before is filled with
    // local wall-clock components (toDatetimeLocalValue), never toISOString(), which is UTC.
    useEffect(() => {
        if (!showValidityWindow || notBeforeEdited) return;
        setNotBefore((current) => suggestedNotBefore(keyOptionsWanted, current, new Date()));
    }, [showValidityWindow, notBeforeEdited, keyOptionsWanted]);
    useEffect(() => {
        if (!showValidityWindow || notAfterEdited) return;
        if (!keyOptionsWanted) { setNotAfter(''); return; }
        const next = suggestedNotAfter(notBefore, profileValidityMax, ceiling, new Date(), profileValidityDefault);
        if (next !== null) setNotAfter(next);
    }, [showValidityWindow, notAfterEdited, keyOptionsWanted, notBefore, profileValidityMax, profileValidityDefault, ceiling]);

    // --- The holder's own ML-KEM key ---
    // Offered on the user side only, and only where the chosen profiles offer an ML-KEM key.
    const kemOffered = offersOwnKemKey(!!endpoints.kemChallenge && !!endpoints.kemRequest, keyOptions?.options);
    useEffect(() => {
        if (tab === 'kem' && keyOptions && !kemOffered) setTab('paste');
    }, [tab, keyOptions, kemOffered]);
    useEffect(() => {
        if (!kemChallenge) return;
        const timer = window.setInterval(() => setKemNow(new Date()), 1000);
        return () => window.clearInterval(timer);
    }, [kemChallenge]);
    const kemExpired = !!kemChallenge && challengeExpired(kemChallenge, kemNow);
    const kemProofValue = normalizeProof(kemProof);

    const requestKemChallenge = async () => {
        if (!endpoints.kemChallenge) return;
        if (isPrivateKeyPem(kemPublicKey)) {
            setKemError('That is a private key. Paste the public key only (openssl pkey -pubout); the private key never leaves your machine.');
            return;
        }
        setKemBusy(true);
        setKemError(null);
        setKemProof('');
        try {
            const challenge = await apiPost<KemChallenge>(endpoints.kemChallenge, { subjectPublicKeyInfo: kemPublicKey.trim() });
            setKemChallenge(challenge);
            setKemNow(new Date());
        } catch (err: any) {
            setKemChallenge(null);
            setKemError(errorNotice(err, 'The challenge could not be made'));
        } finally {
            setKemBusy(false);
        }
    };

    // --- Choosing the CA ---
    // Whatever the profile pickers held belonged to the CA chosen before, so they are emptied,
    // the new CA's default signing profile goes in, and everything worked out from the old
    // selections goes with them rather than waiting a render for its own effect to drop it.
    const chooseCa = (caId: string) => {
        const next = selectionsForCa(caId, signingProfiles);
        setSelectedCa(next.caId);
        setSelectedRequestProfile(next.requestProfileId);
        setSelectedSigningProfile(next.signingProfileId);
        setSelectedCertProfile(next.certProfileId);
        setResolvedProfile(null);
        setValidationResult(null);
        setApprovalOutlook(null);
        setCeiling(null);
        setKeyOptions(null);
        setKeyOptionsError(null);
        setKeyChoice(null);
    };

    const pickCa = (caId: string) => {
        setCaPicked(true);
        chooseCa(caId);
    };

    // The picker follows the lists and the scope switcher: the only offered CA is chosen, the
    // default CA is the start until the requester picks, and a choice the scope no longer offers
    // is dropped.
    const offeredCaKey = offeredCas.map(c => c.id).join(',');
    useEffect(() => {
        const settled = settleCa(selectedCa, offeredCas, caPicked ? '' : defaultCaId);
        if (settled !== selectedCa) chooseCa(settled);
    }, [offeredCaKey, defaultCaId]); // eslint-disable-line react-hooks/exhaustive-deps

    const offeredKeys = keyOptions?.options ?? [];
    const chosenKey = findOption(offeredKeys, keyChoice);
    // The key the certificate will certify, once it is known: the one chosen to generate, the
    // holder's ML-KEM key, or the one in the parsed CSR.
    const chosenKeyAlgorithm = tab === 'generate' ? (chosenKey?.algorithm ?? null)
        : tab === 'kem' ? (kemChallenge?.algorithm ?? null)
        : (parsedCsr?.keyAlgorithm || null);

    // What the chosen profiles impose, a group to a profile, for the panel beside the pickers.
    const constraintGroups: ConstraintGroup[] = [];
    if (selectedProfileObj) constraintGroups.push(namesGroup(selectedProfileObj));
    if (keyOptions?.constraints) {
        constraintGroups.push(
            issuerGroup(keyOptions.signingProfileName, keyOptions.constraints),
            certificateGroup(keyOptions.certProfileName, keyOptions.constraints, chosenKeyAlgorithm),
            keysGroup(keyOptions.options, keyOptions.refused.length),
        );
    }
    const chosenKeySizes = keyChoice ? offeredSizes(offeredKeys, keyChoice.algorithm) : [];

    // --- CSR parsing ---
    const parseCsr = useCallback(async (pem: string) => {
        if (!pem.trim()) {
            setParsedCsr(null);
            setParseError(null);
            setSubjectFields({});
            setSanList([]);
            setValidationResult(null);
            setTouchedFields(new Set());
            setSansTouched(false);
            return;
        }
        setParsing(true);
        setParseError(null);
        try {
            const result = await apiPost<ParseCsrResponse>(endpoints.parseCsr, { pem });
            setParsedCsr(result);
            // Pre-fill editable fields from parsed CSR
            const fields: Record<string, string> = {};
            for (const f of DN_FIELDS) {
                fields[f] = result.subject[f] || '';
            }
            // Also include any extra fields from the CSR
            for (const [k, v] of Object.entries(result.subject)) {
                if (!DN_FIELDS.includes(k)) fields[k] = v;
            }
            setSubjectFields(fields);
            setSanList(result.sans.length > 0 ? result.sans.map(s => ({ ...s })) : []);
            // What the CSR filled in is judged at once; the fields it left empty wait to be left.
            setTouchedFields(fieldsFilledByCsr(result.subject));
            setSansTouched(result.sans.length > 0);
            setParseError(null);
        } catch (err: any) {
            setParsedCsr(null);
            setSubjectFields({});
            setSanList([]);
            setParseError(errorNotice(err, 'Failed to parse CSR'));
        } finally {
            setParsing(false);
        }
    }, [endpoints.parseCsr]);

    // Auto-parse on CSR change (debounced)
    useEffect(() => {
        const trimmed = csrPem.trim();
        if (!trimmed) {
            setParsedCsr(null);
            setParseError(null);
            return;
        }
        // Only parse if it looks like a CSR
        if (!trimmed.includes('-----BEGIN') && trimmed.length < 50) return;

        const timer = setTimeout(() => parseCsr(trimmed), 500);
        return () => clearTimeout(timer);
    }, [csrPem, parseCsr]);

    // --- Profile validation ---
    // Two-tier strategy: instant client-side checks per keystroke (no network) + a single
    // server-side confirmation per field-blur (canonical answer). The server stays the source
    // of truth for submission gating; the client mirror is for UX responsiveness only. This
    // replaces the prior 300ms-debounced server hammer that fired ~3 calls/second of typing.
    const hasFieldData = !!parsedCsr || tab === 'generate' || tab === 'kem';
    // True when subject/sans changed since the last server confirmation; cleared on blur after
    // the server call fires so a tab-through that doesn't actually edit anything stays free.
    const [pendingServerConfirm, setPendingServerConfirm] = useState(false);

    const confirmAgainstServer = useCallback(async (profileId: string) => {
        if (!profileId || !hasFieldData) return;
        setValidating(true);
        try {
            const result = await apiPost<ValidateResponse>(endpoints.validateAgainstProfile, {
                requestProfileId: profileId,
                subject: subjectFields,
                sans: sanList.filter(s => s.value.trim()),
            });
            setValidationResult(result);
            setPendingServerConfirm(false);
        } catch {
            // Leave the most recent client-side result in place — the server may be transiently
            // unavailable. Submit-time validation will catch any genuine mismatch.
        } finally {
            setValidating(false);
        }
    }, [endpoints.validateAgainstProfile, hasFieldData, subjectFields, sanList]);

    // Per-keystroke client-side validation. Pure synchronous JS, no network.
    useEffect(() => {
        if (!selectedRequestProfile || !hasFieldData) {
            setValidationResult(null);
            return;
        }
        if (!selectedProfileObj) return;
        const result = validateAgainstProfileClient(
            subjectFields,
            sanList.filter(s => s.value.trim()),
            selectedProfileObj.subjectDnRules,
            selectedProfileObj.sanRules,
        );
        setValidationResult(result);
        setPendingServerConfirm(true); // mark for next blur to confirm against server
    }, [subjectFields, sanList, selectedRequestProfile, parsedCsr, selectedProfileObj, hasFieldData]);

    // First server confirmation when a profile is selected — gives the operator a canonical
    // "yes the profile rules really say this" answer right away. Client-side runs above already.
    useEffect(() => {
        if (selectedRequestProfile && hasFieldData) {
            confirmAgainstServer(selectedRequestProfile);
        }
    }, [selectedRequestProfile]); // eslint-disable-line react-hooks/exhaustive-deps

    // Field-blur handler: if anything changed since the last server confirm, fire one server
    // call. Tab-through-without-edits stays free. Use on every editable input/select.
    const handleFieldBlur = useCallback(() => {
        if (pendingServerConfirm && selectedRequestProfile && hasFieldData) {
            confirmAgainstServer(selectedRequestProfile);
        }
    }, [pendingServerConfirm, selectedRequestProfile, hasFieldData, confirmAgainstServer]);

    // --- File upload ---
    const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
        const file = e.target.files?.[0];
        if (!file) return;
        setFileName(file.name);
        const reader = new FileReader();
        reader.onload = (ev) => {
            setCsrPem(ev.target?.result as string || '');
        };
        reader.readAsText(file);
    };

    // --- SAN helpers ---
    const updateSan = (idx: number, field: 'type' | 'value', val: string) => {
        const updated = [...sanList];
        updated[idx] = { ...updated[idx], [field]: val };
        setSanList(updated);
    };

    // --- Subject field update ---
    const updateSubjectField = (field: string, value: string) => {
        setSubjectFields(prev => ({ ...prev, [field]: value }));
    };

    // --- Get validation status for a field ---
    const getFieldValidation = (field: string): FieldValidationResult | undefined => {
        return validationResult?.fieldResults.find(r => r.field === field);
    };

    /**
     * The server's result for row `idx`. The validate call sends only the rows with a value, so
     * the results line up with those; a blank row has no result.
     */
    const getSanValidation = (idx: number): SanValidationResult | undefined => {
        if (!sanList[idx]?.value.trim()) return undefined;
        const filledIndex = sanList.slice(0, idx).filter(s => s.value.trim()).length;
        return validationResult?.sanResults[filledIndex];
    };

    const getRuleForField = (field: string): SubjectDnFieldRule | undefined => {
        return selectedProfileObj?.subjectDnRules?.find(r => r.field === field);
    };

    // The subject fields offered: not those the profile forbids, unless the parsed CSR carries one.
    const shownDnFields = visibleDnFields(DN_FIELDS, selectedProfileObj?.subjectDnRules ?? [], parsedCsr?.subject ?? null);
    const shownDnKey = shownDnFields.join(',');
    // A field that is no longer offered takes its value with it, so a hidden value is never sent.
    useEffect(() => {
        setSubjectFields((prev) => {
            const hidden = DN_FIELDS.filter((f) => !shownDnFields.includes(f) && prev[f]);
            if (hidden.length === 0) return prev;
            const next = { ...prev };
            for (const f of hidden) delete next[f];
            return next;
        });
    }, [shownDnKey]); // eslint-disable-line react-hooks/exhaustive-deps

    const leaveField = (field: string) => {
        setTouchedFields((prev) => (prev.has(field) ? prev : new Set(prev).add(field)));
        handleFieldBlur();
    };

    // The SAN types this request can carry. UPN is withheld only where the API behind the
    // form would sign it as a DNS name without saying so.
    const upnBlocked = tab === 'generate' && !allowUpnWithGeneratedKey;
    const sanTypes = upnBlocked ? SAN_TYPES.filter(t => t !== 'UPN') : SAN_TYPES;
    const blockedUpnRows = upnBlocked ? sanList.filter(s => s.type === 'UPN' && s.value.trim()) : [];

    /** A row's status for the SAN editor: a blocked UPN first, then the server's verdict. */
    const sanRowStatus = (san: SanEntry, idx: number): TypedEntryRowStatus | undefined => {
        if (upnBlocked && san.type === 'UPN') {
            return { status: 'error', message: 'A UPN cannot be requested with a server-generated key from here. Paste or upload a CSR instead, or remove this name.' };
        }
        if (!verdictShown(sansTouched, submitAttempted)) return undefined;
        const result = getSanValidation(idx);
        return result ? { status: result.status, message: result.message ?? undefined } : undefined;
    };

    const cnValue = (subjectFields['CN'] ?? '').trim();

    // Offer the action only when it would actually change something: the CN is hostname-shaped
    // and is not already present as a DNS SAN (case-insensitive, since DNS is).
    const cnAlreadyASan = sanList.some(
        s => s.type === 'DNS' && s.value.trim().toLowerCase() === cnValue.toLowerCase());
    // Respect the request profile. Offering to add a DNS SAN to a profile that forbids SANs —
    // or permits only Email/IP — would hand the operator a one-click way to fail validation.
    const profileAllowsDnsSan = (() => {
        const allowed = selectedProfileObj?.sanRules?.allowedTypes;
        if (!allowed) return true;                 // no rules configured means no restriction
        return allowed.some(t => t.toUpperCase() === 'DNS');
    })();

    const canAddCnAsSan = looksLikeHostname(cnValue) && !cnAlreadyASan && profileAllowsDnsSan;

    const addCnAsSan = () => {
        if (!canAddCnAsSan) return;
        // Reuse a blank DNS row if the operator already added one, rather than leaving an empty
        // row behind that will fail validation.
        const blankIdx = sanList.findIndex(s => s.type === 'DNS' && !s.value.trim());
        if (blankIdx >= 0) {
            updateSan(blankIdx, 'value', cnValue);
        } else {
            setSanList([...sanList, { type: 'DNS', value: cnValue }]);
        }
    };

    // --- Submit ---
    const hasValidationErrors = !!validationResult && !validationResult.valid;
    // Only an error the requester can see holds the button back; pressing it shows the rest.
    const validationErrorsShown = hasValidationErrors && errorsShown(
        validationResult?.fieldResults ?? [], (validationResult?.sanResults ?? []).some(r => r.status === 'error'),
        touchedFields, sansTouched, submitAttempted);
    // Where the picker holds only what the request profile designates, a request profile that
    // designates none cannot be used from here at all.
    const requestProfileLacksCertProfile = !listsCertProfiles && !!selectedProfileObj && certProfileChoices.length === 0;
    // The first thing missing, named beside the button; the button is disabled by the same answer.
    const submitBlock = requestSubmitBlock({
        caChosen: !!chosenCa,
        caNotIssuing: !!chosenCa?.outOfService,
        requestProfileChosen: !!selectedRequestProfile,
        signingProfileChosen: !!selectedSigningProfile,
        certProfileChosen: !!selectedCertProfile,
        requestProfileLacksCertProfile,
        tab,
        hasCsr: !!csrPem.trim(),
        keyChosen: !!chosenKey,
        kemChallenge: !!kemChallenge,
        kemExpired,
        kemProof: !!kemProofValue,
        hasValidationErrors: validationErrorsShown,
        blockedUpnNames: blockedUpnRows.length,
        notBefore: showValidityWindow ? notBefore : '',
        notAfter: showValidityWindow ? notAfter : '',
    });
    const submitBlocker = submitBlock?.text ?? null;
    const canSubmit = !loading && submitBlocker === null;
    /** The first thing missing, said beside `field`: nothing while a submission is in flight. */
    const missingAt = (field: RequestSubmitField) => (submitBlock && !loading && submitBlock.field === field
        ? <FieldHint tone={field === 'ca' && chosenCa?.outOfService ? 'warn' : undefined}>{submitBlock.text}</FieldHint>
        : null);

    const resetForm = () => {
        setCsrPem('');
        setFileName('');
        setParsedCsr(null);
        setSubjectFields({});
        setSanList([]);
        setSelectedRequestProfile('');
        setValidationResult(null);
        setTouchedFields(new Set());
        setSansTouched(false);
        setSubmitAttempted(false);
        setKemPublicKey('');
        setKemChallenge(null);
        setKemProof('');
        setKemError(null);
    };

    const handleSubmit = async () => {
        setSubmitAttempted(true);
        if (!selectedRequestProfile) { setError('Please select a request profile.'); return; }
        if ((tab === 'paste' || tab === 'upload') && !csrPem.trim()) { setError('Please provide a CSR.'); return; }
        if (tab === 'kem' && (!kemChallenge || !kemProofValue || kemExpired)) {
            setError(kemExpired ? 'The challenge has expired. Get a new one and answer it.' : 'Get a challenge and paste its proof first.');
            return;
        }
        if (!selectedSigningProfile) { setError('Please select a signing profile.'); return; }
        if (requestProfileLacksCertProfile) {
            setError('This request profile names no certificate profile this CA can issue under, so it cannot be used. Ask an administrator to set one.');
            return;
        }
        if (!effectiveCertProfileId) { setError('Please select a certificate profile.'); return; }
        if (tab === 'generate' && (!keyChoice || !chosenKey)) { setError('Choose a key the selected profiles accept.'); return; }
        if (blockedUpnRows.length > 0) {
            setError('A UPN name cannot be requested with a server-generated key from here. Paste or upload a CSR instead.');
            return;
        }
        // The press has put every verdict on show; the line beside the button now says what to fix.
        if (hasValidationErrors) return;

        setLoading(true);
        setError(null);
        setSuccess(null);

        const requiresApproval = needsApprover;
        const requiredApprovalCount = selectedProfileObj?.requiredApprovalCount;
        const validity = showValidityWindow ? {
            notBefore: notBefore ? new Date(notBefore).toISOString() : undefined,
            notAfter: notAfter ? new Date(notAfter).toISOString() : undefined,
        } : {};

        try {
            const subject: Record<string, string> = {};
            for (const [k, v] of Object.entries(subjectFields)) {
                if (v.trim()) subject[k] = v.trim();
            }
            const sans = sanList
                .filter(s => s.value.trim())
                .map(s => ({ type: s.type, value: s.value.trim() }));

            if (tab === 'kem') {
                // The holder's own ML-KEM key, proven by the answered challenge; no key is held.
                if (Object.keys(subject).length === 0) {
                    setError('Please fill in at least one subject field (e.g., CN).');
                    setLoading(false);
                    return;
                }
                const created = await apiPost<any>(endpoints.kemRequest!, kemSubmission(kemChallenge!, kemPublicKey, kemProofValue!, {
                    certificateProfileId: effectiveCertProfileId,
                    signingProfileId: selectedSigningProfile,
                    requestProfileId: selectedRequestProfile,
                }, subject, sans));
                setSuccess({
                    message: submittedMessage(mode, 'kem', requiresApproval),
                    requiresApproval,
                    requiredApprovalCount,
                    keyHeld: false,
                    requestId: created?.requestId,
                    subject: subject['CN'] || Object.values(subject)[0],
                });
            } else if (tab === 'generate') {
                // Server-side key generation flow — creates request, does NOT issue immediately
                if (Object.keys(subject).length === 0) {
                    setError('Please fill in at least one subject field (e.g., CN).');
                    setLoading(false);
                    return;
                }

                const created = await apiPost<any>(oneStep ? `${endpoints.requestWithKey}?issue=true` : endpoints.requestWithKey, {
                    subject,
                    sans,
                    keyAlgorithm: keyChoice!.algorithm,
                    keySize: requestKeySize(keyChoice!),
                    certProfileId: effectiveCertProfileId,
                    signingProfileId: selectedSigningProfile,
                    requestProfileId: selectedRequestProfile,
                    ...validity,
                });

                const certificateIssued = !!created?.certificateIssued;
                setSuccess({
                    message: certificateIssued
                        ? 'The certificate has been issued. Download it together with its private key below.'
                        : submittedMessage(mode, 'generate', requiresApproval),
                    requiresApproval: requiresApproval && !certificateIssued,
                    requiredApprovalCount,
                    keyHeld: created?.keyHeld !== false,
                    certificateIssued,
                    certificateSerial: certificateIssued ? created?.serialNumber : undefined,
                    csrPem: created?.csr,
                    requestId: created?.requestId,
                    subject: subject['CN'] || Object.values(subject)[0],
                });
            } else {
                // Standard CSR upload flow
                const created = await apiPost<any>(oneStep ? `${endpoints.upload}?issue=true` : endpoints.upload, {
                    pem: csrPem.trim(),
                    signingProfileId: selectedSigningProfile,
                    certificateProfileId: effectiveCertProfileId,
                    requestProfileId: selectedRequestProfile,
                    subjectOverrides: Object.keys(subject).length > 0 ? subject : undefined,
                    sanOverrides: sans.length > 0 ? sans : undefined,
                    ...validity,
                });

                const certificateIssued = !!created?.certificateIssued;
                setSuccess({
                    message: certificateIssued
                        ? 'The certificate has been issued; this request profile needs no separate approval.'
                        : submittedMessage(mode, 'csr', requiresApproval),
                    requiresApproval: requiresApproval && !certificateIssued,
                    requiredApprovalCount,
                    certificateIssued,
                    certificateSerial: certificateIssued ? created?.serialNumber : undefined,
                    requestId: certificateIssued ? created?.requestId : undefined,
                });
            }
            resetForm();
        } catch (err: any) {
            const notice = errorNotice(err, oneStep ? 'The certificate could not be issued.' : 'Certificate request failed');
            setError(oneStep && notice ? oneStepFailure(notice, typeof err?.status === 'number' ? err.status : undefined, err?.problem?.raw) : notice);
        } finally {
            setLoading(false);
        }
    };

    const dismissSuccess = () => setSuccess(null);

    const showFields = (!!parsedCsr || tab === 'generate' || tab === 'kem') && !!selectedRequestProfile;
    const fieldPair = header !== undefined ? FIELD_PAIR_IN_CARD : FIELD_PAIR;

    // The form's parts: each step, the panel of what the profiles allow, the Request button and the result.
    const stepProfiles = (
        <div data-tour="request-profiles" className={CARD}>
            <div className={CARD_HEAD}>
                <h3 className={CARD_TITLE}>Step 1: CA and Profiles</h3>
                <p className="text-xs text-ink-muted mt-1">The CA issues the certificate and decides which profiles can be used. The request profile sets the rules for the names and the certificate profiles allowed. The certificate profile and the signing profile decide which keys are accepted.</p>
            </div>
            <div className="p-4 space-y-3">
                <div className="space-y-4">
                    <div data-tour="request-field-ca">
                        {offeredCas.length === 1
                            ? <span className={labelClass}>Certificate Authority</span>
                            : <label htmlFor="request-ca" className={labelClass}>Certificate Authority</label>}
                        {offeredCas.length === 1 ? (
                            <>
                                <p id="request-ca" className="py-2 text-sm text-ink">{requestCaLabel(offeredCas[0])}</p>
                                {missingAt('ca')}
                                <FieldHint>
                                    {scope.kind === 'ca' ? 'The console is scoped to this CA.'
                                        : scope.kind === 'space' ? 'The only CA of this space you can request from.'
                                        : 'The only CA you can request from.'}
                                </FieldHint>
                            </>
                        ) : (
                            <>
                                <select
                                    id="request-ca"
                                    value={selectedCa}
                                    onChange={(e) => pickCa(e.target.value)}
                                    disabled={offeredCas.length === 0}
                                    className={inputClass}
                                >
                                    <option value="">Choose a certificate authority…</option>
                                    {offeredCas.map((ca) => (
                                        <option key={ca.id} value={ca.id}>{requestCaLabel(ca, defaultCaId)}</option>
                                    ))}
                                </select>
                                {missingAt('ca')}
                                {offeredCas.length > 1 && chosenCa && (
                                    <FieldHint>
                                        {!caPicked && chosenCa.id === defaultCaId
                                            ? 'Starts on the default CA. Changing the CA clears the profiles chosen below.'
                                            : 'Changing the CA clears the profiles chosen below.'}
                                    </FieldHint>
                                )}
                                {signingProfilesLoaded && offeredCas.length === 0 && (
                                    <FieldHint tone="warn">
                                        {scope.kind === 'ca' || scope.kind === 'space'
                                            ? 'No CA in the console\'s scope has a signing profile you can request against. Change the scope to request from another CA.'
                                            : 'No CA has a signing profile you can request against.'}
                                    </FieldHint>
                                )}
                            </>
                        )}
                        <FieldHint>{REQUEST_FIELD_EXPLANATIONS.ca.text}</FieldHint>
                    </div>
                    <div data-tour="request-field-request-profile">
                        <label htmlFor="request-profile" className={labelClass}>Request Profile</label>
                        <select
                            id="request-profile"
                            value={selectedRequestProfile}
                            onChange={(e) => setSelectedRequestProfile(e.target.value)}
                            disabled={!chosenCa}
                            className={inputClass}
                        >
                            <option value="">Choose a request profile…</option>
                            {requestProfileGroups.first.map((p) => (
                                <option key={p.id} value={p.id}>{p.name}</option>
                            ))}
                            {requestProfileGroups.last.length > 0 && (
                                <optgroup label={PROTOCOL_PROFILES_GROUP}>
                                    {requestProfileGroups.last.map((p) => (
                                        <option key={p.id} value={p.id}>{p.name}</option>
                                    ))}
                                </optgroup>
                            )}
                        </select>
                        {missingAt('requestProfile')}
                        {requestProfileSplit.unusable.length > 0 && (
                            <FieldHint>Not offered on this CA: {requestProfileSplit.unusable.map((p) => p.name).join(', ')}, which {requestProfileSplit.unusable.length === 1 ? 'names' : 'name'} no certificate profile it can issue under.</FieldHint>
                        )}
                        {requestFormDescription(listedProfile?.description) && <FieldHint>{requestFormDescription(listedProfile?.description)}</FieldHint>}
                        <FieldHint>{REQUEST_FIELD_EXPLANATIONS.requestProfile.text}</FieldHint>
                    </div>
                    <div data-tour="request-field-cert-profile">
                        <label htmlFor="cert-profile" className={labelClass}>Certificate Profile</label>
                        <select
                            id="cert-profile"
                            value={selectedCertProfile}
                            onChange={(e) => setSelectedCertProfile(e.target.value)}
                            disabled={!chosenCa || !selectedRequestProfile}
                            className={inputClass}
                        >
                            <option value="">Choose a certificate profile…</option>
                            {certProfileChoices.map((p) => (
                                <option key={p.id} value={p.id}>{p.name}</option>
                            ))}
                        </select>
                        {missingAt('certProfile')}
                        {selectedRequestProfile && !offersEveryCertProfile && !requestProfileLacksCertProfile && (
                            <FieldHint>The ones the request profile allows and the CA can issue under.</FieldHint>
                        )}
                        <FieldHint>{REQUEST_FIELD_EXPLANATIONS.certProfile.text}</FieldHint>
                    </div>
                    <div data-tour="request-field-signing-profile">
                        <label htmlFor="signing-profile" className={labelClass}>Signing Profile</label>
                        <select
                            id="signing-profile"
                            value={selectedSigningProfile}
                            onChange={(e) => setSelectedSigningProfile(e.target.value)}
                            disabled={!chosenCa}
                            className={inputClass}
                        >
                            <option value="">Choose a signing profile…</option>
                            {caSigningProfiles.map((p) => (
                                <option key={p.id || p.name} value={p.id}>
                                    {p.name || p.id}{p.isDefault ? ' (default)' : ''}
                                </option>
                            ))}
                        </select>
                        {missingAt('signingProfile')}
                        <FieldHint>{REQUEST_FIELD_EXPLANATIONS.signingProfile.text}</FieldHint>
                    </div>
                </div>
                {needsApprover && (
                    <div className="flex flex-wrap gap-2">
                        <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-warn-soft text-warn border border-warn/40">
                            Requires Approval{selectedProfileObj.requiredApprovalCount ? ` (${selectedProfileObj.requiredApprovalCount})` : ''}
                        </span>
                        {approvalOutlook?.requesterMaySelfApprove && (
                            <span className="inline-flex items-center px-2 py-0.5 rounded text-xs font-medium bg-sunken text-ink-muted border border-line">
                                Self-approval allowed
                            </span>
                        )}
                    </div>
                )}
                {needsApprover && !selectedProfileObj?.requireApproval && <FieldHint>{BY_HAND_APPROVAL_LINE}</FieldHint>}
                {approvalOutlook?.requesterMaySelfApprove && (
                    <FieldHint>You may approve this request yourself once it is made; your approval completes it. It stays recorded as self-approved.</FieldHint>
                )}
                {approvalOutlook && !approvalOutlook.canComplete && (
                    <FieldHint tone="warn">
                        Nobody could complete this approval: it needs {approvalOutlook.requiredCount} {approvalOutlook.requiredCount === 1 ? 'approval' : 'approvals'}, and {approvalOutlook.othersWhoCanApprove === 1 ? '1 other account' : `${approvalOutlook.othersWhoCanApprove} other accounts`} can approve requests on this CA. The request would wait until someone can.
                    </FieldHint>
                )}
                {oneStep && <FieldHint>{ONE_STEP_LINE}</FieldHint>}
            </div>
        </div>
    );
    const allowedPanel = (sticky: boolean) => (
        <div data-tour="request-allowed" className={sticky ? `${CARD} ${PANEL_STICKY}` : CARD}>
            <div className={CARD_HEAD}>
                <h3 className={CARD_TITLE}>What These Profiles Allow</h3>
                <p className="text-xs text-ink-muted mt-1">The server holds the request to these at submission, approval and issuance.</p>
            </div>
            <div className="p-4">
                <ConstraintPanel
                    groups={constraintGroups}
                    empty="Choose a CA, then a request profile to see its rules for the names, and a signing and a certificate profile to see the issuing CA, the certificate's usages and validity, and the keys they accept."
                    pending={keyOptionsLoading ? 'Checking what the signing and certificate profile allow…' : null}
                />
                {keyOptionsError && tab !== 'generate' && (
                    <div className="mt-3"><InlineNotice notice={keyOptionsError} variant="line" /></div>
                )}
                {keyOptions?.pqcOnly && <div className="mt-3"><InlineNotice notice={PQC_ONLY_Q1} severity="info" /></div>}
            </div>
        </div>
    );
    // Step 2: the key, in a CSR made elsewhere or generated by the CA
    const stepKey = (
        <div data-tour="request-key" className={CARD}>
            <div className={CARD_HEAD}>
                <h3 className={CARD_TITLE}>Step 2: Key</h3>
            </div>
            <div className="p-4 space-y-4">
                {/* The ways to supply the key, as underlined tabs, with one hint line for the chosen way. */}
                <div>
                    <div className="tab-strip" role="tablist" aria-label="How the key is supplied">
                        <button type="button" role="tab" aria-selected={tab === 'paste'} data-tour="request-key-paste" onClick={() => setTab('paste')} className={keyTabClass(tab === 'paste')}>
                            Paste CSR
                        </button>
                        <button type="button" role="tab" aria-selected={tab === 'upload'} data-tour="request-key-upload" onClick={() => setTab('upload')} className={keyTabClass(tab === 'upload')}>
                            Upload CSR File
                        </button>
                        <button type="button" role="tab" aria-selected={tab === 'generate'} data-tour="request-key-generate" onClick={() => setTab('generate')} className={keyTabClass(tab === 'generate')}>
                            Generate Key Pair
                        </button>
                        {kemOffered && (
                            <button type="button" role="tab" aria-selected={tab === 'kem'} onClick={() => setTab('kem')} className={keyTabClass(tab === 'kem')}>
                                I Have an ML-KEM Key
                            </button>
                        )}
                    </div>
                    {tab !== 'kem' && <FieldHint className="mt-2">{REQUEST_FIELD_EXPLANATIONS[KEY_TAB_EXPLANATION[tab]].text}</FieldHint>}
                    {missingAt('key')}
                </div>

                {tab === 'paste' && (
                    <div>
                        <label className={labelClass}>PEM-encoded CSR</label>
                        <textarea
                            value={csrPem}
                            onChange={(e) => setCsrPem(e.target.value)}
                            placeholder={"-----BEGIN CERTIFICATE REQUEST-----\n...\n-----END CERTIFICATE REQUEST-----"}
                            rows={8}
                            className={`${inputClass} font-mono resize-y`}
                        />
                    </div>
                )}

                {tab === 'upload' && (
                    <div>
                        <label className={labelClass}>CSR File (.pem, .csr)</label>
                        <input
                            type="file"
                            accept=".pem,.csr,.req,.txt"
                            onChange={handleFileUpload}
                            className="block w-full text-sm text-ink-muted file:mr-4 file:py-2 file:px-4 file:rounded file:border file:border-line-strong file:text-sm file:bg-sunken file:text-ink hover:file:bg-hover"
                        />
                        {fileName && (
                            <p className="mt-2 text-xs text-ink-muted">Loaded: {fileName}</p>
                        )}
                        {csrPem && (
                            <pre className="mt-2 p-2 bg-sunken border border-line rounded text-ink-muted data-mono max-h-40 overflow-auto">
                                {csrPem.substring(0, 500)}{csrPem.length > 500 ? '...' : ''}
                            </pre>
                        )}
                    </div>
                )}

                {tab === 'generate' && (
                    <div className="space-y-4">
                        {!keyOptionsWanted && (
                            <FieldHint>Choose a signing profile and a certificate profile in step 1. The keys they accept are then listed here.</FieldHint>
                        )}
                        {keyOptionsLoading && (
                            <p className="text-xs text-ink-muted">Checking which keys these profiles accept...</p>
                        )}
                        {keyOptionsError && (
                            <div className="bg-crit-soft border border-crit/40 rounded p-3">
                                <InlineNotice notice={keyOptionsError} variant="line" />
                            </div>
                        )}
                        {keyOptions && offeredKeys.length === 0 && (
                            <FieldHint tone="warn">
                                Signing profile <span className="font-semibold">{keyOptions.signingProfileName}</span> and certificate profile <span className="font-semibold">{keyOptions.certProfileName}</span> accept no key the CA can generate. Choose other profiles in step 1, or paste or upload a CSR made elsewhere.
                            </FieldHint>
                        )}
                        {keyOptions && offeredKeys.length > 0 && (
                            <>
                                <div className={fieldPair}>
                                    <div>
                                        <label htmlFor="key-algorithm" className={labelClass}>Key Algorithm</label>
                                        <select
                                            id="key-algorithm"
                                            value={keyChoice?.algorithm ?? ''}
                                            onChange={(e) => setKeyChoice(chooseAlgorithm(offeredKeys, e.target.value))}
                                            className={inputClass}
                                        >
                                            {/* An ML-KEM key is never pre-selected: with only ML-KEM keys on offer, the requester chooses. */}
                                            {!keyChoice && <option value="" disabled>Choose a key algorithm</option>}
                                            {offeredAlgorithms(offeredKeys, defaultKeyFamilyOf(keyOptions.defaultKeyFamily)).map(a => (
                                                <option key={a} value={a}>{algorithmOptionLabel(a, defaultKeyFamilyOf(keyOptions.defaultKeyFamily))}</option>
                                            ))}
                                        </select>
                                        {keyChoiceHints(keyChoice).map((hint) => <FieldHint key={hint.text} tone={hint.tone}>{hint.text}</FieldHint>)}
                                    </div>
                                    {keyChoice && chosenKeySizes.length > 0 && (
                                        <div>
                                            <label htmlFor="key-size" className={labelClass}>{keyChoice.algorithm === 'ECDSA' ? 'Curve' : 'Key Size'}</label>
                                            <select
                                                id="key-size"
                                                value={keyChoice.keySize ?? ''}
                                                onChange={(e) => setKeyChoice({ algorithm: keyChoice.algorithm, keySize: e.target.value })}
                                                className={inputClass}
                                            >
                                                {chosenKeySizes.map(s => (
                                                    <option key={s} value={s}>{sizeLabel(s)}</option>
                                                ))}
                                            </select>
                                            {keyChoice.algorithm === 'RSA' && (keyChoice.keySize === '7680' || keyChoice.keySize === '8192') && (
                                                <p className="text-xs text-warn mt-1">
                                                    High-compute RSA: key generation may take 30 seconds or more.
                                                </p>
                                            )}
                                        </div>
                                    )}
                                </div>
                                <FieldHint>
                                    Only the keys that signing profile <span className="font-semibold">{keyOptions.signingProfileName}</span> and certificate profile <span className="font-semibold">{keyOptions.certProfileName}</span> accept are offered.
                                    {chosenKey && !choiceSignsNoRequest(keyChoice) && <> The CA generates the key and signs the request with <span className="data-mono">{chosenKey.signatureAlgorithm}</span>.</>}
                                </FieldHint>
                            </>
                        )}
                        {keyOptions && keyOptions.refused.length > 0 && (
                            <details className="text-xs text-ink-muted" open={offeredKeys.length === 0}>
                                <summary className="cursor-pointer">Keys not offered ({keyOptions.refused.length})</summary>
                                <ul className="mt-2 space-y-1">
                                    {groupRefusals(keyOptions.refused).map(g => (
                                        <li key={g.reason}><span className="text-ink">{g.keys.join(', ')}</span>: {g.reason}</li>
                                    ))}
                                </ul>
                            </details>
                        )}
                        <InlineNotice notice="The CA holds the private key only until the certificate is issued and you download the .pfx; it is deleted on delivery." severity="info" />
                    </div>
                )}

                {tab === 'kem' && (
                    <div className="space-y-4">
                        <InlineNotice notice={KEM_OWN_KEY_NOTICE} severity="info" />
                        <div>
                            <label htmlFor="kem-public-key" className={labelClass}>ML-KEM public key (PEM)</label>
                            <textarea
                                id="kem-public-key"
                                value={kemPublicKey}
                                onChange={(e) => { setKemPublicKey(e.target.value); setKemChallenge(null); setKemProof(''); }}
                                placeholder={"-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"}
                                rows={6}
                                className={`${inputClass} font-mono resize-y`}
                            />
                            <FieldHint className="mt-1">To make a key with OpenSSL 3.5 or later:</FieldHint>
                            <pre className="mt-1 p-2 bg-sunken border border-line rounded text-ink data-mono text-xs overflow-x-auto">{KEM_KEYGEN_COMMANDS.join('\n')}</pre>
                        </div>
                        <button type="button" onClick={requestKemChallenge} disabled={kemBusy || !looksLikePublicKey(kemPublicKey)}
                            className="px-4 py-2 text-sm rounded border border-line-strong bg-raised text-ink hover:bg-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors">
                            {kemBusy ? 'Getting challenge…' : (kemChallenge ? 'Get a New Challenge' : 'Get Challenge')}
                        </button>
                        {kemError && (
                            <div className="bg-crit-soft border border-crit/40 rounded p-3">
                                <InlineNotice notice={kemError} variant="line" />
                            </div>
                        )}
                        {kemChallenge && (
                            <div className="space-y-3">
                                <p className="text-xs text-ink-muted">
                                    Challenge for an <span className="font-semibold text-ink">{kemChallenge.algorithm}</span> key.{' '}
                                    {kemExpired ? <span className="text-warn">It has expired; get a new one.</span> : <>Answer it within {timeLeft(kemChallenge, kemNow)}; it is accepted once.</>}
                                </p>
                                <div className="flex flex-wrap gap-2">
                                    <button type="button" onClick={() => downloadText(ciphertextBytes(kemChallenge) as Uint8Array<ArrayBuffer>, KEM_FILES.challenge, 'application/octet-stream')}
                                        className="px-3 py-1.5 text-xs font-medium rounded border border-line-strong text-ink hover:bg-hover transition-colors">
                                        Download {KEM_FILES.challenge}
                                    </button>
                                    <button type="button" onClick={() => downloadText(kemChallenge.token, KEM_FILES.token, 'text/plain')}
                                        className="px-3 py-1.5 text-xs font-medium rounded border border-line-strong text-ink hover:bg-hover transition-colors">
                                        Download {KEM_FILES.token}
                                    </button>
                                </div>
                                <div>
                                    <FieldHint>In the folder with your private key and the two files, in a POSIX shell:</FieldHint>
                                    <pre className="mt-1 p-2 bg-sunken border border-line rounded text-ink data-mono text-xs overflow-x-auto">{KEM_ANSWER_COMMANDS.join('\n')}</pre>
                                </div>
                                <div>
                                    <label htmlFor="kem-proof" className={labelClass}>Proof</label>
                                    <input id="kem-proof" type="text" value={kemProof} onChange={(e) => setKemProof(e.target.value)}
                                        autoComplete="off" spellCheck={false} placeholder="The 64 hexadecimal characters after = " className={`${inputClass} font-mono`} />
                                    {kemProof.trim() && !kemProofValue && (
                                        <FieldHint tone="warn">Paste the 64 hexadecimal characters openssl printed after the equals sign.</FieldHint>
                                    )}
                                </div>
                            </div>
                        )}
                    </div>
                )}

                {/* Parse status */}
                {parsing && (
                    <p className="text-xs text-ink-muted">Parsing CSR...</p>
                )}
                {parseError && (
                    <div className="bg-crit-soft border border-crit/40 rounded p-3">
                        <InlineNotice notice={parseError} variant="line" />
                    </div>
                )}

                {/* Key info badges */}
                {parsedCsr && (
                    <div className="flex flex-wrap gap-2">
                        <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-info-soft text-info border border-info/40">
                            {compositeDescription(parsedCsr.keyAlgorithm)} {parsedCsr.keySize && `(${parsedCsr.keySize})`}
                        </span>
                        <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-accent-soft text-accent-ink border border-accent/40">
                            {compositeDescription(parsedCsr.signatureAlgorithm)}
                        </span>
                        {parsedCsr.valid ? (
                            <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-ok-soft text-ok border border-ok/40">
                                Signature Valid
                            </span>
                        ) : (
                            <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-crit-soft text-crit border border-crit/40">
                                Signature Invalid
                            </span>
                        )}
                        {(parsedCsr.requestedExtensions?.keyUsage?.length ?? 0) > 0 && (
                            <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-sunken text-ink border border-line-strong" title={parsedCsr.requestedExtensions!.keyUsage.join(', ')}>
                                KU: {parsedCsr.requestedExtensions!.keyUsage.length}
                            </span>
                        )}
                        {(parsedCsr.requestedExtensions?.extendedKeyUsage?.length ?? 0) > 0 && (
                            <span className="inline-flex items-center px-3 py-1 rounded-full text-xs font-medium bg-sunken text-ink border border-line-strong" title={parsedCsr.requestedExtensions!.extendedKeyUsage.join(', ')}>
                                EKU: {parsedCsr.requestedExtensions!.extendedKeyUsage.length}
                            </span>
                        )}
                    </div>
                )}
            </div>
        </div>
    );
    // Step 3: Editable Certificate Fields
    const stepFields = showFields && (
        <div className={CARD}>
            <div className={`${CARD_HEAD} flex items-start justify-between gap-3`}>
                <div>
                    <h3 className={CARD_TITLE}>Step 3: Certificate Fields</h3>
                    <p className="text-xs text-ink-muted mt-1">{parsedCsr ? 'Pre-filled from CSR. Edit as needed.' : tab === 'kem' ? 'The certificate carries these names; there is no CSR.' : 'The server builds the CSR from these fields.'}</p>
                </div>
                {validating && <span className="text-xs text-ink-muted">Validating...</span>}
                {validationResult && !validating && (
                    validationResult.valid
                        ? <span className="text-xs text-ok">All checks passed</span>
                        : validationErrorsShown && <span className="text-xs text-crit">Fix the fields marked in error</span>
                )}
            </div>
            <div className="p-4 space-y-4">
                {/* Subject DN Fields */}
                <div>
                    <h4 className="text-xs font-semibold text-ink mb-3 uppercase tracking-wide">Subject DN</h4>
                    <div className="space-y-3">
                        {shownDnFields.map((field) => {
                            const rule = getRuleForField(field);
                            const validation = verdictShown(touchedFields.has(field), submitAttempted) ? getFieldValidation(field) : undefined;
                            const required = isRequiredField(rule);
                            const words = dnRuleInWords(rule);
                            const inputId = `request-dn-${field}`;
                            return (
                                <div key={field} className="flex items-start gap-3">
                                    <label htmlFor={inputId} className="w-12 pt-2 data-mono font-semibold text-ink-muted text-right flex-shrink-0">
                                        {field}{required && <span aria-hidden="true">*</span>}:
                                    </label>
                                    <div className="flex-1">
                                        <div className="flex items-center">
                                            <input
                                                id={inputId}
                                                type="text"
                                                value={subjectFields[field] || ''}
                                                onChange={(e) => updateSubjectField(field, e.target.value)}
                                                onBlur={() => leaveField(field)}
                                                className={`${FIELD_INPUT} ${statusBorder(validation?.status)}`}
                                                placeholder={dnFieldPlaceholder(field, rule)}
                                                aria-required={required || undefined}
                                                disabled={!!rule?.fixedValue}
                                            />
                                            {statusIcon(validation?.status)}
                                        </div>
                                        {/* The verdict once the field is left or submission tried; until then the rule in words, its pattern on hover. */}
                                        {validation?.message && (
                                            <p className={`text-xs mt-1 ${statusText(validation.status)}`}>
                                                {validation.message}
                                            </p>
                                        )}
                                        {words && !validation?.message && (
                                            <p className="text-xs mt-1 text-ink-muted" title={words.pattern ?? undefined}>
                                                {words.text}
                                            </p>
                                        )}
                                    </div>
                                </div>
                            );
                        })}
                    </div>
                </div>

                {/* SAN List */}
                <div>
                    <h4 className="text-xs font-semibold text-ink mb-3 uppercase tracking-wide">Subject Alternative Names</h4>
                    <div>
                        {/* Validation is the server's (validate-against-profile on blur), so the
                            editor's own per-type checks are off and its status comes from there. */}
                        <TypedEntryListEditor
                            aria-label="Subject Alternative Names"
                            value={sanList}
                            onChange={setSanList}
                            types={SAN_TYPE_DEFS}
                            offeredTypes={sanTypes}
                            defaultType="DNS"
                            validate={false}
                            rowStatus={sanRowStatus}
                            onBlur={() => { setSansTouched(true); handleFieldBlur(); }}
                            addLabel="+ Add SAN"
                            actions={canAddCnAsSan && (
                                <button
                                    type="button"
                                    onClick={addCnAsSan}
                                    title={`Add ${cnValue} as a DNS Subject Alternative Name`}
                                    className="px-3 py-1.5 text-xs text-ink border border-line-strong rounded hover:bg-hover transition-colors"
                                >
                                    + Use CN as DNS SAN
                                    <span className="ml-1.5 font-mono opacity-80">{cnValue}</span>
                                </button>
                            )}
                        />
                    </div>

                    {/* Clients have not used the CN for hostname verification since RFC 2818
                        was deprecated, and the CA/Browser Forum requires the name in a SAN.
                        A certificate with a hostname CN and no matching DNS SAN therefore
                        looks correct here and is rejected by every browser. Say so before
                        it is issued, not after. */}
                    {canAddCnAsSan && (
                        <p className="text-xs text-warn mt-2">
                            <span className="font-semibold">{cnValue}</span> is not listed as a DNS SAN.
                            Clients ignore the Common Name for hostname verification, so this
                            certificate would not validate for that name.
                        </p>
                    )}
                    {/* SAN rules hint */}
                    {selectedProfileObj?.sanRules && (
                        <p className="text-xs text-ink-muted mt-2">
                            Allowed types: {selectedProfileObj.sanRules.allowedTypes?.join(', ') || 'Any'}
                            {selectedProfileObj.sanRules.required ? ' | At least one SAN required' : ''}
                        </p>
                    )}
                </div>
            </div>
        </div>
    );
    // Validity window
    const stepValidity = showValidityWindow && (
        <div className={CARD}>
            <div className={CARD_HEAD}>
                <h3 className={CARD_TITLE}>Step {showFields ? 4 : 3}: Validity</h3>
            </div>
            <div className="p-4">
            <div className={fieldPair}>
                <div>
                    <label htmlFor="request-not-before" className={labelClass}>Not Before</label>
                    <DateTimeInput
                        id="request-not-before"
                        value={notBefore}
                        onChange={(e) => { setNotBefore(e.target.value); setNotBeforeEdited(true); }}
                        className={inputClass}
                    />
                </div>
                <div>
                    <label htmlFor="request-not-after" className={labelClass}>Not After</label>
                    <DateTimeInput
                        id="request-not-after"
                        value={notAfter}
                        onChange={(e) => { setNotAfter(e.target.value); setNotAfterEdited(true); }}
                        // Bound to the effective ceiling so the picker cannot offer a date
                        // issuance would shorten. Browsers differ on whether they block an
                        // out-of-range value or merely flag it, so the explicit check below
                        // still runs — max is a convenience, not the enforcement.
                        max={ceilingNotice?.maxInputValue || undefined}
                        className={inputClass}
                    />
                    {missingAt('validity')}
                    {ceilingNotice && (
                        <p className={`text-[11px] mt-1 ${ceilingNotice.tone === 'warn'
                            ? 'text-warn'
                            : 'text-ink-muted'}`}>
                            {ceilingNotice.text}
                        </p>
                    )}
                    {notAfterExceedsCeiling && ceiling && (
                        <p className="text-[11px] mt-1 text-crit">
                            {ceiling.spaceBehavior === 'Refuse' && ceiling.spaceCeilingApplies && ceiling.resolution.boundBy === 'Space'
                                ? 'This exceeds the ceiling above and will be refused.'
                                : 'This exceeds the ceiling above and will be shortened at issuance.'}
                        </p>
                    )}
                </div>
            </div>
            {/* One hint for the pair: both stay empty until the profiles say how long the certificate may run. */}
            {(!notBefore && !notBeforeEdited) || (!notAfter && !notAfterEdited) ? (
                <FieldHint className="mt-2">Both are filled in when a signing and a certificate profile are chosen: Not Before with the current time, Not After from the certificate profile's default validity, within the profiles' limits. Enter a date if one stays empty.</FieldHint>
            ) : null}
            </div>
        </div>
    );
    const submitRow = (
        <div data-tour="request-submit" className="flex flex-wrap items-center gap-4">
            <button
                onClick={handleSubmit}
                disabled={!canSubmit}
                className="px-6 py-2 text-sm font-semibold bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
            >
                {submitButtonLabel(submitHow, oneStep, loading)}
            </button>
            {submitBlocker && !loading && (
                <p className="text-xs text-ink-muted">{requestSubmitSummary(submitBlock!, showFields ? 4 : 3)}</p>
            )}
            {!submitBlocker && !loading && chosenCa && (oneStep
                ? <p className="text-xs text-ink-muted">Issued by <span className="font-medium text-ink">{chosenCa.name}</span> as soon as you submit; no separate approval applies.</p>
                : <p className="text-xs text-ink-muted">Requested from <span className="font-medium text-ink">{chosenCa.name}</span>.</p>)}
        </div>
    );
    const errorPanel = error && (
        <div className="bg-crit-soft border border-crit/40 rounded-lg p-4">
            <InlineNotice notice={error} variant="line" />
        </div>
    );
    // The result stands in place of the form; Submit Another brings the emptied form back.
    const successPanel = success && (<>
        {(
            <div className={`${success.requiresApproval
                ? 'bg-warn-soft border-warn/40'
                : 'bg-ok-soft border-ok/40'} border rounded-lg p-4 space-y-3`}>
                <p className={`text-sm font-semibold ${success.requiresApproval ? 'text-warn' : 'text-ok'}`}>
                    {success.message}
                </p>
                {success.requiresApproval && success.requiredApprovalCount != null && (
                    <DetailField label="Approvals Required" value={String(success.requiredApprovalCount)} />
                )}
                {success.requestId && <DetailField label="Request" value={success.requestId} mono />}
                {success.keyHeld && success.requestId && (
                    <div className="bg-warn-soft border border-warn/40 rounded p-3 space-y-2">
                        {success.certificateIssued ? (
                            <HeldKeyDownload
                                endpoint={endpoints.pkcs12(success.requestId)}
                                cmsEndpoint={endpoints.keyCms?.(success.requestId)}
                                recipientsEndpoint={endpoints.kemRecipients}
                                requestId={success.requestId}
                                fileName={success.subject || `request-${success.requestId}`}
                                keyHeld
                                issued
                            />
                        ) : (
                            <p className="text-xs text-warn">
                                Your private key is held by the CA until the certificate is issued. Download the .pfx from{' '}
                                <Link to={requestsPath} className="underline hover:text-warn">
                                    {mode === 'admin' ? 'the Requests page' : 'My Requests'}
                                </Link>{' '}
                                once the certificate is issued.
                            </p>
                        )}
                        {success.csrPem && (
                            <div className="flex flex-wrap gap-2">
                                <button type="button"
                                    onClick={() => downloadText(success.csrPem!, `request-${success.requestId || 'csr'}.csr`, 'application/pkcs10')}
                                    className="px-3 py-1.5 text-xs font-medium rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors">
                                    Download CSR
                                </button>
                            </div>
                        )}
                    </div>
                )}
                <div className="flex flex-wrap gap-3 pt-2">
                    {mode === 'admin' && success.certificateSerial && (
                        <Link to={`/certificates/${encodeURIComponent(success.certificateSerial)}`} className="px-4 py-2 text-sm rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors">
                            View Certificate
                        </Link>
                    )}
                    <Link to={requestsPath} className="px-4 py-2 text-sm rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors">
                        {mode === 'admin' ? 'View Requests' : 'View My Requests'}
                    </Link>
                    <button onClick={dismissSuccess}
                        className="px-4 py-2 text-sm rounded border border-line-strong bg-raised text-ink hover:bg-hover transition-colors">
                        Submit Another
                    </button>
                </div>
            </div>
        )}
    </>);

    // On a page that gives the header (the admin Request Certificate page), every part is a card of the
    // Synergy layout (requestCertificateLayout.ts) and the heading and tabs move with the cards.
    if (header !== undefined) {
        if (successPanel) {
            return (
                <CardLayout header={header} blockSets={blockSets} cards={requestResultCards()
                    .map((c) => ({ ...c, content: <div className="@container min-w-0">{successPanel}</div> }))} />
            );
        }
        const nodes: Record<string, React.ReactNode> = {
            'step-profiles': stepProfiles,
            allowed: allowedPanel(false),
            'step-key': stepKey,
            'step-fields': stepFields,
            'step-validity': stepValidity,
            submit: <div className="space-y-4 sm:space-y-6">{submitRow}{errorPanel}</div>,
        };
        return (
            <CardLayout header={header} blockSets={blockSets} cards={requestFormCards({ fields: showFields, validity: showValidityWindow })
                .map((c) => ({ ...c, content: <div className="@container min-w-0">{nodes[c.id]}</div> }))} />
        );
    }

    if (successPanel) {
        return (
            <div className={embedded ? 'space-y-4 sm:space-y-6' : 'p-3 sm:p-6 space-y-4 sm:space-y-6'}>
                {!embedded && <h1 className="text-xl font-semibold text-ink">Request Certificate</h1>}
                {successPanel}
            </div>
        );
    }

    return (
        <div className={embedded ? 'space-y-4 sm:space-y-6' : 'p-3 sm:p-6 space-y-4 sm:space-y-6'}>
            {!embedded && <h1 className="text-xl font-semibold text-ink">Request Certificate</h1>}

            {/* Step 1 and the later steps on the left; what the profiles impose on the right, in view while the steps scroll */}
            <div className={STEP_ROW}>
                <div className="lg:col-start-1 lg:row-start-1 min-w-0">{stepProfiles}</div>
                <div className={PANEL_CELL}>{allowedPanel(true)}</div>
                {/* The later steps keep to the column of step 1, so the edges line up. */}
                <div className="space-y-4 sm:space-y-6 min-w-0 lg:col-start-1 lg:row-start-2">
                    {stepKey}
                    {stepFields}
                    {stepValidity}
                    {submitRow}
                    {errorPanel}
                </div>
            </div>
        </div>
    );
};

export default CertificateRequestForm;
