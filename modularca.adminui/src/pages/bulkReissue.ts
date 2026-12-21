/*
 * The bulk reissue of a CA's certificates on the CA's page: what the form offers and sends, how
 * a plan, a run and its report read, and every sentence the panel shows. The plan and the run
 * are the server's (POST /api/v1/admin/authorities/{caId}/reissue-plans and what follows it).
 */
import { Capabilities, type BulkReissueFilters, type BulkReissuePlanRequest, type BulkReissueTotals, type BulkReissueView } from '@shared/generated';
import { isHighComputeSlhDsa } from '@shared/slhDsa';
import type { CaCapabilities, EffectiveCapabilities } from '../authz';

/** The capability every bulk reissue endpoint asks on the CA. */
const CA_MANAGE = Capabilities.CaManage;

/** The label of the system signing CA, which issues nothing. */
const SYSTEM_SIGNING_CA = 'system-signing-ca';

/** The pace a run may be given, in certificates a minute. The server applies the same bounds. */
export const PACE_MIN = 1;
export const PACE_MAX = 6000;
export const PACE_DEFAULT = 600;

/** From this many certificates on, a run is marked as heavy before it is started. */
export const HEAVY_RUN_CERTIFICATES = 1000;

/** How often the panel asks for progress while a plan is computed or a run is under way. */
export const POLL_MS = 3000;

/** What the form holds before it is turned into a request. */
export interface BulkReissueForm {
    /** Empty for the CA itself. */
    targetCaId: string;
    targetSigningProfileId: string;
    certProfileIds: string[];
    /** A date as the date input gives it (yyyy-mm-dd), or empty. */
    expiresBefore: string;
    expiresAfter: string;
    keyFamily: '' | 'classical' | 'postQuantum' | 'composite';
    keyAlgorithm: string;
    revokeSuperseded: boolean;
    notifyHolders: boolean;
    certificatesPerMinute: number | '';
}

/** The form as it opens: this CA, every live certificate, nothing revoked, nobody notified. */
export function emptyForm(): BulkReissueForm {
    return {
        targetCaId: '', targetSigningProfileId: '', certProfileIds: [], expiresBefore: '', expiresAfter: '',
        keyFamily: '', keyAlgorithm: '', revokeSuperseded: false, notifyHolders: false, certificatesPerMinute: PACE_DEFAULT,
    };
}

/** Whether the caller may plan and run a bulk reissue of this CA: ca.manage on it. */
export function mayBulkReissue(caps: EffectiveCapabilities | null | undefined, caId: string | null | undefined): boolean {
    if (!caps || !caId) return false;
    return !!caps.cas.find((c) => c.id === caId)?.capabilities.includes(CA_MANAGE);
}

/**
 * Why the action is not offered for this CA, or null when it is: a CA without a certificate has
 * issued nothing, and the system signing CA issues nothing.
 */
export function bulkReissueUnavailable(ca: any): string | null {
    if (!ca?.certificate) return 'This CA has no certificate, so it has issued nothing to reissue.';
    if (String(ca.label || '').toLowerCase() === SYSTEM_SIGNING_CA) return 'The system signing CA issues no certificates, so it has none to reissue.';
    return null;
}

/**
 * The CAs a plan of `sourceCaId` may name as its target: X.509 CAs of the same space that the
 * caller administers, without the source itself and without the system signing CA. The server
 * refuses any other.
 */
export function targetCaChoices(caps: EffectiveCapabilities | null | undefined, sourceCaId: string): CaCapabilities[] {
    const source = caps?.cas.find((c) => c.id === sourceCaId);
    if (!caps || !source) return [];
    return caps.cas
        .filter((c) => c.id !== sourceCaId && !c.isSshCa && (c.spaceId ?? null) === (source.spaceId ?? null)
            && c.label.toLowerCase() !== SYSTEM_SIGNING_CA && c.capabilities.includes(CA_MANAGE))
        .sort((a, b) => a.name.localeCompare(b.name));
}

/** Why the form cannot be sent, or null. `targetSigningProfiles` is how many signing profiles the chosen target has. */
export function formProblem(form: BulkReissueForm, targetSigningProfiles = 1): string | null {
    const pace = form.certificatesPerMinute;
    if (typeof pace !== 'number' || !Number.isInteger(pace) || pace < PACE_MIN || pace > PACE_MAX)
        return `Enter a pace from ${PACE_MIN} to ${PACE_MAX} certificates a minute.`;
    if (form.expiresBefore && form.expiresAfter && form.expiresAfter >= form.expiresBefore)
        return '"Expires on or after" has to be earlier than "Expires before".';
    if (form.targetCaId && targetSigningProfiles > 1 && !form.targetSigningProfileId)
        return 'The target CA has more than one signing profile. Choose the one to issue under.';
    return null;
}

/** A date input's value as the instant the server filters by: the start of that day, UTC. */
function dayStart(day: string): string | null {
    return /^\d{4}-\d{2}-\d{2}$/.test(day) ? `${day}T00:00:00Z` : null;
}

/** The request the form stands for. Filters left empty are left out, so the plan says what was asked. */
export function planRequest(form: BulkReissueForm): BulkReissuePlanRequest {
    const filters: BulkReissueFilters = {};
    if (form.certProfileIds.length > 0) filters.certProfileIds = [...form.certProfileIds];
    if (dayStart(form.expiresBefore)) filters.expiresBefore = dayStart(form.expiresBefore);
    if (dayStart(form.expiresAfter)) filters.expiresAfter = dayStart(form.expiresAfter);
    if (form.keyFamily) filters.keyFamily = form.keyFamily;
    if (form.keyAlgorithm.trim()) filters.keyAlgorithm = form.keyAlgorithm.trim();
    return {
        targetCaId: form.targetCaId || null,
        targetSigningProfileId: form.targetCaId && form.targetSigningProfileId ? form.targetSigningProfileId : null,
        filters: Object.keys(filters).length > 0 ? filters : null,
        revokeSuperseded: form.revokeSuperseded,
        notifyHolders: form.notifyHolders,
        certificatesPerMinute: typeof form.certificatesPerMinute === 'number' ? form.certificatesPerMinute : PACE_DEFAULT,
    };
}

/** The filters of a plan in words, for its summary line; "every live certificate" when there are none. */
export function filtersText(filters: BulkReissueFilters | null | undefined, profileName: (id: string) => string = (id) => id): string {
    const parts: string[] = [];
    if (filters?.certProfileIds?.length) parts.push(`profile ${filters.certProfileIds.map(profileName).join(', ')}`);
    if (filters?.expiresAfter) parts.push(`expiring on or after ${filters.expiresAfter.slice(0, 10)}`);
    if (filters?.expiresBefore) parts.push(`expiring before ${filters.expiresBefore.slice(0, 10)}`);
    if (filters?.keyFamily) parts.push(`${KEY_FAMILY_LABELS[filters.keyFamily] ?? filters.keyFamily} keys`.toLowerCase());
    if (filters?.keyAlgorithm) parts.push(`key algorithm ${filters.keyAlgorithm}`);
    return parts.length > 0 ? `Live certificates: ${parts.join('; ')}` : 'Every live certificate';
}

/** The key families the form filters by. */
export const KEY_FAMILY_LABELS: Record<string, string> = {
    classical: 'Classical',
    postQuantum: 'Post-quantum',
    composite: 'Composite',
};

/** One reason a certificate was not reissued: what the tables call it and what it means. */
export interface ReasonText {
    label: string;
    meaning: string;
}

/** Every reason the server names, in the order the tables list them. The set is closed. */
export const REASONS: Record<string, ReasonText> = {
    RequiresApproval: { label: 'Profile requires approval', meaning: 'Its request profile requires an approval, and a bulk run approves nothing. Renew it through a request that someone approves.' },
    KeyNotAllowed: { label: 'Key not allowed at the target', meaning: 'The certificate profile or the target\'s signing profile does not list the certificate\'s key algorithm, key size or signature algorithm.' },
    KeyCompromised: { label: 'Key revoked as compromised', meaning: 'The certificate\'s key belongs to a certificate revoked because its key was compromised. A reissue keeps the key, so its holder enrolls again with a new key.' },
    AlgorithmPolicy: { label: 'Refused by the algorithm policy', meaning: 'The algorithm policy forbids the key or its signature algorithm, or its sunset date has passed.' },
    NameConstraints: { label: 'Outside the name constraints', meaning: 'A name in the certificate is outside the name constraints of the target CA or of a CA above it.' },
    PqcOnly: { label: 'Refused by PQC Only', meaning: 'The target is in a PQC Only scope, and the key of the certificate, or the target CA or a CA above it, is not post-quantum. A reissue keeps the key, so its holder enrolls again with a post-quantum key.' },
    DifferentSpace: { label: 'Profile of another space', meaning: 'Its certificate profile belongs to another space than the target CA.' },
    ProfileNotAtTarget: { label: 'Profile bound to another CA', meaning: 'Its certificate profile is bound to another CA and cannot be used at the target.' },
    RequestProfile: { label: 'Request profile does not permit it', meaning: 'The request profile it was requested under is bound to another CA, or no longer admits its names.' },
    CaOrInfrastructure: { label: 'CA or infrastructure certificate', meaning: 'A CA certificate, or an OCSP responder, timestamp or CMP signer. Those are reissued from their own actions on the CA\'s page.' },
    NoStoredRequest: { label: 'No stored request', meaning: 'There is no stored request to reissue from: the certificate was adopted, or its request holds no CSR.' },
    Quota: { label: 'Quota', meaning: 'The target CA\'s certificate quota is used up, or would be by the certificates before this one.' },
    ProfileUseDenied: { label: 'No right to use the profile', meaning: 'Whoever made the plan does not hold profile.use on its certificate profile or signing profile.' },
    Retired: { label: 'Retired', meaning: 'The certificate was retired, so nothing is reissued from it.' },
    TargetCaUnusable: { label: 'Target CA cannot issue', meaning: 'The target CA is disabled, revoked, expired or expires too soon, or its space is disabled.' },
    Other: { label: 'Other refusal', meaning: 'Issuance refused it for a reason the report gives in its detail column.' },
    EnrolledByProtocol: { label: 'Enrolled by a protocol', meaning: 'Enrolled over ACME, EST, SCEP, CMP or Windows autoenrollment. Its client renews it and would never fetch a certificate issued here.' },
    SignInCredential: { label: 'Sign-in certificate', meaning: 'A certificate someone signs in with. Its holder enrolls a new one under My Security.' },
    NoHolderAccount: { label: 'No holder account', meaning: 'No account holds it (an integration or an enrollment token asked for it), so nobody would be offered the replacement.' },
    Revoked: { label: 'Revoked since the plan', meaning: 'It was revoked after the plan was made, so the run left it alone.' },
    Expired: { label: 'Expired since the plan', meaning: 'It expired after the plan was made, so the run left it alone.' },
    AlreadyReissued: { label: 'Reissued since the plan', meaning: 'Someone reissued it after the plan was made, so the run left it alone.' },
    PredecessorNotRevoked: { label: 'Reissued; old certificate not revoked', meaning: 'The replacement was issued, but revoking the certificate it replaces failed. Revoke that one by hand.' },
    Error: { label: 'Error', meaning: 'An error that is not a refusal. The report gives it in its detail column.' },
};

/** The reasons for which a certificate is left to its client. */
export const LEFT_TO_CLIENT_REASONS: readonly string[] = ['EnrolledByProtocol', 'SignInCredential', 'NoHolderAccount'];

/** A reason in words; a name this build does not know reads as itself. */
export function reasonText(reason: string): ReasonText {
    return REASONS[reason] ?? { label: reason, meaning: '' };
}

/** One row of the "by reason" table. */
export interface ReasonRow extends ReasonText {
    reason: string;
    count: number;
    leftToClient: boolean;
}

/** The totals by reason as table rows, in the fixed order of `REASONS`, unknown names last. */
export function reasonRows(totals: BulkReissueTotals | null | undefined): ReasonRow[] {
    const counts = totals?.byReason ?? {};
    const order = Object.keys(REASONS);
    return Object.keys(counts)
        .filter((reason) => counts[reason] > 0)
        .sort((a, b) => (order.indexOf(a) < 0 ? order.length : order.indexOf(a)) - (order.indexOf(b) < 0 ? order.length : order.indexOf(b)) || a.localeCompare(b))
        .map((reason) => ({ reason, count: counts[reason], leftToClient: LEFT_TO_CLIENT_REASONS.includes(reason), ...reasonText(reason) }));
}

/** What a run did, as the report's outcome table names it. */
export const OUTCOME_LABELS: Record<string, string> = {
    Reissued: 'Reissued',
    Refused: 'Refused',
    Skipped: 'Skipped',
    Failed: 'Failed',
    NotReached: 'Not reached',
};

/** The report's totals by outcome as rows, in a fixed order, zeros left out. */
export function outcomeRows(totals: BulkReissueTotals | null | undefined): { outcome: string; label: string; count: number }[] {
    return Object.keys(OUTCOME_LABELS)
        .map((outcome) => ({ outcome, label: OUTCOME_LABELS[outcome], count: totals?.byOutcome?.[outcome] ?? 0 }))
        .filter((row) => row.count > 0);
}

/** A state as a badge: its `StatusBadge` status (color says status only) and its word. */
export function stateBadge(state: string): { status: 'active' | 'pending' | 'held' | 'disabled' | 'revoked'; label: string } {
    switch (state) {
        case 'Planning': return { status: 'pending', label: 'Planning' };
        case 'Planned': return { status: 'disabled', label: 'Planned' };
        case 'Running': return { status: 'pending', label: 'Running' };
        case 'Canceling': return { status: 'held', label: 'Canceling' };
        case 'Completed': return { status: 'active', label: 'Completed' };
        case 'Canceled': return { status: 'disabled', label: 'Canceled' };
        case 'Failed': return { status: 'revoked', label: 'Failed' };
        default: return { status: 'disabled', label: state };
    }
}

/** Whether the panel keeps asking for this bulk reissue: its plan is being computed or its run is under way. */
export function isInProgress(view: Pick<BulkReissueView, 'state'> | null | undefined): boolean {
    return view?.state === 'Planning' || view?.state === 'Running' || view?.state === 'Canceling';
}

/** Whether the plan can be run now: complete, with something to reissue, and not older than the server allows. */
export function canRun(view: BulkReissueView | null | undefined, now: Date = new Date()): boolean {
    if (!view || view.state !== 'Planned' || view.wouldReissue <= 0) return false;
    return !view.runnableUntil || new Date(view.runnableUntil).getTime() > now.getTime();
}

/** Why a complete plan cannot be run, or null. */
export function cannotRunBecause(view: BulkReissueView | null | undefined, now: Date = new Date()): string | null {
    if (!view || view.state !== 'Planned' || canRun(view, now)) return null;
    if (view.wouldReissue <= 0) return 'This plan would reissue no certificate, so there is nothing to run.';
    return 'This plan was made more than seven days ago. Make a new plan and run that one.';
}

/** Whether a cancel is offered: the plan is being computed or waits to be run, or the run is under way. */
export function canCancel(view: Pick<BulkReissueView, 'state'> | null | undefined): boolean {
    return view?.state === 'Planning' || view?.state === 'Planned' || view?.state === 'Running';
}

/** What the cancel button says for the state the bulk reissue is in. */
export function cancelLabel(view: Pick<BulkReissueView, 'state'>): string {
    return view.state === 'Running' ? 'Cancel run' : 'Discard plan';
}

/** The run's progress, for the line of counts while it runs and after. */
export function progress(view: BulkReissueView): { done: number; total: number; percent: number } {
    const total = view.wouldReissue;
    const done = view.reissued + view.runRefused + view.skipped + view.failed;
    return { done, total, percent: total > 0 ? Math.min(100, Math.floor((done / total) * 100)) : 0 };
}

/** How long `certificates` take at `perMinute`, in words: "about 2 minutes", "about 3 hours", "about 2 days". */
export function durationText(certificates: number, perMinute: number): string {
    const minutes = Math.max(1, Math.ceil(certificates / Math.max(1, perMinute)));
    if (minutes < 90) return `about ${minutes} minute${minutes === 1 ? '' : 's'}`;
    const hours = Math.round(minutes / 60);
    if (hours < 36) return `about ${hours} hours`;
    return `about ${Math.round(hours / 24)} days`;
}

/**
 * Whether a run of this plan is heavy: a thousand certificates or more, or a target CA whose key
 * is an SLH-DSA "S" set, which takes seconds for each signature.
 */
export function isHeavyRun(view: Pick<BulkReissueView, 'wouldReissue'>, targetKeyAlgorithm?: string | null): boolean {
    return view.wouldReissue >= HEAVY_RUN_CERTIFICATES || (!!targetKeyAlgorithm && isHighComputeSlhDsa(targetKeyAlgorithm));
}

/** The label of the button that starts the run. */
export function runLabel(view: Pick<BulkReissueView, 'wouldReissue'>, targetKeyAlgorithm?: string | null): string {
    return isHeavyRun(view, targetKeyAlgorithm) ? 'Run (high compute)' : 'Run';
}

/** Every sentence the panel shows that is not a label of one row. */
export const TEXT = {
    section: 'Reissue Certificates',
    intro: 'Replaces the live certificates this CA issued with new ones, from this CA or from another CA of the same space. Each keeps its key, subject and names and gets a new serial and validity. A plan comes first; it issues nothing.',
    open: 'Reissue certificates…',
    noRight: 'Planning and running a bulk reissue needs ca.manage on this CA.',
    targetLabel: 'Target CA',
    targetSame: 'This CA',
    targetHint: 'This CA reissues each certificate under the certificate it signs with now. Another CA has to be in the same space, and you have to administer it.',
    signingProfileLabel: 'Signing profile at the target',
    profilesLabel: 'Certificate profiles',
    profilesHint: 'None ticked selects every profile.',
    expiresBeforeLabel: 'Expires before',
    expiresAfterLabel: 'Expires on or after',
    keyFamilyLabel: 'Subject key family',
    keyFamilyAny: 'Any',
    keyAlgorithmLabel: 'Subject key algorithm',
    keyAlgorithmHint: 'As the request records it, such as RSA, ECDSA or ML-DSA-65. Empty selects every algorithm.',
    revokeLabel: 'Revoke each replaced certificate',
    revokeHint: 'As Superseded, once its replacement is issued. Off: the replaced certificate stays valid until it expires.',
    notifyLabel: 'E-mail the account that holds each certificate',
    notifyHint: 'One message for each certificate reissued, to its holder. Administrators get one summary when the run ends either way.',
    paceLabel: 'Pace (certificates a minute)',
    paceHint: `From ${PACE_MIN} to ${PACE_MAX}. The run issues no faster than this, so the signer and the database keep serving everything else.`,
    makePlan: 'Make plan',
    makingPlan: 'Asking…',
    close: 'Close',
    /** Notice (blue), in the form. */
    planNotice: 'A plan issues nothing. It checks every selected certificate the way issuance would, and lists what a run would reissue, what it would refuse and why, and what is left to each certificate\'s own client.',
    planning: (selected: number) => `Computing the plan: ${selected} certificate${selected === 1 ? '' : 's'} examined so far.`,
    /** The one sentence that explains the "left to the client" group. */
    leftToClient: 'Left to the client: a protocol enrolled these, or someone signs in with them, or no account holds them, so a certificate issued here would never reach whoever uses them.',
    /** Warning (amber), on a plan that revokes. */
    revokeWarning: 'This run revokes each certificate it replaces. A holder who has not installed the replacement by then is refused wherever revocation is checked. Make a plan without revocation to let the old certificates expire instead.',
    /** Warning (amber), on a heavy run. */
    heavyWarning: (certificates: number, perMinute: number) =>
        `This run signs ${certificates} certificates at up to ${perMinute} a minute, ${durationText(certificates, perMinute)}. It works in the background and continues after a restart. The signer and the database stay busy until it ends.`,
    confirmTitle: 'Run bulk reissue',
    confirmRun: (view: BulkReissueView) =>
        `Reissue ${view.wouldReissue} certificate${view.wouldReissue === 1 ? '' : 's'} of “${view.sourceCaName ?? ''}” under “${view.targetCaName ?? ''}”?`,
    confirmRunDetail: (view: BulkReissueView) =>
        `${view.revokeSuperseded ? 'Each replaced certificate is revoked as Superseded.' : 'The replaced certificates stay valid until they expire.'} `
        + `${view.notifyHolders ? 'Each holder gets one e-mail.' : 'No holder is notified.'} A certificate that changed since the plan is skipped. The run can be canceled; what it has reissued by then stays.`,
    confirmCancelTitle: 'Cancel bulk reissue',
    confirmCancelRun: 'End this run after the certificate it is on? What it has already reissued stays reissued, and what it has revoked stays revoked. The report lists what it did not reach.',
    confirmDiscard: 'Discard this plan? Nothing was issued. A new plan can be made at any time.',
    /** Notice (blue), while a run is under way. */
    running: 'The run works in the background and continues after a restart. This page can be left; the progress and the report stay here.',
    canceling: 'A cancel was asked for. The run ends after the certificate it is on.',
    failed: 'The plan could not be computed.',
    downloadPlan: 'Download plan (CSV)',
    downloadReport: 'Download report (CSV)',
    listTitle: 'Plans and runs of this CA',
    listEmpty: 'No bulk reissue yet',
    view: 'Open',
    /** Shown under a completed or canceled run. */
    reportIntro: 'The report: what the run did with each certificate the plan would reissue. The CSV lists every certificate with its outcome, its reason and its new serial.',
} as const;

/** The number of words in a sentence, as the notice rule counts them. */
export function wordCount(sentence: string): number {
    return sentence.trim().split(/\s+/).filter(Boolean).length;
}
