/**
 * The Windows Autoenrollment page as data: which readiness step comes next, what a step lets the
 * operator do in place, the client details, the recent enrollments, and the template form. Free
 * of React so the web tests cover it. The server decides everything again; these only shape what
 * it answered and what the page sends.
 */
import type { MsaeReadiness, MsaeReadinessStep } from '@shared/generated';
import { explainMsaeFailure, type MsaeAuditRow } from './msaeRefusals';
import type { Gate } from '../gates';
import { mayOpenPath } from '../linkGates';

// ── Readiness steps ───────────────────────────────────────────────────────────

/** The key of the step that is information for the operator rather than a check. */
export const CLIENT_STEP = 'client-policy';

/** The checks, in order: every step but the information one and the blocking conditions. */
export function checkSteps(steps: readonly MsaeReadinessStep[]): MsaeReadinessStep[] {
    return steps.filter((s) => s.state !== 'Info' && s.state !== 'Blocked');
}

/**
 * The conditions that stop enrollment and are set elsewhere, not steps to take on this page:
 * today PQC Only. Shown apart from the checklist, with where they are set.
 */
export function blockingConditions(steps: readonly MsaeReadinessStep[]): MsaeReadinessStep[] {
    return steps.filter((s) => s.state === 'Blocked');
}

/** What a blocking condition is called in the summary line. */
const BLOCKED_BY: Record<string, string> = { 'pqc-only': 'PQC Only' };

/**
 * The summary line above the checklist: ready, or not ready and why, the conditions that block
 * first and then every step not done, in parts ("not ready: blocked by PQC Only; 5 to do, 2
 * waiting on earlier steps, 1 to check"). The server's `ready` decides; the counts only say why.
 */
export function readinessSummary(readiness: Pick<MsaeReadiness, 'caName' | 'ready' | 'steps'>): string {
    if (readiness.ready) return `${readiness.caName} is ready for Windows autoenrollment.`;
    const blocked = blockingConditions(readiness.steps).map((s) => BLOCKED_BY[s.key] ?? s.title);
    const checks = checkSteps(readiness.steps);
    const count = (state: MsaeReadinessStep['state']) => checks.filter((s) => s.state === state).length;
    const toDo = count('Fail');
    const waiting = count('Skip');
    const toCheck = count('Warn');
    const open = [
        ...(toDo > 0 ? [`${toDo} to do`] : []),
        ...(waiting > 0 ? [`${waiting} waiting on ${waiting === 1 ? 'an earlier step' : 'earlier steps'}`] : []),
        ...(toCheck > 0 ? [`${toCheck} to check`] : []),
    ].join(', ');
    const why = [...(blocked.length > 0 ? [`blocked by ${blocked.join(' and ')}`] : []), ...(open ? [open] : [])].join('; ');
    return why ? `${readiness.caName} is not ready: ${why}.` : `${readiness.caName} is not ready.`;
}

/** The step a waiting step depends on, by key, where the server's order alone does not say it. */
const WAITS_ON: Record<string, string> = { 'realm-keys': 'realms', 'enrollment-identity': 'realms' };

/**
 * For a step that waits on an earlier one (state Skip), the number of that step in the checklist
 * (1-based, as the page numbers `checks`): the step it depends on when known, else the nearest
 * earlier step not met. Null for any other step, or when no such step is found.
 */
export function waitsOnStep(step: Pick<MsaeReadinessStep, 'key' | 'state'>, checks: readonly Pick<MsaeReadinessStep, 'key' | 'state'>[]): number | null {
    if (step.state !== 'Skip') return null;
    const at = checks.findIndex((s) => s.key === step.key);
    const known = WAITS_ON[step.key];
    const index = known
        ? checks.findIndex((s) => s.key === known)
        : checks.slice(0, Math.max(at, 0)).map((s, i) => ({ s, i })).reverse().find(({ s }) => s.state === 'Fail' || s.state === 'Warn')?.i ?? -1;
    return index >= 0 ? index + 1 : null;
}

/** The tag of a step's state, as the checklist shows it; a waiting step names the step it waits on. */
export function stepTag(step: Pick<MsaeReadinessStep, 'key' | 'state'>, checks: readonly Pick<MsaeReadinessStep, 'key' | 'state'>[]): string {
    switch (step.state) {
        case 'Pass': return 'Done';
        case 'Warn': return 'Check';
        case 'Fail': return 'To do';
        case 'Blocked': return 'Blocked';
        case 'Skip': {
            const n = waitsOnStep(step, checks);
            return n ? `Waits on step ${n}` : 'Waits on an earlier step';
        }
        default: return '';
    }
}

/** A time as the console writes it, without seconds: "Dec 18, 2026, 05:00 PM". */
export function consoleDateTime(iso: string | null | undefined): string {
    if (!iso) return '-';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString('en-US', { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/**
 * Whether the client details box ("Clients point at this policy service") starts open: only once
 * the CA is ready, since before then there is nothing for a client to point at. It can be opened
 * by hand at any time.
 */
export const clientDetailsOpenByDefault = (readiness: Pick<MsaeReadiness, 'ready'>): boolean => readiness.ready;

/** Whether a step is done (met, or not applicable) and so shown on one line. */
export function isDone(step: Pick<MsaeReadinessStep, 'state'>): boolean {
    return step.state === 'Pass' || step.state === 'Skip';
}

/** The step that stands out: the first that fails, else the first worth checking. Null when every check is done. */
export function nextStepKey(steps: readonly MsaeReadinessStep[]): string | null {
    const checks = checkSteps(steps);
    return (checks.find((s) => s.state === 'Fail') ?? checks.find((s) => s.state === 'Warn'))?.key ?? null;
}

/** What a step can do in place, on the CA's Windows autoenrollment settings. */
export type StepAction = 'enable-msae' | 'allow-kerberos';

/**
 * The in-place action a failing step offers, or null. Turning Windows autoenrollment on for the
 * CA is always possible; allowing Kerberos needs an enabled forest binding first, which the
 * server checks too, so it is offered only once one exists.
 */
export function stepAction(step: Pick<MsaeReadinessStep, 'key' | 'state'>, readiness: Pick<MsaeReadiness, 'realms'>): StepAction | null {
    if (step.state !== 'Fail') return null;
    if (step.key === 'msae-enabled') return 'enable-msae';
    if (step.key === 'auth-modes' && readiness.realms.length > 0) return 'allow-kerberos';
    return null;
}

/** The button text of each action. */
export const ACTION_LABEL: Record<StepAction, string> = {
    'enable-msae': 'Turn on for this CA',
    'allow-kerberos': 'Allow Kerberos',
};

/**
 * The body an action sends to `PUT /api/v1/admin/protocol-configs/{caId}/MSAE`: only the field it
 * changes. The endpoint keeps every field left out as it is, so the CA's profiles and its other
 * authentication setting are not touched.
 */
export function actionBody(action: StepAction): { enabled: true } | { msaeAllowKerberos: true } {
    return action === 'enable-msae' ? { enabled: true } : { msaeAllowKerberos: true };
}

/**
 * Whether the viewer can open a fix's page, by the gate the console guards that page with
 * (linkGates.ts): Settings, Spaces Policy and a space's page are for a system administrator, so
 * anyone else is told who does it instead of being sent to a refusal.
 */
export function fixReachable(path: string, allows: (gate: Gate | undefined) => boolean): boolean {
    return mayOpenPath(allows, path);
}

// ── Client details ────────────────────────────────────────────────────────────

/** One line of the client details box. */
export interface ClientDetail {
    label: string;
    value: string;
    /** Whether the value is copied as it is (a URL or an id) rather than read. */
    copy: boolean;
}

/**
 * The client details, read from the information step's lines (`Label: value`): the policy server
 * URL (and one per forest when they differ), the policy id, the authentication and the Group
 * Policy path. Empty when the step is missing.
 */
export function clientDetails(steps: readonly MsaeReadinessStep[]): ClientDetail[] {
    const step = steps.find((s) => s.key === CLIENT_STEP);
    if (!step) return [];
    return step.items.map((item) => {
        const at = item.indexOf(': ');
        const label = at < 0 ? '' : item.slice(0, at);
        const value = at < 0 ? item : item.slice(at + 2);
        return { label, value, copy: /^(Policy server URL|Policy id)/.test(label) };
    });
}

// ── Recent enrollments ────────────────────────────────────────────────────────

/** An MSAE audit row as the audit endpoint returns it, with the fields this page reads. */
export interface MsaeAuditItem extends MsaeAuditRow {
    id?: string;
    timestamp?: string;
    subjectDN?: string | null;
    sourceIp?: string | null;
}

/** One line of the Recent enrollments block. */
export interface RecentEnrollment {
    id: string;
    when: string;
    accepted: boolean;
    template: string;
    requester: string;
    /** Why a refused request was refused, in a few words; empty for an accepted one. */
    reason: string;
}

/** How many lines the block shows. */
export const RECENT_ENROLLMENTS = 8;

/**
 * The last enrollments of the CA, newest first as the endpoint returns them: accepted and refused,
 * a refusal with its reason. The 401 challenge a client answers with its ticket is part of every
 * exchange, not an outcome, so it is left out.
 */
export function recentEnrollments(items: readonly MsaeAuditItem[], limit = RECENT_ENROLLMENTS): RecentEnrollment[] {
    return items
        .filter((row) => !/^No credential presented/i.test((row.errorMessage ?? '').trim()))
        .slice(0, limit)
        .map((row, i) => {
            const accepted = row.success !== false;
            return {
                id: row.id ?? `${row.timestamp ?? ''}-${i}`,
                when: row.timestamp ?? '',
                accepted,
                template: row.templateName || '-',
                requester: row.callerPrincipal || row.subjectDN || row.sourceIp || '-',
                reason: accepted ? '' : (explainMsaeFailure(row)?.title ?? (row.errorMessage?.trim() || 'Refused')),
            };
        });
}

// ── Templates ────────────────────────────────────────────────────────────────

/** A CA as the template form needs it. */
export interface TemplateCa {
    id: string;
    name: string;
    spaceId?: string | null;
    certificateId?: string | null;
}

/** A certificate profile as the template form needs it. */
export interface TemplateCertProfile {
    id: string;
    name: string;
    isCaProfile?: boolean;
    isInfrastructure?: boolean;
    spaceId?: string | null;
    certificateAuthorityId?: string | null;
}

/** A signing profile as the template form needs it. */
export interface TemplateSigningProfile {
    id: string;
    name: string;
    caId?: string | null;
    issuerId?: string | null;
}

/** A request profile as the template form needs it. */
export interface TemplateRequestProfile {
    id: string;
    name: string;
    certificateAuthorityId?: string | null;
    requireApproval?: boolean;
}

const byName = <T extends { name: string }>(a: T, b: T) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });

/** The signing profiles a template of `ca` may name: those that issue from its current certificate. */
export function templateSigningProfiles<T extends TemplateSigningProfile>(profiles: readonly T[], ca: TemplateCa | null | undefined): T[] {
    if (!ca) return [];
    return profiles
        .filter((p) => p.caId === ca.id && (!ca.certificateId || !p.issuerId || p.issuerId === ca.certificateId))
        .sort(byName);
}

/**
 * The certificate profiles a template of `ca` may name: in the CA's scope (instance-wide, or of
 * its space and unbound or bound to it), and neither a CA profile nor one the system keeps for its
 * own certificates. The server refuses the rest.
 */
export function templateCertProfiles<T extends TemplateCertProfile>(profiles: readonly T[], ca: TemplateCa | null | undefined): T[] {
    if (!ca) return [];
    const caSpace = ca.spaceId ?? null;
    return profiles
        .filter((p) => !p.isCaProfile && !p.isInfrastructure)
        .filter((p) => {
            const space = p.spaceId ?? null;
            const bound = p.certificateAuthorityId ?? null;
            return (space === null && bound === null) || (space === caSpace && (bound === null || bound === ca.id));
        })
        .sort(byName);
}

/** The request profiles a template of `ca` may name: unbound, or bound to that CA. */
export function templateRequestProfiles<T extends TemplateRequestProfile>(profiles: readonly T[], ca: TemplateCa | null | undefined): T[] {
    if (!ca) return [];
    return profiles.filter((p) => !p.certificateAuthorityId || p.certificateAuthorityId === ca.id).sort(byName);
}

/** The template form. */
export interface TemplateForm {
    caId: string;
    name: string;
    description: string;
    /** Computer template when true, user template when false. */
    machine: boolean;
    certProfileId: string;
    signingProfileId: string;
    requestProfileId: string;
    isEnabled: boolean;
    /** On a new template only: an OID to keep, e.g. one an AD CS template carried. Blank generates one. */
    oid: string;
    /** On an edit only: raise the major version so every holder enrolls again. */
    reenroll: boolean;
}

/** A template as the API returns it, with the fields the form reads. */
export interface TemplateRow {
    id: string;
    name: string;
    description?: string | null;
    caId: string;
    caName?: string | null;
    certProfileId: string;
    certProfileName?: string | null;
    signingProfileId: string;
    signingProfileName?: string | null;
    requestProfileId?: string | null;
    requestProfileName?: string | null;
    isEnabled: boolean;
    msaeTemplateOid?: string | null;
    msaeMajorVersion?: number;
    msaeMinorVersion?: number;
    msaeMachineType?: boolean;
    createdAt?: string;
}

/** An empty form for a new template of `caId`: enabled, a computer template. */
export function emptyTemplateForm(caId: string): TemplateForm {
    return { caId, name: '', description: '', machine: true, certProfileId: '', signingProfileId: '', requestProfileId: '', isEnabled: true, oid: '', reenroll: false };
}

/** The form for editing `t`. */
export function templateFormOf(t: TemplateRow): TemplateForm {
    return {
        caId: t.caId, name: t.name, description: t.description ?? '', machine: t.msaeMachineType !== false,
        certProfileId: t.certProfileId, signingProfileId: t.signingProfileId, requestProfileId: t.requestProfileId ?? '',
        isEnabled: t.isEnabled, oid: '', reenroll: false,
    };
}

/** Whether the form names everything a template needs. */
export function templateFormComplete(form: TemplateForm): boolean {
    return !!form.name.trim() && !!form.caId && !!form.certProfileId && !!form.signingProfileId;
}

/**
 * The body the form sends: to create a template when `existing` is absent, to update it when
 * given. An update names no OID, so the template keeps the one Windows knows it by, and raises
 * the major version only when asked to. `offerToWindows` is never sent: every enabled template is
 * offered.
 */
export function templateRequest(form: TemplateForm, existing?: Pick<TemplateRow, 'msaeMajorVersion'>): Record<string, unknown> {
    const body: Record<string, unknown> = {
        name: form.name.trim(),
        description: form.description.trim() || null,
        caId: form.caId,
        certProfileId: form.certProfileId,
        signingProfileId: form.signingProfileId,
        requestProfileId: form.requestProfileId || null,
        isEnabled: form.isEnabled,
        msaeMachineType: form.machine,
    };
    if (!existing && form.oid.trim()) body.msaeTemplateOid = form.oid.trim();
    if (existing && form.reenroll) body.msaeMajorVersion = (existing.msaeMajorVersion ?? 100) + 1;
    return body;
}

/** The kind of a template as the page says it. */
export function templateKind(machine: boolean | undefined): string {
    return machine === false ? 'User' : 'Computer';
}

/** The version Windows clients are told, e.g. `100.2`. */
export function templateVersion(t: Pick<TemplateRow, 'msaeMajorVersion' | 'msaeMinorVersion'>): string {
    return `${t.msaeMajorVersion ?? 100}.${t.msaeMinorVersion ?? 0}`;
}

/**
 * The largest OID arc Windows reads. Its parser holds each arc in a signed 64-bit integer, so a
 * template whose OID carries an arc above 2^63-1 is dropped from the policy response silently.
 */
const WINDOWS_OID_ARC_MAX = 9223372036854775807n;

/** Whether every dotted arc of the OID is a decimal integer Windows can read. A blank or non-numeric OID is not. */
export function oidReadableByWindows(oid: string | null | undefined): boolean {
    if (!oid) return false;
    const arcs = oid.trim().split('.');
    if (arcs.length < 2) return false;
    return arcs.every((arc) => /^\d+$/.test(arc) && BigInt(arc) <= WINDOWS_OID_ARC_MAX);
}
