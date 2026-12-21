import { Capabilities, type Capability } from '@shared/generated';

/**
 * What disabling a space does, by the rule for a disabled CA ("A disabled CA stops issuing, but
 * continues responding and revoking through the protocols it has enabled."), which cascades to the
 * CAs a CA issued: a CA of another space beneath one of its CAs stops issuing too, and client
 * certificates issued beneath any of them stop signing in to the console, while every CA's
 * certificate stays available and revocation, CRLs and OCSP keep working.
 * Shown in warning color in the confirm dialog, after the question that says issuing stops.
 */
export const SPACE_DISABLE_WARNING =
    'Client certificates they issued stop signing in, and CAs beneath them in other spaces stop issuing too. Revocation, CRLs, OCSP and certificate downloads keep working.';

/** The plain part of the space disable dialog, before the warning. */
export const spaceDisableQuestion = (name: string): string =>
    `Disable space "${name}"? Its CAs stop issuing. Nothing is deleted; it can be enabled again.`;

/**
 * Where a CA stands, as the Authorities list, the CA page and the Dashboard show it: Disabled when
 * it is disabled itself; Not issuing when it is enabled but its space, or a CA above it, is
 * disabled (the server's `issuing` and `notIssuing`), in amber, since it is held by something
 * else; Enabled otherwise. `title` is the server's
 * sentence ("Not issuing: Example Root is disabled."), null while the CA issues.
 */
export function caServiceState(ca: { isEnabled?: boolean | null; issuing?: boolean | null; notIssuing?: string | null }):
    { status: 'enabled' | 'disabled' | 'held'; label: string; title: string | null } {
    if (ca.isEnabled === false) return { status: 'disabled', label: 'Disabled', title: ca.notIssuing ?? null };
    if (ca.issuing === false) return { status: 'held', label: 'Not issuing', title: ca.notIssuing ?? 'Not issuing: its space, or a CA above it, is disabled.' };
    return { status: 'enabled', label: 'Enabled', title: null };
}

/** A count from the server's answer, or 0 for anything that is not a positive number. */
const count = (value: unknown): number => (typeof value === 'number' && value > 0 ? Math.floor(value) : 0);

/**
 * The toast after a space is disabled: how many CAs in other spaces beneath its CAs stopped
 * issuing too, how many enrolled client certificates no longer sign in, how many users who signed
 * in with one were signed out (the server's `mtlsUsersSignedOut`), and whether the administrator
 * was one of them (`callerSignedOut`), in which case the next request asks for a new sign-in.
 */
export function spaceDisabledToast(name: string, casElsewhereStopIssuing: unknown, mtlsCredentialsAffected?: unknown,
    mtlsUsersSignedOut?: unknown, callerSignedOut?: unknown): string {
    const n = count(casElsewhereStopIssuing);
    const certificates = count(mtlsCredentialsAffected);
    const users = count(mtlsUsersSignedOut);
    const cas = n === 0 ? '' : ` ${n} ${n === 1 ? 'CA' : 'CAs'} in other spaces beneath its CAs stopped issuing too.`;
    const signIn = certificates === 0 ? '' : ` ${certificates} client ${certificates === 1 ? 'certificate no longer signs' : 'certificates no longer sign'} in.`;
    const signedOut = users === 0 ? '' : ` ${users} ${users === 1 ? 'user who signed in with one was' : 'users who signed in with one were'} signed out.`;
    const you = callerSignedOut === true ? ' You were signed out too and will be asked to sign in again.' : '';
    return `Space "${name}" disabled.${cas}${signIn}${signedOut}${you}`;
}

/** A count of CAs beneath one: "the CA" for one, "the N CAs" for more. */
const theCasBeneath = (n: number): string => (n === 1 ? 'the CA' : `the ${n} CAs`);

/**
 * How many CAs beneath this one issue now, from the hierarchy feed's nested `children` and their
 * `issuing` flags: the CAs that stop issuing when it is disabled. Counts only the CAs the feed
 * showed this reader; the server's answer to the disable is the exact count.
 */
export function casIssuingBeneath(ca: { id?: string | null; children?: unknown[] | null }): number {
    const seen = new Set<unknown>([ca.id]);
    let n = 0;
    const walk = (children: unknown[] | null | undefined) => {
        for (const child of children ?? []) {
            const c = child as { id?: string; issuing?: boolean | null; children?: unknown[] | null };
            if (c.id != null && seen.has(c.id)) continue;
            seen.add(c.id);
            if (c.issuing !== false) n++;
            walk(c.children);
        }
    };
    walk(ca.children);
    return n;
}

/** The plain part of the CA disable dialog, before the warning. */
export const caDisableQuestion = (name: string): string =>
    `Disable CA "${name}"? It can be enabled again.`;

/**
 * What disabling a CA does, by the rule for a disabled CA ("A disabled CA stops issuing, but
 * continues responding and revoking through the protocols it has enabled."), shown in warning
 * color after {@link caDisableQuestion}. `casBeneath` is the count from
 * {@link casIssuingBeneath}, or null when it is not known.
 */
export function caDisableWarning(casBeneath: number | null): string {
    const n = casBeneath == null ? null : count(casBeneath);
    const stops = n == null ? 'It and the CAs beneath it stop issuing' : n === 0 ? 'It stops issuing' : `It and ${theCasBeneath(n)} beneath it stop issuing`;
    return `${stops}, its own certificate is not renewed, and client certificates issued beneath it stop signing in. Revocation, CRLs, OCSP and certificate downloads keep working.`;
}

/**
 * The toast after a CA is disabled: how many CAs beneath it stopped issuing too, and how many
 * enrolled client certificates no longer sign in.
 */
export function caDisabledToast(name: string, casBeneathStopIssuing: unknown, mtlsCredentialsAffected?: unknown,
    mtlsUsersSignedOut?: unknown, callerSignedOut?: unknown): string {
    const n = count(casBeneathStopIssuing);
    const certificates = count(mtlsCredentialsAffected);
    const users = count(mtlsUsersSignedOut);
    const cas = n === 0 ? '' : ` ${n} ${n === 1 ? 'CA beneath it' : 'CAs beneath it'} stopped issuing too.`;
    const signIn = certificates === 0 ? '' : ` ${certificates} client ${certificates === 1 ? 'certificate no longer signs' : 'certificates no longer sign'} in.`;
    const signedOut = users === 0 ? '' : ` ${users} ${users === 1 ? 'user who signed in with one was' : 'users who signed in with one were'} signed out.`;
    const you = callerSignedOut === true ? ' You were signed out too and will be asked to sign in again.' : '';
    return `CA "${name}" disabled.${cas}${signIn}${signedOut}${you}`;
}

/** The CA enable dialog: it and the CAs beneath it issue again as they were; one disabled on its own stays disabled. */
export const caEnableQuestion = (name: string): string =>
    `Enable CA "${name}"? It and the CAs beneath it issue again as they were. A CA beneath it that was disabled on its own stays disabled.`;

/** The toast after a CA is enabled: how many CAs beneath it issue again. */
export function caEnabledToast(name: string, casBeneathResumeIssuing: unknown): string {
    const n = count(casBeneathResumeIssuing);
    const cas = n === 0 ? '' : ` ${n} ${n === 1 ? 'CA beneath it issues' : 'CAs beneath it issue'} again.`;
    return `CA "${name}" enabled.${cas}`;
}

/** The field the server names when a disable must be acknowledged because certificate sign-in would stop where it is required. */
export const MTLS_ACKNOWLEDGEMENT_FIELD = 'acknowledgeMtlsSignInStops';

/**
 * Shown in warning color when the server refused a disable that would leave no CA in service to
 * sign in with a client certificate while some paths require one (409 with
 * `requiresAcknowledgement: "acknowledgeMtlsSignInStops"`). The checkbox below it must be ticked.
 */
export const MTLS_SIGN_IN_STOPS_WARNING =
    'No CA that signs client certificates for sign-in would stay in service, and this instance requires a client certificate on some paths. Every client certificate would be refused there, including for enabling the space again.';

/** {@link MTLS_SIGN_IN_STOPS_WARNING} for disabling a CA. */
export const CA_MTLS_SIGN_IN_STOPS_WARNING = MTLS_SIGN_IN_STOPS_WARNING.replace('enabling the space again', 'enabling the CA again');

/** The checkbox that acknowledges {@link MTLS_SIGN_IN_STOPS_WARNING}. */
export const MTLS_SIGN_IN_STOPS_CHECKBOX = 'I understand, and have another way to reach those paths.';

/**
 * Who may disable or enable a CA: the server asks for ca.manage at system scope (SystemOperator)
 * and on the CA, as for its service certificates.
 */
export const mayChangeCaState = (can: (capability: Capability, caId?: string | null) => boolean, caId: string | null | undefined): boolean =>
    !!caId && can(Capabilities.CaManage) && can(Capabilities.CaManage, caId);

/** Whether an error from a disable is the server asking for {@link MTLS_ACKNOWLEDGEMENT_FIELD}. */
export function needsMtlsAcknowledgement(err: unknown): boolean {
    const e = err as { status?: number; problem?: { raw?: unknown } } | null;
    const raw = e?.problem?.raw as { requiresAcknowledgement?: unknown } | undefined;
    return e?.status === 409 && raw?.requiresAcknowledgement === MTLS_ACKNOWLEDGEMENT_FIELD;
}
