/**
 * What the certificate request form says about a submission, kept out of React so it can be
 * tested: whether it issues in one step, the submit button's label and the line before it, and
 * the result after it.
 *
 * The owner's rule: a requester cannot issue. On the management console, an account that may issue
 * on the chosen CA (cert.revoke there, which the admin routes ask for) submits and issues in one
 * call under a request profile that needs no approval; one that requires approval, or that EST,
 * SCEP or CMP uses (whose own check a request made by hand skips), is still requested and approved
 * by someone else first. Self-service is always a request.
 */
import type { Notice } from '@shared/notifications/notice';

/** How the form takes the key: a CSR pasted or uploaded, a key the CA generates, or the holder's own ML-KEM key. */
export type SubmitHow = 'csr' | 'generate' | 'kem';

/** The line before the button when the submission issues the certificate in one step. */
export const ONE_STEP_LINE = 'This request profile needs no separate approval, so the certificate is issued as soon as you submit.';

/**
 * The line beside the request profile when it requires no approval itself but EST, SCEP or CMP
 * uses it: a request made here skips that protocol's own check, so a person approves it instead.
 */
export const BY_HAND_APPROVAL_LINE = 'A protocol uses this request profile, so a request made here needs an approver other than the requester. Over the protocol, its own check takes the approver\'s place.';

/** What "What These Profiles Allow" says of approval for such a profile. */
export const BY_HAND_APPROVAL_SENTENCE = 'Needed for a request made by hand: an approver other than the requester. Its protocol issues without one.';

/** What a requester is told of a request profile that requires no approval: who issues it. */
export const NO_APPROVAL_SENTENCE = 'An operator issues it; no separate approval applies.';

/** What a one-step submission that the server refused before issuing left behind. */
export const ONE_STEP_NOT_ISSUED = 'Nothing was issued.';

/** What to check when a one-step submission failed for a reason the server did not answer. */
export const ONE_STEP_UNKNOWN = 'Check the Requests page to see whether the request was issued.';

/**
 * Whether the form issues in one step: the management form (its endpoints offer it), a request
 * profile is chosen and a request made by hand under it needs no approver (`requireApproval` is
 * the profile's `requiresApprovalByHand`), and the key is not the holder's own ML-KEM key (a
 * self-service way only).
 */
export function issuesInOneStep(f: { offered: boolean; requestProfileChosen: boolean; requireApproval: boolean | undefined; how: SubmitHow }): boolean {
    return f.offered && f.requestProfileChosen && f.requireApproval === false && f.how !== 'kem';
}

/** The submit button's label. */
export function submitButtonLabel(how: SubmitHow, oneStep: boolean, loading: boolean): string {
    if (loading) return oneStep ? 'Issuing…' : 'Submitting…';
    const verb = oneStep ? 'Issue Certificate' : 'Request Certificate';
    return how === 'generate' ? `Generate Key & ${verb}` : verb;
}

/**
 * The result line after a request that waits: for the management console, where to approve or
 * issue it; for a requester, who acts on it next.
 */
export function submittedMessage(mode: 'admin' | 'user', how: SubmitHow, requiresApproval: boolean): string {
    if (mode === 'admin') {
        if (how === 'generate') return requiresApproval
            ? 'Request submitted with a server-generated key pair. It needs approval before it can be issued from the Requests page.'
            : 'Request submitted with a server-generated key pair. Issue it from the Requests page.';
        return requiresApproval
            ? 'Certificate request uploaded. It needs approval before it can be issued from the Requests page.'
            : 'Certificate request uploaded. Issue it from the Requests page.';
    }
    const what = how === 'generate' ? 'Your certificate request has been submitted with a server-generated key pair.'
        : how === 'kem' ? 'Your certificate request has been submitted for your ML-KEM key.'
            : 'Your certificate request has been submitted.';
    return requiresApproval
        ? `${what} It needs approval; an operator issues it once it is approved.`
        : `${what} ${NO_APPROVAL_SENTENCE}`;
}

/**
 * Whether a failed one-step submission's answer says that no certificate was issued. The server
 * answers a certificate it issued as issued, even when a later step failed, so an error status of
 * 400-499 (except 408, a timeout) is a refusal; so is the 503 of a locked signer, which names the
 * signer as locked (`signer.unlocked: false`) and is answered before anything is stored. A 500,
 * any other 5xx, or no answer leaves it open.
 */
export function refusedBeforeIssuing(status: number | undefined, body?: unknown): boolean {
    if (status === undefined) return false;
    if (status >= 400 && status < 500) return status !== 408;
    const signer = (body as { signer?: { unlocked?: unknown } } | null | undefined)?.signer;
    return status === 503 && signer?.unlocked === false;
}

/**
 * A failed one-step submission's notice with what it left behind: "Nothing was issued" only for
 * a refusal before issuing ({@link refusedBeforeIssuing}); otherwise where to look.
 */
export function oneStepFailure(notice: Notice, status: number | undefined, body?: unknown): Notice {
    const after = refusedBeforeIssuing(status, body) ? ONE_STEP_NOT_ISSUED : ONE_STEP_UNKNOWN;
    return { ...notice, items: [...(notice.items ?? []), after] };
}

/**
 * A requester's status label for one of their requests: approval words only where approval is
 * needed, and "Waiting to be issued" for a pending request under a profile that requires none.
 */
export function myRequestStatusLabel(status: string, requiresApproval: boolean | undefined): string {
    switch ((status || '').toLowerCase()) {
        case 'pending': return requiresApproval === false ? 'Waiting to be issued' : 'Waiting for approval';
        case 'pendingapproval': return 'Waiting for approval';
        case 'partiallyapproved': return 'Partly approved';
        case 'approved': return 'Approved, waiting to be issued';
        case 'issued': return 'Issued';
        case 'rejected': return 'Rejected';
        case 'cancelled': return 'Canceled';
        default: return status || 'Pending';
    }
}
