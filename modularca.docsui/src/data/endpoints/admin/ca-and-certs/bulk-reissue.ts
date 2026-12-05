import type { ApiEndpoint } from '../../types';

const AUTH = 'Authorize (ca.manage on the CA in the path)';
const BEARER = { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' };
const VIEW = '{ id, sourceCaId, sourceCaName, targetCaId, targetCaName, targetSigningProfileId, targetSigningProfileName, filters, revokeSuperseded, notifyHolders, certificatesPerMinute, state, selected, wouldReissue, refused, leftToClient, reissued, runRefused, skipped, failed, remaining, planTotals, runTotals, createdAt, createdBy, plannedAt, runnableUntil, startedAt, startedBy, cancelRequestedBy, heartbeatAt, finishedAt, error }';
const REASONS = 'Reasons are a closed set. Refused: RequiresApproval, KeyNotAllowed, AlgorithmPolicy, NameConstraints, PqcOnly, DifferentSpace, ProfileNotAtTarget, RequestProfile, CaOrInfrastructure, NoStoredRequest, Quota, ProfileUseDenied, Retired, TargetCaUnusable, Other. Left to the client: EnrolledByProtocol, SignInCredential, NoHolderAccount. Skipped by a run: Revoked, Expired, AlreadyReissued. Run only: PredecessorNotRevoked, Error.';

export const adminBulkReissue: ApiEndpoint[] = [
    {
        method: 'POST',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans',
        summary: 'Plan a bulk reissue of a CA\'s live certificates: a dry run that issues nothing and says, certificate by certificate, what a run would reissue, what it would refuse and why.',
        auth: 'Authorize (ca.manage on the CA in the path, and on the target CA when it is another)',
        category: 'Admin Bulk Reissue',
        requestBody: [
            { name: 'targetCaId', type: 'guid', required: false, description: 'The CA that signs the replacements. Omitted: the CA in the path, each certificate under its own signing profile. Another CA has to be in the same space.' },
            { name: 'targetSigningProfileId', type: 'guid', required: false, description: 'The target CA\'s signing profile to issue under. Needed only when the target is another CA that has more than one.' },
            { name: 'filters', type: 'object', required: false, description: '{ certProfileIds: guid[], expiresBefore: datetime, expiresAfter: datetime, keyFamily: "classical" | "postQuantum" | "composite", keyAlgorithm: string }. Every filter left out selects all.' },
            { name: 'revokeSuperseded', type: 'bool', required: false, description: 'Revoke each replaced certificate as Superseded once its replacement is issued (default false: it stays valid until it expires).' },
            { name: 'notifyHolders', type: 'bool', required: false, description: 'Send one e-mail to the account that holds each reissued certificate (default false).' },
            { name: 'certificatesPerMinute', type: 'int', required: false, description: 'The pace of the run, 1 to 6000 (default 600).' },
        ],
        headers: [BEARER],
        responseDescription: `202 with the plan in state Planning: ${VIEW}.`,
        notes: 'Added in 0.4.7. The plan is computed in the background, in batches, and is complete when its state is Planned; poll GET reissue-plans/{planId}. It selects the live certificates this CA issued (not revoked, not expired, not already replaced by a reissue) and decides each with the checks a reissue makes, run without signing or writing: the certificate profile and the target\'s signing profile, the algorithm policy, the name constraints of the target and of every CA above it, the profile\'s scope, the space\'s validity ceiling and the quota. A reissue keeps the subject key, the subject and the names, and gets a new serial and validity. ' + REASONS + ' Certificates under a profile the caller does not hold profile.use on are refused as ProfileUseDenied. Refused with 400 MCA-CFG-026 for a target that is not an X.509 CA of this instance, is the system signing CA, or names a signing profile that is not the target\'s (or none, where it has several); 400 MCA-CFG-027 for a target in another space; 403 without ca.manage on either CA; 404 for an unknown CA; 409 MCA-RES-012 while another plan of this CA is being computed; 503 in maintenance and DR mode.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans',
        summary: 'List the bulk reissues of a CA, newest first, each with its state and counts.',
        auth: AUTH,
        category: 'Admin Bulk Reissue',
        queryParams: [
            { name: 'take', type: 'int', required: false, description: 'How many to return, 1 to 200 (default 50).' },
        ],
        headers: [BEARER],
        responseDescription: `{ items: [...] }, each ${VIEW} with planTotals and runTotals left null.`,
        notes: 'Added in 0.4.7. States: Planning, Planned, Running, Canceling, Completed, Canceled, Failed.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans/{planId}',
        summary: 'One bulk reissue: the plan with its totals by reason and by certificate profile, the run\'s progress and, once it has ended, its report totals.',
        auth: AUTH,
        category: 'Admin Bulk Reissue',
        headers: [BEARER],
        responseDescription: `${VIEW}. planTotals and runTotals are { byOutcome, byReason, byProfile: [{ certProfileId, name, selected, wouldReissue, refused, leftToClient, reissued, notReissued }], signingProfileIds }.`,
        notes: 'Added in 0.4.7. While a run is under way, reissued, runRefused, skipped, failed and remaining are its progress; heartbeatAt is when it last moved. planTotals.byOutcome counts WouldReissue, Refused and LeftToClient; runTotals.byOutcome counts Reissued, Refused, Skipped, Failed and NotReached, over the certificates the plan would reissue. Both are counted from the per-certificate rows. runnableUntil is seven days after the plan was computed. 404 for a plan of another CA.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans/{planId}/certificates',
        summary: 'A page of the certificates of a bulk reissue: what the plan decided for each and what the run did.',
        auth: AUTH,
        category: 'Admin Bulk Reissue',
        queryParams: [
            { name: 'after', type: 'guid', required: false, description: 'The certificateId of the last row of the page before; the value of next.' },
            { name: 'take', type: 'int', required: false, description: 'Page size, 1 to 1000 (default 100).' },
            { name: 'plan', type: 'string', required: false, description: 'Only rows the plan decided this for: WouldReissue, Refused or LeftToClient.' },
            { name: 'outcome', type: 'string', required: false, description: 'Only rows the run did this with: Reissued, Refused, Skipped, Failed or NotReached.' },
            { name: 'reason', type: 'string', required: false, description: 'Only rows with this reason, in the plan or in the run.' },
            { name: 'certProfileId', type: 'guid', required: false, description: 'Only rows of this certificate profile.' },
        ],
        headers: [BEARER],
        responseDescription: '{ items: [{ certificateId, serialNumber, subjectDN, certProfileId, plan, planReason, outcome, reason, detail, newSerialNumber, processedAt }], next }. next is null on the last page.',
        notes: 'Added in 0.4.7. The order is fixed (by certificate id), so paging is stable while a run writes outcomes. ' + REASONS + ' detail carries the refusal in words, or the protocol for EnrolledByProtocol.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans/{planId}/report.csv',
        summary: 'The report of a bulk reissue as CSV: every certificate of the plan with its outcome, reason and new serial.',
        auth: AUTH,
        category: 'Admin Bulk Reissue',
        headers: [BEARER],
        responseDescription: 'text/csv, UTF-8 with a byte order mark. Columns: serial, subject, planned, planReason, outcome, reason, detail, newSerial, processedAt.',
        notes: 'Added in 0.4.7. Available for a plan as well as for a run, at any time; a certificate the plan would reissue that a canceled run did not reach says NotReached. Values that begin with =, +, - or @ are prefixed with a single quote so a spreadsheet does not read them as formulas. The report is kept with the run.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans/{planId}/run',
        summary: 'Start the run of a complete plan: reissue, in the background, exactly the certificates the plan would reissue. Requires step-up MFA.',
        auth: 'Authorize (ca.manage on the CA in the path and on the plan\'s target CA; profile.use on every profile the plan issues under)',
        category: 'Admin Bulk Reissue',
        headers: [
            BEARER,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token (operation: bulk-reissue, bound to the plan id)' },
        ],
        responseDescription: `202 with the run in state Running: ${VIEW}.`,
        notes: 'Added in 0.4.7. The run executes the stored plan, not a fresh selection. Each certificate goes through the reissue a single certificate gets, with the same checks made again, its own CertificateIssued and CertificateReissued audit records and its record in the signer\'s journal; the new certificate names the one it replaces. A certificate revoked, expired or reissued since the plan is skipped; one issuance now refuses is reported as refused. A profile that requires approval is never issued by a run. With revokeSuperseded each replaced certificate is revoked as Superseded without a notification of its own, and the CRL is regenerated at most every five minutes and once at the end; OCSP answers from the database at once. The run is paced (certificatesPerMinute), survives a restart, waits while the signer is locked or the instance is in maintenance or DR mode, and one runs at a time for a CA. No key ceremony gates it. 403 { requiresStepUp: true } without a valid token; 403 without the rights; 404 for a plan of another CA; 409 MCA-RES-012 for a plan that is still being computed, was already run or canceled, would reissue nothing, or was computed more than seven days ago; 409 MCA-RES-011 while another run of this CA is under way; 503 in maintenance and DR mode.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/authorities/{caId}/reissue-plans/{planId}/cancel',
        summary: 'Cancel a bulk reissue: discard a plan, or end a run after the certificate it is on.',
        auth: AUTH,
        category: 'Admin Bulk Reissue',
        headers: [BEARER],
        responseDescription: `${VIEW}. A plan is Canceled at once; a run is Canceling until the worker ends it, then Canceled with its report.`,
        notes: 'Added in 0.4.7. What a run already reissued stays reissued and what it revoked stays revoked: nothing is undone. The report then counts the certificates it did not reach as NotReached. 409 MCA-RES-012 once the bulk reissue has ended; 404 for a plan of another CA; 503 in DR mode.',
    },
];
