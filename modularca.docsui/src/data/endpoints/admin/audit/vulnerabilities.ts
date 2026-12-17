import type { ApiEndpoint } from '../../types';

const acceptNotes = 'Added in 0.4.7, replacing POST /api/v1/admin/compliance/{id}/resolve, which is removed. An accepted finding stays the same row and stays unresolved: the compliance scan still judges it, does not raise it again and sends no alert for it, and closes it when the problem is gone. When until passes, the next scan opens it again and alerts again for a critical one. The health score still counts it, and Post-Quantum Readiness still lists an accepted PQC Only breach. Rows resolved before 0.4.7 stay closed.';

export const adminVulnerabilities: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/compliance',
        summary: 'List one page of compliance findings in one state, with filters.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Compliance',
        queryParams: [
            { name: 'state', type: 'string', required: false, description: 'From 0.4.7: open (the default: unresolved and not accepted, or accepted until a date that has passed), accepted (accepted with no end date or one still ahead) or closed (resolved). Anything else is a 400. Replaces includeResolved, which is no longer read.' },
            { name: 'severity', type: 'string', required: false, description: 'Critical, Warning or Info.' },
            { name: 'type', type: 'string', required: false, description: 'A finding type: WeakKey, DeprecatedAlgorithm, PqcOnlyBreach, OverLongValidity, MissingSANs, ExpiringWithoutRenewal, OutlivesAlgorithmSunset or WildcardCert.' },
            { name: 'page', type: 'int', required: false, description: '1-based page; 1 by default.' },
            { name: 'pageSize', type: 'int', required: false, description: '50 by default, at most 200.' },
            { name: 'sort', type: 'string', required: false, description: 'severity (the default from 0.4.7: Critical, Warning, Info, then newest), detectedAt (oldest first) or type, with a leading - to reverse. Ties fall to the newest, then the id, so pages neither repeat nor skip a row.' },
            { name: 'caId', type: 'Guid', required: false, description: 'From 0.4.7: only findings on certificates this CA issued.' },
            { name: 'spaceId', type: 'Guid', required: false, description: 'From 0.4.7: only findings on certificates the CAs of this space issued.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ items, totalCount, page, pageSize, totalPages }. Each item: id, certificateId, certificateSerial (null when the certificate row is gone), severity, type, description, detectedAt, resolvedAt (when it was closed), acceptedAt, acceptedByUsername, acceptReason, acceptedUntil, and state (open, accepted or closed).',
        notes: 'From 0.4.7 a finding is open, accepted or closed, and the list returns one state at a time; before, it returned unresolved findings, or every finding with includeResolved=true, newest first. The item field resolved is gone: state says it.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/compliance/summary',
        summary: 'Counts of the findings, the compliance scan\'s last run and the certificates in scope.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Compliance',
        queryParams: [
            { name: 'caId', type: 'Guid', required: false, description: 'From 0.4.7: only findings and certificates of this CA.' },
            { name: 'spaceId', type: 'Guid', required: false, description: 'From 0.4.7: only findings and certificates of the CAs of this space.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'critical, warning, info: open findings by severity; accepted; closed; scan { enabled, lastRunAt, lastResult } (lastResult is success, failed, cancelled or skipped, and both are null when the scan has never run); inventory { total, active, expired, revoked } of end-entity certificates in scope and caCertificates, the same for CA certificates, counted as the compliance report counts them.',
        notes: 'From 0.4.7 resolved is replaced by accepted and closed, and an accepted finding is not in the severity counts. scan comes from the same source as breachScan in Post-Quantum Readiness.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/compliance/{id}/accept',
        summary: 'Accept a compliance finding, with a reason and an optional end date.',
        auth: 'Authorize (SystemAuditor and SystemOperator)',
        category: 'Admin Compliance',
        requestBody: [
            { name: 'reason', type: 'string', required: true, description: 'Why the finding is accepted; trimmed, at most 500 characters. Missing, blank or longer is a 400.' },
            { name: 'until', type: 'DateTime', required: false, description: 'When the acceptance ends; omit for no end. Not in the future is a 400.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '200 { message, id, acceptedAt, acceptedByUsername, acceptReason, acceptedUntil }. 404 for an unknown finding; 409 for a closed one. Accepting an accepted finding replaces its reason and end date.',
        notes: `${acceptNotes} Audited as ComplianceFindingAccepted with the reason and the end date. Refused while the instance is in DR mode.`,
    },
    {
        method: 'POST',
        path: '/api/v1/admin/compliance/{id}/reopen',
        summary: 'Undo the acceptance of a compliance finding.',
        auth: 'Authorize (SystemAuditor and SystemOperator)',
        category: 'Admin Compliance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '200 { message, id }; a finding that is not accepted is answered 200 with nothing changed. 404 for an unknown finding; 409 for a closed one.',
        notes: 'Added in 0.4.7. The finding is open again; the scan raises no new alert for a problem it already reported. Audited as ComplianceFindingReopened, with the acceptance it ended. Refused while the instance is in DR mode.',
    },
];
