import type { ApiEndpoint } from '../../types';

export const adminCrlSchedules: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/crl-schedules',
        summary: 'List all CRL generation schedules.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of CRL schedules.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/crl-schedules/current',
        summary: "Each CA's current full CRL and the schedule that signs it.",
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of { caId, caName, caEnabled, crlServed, caCertificateId, caCertificateSerial, caCertificateNotAfter, keyGeneration, scheduleId, scheduleName, scheduleEnabled, updateInterval, nextRunUtc, fullScheduleCount, hasDelta, crlNumber, entryCount, thisUpdate, nextUpdate }.',
        notes: 'One row per X.509 CA the caller can see, and one more for each earlier key of a CA that still publishes CRLs after a re-key (keyGeneration set). A retired key has no row: its last CRL is final. The CRL fields are read from the stored CRL; nothing is signed by this read. scheduleId is null for a CA with no full schedule.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/crl-schedules/{id}',
        summary: 'Get a CRL schedule by ID.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'CRL schedule details.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/crl-schedules',
        summary: 'Create a new CRL generation schedule.',
        auth: 'Authorize (ca.manage on the CA of the certificate named in the body)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Created CRL schedule.',
        notes: 'A CA certificate has one full schedule and at most one delta schedule (isDelta). A second of either kind is refused with 409 and code MCA-RES-018: change the existing schedule instead.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/crl-schedules/{id}',
        summary: 'Update a CRL schedule.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Updated CRL schedule.',
        notes: 'Changing isDelta is refused with 409 (MCA-RES-018) when the CA certificate already has a schedule of the other kind.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/crl-schedules/{id}/status',
        summary: 'Enable or disable a CRL schedule. While it is off no new CRL is signed, a revocation does not reach the CRL, and the current CRL runs out at its nextUpdate.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Status update confirmation.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/crl-schedules/{id}',
        summary: 'Delete a CRL schedule under which no CRL was published, such as a duplicate made by mistake.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Deletion confirmation.',
        notes: 'A schedule with published CRLs is refused with 409 and code MCA-RES-019: its CRLs are kept under it. Turn it off instead. The console offers no Delete.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/crl-schedules/bulk',
        summary: 'Enable, disable, or delete several CRL schedules in one request, under one step-up token. Requires step-up MFA.',
        auth: 'Authorize (ca.manage on the CA of every schedule named)',
        category: 'Admin CRL Schedules',
        requestBody: [
            { name: 'actions', type: 'array', required: true, description: 'One entry per schedule, each { id, action }. action is enable, disable, or delete (case-insensitive). At least one.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for bulk-crl-schedule' },
        ],
        responseDescription: '{ ok, skipped, failed, results }. Each result is { id, status }; a failed one also carries error and correlationId.',
        notes: 'The caller needs ca.manage on the CA of every schedule named (cert.revoke before 0.4.7). The token is issued for the operation with no target, because a selection can span CAs. Each schedule is handled on its own and one failure does not stop the others. status is ok, invalid_action, denied (the schedule does not exist or belongs to a space the caller cannot access), refused (a delete of a schedule with published CRLs, with error and code MCA-RES-019), or failed; a failed entry gives a generic message and the correlation id its cause is logged under. Returns 400 for an empty list and 403 { error, requiresStepUp: true } without a valid token. Refused with 503 outside full mode.',
    },
];
