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
        auth: 'Authorize (CaOperator)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Created CRL schedule.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/crl-schedules/{id}',
        summary: 'Update a CRL schedule.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Updated CRL schedule.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/crl-schedules/{id}/status',
        summary: 'Enable or disable a CRL schedule.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Status update confirmation.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/crl-schedules/{id}',
        summary: 'Delete a CRL schedule.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CRL Schedules',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Deletion confirmation.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/crl-schedules/bulk',
        summary: 'Enable, disable, or delete several CRL schedules in one request, under one step-up token. Requires step-up MFA.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CRL Schedules',
        requestBody: [
            { name: 'actions', type: 'array', required: true, description: 'One entry per schedule, each { id, action }. action is enable, disable, or delete (case-insensitive). At least one.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for bulk-crl-schedule' },
        ],
        responseDescription: '{ ok, skipped, failed, results }. Each result is { id, status }; a failed one also carries error and correlationId.',
        notes: 'The caller needs cert.revoke on the CA of every schedule named. The token is issued for the operation with no target, because a selection can span CAs. Each schedule is handled on its own and one failure does not stop the others. status is ok, invalid_action, denied (the schedule does not exist or belongs to a space the caller cannot access), or failed; a failed entry gives a generic message and the correlation id its cause is logged under. Returns 400 for an empty list and 403 { error, requiresStepUp: true } without a valid token. Refused with 503 outside full mode.',
    },
];
