import type { ApiEndpoint } from '../../types';

export const adminRateLimitPolicy: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/rate-limit-policy',
        summary: 'List the per-protocol rate-limit rows in effect, one per known protocol name. Protocols with no row fall back to the middleware-built-in defaults.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Rate Limit Policy',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of { id, protocol, maxRequests, windowMinutes, updatedAt } rows, ordered by protocol.',
        notes: 'Every protocol in the answer is one of the names PUT accepts, in that spelling, so the answer can be sent back to PUT as it is. A row stored by an earlier build under a name nothing enforces is not listed. Of two stored rows for one name that differ only in case, the one updated last is in effect and listed (the lower id when both were updated at the same instant), and the other is not. Rows that are not listed stay stored and limit nothing; the server log names them in one warning the first time the limits are read after a start, and DELETE removes each by its stored name.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/rate-limit-policy',
        summary: 'Bulk upsert per-protocol rate limits. Body is a map of protocol name to { maxRequests, windowMinutes }. Protocols not in the body are left alone (use DELETE for removal).',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Rate Limit Policy',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to update-config' },
        ],
        responseDescription: 'Update confirmation with the list of updated protocol names.',
        notes: 'Changes take effect on the next request scope (cache invalidated on PUT). A protocol name is one of EST, EST_SHORT, EST_WELLKNOWN, SCEP, SCEP_SHORT, CMP, CMP_SHORT, MSAE, MSAE_SHORT, ACME, ACME_SHORT, PUBLIC_ENROLL, OCSP, OCSP_SHORT, TSA, TSA_SHORT, Integration, CRL, CRL_SHORT, CA, CA_SHORT and HEALTH, matched without case and stored in that spelling. Any other name, or one name given twice in different case, is refused with 400 and no row in the body is changed.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/rate-limit-policy/{protocol}',
        summary: 'Remove the custom rate-limit row for a protocol, reverting it to the middleware-built-in default.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Rate Limit Policy',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to update-config' },
        ],
        responseDescription: 'Confirmation message.',
        notes: 'The protocol in the path is matched exactly, case included, against the stored name, and is not checked against the known names: this is how a row GET does not list is removed. 404 when no row has that name.',
    },
];
