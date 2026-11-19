import type { ApiEndpoint } from '../../types';

export const adminAudit: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/audit',
        summary: 'Query audit log entries with filtering and pagination.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        queryParams: [
            { name: 'from', type: 'datetime', required: false, description: 'Earliest timestamp to include' },
            { name: 'to', type: 'datetime', required: false, description: 'Latest timestamp to include' },
            { name: 'actionType', type: 'string', required: false, description: 'Action type. A retired name of the same action matches too, whichever of the two is given: the names space events had before 0.4.0, and KeyCeremonyCancelled, which KeyCeremonyCanceled was called before 0.4.6' },
            { name: 'actorUsername', type: 'string', required: false, description: 'Exact actor username' },
            { name: 'caId', type: 'guid', required: false, description: 'Records about one CA' },
            { name: 'spaceId', type: 'guid', required: false, description: 'Records about one space: its CAs, the space itself and its groups, or records stamped with it before 0.4.0. Replaces tenantId, which is refused with 400' },
            { name: 'targetEntityType', type: 'string', required: false, description: 'Target type of one entity\'s activity' },
            { name: 'targetEntityId', type: 'string', required: false, description: 'Target id of one entity\'s activity' },
            { name: 'success', type: 'bool', required: false, description: 'Only records of actions that succeeded (true) or failed (false)' },
            { name: 'revokedSerial', type: 'string', required: false, description: 'A serial in hexadecimal (separators, case and leading zeros are ignored). Only the records that name it among those that restored revocations from the signer\'s journal (RevocationMergedFromJournal, RevocationsMergedFromJournalBatch) or recorded serials with no certificate (RevokedSerialRecorded, RevokedSerialsRecordedBatch). A batch record carries up to 500 serials in its details and has the CA as its target, so targetEntityId does not find it; this does. 400 when it is not a serial.' },
            { name: 'sort', type: 'string', required: false, description: 'Sort column and direction' },
            { name: 'page', type: 'int', required: false, description: 'Page number (default 1)' },
            { name: 'pageSize', type: 'int', required: false, description: 'Page size (default 50)' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Paginated array of audit log entries. Each carries the action name it was recorded with, so a canceled ceremony is KeyCeremonyCancelled in records from before 0.4.6 and KeyCeremonyCanceled after.',
        notes: 'A caller with audit.view on some CAs only sees the records of those CAs.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/action-types',
        summary: 'Every action name an audit record can carry.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'A sorted array of action names, as the actionType filter takes them. KeyCeremonyCancelled, the spelling before 0.4.6, is not listed; the filter still takes it.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/verify',
        summary: 'Verify one audit hash chain: the instance chain, or a retired per-space chain named by chainId, whose sealed tail is also checked against the instance chain\'s succession record.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Audit',
        queryParams: [
            { name: 'chainId', type: 'guid', required: false, description: 'A retired chain, keyed by the id its space had; omit for the instance chain. Replaces tenantId, which is refused with 400' },
            { name: 'limit', type: 'int', required: false, description: 'Most records to examine (default 10000, at most 100000)' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The chain\'s report: chain ("instance" or "retired"), chainId, spaceName, sealed, tailState, tailIssue, recordsVerified, unverifiableRecords, totalRecords, truncated, recordsNotExamined, epochs, pruned, breakCount, breaks and integrity ("Valid", "PartiallyVerifiable", "PartiallyChecked" or "TAMPERED").',
        notes: 'A run that stops at limit before the end of the chain reports PartiallyChecked, never Valid.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/verify/chains',
        summary: 'Verify every audit chain: the live instance chain, then each per-space chain retired and sealed in 0.4.0, with the state of its sealed tail.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Audit',
        queryParams: [
            { name: 'limit', type: 'int', required: false, description: 'Most records to examine per chain (default 10000)' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of chain reports, the instance chain first, each shaped as GET /api/v1/admin/audit/verify returns.',
        notes: 'A retired chain is listed when it has records or the instance chain\'s succession record names it, so a chain deleted outright still reports, as broken.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/{id}',
        summary: 'Get a specific audit log entry by ID.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Audit log entry details.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/est',
        summary: 'Query EST protocol audit logs.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'EST audit entries.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/scep',
        summary: 'Query SCEP protocol audit logs.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'SCEP audit entries.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/cmp',
        summary: 'Query CMP protocol audit logs.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'CMP audit entries.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/acme',
        summary: 'Query ACME protocol audit logs.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'ACME audit entries.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/audit/network',
        summary: 'Query network-level audit logs.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Audit',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Network audit entries.',
    },
];
