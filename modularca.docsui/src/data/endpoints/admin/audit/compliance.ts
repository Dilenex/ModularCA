import type { ApiEndpoint } from '../../types';

export const adminCompliance: ApiEndpoint[] = [
    {
        method: 'POST',
        path: '/api/v1/admin/compliance/report',
        summary: 'Generate a compliance report.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Compliance',
        requestBody: [
            { name: 'fromDate', type: 'DateTime', required: true, description: 'Start of the period for the issuance and revocation history.' },
            { name: 'toDate', type: 'DateTime', required: true, description: 'End of that period; not before fromDate (400).' },
            { name: 'caId', type: 'Guid', required: false, description: 'Only the certificates this CA issued.' },
            { name: 'spaceId', type: 'Guid', required: false, description: 'From 0.4.7: only the certificates the CAs of this space issued, by their issuer link.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'generatedAt, fromDate, toDate, caId; inventory (total, active, expired, revoked) of end-entity certificates; caCertificates, the same counts for CA certificates; algorithmDistribution (algorithm, keySize, count) and expiryForecast (within 30, 60, 90, 180 and 365 days) of end-entity certificates; vulnerabilitySummary and policyViolations; revocationHistory and issuanceHistory for the period, each entry with isCA; caHierarchy; certificateRows, one per certificate in scope with isCA and healthScore.',
        notes: 'From 0.4.7 inventory counts end-entity certificates only, as System Health and Certificate Inventory do; before, it counted CA certificates too. Each certificate is in exactly one state: revoked, else expired, else active, so a revoked certificate that has expired is no longer also counted as expired. keySize is empty for an algorithm named by its parameter set (ML-DSA, SLH-DSA, Ed25519, Ed448, Composite ML-DSA) where it was "Unknown" or a bit count. healthScore is null for a revoked certificate, which is not graded. vulnerabilitySummary and policyViolations count the unresolved findings, accepted ones included. The Compliance page no longer reads this report: its counts come from GET /api/v1/admin/compliance/summary.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/compliance/export/csv',
        summary: 'Export a compliance report as CSV.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Admin Compliance',
        requestBody: [
            { name: 'fromDate', type: 'DateTime', required: true, description: 'Start of the period for the issuance and revocation history.' },
            { name: 'toDate', type: 'DateTime', required: true, description: 'End of that period; not before fromDate (400).' },
            { name: 'caId', type: 'Guid', required: false, description: 'Only the certificates this CA issued.' },
            { name: 'spaceId', type: 'Guid', required: false, description: 'From 0.4.7: only the certificates the CAs of this space issued, by their issuer link.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'CSV file download, one row per certificate in scope, CA certificates included: Serial, Subject, Issuer, Algorithm, KeySize, NotBefore, NotAfter, Status, HealthScore, Findings, Type. The dates do not narrow the rows.',
        notes: 'From 0.4.7 the last column, Type, says "CA" or "End entity"; HealthScore is empty for a revoked certificate, which is not graded; KeySize is empty for an algorithm named by its parameter set.',
    },
];
