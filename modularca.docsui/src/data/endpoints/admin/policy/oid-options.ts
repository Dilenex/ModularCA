import type { ApiEndpoint } from '../../types';

export const adminOidOptions: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/oid-options',
        summary: 'List available OID options for certificate extensions.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin OID Options',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of OID options.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/oid-options',
        summary: 'Add an extended key usage to the OID catalog, so that profiles can select it and issuance can resolve it. Requires step-up MFA.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin OID Options',
        requestBody: [
            { name: 'oid', type: 'string', required: true, description: 'Dotted-decimal OID, e.g. 1.3.6.1.5.2.3.5; at most 255 characters' },
            { name: 'friendlyName', type: 'string', required: true, description: 'Short camelCase name, e.g. kdcAuthentication; at most 64 characters. A profile may name the usage by this or by the OID.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for manage-oid-catalog' },
        ],
        responseDescription: '201 with the new entry: oid, friendlyName, and keyUsage ("Extended").',
        notes: 'Only extended key usages can be added; the standard key usages are the nine bits RFC 5280 defines. Returns 400 for an OID that is not dotted decimal and for anyExtendedKeyUsage (2.5.29.37.0), which is forbidden in subscriber certificates and refused at issuance; 409 if the OID or the friendly name is already in the catalog. Refused with 503 outside full mode.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/oid-options/{oid}',
        summary: 'Remove an extended key usage an operator added to the OID catalog. Requires step-up MFA.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin OID Options',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for manage-oid-catalog' },
        ],
        responseDescription: '204 with no body.',
        notes: 'Returns 404 if the OID is not in the catalog, 400 for a seeded default entry, and 409 while a certificate profile or signing profile still names the usage, by OID or by friendly name: remove it from those profiles first. Refused with 503 outside full mode.',
    },
];
