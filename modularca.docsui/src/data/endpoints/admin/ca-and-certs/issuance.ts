import type { ApiEndpoint } from '../../types';

export const adminIssuance: ApiEndpoint[] = [
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/issue',
        summary: 'Issue a certificate from a CSR (PEM). Server-side key generation not included.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Issued certificate details.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/issue-with-key',
        summary: 'Issue a certificate with server-side key generation. Returns cert + encrypted private key.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Issued certificate with encrypted private key.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/{certId}/reissue',
        summary: 'Reissue a certificate by its certificate entity ID.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Reissued certificate details.',
        notes: 'newSans: absent or null keeps the current SANs; an empty array removes them all. Removing every SAN is refused with 400 (MCA-REQ-004) for a TLS server certificate (serverAuth EKU) or a certificate with an empty subject, before the predecessor is revoked.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/serial/{serial}/reissue',
        summary: 'Reissue a certificate by its serial number.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Reissued certificate details.',
        notes: 'newSans: absent or null keeps the current SANs; an empty array removes them all. Removing every SAN is refused with 400 (MCA-REQ-004) for a TLS server certificate (serverAuth EKU) or a certificate with an empty subject, before the predecessor is revoked.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/csr/{csrId}/reissue',
        summary: 'Reissue a certificate from an existing CSR request.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Reissued certificate details.',
        notes: 'newSans: absent or null keeps the current SANs; an empty array removes them all. Removing every SAN is refused with 400 (MCA-REQ-004) for a TLS server certificate (serverAuth EKU) or a certificate with an empty subject, before the predecessor is revoked.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/certificates/validity-ceiling',
        summary: 'Pre-flight for an issuance form: the longest validity a certificate may have under a signing profile and certificate profile, and which limit sets it.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        queryParams: [
            { name: 'signingProfileId', type: 'guid', required: true, description: 'The signing profile, which decides the issuing CA and its space' },
            { name: 'certProfileId', type: 'guid', required: true, description: 'The certificate profile whose maximum validity is the starting point' },
            { name: 'notBefore', type: 'datetime', required: false, description: 'Proposed start of validity. Defaults to the start issuance would use.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ resolution, signingProfileName, certProfileName, certProfileValidityPeriodMax, issuingCaName, issuingCaNotAfter, spaceName, spaceMaxValidityDays, spaceBehavior, spaceCeilingApplies }. resolution is the effective ceiling and the layer that set it. certProfileValidityPeriodMax is the profile\'s ISO 8601 maximum as written, null when unset (issuance then applies P1Y). spaceMaxValidityDays 0 means unlimited. spaceBehavior says whether a request over the space ceiling is shortened or refused.',
        notes: 'Read-only. The caller also needs profile.use on both profiles (403 otherwise). Returns 404 if either profile does not exist or the signing profile\'s CA belongs to a space the caller cannot access.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/certificates/key-options',
        summary: 'Pre-flight for an issuance form: the keys the CA may generate for a request under a signing profile and certificate profile, and the ones the pair refuses, with the reason for each.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        queryParams: [
            { name: 'signingProfileId', type: 'guid', required: true, description: 'The signing profile the request would name' },
            { name: 'certProfileId', type: 'guid', required: true, description: 'The certificate profile the request would name' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ signingProfileName, certProfileName, options, refused, constraints }. options lists the accepted keys as { algorithm, keySize, signatureAlgorithm }; refused lists { algorithm, keySize, reason }. constraints, when resolved, gives issuingCaName, nameConstraintsPermitted, nameConstraintsExcluded, keyUsages, extendedKeyUsages (value, name), validityPeriodMin, validityPeriodMax, and allowWildcard.',
        notes: 'Read-only. The caller also needs profile.use on both profiles (403 otherwise). Returns 404 if either profile does not exist or the signing profile\'s CA belongs to a space the caller cannot access. A requester reads the same answer from GET /api/v1/user/requests/key-options.',
    },
];
