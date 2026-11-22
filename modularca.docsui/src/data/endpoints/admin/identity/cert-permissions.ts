import type { ApiEndpoint } from '../../types';

export const adminCertPermissions: ApiEndpoint[] = [
    {
        method: 'POST',
        path: '/api/v1/admin/manage/cert-permissions/allow/view',
        summary: 'Grant view-level access to a certificate for a user.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for UpdateCertAcl, issued for the certificate id. Required for this operation.' },
        ],
        responseDescription: 'Confirmation of view permission grant.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/manage/cert-permissions/allow/manage',
        summary: 'Grant manage-level access to a certificate for a user.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for UpdateCertAcl, issued for the certificate id. Required for this operation.' },
        ],
        responseDescription: 'Confirmation of manage permission grant.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/manage/cert-permissions/downgrade',
        summary: 'Downgrade a user\'s certificate access from manage to view.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for UpdateCertAcl, issued for the certificate id. Required for this operation.' },
        ],
        responseDescription: 'Confirmation of permission downgrade.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/manage/cert-permissions/revoke',
        summary: 'Revoke all access to a certificate for a user.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for UpdateCertAcl, issued for the certificate id. Required for this operation.' },
        ],
        responseDescription: 'Confirmation of permission revocation.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/manage/cert-permissions/serial/{serial}',
        summary: 'List who has been given access to a certificate, named by its serial number, and which groups reach it through their roles.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ serialNumber, certificateId, requestorUserId, entries, rbac }. entries are the per-user grants (userId, username, email, accessLevel). rbac is { caLabel, groups }, a read-only hint of the groups whose capabilities give view or manage on the certificate (groupId, name, displayName, level "View" or "Manage", memberCount); capabilities granted directly to a user are not listed.',
        notes: 'Returns 404 if the certificate does not exist or its CA belongs to a space the caller cannot access. A certificate of no CA is shown only to a caller with instance-wide access.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/manage/cert-permissions/serial/{serial}/set',
        summary: 'Give a user view or manage access to a certificate named by its serial number.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        requestBody: [
            { name: 'userId', type: 'guid', required: true, description: 'The user who receives access' },
            { name: 'accessLevel', type: 'string', required: false, description: '"Manage" (case-insensitive) for manage access. Anything else, or nothing, gives view access.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for update-cert-acl, issued for the serial as written in the path' },
        ],
        responseDescription: '{ message, userId, accessLevel }.',
        notes: 'Requires step-up MFA. Returns 400 for a userId that is not a GUID or a user who does not exist, and 404 if the certificate does not exist. Refused with 503 outside full mode.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/manage/cert-permissions/serial/{serial}/revoke-user',
        summary: 'Take a user\'s access to a certificate away, the certificate named by its serial number.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Certificate Permissions',
        requestBody: [
            { name: 'userId', type: 'guid', required: true, description: 'The user whose access is removed' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for update-cert-acl, issued for the serial as written in the path' },
        ],
        responseDescription: '{ message, userId }.',
        notes: 'Requires step-up MFA. Removes only the per-user grant; access a user has through a group or role is unchanged. Returns 400 for a userId that is not a GUID and 404 if the certificate does not exist or the user has no grant on it. Refused with 503 outside full mode.',
    },
];
