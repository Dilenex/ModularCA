import type { ApiEndpoint } from '../../types';

const auth = [
    { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
];

const identityShape = 'id, username, displayName, description, isActive, createdAt, scope ("system", "space", or "ca"), spaceId, spaceName, caId, caLabel, and groups (groupId, name, displayName, certificateAuthorityId, spaceId, templateName)';

export const adminServiceIdentities: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/service-identities',
        summary: 'List the service identities the caller may manage. A service identity is an account that holds permissions for a non-person caller, such as the enrollment identity of a Kerberos realm, and can never sign in.',
        auth: 'Authorize (ca.manage at the identity\'s scope)',
        category: 'Admin Service Identities',
        headers: auth,
        responseDescription: 'Array of identities, ordered by username, each with ' + identityShape + '.',
        notes: 'An identity lives at system, space, or CA scope. The list holds only the identities whose scope the caller has ca.manage for; a caller with none gets an empty array.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/service-identities/{id}',
        summary: 'Get one service identity with its scope and groups.',
        auth: 'Authorize (ca.manage at the identity\'s scope)',
        category: 'Admin Service Identities',
        headers: auth,
        responseDescription: 'The identity: ' + identityShape + '.',
        notes: 'Returns 404 if the identity does not exist or the caller may not manage its scope.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/service-identities',
        summary: 'Create a service identity at system, space, or CA scope, with its groups. No password is ever set.',
        auth: 'Authorize (ca.manage at the identity\'s scope)',
        category: 'Admin Service Identities',
        requestBody: [
            { name: 'username', type: 'string', required: true, description: '3 to 64 characters with no spaces and no @; unique among all accounts' },
            { name: 'displayName', type: 'string', required: false, description: 'Name shown in the console' },
            { name: 'description', type: 'string', required: false, description: 'Free text' },
            { name: 'spaceId', type: 'guid', required: false, description: 'Space scope: the identity belongs to this space. Omit both spaceId and caId for a system identity.' },
            { name: 'caId', type: 'guid', required: false, description: 'CA scope: the identity belongs to this CA' },
            { name: 'groupIds', type: 'guid[]', required: false, description: 'Groups the identity joins. Each must lie within the identity\'s scope and be one the caller administers; system and instance groups are never allowed.' },
        ],
        headers: [
            ...auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for create-user' },
        ],
        responseDescription: 'The created identity, in the shape GET returns.',
        notes: 'Requires step-up MFA. Returns 400 for a malformed or taken username, an unknown space, CA, or group, a group outside the scope, or a body property the endpoint does not know; 403 without ca.manage at the scope, for a group the caller does not administer, or for a privilege-controlled group when the caller is not a system super-administrator. Scope and username cannot be changed afterwards. Refused with 503 outside full mode.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/service-identities/{id}',
        summary: 'Change a service identity\'s display name, description, and active flag.',
        auth: 'Authorize (ca.manage at the identity\'s scope)',
        category: 'Admin Service Identities',
        requestBody: [
            { name: 'displayName', type: 'string', required: false, description: 'Name shown in the console' },
            { name: 'description', type: 'string', required: false, description: 'Free text' },
            { name: 'isActive', type: 'bool', required: false, description: 'Whether the identity is enabled. Left out, the flag stays as it is. Up to 0.4.5 an update without it switched a disabled identity back on.' },
        ],
        headers: [
            ...auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for update-user, issued for the identity id' },
        ],
        responseDescription: 'The updated identity, in the shape GET returns.',
        notes: 'Requires step-up MFA. Returns 404 if the identity does not exist and 403 without ca.manage at its scope. Disabling an identity revokes every live SSH certificate issued for it. Refused with 503 outside full mode.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/service-identities/{id}/groups',
        summary: 'Replace a service identity\'s group memberships.',
        auth: 'Authorize (ca.manage at the identity\'s scope)',
        category: 'Admin Service Identities',
        requestBody: [
            { name: 'groupIds', type: 'guid[]', required: false, description: 'The full set of groups the identity is to be in. Omitted or empty removes every membership.' },
        ],
        headers: [
            ...auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for update-user-groups, issued for the identity id' },
        ],
        responseDescription: 'The identity with its new groups, in the shape GET returns.',
        notes: 'Requires step-up MFA. Every group added or removed must fit the identity\'s scope and be one the caller administers. Returns 404 if the identity does not exist; 400 for an unknown group or one outside the scope; 403 without ca.manage at the scope, for a group the caller does not administer, or when a privilege-controlled group is added or removed by a caller who is not a system super-administrator. SSH certificates that carried a login name held through a group the identity leaves are revoked. Refused with 503 outside full mode.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/service-identities/{id}',
        summary: 'Delete a service identity.',
        auth: 'Authorize (ca.manage at the identity\'s scope)',
        category: 'Admin Service Identities',
        headers: [
            ...auth,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for delete-user, issued for the identity id' },
        ],
        responseDescription: '204 with no body.',
        notes: 'Requires step-up MFA. Returns 404 if the identity does not exist, 403 without ca.manage at its scope or when it holds a privilege-controlled group and the caller is not a system super-administrator, and 400 while a Kerberos realm binding acts as it (point the realm at another identity first). Every live SSH certificate issued for the identity is revoked first, and the SSH login names granted to it are removed. Refused with 503 outside full mode.',
    },
];
