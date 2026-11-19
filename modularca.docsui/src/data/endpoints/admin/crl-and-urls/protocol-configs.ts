import type { ApiEndpoint } from '../../types';

export const adminProtocolConfigs: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/protocol-configs/system-protocols',
        summary: 'List the protocols switched on instance-wide by their feature flags.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'JSON { enabledProtocols }: the upper-case names, out of EST, SCEP, CMP, ACME, OCSP and MSAE, of the protocols whose system feature flag is on.',
        notes: 'The protocol configuration page reads this to leave out a protocol the instance does not serve. It replaces the enabledProtocols list GET /api/v1/public/info carried before 0.4.6.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/protocol-configs/{caId}',
        summary: 'Get protocol configurations for a specific CA.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Protocol configurations with signing/cert profile assignments. Protocols disabled system-wide by their feature flag are omitted (the stored row is kept), and each row carries an advisories array: a reason code and sentence for a configuration that cannot work on this CA, such as SCEP on a non-RSA authority.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/protocol-configs/{caId}/{protocol}',
        summary: 'Update a protocol configuration for a CA.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Updated protocol configuration. Enabling SCEP on a CA whose key is not RSA is refused with 400: SCEP encrypts the request to the CA certificate using RSA key transport.',
        notes: 'Since 0.4.6 isPublicVisible is no longer read: the public pages list no enrollment endpoint. A body that still sends it is accepted and the field ignored, and the listing no longer returns it.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/protocol-defaults',
        summary: 'Get what each protocol starts with on a new CA, for the instance or one space.',
        auth: 'Authorize (system administrator; for a space, also ca.manage in that space)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'JSON { spaceId, protocols }: one entry per protocol (ACME, EST, SCEP, CMP, MSAE, OCSP) with enabled, certProfileId and certProfileName (what a new CA would start with), storedCertProfileId (the profile the deciding row names, or null), source (space, instance or builtIn) and takesProfile (false for OCSP).',
        notes: 'Query spaceId names a space; without it the instance. A space row replaces the instance row for a CA created in that space; with no row a protocol is on under the built-in profile. Added in 0.4.6.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/protocol-defaults/{protocol}',
        summary: 'Set one protocol default for new CAs.',
        auth: 'Authorize (system administrator; for a space, also ca.manage in that space)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The defaults of the scope, as GET returns them.',
        notes: 'Body { spaceId, enabled, certProfileId }. The profile must be a leaf profile bound to no CA, not a system profile, and instance-wide or of the space (400 otherwise); null leaves it to the built-in rule. Needs an X-MFA-Token for update-protocol-config whose target is the space id, or the word instance. Existing CAs are not changed. Added in 0.4.6.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/protocol-defaults/{protocol}',
        summary: 'Remove one protocol default of the instance or of a space.',
        auth: 'Authorize (system administrator; for a space, also ca.manage in that space)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The defaults of the scope, as GET returns them.',
        notes: 'Query spaceId names a space, whose row is removed so the instance default applies again; without it the instance row is removed and the built-in rule applies. Same step-up token as PUT. Added in 0.4.6.',
    },
];
