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
];
