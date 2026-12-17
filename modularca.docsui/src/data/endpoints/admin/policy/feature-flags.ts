import type { ApiEndpoint } from '../../types';

export const adminFeatureFlags: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/features',
        summary: 'List all feature flags and their current values.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Feature Flags',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of feature flags: name, enabled, value, description and requiresRestart.',
        notes: 'requiresRestart marks a flag the node reads only when it starts: Syslog.Enabled, EventLog.Enabled and Metrics.Enabled. A change to one takes effect at the next start. Instances set up before 0.4.7 have the mark set by the upgrade.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/features/{name}',
        summary: 'Get a feature flag by name.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Feature Flags',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Feature flag details.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/features/{name}',
        summary: 'Turn a feature flag on or off. Requires step-up MFA.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Feature Flags',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to update-feature-flag for this flag.' },
        ],
        requestBody: [
            { name: 'enabled', type: 'boolean', required: true, description: 'The flag\'s new state.' },
            { name: 'value', type: 'string', required: false, description: 'The flag\'s optional setting, as text; left out keeps the current value.' },
        ],
        responseDescription: 'Updated feature flag.',
    },
];
