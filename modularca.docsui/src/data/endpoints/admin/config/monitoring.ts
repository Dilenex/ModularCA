import type { ApiEndpoint } from '../../types';

export const monitoring: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/health/live',
        summary: 'Liveness probe for a load balancer: the overall health status and nothing else.',
        auth: 'Anonymous',
        category: 'Health and Metrics',
        responseDescription: '{ status }, where status is "healthy", "degraded", or "unhealthy".',
        notes: 'Names no check, no error text, and no host. The response is not cached.',
    },
    {
        method: 'GET',
        path: '/health/ready',
        summary: 'Readiness report: the overall status with the data of every health check.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Health and Metrics',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ status, checks, totalDurationMs, uptimeSeconds, timestamp }. checks holds the values each health check reports.',
        notes: 'Answers 200 when healthy and 503 when degraded or unhealthy, so a load balancer stops sending traffic to a node that is not ready. The response is not cached.',
    },
    {
        method: 'GET',
        path: '/health',
        summary: 'Compatibility form of the liveness probe. It runs no health check, and names the roles this process runs.',
        auth: 'Anonymous',
        category: 'Health and Metrics',
        responseDescription: '{ status ("healthy"), roles, detail }. detail points to /health/live and /health/ready.',
        notes: 'Answers as long as the process serves requests, whatever the state of its database or signer. Use /health/ready to learn whether the node is ready.',
    },
    {
        method: 'GET',
        path: '/metrics',
        summary: 'Prometheus metrics in the text exposition format.',
        auth: 'Authorize (SystemAuditor)',
        category: 'Health and Metrics',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Metrics as text/plain (version 0.0.4).',
        notes: 'The path is the Metrics.Path setting, /metrics by default; a change takes effect after a restart. When the Metrics.Enabled feature flag is off the endpoint stays registered and answers 503 with Retry-After: 60, so a scraper sees that metrics are switched off and not a missing page.',
    },
];
