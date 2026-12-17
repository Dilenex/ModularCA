import type { ApiEndpoint } from '../../types';

export const adminNotifications: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/notifications/delivery',
        summary: 'The delivery settings the notification page shows: the email section (enabled, SMTP host and port, TLS, sender, admin recipients) and the webhook section (enabled, and the events each endpoint takes). No credentials, endpoint URLs or signing secrets are returned.',
        notes: 'From 0.4.7 a new installation starts with no fromAddress, and with none no email is sent. Earlier versions filled in ca@example.com; a stored address is kept.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Notifications',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'An object with an email section and a webhook section ({ enabled, endpoints: [{ events }] }, in stored order).',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/notifications',
        summary: 'List the notification preference of every event, ordered by event type.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Notifications',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of notification preferences, each with id, eventType, enabled, recipients and description. '
            + 'The events: AccountLocked, BulkReissueFinished, CertExpiring, CertIssued, CertRevoked, CrlGenerationFailed, CsrPendingApproval, PasswordExpiring, PasswordReset, '
            + 'SecurityAlert, SshCaKeyReviewDue, TlsCertRenewed and TlsRenewalFailed. An event with no stored row yet is listed as it is sent without one: enabled, no recipients, id 00000000-0000-0000-0000-000000000000.',
        notes: 'Since 0.4.7 every event the server sends has a row: BulkReissueFinished, CsrPendingApproval, SshCaKeyReviewDue, TlsRenewalFailed and SecurityAlert were sent before with no row. '
            + 'Security alerts are sent as SecurityAlert:<type> and all follow the SecurityAlert row; a webhook endpoint that takes SecurityAlert takes every type. '
            + 'PasswordReset and PasswordExpiring go by email to the account concerned and, as copies, to the row\'s recipients; never to the default admin recipients.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/notifications/{eventType}',
        summary: 'Update notification settings for a specific event type. Only provided fields are modified. A listed event with no stored row gets one.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Notifications',
        requestBody: [
            { name: 'enabled', type: 'bool', required: false, description: 'Enable or disable notifications for this event type' },
            { name: 'recipients', type: 'string', required: false, description: 'Comma-separated list of email recipients; empty sends to the admin recipients. For PasswordReset and PasswordExpiring, the addresses that get a copy of the notice to the account.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The updated notification preference, in the shape the list returns.',
        notes: 'From 0.4.4 a daysBeforeExpiry field, which was stored and never read, is ignored.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/notifications/test',
        summary: 'Send one test email to the admin recipients with the saved settings, to check them.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Notifications',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Confirmation that the test email was sent to the admin recipients.',
        notes: 'Returns 400 with the reason while email is off, has no SMTP server, has no From address or has no admin recipient, and 500 when the mail server refuses or cannot be reached; the cause is in the server log. From 0.4.7 a failed send is reported rather than answered as sent.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/notifications/test-webhook',
        summary: 'Post one test event to each saved webhook endpoint, or to the one named by index, whatever events it takes, and report each result. Each destination is checked against the SSRF rules first and is not sent to when refused.',
        auth: 'Authorize (SystemOperator)',
        category: 'Admin Notifications',
        queryParams: [
            { name: 'index', type: 'int', required: false, description: 'Position of one endpoint in the stored list, from 0; omitted tests every endpoint.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Object with message, endpointCount and results: one per endpoint tested, each with index, host, delivered, statusCode and problem. The URL path and query are not returned.',
        notes: 'One attempt per endpoint, signed like a real delivery when the endpoint has a signing secret, with event type TestWebhook. Returns 400 if webhooks are off, no endpoint is set or index is out of range. Before 0.4.7 the test went through the endpoint event filter, so an endpoint limited to some events never received it.',
    },
];
