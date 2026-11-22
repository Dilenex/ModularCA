import type { ApiEndpoint } from '../../types';

export const adminPolicy: ApiEndpoint[] = [
    {
        method: 'POST',
        path: '/api/v1/admin/policy/check',
        summary: 'Check a certificate request against the configured policy engine.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Policy',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Policy check result with any violations.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/policy/sync',
        summary: 'Sync policies from an external source.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Policy',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for policy-sync with the target "directory"' },
        ],
        responseDescription: 'Sync result: created, updated, unchanged, expiryWarningsRecomputed, and errors, one message for each entry that was not synced.',
        notes: 'An entry in cert-profiles.yaml that would create a profile, or add to an existing one, a key usage or extended key usage the OID catalog does not hold (by friendly name or OID), or anyExtendedKeyUsage, is not synced: the response is still 200, the entry\'s message in errors names the profile and the usage and ends with (MCA-PRF-002), and the other entries are synced. Usages a profile already stores are not checked again. An end-entity entry whose key usages leave every key algorithm it allows nothing that key can perform is not synced either; its message ends with (MCA-CFG-024). In cert-profiles.yaml the expiry warning keys (expiryWarningPercent, expiryWarningMaxWindow, expiryAlertPercent, expiryAlertMaxWindow, expiryNeverWarn, expiryWarningOverridesParent) are optional: a key an entry leaves out keeps the profile\'s current value, so a file written before 0.4.3 leaves the settings made in the console alone. A percent or window given as null (~), or a window given as an empty string, clears it. The same controller imports profiles of one type from an uploaded file at POST /api/v1/admin/policy/import?profileType=cert|signing|request: a multipart/form-data upload (field file) of a .yaml or .yml file of at most 256 KB and 10,000 YAML nodes, with a step-up MFA token for policy-import issued for the profileType value in X-MFA-Token. It answers as the sync does, 400 for a missing or oversized file, an unknown profileType, a content type or file name that is not YAML, or text that is not valid YAML, 403 { error, requiresStepUp: true } without a valid token, and 503 outside full mode.',
    },
];
