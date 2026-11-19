import type { ApiEndpoint } from '../../types';

export const adminEnrollmentTokens: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/enrollment-tokens',
        summary: 'List all active enrollment tokens, filtered by space access for non-system-admins. CMP PBMAC tokens omit the plaintext secret.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Enrollment Tokens',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of enrollment tokens with id, token (always null), lastFourOfToken (CMP only), usedForCmp, cmpReferenceValue, createdAt, expiresAt, maxUses, usesRemaining, subjectRestriction, sanRestriction, protocol, isRevoked, requestProfileId, certProfileId, signingProfileId, certificateAuthorityId, and spaceId.',
        notes: 'Only a SHA-256 hash of a token is stored, so token is always null here — the value is returned exactly once, by the call that created it. CMP rows additionally expose lastFourOfToken and cmpReferenceValue so an operator can identify a credential. protocol is the value recorded when the token was made: QR, SCEP, CMP or null for new ones, and whatever an earlier version accepted (EST, for example) for older ones, which stay listed and revocable though nothing redeems them.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/enrollment-tokens',
        summary: 'Generate a new enrollment token: for the public enrollment page (QR code and link) or for use as a SCEP challenge password.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Enrollment Tokens',
        requestBody: [
            { name: 'expiresInHours', type: 'number', required: false, description: 'Token lifetime in hours (default: 24)' },
            { name: 'maxUses', type: 'int', required: false, description: 'Maximum number of uses (default: 1)' },
            { name: 'subjectRestriction', type: 'string', required: false, description: 'Optional subject DN restriction pattern' },
            { name: 'sanRestriction', type: 'string', required: false, description: 'Optional SAN restriction pattern' },
            { name: 'protocol', type: 'string', required: false, description: 'The only protocol the token is accepted on: QR (the public enrollment page) or SCEP (the challenge password), matched without case and stored in that spelling. Omitted or empty, the token is accepted on both. Any other value is refused with 400.' },
            { name: 'requestProfileId', type: 'guid', required: false, description: 'Pre-selected request profile' },
            { name: 'certProfileId', type: 'guid', required: false, description: 'Pre-selected certificate profile' },
            { name: 'signingProfileId', type: 'guid', required: false, description: 'Pre-selected signing profile. With scope, it must issue from a CA inside that scope.' },
            { name: 'scope', type: 'string', required: false, description: 'Where the token is accepted: Instance (the CAs not in a space), Space (every CA of one space) or Ca (one CA). Omitted, the selected profiles decide, and with none the token is an instance token.' },
            { name: 'scopeId', type: 'guid', required: false, description: 'The space id for scope Space, the CA id for scope Ca; omitted for Instance.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for create-enrollment-secret. Required for this operation.' },
        ],
        responseDescription: 'Object with token (plaintext) and expiresIn (hours).',
        notes: 'The caller needs cert.revoke across the scope: on the CA, space-wide for a space, at instance scope for an instance token. A token is refused at any CA outside its scope. 404 when the scope or signing profile names nothing; 400 when the signing profile issues from outside the scope. 400 also for a protocol no enrollment path reads a token under, EST, ACME and CMP among them: EST authenticates with a client certificate or HTTP Basic, ACME with its account key, and a CMP credential is made with POST /api/v1/admin/enrollment-tokens/cmp-secret instead.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/enrollment-tokens/cmp-secret',
        summary: 'Provision a CMP PBMAC shared-secret credential bound to a specific senderKID (referenceValue). The plaintext secret is returned exactly once.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Enrollment Tokens',
        requestBody: [
            { name: 'referenceValue', type: 'string', required: true, description: 'The CMP senderKID / referenceValue the client will present' },
            { name: 'expiresInHours', type: 'number', required: false, description: 'Secret lifetime in hours (default: 720 / 30 days)' },
            { name: 'maxUses', type: 'int', required: false, description: 'Maximum number of uses (default: 0 = unlimited)' },
            { name: 'signingProfileId', type: 'guid', required: false, description: 'Signing profile used to resolve the target CA for space enforcement' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for create-enrollment-secret. Required for this operation.' },
        ],
        responseDescription: 'Object with id, cmpReferenceValue, sharedSecret (plaintext, shown once), expiresAt, maxUses, and a warning to record the secret.',
        notes: 'The plaintext secret is returned exactly once and never stored in the clear. Subsequent admin views show only the last 4 digits. Returns 409 if the referenceValue already exists.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/enrollment-tokens/{id}',
        summary: 'Revoke an enrollment token.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Enrollment Tokens',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Confirmation that the token was revoked.',
        notes: 'Enforces space isolation; non-system-admins can only revoke tokens belonging to their accessible spaces.',
    },
];
