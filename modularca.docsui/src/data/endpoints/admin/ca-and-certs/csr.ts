import type { ApiEndpoint } from '../../types';

export const adminCsr: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/requests',
        summary: 'List all pending certificate signing requests, filtered by accessible CAs for non-system-admins.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        queryParams: [
            { name: 'caId', type: 'Guid', required: false, description: 'Only requests routed to this CA (the console\'s scope)' },
            { name: 'spaceId', type: 'Guid', required: false, description: 'Only requests routed to CAs of this space' },
        ],
        responseDescription: 'Array of every request in scope, newest first, unpaged: subject, SANs, status, submission date, requester, CA, request and certificate profile names, and approvals. An issued request carries issuedCertificateId and, from 0.4.7, issuedCertificateSerial and issuedCertificateStatus: what the certificate is now, "active", "revoked" or "expired" (expired and not revoked); both are null when no certificate was issued. The list has no search parameter; the console searches the rows it receives.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests',
        summary: 'Generate a new certificate signing request from the provided parameters.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Object with csrId (GUID) and csr (PEM-encoded CSR string).',
        notes: 'From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/parse-csr',
        summary: 'Parse a PEM-encoded CSR and return structured data including subject DN, SANs, key info, extensions, and signature validation. Read-only, does not store anything.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'pem', type: 'string', required: true, description: 'PEM-encoded CSR string to parse' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Parsed CSR details including subject DN components, SANs, key algorithm, requested extensions, and signature validation status.',
        notes: 'From 0.4.7 a request over a Composite ML-DSA key (RFC 10073) is read: keyAlgorithm and signatureAlgorithm are both the composite\'s name (e.g. MLDSA65-ECDSA-P384-SHA512), keySize is empty, and the request counts as valid only when both halves of its signature verify.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/validate-against-profile',
        summary: 'Validate parsed CSR subject and SAN fields against a request profile SubjectDnRules and SanRules. Returns per-field validation results without storing anything.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'requestProfileId', type: 'guid', required: true, description: 'Request profile ID to validate against' },
            { name: 'subject', type: 'object', required: true, description: 'Dictionary of subject DN field name to value (e.g., { "CN": "example.com", "O": "Acme" })' },
            { name: 'sans', type: 'array', required: true, description: 'Array of SAN entries, each with type (e.g., DNS, IP, Email) and value' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Object with valid (bool), fieldResults (array of per-field status/message), and sanResults (array of per-SAN status/message).',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/upload',
        summary: 'Upload an externally-generated PEM-encoded CSR for processing, with optional subject and SAN overrides.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'pem', type: 'string', required: true, description: 'PEM-encoded CSR' },
            { name: 'certificateProfileId', type: 'guid', required: true, description: 'Certificate profile to apply' },
            { name: 'signingProfileId', type: 'guid', required: true, description: 'Signing profile to use' },
            { name: 'subjectOverrides', type: 'object', required: false, description: 'Optional subject DN overrides that replace the CSR original values during issuance' },
            { name: 'sanOverrides', type: 'array', required: false, description: 'Optional SAN overrides that replace the CSR original values during issuance' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Success confirmation.',
        notes: 'The CSR must be signed by the key it asks to have certified. One that cannot be read (not a PKCS#10, or a public key that does not decode) is refused with 400 and code MCA-REQ-005; one whose signature does not verify with 400 and code MCA-REQ-001; one over an ML-KEM key, which cannot sign, with 400 and code MCA-REQ-006 (an ML-KEM certificate is requested with a key the CA generates, from POST /api/v1/admin/certificates/issue-with-key). Nothing is stored for any of them. From 0.4.7 the key may be a Composite ML-DSA key: both halves of the signature must verify, and the request is stored with the composite\'s name as its key algorithm and its signature algorithm. The signing profile and the certificate profile must list that name (400, code MCA-PRF-000, otherwise), and the smallest RSA size the certificate profile names applies to the RSA half of a composite. From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/{id}/approve',
        summary: 'Record an approval for a pending CSR. When the required approval count is met, the CSR transitions to Approved.',
        auth: 'Authorize (cert.approve on the request\'s CA; a system administrator for a request that names no CA)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'comment', type: 'string', required: false, description: 'Optional comment explaining the approval decision' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for approve-request, issued for the request id. Required for this operation.' },
        ],
        responseDescription: 'Approval status including message, status (Approved or PartiallyApproved), approvalCount, requiredCount, and selfApproved.',
        notes: 'Prevents self-approval of own requests unless the caller is a system-super and AllowSystemSuperSelfApproval is on; such a self-approval completes the request whatever its count, and is audited as SelfApproved. Prevents duplicate approvals. Enforces profile.use capability and space isolation. From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page. From 0.4.7 a request the system wrote for one of its own certificates (flagged as infrastructure; the console never lists one) is refused with 409 and code MCA-RES-017, whatever its profile: the path that wrote it issues it.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/requests/{id}/approvals',
        summary: 'Returns all approval records for a given certificate signing request.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of approval records with id, approverId, approverUsername, decision, comment, and timestamp.',
        notes: 'Enforces space isolation via the CSR signing profile.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/requests/{id}/approval-outlook',
        summary: 'How the request’s approval stands, and whether the people who can approve it are enough to complete it.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin CSR',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'requiredCount, approvalCount, othersWhoCanApprove (active accounts other than the requester with cert.approve on the CA and profile.use on its profiles, that have not approved yet; cert.revoke before 0.4.7), requesterMaySelfApprove, canComplete, and selfApproved.',
        notes: 'Enforces space isolation via the CSR signing profile.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/requests/approval-outlook',
        summary: 'How a request the caller is about to make would be approved, so a request nobody could approve is known before it is made.',
        auth: 'Authorize, plus cert.revoke on the signing profile’s CA',
        category: 'Admin CSR',
        queryParams: [
            { name: 'requestProfileId', type: 'guid', required: true, description: 'The request profile the request would be made under' },
            { name: 'signingProfileId', type: 'guid', required: true, description: 'The signing profile it would name' },
            { name: 'certProfileId', type: 'guid', required: false, description: 'The certificate profile it would name' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'requiresApproval, requiredCount, othersWhoCanApprove, requesterMaySelfApprove (the caller), and canComplete.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/{id}/reject',
        summary: 'Reject a pending certificate signing request with a reason.',
        auth: 'Authorize (cert.approve on the request\'s CA; a system administrator for a request that names no CA)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'reason', type: 'string', required: false, description: 'Reason for the rejection (defaults to Unspecified)' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for reject-request, issued for the request id. Required for this operation.' },
        ],
        responseDescription: 'Object with message, id, and reason.',
        notes: 'Only Pending requests can be rejected. Enforces space isolation.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/{id}/cancel',
        summary: 'Cancel an approved (but not yet issued) or pending certificate signing request.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'reason', type: 'string', required: true, description: 'Reason for cancellation' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Object with message, id, and reason.',
        notes: 'Only Pending or Approved requests that have not yet been issued can be cancelled. Enforces space isolation.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/{id}/pkcs12',
        summary: 'Download an issued request\'s certificate, its chain, and the private key the CA held for it as one PKCS#12 file. The held key is deleted in the same step. Requires step-up MFA.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'password', type: 'string', required: true, description: 'Password the PKCS#12 file is protected with, 8 to 256 characters' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for export-cert, issued for the request id' },
        ],
        responseDescription: 'The PKCS#12 file (application/x-pkcs12).',
        notes: 'For a request whose key pair the server generated. The key can be downloaded once. The caller also needs manage access to the issued certificate. Returns 404 if the request does not exist, its CA belongs to a space the caller cannot access, or the caller may not manage the certificate; 400 for a password the server refuses; 409 { error, outcome } when the certificate is not issued yet, the key was already delivered, or no key was ever held. Refused with 503 in DR mode. From 0.4.7 the form of the file follows the key. An ML-DSA, SLH-DSA, ML-KEM or Composite ML-DSA key is written with PBES2 (PBKDF2 with HMAC-SHA-256, AES-256-CBC) for the key and the certificates and an HMAC-SHA-256 MAC, each with 200,000 iterations. Any other key is written as before, for readers that take nothing newer: 3DES for the key, 40-bit RC2 for the certificates and a SHA-1 MAC. From 0.4.7 the key can instead be taken encrypted to an ML-KEM certificate of the caller\'s own, from POST /api/v1/admin/requests/{id}/key-cms; the two are one delivery.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/requests/{id}/key-cms',
        summary: 'Take the private key the CA held for an issued request, encrypted to an ML-KEM certificate the calling account holds, as CMS. The held key is deleted in the same step. Requires step-up MFA.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CSR',
        requestBody: [
            { name: 'recipientSerial', type: 'string', required: true, description: 'Serial of the caller\'s own ML-KEM-768 or ML-KEM-1024 certificate; GET /api/v1/admin/requests/kem-recipients lists them' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for export-cert, issued for the request id' },
        ],
        responseDescription: 'The CMS message (application/cms), DER, named {common name}-key.p7m.',
        notes: 'Gated as POST /api/v1/admin/requests/{id}/pkcs12 is (404 for an unknown request, a CA outside the caller\'s spaces or a certificate the caller may not manage; 409 when not issued, already delivered or no key held; 503 in DR mode), and the same one delivery with the same audit record, naming the delivery form and the recipient serial. The recipient is always a certificate of the calling account\'s own: issued here to the caller\'s request for an ML-KEM-768 or ML-KEM-1024 key the caller made and proved by challenge, unrevoked, within validity, with keyEncipherment. Otherwise 400 { error, outcome: "RecipientRefused" } with the reason, and the key stays held. The message is described under POST /api/v1/user/requests/{id}/key-cms.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/requests/kem-recipients',
        summary: 'List the calling account\'s own certificates a held key may be encrypted to.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin CSR',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of { serialNumber, subject, algorithm, notAfter }, latest expiry first.',
        notes: 'The caller\'s own rows only, as GET /api/v1/user/requests/kem-recipients.',
    },
];
