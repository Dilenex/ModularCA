import type { ApiEndpoint } from '../types';

export const userCertificates: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/user/certificates',
        summary: 'List the non-CA certificates the user has view access to. With ?mine=true, only the caller\'s own: those issued from a request the caller made, and those an access entry names the caller on.',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of certificate info models with subject, serial, validity, and status.',
    },
    {
        method: 'GET',
        path: '/api/v1/user/certificates/{serial}',
        summary: 'Get detailed certificate information by serial number.',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Full certificate info including subject, issuer, validity, SANs, key usage, and thumbprints.',
    },
    {
        method: 'GET',
        path: '/api/v1/user/certificates/{serial}/file',
        summary: 'Download a certificate file in PEM or DER format based on Accept header.',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'Accept', type: 'string', required: false, description: 'Content type preference (e.g., application/x-pem-file or application/pkix-cert)' },
        ],
        responseDescription: 'Certificate file download (PEM or DER based on Accept header).',
    },
    {
        method: 'POST',
        path: '/api/v1/user/certificates/{serial}/export',
        summary: 'Export a certificate as PKCS#12 (PFX) with the private key. Requires Manage-level access and step-up MFA.',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        requestBody: [
            { name: 'password', type: 'string', required: true, description: 'Password to protect the exported PFX file' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup. Required for this operation.' },
        ],
        responseDescription: 'PKCS#12 file download.',
        notes: 'From 0.4.7 the form of the file follows the key. An ML-DSA, SLH-DSA or Composite ML-DSA key is written with PBES2 (PBKDF2 with HMAC-SHA-256, AES-256-CBC) for the key and the certificates and an HMAC-SHA-256 MAC, each with 200,000 iterations. Any other key is written as before, for readers that take nothing newer: 3DES for the key, 40-bit RC2 for the certificates and a SHA-1 MAC.',
    },
    {
        method: 'GET',
        path: '/api/v1/user/certificates/{serial}/chain',
        summary: 'Download the PEM trust chain for a certificate (leaf + intermediates; the root is left out unless it is the direct issuer).',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'PEM bundle file download containing the certificate and its issuer chain.',
    },
    {
        method: 'POST',
        path: '/api/v1/user/certificates/{serial}/renew',
        summary: 'Submit a renewal request for an existing certificate, pre-filled with the same subject and profiles.',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Renewal request ID and confirmation message.',
        notes: 'From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'POST',
        path: '/api/v1/user/certificates/{serial}/revoke',
        summary: 'Revoke one of the caller\'s own end-entity certificates. The revocation is permanent. Requires step-up MFA.',
        auth: 'Authorize (CaUser)',
        category: 'User Certificates',
        requestBody: [
            { name: 'reason', type: 'string', required: false, description: 'Unspecified (the default), KeyCompromise, AffiliationChanged, Superseded, CessationOfOperation, or PrivilegeWithdrawn. Any other reason is refused with 400.' },
            { name: 'invalidityDate', type: 'datetime', required: false, description: 'When the key is believed to have been compromised (RFC 5280 invalidity date). May be earlier than the revocation.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for revoke-self-cert, issued for the serial as written in the path. Required for this operation.' },
        ],
        responseDescription: '{ serialNumber, status, reason, previousReason, revocationDate, crlNumber }.',
        notes: 'The caller needs manage access to the certificate. A certificate an administrator has put on hold can be revoked permanently here; the response then carries previousReason CertificateHold. Returns 403 { error, requiresStepUp: true } without a valid step-up token; 404 if the certificate does not exist, is a CA certificate, or is not the caller\'s to manage; 409 with code when it is already revoked permanently. Refused with 503 in DR mode. From 0.4.7 the revocation takes effect only once the signer journal has recorded it; when it cannot, nothing is changed, the attempt is audited as unsuccessful, and the answer is 503 (code MCA-SGN-001) with Retry-After: 30.',
    },
];
