import type { ApiEndpoint } from '../types';

export const mtls: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/auth/mtls/auth-info',
        summary: 'Returns the current mTLS authentication configuration (auth subdomain, auth port).',
        auth: 'Anonymous',
        category: 'mTLS Authentication',
        responseDescription: 'Whether mTLS is enabled, subdomain URL, and auth port URL.',
    },
    {
        method: 'GET',
        path: '/api/v1/auth/mtls/allowed-cas',
        summary: 'List CAs the user is allowed to obtain mTLS certificates from, based on group memberships.',
        auth: 'Authorize',
        category: 'mTLS Authentication',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of allowed CAs with ID, name, and label.',
    },
    {
        method: 'POST',
        path: '/api/v1/auth/mtls/enroll',
        summary: 'Enroll a new mTLS client certificate. Returns PKCS#12 with the cert and private key.',
        auth: 'Authorize',
        category: 'mTLS Authentication',
        requestBody: [
            { name: 'caId', type: 'guid', required: true, description: 'The CA to use for signing the mTLS client certificate' },
            { name: 'deviceName', type: 'string', required: false, description: 'Optional friendly name for the credential' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'PKCS#12 file download. Password returned in X-Pkcs12-Password response header.',
        notes: 'Always requires step-up with an authenticator app or security key (X-MFA-Token for mtls-enroll). An account with neither is refused with 403 and told to set one up first. The client key is RSA 2048, whatever key the CA has. Choose a CA whose chain is classical: where the server runs on Windows, a TLS handshake that presents a certificate signed by an ML-DSA or Composite ML-DSA CA fails inside the operating system\'s TLS stack, so the sign-in never reaches the server\'s own check (measured on Windows 11, Schannel, .NET 10; Linux is unmeasured).',
    },
    {
        method: 'GET',
        path: '/api/v1/auth/mtls/credentials',
        summary: 'List all mTLS credentials for the authenticated user.',
        auth: 'Authorize',
        category: 'mTLS Authentication',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of credentials with device name, serial, issuance/expiration dates, revocation status, and signing CA.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/auth/mtls/credentials/{id}',
        summary: 'Revoke an mTLS credential. Requires step-up MFA.',
        auth: 'Authorize',
        category: 'mTLS Authentication',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup. Required for this operation.' },
        ],
        responseDescription: 'Confirmation that the mTLS credential was revoked.',
        notes: 'Also revokes the underlying certificate and signs the account out of every session, this one included, since a session does not record which credential opened it. Blocked if this is the user\'s only remaining MFA method.',
    },
    {
        method: 'POST',
        path: '/api/v1/auth/mtls/verify',
        summary: 'Finish a password sign-in with a client certificate. Reads client cert from TLS connection and issues JWT.',
        auth: 'Anonymous',
        category: 'mTLS Authentication',
        requestBody: [
            { name: 'mfaToken', type: 'string', required: true, description: 'Temporary MFA token from the login endpoint' },
        ],
        headers: [
            { name: 'DPoP', type: 'string', required: false, description: 'DPoP proof for POST to this URL. Binds the session\'s refresh token to the proving key.' },
        ],
        responseDescription: 'JWT token pair on successful mTLS verification, with mfaSetupRequired when the session is confined to enrolling an authenticator app or security key.',
        notes: 'Client certificate must be presented at the TLS layer. A certificate that is revoked or on hold is refused with 401 and audited. The certificate is refused with 403 for a member of a group WebAuthn.EnforceForGroups names (by group name or template) and for a system-group member who has an authenticator app or security key; a system-group member with neither gets a session confined to enrolling one. A certificate that fails chain validation counts as a failed sign-in and can lock the account.',
    },
    {
        method: 'GET',
        path: '/api/v1/auth/mtls/verify-redirect',
        summary: 'Browser-navigation mTLS verification. Triggers TLS renegotiation and redirects with auth code.',
        auth: 'Anonymous',
        category: 'mTLS Authentication',
        responseDescription: 'Redirect to the admin UI with a one-time authorization code in the URL.',
        notes: 'Designed for browser navigation to trigger the certificate picker dialog. The MFA token is read only from the MfaMtlsHandoff cookie that POST /api/v1/auth/mtls/prepare-redirect sets; there is no query-string form. The code is bound to the MtlsFlowBinding cookie set there; without it the browser is sent to /login?error=browser_mismatch. A revoked or held certificate redirects to /login?error=cert_revoked; one the rule does not allow after a password (as for POST /verify) to /login?error=certificate_not_accepted. Rate limited per IP (25 requests per 5 minutes).',
    },
    {
        method: 'GET',
        path: '/api/v1/auth/mtls/login-redirect',
        summary: 'Browser-navigation certificate-first sign-in. Never issues a session; hands back an MFA challenge for the authenticator app or security key.',
        auth: 'Anonymous',
        category: 'mTLS Authentication',
        responseDescription: 'Redirect to /mfa-callback with a one-time code that exchanges for an MFA challenge, or to /login?error=certificate_needs_second_factor when the account has no authenticator app or security key.',
        notes: 'Client certificate must be presented at the TLS layer. Sets the MtlsFlowBinding cookie (HttpOnly, Secure, SameSite=Strict) the code is bound to. A revoked or held certificate redirects to /login?error=cert_revoked. A certificate that fails chain validation counts as a failed sign-in and can lock the account. Rate limited per IP (10 requests per 5 minutes).',
    },
    {
        method: 'POST',
        path: '/api/v1/auth/mtls/exchange',
        summary: 'Exchange a one-time authorization code (from verify-redirect or login-redirect) for JWT tokens or an MFA challenge.',
        auth: 'Anonymous',
        category: 'mTLS Authentication',
        requestBody: [
            { name: 'code', type: 'string', required: true, description: 'The one-time authorization code received from the mTLS redirect' },
        ],
        headers: [
            { name: 'DPoP', type: 'string', required: false, description: 'DPoP proof for POST to this URL. Binds the session\'s refresh token to the proving key; the redirect itself cannot carry one.' },
        ],
        responseDescription: 'JWT access token, expiration, refresh token and mfaSetupRequired (from verify-redirect), or requiresMfa, mfaToken and availableMethods (from login-redirect).',
        notes: 'Code is single-use, also across concurrent requests, and expires after 30 seconds. It must come with the MtlsFlowBinding cookie of the browser that started the flow; otherwise 401, and the code is spent. Where the main and certificate host names share no parent domain the cookie cannot reach both, and certificate-first redirect sign-in fails. Send a DPoP proof here: the redirect sign-in is a browser navigation, so this is where the session is bound to the client\'s key. Rate limited per IP (20 requests per 5 minutes).',
    },
    {
        method: 'POST',
        path: '/api/v1/auth/mtls/prepare-redirect',
        summary: 'Hand the MFA token of a sign-in to the browser as a short-lived cookie, before the browser navigates to verify-redirect.',
        auth: 'Anonymous',
        category: 'mTLS Authentication',
        requestBody: [
            { name: 'mfaToken', type: 'string', required: true, description: 'Temporary MFA token from the login endpoint' },
        ],
        responseDescription: '{ ok: true }, with the MfaMtlsHandoff cookie set: HttpOnly, Secure, SameSite=None, valid for 60 seconds, scoped to the domain the main and mTLS host names share.',
        notes: 'The token is checked but not used up; GET /api/v1/auth/mtls/verify-redirect reads it from the cookie and consumes it. Returns 400 without an mfaToken and 401 for a token that is invalid or expired, or one that came from a certificate sign-in: a client certificate cannot be the second factor of a sign-in that began with one. Rate limited per IP (20 requests per 5 minutes).',
    },
];
