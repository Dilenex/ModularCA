import type { ApiEndpoint } from '../../types';

export const adminIssuance: ApiEndpoint[] = [
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/issue',
        summary: 'Issue a certificate from a CSR (PEM). Server-side key generation not included.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Issued certificate details.',
        notes: 'From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page. From 0.4.7 a request the system wrote for one of its own certificates (flagged as infrastructure; the console never lists one) is refused with 409 and code MCA-RES-017, whatever its profile: the path that wrote it issues it.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/issue-with-key',
        summary: 'Make a certificate request with a key pair the server generates. No certificate is issued by this call; the private key is held with the request until the certificate is issued and downloaded.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ requestId, keyHeld (true), certificateIssued (false), csr, message }. csr is the PKCS#10 request the server built, in PEM, and null for an ML-KEM key. The private key is not in the response.',
        notes: 'The body is the one POST /api/v1/user/requests/request-with-key takes. The request is approved and issued from Certificate Requests; POST /api/v1/admin/requests/{id}/pkcs12 then delivers the certificate and the key together, once. keyAlgorithm and keySize name a key GET /api/v1/admin/certificates/key-options lists for the two profiles. From 0.4.7 keyAlgorithm may be a Composite ML-DSA algorithm by its name (e.g. MLDSA65-ECDSA-P384-SHA512) that the two profiles allow: the server generates both halves as one key and signs the request with both. A composite has no size and the value of keySize is ignored for it, but keySize may not be empty; the console sends the algorithm\'s own name there, as it does for every algorithm with no size. From 0.4.7 keyAlgorithm may also be ML-KEM-512, ML-KEM-768 or ML-KEM-1024 (FIPS 203), for an encryption certificate. An ML-KEM key cannot sign, so no CSR is made: the request holds the public key, and csr is null. The certificate profile must list the set by name (an empty list does not allow it), its key usages must include keyEncipherment and its extended key usages must not include one that signs (serverAuth, clientAuth, codeSigning, timeStamping, OCSPSigning, smartcardLogon and the like); otherwise the request is refused with the reason and what to change (MCA-PRF-000 or MCA-CFG-024). The certificate carries keyEncipherment as its only key usage. The PKCS#12 holds the key in the seed form of RFC 9935, under PBES2 with AES-256 and an HMAC-SHA-256 MAC. From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/{certId}/reissue',
        summary: 'Reissue a certificate by its certificate entity ID.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Reissued certificate details.',
        notes: 'newSans: absent or null keeps the current SANs; an empty array removes them all. Removing every SAN is refused with 400 (MCA-REQ-004) for a TLS server certificate (serverAuth EKU) or a certificate with an empty subject, before the predecessor is revoked. From 0.4.7 a certificate a CA names as its OCSP responder, TSA or CMP signer is refused with 409 (MCA-RES-017) before anything is issued or revoked: reissuing it here would leave the CA pointing at a revoked certificate. Reissue it with POST /api/v1/admin/authorities/{caId}/reissue-infrastructure instead. From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/serial/{serial}/reissue',
        summary: 'Reissue a certificate by its serial number.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Reissued certificate details.',
        notes: 'newSans: absent or null keeps the current SANs; an empty array removes them all. Removing every SAN is refused with 400 (MCA-REQ-004) for a TLS server certificate (serverAuth EKU) or a certificate with an empty subject, before the predecessor is revoked. From 0.4.7 a certificate a CA names as its OCSP responder, TSA or CMP signer is refused with 409 (MCA-RES-017) before anything is issued or revoked: reissuing it here would leave the CA pointing at a revoked certificate. Reissue it with POST /api/v1/admin/authorities/{caId}/reissue-infrastructure instead. From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/certificates/csr/{csrId}/reissue',
        summary: 'Reissue a certificate from an existing CSR request.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Reissued certificate details.',
        notes: 'newSans: absent or null keeps the current SANs; an empty array removes them all. Removing every SAN is refused with 400 (MCA-REQ-004) for a TLS server certificate (serverAuth EKU) or a certificate with an empty subject, before the predecessor is revoked. From 0.4.7 a certificate a CA names as its OCSP responder, TSA or CMP signer is refused with 409 (MCA-RES-017) before anything is issued or revoked: reissuing it here would leave the CA pointing at a revoked certificate. Reissue it with POST /api/v1/admin/authorities/{caId}/reissue-infrastructure instead. From 0.4.7 a request under a certificate profile the system keeps for its own certificates (a CA\'s OCSP responder, TSA or CMP signer profile, found by name or by its usage) is refused with 400 and code MCA-CFG-025: a certificate request cannot name a service certificate profile. A CA\'s service certificates are issued on its page.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/certificates/validity-ceiling',
        summary: 'Pre-flight for an issuance form: the longest validity a certificate may have under a signing profile and certificate profile, and which limit sets it.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        queryParams: [
            { name: 'signingProfileId', type: 'guid', required: true, description: 'The signing profile, which decides the issuing CA and its space' },
            { name: 'certProfileId', type: 'guid', required: true, description: 'The certificate profile whose maximum validity is the starting point' },
            { name: 'notBefore', type: 'datetime', required: false, description: 'Proposed start of validity. Defaults to the start issuance would use.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ resolution, signingProfileName, certProfileName, certProfileValidityPeriodMax, certProfileValidityPeriodDefault, issuingCaName, issuingCaNotAfter, spaceName, spaceMaxValidityDays, spaceBehavior, spaceCeilingApplies }. resolution is the effective ceiling and the layer that set it. certProfileValidityPeriodMax is the profile\'s ISO 8601 maximum as written, null when unset (issuance then applies P1Y). certProfileValidityPeriodDefault is its effective default validity, what a request that names no expiry is issued for; null when it has none, and the maximum then applies. spaceMaxValidityDays 0 means unlimited. spaceBehavior says whether a request over the space ceiling is shortened or refused.',
        notes: 'Read-only. The caller also needs profile.use on both profiles (403 otherwise). Returns 404 if either profile does not exist or the signing profile\'s CA belongs to a space the caller cannot access.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/certificates/key-options',
        summary: 'Pre-flight for an issuance form: the keys the CA may generate for a request under a signing profile and certificate profile, and the ones the pair refuses, with the reason for each.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Issuance',
        queryParams: [
            { name: 'signingProfileId', type: 'guid', required: true, description: 'The signing profile the request would name' },
            { name: 'certProfileId', type: 'guid', required: true, description: 'The certificate profile the request would name' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ signingProfileName, certProfileName, options, refused, constraints }. options lists the accepted keys as { algorithm, keySize, signatureAlgorithm }; refused lists { algorithm, keySize, reason }. constraints, when resolved, gives issuingCaName, nameConstraintsPermitted, nameConstraintsExcluded, keyUsages, extendedKeyUsages (value, name), validityPeriodMin, validityPeriodMax, validityPeriodDefault (null for the maximum), and allowWildcard.',
        notes: 'Read-only. The caller also needs profile.use on both profiles (403 otherwise). Returns 404 if either profile does not exist or the signing profile\'s CA belongs to a space the caller cannot access. A requester reads the same answer from GET /api/v1/user/requests/key-options. From 0.4.7 the answer covers a Composite ML-DSA algorithm exactly when the certificate profile\'s key algorithms name it: it is then under options, with keySize null and its own name as signatureAlgorithm, or under refused with the reason (the signing profile does not list it, the certificate profile\'s signature algorithms do not list it, or its RSA half is under the smallest RSA size the certificate profile names). A certificate profile that lists no key algorithms offers no composite. The seeded end-entity profiles list none, so none is offered until an administrator adds one. The same holds from 0.4.7 for ML-KEM-512, ML-KEM-768 and ML-KEM-1024: listed under options only where the certificate profile names the set, with keySize null and an empty signatureAlgorithm (the key does not sign), and under refused, with what to change, where the profiles do not allow it or the certificate profile\'s usages do not fit a key that only enciphers. preferred, the key a form selects first, is never an ML-KEM key; it is null when the pair accepts only ML-KEM keys. From 0.4.7, when the signing profile\'s CA is in a scope in PQC Only mode, pqcOnly is true, every RSA, ECDSA and EdDSA key is among the refused ones with the reason that the scope is PQC Only, and defaultKeyFamily is PostQuantum.',
    },
];
