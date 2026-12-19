import type { ApiEndpoint } from '../../types';

export const adminSigningProfiles: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/signing-profiles',
        summary: 'List the signing profiles the caller may see, including allowed cert profile IDs and inheritance configuration. Optionally narrowed to a CA or a space, as the console\'s scope switcher does. Non-system-admin callers see only profiles they have capability grants for.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin Signing Profiles',
        queryParams: [
            { name: 'caId', type: 'guid', required: false, description: 'Optional CA view: the profiles this CA issues under, and the ones with no issuer yet.' },
            { name: 'spaceId', type: 'guid', required: false, description: 'Optional space view: the profiles issued under by a CA of this space, and the ones with no issuer yet. A profile of an instance CA, of a CA of another space or of a CA that no longer exists is left out.' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of signing profiles with algorithm constraints, name constraints, policy OIDs, and inheritance config, each with the CA it issues from: caId, caName, caSpaceId and caIsDefault. From 0.4.7, inUse on each row says whether anything uses the profile now (what GET .../usage lists, history aside, a protocol switched off included), worked out for the whole list at once.',
        notes: 'The caId query parameter is the CA\'s id, not its certificate\'s; a profile is placed by the CA its issuerId names (a CA certificate id). On each row, caId, caName and caSpaceId name the live CA whose certificate issuerId is (caSpaceId is null for an instance CA); all three are null when the profile has no issuer or its issuer is no live CA\'s certificate. caIsDefault (new in 0.4.7, read-only) is true when that CA is the default CA for new certificates and enabled, and false otherwise. caId and spaceId only narrow the list: they are applied after the caller\'s own limits, so naming a CA or a space the caller cannot see shows none of its profiles. With both, a profile must be in both views. The query key that spaceId replaced in 0.4.0 is refused with 400.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/signing-profiles/{id}',
        summary: 'Get a single signing profile by ID, including allowed cert profile IDs and inheritance configuration.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin Signing Profiles',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Signing profile details with full configuration, with the CA it issues from (caId, caName, caSpaceId; null when it has no issuer or its CA is gone) and caIsDefault, true when that CA is the default CA and enabled.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/signing-profiles',
        summary: 'Create a new signing profile with optional allowed cert profile links and inheritance configuration.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Signing Profiles',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for create-signing-profile. Required for this operation.' },
        ],
        responseDescription: 'Created signing profile.',
        notes: 'Each allowed cert profile must be visible to the caller and usable by the issuing CA: an instance-wide profile (no space, no CA), a profile of the CA’s space bound to no CA, or one bound to this CA. An unbound signing profile takes instance-wide profiles only. Anything else is refused with 400 (code MCA-CFG-019 when out of scope). allowedAlgorithms, a JSON array in a string, lists the key algorithms the CA may sign for, a subject key and the key of an intermediate CA alike; an empty array restricts nothing, and a key it does not name is refused with 400, code MCA-PRF-000. From 0.4.7 it takes a Composite ML-DSA algorithm by its product name, the RFC name without id- (e.g. MLDSA65-ECDSA-P384-SHA512). The signing profile made with a CA from 0.4.7 lists six composites (those named under create-intermediate); one made earlier lists none and is not rewritten, so add the name before that CA signs for a composite key. From 0.4.7, for a CA in a scope in PQC Only mode, a classical entry in allowedAlgorithms, or an empty list, is refused with 400 and code MCA-POL-006.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/signing-profiles/{id}',
        summary: 'Update an existing signing profile and replace its allowed cert profile links and inheritance configuration. Requires step-up MFA.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Signing Profiles',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup' },
        ],
        responseDescription: 'No content (204) on success.',
        notes: 'Triggers a security alert when a signing profile is updated. Each allowed cert profile must be visible to the caller and usable by the issuing CA: an instance-wide profile (no space, no CA), a profile of the CA’s space bound to no CA, or one bound to this CA. An unbound signing profile takes instance-wide profiles only. Anything else is refused with 400 (code MCA-CFG-019 when out of scope). A link already on the profile need not be visible to the caller. From 0.4.7, for a CA in a scope in PQC Only mode, an update that adds a classical entry to allowedAlgorithms, or moves a profile with classical entries to such a CA, is refused with 400 and code MCA-POL-006; classical entries it already has are kept and not used.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/signing-profiles/{id}',
        summary: 'Delete a signing profile and its associated cert profile links. Requires step-up MFA.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Signing Profiles',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup' },
        ],
        responseDescription: 'No content (204) on success.',
        notes: 'Triggers a security alert when a signing profile is deleted. From 0.4.7 a profile anything still uses is refused with 409 and code MCA-RES-020, naming up to five of the users the caller may see, then how many more, and counting users in spaces the caller cannot see without naming them. A CA\'s only signing profile, and a profile with history (past requests or issued certificates), are kept too. The check and the delete hold a row lock on the profile, so nothing that refers to it by foreign key is added in between. GET .../usage gives the same list.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/signing-profiles/{id}/usage',
        summary: 'What uses a signing profile: the CA it is the only signing profile of, protocols, templates, child profiles, tokens, bulk reissue runs, requests and certificates.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin Signing Profiles',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'ProfileUsageModel: users (each with kind, id, name, detail and off, true for a protocol switched off for its CA or instance-wide, or the default of one switched off instance-wide, which still keeps the profile from deletion; an OCSP configuration is no user, as OCSP issues nothing under a profile; kind is CaCertificate, IssuingCa, Protocol, ProtocolDefault, Template, SshTemplate, RequestProfile, SigningProfile, ChildCertProfile, ChildSigningProfile, ChildRequestProfile or SshRequestProfile), hiddenUsers (users in spaces the caller cannot see, counted and never named), openRequests, enrollmentTokens, bulkReissueRuns, pastRequests, issuedCertificates, systemPurpose, and deleteBlockedReason (why it cannot be deleted, or null).',
        notes: 'The same answer a delete is refused with: the console shows it as the profile\'s Used by list and beside its disabled Delete.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/signing-profiles/{id}/allowed-cert-profiles',
        summary: 'Replace the set of allowed cert profile IDs for the specified signing profile. Requires step-up MFA.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Signing Profiles',
        requestBody: [
            { name: '(body)', type: 'guid[]', required: true, description: 'Array of certificate profile GUIDs to allow for this signing profile' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup' },
        ],
        responseDescription: 'No content (204) on success.',
        notes: 'A signing profile outside the caller’s space fence is not found (404). Each allowed cert profile must be visible to the caller and usable by the issuing CA: an instance-wide profile (no space, no CA), a profile of the CA’s space bound to no CA, or one bound to this CA. An unbound signing profile takes instance-wide profiles only. Anything else is refused with 400 (code MCA-CFG-019 when out of scope). A link already on the profile need not be visible to the caller.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/signing-profiles/{id}/allowed-cert-profiles',
        summary: 'Get the list of allowed cert profile IDs for the specified signing profile.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin Signing Profiles',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Array of allowed certificate profile GUIDs.',
    },
];
