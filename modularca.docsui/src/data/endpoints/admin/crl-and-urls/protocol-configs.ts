import type { ApiEndpoint } from '../../types';

export const adminProtocolConfigs: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/protocol-configs/system-protocols',
        summary: 'List the protocols switched on instance-wide by their feature flags.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'JSON { enabledProtocols }: the upper-case names, out of EST, SCEP, CMP, ACME, OCSP and MSAE, of the protocols whose system feature flag is on.',
        notes: 'The protocol configuration page reads this to leave out a protocol the instance does not serve. It replaces the enabledProtocols list GET /api/v1/public/info carried before 0.4.6.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/protocol-configs/{caId}',
        summary: 'Get protocol configurations for a specific CA.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Protocol configurations with signing/cert profile assignments. Protocols disabled system-wide by their feature flag are omitted (the stored row is kept). Each row carries an advisories array: a reason code and sentence for each reason the protocol cannot serve a request on this CA, the same ones its endpoint refuses on (SCEP on a non-RSA authority, a missing signing or certificate profile, a signing profile of another certificate, EST or MSAE with no authentication method, a disabled CA, a CA certificate revoked or outside its validity, an OCSP responder that cannot sign). certProfileInfrastructure is true when the certificate profile is kept for the system\'s own certificates. requestProfileId and requestProfileName name the request profile that holds the protocol\'s requests to name rules and approval, null for none. certProfileNotAllowed, for ACME, EST, SCEP and CMP, is the MCA-CFG-022 sentence when that request profile does not allow the row\'s certificate profile (advice: the protocol still issues under it), naming only the allowed profiles this CA can use, or (none this CA can use); null otherwise. clientAddress is the absolute address clients are pointed at: the public HTTPS name with /acme/{label}/directory, /.well-known/est/{label} (on the EST host name when EST requires a client certificate and one is set), /scep/{label}, /cmp/{label} or /msae/{label}/cep, and for OCSP the CA\'s public base URL with /ocsp; null when there is none to give, such as OCSP on a CA with no public base URL.',
        notes: 'Since 0.4.6 the advisories cover every reason above, not only the CA\'s key, and the protocol table shows a protocol with any as unable to run. From 0.4.7 the rows carry requestProfileId, requestProfileName and clientAddress. With no request profile, ACME issues any name a client proves it controls, EST the names that match the identity the client authenticated with, and SCEP and CMP any names; none waits for approval. MSAE uses it only for a request that names no template. certProfileNotAllowed is new in 0.4.7.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/protocol-configs/{caId}/{protocol}',
        summary: 'Update a protocol configuration for a CA.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'Updated protocol configuration, with requestProfileId. Enabling SCEP on a CA whose key is not RSA is refused with 400: SCEP encrypts the request to the CA certificate using RSA key transport. That holds for an ML-DSA, SLH-DSA or Composite ML-DSA CA too, a composite with an RSA half included: SCEP has no post-quantum path.',
        notes: 'Every field left out keeps its stored value; enabled left out leaves the protocol on or off as it is (off when the CA has no configuration for it yet), and an explicit false turns it off. Since 0.4.6 isPublicVisible is no longer read: the public pages list no enrollment endpoint. A body that still sends it is accepted and the field ignored, and the listing no longer returns it. Since 0.4.6 an infrastructure certificate profile (one the system finds by name, one a CA issues its timestamp signer, OCSP responder or CMP signer from, or one listing time stamping or OCSP signing) is refused with 400 and code MCA-CFG-025; a row that already names one can still be switched off unchanged. From 0.4.7, while the CA\'s scope is in PQC Only mode, turning SCEP on is refused with 400 and code MCA-POL-004 (SCEP enrolls RSA keys only); turning MSAE on is allowed and the answer\'s advisories says that Windows clients enrolling with RSA or ECDSA keys are refused. ACME, EST and CMP are unchanged: they refuse classical keys at issuance. Each row of the listing then carries the advisory PqcOnlyCaStopped (the CA\'s key or a CA above it is classical), PqcOnlyScepUnavailable or PqcOnlyMsaeClassicalKeys. From 0.4.7 the body takes requestProfileId: a request profile bound to no CA or to this CA; left out or null keeps the stored one, and the all-zero id 00000000-0000-0000-0000-000000000000 sets none. One that does not exist and one bound to another CA are refused alike, with 400 and code MCA-CFG-039, so the answer tells nothing of another CA\'s profiles. OCSP ignores the field. From 0.4.7, for ACME, EST, SCEP and CMP, a new row, or one whose certificate or request profile changes, must pair them as the request profile allows (its default and allowed list, inheritance applied; any when it names none): otherwise 400 with code MCA-CFG-022 and the console\'s sentence, naming only the allowed profiles this CA can use; a request profile that no longer exists is 400 with code MCA-CFG-039. From 0.4.7 a protocol name other than ACME, EST, SCEP, CMP, OCSP and MSAE is 400 with code MCA-REQ-000. A row stored with a pair it does not allow still saves while that pair is left unchanged, and still issues as before. MSAE is not held to it.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/protocol-defaults',
        summary: 'Get what each protocol starts with on a new CA, for the instance or one space.',
        auth: 'Authorize (system administrator; for a space, also ca.manage in that space)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'JSON { spaceId, protocols }: one entry per protocol (ACME, EST, SCEP, CMP, MSAE, OCSP) with enabled, certProfileId and certProfileName (what a new CA would start with), storedCertProfileId (the profile the deciding row names, or null), setAsideCertProfileName (the profile the row names when it can no longer be a default, so the built-in one is used; the row is not changed), source (space, instance or builtIn) and takesProfile (false for OCSP). From 0.4.7 also requestProfileId and requestProfileName, the request profile a new CA\'s protocol holds its requests to (null for none), and setAsideRequestProfileName, the request profile the row names when it is bound to a CA now and so cannot be a default (a new CA gets none; the row is not changed), and certProfileFromRequestProfile, true when the certificate profile is the one the request profile designates rather than the built-in rule\'s.',
        notes: 'Query spaceId names a space; without it the instance. A space row replaces the instance row for a CA created in that space; with no row a protocol is on under the built-in profile, with no request profile. From 0.4.7 a row that names a request profile and no certificate profile gives ACME, EST, SCEP and CMP the certificate profile that request profile designates, its default first, when the new CA can use it; otherwise the built-in profile. A first setup from 0.4.7 gives the instance defaults of ACME, EST, SCEP and CMP the request profiles it seeds; an upgrade gives no default one. Added in 0.4.6.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/protocol-defaults/{protocol}',
        summary: 'Set one protocol default for new CAs.',
        auth: 'Authorize (system administrator; for a space, also ca.manage in that space)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The defaults of the scope, as GET returns them.',
        notes: 'Body { spaceId, enabled, certProfileId, requestProfileId }. The profile must be a leaf profile bound to no CA, not an infrastructure profile, and instance-wide or of the space (400 otherwise; an infrastructure profile with code MCA-CFG-025); null leaves it to the built-in rule. enabled left out keeps the switch in force for the scope (inherited from the instance or the built-in rule when the scope has no row yet); an explicit false turns it off. requestProfileId (from 0.4.7) must name a request profile bound to no CA: one that does not exist and one bound to a CA are refused alike, with 400 and code MCA-CFG-039. Left out or null it is kept as enabled is; the all-zero id sets none. OCSP ignores it. A new CA copies it to its protocol configuration. From 0.4.7, for ACME, EST, SCEP and CMP, a new row, or one whose certificate or request profile changes, that names both must pair them as the request profile allows (400, MCA-CFG-022, naming the allowed profiles a new CA of the scope could use), and its request profile must still exist (400, MCA-CFG-039); a stored row with its pair unchanged still saves. A new CA whose request profile names only profiles it cannot use is given the built-in profile; the server logs a warning and the audit log records it with the CA\'s creation. Needs an X-MFA-Token for update-protocol-config whose target is the space id, or the word instance. Existing CAs are not changed. Added in 0.4.6.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/protocol-defaults/{protocol}',
        summary: 'Remove one protocol default of the instance or of a space.',
        auth: 'Authorize (system administrator; for a space, also ca.manage in that space)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The defaults of the scope, as GET returns them.',
        notes: 'Query spaceId names a space, whose row is removed so the instance default applies again; without it the instance row is removed and the built-in rule applies. Same step-up token as PUT. Added in 0.4.6.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/msae/{caId}/readiness',
        summary: 'Report, for one CA, whether Windows autoenrollment (MSAE) would work and what stands in the way.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Protocol Configs',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'The readiness report: the CA\'s label and name, the forests (Kerberos realm bindings) of its scope, and every precondition of autoenrollment in dependency order, each with its state (Pass, Warn, Fail, Skip, Blocked) and, for a failing or blocked step, where to fix it. Blocked is a condition set elsewhere that stops enrollment while it holds, not a step to take on the page. The last step, what clients are given, has the state Info. ready is true when no step fails and none is blocked.',
        notes: 'Read-only. Needs the same right as the CA\'s protocol configuration, because the answer names the CA\'s profiles, the forests, and their enrollment identities. Returns 404 for an unknown CA. Since 0.4.7 the first step is the instance switch (MSAE.Enabled), PQC Only on the CA\'s scope is a step of its own in the state Blocked, whose fix opens Settings (the instance) or the space\'s page, and Kerberos switched off fails its step, so ready is false: Group Policy autoenrollment has no username to give.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/msae/{caId}/setup-kit',
        summary: 'Download the zip a domain administrator runs to point one forest at this CA for Windows autoenrollment.',
        auth: 'Authorize (CaAdmin)',
        category: 'Admin Protocol Configs',
        queryParams: [
            { name: 'realmId', type: 'guid', required: true, description: 'The Kerberos realm binding (forest) the kit is for' },
        ],
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: 'A zip file (application/zip) holding the service-account script, the Group Policy push, the root certificate (<root-label>-root.cer), a client self-check, and a readme.',
        notes: 'The kit contains no secret. Returns 404 unless the CA and the realm binding exist in the same scope. From 0.4.7 the root file is the self-signed certificate at the top of the CA\'s chain, found through the issuer links with each signature checked: for an Issuing CA, the root above it, never the Issuing CA\'s own certificate, which members need not install because every enrollment answer carries the chain. It is named after the root CA\'s label, or after its common name when no CA of this instance owns it. When no verified root can be reached the kit carries no root file and the readme says what is missing.',
    },
];
