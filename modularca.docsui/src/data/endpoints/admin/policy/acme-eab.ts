import type { ApiEndpoint } from '../../types';

const bearer = { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' };

export const adminAcmeEab: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/acme/directories',
        summary: 'Whether the ACME directory of each CA you manage answers, where clients are pointed, and whether it requires an account key.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin ACME',
        headers: [bearer],
        responseDescription: '{ protocolEnabledInstanceWide, externalAccountRequiredInstanceWide, directories: [{ caId, caName, caLabel, spaceId, spaceName, clientAddress, state, reasons, eabRequired, eabRequiredByCa, stockClientsRefused }] }.',
        notes: 'Lists the CAs on which you hold ca.manage that could serve ACME (no SSH CA, no reserved system- CA), by name. clientAddress is the absolute directory URL clients are pointed at, on the public HTTPS name; null for a CA without a label. state is answering, offInstanceWide (ACME is switched off under Settings, Features), offForCa (the CA is disabled or ACME is not enabled for it) or cannotRun (the directory answers but every order is refused, for the reasons given; in PQC Only mode, a CA whose key or a CA above it is classical). eabRequired is whether a new account there needs an external account binding: the instance setting, which when on requires one at every CA, or else the CA\'s own, the rule new-account enforces and the directory announces. stockClientsRefused says why certbot, acme.sh, Caddy and Traefik, which make RSA or ECDSA keys, are refused every order there (PQC Only mode, an algorithm policy that forbids every such key, or a certificate profile ACME issues under that admits none), null when they can be issued; it reports what issuance does and changes nothing. Added in 0.4.7.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/acme/accounts',
        summary: 'List the ACME accounts of the CAs you manage.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin ACME',
        headers: [bearer],
        queryParams: [
            { name: 'caId', type: 'guid', required: false, description: 'Only the accounts bound to this CA.' },
            { name: 'spaceId', type: 'guid', required: false, description: 'Only the accounts bound to a CA of this space.' },
            { name: 'status', type: 'string', required: false, description: 'valid, deactivated or revoked.' },
            { name: 'search', type: 'string', required: false, description: 'Part of a contact, of the key thumbprint or of the CA label, or the account id.' },
            { name: 'page', type: 'int', required: false, description: '1-based page. Defaults to 1.' },
            { name: 'pageSize', type: 'int', required: false, description: 'Accounts per page. Defaults to 25, clamped to 1-100.' },
        ],
        responseDescription: '{ items: [{ id, status, contact, createdAt, certificateAuthorityId, caName, caLabel, jwkThumbprint, eabKeyId, orders, lastOrderAt }], totalCount, page, pageSize, totalPages }, newest first.',
        notes: 'Paged and counted on the server, since anyone who can reach a directory can register an account. Only the accounts of CAs on which you hold ca.manage; an account an upgrade left bound to no CA needs ca.manage at system scope. status is valid, deactivated (by its client) or revoked (deactivated by an administrator, the status RFC 8555 section 7.1.2 gives a deactivation by the server). eabKeyId is the key ID of the account key it registered with, if any. Added in 0.4.7.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/acme/accounts/{id}/deactivate',
        summary: 'Deactivate an ACME account. Requires step-up MFA.',
        auth: 'Authorize (ca.manage on the account\'s CA)',
        category: 'Admin ACME',
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to deactivate-acme-account for this account\'s id.' },
        ],
        responseDescription: '{ id, status: "revoked" }.',
        notes: 'The same deactivation a client can ask for (RFC 8555 section 7.3.6): every request signed by the account\'s key is refused from then on, and its pending and ready orders, with their pending authorizations and challenges, become invalid. An order a finalize is already processing is left to finish, and certificates already issued are not revoked. Of two deactivations at once, the client\'s and yours, only one takes effect and is audited. An account of a CA you do not manage, or one that does not exist, is 404; one already deactivated is 409 with code MCA-RES-021. Audited as AcmeAccountDeactivated in the main log, with you as the actor, and as AccountDeactivatedByAdministrator on the ACME tab. Added in 0.4.7.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/acme/eab-keys',
        summary: 'List all ACME External Account Binding keys.',
        auth: 'Authorize (CaOperator)',
        category: 'Admin ACME EAB',
        headers: [bearer],
        responseDescription: 'Array of { id, keyId, description, isUsed, usedAt, usedByAccountId, createdAt, expiresAt, certificateAuthorityId, caName, caLabel }.',
        notes: 'Empty unless your cert.revoke is held instance-wide. No key material is ever listed. From 0.4.7 certificateAuthorityId names the CA a key is bound to; null for a key accepted at every CA, as every key created before 0.4.7 is.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/acme/eab-keys',
        summary: 'Create a new ACME EAB key.',
        auth: 'Authorize (ca.manage at system scope)',
        category: 'Admin ACME EAB',
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup for create-eab-key. Required for this operation.' },
        ],
        requestBody: [
            { name: 'certificateAuthorityId', type: 'guid', required: false, description: 'The CA the key is bound to, the only one that accepts it. Left out, the key is accepted at every CA. The console always binds one.' },
            { name: 'expiresAt', type: 'datetime', required: false, description: 'When an unused key stops working; a time without a zone is UTC. Left out, the key has no end.' },
            { name: 'description', type: 'string', required: false, description: 'A note for administrators.' },
        ],
        responseDescription: 'The created key with its ID and, this once, its HMAC key (hmacKey, base64url).',
        notes: 'From 0.4.7 the HMAC key is sealed by the signer before it is stored, as CMP shared secrets are, and it is erased once the key has registered an account; this answer is the only place it is ever returned. An expiry already past is 400 with code MCA-REQ-000; a CA that does not exist is 404; an SSH CA or a reserved system- CA is 400 with code MCA-CFG-040; a signer that cannot seal the key is 503 with code MCA-SGN-000, and nothing is stored. At new-account a key bound to another CA is refused exactly as a key ID that does not exist is.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/acme/eab-keys/{id}',
        summary: 'Delete an ACME EAB key.',
        auth: 'Authorize (ca.manage at system scope)',
        category: 'Admin ACME EAB',
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to delete-eab-key for this key\'s id.' },
        ],
        responseDescription: 'Deletion confirmation.',
    },
];
