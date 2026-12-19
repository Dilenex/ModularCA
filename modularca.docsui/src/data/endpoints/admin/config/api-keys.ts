import type { ApiEndpoint } from '../../types';

const bearer = { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' };

export const adminSettings: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/settings',
        summary: 'Describe every setting: where it is kept and when a change to it takes effect. No value is returned.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Configuration',
        headers: [bearer],
        responseDescription: '{ storeInUse, revision, movedAt, waitingForRestart, settings }. waitingForRestart lists the keys of secrets stored since the node started, which it takes up at its next start. Each setting has key (with underscores, as it is stored), path (dotted), section, kept ("database", "host" for this host\'s config.yaml, "signer" or "bootstrap"), applies ("live": a saved change takes effect at once on the node that saved it; "restart": at its next start), source (where the value in force comes from: "database", "default", "environment" or "file"), secret, and version, updatedBy and updatedAt when a value is stored.',
        notes: 'The values themselves are returned by GET /api/v1/admin/config, which redacts secrets. A setting whose source is "environment" is decided by an environment variable on that node and cannot be changed through the API.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/settings/jwt-secret/rotate',
        summary: 'Replace the JWT secret with a new random one, stored wrapped by the signer. No value is sent and none is returned. Requires step-up MFA.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Configuration',
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to rotate-jwt-secret.' },
        ],
        responseDescription: '{ message, version, waitingForRestart }. 409 when an environment variable supplies the secret on that node, or its settings have not been moved to the database. 503 when the signer is locked or out of reach; nothing is stored.',
        notes: 'The node keeps signing and accepting sessions with the secret it started with. Each node uses the new one from its next start: from then on it refuses access tokens signed with the old secret, so every client signs in again. Until every node has restarted, a node on the old secret and one on the new do not accept each other\'s tokens. GET /api/v1/admin/settings lists JWT_Secret under waitingForRestart until the node restarts. The change is audited as ConfigUpdated.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/instance-mode',
        summary: 'Read the instance mode: full, restricted, maintenance or DR mode, who set it and when.',
        auth: 'Authorize (any signed-in user)',
        category: 'Admin Configuration',
        headers: [bearer],
        responseDescription: '{ mode, source, setBy, reason, setAtUtc, hubConnection, stillWorks, crlsExpireFromUtc }. crlsExpireFromUtc is given in DR mode only: the earliest nextUpdate among the newest full CRLs of the enabled CAs, after which a relying party sees an expired CRL until the mode is lifted; null otherwise. mode is "full", "restricted", "maintenance" or "dr". source is who set it: "default" (nobody; an instance with no hub and nothing set is full), "start" (the start rule of an instance with a hub connection), "hub", "administrator", or "unreadable" (the record on the host could not be read, so the instance holds itself restricted). setBy is the administrator\'s username or the operator name the hub gave. hubConnection says whether a hub may set the mode too. stillWorks says in plain sentences what the mode allows.',
        notes: 'Open to every signed-in user because the console shows a standing banner while the mode is not full. Restricted mode keeps issuing and revoking and freezes users, groups, roles, grants, profiles, policy, settings, new CAs, key operations, ceremonies, releasing a hold and un-revoking. Maintenance mode freezes the same and issues nothing, while revoking, CRLs and OCSP go on. DR mode also stops issuing, revoking, the enrollment protocols and signing new CRLs, and OCSP answers tryLater; signing in, backups and changing the mode still work, and CRLs already signed are still served. A request the mode does not allow is answered 503 with Retry-After: 60, code MCA-MOD-001 (restricted) or MCA-MOD-002 (DR mode), and a detail saying what still works. The mode is kept in a file on the host, not in the database. /health/ready reports it under checks.instanceMode.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/instance-mode',
        summary: 'Set the instance mode by hand. Requires step-up MFA. Allowed in every mode, so it is also the way out of DR mode.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin Configuration',
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to set-instance-mode.' },
        ],
        requestBody: [
            { name: 'mode', type: 'string', required: true, description: '"full", "restricted", "maintenance" or "dr".' },
            { name: 'reason', type: 'string', required: true, description: 'Why, at most 500 characters. Recorded with the change and shown beside the mode.' },
        ],
        responseDescription: 'The mode as GET returns it, with source "administrator" and setBy the caller. 400 when mode is not one of the three or reason is empty. 409 during the setup wizard.',
        notes: 'The change is audited as InstanceModeChanged with the old and new mode, the reason and who set the previous one. An instance with a hub takes its mode from the hub as well: whoever sets it last wins, and the hub can set it again at any time.',
    },
];

export const adminApiKeys: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/api-keys',
        summary: 'List the named API keys of the integrations, working and not, newest first. No key and no hash is returned.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin API Keys',
        queryParams: [
            { name: 'integration', type: 'string', required: false, description: '"integration" for the infrastructure API or "cert-manager" for the cert-manager issuer. Every key when omitted.' },
        ],
        headers: [bearer],
        responseDescription: 'Array of keys: id, integration, name, hint (the key\'s last four characters), spaceScope, status (active, revoked or expired), createdAt, createdBy, expiresAt, revokedAt, revokedBy, lastUsedAt.',
        notes: 'lastUsedAt is written at most once every five minutes per key, so it is accurate to within that.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/api-keys',
        summary: 'Create a named API key for an integration. The key is generated by the server and returned once, in this response; only its SHA-256 is stored. Requires step-up MFA.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin API Keys',
        requestBody: [
            { name: 'integration', type: 'string', required: true, description: '"integration" or "cert-manager"' },
            { name: 'name', type: 'string', required: true, description: 'What to call the key, usually the client that will hold it. 1 to 100 characters, distinct among the integration\'s working keys.' },
            { name: 'spaceScope', type: 'string', required: false, description: 'A space id or "instance" to limit the key to those CAs. Omitted, the key reaches whatever the integration is allowed.' },
            { name: 'expiresInDays', type: 'int', required: false, description: 'Days until the key stops working, 1 to 3650. Omitted, it does not expire.' },
        ],
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to create-api-key.' },
        ],
        responseDescription: '201 with { key, message, apiKey }. key is the API key itself, "mca_" followed by 43 characters, and is not shown again. apiKey is the row a list returns.',
        notes: 'A client sends the key in the X-API-Key header. The single key in the integration\'s configuration keeps working beside named keys. A key\'s scope narrows the integration\'s and never widens it: a key limited to one space under an integration limited to another is refused with 403 when it is used.',
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/api-keys/{id}',
        summary: 'Revoke a named API key. It stops working at once and stays in the list. Requires step-up MFA.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin API Keys',
        headers: [
            bearer,
            { name: 'X-MFA-Token', type: 'string', required: true, description: 'Step-up MFA token scoped to revoke-api-key, issued for the key id.' },
        ],
        responseDescription: 'Confirmation. 404 when there is no such key. Revoking a key that is already revoked succeeds and changes nothing.',
    },
    {
        method: 'GET',
        path: '/api/v1/version',
        summary: 'Read the version of the running application, the commit it was built from, and when it was built.',
        auth: 'Authorize (any signed-in user)',
        category: 'Admin Configuration',
        headers: [
            { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
        ],
        responseDescription: '{ version, commit, buildTime }. commit is the first seven characters of the commit hash, or "unknown" for a build made outside a repository. buildTime is an ISO 8601 UTC time, or null when it cannot be read.',
        notes: 'The version is not given to a caller who is not signed in. From 0.4.7 the management console\'s files carry no version or commit, since they are served to anyone: it reads both here once signed in, and says so when the server runs another version than the one it first read while the page stayed open.',
    },
];
