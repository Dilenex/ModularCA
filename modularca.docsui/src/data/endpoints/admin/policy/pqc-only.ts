import type { ApiEndpoint } from '../../types';

const auth = [
    { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' },
];

const stepUp = (target: string) => ({
    name: 'X-MFA-Token',
    type: 'string',
    required: false,
    description: `Step-up MFA token from /api/v1/auth/mfa/verify-stepup for change-pqc-only, ${target}. Asked only once the change is made: a 409 leaves it unspent.`,
});

const changeBody = [
    { name: 'on', type: 'bool', required: true, description: 'true to turn PQC Only on, false to turn it off' },
    { name: 'acknowledge', type: 'string[]', required: false, description: 'The reason codes of the preview the caller has read: ClassicalCas, ClassicalChainCas, ProfilesWithoutKey, ProtocolsRefuseClassical, PendingRequests, CaCeremonies, AutoRenewals, SshCas. Turning on needs every code the preview lists; turning off ignores it.' },
];

const switchNotes = 'Added in 0.4.7. PQC Only makes a scope issue only post-quantum certificates (ML-DSA, SLH-DSA, Composite ML-DSA, and ML-KEM as a subject key) from CAs whose key and every key above them are post-quantum; refusals carry MCA-POL-002 (key) and MCA-POL-003 (chain). Turning on is a tightening: no ceremony. Until acknowledge names every reason code the preview lists, the answer is 409 { error, code: "MCA-CFG-029", missing, impact } and nothing changes; a scope already in the mode asks no acknowledgment. Then step-up, and 200 with the state (as GET). The start ("since") is the time of the change; turning on again later starts a new period. Turning off ends the guarantee: a system super-administrator turns it off directly with step-up (200); any other system administrator gets 202 { ceremonyId, message } and a policy-change ceremony that turns it off when it is approved and executed, refused at execution with 409 when the scope\'s start has changed since it was opened. A ceremony nobody else could approve is refused with 409 (MCA-CFG-020 or MCA-CFG-021), and a second pending policy-change ceremony for the scope with 409. Without a valid token the answer is 403 { error, requiresStepUp: true, operation }. Audited as PqcOnlyTurnedOn, PqcOnlyTurnOffRequested and PqcOnlyTurnedOff. Both directions wait for full mode (503 otherwise), as other policy changes do; the previews are answered in any mode.';

export const adminPqcOnly: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/pqc-only',
        summary: 'The PQC Only state: the instance\'s start, and each visible space\'s own and effective start and source.',
        auth: 'Authorize (CaAuditor)',
        category: 'Admin PQC Only',
        headers: auth,
        responseDescription: 'instanceSince (null while off), instanceTurnOffCeremonyId, spaces[] of { spaceId, name, ownSince, since, source ("instance", "space", "both" or null), turnOffCeremonyId }, canChange (a system administrator) and canTurnOffDirectly (a system super-administrator).',
        notes: 'Added in 0.4.7. Open to anyone who holds cert.view on a CA: a space administrator sees the instance\'s state and their own spaces\' and cannot change them. A system administrator sees every space. A space is in the mode when its own flag or the instance\'s is set; since is the earlier of the two starts.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/pqc-only/preview',
        summary: 'What turning PQC Only on for the whole instance would stop. Changes nothing.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin PQC Only',
        headers: auth,
        responseDescription: 'An impact: scope, alreadyInMode, reasons (the codes a turn-on must acknowledge), classicalCas and classicalChainCas (each with key, notAfter, ocspResponderNotAfter, liveCertificates and, for a chain, classicalAbove), profiles with no post-quantum key, protocols with their effect, pendingRequests, ceremonies, autoRenewals (due within 90 days; only while automatic renewal is on), sshCas, and consoleCertificate. Each list holds at most 100 items; the matching count fields hold the full numbers.',
        notes: 'Added in 0.4.7. The instance\'s scope is every CA of the instance and of every space not already in the mode on its own. A classical CA in scope issues nothing and is not renewed, and neither is its OCSP responder certificate: once that expires the CA answers OCSP unauthorized unless direct signing is allowed, while its CRLs carry on. A console TLS certificate with an RSA or ECDSA key is listed as the one exception and needs no acknowledgment; one with an ML-DSA key needs no exception. Under the instance\'s mode SSH CAs sign nothing new (MCA-POL-005).',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/pqc-only/spaces/{spaceId}/preview',
        summary: 'What turning PQC Only on for one space would stop. Changes nothing.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin PQC Only',
        headers: auth,
        responseDescription: 'An impact as for the instance, over the space\'s CAs, with no SSH CAs; 404 for an unknown space.',
        notes: 'Added in 0.4.7. Profiles are those owned by the space and the instance-wide ones its CAs\' signing profiles allow; an instance-wide profile is not rewritten, it is read through the mode. The console certificate is listed only when a CA of the space issued it.',
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/pqc-only',
        summary: 'Turn PQC Only on or off for the whole instance, which puts every space and every instance CA in the mode.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin PQC Only',
        requestBody: changeBody,
        headers: [...auth, stepUp('with no target')],
        responseDescription: '200 with the state, 202 { ceremonyId, message } when a ceremony will turn it off, 409 with the impact until every reason code is acknowledged.',
        notes: switchNotes,
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/pqc-only/spaces/{spaceId}',
        summary: 'Turn PQC Only on or off for one space.',
        auth: 'Authorize (SystemAdmin)',
        category: 'Admin PQC Only',
        requestBody: changeBody,
        headers: [...auth, stepUp('whose target is the space id')],
        responseDescription: '200 with the state, 202 { ceremonyId, message } when a ceremony will turn it off, 409 with the impact until every reason code is acknowledged; 404 for an unknown space.',
        notes: switchNotes + ' While the instance is in the mode, a space\'s own flag can be set, so the space stays in the mode if the instance leaves it, but not cleared: 409 with code MCA-CFG-028.',
    },
];
