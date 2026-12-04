import type { ApiEndpoint } from '../types';

export const scep: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/scep/{caLabel}',
        summary: 'SCEP GET handler for GetCACaps, GetCACert, and GetNextCACert operations.',
        auth: 'Anonymous',
        category: 'SCEP',
        responseDescription: 'Depends on operation: capabilities, CA cert, or next CA cert.',
        notes: 'SCEP is classical only and has no post-quantum path. A SCEP client encrypts its request to the CA certificate with RSA key transport, so SCEP needs a CA whose key is RSA: an ECDSA, Ed25519, ML-DSA, SLH-DSA or Composite ML-DSA key cannot receive that request, and a composite with an RSA half cannot either. Move devices that must enroll at such a CA to EST or CMP. On any CA whose key is not RSA, GetCACaps, GetCACert and PKIOperation answer 409 { error, reason: "ScepRequiresRsaKey" }, with the reason in error; where SCEP is enabled on that CA they also write an unsuccessful SCEP audit entry that says why. GetCACaps is answered for the addressed CA: 400 for an unknown CA or one with SCEP switched off.',
    },
    {
        method: 'POST',
        path: '/api/v1/scep/{caLabel}',
        summary: 'SCEP POST handler for PKIOperation (certificate enrollment/renewal).',
        auth: 'SCEP Challenge',
        category: 'SCEP',
        responseDescription: 'SCEP response message.',
        notes: 'On a CA whose key is not RSA: 409 { error, reason: "ScepRequiresRsaKey" } and an unsuccessful SCEP audit entry (operation PKIOperation) that says why, before the message is read. That includes a CA with an ML-DSA, SLH-DSA or Composite ML-DSA key, whatever the composite\'s classical half: the error names the CA\'s algorithm. SCEP has no post-quantum path; use EST or CMP for those CAs.',
    },
];
