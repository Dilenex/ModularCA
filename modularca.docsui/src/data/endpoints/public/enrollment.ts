import type { ApiEndpoint } from '../types';

export const publicEnrollment: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/public/enroll/{token}',
        summary: 'Validate an enrollment token and return its configuration.',
        auth: 'Anonymous',
        category: 'Public Enrollment',
        responseDescription: 'Enrollment token details with allowed operations and profiles.',
    },
    {
        method: 'POST',
        path: '/api/v1/public/enroll/{token}',
        summary: 'Submit an enrollment request using a token.',
        auth: 'Anonymous',
        category: 'Public Enrollment',
        responseDescription: 'Issued certificate or enrollment result.',
        notes: 'A CSR whose key the system key policy refuses is answered 400 with code MCA-POL-000 and a message naming the key and the keys accepted, before the token is spent (from 0.4.3; the token used to be spent and the answer was 500). A certificate-policy refusal at issuance is answered 400 with its code as well. Every refusal (an unusable token, an unreadable CSR, a key outside the key policy, a name outside the token\'s restrictions, a request-profile refusal, a CA or profile not configured, a certificate-policy refusal at issuance) is recorded in the audit log as QrEnrollmentRejected, naming the token by its id. From 0.4.7 a token made from then on issues under exactly the signing, certificate and request profiles it names, the request profile\'s name rules and approval included; a token restricted to SCEP is refused here before anything is spent. Before the token is spent its CA must still be enabled with a current, unrevoked certificate, its certificate profile still a leaf profile of the CA\'s scope that is not kept for the system\'s own certificates, its request profile still exist unbound or bound to the CA and allow that certificate profile; otherwise the answer is 503, audited, and no request is stored. A request profile a token names that no longer exists is a 503 for any token. A token made before 0.4.7 keeps the earlier resolution: its own profiles when it names both, else an enabled protocol configuration of its CA (EST first), or of the default CA when it names no CA. The request row records the token it was made with.',
    },
    {
        method: 'GET',
        path: '/api/v1/public/enroll/{token}/page',
        summary: 'Serve the enrollment HTML page for browser-based enrollment.',
        auth: 'Anonymous',
        category: 'Public Enrollment',
        responseDescription: 'HTML enrollment page.',
    },
];
