import type { ApiEndpoint } from '../types';

export const est: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/est/{caLabel}/cacerts',
        summary: 'EST: Get CA certificates (RFC 7030 /cacerts).',
        auth: 'Anonymous',
        category: 'EST',
        responseDescription: 'CA certificates in PKCS#7 format.',
    },
    {
        method: 'POST',
        path: '/api/v1/est/{caLabel}/simpleenroll',
        summary: 'EST: Simple enrollment - issue a certificate from a PKCS#10 CSR (RFC 7030).',
        auth: 'EST Client Auth',
        category: 'EST',
        responseDescription: 'Issued certificate in PKCS#7 format.',
        notes: 'With a client certificate, every SAN the CSR asks for must be a SAN of the same type and value in that certificate (DNS names, email addresses and so on are compared case-insensitively, never across types). The client certificate\'s common name counts only as a DNS name, and only when the certificate carries no DNS SAN and the common name is a host name. From 0.4.7 the CSR may be over a Composite ML-DSA key (RFC 10073) where the CA\'s signing profile and the certificate profile list the algorithm; both halves of its signature must verify. A CSR that cannot be read, or that is not signed by the key it asks to have certified, is answered 400. A client certificate issued by an ML-DSA, SLH-DSA or Composite ML-DSA CA is checked in managed code on every platform. Where the server runs on Windows, though, the TLS handshake that presents it fails first, inside the operating system\'s TLS stack (measured on Windows 11, Schannel, .NET 10, for ML-DSA and composite CAs; Linux is unmeasured). At such a CA, enroll with HTTP authentication.',
    },
    {
        method: 'POST',
        path: '/api/v1/est/{caLabel}/simplereenroll',
        summary: 'EST: Simple re-enrollment - renew a certificate (RFC 7030).',
        auth: 'EST Client Auth',
        category: 'EST',
        responseDescription: 'Re-issued certificate in PKCS#7 format.',
        notes: 'From 0.4.7 the new key may be a Composite ML-DSA key, as on simpleenroll. A re-enrollment that presents the certificate the device holds meets the limit described there: under an ML-DSA or Composite ML-DSA CA, on a Windows server, the TLS handshake fails before the request is read. The certificate presented must allow client authentication (or carry no extended key usage). From 0.4.7 a first setup has EST issue under TLS Server and Client, the default of its request profile Enterprise Server (EST), which allows server and client authentication, so the certificate a device holds re-enrolls it; the request profile also allows TLS Server. An upgraded install gets the TLS Server and Client profile, but nothing points at it: its EST keeps issuing TLS Server, which allows server authentication only and cannot re-enroll. Renew such a certificate through simpleenroll with HTTP authentication, or set the default of Enterprise Server (EST), or the CA\'s EST certificate profile under Protocol Config, to TLS Server and Client. A request that names no validity gets the certificate profile\'s default validity.',
    },
    {
        method: 'GET',
        path: '/api/v1/est/{caLabel}/csrattrs',
        summary: 'EST: Get CSR attributes required by the CA (RFC 7030).',
        auth: 'Anonymous',
        category: 'EST',
        responseDescription: 'CSR attributes in DER format.',
    },
];
