// Content unit "api-certificates-self": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { userCertificates } from '../data/endpoints/user/certificates';
import { userCaCertificates } from '../data/endpoints/user/ca-certificates';

export const endpoints: ApiEndpoint[] = [
    ...userCertificates,
    ...userCaCertificates,
];
