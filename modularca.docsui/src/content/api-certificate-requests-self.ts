// Content unit "api-certificate-requests-self": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { userCertificateRequests } from '../data/endpoints/user/certificate-requests';
import { userRequestProfiles } from '../data/endpoints/user/request-profiles';

export const endpoints: ApiEndpoint[] = [
    ...userCertificateRequests,
    ...userRequestProfiles,
];
