// Content unit "api-certificate-requests-admin": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminCsr } from '../data/endpoints/admin/ca-and-certs/csr';
import { adminRequestProfiles } from '../data/endpoints/admin/profiles/request-profiles';

export const endpoints: ApiEndpoint[] = [
    ...adminCsr,
    ...adminRequestProfiles,
];
