// Content unit "api-certificates-admin": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminCertificates } from '../data/endpoints/admin/ca-and-certs/certificates';
import { adminIssuance } from '../data/endpoints/admin/ca-and-certs/issuance';
import { adminRevocation } from '../data/endpoints/admin/ca-and-certs/revocation';
import { adminBulkReissue } from '../data/endpoints/admin/ca-and-certs/bulk-reissue';
import { adminCertPermissions } from '../data/endpoints/admin/identity/cert-permissions';

export const endpoints: ApiEndpoint[] = [
    ...adminCertificates,
    ...adminIssuance,
    ...adminRevocation,
    ...adminBulkReissue,
    ...adminCertPermissions,
];
