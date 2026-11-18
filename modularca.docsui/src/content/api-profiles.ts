// Content unit "api-profiles": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { userSigningProfiles } from '../data/endpoints/user/signing-profiles';
import { adminCertProfiles } from '../data/endpoints/admin/profiles/cert-profiles';
import { adminSigningProfiles } from '../data/endpoints/admin/profiles/signing-profiles';
import { adminTemplates } from '../data/endpoints/admin/profiles/templates';
import { adminOidOptions } from '../data/endpoints/admin/policy/oid-options';

export const endpoints: ApiEndpoint[] = [
    ...userSigningProfiles,
    ...adminCertProfiles,
    ...adminSigningProfiles,
    ...adminTemplates,
    ...adminOidOptions,
];
