// Content unit "api-groups-permissions": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { userGroups } from '../data/endpoints/user/groups';
import { adminGroups } from '../data/endpoints/admin/identity/groups';
import { adminSpaces } from '../data/endpoints/admin/identity/spaces';
import { adminRoles } from '../data/endpoints/admin/identity/roles';
import { adminQuotas } from '../data/endpoints/admin/policy/quotas';

export const endpoints: ApiEndpoint[] = [
    ...userGroups,
    ...adminGroups,
    ...adminSpaces,
    ...adminRoles,
    ...adminQuotas,
];
