// Content unit "api-users-accounts": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminUsers } from '../data/endpoints/admin/identity/users';
import { adminPasswordPolicy } from '../data/endpoints/admin/policy/password';
import { adminSecurityPolicy } from '../data/endpoints/admin/policy/security';

export const endpoints: ApiEndpoint[] = [
    ...adminUsers,
    ...adminPasswordPolicy,
    ...adminSecurityPolicy,
];
