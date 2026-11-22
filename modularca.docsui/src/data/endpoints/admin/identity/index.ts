import type { ApiEndpoint } from '../../types';
import { adminGroups } from './groups';
import { adminUsers } from './users';
import { adminSpaces } from './spaces';
import { adminCertPermissions } from './cert-permissions';
import { adminEnrollmentTokens } from './enrollment-tokens';
import { adminRoles } from './roles';
import { adminServiceIdentities } from './service-identities';

export const adminIdentity: ApiEndpoint[] = [
    ...adminGroups,
    ...adminUsers,
    ...adminSpaces,
    ...adminCertPermissions,
    ...adminEnrollmentTokens,
    ...adminRoles,
    ...adminServiceIdentities,
];
