// Content unit "api-ssh-ca": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { userSsh } from '../data/endpoints/user/ssh';
import { adminSshProfiles } from '../data/endpoints/admin/profiles/ssh-profiles';
import { adminSshTemplates } from '../data/endpoints/admin/profiles/ssh-templates';
import { adminSsh } from '../data/endpoints/admin/ssh';
import { publicSsh } from '../data/endpoints/public/ssh';

export const endpoints: ApiEndpoint[] = [
    ...userSsh,
    ...adminSshProfiles,
    ...adminSshTemplates,
    ...adminSsh,
    ...publicSsh,
];
