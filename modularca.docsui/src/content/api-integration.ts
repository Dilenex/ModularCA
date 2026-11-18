// Content unit "api-integration": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminLdapPublisherPolicy } from '../data/endpoints/admin/policy/ldap-publisher';
import { adminNotifications } from '../data/endpoints/admin/policy/notifications';
import { adminLdap } from '../data/endpoints/admin/config/ldap';
import { adminLdapPublishers } from '../data/endpoints/admin/config/ldap-publishers';
import { integration } from '../data/endpoints/integration';

export const endpoints: ApiEndpoint[] = [
    ...adminLdapPublisherPolicy,
    ...adminNotifications,
    ...adminLdap,
    ...adminLdapPublishers,
    ...integration,
];
