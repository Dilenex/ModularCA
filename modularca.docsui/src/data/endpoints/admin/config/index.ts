import type { ApiEndpoint } from '../../types';
import { adminConfiguration } from './configuration';
import { adminLdap } from './ldap';
import { adminLdapPublishers } from './ldap-publishers';
import { adminApiKeys, adminSettings } from './api-keys';
import { monitoring } from './monitoring';

export const adminConfig: ApiEndpoint[] = [
    ...adminConfiguration,
    ...adminLdap,
    ...adminLdapPublishers,
    ...adminApiKeys,
    ...adminSettings,
    ...monitoring,
];
