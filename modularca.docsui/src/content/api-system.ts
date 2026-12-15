// Content unit "api-system": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminFeatureFlags } from '../data/endpoints/admin/policy/feature-flags';
import { adminRateLimitPolicy } from '../data/endpoints/admin/policy/rate-limit';
import { adminWhitelists } from '../data/endpoints/admin/policy/whitelists';
import { adminConfiguration } from '../data/endpoints/admin/config/configuration';
import { adminSettings, adminApiKeys } from '../data/endpoints/admin/config/api-keys';
import { monitoring } from '../data/endpoints/admin/config/monitoring';
import { adminBackup } from '../data/endpoints/admin/audit/backup';
import { adminContinuity } from '../data/endpoints/admin/audit/continuity';
import { adminSoftwareUpdate } from '../data/endpoints/admin/audit/update';
import { adminScheduler } from '../data/endpoints/admin/scheduler/scheduler';

export const endpoints: ApiEndpoint[] = [
    ...adminFeatureFlags,
    ...adminRateLimitPolicy,
    ...adminWhitelists,
    ...adminConfiguration,
    ...adminSettings,
    ...adminApiKeys,
    ...monitoring,
    ...adminBackup,
    ...adminContinuity,
    ...adminSoftwareUpdate,
    ...adminScheduler,
];
