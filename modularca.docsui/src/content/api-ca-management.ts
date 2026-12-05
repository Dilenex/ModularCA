// Content unit "api-ca-management": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminCa } from '../data/endpoints/admin/ca-and-certs/ca';
import { adminKeyCeremonies } from '../data/endpoints/admin/ca-and-certs/key-ceremonies';
import { adminCrl } from '../data/endpoints/admin/crl-and-urls/crl';
import { adminCrlSchedules } from '../data/endpoints/admin/crl-and-urls/schedules';
import { adminServiceUrls } from '../data/endpoints/admin/crl-and-urls/service-urls';
import { adminCtLogs } from '../data/endpoints/admin/crl-and-urls/ct-logs';
import { adminTrustAnchors } from '../data/endpoints/admin/config/trust-anchors';
import { adminPqcOnly } from '../data/endpoints/admin/policy/pqc-only';

export const endpoints: ApiEndpoint[] = [
    ...adminCa,
    ...adminKeyCeremonies,
    ...adminCrl,
    ...adminCrlSchedules,
    ...adminServiceUrls,
    ...adminCtLogs,
    ...adminTrustAnchors,
    ...adminPqcOnly,
];
