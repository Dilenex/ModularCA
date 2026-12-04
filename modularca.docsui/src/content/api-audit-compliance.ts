// Content unit "api-audit-compliance": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminAudit } from '../data/endpoints/admin/audit/audit';
import { adminCompliance } from '../data/endpoints/admin/audit/compliance';
import { adminVulnerabilities } from '../data/endpoints/admin/audit/vulnerabilities';
import { adminPostQuantum } from '../data/endpoints/admin/audit/postQuantum';
import { adminPolicy } from '../data/endpoints/admin/audit/policy';

export const endpoints: ApiEndpoint[] = [
    ...adminAudit,
    ...adminCompliance,
    ...adminVulnerabilities,
    ...adminPostQuantum,
    ...adminPolicy,
];
