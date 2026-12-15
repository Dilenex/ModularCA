import type { ApiEndpoint } from '../../types';
import { adminAudit } from './audit';
import { adminCompliance } from './compliance';
import { adminPolicy } from './policy';
import { adminVulnerabilities } from './vulnerabilities';
import { adminPostQuantum } from './postQuantum';
import { adminBackup } from './backup';
import { adminContinuity } from './continuity';
import { adminSoftwareUpdate } from './update';

export const adminAuditEndpoints: ApiEndpoint[] = [
    ...adminAudit,
    ...adminCompliance,
    ...adminPolicy,
    ...adminVulnerabilities,
    ...adminPostQuantum,
    ...adminBackup,
    ...adminContinuity,
    ...adminSoftwareUpdate,
];
