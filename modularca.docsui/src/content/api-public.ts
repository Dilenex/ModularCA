// Content unit "api-public": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { publicCore } from '../data/endpoints/public/public-core';
import { publicEnrollment } from '../data/endpoints/public/enrollment';
import { publicShortUrls } from '../data/endpoints/public/short-urls';

export const endpoints: ApiEndpoint[] = [
    ...publicCore,
    ...publicEnrollment,
    ...publicShortUrls,
];
