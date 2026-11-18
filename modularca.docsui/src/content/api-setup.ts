// Content unit "api-setup": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { setup } from '../data/endpoints/setup';

export const endpoints: ApiEndpoint[] = [
    ...setup,
];
