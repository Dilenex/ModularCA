// Content unit "api-protocols": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { adminEnrollmentTokens } from '../data/endpoints/admin/identity/enrollment-tokens';
import { adminProtocolConfigs } from '../data/endpoints/admin/crl-and-urls/protocol-configs';
import { adminAcmeEab } from '../data/endpoints/admin/policy/acme-eab';
import { acme } from '../data/endpoints/protocols/acme';
import { est } from '../data/endpoints/protocols/est';
import { scep } from '../data/endpoints/protocols/scep';
import { cmp } from '../data/endpoints/protocols/cmp';
import { msae } from '../data/endpoints/protocols/msae';

export const endpoints: ApiEndpoint[] = [
    ...adminEnrollmentTokens,
    ...adminProtocolConfigs,
    ...adminAcmeEab,
    ...acme,
    ...est,
    ...scep,
    ...cmp,
    ...msae,
];
