// Content unit "api-authentication": one part of the API reference; its audiences are in ../docs/catalog.ts.
import type { ApiEndpoint } from '../data/endpoints/types';
import { authentication } from '../data/endpoints/auth/authentication';
import { stepUp } from '../data/endpoints/auth/step-up';
import { totpMfa } from '../data/endpoints/auth/totp-mfa';
import { webauthnMfa } from '../data/endpoints/auth/webauthn-mfa';
import { mtls } from '../data/endpoints/auth/mtls';
import { account } from '../data/endpoints/user/account';

export const endpoints: ApiEndpoint[] = [
    ...authentication,
    ...stepUp,
    ...totpMfa,
    ...webauthnMfa,
    ...mtls,
    ...account,
];
