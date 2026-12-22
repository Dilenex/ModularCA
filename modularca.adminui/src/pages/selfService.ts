/*
 * What the self-service side shows an account that may request nothing. No React, so the web
 * tests cover it.
 */
import { Capabilities } from '@shared/generated';
import { canAnywhere, type EffectiveCapabilities } from '../authz';

/**
 * Whether the account holds a requester's right anywhere: what every self-service list and request
 * asks of it (the server's CaUser policy, cert.request at system scope or on some CA). An auditor
 * holds none, and its self-service pages say so instead of calling endpoints that refuse it.
 */
export function holdsRequesterRole(caps: EffectiveCapabilities | null | undefined): boolean {
    return canAnywhere(caps, Capabilities.CertRequest);
}

/** The notice (cyan) the self-service pages show an account with no requester role, in place of their lists and forms. */
export const NO_REQUESTER_ROLE_NOTICE = {
    title: 'No requester role',
    detail: 'Your account holds no requester role on any CA, so it has nothing to request here and no certificates or requests of its own. An administrator of a CA can grant the role if you need it.',
} as const;
