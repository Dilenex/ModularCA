/*
 * Who may act on a certificate in the console, by the rule its endpoints apply. No React, so the
 * web tests cover it.
 */
import { Capabilities } from '@shared/generated';
import { can, canAnywhere, type EffectiveCapabilities } from '../authz';

/**
 * Whether the viewer may act on a certificate: revoke, hold or release it, reissue it, retire it or
 * undo that, dismiss or restore its expiry warning, clear its review flag. Every one of those
 * endpoints asks for cert.revoke on the CA that issued it (CaOperator on the server); `caId` is
 * that CA as the certificate list and page report it. A certificate whose CA is not known is
 * decided at system scope, as the server decides a write whose route resolves to no CA. A CA
 * certificate or a CA's service certificate also needs ca.manage (serviceCertRevocation.ts).
 */
export function mayActOnCertificate(caps: EffectiveCapabilities | null | undefined, cert: { caId?: string | null } | null | undefined): boolean {
    if (!cert) return false;
    return cert.caId ? can(caps, Capabilities.CertRevoke, cert.caId) : can(caps, Capabilities.CertRevoke);
}

/**
 * Whether the viewer may act on any certificate at all: cert.revoke at system scope or on some CA.
 * A table's bulk Revoke is left out for anyone else, rather than shown and refused.
 */
export function mayActOnAnyCertificate(caps: EffectiveCapabilities | null | undefined): boolean {
    return canAnywhere(caps, Capabilities.CertRevoke);
}
