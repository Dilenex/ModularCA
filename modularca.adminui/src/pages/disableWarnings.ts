/**
 * What disabling a space does to relying parties, by the rule for a disabled CA ("A disabled CA
 * stops issuing, but continues responding and revoking through the protocols it has enabled."):
 * the anonymous downloads of its CAs' certificates stop, and revocation, CRLs and OCSP keep
 * working. Shown in warning color in the confirm dialog, after the question that says issuing stops.
 */
export const SPACE_DISABLE_WARNING =
    "Clients will not be able to download its CAs' certificates while it is disabled; revocation, CRLs and OCSP keep working.";

/** The plain part of the space disable dialog, before the warning. */
export const spaceDisableQuestion = (name: string): string =>
    `Disable space "${name}"? Its CAs stop issuing. Nothing is deleted, and the space can be enabled again.`;

/** Why a CA certificate's public address is shown as unavailable. */
export const PUBLIC_ADDRESS_UNAVAILABLE = 'The public address answers 503 while the CA or its space is disabled. Its CRLs and OCSP stay available.';

/** Whether the anonymous address of a CA's certificates serves them: the CA and its space are both enabled. */
export const publicCaAddressServed = (ca: { isEnabled?: boolean | null; spaceEnabled?: boolean | null }): boolean =>
    ca.isEnabled !== false && ca.spaceEnabled !== false;
