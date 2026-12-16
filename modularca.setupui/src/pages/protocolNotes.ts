/*
 * What setup leaves undone for a protocol ticked on the Security step, said under the toggle and
 * again on the review. No React here, so tests/modularca.web.tests covers it.
 */

/** Under the EST toggle once it is ticked. The server's notice is ProtocolRunnability.EstNoAuthentication. */
export const EST_AFTER_SETUP_NOTE =
    'One step is left after setup: turn on client-certificate or HTTP authentication for EST under Protocol Configuration. '
    + 'Until then every EST enrollment is refused.';

/** Under the CMP toggle once it is ticked, naming the CA that serves CMP: the Issuing CA, or the root when there is none. */
export const cmpAfterSetupNote = (issuingCaCreated: boolean): string =>
    "Setup issues no CMP signing certificate. Until one is issued from the CA's page, signature-protected CMP responses "
    + `are signed with the ${issuingCaCreated ? "Issuing CA's" : "root CA's"} own key.`;

/** What setup leaves undone for the toggle `key` while it is ticked; null when nothing is. */
export function afterSetupNote(key: string, ticked: { enableEst: boolean; enableCmp: boolean }, issuingCaCreated: boolean): string | null {
    if (key === 'enableEst' && ticked.enableEst) return EST_AFTER_SETUP_NOTE;
    if (key === 'enableCmp' && ticked.enableCmp) return cmpAfterSetupNote(issuingCaCreated);
    return null;
}
