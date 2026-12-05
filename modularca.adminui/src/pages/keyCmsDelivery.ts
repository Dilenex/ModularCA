/**
 * The second way to take a key the CA generated: encrypted to one of the caller's own ML-KEM
 * certificates (CMS AuthEnvelopedData with a KEM recipient, RFC 5083, RFC 9629, RFC 9936) instead
 * of as a .pfx under a password typed in the same session. One of the two, once: after either the
 * CA no longer holds the key. No React here, so it is covered by tests/modularca.web.tests.
 */

/** One certificate of the caller's a key may be encrypted to (`GET .../requests/kem-recipients`). */
export interface KemRecipientCandidate {
    serialNumber: string;
    subject: string;
    algorithm: string;
    notAfter: string;
}

/** The two forms of the one delivery. */
export type KeyDeliveryForm = 'pkcs12' | 'cms';

/** The cyan notice under "Encrypt to my ML-KEM certificate" (38 words). */
export const KEY_CMS_NOTICE =
    'The key is encrypted to your ML-KEM certificate, never under a password sent in this session. Opening it needs that '
    + 'certificate\'s private key and a CMS reader with ML-KEM KEMRecipientInfo; few tools have one yet: see the guide.';

/** What the choice says when the caller holds no certificate the key may be encrypted to. */
export const NO_KEM_RECIPIENT =
    'You hold no ML-KEM-768 or ML-KEM-1024 certificate made from a key of your own. Request one with I Have an ML-KEM Key first, or download the .pfx.';

/** Whether the CMS form is offered: both endpoints are known. */
export const offersKeyCms = (cmsEndpoint?: string, recipientsEndpoint?: string): boolean => !!cmsEndpoint && !!recipientsEndpoint;

/** "CN=alice,O=Example" → "alice"; the subject itself when it has no CN. */
function commonName(subject: string): string {
    const match = /(?:^|,)\s*CN=([^,]+)/i.exec(subject);
    return match ? match[1].trim() : subject;
}

/** How a recipient reads in the picker: "alice · ML-KEM-768 · serial 1A2B · until Dec 4, 2027". */
export function recipientLabel(candidate: KemRecipientCandidate): string {
    const end = new Date(candidate.notAfter);
    const until = Number.isNaN(end.getTime()) ? candidate.notAfter : end.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
    return `${commonName(candidate.subject)} · ${candidate.algorithm} · serial ${candidate.serialNumber} · until ${until}`;
}

/** The recipient to hold once the list is known: the current one while listed, else the first, else none. */
export function settleRecipient(current: string, candidates: readonly KemRecipientCandidate[]): string {
    if (candidates.some((c) => c.serialNumber === current)) return current;
    return candidates[0]?.serialNumber ?? '';
}

/** The file name of the encrypted key. */
export const cmsFileName = (fileName: string): string => `${fileName}-key.p7m`;

/** The body of `POST .../requests/{id}/key-cms`. */
export const keyCmsBody = (recipientSerial: string) => ({ recipientSerial });
