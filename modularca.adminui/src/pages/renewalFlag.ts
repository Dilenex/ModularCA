/**
 * What the console says about a certificate flagged for review because a certificate was revoked:
 * one it was renewed from, or one over the same key revoked as compromised (`renewalFlag` on the
 * certificate list and detail reads), and what the revocation dialog says about the certificates a
 * revocation will flag (`renewed` and `sameKey` on the revocation scope). A flag revokes nothing;
 * it is cleared with a reason, or the certificate is revoked. The revoked certificate is named only
 * when the server names it to this reader. No JSX, so the web tests cover it.
 */

/** The review flag as the certificate reads carry it. */
export interface RenewalFlag {
    findingId: string;
    /** `RenewedFromRevoked` or `SharesCompromisedKey`. */
    type: string;
    severity: string;
    description: string;
    detectedAt: string;
    revokedCertificateId?: string | null;
    revokedSerialNumber?: string | null;
    revocationReason?: string | null;
    revokedAt?: string | null;
    sameKey?: boolean | null;
}

/** The finding type of a flag on a certificate over a key another certificate was revoked for as compromised. */
export const SAME_KEY_TYPE = 'SharesCompromisedKey';

/** The certificates a revocation flags, as the revocation scope carries them (`renewed`, `sameKey`). */
export interface RenewedOnRevoke {
    count: number;
    truncated: boolean;
    certificates: { certificateId: string; serialNumber: string; subjectDN: string; notAfter: string }[];
    flagReasons: string[];
}

/** A notice's words: a title and one or two sentences. */
export interface NoticeText {
    title: string;
    detail: string;
}

/** The longest reason the server keeps for clearing a flag. */
export const CLEAR_REASON_MAX = 500;

/** The label of the badge the list and the page show on a flagged certificate. */
export const FLAG_BADGE_LABEL = 'Review';

/** The revocation reasons that mean the key itself was compromised. */
const COMPROMISE_REASONS = ['keycompromise', 'cacompromise', 'aacompromise'];

/** Whether a stored revocation reason says the key was compromised. */
export function isCompromiseReason(reason: string | null | undefined): boolean {
    return !!reason && COMPROMISE_REASONS.includes(reason.trim().toLowerCase());
}

/** A revocation reason as a reader says it: `KeyCompromise` becomes `key compromise`. */
export function reasonWords(reason: string | null | undefined): string {
    if (!reason) return 'an unstated reason';
    if (/^cacompromise$/i.test(reason)) return 'CA compromise';
    if (/^aacompromise$/i.test(reason)) return 'AA compromise';
    return reason.replace(/([a-z])([A-Z])/g, '$1 $2').toLowerCase();
}

/**
 * The amber notice on a flagged certificate's page: what happened to the certificate it was
 * renewed from, and the two ways out. Between 20 and 40 words.
 */
export function renewalFlagNotice(flag: RenewalFlag): NoticeText {
    if (flag.type === SAME_KEY_TYPE) {
        const other = flag.revokedSerialNumber
            ? `Another certificate over this key was revoked for ${reasonWords(flag.revocationReason)}.`
            : 'Another certificate over this key, which you cannot view, was revoked as compromised.';
        return {
            title: 'Flagged for review',
            detail: `${other} Treat the key as exposed: revoke this certificate, or clear the flag with a reason once you know it is safe.`,
        };
    }
    const source = flag.revokedSerialNumber ? 'A certificate this one was renewed from' : 'A certificate this one was renewed from, which you cannot view,';
    const reason = flag.revocationReason ? ` for ${reasonWords(flag.revocationReason)}` : '';
    const sameKey = flag.sameKey ? ' It certifies the same key, so treat that key as exposed.' : '';
    return {
        title: 'Flagged for review',
        detail: `${source} was revoked${reason}. Check whether this certificate is still trustworthy, then revoke it or clear the flag with a reason.${sameKey}`,
    };
}

/** Whether revoking with `reason` flags the certificates renewed from the one revoked. */
export function revocationFlags(reason: string, flagReasons: readonly string[] | null | undefined): boolean {
    return !!flagReasons && flagReasons.includes(reason);
}

/**
 * The amber notice in the revocation dialog, or null when nothing would be flagged: how many live
 * certificates renewed from this one the revocation flags, and that it does not revoke them.
 * Between 20 and 40 words.
 */
export function renewedOnRevokeText(renewed: RenewedOnRevoke | null | undefined, reason: string): string | null {
    if (!renewed || renewed.count === 0 || !revocationFlags(reason, renewed.flagReasons)) return null;
    const count = renewed.truncated ? `More than ${renewed.count}` : String(renewed.count);
    const noun = renewed.count === 1 && !renewed.truncated ? 'certificate was' : 'certificates were';
    const them = renewed.count === 1 && !renewed.truncated ? 'it' : 'them';
    const where = them === 'it' ? 'its page' : 'their pages';
    return `${count} valid ${noun} renewed from this one. Revoking flags ${them} for review on ${where} and in Compliance; it does not revoke ${them}.`;
}

/**
 * The amber notice in the revocation dialog about the other live certificates over this
 * certificate's key, or null when the reason does not make the key compromised or there are none.
 * Between 20 and 40 words.
 */
export function sameKeyOnRevokeText(sameKey: RenewedOnRevoke | null | undefined, reason: string): string | null {
    if (!sameKey || sameKey.count === 0 || !revocationFlags(reason, sameKey.flagReasons)) return null;
    const one = sameKey.count === 1 && !sameKey.truncated;
    const count = sameKey.truncated ? `More than ${sameKey.count}` : String(sameKey.count);
    const them = one ? 'it' : 'them';
    return `${count} other valid ${one ? 'certificate certifies' : 'certificates certify'} this key. Revoking for ${reasonWords(reason)} flags ${them} for review on ${one ? 'its page' : 'their pages'} and in Compliance; it does not revoke ${them}.`;
}

/** The body of a clear request, or the reason it cannot be sent. */
export function clearBody(reason: string): { reason: string } | { error: string } {
    const text = reason.trim();
    if (!text) return { error: 'Say why the flag is cleared.' };
    if (text.length > CLEAR_REASON_MAX) return { error: `The reason is longer than ${CLEAR_REASON_MAX} characters.` };
    return { reason: text };
}
