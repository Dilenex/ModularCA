import { displaySerial } from '@shared/serial';

/**
 * Whether the reissue dialog's subject differs from the certificate's: each field compared
 * trimmed and ignoring the case of the ASCII letters A to Z only, as the server compares these
 * fields, so retyping a value is not a change and a look-alike letter (a dotless i, a Kelvin sign)
 * is.
 */
export function subjectEdited<K extends string>(
    original: Readonly<Record<K, string>>,
    edited: Readonly<Record<K, string>>,
    fields: readonly K[],
): boolean {
    const fold = (value: string | undefined) => (value ?? '').trim().replace(/[a-z]/g, (c) => c.toUpperCase());
    return fields.some((field) => fold(original[field]) !== fold(edited[field]));
}

/** The notice the reissue dialog shows once a name was changed: such a reissue may wait for an approver. */
export const CHANGED_NAMES_NOTICE =
    "You changed the names. If this certificate's profiles need an approver for requests made by hand, "
    + 'this stores a request for approval and the current certificate stays valid until the replacement is issued; otherwise it is reissued now.';

/** What the console says of a certificate reissued at once: its new serial, when the answer names it. */
export const reissuedText = (result: { serialNumber?: string | null } | null | undefined): string =>
    result?.serialNumber ? `Reissued, new serial ${displaySerial(result.serialNumber)}` : 'Reissued';
