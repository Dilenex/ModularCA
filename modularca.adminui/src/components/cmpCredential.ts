/**
 * Pure helpers behind the CMP shared-secret credential on the Enrollment Credentials page, and
 * the labels a credential row is known by.
 *
 * A CMP credential is an enrollment-token row that carries a reference value (the CMP
 * senderKID) and a PBMAC secret instead of a bearer token. The list endpoint deliberately
 * omits the secret and the token column for those rows, so the table needs a different
 * label for them, and the one-time panel after creation needs to hand the operator something
 * a client can run.
 */

export interface TokenRowLike {
    id?: string | null;
    token?: string | null;
    name?: string | null;
    usedForCmp?: boolean;
    cmpReferenceValue?: string | null;
    lastFourOfToken?: string | null;
}

/** True for rows that are CMP credentials rather than bearer tokens. */
export function isCmpCredentialRow(t: TokenRowLike): boolean {
    return t.usedForCmp === true;
}

/**
 * The short label the table shows in the Credential column. CMP rows show the reference value,
 * since the secret is never returned and the reference is what a client is configured with.
 * Bearer tokens show their row id: only a hash of the token is stored, so there is no token to
 * display after the moment it was created.
 */
export function tokenColumnLabel(t: TokenRowLike): string {
    if (isCmpCredentialRow(t)) {
        return `CMP · ${t.cmpReferenceValue || '(no reference)'}`;
    }
    return `Token ${rowIdPrefix(t)}`;
}

/** The drawer title for a row: its name when it has one, else what the Credential column shows. */
export function drawerTitle(t: TokenRowLike): string {
    if (t.name && t.name.trim()) return t.name.trim();
    if (isCmpCredentialRow(t)) {
        return `CMP credential ${t.cmpReferenceValue || ''}`.trim();
    }
    return `Token ${rowIdPrefix(t)}`;
}

/** The short, stable handle a bearer token row is identified by now that its value is gone. */
function rowIdPrefix(t: TokenRowLike): string {
    const id = t.id || '';
    return id ? `${id.substring(0, 8)}…` : '(unidentified)';
}

/**
 * The reference value must be usable as a CMP senderKID and as a shell argument. RFC 4210 puts
 * no constraint on it beyond being an octet string, but a value with whitespace or quotes
 * would need escaping in every client configuration that carries it.
 */
export function validateReferenceValue(value: string): string | null {
    const v = value.trim();
    if (v.length === 0) return 'Reference value is required.';
    if (v.length > 64) return 'Reference value must be 64 characters or fewer.';
    if (!/^[A-Za-z0-9._:@-]+$/.test(v)) return 'Use letters, digits, and . _ : @ - only.';
    return null;
}

/**
 * An initial-request command a device operator can paste, against the CA's CMP address as the
 * server gives it (on the public HTTPS name clients use, not the console's own address). The
 * secret is a placeholder: the panel shows it separately once, and a command line is the wrong
 * place for it. A visible placeholder stands in for an address the server could not give.
 */
export function buildOpensslCmpCommand(cmpAddress: string | null, referenceValue: string): string {
    return [
        'openssl cmp -cmd ir',
        `  -server ${cmpAddress || '<CMP address of the CA>'}`,
        `  -ref "${referenceValue}" -secret "pass:<shared secret>"`,
        '  -subject "/CN=device.example.test"',
        '  -newkey device.key -certout device.crt',
    ].join(' \\\n');
}
