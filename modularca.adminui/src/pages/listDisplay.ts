/**
 * How the certificate and CA lists show a distinguished name, a fingerprint and a date. No JSX,
 * so the web tests can cover it.
 */

/** One attribute of a DN, with its value unescaped. */
export interface DnAttribute {
    type: string;
    value: string;
}

/** Attribute names that mean common name: the keyword in any case, or its OID. */
const COMMON_NAME_TYPES = new Set(['cn', 'commonname', '2.5.4.3', 'oid.2.5.4.3']);

const HEX_PAIR = /^[0-9a-fA-F]{2}$/;

/**
 * Splits a DN string (`CN=a\,b+UID=x,O=Org`) into its RDNs, each a list of attributes. Honors
 * backslash escapes (`\,`, `\+`, `\2C` and UTF-8 byte escapes such as `\C3\A9`), double-quoted
 * values, `+` between the attributes of a multi-valued RDN and `;` as an RDN separator. Values are
 * trimmed of unescaped surrounding space. Never throws.
 */
export function parseDn(dn: string): DnAttribute[][] {
    const rdns: DnAttribute[][] = [];
    let rdn: DnAttribute[] = [];
    let type = '';
    let value = '';
    let inValue = false;
    let quoted = false;
    let bytes: number[] = [];

    const flushBytes = () => {
        if (bytes.length === 0) return;
        value += new TextDecoder().decode(new Uint8Array(bytes));
        bytes = [];
    };
    const endAttribute = () => {
        flushBytes();
        const t = type.trim();
        if (t || value.trim()) rdn.push({ type: t, value: value.trim() });
        type = ''; value = ''; inValue = false; quoted = false;
    };
    const endRdn = () => {
        endAttribute();
        if (rdn.length > 0) rdns.push(rdn);
        rdn = [];
    };

    for (let i = 0; i < dn.length; i++) {
        const ch = dn[i];
        if (!inValue) {
            if (ch === '=') inValue = true;
            else if (ch === ',' || ch === ';') endRdn();
            else if (ch === '+') endAttribute();
            else type += ch;
            continue;
        }
        if (ch === '\\' && i + 1 < dn.length) {
            const pair = dn.slice(i + 1, i + 3);
            if (HEX_PAIR.test(pair)) { bytes.push(parseInt(pair, 16)); i += 2; }
            else { flushBytes(); value += dn[i + 1]; i += 1; }
            continue;
        }
        flushBytes();
        if (ch === '"') { quoted = !quoted; continue; }
        if (!quoted && (ch === ',' || ch === ';')) { endRdn(); continue; }
        if (!quoted && ch === '+') { endAttribute(); continue; }
        value += ch;
    }
    endRdn();
    return rdns;
}

/**
 * The common name of a DN: the first non-empty CN attribute in the order written, `CN`, `cn`,
 * `commonName` or OID 2.5.4.3, unescaped. Null when the DN is empty or has no CN.
 */
export function commonNameOf(dn: string | null | undefined): string | null {
    if (!dn) return null;
    for (const rdn of parseDn(dn))
        for (const attr of rdn)
            if (COMMON_NAME_TYPES.has(attr.type.toLowerCase()) && attr.value) return attr.value;
    return null;
}

/** What a list cell shows for a DN: its common name, or the DN itself when it has none. */
export function dnDisplayName(dn: string | null | undefined): string {
    return commonNameOf(dn) ?? (dn || '');
}

/**
 * The SHA-256 fingerprint in a certificate row's `thumbprints`, a JSON object keyed by hash
 * name (`{"SHA 1": "…", "SHA 256": "…"}`), as upper-case hex without separators. Accepts the key
 * written `SHA 256`, `SHA-256` or `SHA256` in any case, and the object already parsed. Null when
 * there is none.
 */
export function sha256Fingerprint(thumbprints: unknown): string | null {
    let obj: unknown = thumbprints;
    if (typeof thumbprints === 'string') {
        if (!thumbprints.trim()) return null;
        try { obj = JSON.parse(thumbprints); } catch { return null; }
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    for (const [key, raw] of Object.entries(obj as Record<string, unknown>)) {
        if (key.replace(/[\s_-]/g, '').toLowerCase() !== 'sha256' || typeof raw !== 'string') continue;
        const hex = raw.replace(/[\s:]/g, '').toUpperCase();
        return /^[0-9A-F]{64}$/.test(hex) ? hex : null;
    }
    return null;
}

/**
 * Every fingerprint in a certificate row's `thumbprints`, in the order stored, for one field each.
 * Null when there is none or the text is not a JSON object.
 */
export function thumbprintRows(thumbprints: unknown): { hash: string; value: string }[] | null {
    let obj: unknown = thumbprints;
    if (typeof thumbprints === 'string') {
        try { obj = JSON.parse(thumbprints); } catch { return null; }
    }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return null;
    const rows = Object.entries(obj as Record<string, unknown>).map(([hash, value]) => ({ hash, value: String(value) }));
    return rows.length > 0 ? rows : null;
}

/**
 * The day an instant falls on where the reader is ("Dec 12, 2051"), as every list and detail page
 * shows a certificate's dates. `missing` for a missing or unreadable date.
 */
export function localDay(value: string | null | undefined, missing = '-'): string {
    if (!value) return missing;
    const d = new Date(value);
    return Number.isNaN(d.getTime()) ? missing : d.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
}

/**
 * A date as a list column shows it. More than a year from `now`, either way, the date alone
 * ("Dec 12, 2126"): the time of day says nothing at that distance. Within a year, the date and
 * the time ("Mar 3, 2027, 09:15 AM"). `-` for a missing or unreadable date.
 */
export function listDate(value: string | Date | null | undefined, now: Date = new Date()): string {
    if (!value) return '-';
    const d = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(d.getTime())) return '-';
    const yearAhead = new Date(now); yearAhead.setFullYear(now.getFullYear() + 1);
    const yearBack = new Date(now); yearBack.setFullYear(now.getFullYear() - 1);
    const far = d > yearAhead || d < yearBack;
    return d.toLocaleDateString('en-US', far
        ? { year: 'numeric', month: 'short', day: 'numeric' }
        : { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}
