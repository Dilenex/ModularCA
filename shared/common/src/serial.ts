/**
 * A certificate serial number as people read it: whole octets (`02C06…`), the form OpenSSL and
 * most other tools print. Since 0.4.6 the server stores and returns serials in that form, so
 * this changes nothing for a serial from the API. It still adds the leading zero to a serial in
 * the minimal form of 0.4.5 and earlier (`2C06…`), which an old audit record or a saved link
 * may carry.
 *
 * The server takes either form, in either case, wherever a serial is sent to it.
 *
 * Not for SSH certificate serials, which are decimal numbers.
 */
export function displaySerial(serial: string | null | undefined): string {
    if (!serial) return '';
    if (!/^[0-9a-fA-F]+$/.test(serial)) return serial;
    return serial.length % 2 === 1 ? `0${serial}` : serial;
}

/**
 * A serial as a list column shows it: the first 8 and the last 4 characters of the whole-octet
 * form (`displaySerial`) around an ellipsis. A serial of 13 characters or fewer is shown whole,
 * since shortening it saves nothing. The full value goes in the cell's title.
 */
export function shortSerial(serial: string | null | undefined): string {
    const full = displaySerial(serial);
    return full.length > 13 ? `${full.slice(0, 8)}…${full.slice(-4)}` : full;
}

/**
 * Reads the serial number out of a PEM certificate so a page can land on the certificate it
 * just issued: the issue endpoint answers with the PEM only (no serial), and the certificate
 * routes are keyed by serial. DER walk: Certificate ::= SEQUENCE { tbsCertificate SEQUENCE {
 * [0] version OPTIONAL, serialNumber INTEGER, ... } }. The result is uppercase hex in whole
 * octets without the zero octet DER puts in front of a serial whose top bit is set, which is how
 * the CA formats serials. Null on anything unexpected; the caller then falls back to the request
 * list.
 */
export function serialFromPem(pem: unknown): string | null {
    if (typeof pem !== 'string') return null;
    const b64 = pem.replace(/-----(BEGIN|END)[^-]*-----/g, '').replace(/\s+/g, '');
    let bytes: Uint8Array;
    try { bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0)); } catch { return null; }
    const header = (pos: number): { tag: number; len: number; hl: number } | null => {
        if (pos + 1 >= bytes.length) return null;
        const tag = bytes[pos];
        let len = bytes[pos + 1];
        let hl = 2;
        if (len & 0x80) {
            const n = len & 0x7f;
            if (n === 0 || n > 4 || pos + 2 + n > bytes.length) return null;
            len = 0;
            for (let i = 0; i < n; i++) len = len * 256 + bytes[pos + 2 + i];
            hl = 2 + n;
        }
        return { tag, len, hl };
    };
    let p = 0;
    let h = header(p);
    if (!h || h.tag !== 0x30) return null;      // Certificate
    p += h.hl;
    h = header(p);
    if (!h || h.tag !== 0x30) return null;      // tbsCertificate
    p += h.hl;
    h = header(p);
    if (h && h.tag === 0xa0) { p += h.hl + h.len; h = header(p); }   // [0] version
    if (!h || h.tag !== 0x02 || p + h.hl + h.len > bytes.length) return null;   // serialNumber
    const hex = Array.from(bytes.slice(p + h.hl, p + h.hl + h.len)).map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
    return hex.replace(/^(00)+(?=..)/, '') || null;
}
