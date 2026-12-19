/**
 * What the public pages show of a CA from GET /api/v1/public/ca. No JSX, so the web tests can
 * cover it.
 */

/** One CA as the anonymous list gives it. */
export interface PublicCa {
    name?: string | null;
    label?: string | null;
    type?: string | null;
    isRoot?: boolean;
    serialNumber: string;
    subjectDN?: string | null;
    issuer?: string | null;
    notBefore?: string | null;
    notAfter?: string | null;
    keyAlgorithm?: string | null;
    keySize?: string | null;
    signatureAlgorithm?: string | null;
    sha256Fingerprint?: string | null;
    lastCrlGenerated?: string | null;
    crlNumber?: number | null;
    crlThisUpdate?: string | null;
    crlNextUpdate?: string | null;
    crlStale?: boolean;
    /** How many revoked certificates the current full CRL lists; null when unknown. */
    crlEntryCount?: number | null;
    /** The fixed interval of the CA's enabled full CRL schedule, in minutes; null when none is on. */
    crlIntervalMinutes?: number | null;
    deltaCrlAvailable?: boolean;
    cdpUrls?: string[] | null;
    ocspUrls?: string[] | null;
    caIssuerUrls?: string[] | null;
}

/** The array the endpoint answers, or the `items` of an envelope; empty for anything else. */
export function caList(data: unknown): PublicCa[] {
    if (Array.isArray(data)) return data as PublicCa[];
    const items = (data as { items?: unknown } | null)?.items;
    return Array.isArray(items) ? (items as PublicCa[]) : [];
}

/**
 * The attributes of a DN string (`CN=a\,b,O=Org`), in the order written, with values unescaped.
 * Honors backslash escapes (UTF-8 hex pairs too), double-quoted values, and `+` and `;` as separators. Never throws.
 */
export function dnAttributes(dn: string): { type: string; value: string }[] {
    const out: { type: string; value: string }[] = [];
    let type = '';
    let value = '';
    let inValue = false;
    let quoted = false;
    let bytes: number[] = [];
    const flush = () => {
        if (bytes.length === 0) return;
        value += new TextDecoder().decode(new Uint8Array(bytes));
        bytes = [];
    };
    const end = () => {
        flush();
        if (type.trim() || value.trim()) out.push({ type: type.trim(), value: value.trim() });
        type = ''; value = ''; inValue = false; quoted = false;
    };
    for (let i = 0; i < dn.length; i++) {
        const ch = dn[i];
        if (!inValue) {
            if (ch === '=') inValue = true;
            else if (ch === ',' || ch === ';' || ch === '+') end();
            else type += ch;
            continue;
        }
        if (ch === '\\' && i + 1 < dn.length) {
            const pair = dn.slice(i + 1, i + 3);
            if (/^[0-9a-fA-F]{2}$/.test(pair)) { bytes.push(parseInt(pair, 16)); i += 2; }
            else { flush(); value += dn[i + 1]; i += 1; }
            continue;
        }
        flush();
        if (ch === '"') { quoted = !quoted; continue; }
        if (!quoted && (ch === ',' || ch === ';' || ch === '+')) { end(); continue; }
        value += ch;
    }
    end();
    return out;
}

function attribute(dn: string | null | undefined, types: string[]): string | null {
    if (!dn) return null;
    for (const a of dnAttributes(dn))
        if (types.includes(a.type.toLowerCase()) && a.value) return a.value;
    return null;
}

/** The common name of a DN, or null when it has none. */
export function commonName(dn: string | null | undefined): string | null {
    return attribute(dn, ['cn', 'commonname', '2.5.4.3', 'oid.2.5.4.3']);
}

/** The organization (O) of a DN, or null when it has none. */
export function organization(dn: string | null | undefined): string | null {
    return attribute(dn, ['o', 'organizationname', '2.5.4.10', 'oid.2.5.4.10']);
}

/** What leads a CA's entry: its common name, else its name, else its serial. */
export function caDisplayName(ca: PublicCa): string {
    return commonName(ca.subjectDN) ?? (ca.name || ca.serialNumber);
}

/**
 * The fragment that names a CA's entry on the CA Certificates page, from its name (a URL-safe
 * label) or its serial, e.g. `ca-ca3-root`.
 */
export function caAnchor(ca: PublicCa): string {
    const key = (ca.label || ca.name || ca.serialNumber || '').toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '');
    return `ca-${key || 'unnamed'}`;
}

/** The address of a CA's entry on the CA Certificates page, which opens it. */
export function caEntryLink(ca: PublicCa): { pathname: string; hash: string } {
    return { pathname: '/certificates', hash: `#${caAnchor(ca)}` };
}

/**
 * Whether a CA's entry on the CA Certificates page starts open: when it is the only CA listed,
 * or when the address names it (`hash`, with or without its `#`).
 */
export function startsExpanded(ca: PublicCa, listed: number, hash: string): boolean {
    return listed === 1 || hash.replace(/^#/, '') === caAnchor(ca);
}

/** Whether any listed CA is an intermediate, which the CA Certificates intro then explains. */
export function listsIntermediate(cas: PublicCa[]): boolean {
    return cas.some((c) => c.isRoot === false);
}

/**
 * The two lines of the header's brand: whose CA this is with "Certificate Authority" under it,
 * or, when that is not known, "Certificate Authority" with "Public pages" under it.
 */
export function brandLines(owner: string | null): { title: string; subtitle: string } {
    return owner ? { title: owner, subtitle: FALLBACK_HEADING } : { title: FALLBACK_HEADING, subtitle: 'Public pages' };
}

/** The brand badge: the initials of the first two words of whose CA this is, or "CA". */
export function brandInitials(owner: string | null): string {
    const words = (owner ?? '').split(/[^\p{L}\p{N}]+/u).filter(Boolean);
    const initials = words.slice(0, 2).map((w) => [...w][0].toUpperCase()).join('');
    return initials || 'CA';
}

/**
 * How often a CA's CRL is refreshed, from its schedule's interval in minutes: "Refreshed every
 * 30 minutes", "every hour", "every 6 hours", "every day", "every week", "every 2 days". Null
 * when the list gives no interval.
 */
export function refreshText(minutes: number | null | undefined): string | null {
    if (typeof minutes !== 'number' || !Number.isInteger(minutes) || minutes < 1) return null;
    const every = (n: number, unit: string) => `Refreshed every ${n === 1 ? unit : `${n} ${unit}s`}`;
    if (minutes === 10080) return 'Refreshed every week';
    if (minutes % 1440 === 0) return every(minutes / 1440, 'day');
    if (minutes % 60 === 0) return every(minutes / 60, 'hour');
    return every(minutes, 'minute');
}

/** The count of a CRL's entries, "1 certificate revoked", or null when the list gives none. */
export function revokedText(count: number | null | undefined): string | null {
    if (typeof count !== 'number' || !Number.isInteger(count) || count < 0) return null;
    if (count === 0) return 'No certificates revoked';
    return `${count.toLocaleString('en-US')} ${count === 1 ? 'certificate' : 'certificates'} revoked`;
}

/** Roots first, since a root is what gets installed; the server's order otherwise. */
export function rootsFirst(cas: PublicCa[]): PublicCa[] {
    return [...cas].sort((a, b) => Number(b?.isRoot === true) - Number(a?.isRoot === true));
}

/**
 * Whose CA this is, from the certificates themselves: the organization every listed root names,
 * or, with no shared organization, the common name of the only root. Null when neither says.
 * Roots are those marked so, or every CA when none is.
 */
export function ownerName(cas: PublicCa[]): string | null {
    const roots = cas.some((c) => c.isRoot === true) ? cas.filter((c) => c.isRoot === true) : cas;
    if (roots.length === 0) return null;
    const orgs = new Set(roots.map((r) => organization(r.subjectDN)));
    if (orgs.size === 1) {
        const [org] = orgs;
        if (org) return org;
    }
    return roots.length === 1 ? commonName(roots[0].subjectDN) : null;
}

/** The heading the home page leads with: whose CA it is, or what it is when that is not known. */
export const FALLBACK_HEADING = 'Certificate Authority';

/** The first address of a list the endpoint gives, or null. */
export function firstAddress(urls: string[] | null | undefined): string | null {
    return Array.isArray(urls) && typeof urls[0] === 'string' && urls[0] ? urls[0] : null;
}

/** Whether a delta CRL link should be offered: only when the endpoint says a current one exists. */
export function offersDeltaCrl(ca: PublicCa): boolean {
    return ca.deltaCrlAvailable === true;
}

/** The page headings by route, which the tab titles repeat. */
export const PAGE_HEADINGS: ReadonlyArray<readonly [string, string]> = [
    ['/certificates', 'CA Certificates'],
    ['/crl', 'CRL Downloads'],
];

/**
 * The tab title of a page: its heading, followed by whose CA it is when known. The home page's
 * heading is whose CA it is. A path that is no page is "Page not found".
 */
export function tabTitle(pathname: string, owner: string | null): string {
    const path = pathname.replace(/\/+$/, '') || '/';
    if (path === '/') return owner ?? FALLBACK_HEADING;
    const heading = PAGE_HEADINGS.find(([p]) => p === path)?.[1] ?? 'Page not found';
    return owner ? `${heading} · ${owner}` : heading;
}
