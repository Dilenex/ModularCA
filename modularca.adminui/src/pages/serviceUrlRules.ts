/*
 * What the console says about a CA's public base URL. The server's rule (PublicBaseUrlRules) is
 * the real one; this mirrors it so the form can say what is wrong before the save, and adds the
 * two warnings the server does not refuse: no URL at all, and https.
 */

/** Why the server refuses `url` as a public base URL, or null when it takes it. Empty is taken. */
export function publicBaseUrlProblem(url: string | null | undefined): string | null {
    const text = (url ?? '').trim();
    if (text === '') return null;
    let parsed: URL;
    try {
        parsed = new URL(text);
    } catch {
        return 'Not an absolute URL. Enter one like http://pki.example.com.';
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return `It must start with http:// or https://, not ${parsed.protocol}//.`;
    if (!parsed.hostname) return 'It has no host name.';
    if (parsed.username || parsed.password) return 'It must not carry a user name or password.';
    if (parsed.search || text.includes('?')) return 'It must not have a query (?...): the CRL, OCSP and CA paths are added after it.';
    if (parsed.hash || text.includes('#')) return 'It must not have a fragment (#...): the CRL, OCSP and CA paths are added after it.';
    return null;
}

/** A warning about a URL the server takes but that will not serve relying parties well, or null. */
export function publicBaseUrlWarning(url: string | null | undefined, emptyMeans: 'none' | 'inherit' = 'none'): string | null {
    const text = (url ?? '').trim();
    if (text === '')
        return emptyMeans === 'none'
            ? 'With no public base URL, certificates this CA issues carry no CRL, OCSP or CA certificate address, and relying parties cannot check their revocation.'
            : null;
    if (/^https:/i.test(text))
        return 'Use http. A relying party fetching a CRL or OCSP answer over https has to validate a TLS certificate first, which may itself need that CRL.';
    return null;
}
