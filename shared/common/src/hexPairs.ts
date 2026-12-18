/**
 * The byte pairs of a colon-separated hex value such as a fingerprint ("AB:CD:EF"), or null for
 * any other text. A view that wraps such a value breaks it between pairs, never inside one.
 */
export function colonHexPairs(text: string): string[] | null {
    const value = text.trim();
    return /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2})+$/.test(value) ? value.split(':') : null;
}
