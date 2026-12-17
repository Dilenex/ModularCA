/**
 * The subject alternative names of a certificate as the side panel lists them, one to a line:
 * each name as stored ("DNS:www.example.com"), trimmed, blanks left out. Accepts the list the
 * server sends, a JSON string of it, or `{ type, value }` entries.
 *
 * @param raw The names as the certificate row carries them.
 */
export function sanLines(raw: unknown): string[] {
    let list: unknown = raw;
    if (typeof raw === 'string') {
        try { list = JSON.parse(raw); } catch { list = raw.split(','); }
    }
    if (!Array.isArray(list)) return [];
    return list
        .map((entry) => {
            if (typeof entry === 'string') return entry.trim();
            if (entry && typeof entry === 'object' && 'value' in entry) {
                const { type, value } = entry as { type?: unknown; value?: unknown };
                const v = String(value ?? '').trim();
                return v && type ? `${String(type)}:${v}` : v;
            }
            return '';
        })
        .filter((s) => s.length > 0);
}
