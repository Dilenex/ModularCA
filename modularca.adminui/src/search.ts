import { CA_MANAGE, CERT_VIEW, USER_MANAGE, type Gate } from './gates';

/**
 * Page matching for the global search. Pure, so the test project covers it.
 *
 * A page matches when every word of the query appears in its name, its keywords or its
 * section; results are ordered by how early the first query word appears in the name, then by
 * whether the name starts with the query, so "cert" lists "Certificates" before "Trust
 * Anchors" (whose keywords mention certificates).
 */
export interface SearchablePage {
    name: string;
    path: string;
    section: string;
    keywords?: string[];
}

export interface PageHit extends SearchablePage {
    score: number;
}

/** Which record searches the viewer has, beside the page search everyone has. */
export interface RecordSearches {
    certificates: boolean;
    cas: boolean;
    users: boolean;
}

/** The record searches a viewer has in the console: each needs the gate of the page it opens. */
export function recordSearches(allows: (gate: Gate) => boolean): RecordSearches {
    return { certificates: allows(CERT_VIEW), cas: allows(CA_MANAGE), users: allows(USER_MANAGE) };
}

/**
 * The search box's placeholder: pages always, then only the records this viewer's search
 * actually looks up, so it never promises users to someone who cannot search them.
 */
export function searchPlaceholder(records: RecordSearches): string {
    const kinds = ['pages', records.certificates && 'certificates', records.cas && 'CAs', records.users && 'users'].filter(Boolean);
    return `Search ${kinds.join(', ')}…  (Ctrl+K)`;
}

export function searchPages<T extends SearchablePage>(pages: T[], query: string, limit = 8): Array<T & PageHit> {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    if (words.length === 0) return [];
    const hits: Array<T & PageHit> = [];
    for (const page of pages) {
        const name = page.name.toLowerCase();
        const haystack = [name, page.section.toLowerCase(), ...(page.keywords ?? []).map(k => k.toLowerCase())].join(' ');
        if (!words.every(w => haystack.includes(w))) continue;
        const firstInName = name.indexOf(words[0]);
        // Lower is better: a name hit beats a keyword-only hit, and an earlier name hit beats a later one.
        const score = firstInName === -1 ? 1000 : firstInName === 0 ? 0 : 1 + firstInName;
        hits.push({ ...page, score });
    }
    return hits.sort((a, b) => a.score - b.score || a.name.localeCompare(b.name)).slice(0, limit);
}
