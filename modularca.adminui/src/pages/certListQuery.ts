import type { TableQueryValues } from '@shared/tableQuery';

/**
 * The status filter of the Leaf Certificates list, kept out of React so the default rule can be
 * tested.
 *
 * The page opens on active certificates, but only an address with no filter at all gets that
 * default. An address that carries any filter and no status means every status, so the links
 * other pages make (search=, caId=, notAfterFrom= ...) keep the meaning they always had.
 * `status=all` names every status explicitly, for a link with no other filter and for the
 * status box, so choosing "Any" survives a reload.
 */

/** The statuses the list filters by; `all` is every status. */
export const CERT_LIST_STATUSES = ['all', 'active', 'revoked', 'expired', 'expiring', 'alert'] as const;
export type CertListStatus = typeof CERT_LIST_STATUSES[number];

/** The query keys that narrow the list. Page, page size, sort and the status itself are not among them. */
export const CERT_LIST_FILTER_KEYS = [
    'search', 'replaced', 'restored', 'serial', 'san', 'issuer', 'caId', 'keyAlgorithm',
    'notAfterFrom', 'notAfterTo', 'issuedFrom', 'issuedTo',
] as const;

/** What the list keeps in the URL. The status is empty until the address or the reader names one. */
export const CERT_LIST_QUERY_DEFAULTS: TableQueryValues = {
    page: '1', pageSize: '20', sort: '-notBefore',
    search: '', status: '', replaced: '', restored: '', serial: '', san: '', issuer: '', caId: '', keyAlgorithm: '',
    notAfterFrom: '', notAfterTo: '', issuedFrom: '', issuedTo: '',
};

const isStatus = (value: string): value is CertListStatus => (CERT_LIST_STATUSES as readonly string[]).includes(value);

/**
 * Whether the query carries a filter. A CA filter that only repeats the console's CA scope is
 * not one: the page writes it into the address itself when the scope is pinned to a CA.
 *
 * @param q The list's query values.
 * @param scopeCaId The CA the console scope is pinned to, or null.
 */
export function hasCertListFilter(q: TableQueryValues, scopeCaId: string | null = null): boolean {
    return CERT_LIST_FILTER_KEYS.some((key) => {
        const value = q[key] ?? '';
        if (!value) return false;
        return !(key === 'caId' && scopeCaId && value === scopeCaId);
    });
}

/**
 * The status the list shows: the one the address names; otherwise `active` for an address with
 * no filter, and every status for one with a filter. An unknown status reads as none named.
 *
 * @param q The list's query values.
 * @param scopeCaId The CA the console scope is pinned to, or null.
 */
export function effectiveCertStatus(q: TableQueryValues, scopeCaId: string | null = null): CertListStatus {
    const named = (q.status ?? '').toLowerCase();
    if (isStatus(named)) return named;
    return hasCertListFilter(q, scopeCaId) ? 'all' : 'active';
}

/**
 * A change to the list's query with the status written out when the address named none, so a
 * filter typed on the plain page does not turn its active default into every status. Changes to
 * the page, page size or sort alone, and changes that name the status, pass unchanged.
 *
 * @param q The list's query values before the change.
 * @param patch The change.
 * @param scopeCaId The CA the console scope is pinned to, or null.
 */
export function withStatusKept(q: TableQueryValues, patch: Partial<TableQueryValues>, scopeCaId: string | null = null): Partial<TableQueryValues> {
    if ('status' in patch || isStatus((q.status ?? '').toLowerCase())) return patch;
    const touchesFilter = Object.keys(patch).some((key) => (CERT_LIST_FILTER_KEYS as readonly string[]).includes(key) && (patch[key] ?? '') !== (q[key] ?? ''));
    return touchesFilter ? { ...patch, status: effectiveCertStatus(q, scopeCaId) } : patch;
}

/**
 * The list's query as a saved view keeps it: the status always written out, so a view applies
 * the status it was saved with whatever else it holds.
 *
 * @param q The list's query values.
 * @param scopeCaId The CA the console scope is pinned to, or null.
 */
export function certListViewValues(q: TableQueryValues, scopeCaId: string | null = null): TableQueryValues {
    return { ...q, status: effectiveCertStatus(q, scopeCaId) };
}

/**
 * The status a saved view applies. Views saved before the active default wrote no status for
 * every status, so a view without one still means every status.
 *
 * @param viewStatus The view's status, or null when it holds none.
 */
export function savedViewStatus(viewStatus: string | null): CertListStatus {
    const named = (viewStatus ?? '').toLowerCase();
    return isStatus(named) ? named : 'all';
}

/**
 * Whether the list shows less than every certificate in the scope: a status other than every
 * status (the active default included), or any other filter. The table's title says so beside
 * its count, so a count lower than the Dashboard's reads as filtered rather than wrong.
 *
 * @param q The list's query values.
 * @param scopeCaId The CA the console scope is pinned to, or null.
 */
export function certListFiltered(q: TableQueryValues, scopeCaId: string | null = null): boolean {
    return effectiveCertStatus(q, scopeCaId) !== 'all' || hasCertListFilter(q, scopeCaId);
}

/**
 * The certificate table's title: "Certificates". While a filter narrows the list
 * (`certListFiltered`) and the count of every certificate in the scope is not known to set beside
 * its own ("3 of 4"), it is marked "· filtered" instead.
 *
 * @param filtered Whether a filter narrows the list.
 * @param unfilteredKnown Whether the count of every certificate in the scope is known.
 */
export function certListTitle(filtered: boolean, unfilteredKnown = false): string {
    return filtered && !unfilteredKnown ? 'Certificates · filtered' : 'Certificates';
}

/**
 * The query that counts every certificate in the scope, of every status and under no other
 * filter, for the title's "3 of 4": one row is asked for, and the answer's total is the count.
 *
 * @param scopeCaId The CA the console scope is pinned to, or null.
 * @param scopeSpaceId The space the console scope names when no CA is pinned, or null.
 */
export function certListUnfilteredQuery(scopeCaId: string | null, scopeSpaceId: string | null): string {
    const params = new URLSearchParams({ page: '1', pageSize: '1' });
    if (scopeCaId) params.set('caId', scopeCaId);
    else if (scopeSpaceId) params.set('spaceId', scopeSpaceId);
    return params.toString();
}
