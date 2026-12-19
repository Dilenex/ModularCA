/** A certificate profile a picker can offer. */
export interface CertProfileOption {
    id: string;
    name: string;
}

/**
 * The certificate profiles a request profile designates: its default first, then its allowed
 * list, none twice. The server refuses a request that names another one.
 */
export function designatedCertProfileIds(defaultId: string | null | undefined, allowedIds: string[] | null | undefined): string[] {
    const ids: string[] = [];
    for (const id of [defaultId, ...(allowedIds ?? [])]) {
        if (id && !ids.includes(id)) ids.push(id);
    }
    return ids;
}

/**
 * What an operator's picker offers: the designated profiles in their order when the request
 * profile designates any, every profile when it designates none.
 */
export function offeredCertProfiles<T extends CertProfileOption>(all: T[], designated: string[]): T[] {
    if (designated.length === 0) return all;
    return designated
        .map((id) => all.find((p) => p.id === id))
        .filter((p): p is T => !!p);
}

/**
 * The profile a picker holds after the request profile or the list changed: the request
 * profile's first designated one when it is offered; otherwise the current choice while it is
 * still offered; otherwise the first offered where the list is the designated one, and nothing
 * where it is every profile.
 */
export function settleCertProfile(current: string, offered: CertProfileOption[], designated: string[], offersEverything: boolean): string {
    const wanted = designated.find((id) => offered.some((p) => p.id === id));
    if (wanted) return wanted;
    if (offered.some((p) => p.id === current)) return current;
    return offersEverything ? '' : (offered[0]?.id ?? '');
}

/**
 * A picker's options in two groups, each in its own order: the ordinary ones, then the ones
 * `last` marks, which the picker lists after them under a label of their own.
 *
 * @param items The options, in the order the picker offers them.
 * @param last Whether an option belongs in the trailing group.
 */
export function groupLast<T>(items: readonly T[], last: (item: T) => boolean): { first: T[]; last: T[] } {
    return { first: items.filter((i) => !last(i)), last: items.filter(last) };
}

/** The label of the trailing group of the request profile picker: the request profiles a CA's protocols hold their requests to. */
export const PROTOCOL_PROFILES_GROUP = 'Protocol profiles';

/**
 * The request profiles a protocol of any listed CA holds its requests to (ACME, EST, SCEP, CMP),
 * read off the admin CA hierarchy (`/api/v1/admin/authorities/hierarchy`), whose rows carry `protocolConfigs`
 * with a `requestProfileId` and may nest their children. A console request may still name one;
 * the picker only lists them last.
 *
 * @param authorities The CA list as the API answers it: an array, or an object holding `items` or `authorities`.
 */
export function protocolRequestProfileIds(authorities: unknown): Set<string> {
    const ids = new Set<string>();
    const root = authorities as { items?: unknown; authorities?: unknown } | null;
    const list = Array.isArray(authorities) ? authorities : (root?.items ?? root?.authorities ?? []);
    const walk = (cas: unknown) => {
        if (!Array.isArray(cas)) return;
        for (const ca of cas) {
            for (const pc of Array.isArray(ca?.protocolConfigs) ? ca.protocolConfigs : []) {
                if (typeof pc?.requestProfileId === 'string' && pc.requestProfileId) ids.add(pc.requestProfileId);
            }
            walk(ca?.children);
        }
    };
    walk(list);
    return ids;
}
