import {
    AUTHORITIES, CA_AUDIT, CA_MANAGE, CEREMONIES, COMPLIANCE, ENROLLMENT_CREDENTIALS, GROUP_MANAGE, SYSTEM_ADMIN, SYSTEM_OPERATOR, USER_MANAGE,
    type Gate,
} from './gates';

/**
 * The gate of each console page a link may point at, by route prefix, as App.tsx guards it. A
 * page reachable from a page someone else can open (a dashboard, a report) offers a link only to
 * who passes this gate; anyone else sees the words without the link. The longest prefix wins, so
 * a CA's own page (`/authorities/manage/<id>`, CA_MANAGE) is told from the Authorities list.
 */
const PREFIX_GATES: ReadonlyArray<readonly [string, Gate]> = [
    ['/authorities/manage/', CA_MANAGE],
    ['/authorities/manage', AUTHORITIES],
    ['/authorities/protocols', CA_MANAGE],
    ['/authorities/windows', CA_MANAGE],
    ['/distribution', CA_MANAGE],
    ['/profiles', CA_MANAGE],
    ['/acme', CA_MANAGE],
    ['/intel/compliance', COMPLIANCE],
    ['/ceremonies', CEREMONIES],
    ['/notifications', SYSTEM_OPERATOR],
    ['/audit', CA_AUDIT],
    ['/enrollment', ENROLLMENT_CREDENTIALS],
    ['/users', USER_MANAGE],
    ['/groups', GROUP_MANAGE],
    ['/roles', SYSTEM_ADMIN],
    ['/health', SYSTEM_ADMIN],
    ['/settings', SYSTEM_ADMIN],
    ['/spaces', SYSTEM_ADMIN],
    ['/whitelists', SYSTEM_ADMIN],
    ['/backup', SYSTEM_ADMIN],
    ['/schedules', SYSTEM_ADMIN],
    ['/webtls', SYSTEM_ADMIN],
    ['/update', SYSTEM_ADMIN],
];

/**
 * The gate of the page `to` opens, or undefined for a page every signed-in reader may open (or
 * one this table does not know). The query and the fragment are not part of the route.
 */
export function gateOfPath(to: string): Gate | undefined {
    const path = to.split(/[?#]/, 1)[0];
    let best: readonly [string, Gate] | undefined;
    for (const entry of PREFIX_GATES) {
        const [prefix] = entry;
        const matches = prefix.endsWith('/') ? path.startsWith(prefix) : path === prefix || path.startsWith(`${prefix}/`);
        if (matches && (!best || prefix.length > best[0].length)) best = entry;
    }
    return best?.[1];
}

/**
 * Whether a reader may open the page `to` opens, by its gate (`gateOfPath`) as `allows` (the scope
 * context's) judges it. A page every signed-in reader may open always passes.
 */
export function mayOpenPath(allows: (gate: Gate | undefined) => boolean, to: string): boolean {
    return allows(gateOfPath(to));
}
