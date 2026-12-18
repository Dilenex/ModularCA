import { KIND_TABS, TAB_PARAM, type KindTab } from '../sshPlaces';

/**
 * Paths for the six profile types: where each one lists on the Profiles page (an X.509 or SSH
 * tab, then a Certificate, Signing or Request tab inside it), its /profiles/<type>/new create
 * page and its /profiles/<type>/:id detail page. App.tsx, the list tabs and the detail pages all
 * build their links from here.
 */

/** The tabs inside X.509 and SSH, in display order. Certificate is the default. */
export const PROFILE_KINDS = ['Certificate', 'Signing', 'Request'] as const;
export type ProfileKindTab = typeof PROFILE_KINDS[number];

/** The query-string key the inner tab is carried in; the outer one is `tab`, as on the other X.509 / SSH pages. */
export const PROFILE_PARAM = 'profile';

export type ProfileType = 'cert' | 'signing' | 'request' | 'ssh-signing' | 'ssh-cert' | 'ssh-request';

/** The path segment that selects a create page instead of a stored profile. */
export const NEW_PROFILE_SEGMENT = 'new';

/** The query string that opens the list of `kind` and `tab`; the default tabs are left out. */
export function profileListSearch(kind: KindTab, tab: ProfileKindTab): URLSearchParams {
    const params = new URLSearchParams();
    if (kind !== KIND_TABS[0]) params.set(TAB_PARAM, kind);
    if (tab !== PROFILE_KINDS[0]) params.set(PROFILE_PARAM, tab);
    return params;
}

const listPath = (kind: KindTab, tab: ProfileKindTab) => {
    const search = profileListSearch(kind, tab).toString();
    return search ? `/profiles?${search}` : '/profiles';
};

export const PROFILE_TYPES: Record<ProfileType, { kind: KindTab; tab: ProfileKindTab; listPath: string; noun: string; listTitle: string }> = {
    'cert': { kind: 'X.509', tab: 'Certificate', listPath: listPath('X.509', 'Certificate'), noun: 'certificate profile', listTitle: 'Certificate Profiles' },
    'signing': { kind: 'X.509', tab: 'Signing', listPath: listPath('X.509', 'Signing'), noun: 'signing profile', listTitle: 'Signing Profiles' },
    'request': { kind: 'X.509', tab: 'Request', listPath: listPath('X.509', 'Request'), noun: 'request profile', listTitle: 'Request Profiles' },
    'ssh-signing': { kind: 'SSH', tab: 'Signing', listPath: listPath('SSH', 'Signing'), noun: 'SSH signing profile', listTitle: 'SSH Signing Profiles' },
    'ssh-cert': { kind: 'SSH', tab: 'Certificate', listPath: listPath('SSH', 'Certificate'), noun: 'SSH cert profile', listTitle: 'SSH Cert Profiles' },
    'ssh-request': { kind: 'SSH', tab: 'Request', listPath: listPath('SSH', 'Request'), noun: 'SSH request profile', listTitle: 'SSH Request Profiles' },
};

/** The profile type of an outer and an inner tab. */
export function profileTypeOf(kind: KindTab, tab: ProfileKindTab): ProfileType {
    const found = (Object.keys(PROFILE_TYPES) as ProfileType[]).find((t) => PROFILE_TYPES[t].kind === kind && PROFILE_TYPES[t].tab === tab);
    return found ?? 'cert';
}

/** The `tab` values of the page before it had X.509 and SSH tabs, which old links and bookmarks still carry. */
export const LEGACY_PROFILE_TABS: Readonly<Record<string, ProfileType>> = {
    'Certificate Profiles': 'cert',
    'Signing Profiles': 'signing',
    'Request Profiles': 'request',
    'SSH Signing': 'ssh-signing',
    'SSH Cert': 'ssh-cert',
    'SSH Request': 'ssh-request',
};

/** Whether the address is an old one (`?tab=Signing Profiles`), which the page rewrites. */
export const isLegacyProfileSearch = (search: URLSearchParams): boolean =>
    Object.prototype.hasOwnProperty.call(LEGACY_PROFILE_TABS, search.get(TAB_PARAM) ?? '');

/** The profile type an address asks for: an old `tab` value, or the outer and inner tabs; unknown values read as the defaults. */
export function profileTypeFromSearch(search: URLSearchParams): ProfileType {
    const tab = search.get(TAB_PARAM) ?? '';
    if (isLegacyProfileSearch(search)) return LEGACY_PROFILE_TABS[tab];
    const kind: KindTab = (KIND_TABS as readonly string[]).includes(tab) ? (tab as KindTab) : KIND_TABS[0];
    const inner = search.get(PROFILE_PARAM) ?? '';
    const profile: ProfileKindTab = (PROFILE_KINDS as readonly string[]).includes(inner) ? (inner as ProfileKindTab) : PROFILE_KINDS[0];
    return profileTypeOf(kind, profile);
}

/** The route pattern of a type's create page; declared before the `:id` route. */
export const profileNewRoute = (type: ProfileType) => `/profiles/${type}/${NEW_PROFILE_SEGMENT}`;

/** The route pattern of a type's detail page. */
export const profileDetailRoute = (type: ProfileType) => `/profiles/${type}/:id`;

/** A link to a type's create page. */
export const profileNewPath = profileNewRoute;

/** A link to one stored profile. */
export const profileDetailPath = (type: ProfileType, id: string) => `/profiles/${type}/${encodeURIComponent(id)}`;

/** The breadcrumbs of a profile's page: Profiles, the type's list, the page. */
export const profileBreadcrumbs = (type: ProfileType, title: string) => [
    { label: 'Profiles', to: PROFILE_TYPES[type].listPath },
    { label: PROFILE_TYPES[type].listTitle, to: PROFILE_TYPES[type].listPath },
    { label: title },
];
