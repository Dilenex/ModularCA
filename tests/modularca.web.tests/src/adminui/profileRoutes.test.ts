import { describe, expect, it } from 'vitest';
import {
    LEGACY_PROFILE_TABS, NEW_PROFILE_SEGMENT, PROFILE_KINDS, PROFILE_PARAM, PROFILE_TYPES, isLegacyProfileSearch, profileBreadcrumbs,
    profileDetailPath, profileDetailRoute, profileListSearch, profileNewRoute, profileTypeFromSearch, profileTypeOf,
    type ProfileType,
} from '@adminui/pages/profiles/profileRoutes';
import { KIND_TABS } from '@adminui/pages/sshPlaces';

/**
 * The paths App.tsx registers for the profile pages and the links the list tabs and detail pages
 * build. The router itself is not reachable from this React-free project; what is pinned here is
 * that each type's create page is a static `new` segment beside, not inside, its `:id` pattern,
 * that Cancel on a new profile lands on the tabs the type is listed under (X.509 or SSH, then
 * Certificate, Signing or Request), and that an old address naming one of the six former tabs
 * still opens the same list.
 */
describe('profile routes', () => {
    const types = Object.keys(PROFILE_TYPES) as ProfileType[];
    const search = (path: string) => new URL(path, 'https://x').searchParams;

    it('covers the six profile types, three under each of X.509 and SSH', () => {
        expect(types.sort()).toEqual(['cert', 'request', 'signing', 'ssh-cert', 'ssh-request', 'ssh-signing']);
        for (const kind of KIND_TABS)
            expect(PROFILE_KINDS.map((tab) => profileTypeOf(kind, tab)).filter((t) => PROFILE_TYPES[t].kind === kind)).toHaveLength(3);
    });

    it('gives every type a static /new route next to its :id route', () => {
        for (const type of types) {
            expect(profileNewRoute(type)).toBe(`/profiles/${type}/${NEW_PROFILE_SEGMENT}`);
            expect(profileDetailRoute(type)).toBe(`/profiles/${type}/:id`);
            expect(profileNewRoute(type)).not.toContain(':');
        }
    });

    it('sends each type back to the tabs it lists under, and reads them back', () => {
        for (const type of types) {
            const { kind, tab, listPath } = PROFILE_TYPES[type];
            expect(KIND_TABS).toContain(kind);
            expect(PROFILE_KINDS).toContain(tab);
            expect(profileTypeFromSearch(search(listPath))).toBe(type);
        }
        // The default tabs stay out of the address.
        expect(PROFILE_TYPES.cert.listPath).toBe('/profiles');
        expect(PROFILE_TYPES['ssh-signing'].listPath).toBe(`/profiles?tab=SSH&${PROFILE_PARAM}=Signing`);
        expect(profileListSearch('X.509', 'Request').toString()).toBe(`${PROFILE_PARAM}=Request`);
    });

    it('opens an old address on the same list, and knows it is old', () => {
        for (const [tab, type] of Object.entries(LEGACY_PROFILE_TABS)) {
            const old = new URLSearchParams({ tab });
            expect(isLegacyProfileSearch(old)).toBe(true);
            expect(profileTypeFromSearch(old)).toBe(type);
        }
        expect(isLegacyProfileSearch(new URLSearchParams({ tab: 'SSH' }))).toBe(false);
        expect(isLegacyProfileSearch(new URLSearchParams({ tab: 'constructor' }))).toBe(false);
        expect(profileTypeFromSearch(new URLSearchParams({ tab: 'nonsense', [PROFILE_PARAM]: 'nonsense' }))).toBe('cert');
    });

    it('builds a detail link that cannot collide with the create page', () => {
        expect(profileDetailPath('cert', '0b6f3f0e-1111-4c4c-9a9a-000000000001')).toBe('/profiles/cert/0b6f3f0e-1111-4c4c-9a9a-000000000001');
    });

    it('titles the breadcrumbs Profiles, then the list, then the page', () => {
        expect(profileBreadcrumbs('ssh-request', 'Ops')).toEqual([
            { label: 'Profiles', to: PROFILE_TYPES['ssh-request'].listPath },
            { label: 'SSH Request Profiles', to: PROFILE_TYPES['ssh-request'].listPath },
            { label: 'Ops' },
        ]);
    });
});
