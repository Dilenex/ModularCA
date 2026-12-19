import { useEffect } from 'react';
import { useLocation, matchPath } from 'react-router-dom';
import { PORTAL } from '../portal';
import { recordTitleFor, tabTitle, TITLE_SUFFIX } from '../hooks/useRecordTitle';

/**
 * Sets the browser tab title per route (replacing the hardcoded "ModularCA Dashboard"). Mounted once
 * inside the Router; on every navigation it resolves the current path to a friendly name and sets
 * `document.title` to "<Page> · ModularCA". Titles mirror the sidebar nav labels where one exists.
 * A record's page names the tab after the record instead (useRecordTitle).
 *
 * The list is ordered MOST-SPECIFIC → LEAST-SPECIFIC and the first match wins, so a static sub-route
 * (e.g. /certificates/requests) must precede its param sibling (/certificates/:serial), otherwise the
 * param route would swallow it. matchPath uses end:true by default, so a list route like /certificates
 * never matches a deeper path.
 */
// Sign-in pages at the site root, shared by both portals.
const AUTH_ROUTE_TITLES: Array<[string, string]> = [
    ['/login', 'Sign In'],
    ['/claim', 'Claim Account'],
    ['/mfa-setup', 'MFA Setup'],
    ['/mfa-verify', 'Verify MFA'],
    ['/mfa-callback', 'Signing In'],
    ['/banner', 'Login Banner'],
];

// Self-service portal (/user).
const USER_ROUTE_TITLES: Array<[string, string]> = [
    ['/dashboard', 'Dashboard'],
    ['/request', 'Request Certificate'],
    ['/requests', 'My Requests'],
    ['/certificates/ssh/:id', 'SSH Certificate'],
    ['/certificates', 'My Certificates'],
    ['/ssh', 'My Certificates'], // legacy path → redirects to the SSH tab of /certificates
    ['/authorities', 'CA Information'],
    ['/acme', 'ACME'],
    ['/account', 'My Account'],
    ['/security', 'My Account'], // legacy path → redirects to /account

    // Auth (outside the main shell)
    ['/login', 'Sign In'],
    ['/claim', 'Claim Account'],
    ['/mfa-setup', 'MFA Setup'],
    ['/mfa-verify', 'Verify MFA'],
    ['/mfa-callback', 'Signing In'],
    ['/banner', 'Login Banner'],

    ['/', 'Dashboard'],
];

// Management console (/admin).
const ADMIN_ROUTE_TITLES: Array<[string, string]> = [
    ['/dashboard', 'Dashboard'],
    ['/health', 'System Health'],
    ['/account', 'My Account'],
    ['/security', 'My Account'], // legacy path → redirects to /account

    // Certificates
    ['/certificates/requests/:id', 'Request Detail'],
    ['/certificates/requests', 'Certificate Requests'],
    ['/certificates/request', 'Request Certificate'],
    ['/certificates/search', 'Certificate Search'],
    ['/certificates/expiry', 'Expiry Calendar'],
    ['/certificates/ssh/:id', 'SSH Certificate'],
    ['/certificates/:serial', 'Certificate Detail'],
    ['/certificates', 'Leaf Certificates'],

    // Intelligence
    ['/intel/inventory', 'Certificate Inventory'],
    ['/intel/compliance', 'Compliance'],
    ['/intel/post-quantum', 'Post-Quantum Readiness'],
    ['/intel/vulnerabilities', 'Vulnerabilities'],

    // CA management
    ['/authorities/manage/:id', 'CA Detail'],
    ['/authorities/manage', 'Authorities'],
    ['/authorities/ssh/:id', 'SSH CA Key'],
    ['/authorities/protocols', 'Protocol Config'],
    ['/authorities/windows/templates/:templateId', 'Certificate Template'],
    ['/authorities/windows/templates', 'Windows Autoenrollment'],
    ['/authorities/windows/:id/templates/new', 'New Certificate Template'],
    ['/authorities/windows/:id/templates', 'Windows Autoenrollment'],
    ['/authorities/windows/:id', 'Windows Autoenrollment'],
    ['/authorities/windows', 'Windows Autoenrollment'],
    ['/authorities/:caId/ldap', 'LDAP Publishers'],

    // Profiles
    ['/profiles/cert/:id', 'Certificate Profile'],
    ['/profiles/request/:id', 'Request Profile'],
    ['/profiles/signing/:id', 'Signing Profile'],
    ['/profiles/ssh-cert/:id', 'SSH Certificate Profile'],
    ['/profiles/ssh-request/:id', 'SSH Request Profile'],
    ['/profiles/ssh-signing/:id', 'SSH Signing Profile'],
    ['/profiles', 'Profiles'],

    // SSH: legacy paths → redirect to /authorities/ssh/:id, /certificates/ssh/:id and the SSH tab of /certificates
    ['/ssh/ca-keys/:id', 'SSH CA Key'],
    ['/ssh/certs/:id', 'SSH Certificate'],
    ['/ssh', 'Leaf Certificates'],

    // Distribution
    ['/distribution/crl/:id', 'CRL Schedule'],
    ['/distribution/ldap/:id', 'LDAP Publisher'],
    ['/distribution', 'CA Distribution'],

    ['/webtls', 'Web TLS Certificate'],
    ['/update', 'Software Update'],
    ['/crl', 'CRL'],
    ['/banner', 'Login Banner'],

    // Access & identity
    ['/users/:id', 'User'],
    ['/users', 'Users'],
    ['/groups/:id', 'Group'],
    ['/groups', 'Groups'],
    ['/roles/:id', 'Role'],
    ['/roles', 'Roles'],
    ['/enrollment', 'Enrollment Credentials'],
    ['/acme', 'ACME'],

    // Administration
    ['/ceremonies', 'Ceremonies'],
    ['/spaces/:id', 'Space Detail'],
    ['/spaces', 'Spaces Policy'],
    ['/quotas', 'Quotas'],
    ['/settings', 'Settings'],
    ['/audit/:type/:id', 'Audit Entry'],
    ['/audit', 'Audit Logs'],
    ['/notifications', 'Notifications'],
    ['/whitelists/:id', 'IP Access List Rule'],
    ['/whitelists', 'IP Access Lists'],
    ['/backup', 'Backup & Restore'],
    ['/schedules/jobs/:name', 'Scheduler Job'],
    ['/schedules', 'Schedules'],

    // Auth (rendered outside the Layout, but still worth a title)
    ['/login', 'Sign In'],
    ['/claim', 'Claim Account'],
    ['/mfa-setup', 'MFA Setup'],
    ['/mfa-verify', 'Verify MFA'],
    ['/mfa-callback', 'Signing In'],

    ['/', 'Dashboard'],
];

const ROUTE_TITLES = PORTAL === 'admin' ? ADMIN_ROUTE_TITLES : PORTAL === 'user' ? USER_ROUTE_TITLES : AUTH_ROUTE_TITLES;

function titleForPath(pathname: string): string | null {
    for (const [pattern, title] of ROUTE_TITLES) {
        if (matchPath(pattern, pathname)) return title;
    }
    return null;
}

/** The record a detail page names, for the path it was set on; see `useRecordTitle`. */
let recordTitle: { path: string; title: string } | null = null;

/** "<record> · <page> · ModularCA", leaving out what is not known. */
function composeTitle(pathname: string): string {
    const record = recordTitle && recordTitle.path === pathname ? recordTitle.title : null;
    return [record, titleForPath(pathname), TITLE_SUFFIX].filter(Boolean).join(' · ');
}

/**
 * Puts the record a detail page shows (a username, a group or role name) in front of the route's
 * title, once the page knows it: "alice · User · ModularCA". The name is kept for the path it was
 * set on, so the route title alone returns when the page is left.
 */
export function useRecordTitle(title: string | null | undefined): void {
    const { pathname } = useLocation();
    useEffect(() => {
        if (!title) return;
        recordTitle = { path: pathname, title };
        document.title = composeTitle(pathname);
        return () => {
            if (recordTitle?.path === pathname && recordTitle.title === title) recordTitle = null;
        };
    }, [title, pathname]);
}

const TitleManager: React.FC = () => {
    const { pathname } = useLocation();
    useEffect(() => {
        const named = recordTitleFor(pathname);
        document.title = named ? tabTitle(named) : composeTitle(pathname);
    }, [pathname]);
    return null;
};

export default TitleManager;
