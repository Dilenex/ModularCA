import { SYSTEM_ADMIN, SYSTEM_OPERATOR, CA_MANAGE, CEREMONIES, CA_AUDIT, CERT_VIEW, AUTHORITIES, CERTIFICATES, CERTIFICATE_REQUEST, GROUP_MANAGE, USER_MANAGE, ENROLLMENT_CREDENTIALS, type Gate } from './gates';
import { PORTAL } from './portal';

/**
 * The console's navigation, as data: one table for the management console and one for the
 * self-service portal. The sidebar renders it and the global search indexes it, so a page
 * reachable from one is reachable from the other, under the same gate.
 */
export interface NavItem {
    name: string;
    path: string;
    icon: string;
    /**
     * The gate the current user must pass for this entry to render, checked under the
     * selected scope (see gates.ts and ScopeContext.allows). Omit for entries every
     * authenticated user can see.
     */
    gate?: Gate;
    /** Extra words the search matches on, for pages people look for under another name. */
    keywords?: string[];
}

export interface NavSection {
    title: string;
    items: NavItem[];
}

// Management console navigation, shown under /admin.
export const adminNavSections: NavSection[] = [
    {
        title: 'Overview',
        items: [
            { name: 'Dashboard', path: '/dashboard', icon: '⌂', keywords: ['home', 'overview'] },
            { name: 'System Health', path: '/health', icon: '♥', gate: SYSTEM_ADMIN, keywords: ['status', 'disaster recovery', 'features', 'instance mode', 'dr mode', 'maintenance'] },
        ]
    },
    {
        title: 'Certificates',
        items: [
            // These two and Authorities carry an SSH tab beside X.509, so their gates also admit who can use that tab.
            { name: 'Leaf Certificates', path: '/certificates', icon: '⎇', gate: CERTIFICATES, keywords: ['certs', 'all certificates', 'revoke', 'search', 'ssh certificates'] },
            { name: 'Request Certificate', path: '/certificates/request', icon: '+', gate: CERTIFICATE_REQUEST, keywords: ['issue', 'csr', 'new certificate', 'ssh', 'sign key'] },
            { name: 'Certificate Requests', path: '/certificates/requests', icon: '✉', gate: CERT_VIEW, keywords: ['csr', 'approve', 'approval', 'pending requests'] },
            { name: 'Certificate Inventory', path: '/intel/inventory', icon: '⚐', gate: CERT_VIEW, keywords: ['health summary'] },
            { name: 'Compliance', path: '/intel/compliance', icon: '☑', gate: CA_MANAGE, keywords: ['findings', 'vulnerabilities'] },
            { name: 'Post-Quantum Readiness', path: '/intel/post-quantum', icon: '⚛', gate: CERT_VIEW, keywords: ['pqc', 'quantum', 'classical', 'ml-dsa', 'composite', 'sunset', 'readiness report'] },
            { name: 'Expiry Calendar', path: '/certificates/expiry', icon: '☒', gate: CERT_VIEW, keywords: ['renewal', 'expiring'] },
        ]
    },
    {
        title: 'CA Management',
        items: [
            { name: 'Authorities', path: '/authorities/manage', icon: '⚿', gate: AUTHORITIES, keywords: ['ca', 'certificate authority', 'root', 'intermediate', 'ssh ca', 'ssh keys', 'ocsp responder', 'tsa', 'cmp signer', 'service certificates', 're-key'] },
            { name: 'Profiles', path: '/profiles', icon: '☰', gate: CA_MANAGE, keywords: ['signing profile', 'cert profile', 'request profile', 'ssh profile', 'used by'] },
            { name: 'CA Distribution', path: '/distribution', icon: '✖', gate: CA_MANAGE, keywords: ['crl', 'ldap', 'service urls', 'aia', 'ocsp'] },
            { name: 'Protocol Config', path: '/authorities/protocols', icon: '⇄', gate: CA_MANAGE, keywords: ['acme', 'est', 'scep', 'cmp', 'msae', 'protocols'] },
            // Its Templates tab holds the certificate templates, which only Windows autoenrollment reads.
            { name: 'Windows Autoenrollment', path: '/authorities/windows', icon: '⊞', gate: CA_MANAGE, keywords: ['msae', 'autoenrollment', 'kerberos', 'group policy', 'readiness', 'active directory', 'templates', 'certificate templates'] },
        ]
    },
    {
        title: 'Access & Identity',
        items: [
            { name: 'Users', path: '/users', icon: '☺', gate: USER_MANAGE, keywords: ['accounts', 'people'] },
            { name: 'Groups', path: '/groups', icon: '⚇', gate: GROUP_MANAGE, keywords: ['membership'] },
            { name: 'Roles', path: '/roles', icon: '☆', gate: SYSTEM_ADMIN, keywords: ['capabilities', 'permissions'] },
            { name: 'Enrollment Credentials', path: '/enrollment', icon: '⚷', gate: ENROLLMENT_CREDENTIALS, keywords: ['enrollment', 'tokens', 'qr', 'scep challenge', 'cmp credential', 'shared secret'] },
            { name: 'ACME', path: '/acme', icon: 'A', gate: CA_MANAGE, keywords: ['eab', 'directory', 'caa', 'terms of service'] },
        ]
    },
    {
        title: 'Administration',
        items: [
            // Ceremonies covers both key ceremonies (CA key ops) and controlled-user approvals
            // (promote/demote/delete of privileged users), so it lives with governance/oversight
            // here rather than CA Management; its quorum config is on Spaces Policy, also Administration.
            // Placed at the top of this group as it's used more often than the rest.
            { name: 'Ceremonies', path: '/ceremonies', icon: '☸', gate: CEREMONIES, keywords: ['quorum', 'approvals', 'key ceremony'] },
            { name: 'Spaces Policy', path: '/spaces', icon: '☖', gate: SYSTEM_ADMIN, keywords: ['space', 'quota', 'quotas', 'delegation', 'key ceremony', 'user quorum', 'validity ceiling', 'kerberos'] },
            { name: 'Settings', path: '/settings', icon: '⚙', gate: SYSTEM_ADMIN, keywords: ['configuration', 'security policy', 'password policy', 'feature flags'] },
            { name: 'Audit Logs', path: '/audit', icon: '≣', gate: CA_AUDIT, keywords: ['audit trail', 'events', 'history'] },
            { name: 'Notifications', path: '/notifications', icon: '♪', gate: SYSTEM_OPERATOR, keywords: ['email', 'smtp', 'webhooks', 'endpoints', 'security alerts', 'test email'] },
            { name: 'IP Access Lists', path: '/whitelists', icon: '⛨', gate: SYSTEM_ADMIN, keywords: ['whitelist', 'whitelists', 'allow list', 'ip', 'network', 'cidr', 'master switch', 'exempt paths'] },
            { name: 'Backup & Restore', path: '/backup', icon: '⬇', gate: SYSTEM_ADMIN, keywords: ['disaster recovery', 'export', 'retention'] },
            { name: 'Schedules', path: '/schedules', icon: '⧖', gate: SYSTEM_ADMIN, keywords: ['jobs', 'scheduler', 'cron'] },
            { name: 'Web TLS Certificate', path: '/webtls', icon: '⛉', gate: SYSTEM_ADMIN, keywords: ['https', 'server certificate'] },
            { name: 'Software Update', path: '/update', icon: '⇪', gate: SYSTEM_ADMIN, keywords: ['upgrade', 'release', 'version', 'install'] },
        ]
    }
];

// Self-service navigation, shown under /user. Every entry is reachable by any authenticated
// user; the pages behind them call the /api/v1/user/* endpoints, which scope to the caller.
export const userNavSections: NavSection[] = [
    {
        title: 'Overview',
        items: [
            { name: 'Dashboard', path: '/dashboard', icon: '⌂', keywords: ['home'] },
        ]
    },
    {
        title: 'Certificates',
        items: [
            { name: 'Request Certificate', path: '/request', icon: '+', keywords: ['csr', 'new certificate', 'ssh'] },
            { name: 'My Certificates', path: '/certificates', icon: '⎇', keywords: ['certs', 'download', 'renew', 'ssh certificates'] },
            { name: 'Request Status', path: '/requests', icon: '✉', keywords: ['pending', 'approval'] },
        ]
    },
    {
        title: 'CA Information',
        items: [
            { name: 'Trusted CAs', path: '/authorities', icon: '⚿', keywords: ['ca certificate', 'chain', 'crl'] },
            // The directory URL an ACME client is pointed at; the public pages no longer show it.
            { name: 'ACME', path: '/acme', icon: 'A', keywords: ['directory', 'certbot', 'acme.sh', 'win-acme', 'automation'] },
        ]
    },
];

/** Pages every authenticated user has, outside the sidebar sections. */
export const accountNavItems: NavItem[] = [
    { name: 'My Account', path: '/account', icon: '☺', keywords: ['profile', 'security', 'mfa', 'badges', 'password'] },
];

/** What the Administration section is titled when Ceremonies is the only entry the viewer has in it. */
export const APPROVALS_SECTION_TITLE = 'Approvals';

/**
 * The sections as one viewer sees them: each holding only the entries `shows` admits, empty
 * sections left out. The Administration section holding only Ceremonies is titled Approvals,
 * since for that viewer (an operator) Ceremonies is where they approve; with any other entry
 * it stays Administration. Entries never move between sections.
 */
export function visibleNavSections(sections: NavSection[], shows: (item: NavItem) => boolean): NavSection[] {
    return sections
        .map((section) => {
            const items = section.items.filter(shows);
            const onlyCeremonies = section.title === 'Administration' && items.length === 1 && items[0].path === '/ceremonies';
            return { ...section, title: onlyCeremonies ? APPROVALS_SECTION_TITLE : section.title, items };
        })
        .filter((section) => section.items.length > 0);
}

/**
 * Whether the console shows the Events bar, the live tail of the audit log at the foot of every
 * page. It reads the audit endpoints, so it is shown to whoever may open Audit Logs and to no
 * one else, who would only ever see it empty. Never on the self-service side.
 */
export function showsEventsBar(portal: typeof PORTAL, allows: (gate: Gate) => boolean): boolean {
    return portal === 'admin' && allows(CA_AUDIT);
}

/** The navigation for the portal this bundle was loaded under. */
export const navSections: NavSection[] = PORTAL === 'admin' ? adminNavSections : userNavSections;
