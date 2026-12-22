/**
 * Which documentation is for whom, and the navigation that leads to it.
 *
 * This is the one place that says who may read a page. Three things read it:
 *  - the reader (`../content/reader.tsx`), to build the navigation and the routes;
 *  - the build (`../../build/contentSplit.ts`), to write `content/manifest.json`, which the
 *    server's gate enforces. The gate, not this app, is what keeps a page from an account;
 *  - the tests, which fail when a page or an API reference part has no audience.
 *
 * It imports nothing, so the build can load it without the app.
 */

/** The four audiences, named after the built-in role templates. The server derives an account's. */
export type Audience = 'administrator' | 'operator' | 'auditor' | 'requester';

export const AUDIENCES: readonly Audience[] = ['administrator', 'operator', 'auditor', 'requester'];

/** Every signed-in account. */
const EVERYONE: readonly Audience[] = AUDIENCES;
/** Reads the audit trail. */
const AUDITOR_UP: readonly Audience[] = ['administrator', 'auditor'];
/**
 * Reads how the instance is built: whoever operates it or audits it. An operator's Quick Start
 * links to these pages, and they describe what an operator works on.
 */
const ARCHITECTURE: readonly Audience[] = ['administrator', 'operator', 'auditor'];
/** Runs certificate authorities day to day. */
const OPERATOR_UP: readonly Audience[] = ['administrator', 'operator'];
/** Runs the instance itself. */
const ADMINISTRATOR: readonly Audience[] = ['administrator'];

/**
 * Every content unit and the audiences allowed to read it. A unit is one lazily loaded file under
 * `content/`: its id is the name of its module in `src/content/` and the start of its file name
 * in the build. An account reads a unit when it has at least one of the unit's audiences.
 */
export const CONTENT_AUDIENCES = {
    // The reader itself: the layout, this catalog and the navigation labels. No page text.
    'reader': EVERYONE,

    // Getting started. Four Quick Starts, one per kind of reader; /quick-start shows the first
    // the account may read.
    'overview': EVERYONE,
    'quick-start': ADMINISTRATOR,
    'quick-start-operator': OPERATOR_UP,
    'quick-start-auditor': AUDITOR_UP,
    'quick-start-self': EVERYONE,
    'whats-new': ADMINISTRATOR,

    // UI guides. The Management Console guide is in four parts, by who opens the console pages
    // each describes (the console's navigation and route guards, modularca.adminui/src/nav.ts and
    // gates.ts): the general sections and the pages every console reader opens (Dashboard, Leaf
    // Certificates, Certificate Requests, Certificate Inventory, Post-Quantum Readiness, Expiry
    // Calendar, My Account); the pages that need an operator's capabilities (Request Certificate:
    // cert.request, Enrollment Credentials: cert.revoke, Ceremonies: ca.approve); Compliance and
    // Audit Logs (audit.view); and the pages only an administrator's capabilities open.
    'ui-console': ARCHITECTURE,
    'ui-console-operators': OPERATOR_UP,
    'ui-console-auditors': AUDITOR_UP,
    'ui-console-administrators': ADMINISTRATOR,
    'ui-user': EVERYONE,
    // Nothing on the public pages is privileged, and an operator hands their address to relying parties.
    'ui-public': OPERATOR_UP,
    'ui-setup': ADMINISTRATOR,

    // Architecture
    'arch-auth-flow': ARCHITECTURE,
    // One page for both halves of issuance, requesting and approving, so it has the widest
    // audience that needs it.
    'arch-certificate-issuance': EVERYONE,
    'arch-ca-hierarchy': ARCHITECTURE,
    'arch-space-model': ARCHITECTURE,
    'arch-config-lifecycle': ADMINISTRATOR,

    // API reference. Certificates, Certificate Requests, SSH CA and Groups & Permissions have a
    // "-self" part: what an account does for itself, which a requester reads (the generator fails
    // on an operation open to a holder of cert.request, or to any signed-in account, in a unit a
    // requester cannot read). CA Management and System have one for the few reads any signed-in
    // account may make there (the key a new CA gets, the ceremonies it may see, the instance mode,
    // the version). A part
    // an operator or auditor reads has an "-administrators" sibling on the same page: its
    // operations need a capability only an administrator holds, so only an administrator reads
    // about them.
    'api-authentication': EVERYONE,
    'api-certificates-self': EVERYONE,
    'api-certificates-admin': OPERATOR_UP,
    'api-certificates-admin-administrators': ADMINISTRATOR,
    'api-certificate-requests-self': EVERYONE,
    'api-certificate-requests-admin': OPERATOR_UP,
    'api-certificate-requests-admin-administrators': ADMINISTRATOR,
    'api-ca-management-self': EVERYONE,
    'api-ca-management': OPERATOR_UP,
    'api-ca-management-administrators': ADMINISTRATOR,
    'api-ssh-ca-self': EVERYONE,
    'api-ssh-ca': ADMINISTRATOR,
    'api-profiles': OPERATOR_UP,
    'api-profiles-administrators': ADMINISTRATOR,
    'api-groups-permissions-self': EVERYONE,
    'api-groups-permissions': ADMINISTRATOR,
    'api-users-accounts': ADMINISTRATOR,
    'api-audit-compliance': AUDITOR_UP,
    'api-audit-compliance-administrators': ADMINISTRATOR,
    'api-protocols': OPERATOR_UP,
    'api-protocols-administrators': ADMINISTRATOR,
    'api-integration': ADMINISTRATOR,
    'api-system-self': EVERYONE,
    'api-system': ADMINISTRATOR,
    'api-setup': ADMINISTRATOR,
    // The endpoints that need no sign-in. Not in the navigation, as before; reachable by address.
    'api-public': EVERYONE,
} as const satisfies Record<string, readonly Audience[]>;

export type ContentId = keyof typeof CONTENT_AUDIENCES;

/** The id of the reader's own content unit, which the shell loads first. */
export const READER_ID: ContentId = 'reader';

export type SectionId = 'getting-started' | 'api' | 'ui' | 'architecture';

export const SECTIONS: readonly { id: SectionId; title: string }[] = [
    { id: 'getting-started', title: 'Getting Started' },
    { id: 'api', title: 'API Reference' },
    { id: 'ui', title: 'UI Guide' },
    { id: 'architecture', title: 'Architecture' },
];

export interface DocPage {
    /** The route inside the docs app, such as `/quick-start`. */
    route: string;
    /** The navigation label, and the page's title in the browser tab. */
    label: string;
    section: SectionId;
    /**
     * `page`: `content` lists alternatives, and the route shows the first one the account may
     * read. `api`: `content` lists the parts of one API reference page, and the route shows every
     * part the account may read. `guide`: `content` lists the parts of one guide, and the route
     * shows the sections of every part the account may read as one page, in their order.
     */
    kind: 'page' | 'api' | 'guide';
    content: readonly ContentId[];
    /** True for a page that is reachable by its address but not listed in the navigation. */
    hidden?: boolean;
}

export const PAGES: readonly DocPage[] = [
    { route: '/overview', label: 'Overview', section: 'getting-started', kind: 'page', content: ['overview'] },
    // One address for the four Quick Starts, because the console's tours link to it from both
    // sides: an administrator sees the administrator's, an operator the operator's, an auditor the
    // auditor's, any other account the self-service one.
    { route: '/quick-start', label: 'Quick Start', section: 'getting-started', kind: 'page', content: ['quick-start', 'quick-start-operator', 'quick-start-auditor', 'quick-start-self'] },
    // Listed only for an account that sees another Quick Start under "Quick Start"; see navigationFor.
    { route: '/quick-start/operator', label: 'Quick Start: operator', section: 'getting-started', kind: 'page', content: ['quick-start-operator'] },
    { route: '/quick-start/auditor', label: 'Quick Start: auditor', section: 'getting-started', kind: 'page', content: ['quick-start-auditor'] },
    { route: '/quick-start/self-service', label: 'Quick Start: self-service', section: 'getting-started', kind: 'page', content: ['quick-start-self'] },
    { route: '/whats-new', label: "What's New in 0.5.0", section: 'getting-started', kind: 'page', content: ['whats-new'] },

    { route: '/api/authentication', label: 'Authentication', section: 'api', kind: 'api', content: ['api-authentication'] },
    { route: '/api/certificates', label: 'Certificates', section: 'api', kind: 'api', content: ['api-certificates-self', 'api-certificates-admin', 'api-certificates-admin-administrators'] },
    { route: '/api/certificate-requests', label: 'Certificate Requests', section: 'api', kind: 'api', content: ['api-certificate-requests-self', 'api-certificate-requests-admin', 'api-certificate-requests-admin-administrators'] },
    { route: '/api/ca-management', label: 'CA Management', section: 'api', kind: 'api', content: ['api-ca-management-self', 'api-ca-management', 'api-ca-management-administrators'] },
    { route: '/api/ssh-ca', label: 'SSH CA', section: 'api', kind: 'api', content: ['api-ssh-ca-self', 'api-ssh-ca'] },
    { route: '/api/profiles', label: 'Profiles', section: 'api', kind: 'api', content: ['api-profiles', 'api-profiles-administrators'] },
    { route: '/api/groups-permissions', label: 'Groups & Permissions', section: 'api', kind: 'api', content: ['api-groups-permissions-self', 'api-groups-permissions'] },
    { route: '/api/users-accounts', label: 'Users & Accounts', section: 'api', kind: 'api', content: ['api-users-accounts'] },
    { route: '/api/audit-compliance', label: 'Audit & Compliance', section: 'api', kind: 'api', content: ['api-audit-compliance', 'api-audit-compliance-administrators'] },
    { route: '/api/protocols', label: 'Protocols', section: 'api', kind: 'api', content: ['api-protocols', 'api-protocols-administrators'] },
    { route: '/api/integration', label: 'Integration', section: 'api', kind: 'api', content: ['api-integration'] },
    { route: '/api/system', label: 'System', section: 'api', kind: 'api', content: ['api-system-self', 'api-system'] },
    { route: '/api/setup', label: 'Setup', section: 'api', kind: 'api', content: ['api-setup'] },
    { route: '/api/public', label: 'Public', section: 'api', kind: 'api', content: ['api-public'], hidden: true },

    { route: '/ui/admin', label: 'Management Console', section: 'ui', kind: 'guide', content: ['ui-console', 'ui-console-operators', 'ui-console-auditors', 'ui-console-administrators'] },
    { route: '/ui/user', label: 'Self-Service', section: 'ui', kind: 'page', content: ['ui-user'] },
    { route: '/ui/public', label: 'Public Pages', section: 'ui', kind: 'page', content: ['ui-public'] },
    { route: '/ui/setup', label: 'Setup Wizard', section: 'ui', kind: 'page', content: ['ui-setup'] },

    { route: '/architecture/auth-flow', label: 'Authentication Flow', section: 'architecture', kind: 'page', content: ['arch-auth-flow'] },
    { route: '/architecture/certificate-issuance', label: 'Certificate Issuance', section: 'architecture', kind: 'page', content: ['arch-certificate-issuance'] },
    { route: '/architecture/ca-hierarchy', label: 'CA Hierarchy', section: 'architecture', kind: 'page', content: ['arch-ca-hierarchy'] },
    { route: '/architecture/space-model', label: 'Space Model', section: 'architecture', kind: 'page', content: ['arch-space-model'] },
    { route: '/architecture/config-lifecycle', label: 'Configuration Lifecycle', section: 'architecture', kind: 'page', content: ['arch-config-lifecycle'] },
];

/** Whether an account with `audiences` may read the unit `id`. */
export function mayRead(id: ContentId, audiences: readonly string[]): boolean {
    return (CONTENT_AUDIENCES[id] as readonly string[]).some((a) => audiences.includes(a));
}

/**
 * The content units of `page` an account with `audiences` is shown: for a `page`, the first
 * alternative it may read; for an `api` page or a `guide`, every part it may read. Empty when it may read none,
 * which is when the page is left out of the navigation and its address shows "not available".
 */
export function readableContent(page: DocPage, audiences: readonly string[]): ContentId[] {
    const readable = page.content.filter((id) => mayRead(id, audiences));
    return page.kind === 'page' ? readable.slice(0, 1) : readable;
}

export interface NavSection {
    title: string;
    items: { label: string; to: string }[];
}

/**
 * The navigation for an account: the pages it may read, by section. A page that would show
 * content an earlier entry already shows is left out, so "Quick Start: self-service" is listed
 * only beside another Quick Start, never as a second link to the same page.
 */
export function navigationFor(audiences: readonly string[]): NavSection[] {
    const shown = new Set<string>();
    const sections: NavSection[] = [];
    for (const section of SECTIONS) {
        const items: NavSection['items'] = [];
        for (const page of PAGES) {
            if (page.section !== section.id || page.hidden) continue;
            const content = readableContent(page, audiences);
            if (content.length === 0) continue;
            const key = content.join('+');
            if (shown.has(key)) continue;
            shown.add(key);
            items.push({ label: page.label, to: page.route });
        }
        if (items.length > 0) sections.push({ title: section.title, items });
    }
    return sections;
}

/** The page at `pathname` (a route inside the docs app), if the catalog has one. */
export function pageAt(pathname: string): DocPage | undefined {
    const path = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname;
    return PAGES.find((p) => p.route === path);
}
