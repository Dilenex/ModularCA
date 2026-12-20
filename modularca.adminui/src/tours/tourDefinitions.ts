import type { Tour, TourPart } from './tourModel';
import { REQUEST_FIELD_EXPLANATIONS } from '../fieldExplanations';

/**
 * The console's tours, as plain data.
 *
 * To add a walkthrough to a page:
 *   1. mark the parts worth pointing at with a literal `data-tour="page-part"` attribute;
 *   2. add a tour here whose stops name those marks, each with a title and a 20-to-40-word text;
 *      a stop may also carry `parts`, which the card's Elaborate button goes through one at a
 *      time: the fields of a form, or the actions of a table. Each is marked and written as
 *      a stop is;
 *   3. put `<WalkthroughButton tourId="..." />` in the page's heading.
 *
 * The test project fails when a stop names a mark that no page defines, when a mark is defined
 * and no stop uses it, and when a text is outside 20 to 40 words (tours.test.ts).
 *
 * Writing a stop: say what the part is and what it is for, in plain words, for an administrator
 * who is not a PKI specialist. Name the part as the console labels it, because the text must
 * make sense without the highlight. Say only what is true on a new, empty instance, or point at
 * something that is not there on one: a stop whose target is absent is skipped. Check every claim
 * against what the page does. A tour never acts, so no text may promise that something will
 * open or change.
 */

/** Where the crash courses send the reader at their end. The docs are a separate app, so this is a plain link. */
export const QUICK_START_HREF = '/docs/quick-start';

/** The crash courses, whose offer is made once per account on the dashboard of each side. */
export const ADMIN_CRASH_COURSE = 'admin-crash-course';
export const SELF_CRASH_COURSE = 'self-crash-course';

/**
 * The dashboard card that offers a crash course, on both sides of the console: a bold lead and
 * the sentence after it, 20 to 40 words together. It says where the course is found once the
 * card is gone, because dismissing the card is for good.
 */
export const CRASH_COURSE_OFFER_LEAD = 'New to ModularCA?';
export const CRASH_COURSE_OFFER_TEXT = 'The crash course points out the pages you will use most, a stop or two on each, and changes nothing. If you dismiss this, the Crash course button on this dashboard still starts it.';

/**
 * The fields of step 1 of the request form, which is the same form on both sides of the console,
 * in the form's order. Each field shows the same text as its hint line, and a part's title and
 * text are that explanation's (fieldExplanations.ts): write a text there, never here, so the two
 * cannot differ.
 */
const REQUEST_PROFILE_PARTS: TourPart[] = [
    { target: 'request-field-ca', ...REQUEST_FIELD_EXPLANATIONS.ca },
    { target: 'request-field-request-profile', ...REQUEST_FIELD_EXPLANATIONS.requestProfile },
    { target: 'request-field-cert-profile', ...REQUEST_FIELD_EXPLANATIONS.certProfile },
    { target: 'request-field-signing-profile', ...REQUEST_FIELD_EXPLANATIONS.signingProfile },
];

/** The three ways step 2 of the request form takes a key; the texts are the hint line each tab shows, as above. */
const REQUEST_KEY_PARTS: TourPart[] = [
    { target: 'request-key-paste', ...REQUEST_FIELD_EXPLANATIONS.keyPaste },
    { target: 'request-key-upload', ...REQUEST_FIELD_EXPLANATIONS.keyUpload },
    { target: 'request-key-generate', ...REQUEST_FIELD_EXPLANATIONS.keyGenerate },
];

/** The four tabs of a CA's page, which the walkthrough names one at a time: the walkthrough never opens one. */
const CA_TAB_PARTS: TourPart[] = [
    {
        target: 'ca-tab-overview',
        title: 'Overview',
        text: 'Overview shows how long the key and certificate of this CA last, its own certificate with thumbprints, and its service addresses, with links to change them on Distribution and to its LDAP publishers.',
    },
    {
        target: 'ca-tab-keys',
        title: 'Keys & Renewal',
        text: 'Keys & Renewal holds the certificates this CA has had and their renewal, its keys with a re-key and the retirement of a replaced key, and for a root its link and cross-certificates.',
    },
    {
        target: 'ca-tab-services',
        title: 'Services',
        text: 'Services shows the protocols set up on this CA, whether OCSP answers for it, and its own OCSP responder, TSA and CMP signer certificates, which are reissued there and nowhere else.',
    },
    {
        target: 'ca-tab-issued',
        title: 'Issued Certificates',
        text: 'Issued Certificates counts what this CA has issued by state, each count a link to the list. Everything it issued is reissued in bulk here, and a serial it does not hold is revoked or adopted.',
    },
];

/** What can be done from the Leaf Certificates table: to ticked rows, and with the table itself. */
const CERTIFICATES_TABLE_PARTS: TourPart[] = [
    {
        target: 'table-selection',
        title: 'Acting on ticked rows',
        text: 'Tick the checkbox on one or more rows and this line says what can be done with them. Revoke works on many at once, with one reason for all; Details opens the full page of a single ticked row.',
    },
    {
        target: 'table-tools',
        title: 'Columns and export',
        text: 'Columns shows or hides columns, and its Reset columns puts the layout back. Export CSV saves the ticked rows to a file, or every certificate that matches the filters when no row is ticked.',
    },
];

export const TOURS: Tour[] = [
    /* ─── Administration ─── */
    {
        id: ADMIN_CRASH_COURSE,
        portal: 'admin',
        kind: 'course',
        label: 'Crash course',
        remembered: true,
        stops: [
            {
                path: '/dashboard',
                target: 'dashboard-attention',
                title: 'Dashboard: what needs attention',
                text: 'Needs attention on the Dashboard lists certificates that expired recently or are in their expiry warning with no replacement, problems with a CA, and for a system administrator what System Health lists. Empty, it says what it checked.',
            },
            {
                path: '/authorities/manage',
                target: 'authorities-table',
                title: 'Authorities: the CAs',
                text: 'The Authorities page lists the certificate authorities, the CAs that sign certificates. Select a row for a summary of that CA and a way to its full page. Whoever may create a CA does so with + New.',
            },
            {
                path: '/profiles',
                target: 'profiles-tabs',
                title: 'Profiles: what a certificate may contain',
                text: 'Profiles decide what a certificate may contain, under X.509 and SSH tabs. A certificate profile sets usages and validity, a signing profile says what a CA may sign, and a request profile sets the rules for names.',
            },
            {
                path: '/certificates/request',
                target: 'request-profiles',
                title: 'Request Certificate',
                text: 'Request Certificate takes a request in numbered steps. Step 1 chooses the CA and the profiles; step 2 takes a certificate signing request, or has the CA generate the key pair. Some request profiles require an approval.',
                parts: REQUEST_PROFILE_PARTS,
            },
            {
                path: '/certificates',
                target: 'certificates-table',
                title: 'Leaf Certificates: find, reissue, revoke',
                text: 'Leaf Certificates lists the certificates in your scope. Search and filter above the table, select a row for its summary, and open its full page to reissue or revoke it. Ticked rows can be revoked together.',
                parts: CERTIFICATES_TABLE_PARTS,
            },
            {
                path: '/health',
                target: 'health-checks',
                title: 'System Health',
                text: 'System Health opens with what needs attention: each problem its cards find, worst first, linked to where it is fixed. Cards with nothing to report fold into one Healthy line; the database, keystore and signer are checked every 30 seconds.',
            },
            {
                target: null,
                title: 'Where to go next',
                text: 'That was the crash course. For a closer look at one page, press the Walkthrough button beside its heading. The Quick Start in the documentation is the next step, and Crash course on the Dashboard repeats this.',
                link: { href: QUICK_START_HREF, label: 'Open the Quick Start' },
            },
        ],
    },
    {
        id: 'admin-dashboard',
        portal: 'admin',
        kind: 'page',
        label: 'Dashboard walkthrough',
        stops: [
            {
                target: 'dashboard-health',
                title: 'System Health',
                text: 'The System Health strip sums up the instance: whether certificates in scope are expiring or expired without a replacement, and the database for whoever may read the readiness check. A system administrator also sees System Health\'s headline.',
            },
            {
                target: 'dashboard-stats',
                group: true,
                title: 'The counters',
                text: 'The counters cover the scope chosen in the top bar, and each opens its list; you see those whose page you can open. Expiring, Expired and Pending Requests lead to the lists to act on.',
            },
            {
                target: 'dashboard-attention',
                title: 'Needs attention',
                text: 'Needs attention lists each certificate that expired recently or is in its expiry warning with no replacement, problems with a CA, and for a system administrator what System Health lists. Entries carry buttons such as View and Reissue.',
            },
            {
                target: 'dashboard-cas',
                title: 'CA Overview',
                text: 'CA Overview lists up to five of the certificate authorities in scope, each with its certificate count and whether it is enabled; the internal system signing CA is left out. View All leads to the Authorities page.',
            },
            {
                target: 'dashboard-activity',
                title: 'Recent Activity',
                text: 'Recent Activity shows the latest entries of the audit log: when, who, what, and whether it succeeded. It is there for whoever may read the audit log, and View All leads to the Audit Logs page.',
            },
        ],
    },
    {
        id: 'admin-certificates',
        portal: 'admin',
        kind: 'page',
        label: 'Leaf Certificates walkthrough',
        stops: [
            {
                target: 'certificates-filters',
                title: 'Search and filters',
                text: 'Search finds certificates by subject, serial, SAN or issuer. Status, Expiring and Replacement narrow the list further, and More filters adds fields such as the serial number, the key algorithm and date ranges.',
            },
            {
                target: 'certificates-table',
                title: 'The certificates',
                text: 'The Leaf Certificates table has one row for each certificate, with its status and expiry. Selecting a row shows a summary beside the table; its full page is where a certificate is reissued, retired or revoked.',
                parts: CERTIFICATES_TABLE_PARTS,
            },
            {
                target: 'certificates-table',
                title: 'Several at once',
                text: 'In the same table, the checkbox on each row picks certificates to act on together. Revoke then applies one reason to all of them after a second-factor check, and Export CSV saves rows to a file.',
            },
        ],
    },
    {
        id: 'admin-request',
        portal: 'admin',
        kind: 'page',
        label: 'Request Certificate walkthrough',
        stops: [
            {
                target: 'request-profiles',
                title: 'Step 1: CA and Profiles',
                text: 'Step 1: CA and Profiles chooses the CA that issues the certificate and the profiles it is issued under. The request profile sets the rules for the names; the signing and certificate profiles decide the rest.',
                parts: REQUEST_PROFILE_PARTS,
            },
            {
                target: 'request-allowed',
                title: 'What These Profiles Allow',
                text: 'What These Profiles Allow spells out what the chosen profiles impose: the rules for names, the usages, the validity and the keys they accept. The server holds every request to these, so read them first.',
            },
            {
                target: 'request-key',
                title: 'Step 2: Key',
                text: 'Step 2: Key supplies the key. Paste or upload a certificate signing request (CSR) made where the private key lives, or choose Generate Key Pair to have the CA make the key and hand it over once.',
                parts: REQUEST_KEY_PARTS,
            },
            {
                target: 'request-submit',
                title: 'Submitting',
                text: 'The Request Certificate button at the bottom submits the request; nothing is sent before it is pressed. The request then appears under Certificate Requests, to be approved where its profile requires that, and issued.',
            },
        ],
    },
    {
        id: 'admin-ca-detail',
        portal: 'admin',
        kind: 'page',
        label: 'CA walkthrough',
        stops: [
            {
                target: 'ca-summary',
                title: 'Summary',
                text: 'The summary identifies this CA: its label (the short name in its addresses), space, key, parent CA and certificate expiry. What keeps it from working follows, then one line that opens the Services tab when a service needs attention.',
            },
            {
                target: 'ca-tabs',
                title: 'Tabs',
                text: 'The rest of the page is in four tabs: Overview, Keys & Renewal, Services and Issued Certificates. The tab opened is part of the address, so a link can lead straight to one.',
                parts: CA_TAB_PARTS,
            },
            {
                target: 'ca-lifetime',
                title: 'Key and Certificate Lifetime',
                text: 'Key and Certificate Lifetime sets the age of this CA’s key and the end of its certificate beside the latest expiry it has issued. It shows early when the CA will need a new certificate.',
            },
            {
                target: 'ca-certificate',
                title: 'Certificate Details',
                text: 'Certificate Details shows the CA’s own certificate: subject, issuer, serial number, validity dates and thumbprints. The thumbprints are what people compare before they install a root CA on their own machines.',
            },
            {
                target: 'ca-renewal',
                title: 'Certificate History and Renewal',
                text: 'Certificate History and Renewal lists every certificate this CA has had, each one downloadable. Renew certificate, for those allowed, gives the CA a new certificate over the same key after a confirmation and a second-factor check.',
            },
            {
                target: 'ca-infrastructure',
                title: 'Service Certificates',
                text: 'Service Certificates lists the certificates that work for this CA: its OCSP responder, timestamp (TSA) signer and CMP signer, each with its profile, expiry and state. Reissue on a row replaces one that fails or nears expiry.',
            },
            {
                target: 'ca-issued',
                title: 'Issued Certificates',
                text: 'Issued Certificates acts on what this CA has issued: a bulk reissue, planned first and then run, and for those allowed, revoking or adopting a certificate this CA does not hold in its database.',
            },
        ],
    },
    {
        id: 'admin-health',
        portal: 'admin',
        kind: 'page',
        label: 'System Health walkthrough',
        stops: [
            {
                target: 'health-attention',
                title: 'Needs attention',
                text: 'The headline gives the server\'s own status and how many things need attention. Each line below, critical first, links to its card or to where it is fixed. A check that could not be read is listed as not known.',
            },
            {
                target: 'health-mode',
                title: 'Instance mode',
                text: 'Instance mode says what this instance may do right now, who set the mode, when and why. It stands at the top while the mode is not full. Change mode sets it with a reason and a step-up.',
            },
            {
                target: 'health-checks',
                title: 'Health Checks',
                text: 'Health Checks reports on the parts the instance cannot run without, among them the database, the keystore and the signer. It checks again every 30 seconds, and Refresh checks at once without changing anything.',
            },
            {
                target: 'health-ocsp',
                title: 'OCSP Responders',
                text: 'OCSP Responders lists each CA that answers revocation queries over OCSP and whether it can sign its answers. A CA that cannot is named here with the reason, and its name links to its page.',
            },
            {
                target: 'health-baseline',
                title: 'Security Baseline',
                text: 'Security Baseline says where this instance differs from what a new install starts with: session lifetime, password policy, and notices about CA keys and certificates. It only reports; each change is made in Settings or on the CA.',
            },
            {
                target: 'health-dr',
                title: 'Backups',
                text: 'Backups says whether a current backup exists, when the last one was made and how many are kept. It also says where: on this host only, so a copy kept off the host is yours to make.',
            },
        ],
    },
    {
        id: 'admin-ip-access',
        portal: 'admin',
        kind: 'page',
        label: 'IP Access Lists walkthrough',
        stops: [
            {
                target: 'ip-access-precedence',
                title: 'Which rule decides',
                text: 'For each request one rule decides alone: the most specific enabled rule for the CA, the protocol and the area of the path, then the Default rule. Only a request no enabled rule covers is let in.',
            },
            {
                target: 'ip-access-banner',
                title: 'Enforcement and your address',
                text: 'The first line says whether the rules are enforced, in amber when they are not. Below it is your own address as the server sees it, after any trusted proxy, and whether the rules let it in here.',
            },
            {
                target: 'ip-access-switch',
                title: 'Master switch and exempt paths',
                text: 'The master switch turns every rule on or off at once, and exempt paths always pass whatever the rules say. A change that would refuse your own address asks you to confirm first.',
            },
            {
                target: 'ip-access-rules',
                title: 'Rules',
                text: 'Each rule lists the addresses allowed into what it applies to. A row opens to show its description, the paths it covers and every address; tick rows to enable, disable or delete many at once.',
            },
            {
                target: 'ip-access-test',
                title: 'Test an address',
                text: 'Test an address runs the live rules for one address and one path, the way a request is checked, and says which rule decided and why. It changes nothing and is not audited.',
            },
        ],
    },

    /* ─── Self-service ─── */
    {
        id: SELF_CRASH_COURSE,
        portal: 'user',
        kind: 'course',
        label: 'Crash course',
        remembered: true,
        stops: [
            {
                path: '/dashboard',
                target: 'self-dashboard-actions',
                title: 'Your dashboard',
                text: 'This dashboard is about your own certificates. The two links here lead to the two things done most often: Request Certificate for a new one, and View My Certificates for those you already have.',
            },
            {
                path: '/request',
                target: 'request-profiles',
                title: 'Request Certificate',
                text: 'Request Certificate takes a request in numbered steps. Step 1 chooses the CA and the profiles your administrator has set up; step 2 takes a certificate signing request, or has the CA generate the key pair.',
                parts: REQUEST_PROFILE_PARTS,
            },
            {
                path: '/certificates',
                target: 'my-certificates-table',
                title: 'My Certificates',
                text: 'My Certificates lists the certificates issued to you. Selecting a row shows its details and the buttons to download it, and to renew or revoke it. A new instance has nothing to list yet.',
            },
            {
                path: '/authorities',
                target: 'trusted-cas-table',
                title: 'Trusted CAs',
                text: 'Trusted CAs lists the certificate authorities of this instance. Selecting a row shows its SHA-256 fingerprint and downloads of its certificate and trust chain. Install the root CA to trust certificates issued here; intermediates are only for building chains.',
            },
            {
                target: null,
                title: 'Where to go next',
                text: 'That was the crash course. Request Status in the sidebar shows how far each of your requests has come. The Quick Start in the documentation is the next step, and Crash course on the dashboard repeats this.',
                link: { href: QUICK_START_HREF, label: 'Open the Quick Start' },
            },
        ],
    },
    {
        id: 'self-certificates',
        portal: 'user',
        kind: 'page',
        label: 'My Certificates walkthrough',
        stops: [
            {
                target: 'my-certificates-filters',
                title: 'Which certificates',
                text: 'The two lists above the table choose what it shows: your own certificates or every certificate you may view, and any status or only the active, the expired or the revoked ones.',
            },
            {
                target: 'my-certificates-table',
                title: 'The certificates',
                text: 'The Certificates table has one row for each certificate, with its status and expiry. Selecting a row shows its details, downloads as PEM, DER or with its full chain, and the Renew and Revoke buttons.',
            },
            {
                target: 'my-certificates-request-new',
                title: 'Request New',
                text: 'Request New, at the top right, leads to the Request Certificate page, where a new certificate is asked for. A renewal is asked for from the row of the certificate it replaces instead.',
            },
        ],
    },
    {
        id: 'self-request',
        portal: 'user',
        kind: 'page',
        label: 'Request Certificate walkthrough',
        stops: [
            {
                target: 'request-profiles',
                title: 'Step 1: CA and Profiles',
                text: 'Step 1: CA and Profiles chooses the CA that issues the certificate and the profiles it is issued under. Your administrator set these up; the request profile says which names you may ask for.',
                parts: REQUEST_PROFILE_PARTS,
            },
            {
                target: 'request-allowed',
                title: 'What These Profiles Allow',
                text: 'What These Profiles Allow spells out what the chosen profiles impose: the rules for names, the usages, the validity and the keys they accept. A request outside these is refused, so read them first.',
            },
            {
                target: 'request-key',
                title: 'Step 2: Key',
                text: 'Step 2: Key supplies the key. Paste or upload a certificate signing request (CSR) made where the private key lives, or choose Generate Key Pair to have the CA make the key and hand it over once.',
                parts: REQUEST_KEY_PARTS,
            },
            {
                target: 'request-submit',
                title: 'Submitting',
                text: 'The Request Certificate button at the bottom submits the request; nothing is sent before it is pressed. Some requests wait for an administrator to approve them, and Request Status shows how far each has come.',
            },
        ],
    },
];

/** The tour with this id, or undefined. */
export function tourById(id: string): Tour | undefined {
    return TOURS.find((t) => t.id === id);
}
