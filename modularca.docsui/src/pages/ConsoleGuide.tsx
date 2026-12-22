// The Management Console guide, the part for administrators, operators and auditors: the general sections and the pages all three open.
// Content unit "ui-console"; its audiences are in ../docs/catalog.ts. The reader merges the parts an
// account may read into one page, in the order of the console's menu (see GuideSection.order).
import type { GuideSection } from '../components/consoleGuide';

function Introduction() {
    return (
        <>
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Management Console Guide
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                The Management Console is served at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin</code>, and the line under ModularCA at the top left
                names it. Every page needs a sign-in, and an account
                that still has to set up MFA is sent to do that first. Most pages also need a capability: an
                account without it sees an Access Denied panel in the page&apos;s place. Sensitive actions ask
                for step-up MFA, described next.
            </p>
            <p className="text-ink leading-relaxed mb-8">
                This guide has a section for each console page your account can open, in the order of the
                console&apos;s menu, and nothing on the pages it cannot. An operator reads the pages for
                requesting, approving, issuing and revoking; an auditor the read-only certificate pages and Audit
                Logs; an administrator every page. Navigation Structure below lists who sees which page.
            </p>
        </>
    );
}

function StepUp() {
    return (
        <section className="mb-10">
            <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r">
                <h2 className="text-2xl font-bold text-warn mb-3">MFA Step-Up on Sensitive Operations</h2>
                <p className="text-ink leading-relaxed mb-3">
                    A sensitive action asks you to confirm with your second factor, even though you are
                    signed in. The console opens <strong>Step-Up Verification Required</strong>: enter the
                    6-digit code from your authenticator app, or tap your security key, whichever the
                    account has. The dialog names the action you are confirming.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A confirmation is good for one action on one target, such as one certificate or one
                    user, and only once. It lasts 90 seconds by default; the Step-up and MFA card on the
                    Security tab of Settings sets between 30 and 300. A bulk action asks once for up to 100 rows.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Operations Requiring Step-Up</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Certificates:</strong> revoke, put on hold and lift a hold; reissue; retire and undo a retire; change a certificate&apos;s access list</li>
                    <li><strong>Requests:</strong> approve and deny; download the certificate and key of a request whose key the server generated</li>
                    <li><strong>Enrollment credentials:</strong> create one</li>
                    <li><strong>Ceremonies:</strong> start, approve, reject, cancel and execute</li>
                    <li><strong>Badges:</strong> taking a badge off, or switching to one that keeps more rights than the one you wear (see Access Badges)</li>
                    <li><strong>Your own account:</strong> change the password or email; set up or remove the authenticator app, a security key or a client certificate</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Not on the list: making a certificate request, issuing or canceling one, dismissing an expiry
                    warning, and narrowing what you may do by putting a badge on.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Only an authenticator app or a security key answers a step-up. A client certificate is never
                    accepted for one (see Client Certificates).
                </p>
                <p className="text-ink leading-relaxed">
                    The server enforces this, not the console: a call to one of these operations without a
                    valid confirmation is answered 403. The Authentication Flow page describes the token
                    behind it.
                </p>
            </div>
        </section>
    );
}

function Sessions() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Sessions</h2>
            <p className="text-ink leading-relaxed mb-3">
                A sign-in lasts while you use it, within limits an administrator sets on the Sessions card of
                the Security tab of Settings.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Idle sign-out.</strong> After the idle timeout with no activity in any console tab (30 minutes unless changed; 0 means none), a dialog, <strong>Idle sign-out</strong>, says you will be signed out in under a minute. <strong>Stay signed in</strong>, Escape, or any input elsewhere in the console keeps the session; <strong>Sign out now</strong> ends it. The server also refuses to renew a session that has been idle that long</li>
                <li><strong>Maximum lifetime.</strong> A session ends at the Max Session Lifetime, counted from the sign-in, however active you are: 12 hours on a new install</li>
                <li><strong>Access token.</strong> The token each request carries lasts 7 minutes, and the console renews it from minute 5. This is fixed, not a setting</li>
                <li><strong>Logout</strong>, at the foot of the sidebar, ends every session of your account, on this device and every other. There is no sign-out for one device only</li>
            </ul>
        </section>
    );
}

function DarkMode() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Dark Mode</h2>
            <p className="text-ink leading-relaxed mb-3">
                The theme button at the top of the sidebar, beside the book icon, switches between light
                and dark. The choice is kept in the browser&apos;s local storage and applies at once to
                every page. On a first visit the console follows the operating system&apos;s setting.
            </p>
        </section>
    );
}

function ToursAndFieldHelp() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Tours, Field Help and Small Screens</h2>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Crash course</strong>, on the Dashboard, visits the Dashboard, Authorities, Profiles, Request Certificate, Leaf Certificates and System Health, and ends at the Quick Start. The Dashboard offers it in a card until it is started or dismissed; the button stays after that</li>
                <li><strong>Walkthrough</strong>, beside the heading of the Dashboard, Leaf Certificates, Request Certificate, a CA&apos;s page, System Health and IP Access Lists, points out the parts of that page one stop at a time</li>
                <li><strong>Elaborate</strong>, on a stop that has it, goes through the parts of that section one at a time; Back to section or Escape returns to the stop</li>
                <li>A tour points and never acts: none of the three changes anything but the account&apos;s own record of the tour</li>
                <li>On Request Certificate, the line under each field says what it is for. On New certificate authority, an <strong>(i)</strong> beside a field opens what the field is for, underneath it, on a press and never on hover: Space, root or intermediate, Common Name, Key Algorithm, Key Size, Validity, Label, Parent CA and key ceremonies</li>
                <li>A table is half, three quarters or the whole width of the page: the narrowest of the three that shows every column whole, so tables on different pages end on the same few edges. Inside a card, a drawer or a pair of tables side by side, it fills its place. A filter row above a table is as wide as the table. Columns pack to the left; a text column grows while there is room and gives the room back before the table scrolls sideways, and resizing a column can move the table to another width</li>
                <li>On a phone, below a width of 768 pixels, each row of a table is a card with a title, a status and two facts. All fields shows the rest, Sort by replaces the column headings, and selection, bulk actions, export and paging work as on a wide screen</li>
                <li>The book icon beside the theme toggle opens the documentation in a new tab. The documentation needs sign-in, and an account reads the pages for its role: administrator, operator, auditor or requester</li>
            </ul>
        </section>
    );
}

function NavigationStructure() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Navigation Structure</h2>
            <p className="text-ink leading-relaxed mb-3">
                The sidebar has six sections. An entry is shown only to an account that may use it, and
                a hidden page cannot be reached by typing its address either: the server makes the same
                check. My Account is outside the sections.
            </p>
            <div className="bg-sunken rounded p-4 data-mono leading-relaxed">
                <strong>Overview:</strong> Dashboard, System Health<br />
                <strong>Certificates:</strong> Leaf Certificates, Request Certificate, Certificate Requests,
                    Certificate Inventory, Compliance, Post-Quantum Readiness, Expiry Calendar<br />
                <strong>CA Management:</strong> Authorities, Profiles, CA Distribution,
                    Protocol Config, Windows Autoenrollment<br />
                <strong>Access &amp; Identity:</strong> Users, Groups, Roles, Enrollment Credentials, ACME<br />
                <strong>Approvals:</strong> Ceremonies<br />
                <strong>Administration:</strong> Spaces Policy, Settings, Audit Logs,
                    Notifications, IP Access Lists, Backup &amp; Restore, Schedules, Web TLS Certificate,
                    Software Update
            </div>
            <p className="text-ink leading-relaxed mt-3 mb-3">
                An administrator (the Administrator role, at system scope) sees every entry. An operator (the
                Operator role) sees Dashboard, Leaf Certificates, Request Certificate, Certificate Requests,
                Certificate Inventory, Post-Quantum Readiness, Expiry Calendar, Enrollment Credentials and
                Ceremonies. Since 0.5.0 it changes no CA and none of its settings, so the CA Management pages,
                Compliance and ACME are not shown to it, and the pages it opens offer no link to them.
                Revoking, holding or releasing a CA&apos;s own certificate, or the OCSP responder, TSA or CMP
                signer certificate a CA uses, needs ca.manage on that CA, so those buttons are not offered to
                an operator. Ceremonies is under Approvals for every account that has it.
            </p>
            <p className="text-ink leading-relaxed mb-3">
                An auditor (the Auditor role) sees Dashboard, Leaf Certificates, Certificate Requests,
                Certificate Inventory, Post-Quantum Readiness, Expiry Calendar and Audit Logs, and changes
                nothing on them; an auditor at system scope sees Compliance too. A button or link to something
                the account may not do is not shown: an auditor is offered no Revoke, Reissue or Retire, and a
                page it opens names a page it cannot open in plain text. A page opened by its address that the
                account may not use says, in plain words, who can open it. Users needs user.manage and Groups group.manage, so neither page is shown to an
                operator or an auditor; their group.view reads the lists of users and groups through the API
                only. An account&apos;s role on one CA or one space shows the pages for that scope.
            </p>
            <p className="text-ink leading-relaxed mb-3">
                Scope, in the top bar, narrows the pages to all CAs, one space or one CA, each CA by its
                display name. An account that can see only one CA has nothing to choose there: Scope
                shows that CA&apos;s name as plain text. The search box beside it says what it searches
                for you: pages always, and certificates, CAs and users only where you may open them.
            </p>
            <p className="text-ink leading-relaxed mb-3">
                The Events bar at the foot of each page, the latest audit entries, is shown to accounts
                that may open Audit Logs. The footer names the time zone the console&apos;s dates are
                shown in, your browser&apos;s, with its offset from UTC, such as &quot;Times are shown in
                MST (UTC-07:00)&quot;.
            </p>
        </section>
    );
}

function Dashboard() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Dashboard</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/dashboard&nbsp;&nbsp;(also /admin/)
            </div>
            <p className="text-ink leading-relaxed mb-3">
                The landing page after sign-in. It reads its figures when it opens and when you change
                the scope in the top bar.
            </p>
            <h3 className="text-lg font-semibold text-ink mb-2">What it shows</h3>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Start here:</strong> only while the scope in the top bar has no CA other than the system signing CA, or no certificate yet. It offers the first steps you may take: Create a CA, Request a certificate, Set up enrollment protocols, Add administrators</li>
                <li><strong>System Health:</strong> how many certificates are expiring or expired, and, for whoever may read the readiness check (a system auditor or administrator), whether the database answers, from that check. For a system administrator, a first line, Overall, gives System Health&apos;s own headline and opens it</li>
                <li><strong>Counts:</strong> Expiring, Expired and Pending Requests as tiles that open their lists, then the number of certificates, the active and revoked ones, and groups. Each count is shown only to a viewer who may open the page it opens: the certificate counts need cert.view, Pending Requests the same, and Groups group.manage</li>
                <li><strong>Needs attention:</strong> certificates in their expiry warning or alert, and recently expired ones, with no replacement; and each CA whose own certificate is in its expiry warning (30 days by default) or has expired. A row has View, Dismiss and Reissue. For a system administrator it also lists what System Health lists, such as an enrollment protocol that is on but refuses every client, read after the rest of the page with a &ldquo;Checking System Health&rdquo; line meanwhile; a check that did not load is listed as such, and a certificate or CA already listed is not listed again. Empty, it says what was checked: &ldquo;No certificate needs attention&rdquo;, or &ldquo;Nothing needs attention&rdquo; once System Health has been read too</li>
                <li><strong>CA Overview:</strong> up to three CAs, each as Root or Sub, with its name, its number of certificates and Enabled or Disabled. The internal system signing CA is left out. View All opens Authorities</li>
                <li><strong>Recent Certificates:</strong> the three latest, by common name, leaving out a CA&apos;s own OCSP responder, TSA and CMP signer certificates. A row opens the certificate&apos;s details, with Revoke and Reissue for an active one. Revoking a CA&apos;s OCSP responder, TSA or CMP signer warns first and can issue its replacement first, as on the certificate&apos;s page</li>
                <li><strong>Pending Certificate Requests:</strong> the waiting requests, as a list. Approve, deny and issue them under Certificate Requests</li>
                <li><strong>Recent Activity</strong>, from the audit log by plain action name, leaving out routine rows as Audit Logs does. It is shown only to a viewer who may read the audit log (audit.view), as the Events bar is, and the other cards close up without it</li>
            </ul>
            <h3 className="text-lg font-semibold text-ink mb-2">When a certificate warns of its expiry</h3>
            <p className="text-ink leading-relaxed mb-3">
                Each certificate is given two instants when it is issued, from its certificate profile: when its
                expiry <span className="font-semibold">warning</span> starts (amber) and when its expiry{' '}
                <span className="font-semibold">alert</span> starts (red). By default the warning starts when 30 % of
                the certificate&apos;s lifetime is left and the alert at 10 %: a 10-hour certificate warns 3 hours before
                it expires and alerts 1 hour before, a 90-day one 27 and 9 days before, a one-year one about 110 and 37
                days before. A profile can set other percents, and a longest window for either level (for example P30D),
                under Expiry warning on the profile&apos;s page. A CA certificate whose profile sets neither warns 30 days
                and alerts 7 days before it expires. A profile marked <span className="font-semibold">Renewed
                automatically: never warn</span> gives its certificates no warning at all; the console&apos;s own TLS
                certificate profile is set so, since the instance renews that certificate itself. Such a certificate is
                still shown as expired, not replaced, if it does expire without a successor. The certificate&apos;s page shows
                when its warning and alert start, or that its profile never warns.
            </p>
            <p className="text-ink leading-relaxed mb-3">
                A profile that inherits takes its parent&apos;s expiry settings where it leaves them empty, and may only warn
                earlier than its parent: a smaller percent or a shorter window than the parent&apos;s is clamped to the
                parent&apos;s, and never-warn holds only when the parent never warns too. Between two CA profiles, a level
                the parent leaves unset counts as the CA default (30 days, 7 days), so a longer window is kept. A profile
                that ticks Override the
                parent&apos;s expiry warning settings uses its own values as they are. The resolved profile marks each
                value inherited, overridden or clamped. Saving a change re-computes the instants of the profile&apos;s valid
                certificates, and of the profiles inheriting from it, in the same transaction as the save; the audit entry
                records how many.
            </p>
            <h3 className="text-lg font-semibold text-ink mb-2">How long a certificate lasts</h3>
            <p className="text-ink leading-relaxed mb-3">
                A certificate profile has a Shortest, a Default and a Longest validity, under Expiry on its page. A request
                that names no validity gets the default: an ACME order without a notAfter, EST, SCEP, CMP and Windows
                autoenrollment requests, renewals and reissues, and a console request whose Not After is left as filled in.
                On an end-entity profile an empty default means 365 days, capped by the profile&apos;s longest validity (a
                year when it leaves its longest blank). A profile that inherits takes its parent&apos;s default when it sets none,
                held within its own shortest and longest. CA certificates, a CA&apos;s own timestamp, OCSP and CMP signer
                certificates and the console&apos;s TLS certificate always take the longest. A new install sets 365 days on
                each built-in end-entity profile whose longest allows it; an upgraded install whose profiles set none issues the same.
            </p>
            <h3 className="text-lg font-semibold text-ink mb-2">Clearing an expiry warning</h3>
            <p className="text-ink leading-relaxed mb-3">
                A certificate in its expiry warning, or that expired in the last 30 days, with no replacement is listed
                under Needs attention, amber while in its warning and red once its alert starts or it has expired. A
                reissue or renewal clears it and stops its expiry emails. When none is coming, there are two other ways,
                and neither revokes the certificate or changes the CRL and OCSP answers:
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><span className="font-semibold">Dismiss</span>, on the dashboard row or the certificate&apos;s page,
                    silences the warning and the expiry emails. The certificate can still be renewed by hand, by
                    auto-renewal or by its client.</li>
                <li><span className="font-semibold">Retire</span>, on the certificate&apos;s page, also stops every
                    renewal from it: the console, the user portal, auto-renewal and protocol renewals refuse it, and its
                    subject needs a new enrollment. Use it for a host or device that is gone. Retire asks you to
                    confirm with step-up MFA, and so does undoing it.</li>
            </ul>
            <p className="text-ink leading-relaxed mb-3">
                Both need cert.revoke on the issuing CA, are audited, and can be undone from the certificate&apos;s page.
                Revoke a certificate only when it must stop being trusted, for example when its key may have leaked.
            </p>
            <h3 className="text-lg font-semibold text-ink mb-2">Related API Endpoints</h3>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/certificates/lifecycle-summary<br />
                GET /api/v1/admin/certificates?pageSize=25<br />
                GET /api/v1/admin/authorities<br />
                GET /api/v1/admin/requests<br />
                GET /api/v1/admin/audit?pageSize=25&amp;excludeRoutine=true
            </div>
        </section>
    );
}

function LeafCertificates() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Leaf Certificates</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/certificates
            </div>
            <p className="text-ink leading-relaxed mb-3">
                Every end-entity certificate of the CAs you may view, in one table. CA certificates are not listed; they are on Authorities, and the
                page says so above the table.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>The columns are Status, Serial, Subject, Issuer, Key Alg and Expires. Subject and Issuer show the common name, and the full name on hover. Expires shows the time of day only within a year. Sort by Serial, Subject, Issuer or Expires; a page holds 20, 50 or 100 rows</li>
                <li>Filters: Search (subject, serial, SAN or issuer), Status (Any, Active, Revoked, Expired, In expiry warning, In expiry alert), Expiring (within 7, 30, 60 or 90 days) and Replacement. More filters adds Issuing CA, Serial Number, Subject Alternative Name, Key Algorithm and the issue and expiry dates</li>
                <li>The page opens on Active certificates. That applies only to an address with no filter: a link that carries a filter and no status, such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">?search=</code> or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">?caId=</code>, lists every status, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">?status=all</code> asks for every status outright. Choosing Any in the Status box is kept in the address, so it survives a reload</li>
                <li>Selecting a row shows a summary beside the table, with the certificate profile it was issued under and its SANs one to a line</li>
                <li>Tick rows to revoke them together, or to export them as CSV</li>
                <li>A row opens the certificate&apos;s page: subject, issuer, SANs, serial, validity, when its expiry warning and alert start, key and signature algorithms and thumbprints. Under Extensions: Basic Constraints, Key Usage, Extended Key Usage, Subject Key ID, Authority Key ID, the OCSP and CA Issuer addresses, CRL Distribution Point and Certificate Policies</li>
                <li>The certificate&apos;s page downloads it as PEM, DER or Full Chain. A certificate download never holds a private key: a key the server generated is handed over once, with its certificate, from the request it belongs to (see Certificate Requests)</li>
                <li>Revoke asks for a reason and for step-up MFA. A hold is a revocation with the reason Certificate Hold; a certificate on hold offers Lift hold and Revoke permanently</li>
                <li>Revoking or holding a CA&apos;s OCSP responder, TSA or CMP signer is never refused, since a leaked key must be revocable at once, but an amber notice first names the CA and what stops working: OCSP status checks for the CA&apos;s certificates are refused, verifiers that check revocation reject its new timestamps, or its signature-protected CMP answers are signed with the CA certificate, which OpenSSL-based clients reject when it lacks digitalSignature</li>
                <li>For one that the CA&apos;s current key uses, <strong>Issue a replacement first</strong> is on by default for whoever may reissue it there (ca.manage at system scope), and never offered for a hold. It issues the new certificate and points the CA at it, then revokes the old one with the reason you chose (Key Compromise stays Key Compromise): two step-up confirmations, one for each step. If the second is canceled or fails, the dialog says the replacement is in use and the old certificate is not revoked yet, and Revoke then runs only the revocation. One that only an older key of the CA uses is warned about and not replaced: it ends with that key</li>
                <li>The Dashboard&apos;s quick revoke shows the same notice and option. Revoking several at once lists the service certificates among them, each with a link to its CA&apos;s page, and offers no replacement</li>
                <li>The certificate&apos;s page also has Copy Serial, Reissue, Retire, Dismiss warning and Access Control (ACL). A CA&apos;s OCSP responder, TSA or CMP signer shows Reissue on the CA page instead, which opens that CA&apos;s Services tab</li>
                <li>Reissue keeps the same key, whether the request brought it or the server generated it, and revokes the current certificate as superseded once the new one is issued; its page then links the replacement. Changing the subject or a name, where a request made by hand needs an approver (see Issue, under Certificate Requests), issues nothing: the reissue becomes a request, Pending approval, made by you and naming the certificate it replaces, and the dialog says so before you submit. Someone else approves it (or you, as a system administrator where the security policy lets one approve their own requests) and an operator issues it. The certificate&apos;s page links the waiting request for whoever may see it. The current certificate stays valid until then: the Issue dialog, on the request&apos;s page and on the list, shows the certificate the request replaces, with Revoke the certificate it replaces ticked; untick it to keep both valid for a while; only a certificate kept that way can still be renewed. One such request waits per certificate, and none is stored for a certificate already revoked or expired. The same names, in any order or case, reissue at once, and so do new names under a profile that needs no approval</li>
                <li>A serial is shown in whole octets of upper-case hex, as OpenSSL prints it (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">02C06F</code>, not <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">2C06F</code>). An address or an API call takes it in either form</li>
            </ul>
            <p className="text-ink leading-relaxed mb-3">
                The page has two tabs, X.509 and SSH, for whoever can use both. The SSH tab
                (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/certificates?tab=SSH</code>) lists the SSH
                certificates of every SSH CA key you may view, with the key as a column and as a filter, and has download,
                revoke and &ldquo;Find by host log line&rdquo;. It is shown to whoever may view certificates on an SSH CA; the SSH section of this guide is for administrators.
            </p>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/certificates<br />
                GET /api/v1/admin/certificates/&#123;serial&#125;<br />
                GET /api/v1/admin/certificates/&#123;serial&#125;/file<br />
                GET /api/v1/admin/certificates/&#123;serial&#125;/chain<br />
                POST /api/v1/admin/certificates/serial/&#123;serial&#125;/revoke<br />
                POST /api/v1/admin/certificates/bulk-revoke<br />
                GET /api/v1/admin/ssh/certificates<br />
                GET /api/v1/admin/ssh/certificates/&#123;id&#125;/download
            </div>
        </section>
    );
}

function CertificateRequests() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Certificate Requests</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/certificates/requests
            </div>
            <p className="text-ink leading-relaxed mb-3">
                The certificate requests of the CAs you may view. A request made in the management
                console, in self-service or through the API waits here until an operator issues it.
                A requester only requests; the Requester role cannot issue. On Request Certificate an
                operator who may issue on the CA issues in one step under a request profile that requires
                no approval; the button reads Issue Certificate, and the request is recorded as issued.
                The address /admin/certificates/search now opens Leaf Certificates; there is no separate
                search page.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>The columns are Status, Subject (the common name, the full name on hover), Requested By, CA, Algorithm and Submitted. Size is hidden until you show it from the columns menu. The find box searches every request in the list for the chosen status</li>
                <li>A request shows its subject, its SANs, when it was submitted, and its key and signature algorithms. An issued request links to its certificate, with the certificate&apos;s status now beside the link, so a revoked or expired certificate shows as such</li>
                <li><strong>Approve</strong> and <strong>Deny</strong> are on every request that waits: Pending, Pending approval or Partially approved. Approving records the approval; it does not issue. A request needs the number of approvals its request profile sets, at least one, and reads Partially approved until it has them. Both are on ticked rows and in the side panel of one request, with the same dialog and step-up MFA. They need cert.approve on the request&apos;s CA and are shown only to who holds it (cert.revoke before 0.5.0). A request that names no CA is decided by a system administrator only</li>
                <li>You cannot approve your own request (&ldquo;You cannot approve your own request&rdquo;), unless you are a member of System Super Admin and Allow System Super Self-Approval is on (Settings, Security, Self-approval; setup turns it on when told one person runs the instance). Anyone else needs a second person</li>
                <li><strong>Issue</strong>, or <strong>Issue Certificate</strong> on a request&apos;s page, signs the certificate. The console offers it once the request is Approved, or while it is Pending under a request profile that requires no approval. A request made by hand waits for approval instead (Waiting for approval) when its request profile requires approval or EST, SCEP or CMP uses it, or, under no request profile, when a request profile that requires approval, or that EST, SCEP or CMP uses, allows its certificate profile. The requester cannot issue their own Pending request that the rule now holds. Issuing needs cert.revoke on the CA</li>
                <li><strong>Cancel</strong> withdraws a request that is still waiting. It needs cert.revoke on the CA</li>
                <li>A request the system writes for one of its own certificates (a CA&apos;s OCSP responder, TSA or CMP signer, an intermediate CA&apos;s certificate, the console&apos;s Web TLS certificate) is not listed here, and approving or issuing one through the API is refused (409, MCA-RES-017): the path that wrote it issues it. One a failed issuance left behind is removed by the protocol cleanup after a day, and named in its audit row; a Web TLS one is never removed there, since the provisioning at start may still be trying it</li>
                <li>For a request whose key the server generated, the certificate and key are downloaded once from the request, as a PKCS#12 file with a password you choose, with step-up MFA</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/requests<br />
                POST /api/v1/admin/requests/&#123;id&#125;/approve<br />
                POST /api/v1/admin/requests/&#123;id&#125;/reject<br />
                POST /api/v1/admin/requests/&#123;id&#125;/cancel<br />
                POST /api/v1/admin/certificates/issue<br />
                POST /api/v1/admin/requests/&#123;id&#125;/pkcs12
            </div>
        </section>
    );
}

function CertificateInventory() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Certificate Inventory</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/intel/inventory
            </div>
            <p className="text-ink leading-relaxed mb-3">
                Counts and charts over every certificate in the console&apos;s scope, counted on the
                server. Pick a CA or a space in the Scope menu of the top bar to narrow every part of the
                page, Health Scores included.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>Five tiles, each count opening Leaf Certificates with the same filter and the same number: Total, Active, Expiring, Expired and Revoked. Expiring holds three counts side by side, active certificates that expire in 0 to 30, 31 to 60 and 61 to 90 days, in whole days of your browser&apos;s time zone, and links to the Expiry Calendar for later months</li>
                <li><strong>Health Scores:</strong> the average score, a line on what it measures with a link to the rules below, and how many certificates have each grade (&ldquo;A: 3&rdquo;). Revoked certificates are not graded, and a line says how many were left out</li>
                <li><strong>Algorithm Distribution</strong> and <strong>Key Size Distribution</strong>, over active certificates only. Key sizes are counted for RSA, DSA and ECDSA keys; ML-DSA, SLH-DSA, EdDSA and composite keys are named by their parameter set under Algorithm Distribution, and the key size card is left out when no key has a size</li>
                <li>On a wide screen Health Scores stands beside Algorithm Distribution, and Recently Issued beside Recently Revoked</li>
                <li><strong>Per-CA Breakdown</strong>: a CA&apos;s name opens its page</li>
                <li><strong>Recently Issued</strong> and <strong>Recently Revoked</strong>, with common names; the whole DN shows on hover. A serial shows its first 8 and last 4 digits, the whole serial on hover</li>
            </ul>
            <h3 className="text-lg font-semibold text-ink mb-2">The health score</h3>
            <p className="text-ink leading-relaxed mb-3">
                A certificate starts at 100 and loses points for each factor that applies, down to 0. The
                grade is A from 90, B from 80, C from 70, D from 60 and F below that. A revoked
                certificate is not graded, and is left out of the average and the grade counts. An expired
                certificate is graded, and always comes out F.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>Expired: 50; in its expiry alert: 30; in its expiry warning: 15</li>
                <li>An MD5 signature: 50. A SHA-1 signature: 40</li>
                <li>An RSA key under 2048 bits: 40. An RSA key of exactly 2048 bits: 10. An ML-DSA or SLH-DSA key gives 5 points back</li>
                <li>A validity over Warn Over Validity Days (825 by default): 25</li>
                <li>A TLS server certificate with no SANs: 20</li>
                <li>Each unresolved compliance finding, an accepted one included: 5. A wildcard name: 5. No Certificate Transparency record where the profile asks for one: 10</li>
                <li><strong>Score against public TLS validity</strong>, off by default: when it is on, a TLS server certificate valid for more than 398 days loses 15 points, unless it already lost the 25 above. Public web CAs are held to that limit; a private CA is not, so leave it off unless your instance follows public TLS practice. It is on the Compliance Scan card of the Certificates tab of Settings, and a change applies at once</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/certificates/inventory-summary<br />
                GET /api/v1/admin/certificates/health/summary<br />
                PUT /api/v1/admin/config/compliance-scan
            </div>
        </section>
    );
}

function PostQuantumReadiness() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Post-Quantum Readiness</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/intel/post-quantum
            </div>
            <p className="text-ink leading-relaxed mb-3">
                One page that says how exposed the instance is if classical public-key cryptography
                (RSA, ECDSA, EdDSA) falls: what is already post-quantum, what is classical and when it
                expires, and what cannot move yet and why. It reports and changes nothing. Every number
                comes from the instance&apos;s own records, and the page follows the scope you work in.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Next steps</strong> at the top: &ldquo;Nothing left to move&rdquo; (in this scope, for a scoped view), or a short list of what to do, each linked to where it is done: certificates that break PQC Only (revoke them, on Compliance), a compliance scan that is off or has not run while PQC Only is on, classical CAs to re-key, live classical certificates to reissue with Bulk Reissue, stored keys and sealed secrets that wait for the next start, and what the report could not read. It never says nothing is left while the report did not load, a breach exists, breaches are not looked for, or a part could not be read</li>
                <li>A section with nothing to report is one line, such as &ldquo;Stored Private Keys: none waiting to be re-encrypted&rdquo;; SSH CA Keys is left out when there are none. Classical by Design starts folded to its line, because it is the same on every install; &ldquo;Nothing left to move&rdquo; links to it and opens it</li>
                <li>The introduction says &ldquo;this instance&rdquo; when the page shows all of it, and &ldquo;this scope&rdquo; when a CA or a space is picked or you see only some CAs. The footer gives the time the report was counted in your local time</li>
                <li>Four figures: CAs, classical and post-quantum; live certificates, classical and post-quantum; classical certificates that expire in three years or later; and stored keys still wrapped with RSA-OAEP. A figure is amber when there is something to act on</li>
                <li>A certificate counts as <strong>classical</strong> when its own key or the key of the CA that signed it is classical, and as <strong>post-quantum</strong> when both are ML-DSA, SLH-DSA or Composite ML-DSA. A composite is post-quantum with a classical half, and is named by both halves</li>
                <li><strong>PQC Only:</strong> the instance and each space, with whether the mode is on and since when. For a scope in the mode: the CAs it stops (a classical key, or a classical CA above them on their recorded chain) with their live certificates, the last expiry and the OCSP responder&apos;s expiry; the live classical certificates issued before the mode; and breaches, certificates issued in the mode that are not post-quantum. The stopped CAs and the breaches are listed only when there are some. Breaches come from the compliance scan, which raises each as a critical finding with an alert, and are shown in red. Accepting a breach on Compliance stops its alert; it stays listed here. The console&apos;s TLS certificate is listed as the one exception when its key is RSA or ECDSA; with an ML-DSA key it needs none. An instance set up in the mode (the setup wizard&apos;s PQC Only, or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CA.PqcOnly</code> in bootstrap.yaml) shows the instance in it since setup began and no stopped CA: setup makes the root and its OCSP responder and timestamp signer post-quantum</li>
                <li><strong>Certificate Authorities:</strong> each CA with its key, what its own certificate is signed with, when it expires and how many live certificates it has issued. The system signing CA is marked</li>
                <li><strong>Live Certificates:</strong> certificates that are neither revoked nor expired, one row for each key algorithm and the algorithm it is <strong>Signed With</strong>, by when they expire: within 1 year, 1 to 3 years, beyond 3 years. Family is Classical when either key is. A certificate&apos;s key algorithm is the one its request recorded; a certificate with no request on record, such as an adopted one, is listed as Not recorded</li>
                <li><strong>Count certificates still valid after</strong>, on that table&apos;s header, is for a deadline such as the day classical keys must be gone: the table gains a column of the certificates still valid after it. Left empty, it uses the earliest sunset date of a classical algorithm, when the Certificate Policy sets one; the line under the date says which</li>
                <li><strong>Algorithm Policy:</strong> the Forbidden Algorithms and the Algorithm Sunset Rules of Settings, with the live certificates that outlive each sunset. The compliance scan lists those certificates one by one as findings</li>
                <li><strong>Stored Private Keys</strong> and <strong>This Instance&apos;s Own Keys:</strong> the stored keys waiting to be re-encrypted under the passphrase-derived key (each start of the node does it while the signer is unlocked), and the system signing key, the journal checkpoint key, the Web TLS key, the signer channel and the session token key, with what each one protects. These rows describe the whole instance and are shown only to an account with instance-wide access</li>
                <li><strong>SSH CA Keys:</strong> by key type. Every SSH key type is classical today</li>
                <li><strong>Classical by Design:</strong> SCEP, ACME account keys, DPoP, passkeys, TLS key exchange, keys on an HSM and Windows autoenrollment, with why each is classical, what it waits on and whether it is in use here. The TLS key exchange row shows what this node&apos;s connections negotiated</li>
                <li>The counts are taken in the database and kept for up to a minute, so a large instance can open the page as often as it likes</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/post-quantum/readiness
            </div>
        </section>
    );
}

function ExpiryCalendar() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Expiry Calendar</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/certificates/expiry
            </div>
            <p className="text-ink leading-relaxed mb-3">
                When certificates expire, by day and by month, so that a busy renewal period shows up
                early.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>Under the title, one line says which months the page counts, with the Range and Show revoked controls beside it</li>
                <li>A calendar of one month, starting on the current month, with the number of certificates that expire on each day. The days take the height of the window. The arrows move a month at a time, and This month comes back. Today&apos;s date is a dark disc, explained under the calendar</li>
                <li>When the month shown has nothing expiring and a later month of the range has, <strong>Next expiry</strong> beside the month&apos;s name jumps to that month</li>
                <li>Beside it, as tall as the calendar, a bar for each month: 18 months when they fit, else 12, or the range you pick (12, 18 or 24 months, 5 years or All). Click a bar to show that month in the calendar</li>
                <li>A bar is colored by status, not by urgency: In expiry warning, Active, Expired and Revoked. The tiles above the calendar, labeled Expiring in this range, give the same counts for the months the bars show and carry the colors. The month shown in the calendar has a teal outline among the bars</li>
                <li>Revoked certificates are left out of the counts and the bars until you turn on Show revoked</li>
                <li>When no certificate expires in the months shown, the page gives the next expiry date and a button that shows its month</li>
                <li>Click a day to open Leaf Certificates with the certificates that expire on it, or Open in Leaf Certificates for the whole month; the button is there only when the month has something expiring</li>
                <li>The range, the month and Show revoked are kept in the page address, so a reload or a shared link shows the same view</li>
                <li>On a narrow screen the bars stand under the calendar. The arrow keys, Home and End move between days</li>
                <li>Days and months are those of your browser&apos;s time zone, the dates the certificate list shows, so a certificate that expires just after midnight UTC can fall on the day before</li>
                <li>The page follows the console&apos;s scope: pick a CA or a space in the top bar to narrow it</li>
                <li>The page changes nothing. Reissue a certificate from its own page</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/certificates/expiry-histogram<br />
                GET /api/v1/admin/certificates
            </div>
        </section>
    );
}

function MyAccount() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">My Account</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/account&nbsp;&nbsp;(the old /admin/security opens it)
            </div>
            <p className="text-ink leading-relaxed mb-3">
                The signed-in person&apos;s own account. It is not in the sidebar sections; it is the
                same page in the management console and in self-service.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>Three tabs: General, Security and Badges</li>
                <li>General: username, display name, first and last name, email</li>
                <li>Security: change the password (a Directory account is told to change it in the directory instead), set up or remove the authenticator app (TOTP), register or remove security keys (WebAuthn), and manage client certificates (mTLS). Adding a factor asks for step-up once the account has one, as removing one does</li>
                <li>Badges: the account&apos;s access badges, made and changed here (see Access Badges)</li>
                <li>Logout, at the foot of the sidebar and not on this page, ends every session of the account on every device</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/account<br />
                GET /api/v1/account/mfa<br />
                PUT /api/v1/account/password
            </div>
        </section>
    );
}

function AccessBadges() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Access Badges</h2>
            <p className="text-ink leading-relaxed mb-3">
                A badge keeps a subset of the grant sources your account already holds: a narrower way of
                working, such as auditing one CA, without changing your groups or roles. Wearing none, you have
                every right your account holds.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Making one.</strong> On the Badges tab of My Account, <strong>New badge</strong> asks for a name and the grant sources to keep, ticked from the ones you hold; the server refuses anything else. Edit and Delete are on each badge. A session wearing a deleted badge goes badgeless at its next refresh</li>
                <li><strong>Wearing one.</strong> The Badge control in the top bar lists your badges and No badge; with none it reads Default (no badge). Switching asks you to confirm, gets a new access token and reloads the console, so anything not yet saved on the page is lost</li>
                <li><strong>Step-up.</strong> Putting a badge on, or switching to a narrower one, happens at once. Taking a badge off, or switching to one that keeps more rights, asks for step-up first. Editing the badge you wear so that it keeps more asks for it too</li>
                <li><strong>Another user&apos;s badges.</strong> An administrator manages a user&apos;s badges on the user&apos;s page under Users, with step-up for each change</li>
            </ul>
        </section>
    );
}

function ClientCertificates() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Client Certificates</h2>
            <p className="text-ink leading-relaxed mb-3">
                Where mTLS is on, an account can sign in with a client certificate. A certificate is only ever one
                of your two sign-in factors, and it never counts for step-up: a sensitive action still asks for
                your authenticator app or security key.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>The first-time setup page enrolls an authenticator app or a security key only. Client certificates are enrolled on the Security tab of My Account once you have one of those, and enrolling one asks for step-up</li>
                <li>Revoking one of your client certificates there signs out every session of your account, this one included</li>
                <li>Reset MFA, on a user&apos;s page, leaves client certificates in place; revoke them separately when they are not to be trusted</li>
            </ul>
        </section>
    );
}

function AuthenticationRoutes() {
    return (
        <section className="mb-10">
            <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                <h3 className="text-lg font-semibold text-ink mb-2">Authentication Routes</h3>
                <p className="text-ink leading-relaxed">
                    The sign-in pages are not under /admin. They are at the root of the site and are
                    shared with self-service:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mt-2">
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/banner</code> — the sign-in banner, where one is set, shown before the sign-in form</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/login</code> — the username and password form. It links to /claim, and offers sign-in with a client certificate where mTLS is on</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/claim</code> — claim an account with a one-time claim token and set its password</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-setup</code> — first-time MFA enrollment: an authenticator app or a security key. A client certificate is enrolled later, from My Account</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-verify</code> — the second factor at sign-in</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-callback</code> — where a sign-in with a client certificate returns to the console</li>
                </ul>
            </div>
        </section>
    );
}

export const sections: GuideSection[] = [
    { order: 0, Section: Introduction },
    { order: 10, Section: StepUp },
    { order: 20, Section: Sessions },
    { order: 30, Section: DarkMode },
    { order: 40, Section: ToursAndFieldHelp },
    { order: 50, Section: NavigationStructure },
    { order: 60, Section: Dashboard },
    { order: 80, Section: LeafCertificates },
    { order: 100, Section: CertificateRequests },
    { order: 110, Section: CertificateInventory },
    { order: 130, Section: PostQuantumReadiness },
    { order: 140, Section: ExpiryCalendar },
    { order: 350, Section: MyAccount },
    { order: 352, Section: AccessBadges },
    { order: 354, Section: ClientCertificates },
    { order: 360, Section: AuthenticationRoutes },
];
