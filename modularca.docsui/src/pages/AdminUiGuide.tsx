export default function AdminUiGuide() {
    return (
        <div className="max-w-4xl mx-auto">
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

            {/* MFA Step-Up on Sensitive Operations */}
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
                        <li><strong>Serials:</strong> revoke a serial with no certificate, and, as a separate operation, revoke every serial missing from a CA&apos;s refused CRL</li>
                        <li><strong>Requests:</strong> approve and deny; download the certificate and key of a request whose key the server generated</li>
                        <li><strong>Certificate authorities:</strong> create, change, renew the CA certificate, reissue the infrastructure certificates; change service URLs, CRL schedules, LDAP publishers and a CA&apos;s protocol configuration</li>
                        <li><strong>Profiles and templates:</strong> create, change and delete</li>
                        <li><strong>SSH:</strong> create or disable an SSH CA key, sign a user or host certificate, revoke one, change login names, and create, change or delete an SSH profile</li>
                        <li><strong>Users, groups and roles:</strong> create, change and delete; reset a password; reset MFA; add or remove a group member</li>
                        <li><strong>Ceremonies:</strong> start, approve, reject, cancel and execute</li>
                        <li><strong>Spaces:</strong> create, enable, disable and change settings</li>
                        <li><strong>Settings:</strong> every save on the Settings page, the security and password policies, rate limits, feature flags, the instance mode (on System Health), the instance CA policy (on Spaces Policy), the ACME policies (on ACME) and the backup settings (on Backup &amp; Restore), replacing the JWT secret and restarting the application</li>
                        <li><strong>Operations:</strong> create a backup, restore one and change backup encryption; change or run a scheduled job; create, change or delete an IP access list rule, and the IP access master switch and exempt paths; the Web TLS certificate reissue</li>
                        <li><strong>Enrollment:</strong> create an enrollment credential; create or delete an ACME account key (EAB); deactivate an ACME account</li>
                        <li><strong>Your own account:</strong> change the password or email; set up or remove the authenticator app, a security key or a client certificate</li>
                    </ul>
                    <p className="text-ink leading-relaxed mb-3">
                        Not on the list: making a certificate request, issuing or canceling one, and dismissing
                        an expiry warning.
                    </p>
                    <p className="text-ink leading-relaxed">
                        The server enforces this, not the console: a call to one of these operations without a
                        valid confirmation is answered 403. The Authentication Flow page describes the token
                        behind it.
                    </p>
                </div>
            </section>

            {/* Dark Mode */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Dark Mode</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The theme button at the top of the sidebar, beside the book icon, switches between light
                    and dark. The choice is kept in the browser&apos;s local storage and applies at once to
                    every page. On a first visit the console follows the operating system&apos;s setting.
                </p>
            </section>

            {/* Tours, field help and small screens */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Tours, Field Help and Small Screens</h2>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Crash course</strong>, on the Dashboard, visits the Dashboard, Authorities, Profiles, Request Certificate, Leaf Certificates and System Health, and ends at the Quick Start. The Dashboard offers it in a card until it is started or dismissed; the button stays after that</li>
                    <li><strong>Walkthrough</strong>, beside the heading of the Dashboard, Leaf Certificates, Request Certificate, a CA&apos;s page and System Health, points out the parts of that page one stop at a time</li>
                    <li><strong>Elaborate</strong>, on a stop that has it, goes through the parts of that section one at a time; Back to section or Escape returns to the stop</li>
                    <li>A tour points and never acts: none of the three changes anything but the account&apos;s own record of the tour</li>
                    <li>An <strong>(i)</strong> beside a field opens what the field is for, underneath it, on a press and never on hover. Request Certificate has one on the four fields of step 1 and the three ways of supplying a key; New certificate authority has one on Space, root or intermediate, Common Name, Key Algorithm, Key Size, Validity, Label, Parent CA and key ceremonies</li>
                    <li>A table is half, three quarters or the whole width of the page: the narrowest of the three that shows every column whole, so tables on different pages end on the same few edges. Inside a card, a drawer or a pair of tables side by side, it fills its place. A filter row above a table is as wide as the table. Columns pack to the left; a text column grows while there is room and gives the room back before the table scrolls sideways, and resizing a column can move the table to another width</li>
                    <li>On a phone, below a width of 768 pixels, each row of a table is a card with a title, a status and two facts. All fields shows the rest, Sort by replaces the column headings, and selection, bulk actions, export and paging work as on a wide screen</li>
                    <li>The book icon beside the theme toggle opens the documentation in a new tab. The documentation needs sign-in, and an account reads the pages for its role: administrator, operator, auditor or requester</li>
                </ul>
            </section>

            {/* Navigation Structure */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Navigation Structure</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The sidebar has five sections. An entry is shown only to an account that may use it, and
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
                    <strong>Administration:</strong> Ceremonies, Spaces Policy, Settings, Audit Logs,
                        Notifications, IP Access Lists, Backup &amp; Restore, Schedules, Web TLS Certificate,
                        Software Update
                </div>
                <p className="text-ink leading-relaxed mt-3 mb-3">
                    An operator (the Operator role) sees Dashboard, Leaf Certificates, Request Certificate,
                    Certificate Requests, Certificate Inventory, Post-Quantum Readiness, Expiry Calendar,
                    Enrollment Credentials and Ceremonies. Since 0.4.7 it changes no CA and none of its
                    settings, so the CA Management pages, Compliance and ACME are not shown to it, and the
                    pages it opens offer no link to them. Revoking, holding or releasing a CA&apos;s own
                    certificate, or the OCSP responder, TSA or CMP signer certificate a CA uses, needs
                    ca.manage on that CA, so those buttons are not offered to an operator. When Ceremonies
                    is the only page an account has in the last section, as for an operator, that section is
                    titled Approvals instead of Administration.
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

            {/* Dashboard */}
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
                    <li><strong>CA Overview:</strong> up to eight CAs, each as Root or Sub, with its name, its number of certificates and Enabled or Disabled. The internal system signing CA is left out. View All opens Authorities</li>
                    <li><strong>Recent Certificates:</strong> the five latest, by common name, leaving out a CA&apos;s own OCSP responder, TSA and CMP signer certificates. A row opens the certificate&apos;s details, with Revoke and Reissue for an active one. Revoking a CA&apos;s OCSP responder, TSA or CMP signer warns first and can issue its replacement first, as on the certificate&apos;s page</li>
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
                    An empty default means the longest; with an empty default the enrollment protocols, the public enrollment page and cert-manager give a profile that leaves its own longest validity blank a year, as they always have. A profile that inherits takes its parent&apos;s default when it sets none,
                    held within its own shortest and longest. CA certificates, a CA&apos;s own timestamp, OCSP and CMP signer
                    certificates and the console&apos;s TLS certificate always take the longest. A new install sets 365 days on
                    each built-in end-entity profile whose longest allows it; an upgraded install sets none, so it issues as before.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Clearing an expiry warning</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A certificate in its expiry warning, or that expired in the last 30 days, with no replacement is listed
                    under Needs attention, amber while in its warning and red once its alert starts or it has expired. A
                    reissue or renewal clears it and stops its expiry e-mails. When none is coming, there are two other ways,
                    and neither revokes the certificate or changes the CRL and OCSP answers:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Dismiss</span>, on the dashboard row or the certificate&apos;s page,
                        silences the warning and the expiry e-mails. The certificate can still be renewed by hand, by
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
                    GET /api/v1/admin/certificates?pageSize=10<br />
                    GET /api/v1/admin/authorities<br />
                    GET /api/v1/admin/requests<br />
                    GET /api/v1/admin/audit?pageSize=10
                </div>
            </section>

            {/* System Health */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">System Health</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/health
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The state of the instance, one card for each part. Health Checks and Backups read again every 30
                    seconds.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Needs attention:</strong> at the top, a headline with the server&apos;s own status and how many things need attention, such as &ldquo;Degraded, 2 things need attention&rdquo;; a degraded or unhealthy status always comes first. While something is red or amber, a healthy server&apos;s headline says only &ldquo;1 thing needs attention&rdquo;, never &ldquo;Healthy&rdquo; beside a red or amber dot. Below it, one line for each problem the cards find (a protocol that refuses every client, an OCSP responder that cannot sign, a CA notice, certificates in their expiry warning with no replacement, a CA whose CRL schedule is off or missing or whose CRL has expired, the signer&apos;s journal, backups, the instance mode), critical first, then warnings, then checks whose data did not load (listed as Not known, never as healthy), then notices. Each line links to its card or to the page where it is fixed</li>
                    <li><strong>Healthy:</strong> the cards with nothing to report fold into one line that names them; it opens to show them. A link to one of them (for example <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/health#backups</code>) opens it, and so does the page&apos;s walkthrough. The anchors are needs-attention, health-checks, ocsp-responders, enrollment-protocols, security-baseline, backups, certificate-statistics, schedules-and-features, system-status, protocol-activity and instance-mode</li>
                    <li><strong>Instance mode:</strong> at the top while the mode is not full (or cannot be read), and at the bottom of the page otherwise: the mode (full, restricted, maintenance or DR mode), who set it, when and why. <strong>Change mode</strong> opens the four choices, a reason box and the button that sets the mode, with step-up MFA; the button stays disabled until a mode other than the current one is chosen. Restricted mode keeps issuing and revoking and freezes everything that changes how the instance is run. DR mode stops everything except signing in, backups and changing the mode. A banner stands on every page while the mode is not full, and its Instance mode link opens this panel</li>
                    <li><strong>Health Checks:</strong> Database, Audit Database, Keystore, Signer, Signer Journal, TLS Certificate and Disk Space, with the free space. Under the keystore, CA keys held (the CAs whose private key the keystore holds) and CA certificates trusted (every CA certificate in the keystore, with its key or without), with a link to Certificate Authorities</li>
                    <li><strong>OCSP Responders</strong>, <strong>Enrollment Protocols</strong> and <strong>Security Baseline:</strong> described below</li>
                    <li><strong>Backups:</strong> &ldquo;Current&rdquo;, &ldquo;Older than 3 days&rdquo;, &ldquo;None&rdquo;, &ldquo;The latest failed its check&rdquo; or &ldquo;Out of date&rdquo;, when the last backup was made and how many hours ago, how many archives are kept, and where: the backup directory on this host. Nothing copies the archives elsewhere, so a copy off the host is yours to make</li>
                    <li><strong>System Status:</strong> the version, Server Uptime and Current Time</li>
                    <li><strong>Certificates:</strong> one line with the end-entity certificates, active, revoked, expired and in expiry warning, and a link to Certificate Inventory</li>
                    <li><strong>Schedules and Features:</strong> how many CAs publish a current CRL on a schedule that is on and since when every one of them has (the oldest of their CRLs), how many CRLs need attention, and how many feature flags are on and off, with links to CA Distribution and Settings</li>
                    <li><strong>Protocol Activity:</strong> how many EST, SCEP, CMP, ACME and MSAE requests were audited in the last 24 hours, of the CAs whose audit records you can read; each count opens that protocol's tab of Audit Logs</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The Security Baseline card lists where the instance differs from what a new install starts with: a maximum
                    session lifetime over 12 hours (or none), a password policy that differs from NIST SP 800-63B, and every
                    CA, X.509 or SSH, whose key is RSA under 3072 bits. An upgrade changes none of these: each is as it was
                    stored, and the card links to where the change is made. The first two rows are shown to a system
                    administrator, who alone can read those policies.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The same card lists what each CA's certificate and key have to say over time: a CA certificate
                    that expires within its notice window (two years for a root and one year for an intermediate by
                    default), an end-entity certificate profile whose maximum validity is longer than the CA certificate
                    has left by a tenth of that maximum or more (a certificate issued then is shortened to end five
                    minutes before the CA certificate, with a warning to the requester; the CA's own OCSP responder,
                    timestamp and CMP signer profiles are left out, because their certificates are meant to end with
                    the CA's), a CA whose certificate outlives its parent's, and, when a usage period
                    is set, a key that has been signing longer than it. The windows and the period are under CA
                    Lifecycle Notices on the Security tab of Settings; NIST SP 800-57 Part 1 leaves the usage period
                    of a CA key to your organization's policy, so that notice is off until you set a number. The
                    CA's page shows the same notices with the facts behind them under Key and Certificate Lifetime.
                    A notice is information: no CA stops issuing and <code>/health/ready</code> stays ready
                    (<code>checks.caLifecycle</code> carries the list). Color follows the level everywhere a notice is
                    shown: a notice is blue, a warning is amber, and only something critical is red. Each notice is at
                    most 40 words: what is so, and what to do.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The Health Checks card has a Signer Journal row, from <code>checks.journal</code>: Healthy in green; Not
                    kept in grey for a signer that keeps no journal; blue while revocations are being restored from it, wait
                    to be restored, the journal waits for a restore marker or is still being verified; amber when its volume
                    is low on space or its checkpoint is overdue; red when the volume is nearly full, the signer refuses a
                    CRL, or the journal cannot be written or did not verify. A line under the list gives its records, size,
                    last checkpoint, free space and whether it verified, names each CA that had revocations restored since
                    the service started, and, for a refused CRL, links to the missing serials on the CA&apos;s page.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The Health Checks card shows the readiness payload, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/health/ready</code>,
                    which answers only a caller the SystemAuditor policy admits. Its signer entry says whether the signer has unlocked its
                    keystore, and, on an install with SSH CAs, how many SSH CA keys the signer holds
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">checks.signer.sshKeys</code>):
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">total</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">held</code>: the card shows them as &ldquo;2 of 3 held by the signer&rdquo;</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">awaitingImport</code>: keys that are still key files on the node, each with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">id</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">name</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">reasonCode</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">reason</code></li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">notHeld</code>: keys recorded as the signer&apos;s for which the unlocked signer lists no key, with the same four fields</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">unknown</code>: how many keys could not be checked because the signer is locked or did not answer</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The reasons here are one fixed sentence per code and name no path; the SSH CA key&apos;s own page has the whole
                    reason, with the path. An SSH CA key that is not held never makes the node unhealthy: SSH is not a reason to
                    take a node that issues X.509 certificates out of service. <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">sshKeys</code> can
                    be null when the keys could not be read.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    When the instance finds at start that it is running from an earlier or copied state (a snapshot of the
                    machine was rolled back, its volumes were restored, or it was cloned), a notice stands at the top of every
                    console page until a system administrator acknowledges it with step-up. It says after which time
                    certificates and revocations of the earlier timeline are not known here, and that the CRL numbers were
                    raised. The same notice is in the readiness payload under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">checks.continuity</code>,
                    whose <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">status</code> is <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">notice</code> while
                    one stands. It never makes the node unhealthy: an instance that came back after a rollback keeps serving.
                    A certificate from the lost time can be revoked from its CA&apos;s page, by its serial alone or by supplying
                    the certificate.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Certificates come back too. At every start, and before its revocations, each node asks the signer for the
                    certificate records its journal holds for every CA since the last comparison, and writes back each
                    certificate the database has lost: rebuilt from the record and verified under the key of the CA
                    certificate the record names, of any key generation. Its profile, request or ACME order is linked only
                    when the journal vouches for the record and the row still exists; a request or order is marked issued
                    only when it is clearly the same issuance. A restored certificate has no escrowed private key, is marked
                    &ldquo;restored&rdquo; in the certificate list (the Origin filter finds them) and on its page, and is
                    audited as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertificateRestoredFromJournal</code>;
                    a notice says how many were restored for which CA. A serial recorded as revoked with no certificate
                    becomes the restored certificate&apos;s revocation. CA certificates and SSH certificates are not restored.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Revocations are given back the same way. At start each node asks the signer for the
                    revocations its journal holds for every CA and makes again the ones the database has lost; a notice says
                    how many were restored for which CA. Where it cannot (the signer does not vouch for its journal for that
                    CA), the signer refuses the CA&apos;s next CRL, and the CA&apos;s page lists every serial that CRL would have
                    left out, under &ldquo;Certificates This CA Does Not Hold&rdquo;:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Revoke serial</span> on a row, or <span className="font-semibold">Revoke the selected serials</span> for the rows you tick: one step-up and one note. A serial whose certificate the CA still holds is revoked on the certificate&apos;s page, which the row links to.</li>
                    <li><span className="font-semibold">Revoke all</span> is set apart below the list, because it is a heavier act than revoking the rows you chose. Its dialog names the certificate authority and the exact number of serials, says that they are revocations the signer already published on a CRL for this CA and that revoking cannot be undone, and its button stays disabled until you type the name of the certificate authority. It asks for a step-up of its own (&ldquo;Revoke every serial missing from a certificate authority&apos;s CRL&rdquo;): the step-up for revoking a serial does not open it.</li>
                    <li>If the list changes between the moment you read it and the moment you confirm (another administrator revoked some, or the signer refused a newer CRL), nothing is revoked and the dialog says so; read the list again and confirm what it shows now. Ticking every row is treated as Revoke all.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Needs attention lists every enabled protocol configuration that cannot serve a request on its
                    CA, with the reason its endpoint refuses on: SCEP on a CA whose key is not RSA, a missing signing or
                    certificate profile, a signing profile of another certificate, EST or MSAE with no authentication method,
                    a disabled CA, or a CA certificate that is revoked or outside its validity. Nothing is switched off for you.
                    Fix it under Protocol Configuration, or turn the protocol off. An OCSP responder that cannot sign is on the
                    OCSP Responders card. The CA&apos;s own page and the Protocol Configuration table show the same reasons. The Enrollment
                    Protocols card is shown on its own only for what the list does not say: a protocol that issues under a
                    profile the system keeps for its own certificates.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Below those, the card lists every enabled protocol that issues under a profile the system keeps for its
                    own certificates (CMP signer, OCSP responder, TSA, Web TLS). A CA created after setup by a build before
                    0.4.6 took the CMP signer profile by mistake. Nothing is rewritten for you: under Protocol Configuration,
                    choose a profile for end-entity certificates for each and save.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /health/ready<br />
                    GET /api/v1/admin/continuity/notice<br />
                    POST /api/v1/admin/continuity/events/&#123;id&#125;/acknowledge<br />
                    GET /api/v1/admin/authorities/hierarchy<br />
                    GET /api/v1/admin/certificates/lifecycle-summary<br />
                    GET /api/v1/admin/crl-schedules<br />
                    GET /api/v1/admin/backup/dr-status
                </div>
            </section>

            {/* Certificates */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Certificates</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/certificates
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Every end-entity certificate of the CAs you may view, in one table. The sidebar calls the
                    page Leaf Certificates. CA certificates are not listed; they are on Authorities, and the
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
                    <li>For one that the CA&apos;s current key uses, <strong>Issue a replacement first</strong> is on by default for whoever may reissue it there (ca.manage at system scope), and never offered for a hold. It issues the new certificate and points the CA at it, then revokes the old one with the reason you chose (Key Compromise stays Key Compromise): two step-up confirmations, one for each step. If the second is cancelled or fails, the dialog says the replacement is in use and the old certificate is not revoked yet, and Revoke then runs only the revocation. One that only an older key of the CA uses is warned about and not replaced: it ends with that key</li>
                    <li>The Dashboard&apos;s quick revoke shows the same notice and option. Revoking several at once lists the service certificates among them, each with a link to its CA&apos;s page, and offers no replacement</li>
                    <li>The certificate&apos;s page also has Copy Serial, Reissue, Retire, Dismiss warning and Access Control (ACL). A CA&apos;s OCSP responder, TSA or CMP signer shows Reissue on the CA page instead, which opens that CA&apos;s Services tab</li>
                    <li>A serial is shown in whole octets of upper-case hex, as OpenSSL prints it (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">02C06F</code>, not <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">2C06F</code>). An address or an API call takes it in either form</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The page has two tabs, X.509 and SSH, for whoever can use both. The SSH tab
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/certificates?tab=SSH</code>) lists the SSH
                    certificates of every SSH CA key you may view, with the key as a column and as a filter, and has download,
                    revoke and &ldquo;Find by host log line&rdquo;. It is shown to whoever may view certificates on an SSH CA. See SSH below.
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

            {/* Request Certificate */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Request Certificate</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/certificates/request
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Make a certificate request. The form does not issue the certificate: the request goes to
                    Certificate Requests, where it is approved if its request profile requires that, and then
                    issued. The form has four steps.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Step 1: CA and Profiles.</strong> Choose the issuing CA first, then the request, signing and certificate profile that go with it. The CA is already chosen when you can use only one or the console is scoped to one; under a space scope the space&apos;s CAs are offered. With several, the form starts on the default CA, marked (default), when you can request from it and the scope offers it, and otherwise starts empty; once you choose a CA, your choice stands. On a new install the default CA is the Issuing CA that setup made. Changing the CA clears the profiles. What These Profiles Allow, beside it, shows what the server will hold the request to; on a wide screen it stays in view while you fill in the later steps</li>
                    <li>What These Profiles Allow gives a name rule in words, such as &ldquo;a host name in lower case&rdquo;, with the pattern itself on hover. Once a key is chosen or a CSR is read, its key usages are those that key can perform, as issuance writes them: an ML-DSA, SLH-DSA, Ed25519 or Ed448 key leaves out Key Encipherment, Data Encipherment and Key Agreement, an ECDSA key the first two, and a line names what is left out</li>
                    <li><strong>Step 2: Key.</strong> Paste CSR, Upload CSR File, or Generate Key Pair, which has the server make the key</li>
                    <li><strong>Step 3: Certificate Fields.</strong> The subject (CN, O, OU, L, ST, C) and the Subject Alternative Names: DNS, IP, email, URI and UPN. Each box shows the field&apos;s full name until you type, and a required field is marked with an asterisk. A field&apos;s errors appear once you leave it or press Request Certificate, not while you type. A field the request profile does not allow is not offered, unless a pasted CSR carries it</li>
                    <li><strong>Step 4: Validity.</strong> Not Before and Not After, within the ceiling the form shows. Not After is filled in from the certificate profile&apos;s default validity, within the profiles&apos; limits, and follows Not Before until you change it</li>
                    <li>While Request Certificate cannot be pressed, a line beside it names the first thing still missing</li>
                    <li>A key the server generated is held with the request. Once the certificate is issued, both are downloaded once from the request (see Certificate Requests)</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The page has two tabs, X.509 and SSH, for whoever can use both. The SSH tab
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/certificates/request?tab=SSH</code>) signs an
                    SSH key for a user of the console, a service identity or a host. It is shown to whoever may sign on at
                    least one SSH CA. See &ldquo;Signing for a user, a service identity or a host&rdquo; under SSH below.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Key algorithms</h3>
                <p className="text-ink leading-relaxed mb-3">
                    With Generate Key Pair, Key Algorithm lists only the keys that the chosen signing profile
                    and certificate profile both allow. The most the server can generate is:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>RSA</strong> 2048, 3072, 4096, 7680 and 8192 bits. The form marks the two largest as high compute</li>
                    <li><strong>ECDSA</strong> P-256, P-384 and P-521</li>
                    <li><strong>Ed25519</strong> and <strong>Ed448</strong></li>
                    <li><strong>ML-DSA-44, ML-DSA-65, ML-DSA-87</strong> and <strong>SLH-DSA-SHA2-128F</strong>, the post-quantum signature algorithms</li>
                    <li>A <strong>Composite ML-DSA</strong> algorithm (experimental), only where the certificate profile lists it by name. The certificate profiles a new install starts with for servers, users and devices list none; see Post-quantum and Composite ML-DSA keys under CA Management</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/request-profiles<br />
                    GET /api/v1/admin/signing-profiles<br />
                    GET /api/v1/admin/cert-profiles<br />
                    GET /api/v1/admin/certificates/key-options<br />
                    POST /api/v1/admin/requests/upload<br />
                    POST /api/v1/admin/certificates/issue-with-key
                </div>
            </section>

            {/* Expiry Calendar */}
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

            {/* Certificate Requests */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Certificate Requests</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/certificates/requests
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The certificate requests of the CAs you may view. A request made in the management
                    console, in self-service or through the API waits here until an operator issues it.
                    The address /admin/certificates/search now opens Leaf Certificates; there is no separate
                    search page.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The columns are Status, Subject (the common name, the full name on hover), Requested By, CA, Algorithm and Submitted. Size is hidden until you show it from the columns menu. The find box searches every request in the list for the chosen status</li>
                    <li>A request shows its subject, its SANs, when it was submitted, and its key and signature algorithms. An issued request links to its certificate, with the certificate&apos;s status now beside the link, so a revoked or expired certificate shows as such</li>
                    <li><strong>Approve</strong> and <strong>Deny</strong> are for a request whose request profile requires approval. Approving records the approval; it does not issue. Both are on ticked rows and in the side panel of one request, with the same dialog and step-up MFA. They need cert.approve on the request&apos;s CA and are shown only to who holds it (cert.revoke before 0.4.7). A request that names no CA is decided by a system administrator only</li>
                    <li><strong>Issue</strong> signs the certificate. A request whose profile requires approval is refused here until it is approved; one whose profile does not can be issued as it is. Issuing needs cert.revoke on the CA</li>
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

            {/* CA Management */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">CA Management</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/authorities/manage
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The certificate authorities you may view, in one table, and the form for a new one. The
                    sidebar calls the page Authorities.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The table shows each CA&apos;s Type (Root, Intermediate or Issuing), Name, Space, Key, Status, OCSP, Children and Expires. A CA that belongs to no space shows Instance under Space. Hover over an OCSP status for the reason it is refused or not served. A row opens the CA&apos;s page</li>
                    <li><strong>+ New certificate authority</strong> asks for the Space, Root CA or Intermediate CA, the subject, Key Algorithm and Key Size, Validity in years (25 is filled in for a root and 10 for an intermediate), a Label, which is permanent, the Parent CA of an intermediate, a CA Certificate Profile, a Public Base URL and Name Constraints</li>
                    <li>Root CA is offered only to whoever manages the whole system</li>
                    <li>An intermediate CA is created under a root CA; a CA under an intermediate is refused</li>
                    <li>On a new install the table holds the root and, under it, the Issuing CA that setup made, unless setup was told not to make one. The Issuing CA is the default CA and signs the console&apos;s certificate; the root starts with only its OCSP responder on among its protocols</li>
                    <li>A CA&apos;s page starts with a summary (label, space, default, key, parent CA, expiry) and what keeps the CA from working: key notices, PQC Only stops, OCSP refusing, protocols that cannot run. Four tabs follow, the open one kept in the address as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">?tab=</code>: <strong>Overview</strong> (Key and Certificate Lifetime, Certificate Details, Service URLs with the CA&apos;s LDAP publishers), <strong>Keys &amp; Renewal</strong> (Certificate History and Renewal, Keys, cross-certificates), <strong>Services</strong> (Protocol Configurations, OCSP Responder, Service Certificates) and <strong>Issued Certificates</strong> (how many end-entity certificates the CA issued, active, expiring, expired and revoked, each a link to Leaf Certificates filtered to the CA; bulk reissue; revoking or adopting a certificate the CA does not hold)</li>
                    <li>Service Certificates is one table of the CA&apos;s OCSP responder, TSA signer and CMP signer: the certificate (linked), its certificate profile, which is changed there and saved for all three, its expiry, its state and Reissue. Reissue confirms first, with Revoke the replaced certificate on by default, then asks for the second factor; the CA points at the new certificate at once</li>
                    <li>These three certificates are reissued there and nowhere else. A certificate&apos;s own page shows Reissue on the CA page in their place, and the ordinary reissue refuses them (409, MCA-RES-017), because it would leave the CA pointing at a revoked certificate</li>
                    <li>Download PEM, in the certificate history, downloads a CA certificate</li>
                    <li>The page shows a CA as Enabled or Disabled and has no switch for it. The API changes a CA&apos;s name, label, default and enabled state with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PUT /api/v1/admin/authorities/&#123;id&#125;</code></li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A new CA&apos;s RSA key is at least 3072 bits, so the form offers 3072, 4096, 7680 and 8192, and the API
                    refuses 2048 with a message that says why: NIST SP 800-57 accepts RSA 2048 only through 2030, and a CA key made
                    today is relied on well beyond that. The default stays ECDSA P-384. A CA that already has an RSA 2048 key keeps
                    issuing and shows a notice on its page and on System Health: it should be replaced before 2031, and because a
                    CA&apos;s key cannot be changed, replacing it means creating a new CA now, moving issuance to it, and retiring
                    the old one once what it issued has expired or been reissued. The same rule and notice apply to SSH CA keys.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Where the server runs on Windows, the platform cannot check a certificate chain that has an Ed25519 or
                    Ed448 key. A CA with such a key, or under one, still issues, but a certificate from it is refused wherever
                    the platform builds the chain: certificate sign-in, mTLS, EST re-enrollment and SCEP renewal. The CA&apos;s
                    page, a group&apos;s page where such a CA is chosen, and the setup wizard say so. The notice
                    appears only where the server answers that it cannot check such a chain; a Linux server was seen to check
                    Ed25519.
                </p>
                <h3 className="text-lg font-semibold text-ink mt-4 mb-2">Post-quantum and Composite ML-DSA keys</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A CA&apos;s key can be post-quantum: ML-DSA (FIPS 204), SLH-DSA (FIPS 205) or, from 0.4.7,
                    Composite ML-DSA (RFC 10073). A composite is one key and one signature made of two halves: an
                    ML-DSA half and a classical half, which is ECDSA, Ed25519 or RSA in the six the console offers.
                    A signature made with it verifies only when both halves verify, so forging one takes breaking
                    both algorithms. Composite ML-DSA is experimental.
                </p>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Warning:</span> Few browsers validate a certificate chain
                        signed with ML-DSA, and none has been tested with SLH-DSA or a composite. A client that does
                        not know the composite algorithm cannot check the certificate at all: RFC 10073 gives no
                        backward compatibility.
                    </p>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    In the form for a new CA, Key Algorithm lists six composites under <strong>Composite ML-DSA
                    (experimental)</strong>, each by what it is made of:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>ML-DSA-65 with ECDSA P-256 (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-ECDSA-P256-SHA512</code>)</li>
                    <li>ML-DSA-65 with ECDSA P-384 (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-ECDSA-P384-SHA512</code>)</li>
                    <li>ML-DSA-87 with ECDSA P-384 (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA87-ECDSA-P384-SHA512</code>)</li>
                    <li>ML-DSA-65 with Ed25519 (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-Ed25519-SHA512</code>)</li>
                    <li>ML-DSA-65 with RSA 3072 PSS (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-RSA3072-PSS-SHA512</code>)</li>
                    <li>ML-DSA-65 with RSA 4096 PSS (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-RSA4096-PSS-SHA512</code>)</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The name in brackets is the algorithm as the API and the profiles spell it: the RFC name without
                    its <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">id-</code> prefix. It is the key algorithm and the
                    signature algorithm alike. A composite has no key size, so the form shows no Key Size for it. The two
                    with an RSA half are marked high compute: the key takes seconds to generate. Under the selector
                    the form names the chosen algorithm and warns that it is experimental and has not been tested in any browser. A
                    CA&apos;s page and a certificate&apos;s page show a composite by its name and what it is made of, with
                    an Experimental tag. The API takes
                    every algorithm of the RFC by name, except one whose RSA half is under 3072 bits: the floor for a
                    CA&apos;s RSA key holds inside a composite too.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Under a composite CA these work: issuing for classical, ML-DSA and
                    composite subject keys; full and delta CRLs; OCSP; renewing the CA&apos;s certificate; reissue and
                    revocation; and enrollment over ACME, EST and CMP. A client connects to ACME, EST and CMP
                    over the instance&apos;s Web TLS certificate, whatever CA it enrolls at, so keep that certificate
                    under a CA with a classical chain unless every client has been tested with a post-quantum one. The CA&apos;s OCSP responder and timestamp signer get ML-DSA keys
                    of the composite&apos;s level (ML-DSA-65 under MLDSA65), not composite keys, in certificates the
                    composite CA signs. A composite key cannot be held on an HSM: the PKCS#11 layer refuses the
                    algorithm.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    These do not work under an ML-DSA, SLH-DSA or composite CA:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Browser trust, beyond a few browsers.</strong> Only some browsers accept an ML-DSA CA or a certificate under it: Edge on Windows 11 was seen to, Firefox was not (the Overview gives the versions). No browser has been tested with an SLH-DSA or composite CA</li>
                    <li><strong>TLS handshakes on Windows.</strong> Measured on Windows 11 (Schannel, .NET 10): a handshake fails inside the operating system&apos;s TLS stack when a peer&apos;s certificate is signed by an ML-DSA or composite CA, before the server&apos;s own check runs. Under such a CA mutual TLS, certificate sign-in and EST with a client certificate do not complete on that platform, and the console&apos;s Web TLS certificate should not be issued by it. The server&apos;s own check of such a chain is made in managed code and is the same on every platform. On Linux an instance served its console over an ML-DSA chain (see the Overview); mutual TLS and certificate sign-in there are unmeasured</li>
                    <li><strong>SCEP.</strong> SCEP needs a CA whose key is RSA and has no post-quantum path. A composite with an RSA half is refused like any other key that is not RSA. Use EST or CMP</li>
                    <li><strong>Windows autoenrollment with a composite key.</strong> The request Windows sends is a CMC message, which the new key signs as CMS, and no standard defines a composite signature in CMS. Such a request is refused with a fault that names the algorithm</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Profiles.</strong> A composite is one algorithm name with no size. The smallest RSA size a
                    certificate profile names, and the certificate policy&apos;s MinRsaKeySize, apply to the RSA half. On
                    a new install the signing profile made with each CA, the CA certificate profile and the
                    infrastructure profiles list the six. The certificate profiles for servers, users and devices list
                    none as a key, so a request with a composite subject key is refused, and the refusal names the
                    profile, until an administrator adds the algorithm to that profile under Keys and signatures.
                    There the six appear under Composite ML-DSA, marked post-quantum, experimental.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>An install made before 0.4.7.</strong> A profile that already exists is never rewritten,
                    so its lists name no composite. A composite root can still be created: a root signs its own
                    certificate and is checked against no profile. A composite intermediate is refused, with code
                    MCA-PRF-000 and before any key is generated, until three lists name the algorithm: Allowed
                    Algorithms of the parent CA&apos;s signing profile, and the key algorithms and the signature
                    algorithms of the CA certificate profile. Each refusal names the profile and the list to change.
                    A CA created before 0.4.7 also signs for a composite subject key only once its signing profile
                    lists the algorithm.
                </p>
                <h3 className="text-lg font-semibold text-ink mt-4 mb-2">ML-KEM encryption certificates</h3>
                <p className="text-ink leading-relaxed mb-3">
                    From 0.4.7 a certificate can certify an ML-KEM key (FIPS 203: ML-KEM-512, ML-KEM-768 or
                    ML-KEM-1024), a post-quantum key that encrypts keys and does nothing else. It cannot sign, so it
                    cannot be a CA, an OCSP or timestamp key, the Web TLS key or a sign-in credential, and no protocol
                    enrolls one: ACME, EST, CMP, SCEP, Windows autoenrollment, cert-manager and the public enrollment
                    page refuse it. It is requested on Request Certificate, in the console or with the API, with a key
                    the CA generates; no CSR is made. Nothing offers it until an administrator ticks it under
                    <strong> ML-KEM</strong> in a certificate profile&apos;s Keys and signatures (and in the signing
                    profile&apos;s Allowed Algorithms, when that lists any). The profile must list keyEncipherment and no
                    extended key usage that signs, such as serverAuth or clientAuth; otherwise it is not saved, and the
                    refusal says what to change. The certificate carries keyEncipherment as its only key usage. The key
                    is delivered once as a .pfx, as every key the CA generates. Reissue, bulk reissue and renewal with
                    the same key work; automatic renewal with a new key skips such a certificate and records why.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A requester can also certify an ML-KEM key they made themselves, from the self-service Request
                    Certificate page (<strong>I Have an ML-KEM Key</strong>) or with POST /api/v1/user/requests/kem/challenge
                    and POST /api/v1/user/requests/kem with the answer. Possession is proven by a challenge specific to ModularCA (no
                    standard defines one outside CMP): the CA encapsulates a secret to the key and the requester answers
                    with an HMAC under it, within ten minutes, once. The request records the proof as KemChallenge, holds
                    no private key, and is approved and issued like any other, under the same profile rules. Only such a
                    certificate, ML-KEM-768 or ML-KEM-1024, can receive a server-generated key encrypted to it (below).
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Wherever the one-time .pfx of a server-generated key is offered (the request form, My Requests, a
                    request&apos;s page), the key can instead be taken encrypted to an ML-KEM-768 or ML-KEM-1024
                    certificate the caller&apos;s own account holds, made from a key the caller proved by challenge: CMS
                    AuthEnvelopedData with one KEM recipient (RFC 5083, RFC 9629, RFC 9936), holding the key as an RFC 5958
                    key package. No password travels in the session. It is the same one delivery, with the same step-up MFA
                    and the same HeldKeyDelivered audit record, which names the form and the recipient serial. ML-KEM-512, a
                    key the CA generated, another account&apos;s certificate and a revoked or expired one are refused. The
                    user guide describes the structure for those writing an opener; OpenSSL 3.5 does not open it.
                </p>
                <h3 className="text-lg font-semibold text-ink mt-4 mb-2">Reissuing a CA&apos;s certificates</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Reissue Certificates, on the Issued Certificates tab of a CA&apos;s page, replaces the live certificates the CA issued with new ones from
                    the same CA or from another CA of the same space that you also administer, for example a post-quantum CA
                    set up beside a classical one. Each certificate keeps its key, subject and names and gets a new serial and
                    validity. It needs ca.manage on the CA. Reissue certificates… opens a form: the Target CA, filters
                    (certificate profiles, expiry dates, subject key family and algorithm), whether each replaced certificate
                    is revoked, whether its holder gets an e-mail, and the pace. Make plan computes a plan in the background.
                    A plan issues nothing: it lists how many certificates would be reissued, how many would be refused and
                    why, by reason and by certificate profile.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Some certificates are left to their client: those a protocol enrolled (ACME, EST, SCEP, CMP, Windows
                    autoenrollment), sign-in certificates, and those no account holds. A certificate issued here would not
                    reach whoever uses them. Run asks for step-up MFA and reissues exactly what the plan would, in the
                    background; the page shows progress and the run continues after a restart. A certificate that changed
                    since the plan is skipped. Cancel run ends it after the certificate it is on; nothing is undone. When
                    the run ends, the report gives the totals and Download report (CSV) lists every certificate with its
                    outcome, reason and new serial. A plan can be run for seven days, and one run at a time works on a CA.
                </p>
                <h3 className="text-lg font-semibold text-ink mt-4 mb-2">Renewing a CA certificate</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A CA&apos;s page lists every certificate the CA has had under Certificate History and Renewal, and offers
                    Renew certificate. A renewal gives the CA a new certificate over the key it already has: the key, the subject
                    and every extension stay; the serial and the validity change. You choose the new validity in years and nothing
                    else. A root signs its own new certificate; an intermediate&apos;s is signed by its parent CA, and cannot end
                    after the parent&apos;s certificate. Where the CA&apos;s scope requires a key ceremony, the action opens one
                    that records the exact expiry, and the renewal happens when the approved ceremony is executed.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The history table shows each certificate&apos;s serial, a one-word status (Current, Earlier, Expired or
                    Revoked; hover for the rest), its validity, how it became the CA&apos;s (First certificate or Renewal),
                    and, on one line, Download PEM and the certificate&apos;s public address. Under CA Information, Parent CA
                    is the parent&apos;s name, linked to its page; a root shows None (root), and a parent outside the spaces
                    you may see is shown as Not visible to you: the server sends nothing that identifies it, and the
                    notice that a certificate outlives its parent&apos;s then names no parent and gives no date.
                </p>
                <ul className="list-disc list-inside text-ink space-y-1 mb-3">
                    <li>The earlier certificate is not revoked. It stays valid until it expires and stays downloadable from the history and at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/ca/&#123;serial&#125;</code>.</li>
                    <li>Certificates issued before and after validate under either CA certificate: both have one name and one key. One CRL and one OCSP responder cover both, at the same addresses.</li>
                    <li>Subordinate CAs are not renewed and keep validating.</li>
                    <li><strong>A root:</strong> give the new root certificate to everyone who trusts the old one (trust stores, devices, clients that pin it) before the old one expires. The product cannot do this for you.</li>
                    <li><strong>An intermediate:</strong> nothing has to be redistributed to those who trust the root.</li>
                    <li>Afterwards, reissue the CA&apos;s OCSP responder, TSA and CMP certificates under Service Certificates on the Services tab: they were issued to end no later than the earlier certificate.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Revoking a CA certificate revokes every certificate that CA has over the same key, with one reason and one
                    date; the confirmation lists them. A hold and its release reach all of them too. The system signing CA is
                    renewed the same way and nothing else changes with it: what depends on it depends on its key. The dialogs
                    say when a validity is longer than common practice (25 years for a root, 10 for an intermediate), which
                    is practice and not a standard&apos;s requirement, and ask for an acknowledgment before a CA whose key is
                    RSA under 3072 bits is renewed to past 2030. A CA certificate that is close to its end or past it is
                    listed under Needs attention and raises a security alert; it does not make the node answer not ready.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Not in this version: renewal with a new key, a changed subject, cross-certificates, renewal by a CA outside
                    this instance, and renewal on a schedule. A CA gets a new key only by creating a new CA.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The page has two tabs, X.509 and SSH, for whoever can use both. The SSH tab
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/authorities/manage?tab=SSH</code>) lists the SSH
                    CA keys and has the form for a new one. It is shown to whoever may list the SSH CA keys or generate one.
                    See SSH below.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/authorities/hierarchy<br />
                    POST /api/v1/admin/authorities/create-root<br />
                    POST /api/v1/admin/authorities/create-intermediate<br />
                    PUT /api/v1/admin/authorities/&#123;id&#125;<br />
                    GET /api/v1/admin/authorities/&#123;caId&#125;/certificates<br />
                    POST /api/v1/admin/authorities/&#123;caId&#125;/renew-certificate<br />
                    GET /api/v1/admin/authorities/&#123;caId&#125;/infrastructure-profiles<br />
                    PUT /api/v1/admin/authorities/&#123;caId&#125;/infrastructure-profiles<br />
                    POST /api/v1/admin/authorities/&#123;caId&#125;/reissue-infrastructure
                </div>
            </section>

            {/* Protocol Config */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Protocol Configuration</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/authorities/protocols
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Which enrollment protocols each CA serves, and how each one admits a client. A protocol
                    that is switched off for the whole instance by its feature flag is not offered here.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The page is a table of the CAs in the top-bar scope, one column per protocol. Each cell
                    says On, Off or Cannot run (in amber: the protocol is on but cannot serve a request there,
                    for the reason System Health gives, which lists it as a warning too), and an enabled protocol that holds its requests to
                    no request profile says so in amber under it. A cell opens that protocol&apos;s settings
                    for the CA below the table. To find a CA, change the scope in the top bar or use the
                    table&apos;s find box. A link that names one CA in its scope and a protocol
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">?ca=label&amp;protocol=MSAE</code>) opens
                    those settings directly.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    In the settings, Enabled and each protocol&apos;s own options are switches. The
                    Signing Profile is one of the CA&apos;s own; a Certificate Profile the system keeps for
                    its own certificates is not offered, and a protocol that already names one warns. The
                    Request Profile, one bound to no CA or to this CA, holds the protocol&apos;s requests to
                    its name rules and approval, and leads the Certificate Profile: for ACME, EST, SCEP and
                    CMP, choosing one selects its default certificate profile and offers only the profiles
                    it allows (all of them when it names none). Without one, ACME issues any name a client proves it
                    controls, EST the names that match the identity the client authenticated with, and SCEP
                    and CMP any names a client asks for, none of them waiting for approval; the settings
                    warn in amber while such a protocol is on. MSAE uses its request profile only for a
                    request that names no template. Client Address is the absolute address clients are
                    pointed at, with a Copy button. Update is available once something has changed.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The protocols are EST, SCEP, CMP, ACME, OCSP and MSAE (Windows autoenrollment). SCEP can be served only by a CA whose key is RSA</li>
                    <li>For ACME, EST, SCEP and CMP, saving a certificate profile the request profile does not allow is refused (MCA-CFG-022), as for a request made in the console. A configuration stored that way by an earlier version still issues as before and saves while that pair is left unchanged; its settings warn in amber, naming the certificate profile the request profile points at. The table cell does not change for it</li>
                    <li>A first setup gives each enrollment protocol the certificate profile its request profile defaults to: ACME TLS Server, EST TLS Server and Client (so a device can re-enroll with its certificate), SCEP Device Client, CMP User Authentication and Email. MSAE and OCSP keep the Main Certificate Profile. An upgrade adds TLS Server and Client but changes no configuration and points no request profile at it: a CA&apos;s EST keeps TLS Server until TLS Server and Client is chosen for it here, or set as the default of Enterprise Server (EST), so its devices can re-enroll</li>
                    <li>SCEP is classical only. A SCEP client encrypts its request to the CA certificate with RSA key transport, so SCEP has no post-quantum path: an ML-DSA, SLH-DSA or Composite ML-DSA CA cannot serve it, a composite with an RSA half included. Turning it on for such a CA is refused. Move devices that enroll at such a CA to EST or CMP</li>
                    <li>EST: HTTP authentication and Require Client Certificate. After EST is turned on for a CA, the first connection that presents a client certificate of that CA can be refused at the TLS handshake. The server keeps its list of EST CAs for <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Est.TrustAnchorRefreshSeconds</code> (60 by default) and reads it again in the background once a connection finds it older than that, so a retry a few seconds later is accepted</li>
                    <li>SCEP: Require Challenge Password</li>
                    <li>CMP: Require Signature Protection. Without a CMP signing certificate, signed responses are signed with the CA certificate; when that certificate lacks digitalSignature, OpenSSL-based clients reject them, and the settings warn</li>
                    <li>ACME: Require External Account Binding makes a client register with an EAB key from the ACME page; the self-service ACME page (/user/acme) then tells a signed-in person that the CA requires it</li>
                    <li>ACME: Allow Private Address Validation (HTTP-01) lets the http-01 check reach private addresses, which an internal CA needs</li>
                    <li>ACME: Allowed Challenge Types lists what the CA offers. The challenge types are <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">http-01</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">dns-01</code>, and the list has a box for each; both are ticked when the CA restricts neither, and at least one must stay ticked. tls-alpn-01 is not served: a CA saved with it by an earlier version ignores that name, and one saved with it alone offers both types</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Defaults for New CAs, a button of its own, sets what each protocol starts with on a CA
                    created from now on: whether it is on, the certificate profile it issues under, and
                    the request profile that holds its requests. The top-bar scope chooses whose defaults
                    they are: a space&apos;s, or the space of the CA in scope, which replace the
                    instance&apos;s for a CA created in it; otherwise the instance&apos;s. A CA that
                    already exists is not changed.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>With nothing set, a new CA has every protocol on under the Main Certificate Profile, or the first end-entity profile by name when there is none of that name, and no request profile</li>
                    <li>A default that names a request profile and leaves the certificate profile to the built-in choice gives ACME, EST, SCEP and CMP the certificate profile that request profile defaults to, when the new CA can use it; otherwise the rule above applies. The choice says which profile that is. A default that names both must pair them as the request profile allows (MCA-CFG-022)</li>
                    <li>A default&apos;s request profile must be bound to no CA. A first setup gives the instance&apos;s ACME, EST, SCEP and CMP defaults the request profiles it seeds for its own CA, so a CA created later in any space holds its requests to the same rules. An upgrade gives no existing default and no existing CA a request profile: they keep taking requests as before, and the page warns where a protocol has none</li>
                    <li>A request profile that a default names cannot be deleted; its Used By list names the default</li>
                    <li>A profile the system keeps for its own certificates is never a default: the CMP signer, OCSP responder, TSA and Web TLS profiles, a profile any CA issues its timestamp signer, OCSP responder or CMP signer from, and a profile that lists time stamping or OCSP signing. A default stored before this was refused is kept, a new CA gets the built-in profile instead, and the card says so</li>
                    <li>A new CA whose key is not RSA starts with SCEP off, whatever the default says. So do the Issuing CA and the root CA that setup creates. A root under an Issuing CA starts with every protocol off but OCSP; turn them on here if clients must enroll at the root</li>
                    <li>The signing profile is always the new CA&apos;s own</li>
                    <li>The instance&apos;s defaults are a system administrator&apos;s to set; a space&apos;s can also be set by someone who may manage CAs in that space</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/protocol-configs/&#123;caId&#125;<br />
                    PUT /api/v1/admin/protocol-configs/&#123;caId&#125;/&#123;protocol&#125;<br />
                    GET /api/v1/admin/protocol-defaults<br />
                    PUT /api/v1/admin/protocol-defaults/&#123;protocol&#125;<br />
                    DELETE /api/v1/admin/protocol-defaults/&#123;protocol&#125;
                </div>
            </section>

            {/* CA Distribution */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">CA Distribution</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/distribution
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    How each CA&apos;s revocation data and addresses reach the people who rely on its
                    certificates. The page has three tabs. The old addresses /admin/crl and
                    /admin/authorities/&#123;caId&#125;/ldap open this page.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>CRL:</strong> one row per CA: its schedule (On, Off or None), the number of its current CRL, how many serials it lists, when it was published, until when it is valid (red once that has passed), when the schedule runs next, its interval, and the full and delta downloads. A CA in a re-key overlap has a second row for its earlier key, which still publishes CRLs; a retired key has none, because its last CRL is final. A row opens a side panel; Open full page opens its schedule. A CA without a schedule gets one from New CRL Schedule</li>
                    <li>A CA has one full CRL schedule. New is offered only while a CA has none, and a second is refused. An install that holds two from an earlier version signs under the enabled one with the highest CRL number, and the page says so</li>
                    <li>The update interval is chosen by name (every hour, 6 hours, 12 hours, day or week) or as a cron expression under Custom. A schedule reads in plain words in your time zone; hover it for the schedule in UTC and its cron expression. The overlap reads in words. It is how long a CRL stays valid after the schedule&apos;s next run, so clients still have a current CRL while the new one is signed and through a short outage. It is at least 10 minutes, even when set shorter</li>
                    <li>Turn Off asks first. While a schedule is off no new CRL is signed, a revocation does not reach the CRL, and the current CRL runs out at its next update; the dialog names the CA and the date. A schedule is not deleted from the console: the CRLs it published are kept under it. A key that is retired gets its last CRL whether or not its schedule is on</li>
                    <li>System Health lists a CA whose schedule is off or missing in amber, and in red once its published CRL has expired. A schedule whose run is more than 10 minutes late is amber too. A disabled CA counts, because what it issued is still relied on; one whose CRL protocol is off and one whose certificate has expired are left out</li>
                    <li><strong>LDAP:</strong> the LDAP publishers of every CA, with a CA column and a CA filter. They publish CA certificates and CRLs to a directory. New asks for the CA and starts encrypted on port 636. Each opens on a page of its own, where the connection can be tested</li>
                    <li><strong>Service URLs:</strong> one row per CA with its public base URL and the CRL address it gives; Edit changes it. Each CA writes its CRL, OCSP and CA certificate addresses into the certificates it issues from that URL. It must be an absolute http or https URL with a host and no query, fragment or user name. The form warns when it is empty (certificates then carry no revocation address) and when it is https</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/crl-schedules/current<br />
                    GET /api/v1/admin/crl-schedules<br />
                    POST /api/v1/admin/crl-schedules<br />
                    PUT /api/v1/admin/crl-schedules/&#123;id&#125;/status<br />
                    GET /api/v1/admin/ldap-publishers<br />
                    POST /api/v1/admin/authorities/&#123;caId&#125;/ldap-publishers/&#123;id&#125;/test<br />
                    GET /api/v1/admin/ca-service-urls<br />
                    PUT /api/v1/admin/ca-service-urls/&#123;caCertificateId&#125;
                </div>
            </section>

            {/* Profiles */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Profiles</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/profiles
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Three kinds of profile decide what a certificate may be: a request profile sets what a
                    requester may ask for, a certificate profile what the certificate holds, and a signing profile
                    which CA signs it and within what limits. The page has an X.509 tab and an SSH tab, and inside
                    each a Certificate, a Signing and a Request tab, with New and Delete; each profile opens on a
                    page of its own. While the instance is in PQC Only mode the SSH tab says so and its New is
                    disabled, as no SSH certificate is signed then.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Certificate</strong> profiles say what goes into a certificate. The form has five parts: Basics (name, CA Scope, CA Profile, Certificate Transparency, wildcards), Usages (Key Usages, Extended Key Usages), Keys (the keys and signatures allowed), Expiry (the shortest and longest validity and the Expiry warning, see the Dashboard section) and Inheritance. The list shows each profile&apos;s Usages, Keys and Validity, and a CT column only while a profile submits to CT logs</li>
                    <li>A validity or warning window is a number and a unit (hours, days, weeks, months, years). A stored value that is not one whole unit, such as P1Y6M, opens as Custom (ISO 8601) and is kept as it is</li>
                    <li><strong>Signing</strong> profiles say which CA signs, under Issuer, and set that CA&apos;s ceilings: Max Path Length, Name Constraints, Allowed EKUs, Allowed Algorithms, certificate policies and the Allowed Cert Profiles. The Max Path column shows only while a profile sets one</li>
                    <li><strong>Request</strong> profiles say what a request may ask for: Subject DN Rules, SAN Rules, Require Approval, the Allowed Cert Profiles and a default one, shown in the Certificate Profile column</li>
                    <li>A certificate or request profile belongs to every CA (System-wide) or to one, under CA Scope. A signing profile belongs to the CA named as its Issuer</li>
                    <li>A certificate profile inherits when Inherits from names a parent. The parent sets the baseline, the profile may only make it stricter, and a field left empty takes the parent&apos;s value. A profile stored with a parent named but inheritance off shows that choice as it is, and keeps it until another is made. Signing and request profiles still have Inherits From and Enable Inheritance. The profile&apos;s page shows the resolved values under Inheritance</li>
                    <li>A signing profile&apos;s inheritance is stored but not applied when a certificate is issued. The form says so</li>
                    <li><strong>Used By</strong>, on each profile&apos;s page and in its side panel, lists what uses it: CAs&apos; own certificates, protocols, protocol defaults, templates, request and signing profiles that name it, profiles inheriting from it, enrollment tokens, waiting requests and bulk reissue runs. A protocol switched off, for its CA or instance-wide, is marked (off); OCSP issues nothing under a profile and is not listed. Users in spaces you cannot see are counted, not named. Past requests and issued certificates are its history</li>
                    <li>On the Certificate, Signing and Request tabs, <strong>In use</strong> beside a name marks a profile anything in Used By uses, history aside. A certificate profile the system uses for its own certificates says so under System Use in its side panel</li>
                    <li>A profile anything uses, or one with history, cannot be deleted: Delete is disabled with the reason, and the server refuses it (409, <code>MCA-RES-007</code> for a certificate profile, <code>MCA-RES-020</code> for the others) naming up to five users. A CA&apos;s only signing profile is kept too. To retire a profile with history, take it out of use and rename it</li>
                    <li>SSH lifetimes are shown in words (1 year, 30 days); the forms still take whole hours</li>
                    <li>A Composite ML-DSA algorithm (experimental) is one name with no size, in a certificate profile&apos;s Keys and signatures and in a signing profile&apos;s Allowed Algorithms. Which profiles list one, and what an install made before 0.4.7 has to add, is under Post-quantum and Composite ML-DSA keys in the CA Management section</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/cert-profiles<br />
                    POST /api/v1/admin/cert-profiles<br />
                    PUT /api/v1/admin/cert-profiles/&#123;id&#125;<br />
                    GET /api/v1/admin/cert-profiles/&#123;id&#125;/resolved<br />
                    GET /api/v1/admin/cert-profiles/&#123;id&#125;/usage<br />
                    GET /api/v1/admin/signing-profiles<br />
                    GET /api/v1/admin/signing-profiles/&#123;id&#125;/usage<br />
                    GET /api/v1/admin/request-profiles<br />
                    GET /api/v1/admin/request-profiles/&#123;id&#125;/usage<br />
                    GET /api/v1/admin/ssh/profiles/&#123;kind&#125;/&#123;id&#125;/usage
                </div>
            </section>

            {/* ACME Management */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">ACME Management</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/acme
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    What an administrator needs to hand an ACME client, and to keep its accounts in hand: where the
                    CA&apos;s directory is and whether it answers, the accounts clients have registered, and the keys a
                    client registers with when the CA requires external account binding. Everything is of the CAs you
                    manage, narrowed by the scope in the top bar.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Client address</strong> (on top): the directory URL of the chosen CA, in the form https://&lt;public name&gt;/acme/&lt;ca-label&gt;/directory, with Copy, and a certbot command to copy, which asks for the account key when the CA requires one. People with no administrative role read the same URL on the self-service ACME page (/user/acme); it is not on the public pages</li>
                    <li><strong>Answering:</strong> whether the chosen CA&apos;s directory answers clients, and why not when it does not: ACME switched off instance-wide, off for the CA, or on but unable to run, when the directory answers and every order is refused</li>
                    <li><strong>Account keys:</strong> the account key requirement across the CAs shown, for example &quot;Required on 1 CA&quot;, by the rule a new account meets and the directory announces: the instance setting or the CA&apos;s own</li>
                    <li><strong>ACME audit log:</strong> a link to the ACME tab of Audit Logs, for the chosen CA</li>
                    <li><strong>Accounts</strong> tab: the ACME accounts of the CAs you manage, newest first and a page at a time, with their CA, status, contact, the account key they registered with and their orders; Find narrows them by contact, key thumbprint, CA label or account ID. Deactivate, with step-up MFA, ends an account as its client could: the client can no longer use it and its pending orders are canceled; an order already being finalized is left to finish, and certificates already issued stay valid. Its status then reads Deactivated by an administrator</li>
                    <li><strong>Account keys (EAB)</strong> tab: create the key ID and HMAC key a client registers with, for one CA and with an expiry (30 days unless changed, or none). The HMAC key is shown once, when the key is created; it is kept sealed and erased once the key has registered an account. Keys created before 0.4.7 are accepted at every CA, as before, and the list says so. A key is shown as ready, used or expired, and can be deleted</li>
                    <li><strong>Settings</strong> tab: the ACME policies (system administrators only): External Account Required, Enforce CAA and the Terms of Service URL, for the whole instance, saved with step-up MFA</li>
                    <li>Whether a CA serves ACME, whether it requires external account binding and which challenge types it offers are set under Protocol Config, not here</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/acme/directories<br />
                    GET /api/v1/admin/acme/accounts<br />
                    POST /api/v1/admin/acme/accounts/&#123;id&#125;/deactivate<br />
                    GET /api/v1/admin/acme/eab-keys<br />
                    POST /api/v1/admin/acme/eab-keys<br />
                    PUT /api/v1/admin/config/acme-policies
                </div>
            </section>

            {/* SSH */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">SSH</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Routes: /admin/authorities/manage?tab=SSH, /admin/authorities/ssh/&#123;id&#125;,
                    /admin/certificates?tab=SSH, /admin/certificates/ssh/&#123;id&#125;, /admin/certificates/request?tab=SSH
                    (the old /admin/ssh paths redirect here until 0.5)
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Manage SSH CA keys and SSH certificate issuance. Supports both user and host certificate types.
                    SSH has no menu entry of its own. Each part is an SSH tab on the page for the same thing in X.509:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Authorities, SSH tab:</span> the SSH CA keys, the form for a new key, and the plaintext notice. A key&apos;s own page, with its review date, storage, login names and revocation list, is under Authorities at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/authorities/ssh/&#123;id&#125;</code></li>
                    <li><span className="font-semibold">Leaf Certificates, SSH tab:</span> the SSH certificates of every SSH CA key you may view, download and revoke, and &ldquo;Find by host log line&rdquo;. A certificate&apos;s own page is under Certificates at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/certificates/ssh/&#123;id&#125;</code></li>
                    <li><span className="font-semibold">Request Certificate, SSH tab:</span> Sign key, for a user, a service identity or a host</li>
                    <li><span className="font-semibold">Profiles:</span> the SSH Signing, SSH Cert and SSH Request tabs, as before</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A tab is shown only to whoever can use it, and a page opens for whoever can use one of its tabs.
                    SSH CAs belong to the instance, not to a space: while the console&apos;s scope is set to a space, or to a
                    CA of a space, each SSH tab says so and shows nothing else.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    While PQC Only is on for the instance, every SSH tab and an SSH CA key&apos;s page say that SSH CAs
                    sign nothing new and none can be created, since no post-quantum SSH key type exists yet. The SSH CA
                    keys&apos; + New is disabled with that reason beside it, and Sign key cannot be submitted. A space in PQC
                    Only does not affect SSH. Request Certificate offers the CA key picker only when there is a key to pick.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>View and manage SSH CA signing keys</li>
                    <li>Grant login names: who may get a certificate that logs in as which account</li>
                    <li>Sign a key for a user of the console, for a service identity, or for a host</li>
                    <li>Set certificate validity periods and extensions</li>
                    <li>Download Key Revocation Lists (KRL)</li>
                    <li>View and revoke issued SSH certificates, and find one from a host log line</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Recommended setup</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Create two SSH CA keys: one of type user and one of type host. The form asks for one type and creates a
                    key that signs that type only. The two public keys go to different places: servers trust the user CA
                    key, clients trust the host CA key. They need different lifetimes, and a leaked host CA key then cannot
                    mint logins. The API still accepts a key that signs both, for keys and scripts that already do.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">User certificates:</span> 12 hours by default and 24 hours at most. A new user key&apos;s longest certificate is pre-filled as 24 hours, and the seeded user request profile allows 12</li>
                    <li><span className="font-semibold">A sensitive login name</span> such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">root</code>: grant it with a longest certificate of 1 hour. See Login names below</li>
                    <li><span className="font-semibold">Host certificates:</span> 1 year. A new host key&apos;s longest certificate is pre-filled as 8760 hours. Each host certificate is signed by hand, so a year keeps that work reasonable. An expired host certificate does not lock anyone out: clients ask about the host key again, as they do for a host with no certificate</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A certificate&apos;s lifetime is the smallest of what the SSH CA key, the three profiles and the login name
                    grants allow. Set it in one place:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">The SSH CA key</span> holds the hard ceiling. Nothing can issue a longer certificate from it</li>
                    <li><span className="font-semibold">The request profile</span> holds the everyday number, and decides which signing and certificate profiles a person may ask through and whether a request needs approval. Change this one to change how long people&apos;s certificates last</li>
                    <li><span className="font-semibold">The signing profile</span> names the SSH CA key and the extensions a certificate gets when the request asks for none. It is created with the key, at the key&apos;s ceiling. Leave its lifetime there</li>
                    <li><span className="font-semibold">The certificate profile</span> limits the login names or hostnames and the extensions a certificate may carry. Leave its lifetime at the ceiling too</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A new install is seeded with two user certificate profiles. <span className="font-semibold">SSH User Cert - Standard</span> takes
                    any valid login name, at most three, and allows a terminal (permit-pty) and permit-user-rc; a request
                    through it that asks for agent, port or X11 forwarding is refused. <span className="font-semibold">SSH User Cert - Forwarding</span> is
                    the same with agent and port forwarding on every certificate. It is seeded but attached to no request
                    profile: add it to a request profile&apos;s certificate profiles for the people who need forwarding. Agent
                    forwarding lets a compromised server use the holder&apos;s access to other servers, which is why it is not the
                    default, and why the signing profile created with a user key now gives a terminal and nothing else.
                    An install that already had SSH profiles keeps them exactly as they are; only new installs and new keys
                    get these defaults.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <span className="font-semibold">The type of a profile.</span> An SSH request profile and an SSH certificate profile each have a
                    Certificate type: User, Host or Either. A User profile is offered and accepted only for user certificates,
                    a Host profile only for host certificates, and an Either profile for both. A profile of the other type is
                    refused when a key is signed, with a message that says so. The five profiles a new install is seeded
                    with carry their type. On an upgrade the type is set on those five where they still have their seeded
                    names, and every other existing profile is Either, which is how it worked before. Set the type on your
                    own profiles under Profiles, so that a form for a user certificate no longer offers a host profile.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <span className="font-semibold">The review date.</span> An SSH CA key does not expire. Each key has a Review by date: two years after it was
                    created for a key that signs user certificates, five years for a host-only key. Nothing stops working on
                    that date. The key keeps signing, its certificates stay valid and its revocation list is still served. From
                    90 days before the date, and after it, the key list and the key&apos;s page mark the key as due for review, and
                    the administrators are told once by the daily expiry notification, where e-mail is set up. Decide whether
                    the key should still be in use, then move the date in the Review section of the key&apos;s page. Moving it
                    takes the right to manage the SSH CA and is audited.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Where SSH CA keys are held</h3>
                <p className="text-ink leading-relaxed mb-3">
                    From 0.4.2 the signer holds every SSH CA key, in its SSH keystore
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystores/ssh-ca.keystore</code>), and builds and signs every SSH
                    certificate itself. The node holds no SSH CA key and starts no OpenSSH program. A new SSH CA&apos;s key is
                    generated by the signer and never written to the node; the form says so. Where the instance requires key
                    ceremonies, the signer checks the approved ceremony itself before it generates the key.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The SSH CA key list has a Storage column, and each key&apos;s page a Key storage section, with one of four states:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Held by the signer:</span> the signer holds the key and signs with it</li>
                    <li><span className="font-semibold">Awaiting import:</span> the key is still a file on the node, from before 0.4.2. It signs nothing until it has been imported. The row and the key&apos;s page give the reason, the path the file is expected at, and what to do</li>
                    <li><span className="font-semibold">Not held:</span> the SSH CA is recorded as held by the signer, but the signer holds no key for it: its creation stopped before the key was committed, or the signer lost its SSH keystore. It signs nothing. Disable it and create a new one, or restore the signer&apos;s SSH keystore from a backup</li>
                    <li><span className="font-semibold">Unknown:</span> the signer is locked or did not answer, so it could not be asked</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The Sign key form does not sign, and gives the reason, while the selected SSH CA key is awaiting import or not held.
                    Certificates such a key has issued can still be revoked, and its KRL is still served. When signing or
                    creating a key is refused, the form shows the server&apos;s own reason: for example that the signer is locked,
                    that the signer must be upgraded first, or which rule of the certificate the signer refused.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">The plaintext notice</h3>
                <p className="text-ink leading-relaxed mb-3">
                    An install that had SSH CAs before 0.4.2 kept their private keys as plaintext files on the node. The SSH
                    tab of Authorities then shows a warning: the keys that were imported into the signer and when, where each file was and whether
                    it has been removed, and the backup archives and pre-restore snapshots in the backup directory that were
                    written before the last import and may still hold the keys. Rotating an SSH CA, which is a new SSH CA and
                    new trust lines on the servers, is the only remedy; this release tells you and leaves the decision to you.
                    Each administrator can dismiss the notice for their own account. It stays on the page of every SSH CA key
                    that was imported or is awaiting import, and it comes back when another key is imported.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Extensions are exact</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A user certificate carries exactly the extensions its profiles and its request name: the signing
                    profile&apos;s default extensions, or the ones the request names instead, with the signing profile&apos;s force
                    command and source addresses and the cert profile&apos;s required extensions. None is added by default. Before
                    0.4.2 every user certificate also carried permit-X11-forwarding, permit-agent-forwarding,
                    permit-port-forwarding, permit-pty and permit-user-rc by default. A profile that names
                    only permit-pty now issues a certificate with permit-pty alone. The no-* names put nothing into a
                    certificate; each only withholds the permit-* of the same name. A host certificate carries no extensions.
                    A certificate needs at least one login name, or for a host one hostname: the signer refuses one with none.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Login names</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A login name is an account a user certificate may log in as: what OpenSSH calls a principal. It is an
                    account on the hosts, such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">deploy</code>, or a role name
                    the hosts map to accounts. From 0.4.2 a certificate for a user carries only login names that user
                    holds on the SSH CA key that signs it, and a request that names anything else is refused. A user holds:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>their own username, while the key&apos;s switch &ldquo;Everyone who can request from this CA may log in as their own username&rdquo; is on. The username root is never counted, in any case: root always needs a grant;</li>
                    <li>each name granted on the key to them, until the grant ends;</li>
                    <li>each name granted on the key to a group, while they are a member of it.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Each SSH CA key&apos;s page has a Login names section with that switch and the table of grants: the login
                    name, the user or group it is granted to, the longest certificate that may carry it, when the grant ends,
                    how many live certificates carry the name under it, and who granted it. Reading it takes the right to view
                    certificates on the SSH CA; changing it takes the right to manage the SSH CA, and every change asks for
                    step-up MFA.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">The own-username switch</span> is on for every key until it is turned off, and it is saved at once. Turn it off where console usernames are not accounts on the hosts. Turning it off revokes the live certificates that carried their holder&apos;s own username with no grant behind it. Bear in mind that whoever may create or rename a user decides that user&apos;s username, and so one login name on every key that leaves the switch on. Only root is kept out of that.</li>
                    <li><span className="font-semibold">+ Grant</span> takes several login names at once (type one, then Enter), one user or one group, an optional longest certificate in hours, an optional end date and an optional note. A name is 1 to 128 characters: first a letter, a digit or an underscore, then letters, digits and . _ @ + -. Upper and lower case are different names, as they are to sshd. A group must be an instance group, since an SSH CA belongs to the instance; a user must already have a role, a group or a grant on the SSH CA.</li>
                    <li><span className="font-semibold">A grant with an end</span> is for temporary access. No certificate under it is valid past the end, and a grant that ends within fourteen days is marked in the table. A grant that has ended gives nothing, but it still holds its place: granting the same name to the same user or group again is refused until the old grant is edited or removed. The form says so and offers the edit.</li>
                    <li><span className="font-semibold">Edit</span> changes the longest certificate, the end and the note. Lowering the limit revokes nothing; moving the end earlier revokes the certificates that would outlive it.</li>
                    <li><span className="font-semibold">Remove</span> asks first and says how many live certificates carry the name under the grant. They are revoked, unless their holder still has the name another way. The count that was revoked is shown afterwards. Grants are edited and removed one at a time, because each change is confirmed with step-up MFA.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A user&apos;s page shows the same from the other side: every login name the user holds on each SSH CA you may
                    view and where it comes from, and the user&apos;s live SSH certificates with Revoke all. Only a name granted
                    to the user directly can be edited or removed there; one that comes from a group is changed on the group or
                    on the SSH CA. Revoke all reports how many certificates were revoked and how many were left because you may
                    not revoke on their SSH CA. A group&apos;s page lists the login names its members get, per SSH CA.
                    Disabling, renaming or deleting a user revokes every live SSH certificate issued for them; removing a
                    member from a group, or deleting the group, revokes the certificates that carried a name only through it.
                    A user who may no longer request from an SSH CA loses every live certificate they have on it, at once
                    when the right goes with a group, a role or a capability taken away in the console, and within 15
                    minutes otherwise.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    An SSH certificate profile&apos;s patterns are the outer limit on login names: a name outside them is refused
                    whoever asks. They grant nothing. Who may use which name is set on the SSH CA key.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Signing for a user, a service identity or a host</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Sign key is the SSH tab of Request Certificate. Choose the SSH CA key to sign with, then answer the
                    form&apos;s first question, who the certificate is for. Only the request and certificate profiles of the
                    matching type, and those of type Either, are then offered.
                    The CA writes the name a certificate carries into host logs (its key id); the form shows it and
                    asks for none. Signing a user or a host certificate asks for step-up MFA, because whoever signs decides whose
                    name, or which host, a public key is certified as. The certificate is for one of:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">A user of this console.</span> Pick the user. Their login names on the chosen SSH CA key are listed to tick, each with where it comes from and its limit; nothing is typed. To give the user another name, grant it on the key first, so the grant is on record. The user must be allowed to request from the SSH CA themselves; for one who is not, the form says so and signs nothing. Hosts log the user&apos;s username, and the certificate is listed for that user, on the SSH tab of My Certificates in their own portal, not for you.</li>
                    <li><span className="font-semibold">A service identity with no account.</span> Give it a label of 1 to 64 letters, digits and . _ -. Hosts log it as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">svc:label</code>, which no username can equal. Its login names are typed and checked against the certificate profile&apos;s patterns.</li>
                    <li><span className="font-semibold">A host.</span> A host certificate, which a server presents to the clients that connect to it. It takes the server&apos;s hostnames.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    For a host the CA writes the first hostname as the certificate&apos;s name in host logs.
                    &ldquo;Valid for&rdquo; starts at the most allowed: the smallest limit among the profiles, the SSH CA key and the
                    ticked login names, and never past the end of a grant. The form names the login name that sets the limit.
                    While Sign cannot be pressed, a line beside it names the first thing still missing.
                    The certificate records both who it was issued to and who issued it; the tables and the certificate&apos;s
                    page show them as Issued to and Issued by. A certificate from before 0.4.2 shows &ldquo;Not recorded&rdquo; and
                    &ldquo;Issued before login names were recorded&rdquo; where the reason for a name is not known.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Shared accounts</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Several people can log in to one account, such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">deploy</code>,
                    without sharing a key. Each person keeps their own key and gets their own certificate; the certificate
                    carries the shared account as a login name, and the host log names the person:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3 overflow-x-auto">
                    <pre className="text-ink">{`Oct  7 09:58:14 web01 sshd[21877]: Accepted publickey for deploy from 192.0.2.10 port 51122 ssh2: ED25519-CERT SHA256:[key] ID alice (serial 8841) CA ED25519 SHA256:[CA key]`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The account is after <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">for</code>, the person after
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> ID</code>, then the certificate&apos;s serial and the SSH CA
                    key&apos;s fingerprint. On each host, in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">sshd_config</code>:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3 overflow-x-auto">
                    <pre className="text-ink">{`TrustedUserCAKeys /etc/ssh/user_ca.pub
RevokedKeys /etc/ssh/revoked_keys.krl
# Only for the second way below:
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">TrustedUserCAKeys</span> names a file with the SSH CA key&apos;s public key, from Download Public Key on the key&apos;s page.</li>
                    <li><span className="font-semibold">A host can decide in two ways who gets into an account.</span> The first: the certificate lists the account. Grant the login name <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">deploy</code> to a group, and with no AuthorizedPrincipalsFile sshd lets a certificate into the account deploy when deploy is one of its login names. Every host that trusts the CA then accepts it. The second: the certificate lists a role, and the host maps it. Grant a role name such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">deployers</code>, and on each host that should let the role in, list it in the account&apos;s file, here <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/etc/ssh/auth_principals/deploy</code>, one name per line. Each host then decides which roles reach which account. With that file set, an account with no file, or one whose file lists none of the certificate&apos;s login names, lets no certificate in.</li>
                    <li><span className="font-semibold">RevokedKeys</span> names the SSH CA key&apos;s KRL, which each host has to fetch: the public URL is shown on the key&apos;s page and ends in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/ssh/ca-keys/&#123;id&#125;/krl</code>. sshd refuses every public-key login while the file it names cannot be read, so add this line only after the list has been copied there. &ldquo;Getting the revocation list to hosts&rdquo; below has the order. A certificate revoked in the console is refused by a host only once that host has the new list, so keep certificates short as well.</li>
                    <li><span className="font-semibold">sshd logs the login, not the session.</span> The line above is all sshd writes. A session that needs to know which certificate opened it, for example to record the person in a shell audit, sets <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ExposeAuthInfo yes</code>; sshd then puts the path of a file in the session&apos;s <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SSH_USER_AUTH</code>, and that file holds the certificate that was used.</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Getting the revocation list to hosts</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The CA revokes a certificate at once, but a host learns of it only when it has the new list, and
                    OpenSSH does not fetch it. Each SSH CA key&apos;s page has a Revocation list (KRL) section: the KRL URL,
                    the list&apos;s version and when a certificate of the key was last revoked. Copy the list to each host,
                    from Download KRL or the KRL URL, and again after each revocation. As root on the host:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3 overflow-x-auto">
                    <pre className="text-ink">{`# Put the list in place first, and check that it is a KRL.
install -m 0644 revoked_keys.krl /etc/ssh/revoked_keys.krl
ssh-keygen -Q -l -f /etc/ssh/revoked_keys.krl

# Only now, add this line to /etc/ssh/sshd_config:
#   RevokedKeys /etc/ssh/revoked_keys.krl
# then check the configuration and reload sshd (the unit is named sshd on some distributions).
sshd -t && systemctl reload ssh`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">The order matters.</span> Copy the list, then point RevokedKeys at the file, then reload sshd. Named before it exists, the file locks every public-key login out of the host. Keep a session open while you reload.</li>
                    <li><span className="font-semibold">A new list needs no reload.</span> sshd reads the file at each login. Replace it whole, for example by copying beside it and renaming over it, so a login never reads half a file.</li>
                    <li><span className="font-semibold">The list is binary.</span> It is OpenSSH&apos;s KRL format, not text. <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ssh-keygen -Q -l -f</code> lists what it revokes, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ssh-keygen -Q -f revoked_keys.krl id_ed25519-cert.pub</code> says whether a certificate is in it.</li>
                    <li><span className="font-semibold">One list per host.</span> RevokedKeys takes one file, so a host follows the list of one SSH CA key.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A certificate&apos;s page shows when it was revoked. A certificate revoked before 0.4.2 has no time: it is
                    in the list, and it does not date it.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Finding a certificate from a host log line</h3>
                <p className="text-ink leading-relaxed mb-3">
                    On the SSH tab of Leaf Certificates, above the table, is &ldquo;Find by host log line&rdquo;. Paste the line sshd wrote for a login. The
                    console reads it in your browser and shows what it read: the SSH CA, the serial, the name after ID and the
                    account that was logged in to. It then looks the certificate up by serial, name and CA fingerprint, on
                    the SSH CAs you may view. One match is shown at once, with who it was issued to and by and each login
                    name with why its holder had it; the one the line used is marked. No match, or one on each of several
                    SSH CAs, is said plainly. A line for a login with a plain public key or a password has no certificate in
                    it, and the console says so. Where the account in the line is not a login name of the certificate, the
                    host mapped the certificate to that account itself, with AuthorizedPrincipalsFile.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/ssh/ca-keys<br />
                    POST /api/v1/admin/ssh/ca-keys<br />
                    PUT /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/review-by<br />
                    GET /api/v1/admin/ssh/plaintext-notice<br />
                    POST /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/certificates/sign-user<br />
                    POST /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/certificates/sign-host<br />
                    GET /api/v1/admin/ssh/certificates<br />
                    GET /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/certificates<br />
                    GET /api/v1/admin/ssh/ca-keys/&#123;id&#125;/krl<br />
                    GET /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/login-names<br />
                    POST /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/login-names<br />
                    PUT /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/login-names/&#123;grantId&#125;<br />
                    DELETE /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/login-names/&#123;grantId&#125;<br />
                    PUT /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/login-names/own-username<br />
                    GET /api/v1/admin/ssh/ca-keys/&#123;caKeyId&#125;/users/&#123;userId&#125;/login-names<br />
                    GET /api/v1/admin/ssh/users/&#123;userId&#125;/login-names<br />
                    GET /api/v1/admin/ssh/groups/&#123;groupId&#125;/login-names<br />
                    GET /api/v1/admin/ssh/users/&#123;userId&#125;/certificates<br />
                    POST /api/v1/admin/ssh/users/&#123;userId&#125;/certificates/revoke<br />
                    GET /api/v1/admin/ssh/certificates/find<br />
                    GET /api/v1/admin/ssh/certificates/&#123;id&#125;
                </div>
            </section>

            {/* Users */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Users</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/users
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The user accounts, in three tabs: People, Service identities and Deleted.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The table shows each account&apos;s Status (Active, Locked, Locked out after failed sign-ins, Disabled), Username, Full name, Email, Groups, Second factor, Password expires and Last sign-in; Password source is one of the hidden columns</li>
                    <li>Filter by Search (username or email), Status, Signed in (Never, or Not in the last 90 days) and Group</li>
                    <li>The side panel shows the account at a glance with Unlock, Enable or Disable and Reset password, as far as you may use them</li>
                    <li><strong>New user</strong> asks for a Username, Email, First name and Last name, a password, and the groups to put the user in. Either generate a temporary password, shown once, which the user changes at first sign-in, or set one. The groups are listed by where they apply and can be searched; a group you do not manage, or a privileged one you are not a system-super for, is shown but cannot be chosen. A privileged membership is added after the account exists, through a ceremony</li>
                    <li>A user&apos;s page shows the account, its sign-in facts (second factors, client certificates, sessions, failed sign-ins, password age and expiry, a lockout), its groups with where each applies and its base role, what the account can do through each group, its certificate requests, its SSH login names and certificates, and its badges</li>
                    <li>The Account section has Unlock, Enable or Disable, Reset password and Reset MFA, and Delete account is set apart at the end. Each is offered as the server says you may use it, with the reason when you may not; a change to a privileged account says first that it opens a ceremony</li>
                    <li>Reset password shows a temporary password. It is not offered for a Directory account, whose password lives in LDAP, nor on your own account: change yours under My Account</li>
                    <li>Reset MFA removes the user&apos;s authenticator apps and security keys, and the user enrolls again at the next sign-in. Client certificates stay; revoke them separately when they are not to be trusted</li>
                    <li>Edit changes the Username, Email, First name, Last name, whether the password never expires, and the password source: Inherit (the instance LDAP setting), Local (the local password only, for break-glass) or Directory (LDAP only); not on your own account</li>
                    <li>Groups are changed in their own section: add the account to groups from a searchable list, or tick groups and remove it from them. You cannot change your own groups</li>
                    <li>Roles reach people through groups, and the page never assigns one to an account. A role assigned to the account directly through the API is listed as assigned directly, with Remove for a system administrator</li>
                    <li>Delete account removes the account. One that made requests or gave approvals is kept as a record under the Deleted tab, and its username cannot be used again</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Disabling, renaming or deleting a user revokes every live SSH certificate issued for them. A rename
                    revokes them because hosts log the username the certificate was issued under, and that name would no
                    longer say who logged in. Taking away a user&apos;s right to request from an SSH CA revokes their
                    certificates on it. See Login names under SSH.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/users<br />
                    GET /api/v1/admin/users/&#123;id&#125;<br />
                    GET /api/v1/admin/users/&#123;id&#125;/access<br />
                    POST /api/v1/admin/users<br />
                    PUT /api/v1/admin/users/&#123;id&#125;<br />
                    DELETE /api/v1/admin/users/&#123;id&#125;<br />
                    POST /api/v1/admin/users/&#123;id&#125;/reset-password<br />
                    POST /api/v1/admin/users/&#123;id&#125;/reset-mfa<br />
                    POST /api/v1/admin/users/&#123;id&#125;/groups/bulk
                </div>
            </section>

            {/* Group Management */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Group Management</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/groups
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Roles reach people through groups. A group has a base role, its template, and may be given
                    extra roles; its members get what those roles allow where the group applies: on one CA,
                    across one space, or on every CA for an instance group. A member has no level of their own.
                    Each CA gets four built-in groups when it is created, named after its space and label and
                    ending in <span className="data-mono">_admin</span>, <span className="data-mono">_operator</span>,{' '}
                    <span className="data-mono">_auditor</span> and <span className="data-mono">_user</span>, with the
                    base roles Administrator, Operator, Auditor and Requester. The built-in system
                    groups, <span className="data-mono">system-super</span>, <span className="data-mono">system-admin</span>,{' '}
                    <span className="data-mono">system-operator</span> and <span className="data-mono">system-auditor</span>,
                    apply to the whole instance. A built-in group&apos;s roles are fixed, so that every instance is set up alike.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The table shows every group you may see, the instance&apos;s first, then each space&apos;s, then each CA&apos;s, with Name, Applies to, Base role, Kind (Built-in or Custom) and Members; the internal name is a hidden column. The system signing CA&apos;s built-in groups are listed with the others</li>
                    <li>Filter by Search, Applies to (the instance, a space or a CA), Base role and Kind</li>
                    <li><strong>New group</strong>, for a system administrator, asks for a Name, an internal name, where it applies and a base role, and says what that base role gives there. An Administrator group of one CA or space holds every capability there and administers the accounts and groups that lie wholly inside it, but nothing instance-wide</li>
                    <li>A group&apos;s page shows where it applies, its base role and kind, What members can do (every capability in plain words, by area, with the role that gives it), and its members with their email, status and last sign-in</li>
                    <li>Whoever holds group.manage on the group&apos;s scope adds members from a searchable list and removes ticked ones; both the group&apos;s page and a user&apos;s page apply that one rule. Adding to or removing from a privileged group opens a controlled-user ceremony per member</li>
                    <li>A system administrator gives a custom group extra roles and takes them away on its page, renames it, sets its mTLS signing CA and deletes it. A built-in CA or space group can only have its mTLS signing CA changed, in place on its page with Change</li>
                    <li>See and grant the SSH login names an instance group gives its members, per SSH CA</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>What a CA group narrows, and what it does not.</strong> The space is the boundary
                    of what a member can see; a CA group decides what the member can do, and on which CA.
                    A member of one CA's group acts only on that CA, and sees only that CA's certificates
                    and audit records. It still sees that the other CAs of the same space exist: the list
                    of certificate authorities, the hierarchy and the CRL schedules show every CA of the
                    space, with the name, subject, serial and expiry each CA publishes anyway in its
                    certificate and CRLs. Nothing of another space is shown. To keep two sets of CAs from
                    knowing of each other, put them in separate spaces.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The lists of users and groups need the <span className="data-mono">group.view</span> capability,
                    which the Auditor, Operator and Administrator roles carry. A member with the Requester
                    role alone does not see them.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/groups<br />
                    GET /api/v1/admin/groups/&#123;id&#125;<br />
                    GET /api/v1/admin/groups/&#123;id&#125;/access<br />
                    POST /api/v1/admin/groups<br />
                    PUT /api/v1/admin/groups/&#123;id&#125;<br />
                    DELETE /api/v1/admin/groups/&#123;id&#125;<br />
                    POST /api/v1/admin/groups/&#123;id&#125;/members/bulk<br />
                    POST /api/v1/admin/groups/&#123;id&#125;/members/bulk-remove<br />
                    POST /api/v1/admin/role-assignments<br />
                    DELETE /api/v1/admin/role-assignments/&#123;id&#125;
                </div>
            </section>

            {/* Role Management */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Role Management</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/roles
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    A role is a named set of capabilities, and it reaches people through the groups that hold it.
                    Four roles are built in, the same on every instance, and cannot be changed: Administrator,
                    Operator, Auditor and Requester, the base roles of the group templates. A system administrator
                    can add roles of their own and give them to custom groups.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Since 0.4.7 the Operator role approves, issues, reissues and revokes certificates, manages
                    enrollment credentials and approves ceremonies about CA keys (ca.approve). It holds no
                    ca.manage: it does not create, renew or re-key a CA, start a ceremony, or change profiles,
                    service URLs, CRL schedules, protocol settings, ACME account keys or IP access rules. To
                    give a group of operators some of that back, make a custom role with the capabilities
                    wanted, ca.manage among them, and give it to a custom group whose base role is Operator.
                    ca.manage is a controlled privilege above the operator&apos;s: giving it, or adding
                    someone to a group that holds it, is approved by an administrator of the scope or
                    another holder of ca.manage there, never by an operator.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The table shows each role&apos;s Name, what it Gives in short (by area), who holds it (groups, and users directly) and its Kind; search it from the table&apos;s find box</li>
                    <li><strong>New role</strong> asks for a name and a description; the role holds nothing until its capabilities are chosen on its page</li>
                    <li>A role&apos;s page lists what it gives in plain words, by area. A capability no endpoint asks for yet says so</li>
                    <li>Edit a custom role to tick the capabilities it holds wherever it applies. A profile capability can instead be held for one certificate, signing or request profile, chosen from a list; the server refuses any other limit, which would grant nothing</li>
                    <li>Held by lists the groups that hold the role, as their base role or an extra one, and any user who holds it directly. Give the role to a custom group there, or take it away; built-in groups are not offered</li>
                    <li>Deleting a role says how many groups and users hold it</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/roles<br />
                    GET /api/v1/admin/roles/capability-catalog<br />
                    GET /api/v1/admin/roles/&#123;id&#125;<br />
                    POST /api/v1/admin/roles<br />
                    PUT /api/v1/admin/roles/&#123;id&#125;<br />
                    DELETE /api/v1/admin/roles/&#123;id&#125;<br />
                    GET /api/v1/admin/role-assignments<br />
                    POST /api/v1/admin/role-assignments<br />
                    DELETE /api/v1/admin/role-assignments/&#123;id&#125;
                </div>
            </section>

            {/* Enrollment Credentials */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Enrollment Credentials</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/enrollment
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Enrollment credentials: the links, tokens and shared secrets a client enrolls with. The
                    page creates, lists and revokes them. It is shown to those who may revoke certificates
                    (cert.revoke) at a CA in the scope, which is what its endpoints ask.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>+ New enrollment credential</strong> opens the form beside the list. It starts with the Protocol; a protocol switched off instance-wide is not offered:
                        <ul className="list-disc list-inside ml-6 mt-1 space-y-1">
                            <li><strong>Public enrollment page (QR):</strong> a link and QR code that open a browser page for pasting a CSR. No client software is needed. It is for one CA and names a Signing profile, a Certificate profile and a Request profile; the page issues under exactly those, the request profile&apos;s name rules and approval included. They are filled from the CA&apos;s protocol settings (EST first, then ACME, CMP, SCEP and MSAE, those switched on first), and the form says which. When those settings pair their request profile with a certificate profile it does not allow, the form takes the certificate profile the request profile points at, and says so. A setting that names no request profile leaves you to choose one</li>
                            <li><strong>SCEP:</strong> a token the client sends as its SCEP challenge password. It issues under the CA&apos;s SCEP settings, and may be accepted at one CA, at every CA of a space or at the CAs not in a space. It is not offered where SCEP cannot run: switched off instance-wide, a CA key that is not RSA, or PQC Only</li>
                            <li><strong>CMP (shared secret):</strong> a reference value and a shared secret for a CMP client, at one CA. It issues under the CA&apos;s CMP settings; the Signing profile, one of the CA&apos;s own, names the CA</li>
                        </ul>
                    </li>
                    <li>EST is not a choice: an EST client signs in with a client certificate or HTTP Basic (see the EST settings under Protocols) and never presents an enrollment token. A token an earlier version stored for EST is still listed, with EST as its Protocol, and can be revoked; no client can use it</li>
                    <li>Every credential has an optional Name, Valid for (a number of hours or days; a day for a token, 30 days for CMP), and Uses, or the Unlimited uses switch. A token also has optional Subject and SAN restrictions. Create and Cancel sit under the form</li>
                    <li>The token or secret is shown once, when it is made, with Copy buttons: for a page token the token, the enrollment link and its QR code; for SCEP the challenge password and the CA&apos;s SCEP address; for CMP the reference value, the secret and an OpenSSL command. The link and the addresses are on the public HTTPS name clients use, not the console&apos;s own address. Only a hash of a token is stored</li>
                    <li>The table lists every credential in the scope you may manage, usable or not, a page at a time, and Find looks for a name or CMP reference value. Holding cert.revoke on one CA shows that CA&apos;s credentials, not the rest of its space. Each row has its Status (Active, Used up, Expired or Revoked), Protocol, where it is accepted, Uses, the Requests made with it, who created it (shown to its creator and to those who hold cert.revoke instance-wide) and when it expires. A public enrollment page token made before 0.4.7 is marked Before 0.4.7: it keeps the earlier rule, its own profiles when it names both, else a protocol setting of its CA, until it expires, is used up or is revoked</li>
                    <li>The side panel shows what a credential issues under, and its Related tab lists the requests made with it since 0.4.7. Revoke works on any credential not yet revoked</li>
                    <li>A CMP reference value is held per CA, and only by a usable credential: one that expired, was used up or was revoked does not stop a new credential from taking it</li>
                    <li>The request profile must allow the certificate profile when it names any (its default or its allowed list), as for a request made in the console. A token whose CA or profiles stop being usable is refused before it is spent</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/enrollment-tokens<br />
                    GET /api/v1/admin/enrollment-tokens/by-ca/&#123;caId&#125;/defaults<br />
                    GET /api/v1/admin/enrollment-tokens/&#123;id&#125;/requests<br />
                    POST /api/v1/admin/enrollment-tokens<br />
                    POST /api/v1/admin/enrollment-tokens/cmp-secret<br />
                    DELETE /api/v1/admin/enrollment-tokens/&#123;id&#125;
                </div>
            </section>

            {/* Key Ceremonies */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Ceremonies</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/ceremonies
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The approvals that sensitive operations wait for: key ceremonies, such as creating or
                    revoking a CA where its scope requires one, and the approvals for promoting, demoting or
                    deleting a privileged user.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The page is for holders of ca.approve across a space or the instance, administrators and
                    operators, and for holders of ca.manage, who see the ceremonies they started. A ceremony
                    about CA keys is seen, approved, rejected and executed with ca.approve, and started with
                    ca.manage, which only administrators hold. An operator
                    therefore approves all nine kinds of CA ceremony but starts none. Since 0.4.7 an operator
                    of one CA (ca.approve on that CA alone) sees and approves the ceremonies that act on that
                    CA when it belongs to a space and the ceremony is that space's: renewing, re-keying,
                    revoking it, retiring one of its keys, and creating a CA of the same space under it; not
                    a new root, a cross-certification (a system approver's), a CA for another space or the
                    instance, or anything on an instance CA. Security-settings ceremonies still need an
                    administrator of their scope, and a privileged-account change an administrator or a
                    manager whose rank covers it: no operator approves one, not even for another operator.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>A ceremony is opened by the action it guards, for example New certificate authority under Authorities, and then appears here. While there are none, the page says which actions start one</li>
                    <li>Its type is CA, Security settings (a space&apos;s or the instance&apos;s ceremony policy) or Privileged accounts. The Type filter offers only the types you could ever see</li>
                    <li>Someone who is not a system administrator reads, in the notice above the list, what they could be asked to approve: an operator with key ceremonies off is told no CA change needs them, an operator of one CA that they may be asked to approve key ceremonies for that CA, and a security-settings or account change is named only to who may approve one</li>
                    <li>It needs the number of approvals its scope sets. The person who started it is not counted and cannot approve</li>
                    <li>It is pending for up to 24 hours. Approving changes nothing yet: executing is a separate step, which its initiator or an approver takes within seven days, or it expires</li>
                    <li>Status: Pending (blue), Approved and waiting to be executed (amber), Executed (green), Rejected (red), Expired or Canceled (gray). Waiting on says what each open one needs next, such as &ldquo;Waiting for 1 more approver&rdquo; or &ldquo;Nobody can approve this&rdquo;, and Expires when it lapses</li>
                    <li>Needs my action, Pending and All, and the type, filter the list on the server, which pages it; each count covers only the ceremonies you may see</li>
                    <li>Select a row to open its drawer, named for what it does. Approve, Execute, Cancel ceremony and Reject are at the foot of the drawer, each only when you may take it. A link to /admin/ceremonies/&lt;id&gt; opens that drawer</li>
                    <li>When key ceremonies are off for the scope in the top bar (a space, the space of a CA, or the instance), a notice says so; a system administrator also sees it when they are on but too few others could approve one, and a link to the setting</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">With one administrator</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Whoever starts a ceremony can never approve it, so a ceremony needs at least one other
                    account that can approve. When too few can, the action that would have opened the
                    ceremony is refused instead and nothing is started: &ldquo;You&apos;re the only
                    administrator who can approve this&rdquo; (code MCA-CFG-020), or &ldquo;This needs N
                    approvals and only M other administrators can approve&rdquo; (MCA-CFG-021). Service
                    identities and disabled or locked accounts do not count.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The refusal appears where the action was taken, with links to the next step you are allowed to take</li>
                    <li>A system super-administrator can turn the requirement off: the Instance card of Spaces Policy for instance CAs, and the Key Ceremonies section of a space&apos;s page for that space</li>
                    <li>Or add a second administrator under Users, then try again</li>
                    <li>Both switches warn before you turn the requirement on while nobody else could approve; the warning does not block the save</li>
                    <li>A ceremony that was already pending and can no longer be approved says so in its drawer, where its initiator can cancel it</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/ceremonies<br />
                    POST /api/v1/admin/ceremonies/&#123;id&#125;/approve<br />
                    POST /api/v1/admin/ceremonies/&#123;id&#125;/execute<br />
                    GET /api/v1/admin/ceremonies/approvers<br />
                    GET /api/v1/admin/ceremonies/requirement
                </div>
            </section>

            {/* Certificate Inventory (Intelligence) */}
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

            {/* Compliance */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Compliance</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/intel/compliance
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The findings of the compliance scan on the certificates in the console&apos;s scope. The page
                    follows the scope picked in the top bar. The old address /admin/intel/vulnerabilities opens this
                    page; there is no separate Vulnerabilities page.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Findings</strong> come from the compliance scan, a scheduled job that runs once a day unless you change it under Schedules. It looks at certificates that are neither revoked nor expired</li>
                    <li>The first line says when the scan last ran and how it ended, with a link to its job under Schedules. When the scan is switched off, has never run or failed, the line is a notice instead, so an empty list is never taken for a clean one</li>
                    <li>The tiles count the open findings by severity (Critical, Warning, Info) and the accepted ones. Open, Accepted and Closed switch the table between the three states; severity and type filter it. The table is paged on the server and sorted by severity, then newest</li>
                    <li>A finding is one of: a weak key or a deprecated signature algorithm (Critical); a validity that is too long, a TLS server certificate with no SANs, or a certificate in its expiry warning with no renewal request (Warning); a wildcard name (Info)</li>
                    <li>From 0.4.7, when the Certificate Policy is enabled and has an Algorithm Sunset Rule, a certificate that stays valid after the sunset date of its algorithm gets the finding <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">OutlivesAlgorithmSunset</code> (Warning). It names the rule and the date, follows the rule when its date moves, and is closed by the scan when no rule covers the certificate any more. With no sunset rule, nothing changes</li>
                    <li>From 0.4.7, where the instance or a space is in PQC Only mode, a live certificate of that scope issued since the mode was turned on whose key, signature or recorded issuer path is not post-quantum gets the finding <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PqcOnlyBreach</code> (Critical) and raises an alert. The scan reads every key from the certificates themselves; the console&apos;s classical TLS certificate, issued from an infrastructure request under the Web TLS Certificate Profile, is the one exception. It should never be raised; it is closed when the certificate is revoked or the scope leaves the mode</li>
                    <li><strong>The scan closes what is fixed.</strong> From 0.4.7, a finding whose problem the scan no longer finds is closed, whatever its type: a renewal requested for an expiring certificate, a threshold changed, a check switched off. So are the findings of a certificate that is revoked or expired. A certificate the scan could not read closes nothing</li>
                    <li><strong>Accept</strong>, for a holder of ca.manage at system scope (a system administrator, since the Operator role holds none from 0.4.7), records that a finding has been weighed and the certificate is kept as it is: a reason (required, up to 500 characters) and, if you like, an end date. The scan keeps checking an accepted finding but raises no alert for it and does not list it as open. After the end date it is open again, and a critical one alerts again. <strong>Reopen</strong> ends an acceptance at once. Closed findings have no action. Accepting replaced Resolve in 0.4.7; findings resolved before then are listed as closed</li>
                    <li>An accepted finding still lowers the health score, and an accepted PQC Only breach is still listed on Post-Quantum Readiness: the weakness is still there. Accepting and reopening are recorded in the audit log</li>
                    <li>The thresholds are on the Compliance Scan card of the Certificates tab of Settings: Enabled, Min RSA Key Size, Warn Over Validity Days and Deprecated Algorithms. The scan reports; it never blocks issuance</li>
                    <li>The same card has Score against public TLS validity. It changes the health score shown on Certificate Inventory, not the findings here</li>
                    <li>Under the table, one line counts the certificates in scope (active, expired and revoked end-entity certificates, and the CA certificates apart) and links to Certificate Inventory, which has the charts, the expiry bands and the recently issued and revoked certificates</li>
                    <li><strong>Export Report (CSV)</strong> lists every certificate in scope, CA certificates included, one row each. Its last column, Type, says CA or End entity. The health score is empty for a revoked certificate</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/compliance<br />
                    GET /api/v1/admin/compliance/summary<br />
                    POST /api/v1/admin/compliance/&#123;id&#125;/accept<br />
                    POST /api/v1/admin/compliance/&#123;id&#125;/reopen<br />
                    POST /api/v1/admin/compliance/report<br />
                    POST /api/v1/admin/compliance/export/csv
                </div>
            </section>

            {/* Post-Quantum Readiness */}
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

            {/* Audit Logs */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Audit Logs</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/audit
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The audit records, in seven tabs: General, EST, SCEP, CMP, ACME, MSAE and Request audit.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Integrity line</strong> (system administrators): above the tabs, the state of the audit hash chain. <strong>Verify now (high compute)</strong> reads every record of every chain and recomputes its hash; the page never runs it on its own, and closing the tab stops it. The line says verified through the last record (cyan) or a break (red), and Details lists each chain with up to ten of its breaks. The result is kept until the browser tab closes. Behind the ingress the verification may run up to 30 minutes before the request is cut</li>
                    <li><strong>General:</strong> what people and the system did. Each record has a Timestamp, Status, Actor, Action, Target and Source IP. Action shows the plain name (Signed in) with the code name beside it (UserLogin), which is what exports and log collectors use. The actor links to the account for someone who can manage users; the system never links. A long id in Target (a GUID or a long hex value) is shortened, with the whole value on hover and in the record. A settings change says which settings it changed, by name (Settings: email.smtpHost, email.fromAddress), never their secret values</li>
                    <li><strong>EST, SCEP, CMP, ACME and MSAE:</strong> one tab for each enrollment protocol, with the Operation, the subject, the Serial and the CA</li>
                    <li><strong>Request audit:</strong> the requests the instance received, with Source IP, Method, Request Path, Protocol and CA. What is recorded here is set under Settings, Logging, Request audit (links still say <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">tab=Network</code>)</li>
                    <li>Timestamps are in your browser&apos;s time zone, to the second; hovering one shows it in UTC</li>
                    <li>The filter bar holds Range (last hour, 24 hours, 7 days, 30 days) and, on General, Action (grouped by area; type part of the plain or the code name to narrow) and User (part of a username, any case). <strong>More filters</strong> holds the rest, and its button counts those set there: CA, From and To with a time of day (a To time includes the minute it names), and on General Outcome, Target contains (part of a target id or type; a serial is found with or without separators), Revoked serial and Hide routine</li>
                    <li>A space chosen in the top bar narrows every tab to that space, the protocol and request tabs included, within the CAs whose records you may read</li>
                    <li><strong>Hide routine</strong> (General, under More filters, on by default, remembered per browser): leaves out successful rows of scheduled CRL publishing, ACME clean-up, the hub&apos;s reads, session refreshes and backup listings. A failure is never hidden. The table header and a line above it say how many rows are hidden. It changes the view only: the rows stay recorded and in the chain</li>
                    <li>On General, <strong>Export CSV</strong> saves every row of the current view, across pages and with the filters and Hide routine applied; <strong>Export everything</strong> ignores them and saves every General row the scope can see. Both stop at 50,000 rows and say so. On the other tabs Export CSV saves the rows on the page, or the rows you ticked</li>
                    <li>A row opens the record, with its Outcome as OK or Failed, and the record has a page of its own</li>
                    <li>A canceled key ceremony is recorded as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">KeyCeremonyCanceled</code>; records from before 0.4.6 say <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">KeyCeremonyCancelled</code>. The Action filter lists the new name and returns both. A rule in a log collector has to match both</li>
                    <li>In a record&apos;s details, a value whose name suggests a secret (password, token, key and the like) is stored as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">***</code>. From 0.4.6 the values that only describe a key are kept: its algorithm, size, type and usages, and a profile&apos;s allowed lists. Records written before stay as they were</li>
                    <li>
                        <span className="font-semibold">Revoked serial</span> (General tab): finds the records that restored a revocation from the
                        signer&apos;s journal or recorded a serial with no certificate, by the serial. When more than 1,000 revocations
                        are made at once (a large merge after a database was taken back, or Revoke all), they are not written one
                        record each: one record carries up to 500 serials in its details
                        (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RevocationsMergedFromJournalBatch</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RevokedSerialsRecordedBatch</code>),
                        and its target is the certificate authority. This filter finds such a record by a serial inside it; the
                        row&apos;s drawer shows the first fifty serials and the raw JSON holds them all. On a CA&apos;s page,
                        &ldquo;Recorded by&rdquo; beside a serial recorded without its certificate opens this search for that serial.
                    </li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/audit<br />
                    GET /api/v1/admin/audit/action-types<br />
                    GET /api/v1/admin/audit/routine<br />
                    GET /api/v1/admin/audit/verify/chains<br />
                    GET /api/v1/admin/audit/network<br />
                    GET /api/v1/admin/audit/est
                </div>
            </section>

            {/* Notification Management */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Notifications</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/notifications
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The one place for notification settings: which events are delivered, how and to whom. A banner above the tabs says
                    whether anything is delivered, green when every channel that is on can deliver, amber with what to fix when one
                    cannot or none is on. The tab is kept in the address (?tab=events, delivery or alerts).
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Events</strong> lists each event by its plain name, with the internal name beside it: Account locked, Bulk reissue finished, Certificate expiring (CertExpiring), Certificate issued (off at first), Certificate revoked, CRL generation failed, Password expiring, Password reset, Request waiting for approval, Security alerts, SSH CA key review due, Web TLS certificate renewed and Web TLS renewal failed. A gray line under the name appears only where it adds to it, such as &ldquo;Scheduled runs only&rdquo;. Status is Enabled when a channel carries the event, No delivery when its email is on and nothing can carry it, and Disabled when its email is off and no webhook takes it. The rows stay gray; the banner says in amber what to fix</li>
                    <li>Channels says which channels carry the event: Email, and Webhook with the number of endpoints that take it. Recipients shows the addresses its email goes to; Admin default marks the administrator recipients, and No recipients means its email reaches nobody</li>
                    <li>An event&apos;s switch turns its email on or off. Webhooks receive every event an endpoint takes while they are on, whatever the switch says. Edit sets Override Recipients; left empty, the event goes to the administrator recipients. The drawer says what raises the event and links to the settings that decide when it fires</li>
                    <li>CertExpiring is sent once when a certificate&apos;s expiry warning starts and once when its alert starts; the days of the expiry notification settings (90, 60, 30, 14, 7, 3 and 1 by default) add reminders inside the warning, each sent once. The daily scan runs while email or a webhook takes the event</li>
                    <li><strong>Password reset</strong> and <strong>Password expiring</strong> go by email to the account concerned, and to the addresses under Copies To; never to the administrator recipients. A reset notice carries neither the password nor a link. Password expiring is sent 14, 7 and 1 days before a local password expires, each once, while the password policy sets a maximum age and the daily expiry scan is on; directory and service accounts get none</li>
                    <li><strong>CRL generation failed</strong> is sent when a scheduled CRL generation fails, naming the CA and the error. <strong>Security alerts</strong> carries every alert type under one switch and one set of recipients; a webhook endpoint that lists SecurityAlert takes every type</li>
                    <li><strong>Delivery</strong> holds the email settings (mail server, sign-in, From address and administrator recipients) and the webhook settings, each with its own Save, which asks for MFA. Each card says once, in its header, whether a saved change takes effect at once (Live). The From address starts empty: with none set no email is sent, and the banner says so. Send Test Email sends one message to the administrator recipients with the saved settings and says why it is unavailable while email is off, has no SMTP server, has no From address or has no recipient; a failure to send is reported, not shown as sent</li>
                    <li>Webhook endpoints are added, edited and removed here and kept in the database, wrapped by the signer with their signing secrets. A URL must be https, must not carry credentials and must not name localhost or a private, loopback or link-local address; a host name that resolves to one is refused at each delivery. The signing secret is write-only: the page shows whether one is set, blank keeps it, and a changed URL needs it re-entered or cleared. Events limits an endpoint to some events; empty takes all</li>
                    <li>Send Test Webhook posts one test event to each saved endpoint, whatever events it takes, and shows each endpoint&apos;s result; Test on an endpoint tests that one</li>
                    <li><strong>Security alerts</strong> (system administrators only) sets whether alerts are raised, the minimum severity and the cooldown, and warns when alerts would only be written to the log</li>
                    <li>An account with ca.manage at system scope that is not a system administrator sees the Events and Delivery tabs, can switch events and send the tests, and cannot change the delivery settings; endpoint URLs are not shown to them. The built-in system-operator group holds no ca.manage since 0.4.7 and does not see the page</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/notifications<br />
                    PUT /api/v1/admin/notifications/&#123;eventType&#125;<br />
                    GET /api/v1/admin/notifications/delivery<br />
                    POST /api/v1/admin/notifications/test<br />
                    POST /api/v1/admin/notifications/test-webhook<br />
                    PUT /api/v1/admin/config/email<br />
                    PUT /api/v1/admin/config/webhook<br />
                    PUT /api/v1/admin/config/alert
                </div>
            </section>

            {/* Spaces Policy */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Spaces Policy</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/spaces, /admin/spaces/&#123;id&#125; (the old /admin/tenants paths redirect here until 0.5)
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Spaces delegate administration within one organization. They share sign-in, backups, the
                    audit trail and instance administrators; for a separate customer, create a separate
                    instance. Each space holds its CAs, its ceilings and per-CA quotas.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>New Space</strong> asks for a Space Name, a Description, Max Cert Validity in days (0 for no ceiling) and what happens to a request over the ceiling: shorten it or refuse it. The form says what a space shares. An instance may have any number of spaces</li>
                    <li><strong>All Spaces</strong> lists each space with its Status and its numbers of CAs, users and certificates. The tiles above it count the CAs at and near their limit, in red and amber only when there are any</li>
                    <li>A space&apos;s page has Space Ceilings, Key Ceremonies, Per-CA Issuance Quotas, where each CA&apos;s certificate limit (Max) and pending-request limit (Max Pending) are set as totals, not as numbers per hour or day, and User Approval Quorum. Each CA&apos;s name in the quota table opens its page. The pending-request limit is stored and shown; nothing refuses a request over it yet. One Save stores the page. The old address /admin/quotas opens the list</li>
                    <li>Beside the approvals required for key ceremonies, on a space&apos;s page and on the Instance card, the page says how many administrators besides whoever starts a ceremony can approve one, and warns in amber when more approvals are asked for than that. It does not stop you saving: the ceremony itself is refused later with 409. Only a system administrator is told the count</li>
                    <li>A space that the instance&apos;s PQC Only puts in the mode says the mode is inherited from the instance, and offers no preview of turning it on</li>
                    <li>Disable and Enable are on a space&apos;s page. A space is not deleted</li>
                    <li>The <strong>Instance</strong> card holds the policy of the instance&apos;s own CAs (the system signing CA and SSH CAs), independent of every space&apos;s: whether they need a key ceremony and how many approvals, and Max Cert Validity with what happens over it. Save Instance Policy stores them with step-up MFA; a change to the key ceremony settings by anyone but a system super-administrator opens a ceremony instead. The card also shows the instance&apos;s users, certificates and CAs</li>
                    <li><strong>Kerberos realms for instance CAs</strong> binds the Active Directory forests that enroll with the instance CAs through Windows autoenrollment; a space binds its own on its page</li>
                    <li><strong>Controlled-User Approval Quorum</strong> sets the system quorum for promoting, demoting and deleting privileged users, and the instance&apos;s own; a space&apos;s is on its page</li>
                    <li>The page was called Spaces &amp; Quotas before 0.4.7; its address is unchanged</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/quotas/by-space<br />
                    GET /api/v1/admin/ceremonies/approvers<br />
                    GET /api/v1/admin/ceremonies/approvers/&#123;spaceId&#125;<br />
                    PUT /api/v1/admin/security-policy<br />
                    POST /api/v1/admin/spaces<br />
                    PUT /api/v1/admin/spaces/&#123;id&#125;<br />
                    PUT /api/v1/admin/spaces/&#123;id&#125;/settings<br />
                    DELETE /api/v1/admin/spaces/&#123;id&#125;
                </div>
            </section>

            {/* Settings */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Settings</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/settings
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The settings of the instance, in six tabs. Each card is saved by itself, with step-up MFA.
                    A tag beside a field says where it is kept and when a change applies (Live, Restart, This
                    host); Configuration Lifecycle explains the tags.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>General:</strong> a line with the instance mode (set on System Health), Public Domain (the name and port clients reach the instance by), HTTP, HTTPS, Metrics, HSM and Restart Application. HTTPS is shown and not changed here: its values are in this host&apos;s config.yaml and take effect at a restart, and its certificate is managed under Web TLS Certificate. HSM is shown only while the HSM is on, or when its state is not known. The backup settings are on Backup &amp; Restore</li>
                    <li><strong>Metrics:</strong> Serve metrics is the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Metrics.Enabled</code> feature flag, the same switch as on the Features tab, and takes effect at the next start; the card says whether the endpoint serves now. Only a caller with the SystemAuditor policy (audit view at system scope) can scrape it, and the IP access rules apply too. The switch is saved with its own step-up, as on the Features tab, and needs permission to manage feature flags</li>
                    <li>The HTTP card and the Trusted Proxy CIDRs on the Reverse Proxy card share one section of the configuration; each Save writes only its own fields, so an unsaved edit on the other card is kept. The same holds for Public Domain and the rest of HTTPS</li>
                    <li><strong>Security</strong>, in three groups and a fourth for approvals. <strong>Sign-in:</strong> Login Protection, Password Policy, Login Banner, LDAP Authentication and mTLS, which also holds Require mTLS OCSP Check. <strong>Sessions &amp; step-up:</strong> Sessions (session limits, refresh token lifetime and binding, and the access token expiry), JWT, and Step-up and MFA. <strong>Network access:</strong> Reverse Proxy and Rate Limiting; the IP access master switch and exempt paths are on IP Access Lists. <strong>Approvals:</strong> Self-approval. Key ceremonies, the maximum certificate validity of instance CAs and the user quorum are on Spaces Policy</li>
                    <li><strong>Certificates:</strong> PQC Only, Certificate Policy, Auto-Renewal, Cert Expiry Notifications, CA Lifecycle Notices, Compliance Scan, OCSP responder and Time-Stamp Authority. While PQC Only is on for the instance, the Post-quantum only preset is shown as already enforced. Compliance Scan holds Score against public TLS validity, which is off by default; see the health score under Certificate Inventory</li>
                    <li><strong>Integrations:</strong> Cert-Manager Integration, Integration API and Policy Sync. On the first two the named API keys come first and the shared key after them. Email, webhooks and security alerts are on Notifications, and the ACME policies are on the ACME page</li>
                    <li><strong>Logging:</strong> Application log, with the level (which applies at once) and the log files (which apply at a restart) under one Save; Syslog forwarding; Windows Event Log; and Request audit</li>
                    <li><strong>Syslog forwarding</strong> holds the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Syslog.Enabled</code> switch and where records go: host, port, UDP or TCP, app name and facility. Nothing is sent while no host is set, and the card says so in amber when the switch is on. Both take effect at the next start; the card says what this node sends now</li>
                    <li><strong>Windows Event Log</strong> holds the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">EventLog.Enabled</code> switch. Records are written only on a node that runs on Windows, and the card says so on any other. The source and log name are in this host&apos;s config.yaml and are shown here</li>
                    <li><strong>Features:</strong> Feature Flags, each under its plain name with its key beside it and its switch on the left. A flag read only at startup (syslog, Event Log, metrics) carries the Restart tag and a line saying what the node does now</li>
                    <li>Restart Server, on the Restart Application card, restarts the application</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Session lifetime</h3>
                <p className="text-ink leading-relaxed mb-3">
                    On the Security tab, the Sessions card holds two limits on a signed-in session. <strong>Session Idle
                    Timeout</strong> (minutes, default 30) ends a session that makes no request. <strong>Max Session
                    Lifetime</strong> is in hours, counted from the sign-in: after it the user signs in again however active
                    they are. A new install starts with 12 hours, the most NIST SP 800-63B allows between sign-ins at AAL2 and
                    AAL3 (with 30 idle minutes at AAL2 and 15 at AAL3). 0 means no maximum.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The same card holds the <strong>Refresh Token Lifetime</strong> in days: how long one
                    refresh token stays usable when the session is not refreshed in the meantime. Of the two, the maximum session
                    lifetime wins. A refresh token expires when its lifetime runs out or when its session reaches the maximum,
                    whichever comes first, so no chain of refreshes outlives the maximum, and with a 12-hour maximum the
                    refresh token lifetime has no effect until it is set shorter than that. The card says which of the two is
                    deciding with the values as they stand. Lowering the maximum ends sessions already older than the new value
                    at their next refresh.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    An install made before 0.4.5 stored the maximum in days, 14 by default. The upgrade keeps it as the same
                    length in hours (336) and signs nobody out. The field then shows a line offering 12 hours with a button that
                    fills it in; the change is made when you save the session limits.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Password policy</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The Password Policy card sets what a local account&apos;s password must meet when it is set or changed. A
                    password already stored is never checked again at sign-in, so a stricter policy locks nobody out. A new
                    install starts with the <strong>NIST SP 800-63B</strong> preset: minimum length 15, no required character
                    classes, no expiry, and the bundled blocklist on. The standard asks for length as the main requirement (15
                    where a password can be the only factor, 8 where a second factor is always used), no composition rules, no
                    scheduled expiry, and a check of every new password against a list of common and compromised values.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    An install made before 0.4.5 keeps the policy it has (by default 12 characters, all four character classes
                    and 90 days). The card then lists how that policy differs from the standard and offers <strong>Apply NIST SP
                    800-63B preset</strong>, which sets all of the above in one action after a confirmation and step-up MFA. A
                    maximum length under 64 becomes 128; password history and your own blocklist are kept. Every setting stays
                    editable afterwards, for organizations required to keep composition rules or rotation.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Maximum password age</strong> of 0 means passwords never expire: nobody is asked to change one,
                    including accounts whose expiry date was stamped while a maximum age was set, and a password change then
                    clears the date.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Check the bundled blocklist</strong> refuses a new password that is on the list shipped with
                    ModularCA, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">password-blocklist/bundled-blocklist.txt</code> beside
                    the program files. It is a starter list of the most common choices (number and keyboard runs,
                    &ldquo;password&rdquo; and its variants, account names and defaults, seasons and years, the product&apos;s
                    name), not a corpus of compromised passwords. Matching ignores case, and one entry, or any one or two
                    characters, repeated end to end is refused too. <strong>Your own blocklist</strong> is a file you place in
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> config/password-dictionaries</code> and name through the
                    API (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">dictionaryPath</code>); it is checked in addition to the
                    bundled list, not instead of it. Both are checked on the server: no password and no hash of one is sent
                    anywhere.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/config<br />
                    PUT /api/v1/admin/config/security<br />
                    PUT /api/v1/admin/config/tokens<br />
                    PUT /api/v1/admin/config/compliance-scan<br />
                    POST /api/v1/admin/config/restart<br />
                    GET /api/v1/admin/security-policy<br />
                    PUT /api/v1/admin/security-policy<br />
                    GET /api/v1/admin/password-policy<br />
                    PUT /api/v1/admin/password-policy<br />
                    GET /api/v1/admin/password-policy/guidance<br />
                    POST /api/v1/admin/password-policy/presets/&#123;preset&#125;<br />
                    GET /api/v1/admin/instance-mode<br />
                    PUT /api/v1/admin/instance-mode
                </div>
            </section>

            {/* Backup & Restore */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Backup &amp; Restore</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/backup
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Make a backup of the instance, and restore one.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Status line:</strong> when the last backup was made and its size, what its check found (Header OK for an encrypted archive), and when the next scheduled backup runs, with a link to Schedules. Two amber notices under it: the archives are kept only on this host, in the backup directory it names, so a copy elsewhere is yours to make; and what no archive holds: the backup key file or password and the keystore passphrases, which every restore needs, the database credentials and the web certificate&apos;s key</li>
                    <li><strong>Backup History:</strong> the archives, with Created first, Filename (its random part shortened, the whole name on hover, with a Copy button), Size and Verified, and Download and Restore buttons on each row. Verified is what the last check found, in the same words as the status line: Header OK means the job checked an encrypted archive&apos;s header and decrypted nothing, so the contents are not checked. An archive uploaded from this page is tagged Uploaded and has a Delete button, which asks for confirmation naming the file and for step-up MFA, and is audited. Uploaded archives are not pruned automatically; a backup the instance made is never deleted here. Download takes step-up MFA and gives the encrypted archive only</li>
                    <li><strong>Create Backup:</strong> Create Backup Now makes an archive, with step-up MFA. What a backup includes and leaves out is listed under a fold</li>
                    <li><strong>Restore from Backup:</strong> choose an archive, give the Recovery password if the archive needs one, and decide whether to also replace the audit history with the backup&apos;s, which is off unless you tick it. The restore shows what the archive holds and asks for step-up MFA twice, once to read it and once to restore. While it runs the node answers nothing else; afterward it restarts by itself, and everyone signs in again</li>
                    <li><strong>Upload an archive:</strong> takes an encrypted archive from your computer into the backup directory, with step-up MFA, where it is listed and can then be restored; uploading restores nothing. The file must keep its downloaded name (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">modularca-backup-&lt;date&gt;-&lt;time&gt;-&lt;suffix&gt;.enc</code>) and be at most 2 GiB. It is kept as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">modularca-upload-…</code>, never replaces an archive already there, and retention never deletes it; delete it from Backup History once it is no longer needed</li>
                    <li><strong>Backup Encryption:</strong> Key file (a random key kept in a file on the host) or Password (a key derived from a password you set, of at least 16 characters). Use a password and Change password open the form. Switch back to Key file is offered in Password mode while the key file is still on the host</li>
                    <li><strong>Backup Settings:</strong> where archives are written, how many are kept, the age that raises a stale-backup alert and whether they are verified; each field says when a change takes effect. When backups run is set under Schedules</li>
                    <li><strong>From the command line</strong> (folded at first): the backup and restore commands for the host. Stop the service before a command-line restore; a restore from this page pauses its own node, so only other nodes need stopping</li>
                    <li>An archive leaves out <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystore.yaml</code></li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    An archive holds the application database, the audit database, the keystores and the configuration files.
                    SSH CA keys travel inside the signer&apos;s SSH keystore, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ssh-ca.keystore</code>,
                    which the signer exports with its other keystores. That file can be opened only with the application
                    database beside it, so keep the two together. Restoring an archive made before 0.4.2 brings back its SSH CA
                    key files, and the next start imports them into the signer; see Upgrading to 0.4.2 under Configuration
                    Lifecycle.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    POST /api/v1/admin/backup<br />
                    GET /api/v1/admin/backup<br />
                    POST /api/v1/admin/backup/download<br />
                    POST /api/v1/admin/backup/upload<br />
                    POST /api/v1/admin/backup/delete-upload<br />
                    GET /api/v1/admin/backup/dr-status<br />
                    PUT /api/v1/admin/config/backup<br />
                    POST /api/v1/admin/backup/restore<br />
                    GET /api/v1/admin/backup/encryption
                </div>
            </section>

            {/* Web TLS Certificate */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Web TLS Certificate</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/webtls
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The TLS certificate the console and the API are served with.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Current Web TLS Certificate</strong> shows the common name and the other subject fields that are set, the serial, the SHA-256 fingerprint (with a Copy button), the Subject Alternative Names, the validity with the whole days left beside Valid To (amber at 30 or fewer, red at 7 or fewer), the Issuer, linked to the CA&apos;s page when a CA of this instance issued the certificate, the signing profile and the Key on one line (&quot;ECDSA P-384&quot;, &quot;RSA 3072 bits&quot;, &quot;ML-DSA-65&quot;). When a root CA signs the certificate directly, a note says that an intermediate CA is the usual choice</li>
                    <li>When the certificate has a record, the card downloads it as PEM, or with its issuers as a PEM chain, through the same endpoints as Leaf Certificates (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GET /api/v1/admin/certificates/&#123;serial&#125;/file</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/chain</code>), and links to it there. Both need view access to certificates of its CA</li>
                    <li><strong>Renewal</strong> on the card says when the scheduled renewal renews the certificate: on or after its end less the renewal window, at the first scheduled check. Otherwise it says why not: the HTTPS mode is not SelfIssued, the certificate has no record naming its signing profile, the renewal check schedule is empty or not a cron expression, or the renewal window is not an ISO 8601 duration</li>
                    <li><strong>Reissue Web TLS Certificate</strong> is closed until you click Reissue…; Cancel closes it again. It asks for the subject, the Subject Alternative Names (DNS names and IP addresses only), Validity in days, a Key Algorithm and the Signing Profile, which decides the issuing CA and starts on the current one. It asks for step-up MFA</li>
                    <li>The key can be ECDSA (P-256, P-384, P-521), RSA (2048, 3072, 4096, 7680 or 8192 bits) or ML-DSA (ML-DSA-44, ML-DSA-65, ML-DSA-87), and no other. This is the console&apos;s own server certificate. Only some browsers open the console over an ML-DSA certificate: Chrome and Edge on Windows 11 were seen to, Firefox was not (the Overview says what was seen), and the page warns in amber when ML-DSA is chosen. SLH-DSA and Composite ML-DSA have not been tested in any browser, and browsers refuse an Ed25519 server certificate, so the API refuses those keys with a 400</li>
                    <li>Under PQC Only the form says that the console&apos;s own certificate is the mode&apos;s one exception: it may keep an RSA or ECDSA key, for browsers that cannot open a post-quantum certificate</li>
                    <li>That rule is about the certificate&apos;s own key. The Signing Profile decides who signs it; under a CA whose chain has an ML-DSA signature only some browsers open the console, and none has been tested with an SLH-DSA or Composite ML-DSA chain. The server checks the new certificate in managed code and then tests whether its TLS stack can present it; for an ML-DSA key it presents it once in a test handshake over loopback. Where either fails, the reissue fails and the current certificate stays in use</li>
                    <li>Locked out over an ML-DSA certificate: open the console in a browser that can, and reissue with ECDSA or RSA; or, on the host, move <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/api-tls.pfx</code> aside and restart. The instance then starts on a temporary certificate and issues a replacement with an ECDSA P-256 key, keeping the subject, the names and the lifetime</li>
                    <li>The server sends the certificate with the intermediate CA certificates above it, never the root, so a client that trusts the root needs nothing else. A certificate the root issued directly is sent alone. With some post-quantum chains the platform cannot send the intermediate: the certificate is then sent alone and the server log has a warning. On a Windows host .NET adds the intermediate to the machine&apos;s intermediate CA store</li>
                    <li>A reissue always makes a new key and revokes the earlier certificate as superseded. The running server takes the new certificate without a restart. If the reissue fails, the page shows the error and the current certificate stays in use</li>
                    <li>The new certificate is loaded with its key and checked before any file is written. The certificate file (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/api-tls.pfx</code>) is then replaced in one step, and the file it replaces is kept beside it as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">api-tls.pfx.bak</code>, with the two before that. A reissue that fails leaves the file, its password and the certificate in use as they were. The scheduled renewal and the certificate issued at start are written the same way</li>
                    <li>A reissue is checked against the certificate profile of the certificate in use (the Web TLS Certificate Profile: its key sizes, signature algorithms, usages and its maximum validity, 397 days as seeded) and against the signing profile you choose (its key algorithms, its extended key usages and the name constraints of its CA). No request profile applies to a reissue. The request profile named Web TLS (Internal) is used by setup alone, for the names typed in the wizard</li>
                    <li>The page warns when the name you are connected by is not among the Subject Alternative Names</li>
                    <li>The page does not take a certificate from another CA</li>
                    <li>The instance also renews this certificate by itself, once it is within the renewal window of its end (30 days by default), while it is the certificate the instance issued (HTTPS mode SelfIssued). A renewal keeps the subject and the names and makes a new key of the same algorithm and size as the certificate it replaces. It keeps an ML-DSA key at the same parameter set, and makes an ECDSA P-256 key only when the key cannot be read, or when it is not RSA, ECDSA or ML-DSA. If the profiles no longer allow that key, or the server cannot present the renewed certificate, the renewal fails, the current certificate stays in use and administrators are notified</li>
                    <li>No backup holds the certificate file. After a restore onto a new host the instance finds it missing at start and issues a replacement, with the subject, the names, the lifetime and the key algorithm and size of the last Web TLS certificate. The key is ECDSA P-256 when that cannot be read or is not RSA or ECDSA: unlike a renewal, the replacement never keeps an ML-DSA key, since the new host may not be able to present one</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/webtls<br />
                    POST /api/v1/admin/webtls/reissue
                </div>
            </section>

            {/* IP Access Lists */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">IP Access Lists</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/whitelists
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Rules that say from which addresses a part of the instance may be reached. While the master
                    switch is on, every request is checked against them, and a refused request is answered 403.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The page was called Whitelists before 0.4.7; its address and the API are unchanged</li>
                    <li>A quiet line at the top says Enforcing. While the master switch is off an amber notice says Not enforcing instead: no rule applies, and a rule&apos;s status reads Enabled, not enforced</li>
                    <li>Under it is your own address as the rules see it: the connection&apos;s address, or the client named by a reverse proxy in the Trusted Proxy CIDRs (or a PROXY protocol header), and whether the rules let it into the admin console</li>
                    <li><strong>Master Switch and Exempt Paths</strong>, for system administrators, holds the switch and the path prefixes that always pass whatever the rules say. They moved here from the Security tab of Settings and are saved with step-up MFA, as before</li>
                    <li>A rule has a Name, a Description, what it applies to (its scope), a list of addresses and Enabled. The scopes are System (shown as Everything else), Setup, Admin, Auth, Public, Api, ShortUrl, Ca and Protocol; a Ca or Protocol rule also names the Certificate Authority, and a Protocol rule the protocol, as in CA certificate downloads, every CA. Public is seeded and can be edited, not created</li>
                    <li>The rule setup creates for System is named Default: it decides every request no more specific rule covers. Before 0.4.7 setup named it System Default; the upgrade renames it unless it was renamed since</li>
                    <li>Which rule decides: the most specific enabled rule alone, in this order: this protocol on this CA, any protocol on this CA, this protocol on every CA, the area of the path, then the Default rule for every path. A client inside the deciding rule&apos;s list passes; any other is refused. Only a request no enabled rule covers, the Default rule included, is let in. So disabling the Admin, Auth, Setup or Public rule hands that area to the Default rule</li>
                    <li>Before 0.4.7 the Admin, Auth, Setup and Public areas did not fall back to System, and disabling one of their rules let every address in. So that nothing closes on upgrade, 0.4.7 gave each such area an enabled rule that admits every address, with a description that says so</li>
                    <li>The Addresses column shows the first three entries and how many more. A list with both <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">0.0.0.0/0</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">::/0</code> reads Any address; an empty list reads Blocks everyone, in amber. An enabled Admin, Setup or System rule that admits every address reads Open to every address, in amber, and so does the status of any other row of the admin console, setup wizard or Everything else when every address reaches that area (its rule is disabled and the Default rule admits every address or is disabled too). Auth, Public and the CRL, OCSP and CA certificate rules are meant to be public and read Any address. Hovering over or focusing +N more shows the rest of the list, and a screen reader reads it. A rule takes addresses and CIDR ranges only, not domain names</li>
                    <li>A row opens in place to show its description, the paths it covers, every address and its recent changes, with a link to the rule&apos;s page, where it is edited or deleted. The CA column is shown only when a rule names a CA</li>
                    <li>Setup creates the built-in rules, marked Built-in, each with a one-sentence description; 0.4.7 gives the built-in rules of an older install the same descriptions unless they were edited. They can be edited and not deleted. Enable, Disable and Delete work on the rows you tick</li>
                    <li>A change that would refuse your own address on the admin console or sign-in, where it is let in now, shows an amber warning while you edit it. The server refuses it (409, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">IP_ACCESS_SELF_LOCKOUT</code>) unless it is confirmed, and the page then offers Save anyway. This covers creating, editing, enabling, disabling and deleting rules, and turning the master switch on or removing an exempt path</li>
                    <li><strong>Test an address</strong> runs the live rules for one address and one path, the way a request is checked, and says whether it is allowed, which rule decided and why, or that no rule matched. It changes nothing and is not audited</li>
                    <li>If a rule locks the administrators out anyway, switch the check off on the host: see Changing a setting from the host under Configuration Lifecycle</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/whitelists<br />
                    GET /api/v1/admin/whitelists/caller<br />
                    GET /api/v1/admin/whitelists/evaluate<br />
                    POST /api/v1/admin/whitelists/lockout-check<br />
                    POST /api/v1/admin/whitelists<br />
                    PUT /api/v1/admin/whitelists/&#123;id&#125;<br />
                    DELETE /api/v1/admin/whitelists/&#123;id&#125;<br />
                    PUT /api/v1/admin/config/ip-whitelist
                </div>
            </section>

            {/* Schedules */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Schedules</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/schedules
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The scheduled jobs of the instance, for a system administrator. The page has two tabs,
                    Jobs and Settings, and the tab is kept in the address (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">?tab=settings</code>).
                    It loads its data again every 30 seconds while the browser tab is visible, without
                    clearing the rows you ticked, the sort or unsaved settings.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Jobs</strong> opens with a line saying whether the scheduler is running, read from the scheduler lease: it is running while an instance keeps renewing the lease, and the line turns amber once the lease has been expired for longer than one poll (30 seconds). <strong>Coordination</strong>, closed at first, shows which instance holds the lease, when it last renewed it and when it expires</li>
                    <li><strong>System Jobs:</strong> each job by its name in the console, with the internal name that logs and config.yaml use beside it; its schedule in plain words in your browser&apos;s time zone, in 24-hour time with the zone named (&quot;Daily at 21:00 EST&quot;, &quot;Every 15 minutes&quot;), with the schedule in UTC and the cron expression on hover, or the cron expression where the shape is not a simple one; timeout, last run (when it started), next run, last result and consecutive failures. Opening a row shows what the job does. A disabled job shows no next run</li>
                    <li>A job opens on a page of its own that says what it does, links to the page it serves where there is one, and shows the last error of a failed or canceled run. Its cron expression and timeout are changed there (Edit); the page reloads every 30 seconds while in View. A job can be enabled or disabled, and run now; the run starts at once on the instance you are connected to</li>
                    <li>Cron expressions are evaluated in UTC. Schedules and run times show in your browser&apos;s time zone; hover one for UTC. Where the day changes between UTC and your zone the reading moves with it: &quot;0 2 * * 1&quot;, Monday at 02:00 UTC, reads Sunday at 21:00 in New York. A schedule reads in the offset that applies at its next run, so it moves by an hour across daylight saving while the UTC schedule does not</li>
                    <li>An enabled job whose run has not been recorded well after it fell due shows an amber <strong>Overdue</strong> badge; hover it for when the run was due. The grace is the lease TTL plus 15 minutes, plus the job&apos;s own timeout, so a job waiting for the poll or still running is not overdue. A job that is off, held by the instance mode, or has never run is never overdue</li>
                    <li>Certificate auto-renewal renews issued end-entity certificates near their expiry. Web TLS renewal renews only the certificate the console itself is served with, while the instance issued it</li>
                    <li>Auto-renewal replaces a CA&apos;s OCSP responder, TSA or CMP signer as Reissue on the CA&apos;s Services tab does, for that one certificate: the CA points at the new one at once, and the old one is not revoked, since it is about to expire and answers it signed may still be cached. No renewal request is made for it, and the old one is not renewed on a later run. With Auto Approve off, or for one only an older key of the CA uses, nothing is issued and administrators are told once, by the Certificate approaching expiry notice, to reissue it on the CA&apos;s page or that it ends with its key. A replacement that fails raises the job&apos;s security alert and is tried again on the next run; the other certificates are still processed</li>
                    <li>Backup creation and Backup verification share one cron expression. Verification follows the backup: it waits while the backup is still due, then checks the archive the backup wrote, or reports it missing or stale when the backup failed. Disabling either turns scheduled backups off as a whole, so the other stops too</li>
                    <li>AcmeCleanup, ProtocolCleanup, SshLoginNameSweep and TlsRenewal have no switch: they always run on their schedule</li>
                    <li><strong>CRL Schedules</strong> and <strong>LDAP Publishers:</strong> the per-CA schedules, which can be run now here and are edited under CA Distribution</li>
                    <li><strong>Settings:</strong> the scheduler&apos;s own settings, Lease TTL, Missed-Run Policy, Default Job Timeout and Consecutive Failure Alert Threshold. Each change asks for step-up MFA</li>
                    <li>The Missed-Run Policy decides what a job does about the runs its schedule passed while it did not run: the service was down, or the instance mode held the job. RunOnce, the default, runs it once and then on its schedule. SkipMissed runs none of them and waits for the next. RunAll replays each one, one per poll. A run that falls due a little before the scheduler gets to it, within the lease TTL plus 15 minutes, is late rather than missed, and runs under every policy. CRL schedules and LDAP publishers always run once</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/scheduler/health<br />
                    GET /api/v1/admin/scheduler/jobs<br />
                    PUT /api/v1/admin/scheduler/jobs/&#123;name&#125;<br />
                    PUT /api/v1/admin/scheduler/jobs/&#123;name&#125;/enabled<br />
                    POST /api/v1/admin/scheduler/jobs/&#123;name&#125;/run<br />
                    GET /api/v1/admin/scheduler/schedules<br />
                    PUT /api/v1/admin/scheduler/config
                </div>
            </section>

            {/* Windows Autoenrollment */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Windows Autoenrollment</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /admin/authorities/windows/&#123;caId&#125;&nbsp;&nbsp;(Setup)<br />
                    Route: /admin/authorities/windows/&#123;caId&#125;/templates&nbsp;&nbsp;(Templates; the old /admin/templates opens it)<br />
                    Route: /admin/authorities/windows/templates/&#123;id&#125;&nbsp;&nbsp;(one template)
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    For one CA, chosen at the top or by the scope switcher, in two tabs. <strong>Setup</strong> lists
                    what has to be in place before a domain-joined machine can enroll on its own, in the order it
                    has to be done: Windows autoenrollment switched on for the instance (Settings, Features), the
                    signer, Windows autoenrollment turned on for this CA, its profiles, PQC Only, the forest
                    bindings, their keys and enrollment identities, Kerberos, an enabled template, and the CA&apos;s
                    name. A done step takes one line; the next one stands out. The CA is ready only when no step
                    is to do and nothing blocks it: with Kerberos off, Group Policy has no username to give, so machines do not enroll.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Turn on for this CA</strong> and <strong>Allow Kerberos</strong> change those two settings in place, with step-up MFA, and nothing else of the CA&apos;s protocol settings. Kerberos needs an enabled forest binding first</li>
                    <li>With PQC Only on for the CA&apos;s space or the instance, Windows clients asking with RSA or ECDSA keys are refused, and the policy service offers RSA templates only. PQC Only is then shown apart from the steps as Blocked, in amber, with a link to where it is set (the space&apos;s page, or Settings for the instance), and the summary says &ldquo;not ready: blocked by PQC Only&rdquo; before the steps still to go</li>
                    <li>A box gives what clients need (the policy server URL, the policy id, the authentication and the Group Policy path) with a setup kit per forest for its domain administrator</li>
                    <li><strong>Recent enrollments</strong>, for a reader of the CA&apos;s audit log, shows the last requests, accepted or refused with the reason, and links to the MSAE tab of Audit Logs</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Templates</strong> lists the CA&apos;s certificate templates. A template names the CA
                    together with a certificate profile, a signing profile and, optionally, a request profile,
                    and says whether it is for computers or users. Templates are used by Windows autoenrollment
                    and by nothing else: every enabled template is offered to Windows clients, and a client names
                    one in its request. ACME, EST, SCEP, CMP and requests made in the console or in self-service
                    choose profiles directly and never read a template.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The table shows each template&apos;s Name, For (Computer or User), Certificate Profile, Signing Profile, what Windows sees (Listed or Invisible, the version, Approval) and Enabled. A row opens the template&apos;s page</li>
                    <li><strong>+ New</strong> opens a page asking for the CA, Name, Description, For, Certificate profile, Signing profile, Request profile (optional), Enabled and a Template OID (optional, to keep the OID of an AD CS template). Create and Cancel sit side by side</li>
                    <li>The lists offer only the signing profiles that issue from the CA and the certificate profiles of its scope that are neither CA nor infrastructure profiles; the server refuses the others</li>
                    <li>A template&apos;s page shows it in View and changes it in Edit. It keeps its OID; a change to what it issues raises its minor version, and <strong>Ask every holder to enroll again</strong> raises the major version</li>
                    <li>An upgrade to 0.4.7 disabled each enabled template that was not offered to Windows, so none is offered that was not before</li>
                    <li>Creating, changing and deleting a template need ca.manage on its CA (on both CAs to move it) and step-up MFA</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The kit&apos;s root file is the self-signed root at the top of the CA&apos;s chain, with every
                    signature on the way checked, and the readme gives its SHA-256 fingerprint. For an Issuing CA
                    that is the root above it: the Issuing CA&apos;s own certificate is never published as a root,
                    and members need not install it, because every enrollment answer carries the chain. When no
                    verified root can be reached, the kit carries no root file and the readme says what is missing.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Windows autoenrollment has no path for a Composite ML-DSA key. The autoenrollment engine
                    sends a CMC request, which the new key signs as CMS, and no standard defines a composite
                    signature in CMS, so a CMC request for a composite key is refused with a fault that names the
                    algorithm. Enroll a composite key with a PKCS#10 over EST, CMP or ACME.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/msae/&#123;caId&#125;/readiness<br />
                    GET /api/v1/admin/msae/&#123;caId&#125;/setup-kit<br />
                    PUT /api/v1/admin/protocol-configs/&#123;caId&#125;/&#123;protocol&#125;<br />
                    GET /api/v1/admin/audit/msae<br />
                    GET /api/v1/admin/templates<br />
                    POST /api/v1/admin/templates<br />
                    PUT /api/v1/admin/templates/&#123;id&#125;<br />
                    DELETE /api/v1/admin/templates/&#123;id&#125;
                </div>
            </section>

            {/* My Account */}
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
                    <li>Account details: username, display name, first and last name, email</li>
                    <li>Security: change the password (a Directory account is told to change it in the directory instead), set up or remove the authenticator app (TOTP), register or remove security keys (WebAuthn), and manage client certificates (mTLS)</li>
                    <li>Badges: the account&apos;s access badges</li>
                    <li>Sign out ends every session of the account on every device</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/account<br />
                    GET /api/v1/account/mfa<br />
                    PUT /api/v1/account/password
                </div>
            </section>

            {/* Auth routes note */}
            <section className="mb-10">
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <h3 className="text-lg font-semibold text-ink mb-2">Authentication Routes</h3>
                    <p className="text-ink leading-relaxed">
                        The sign-in pages are not under /admin. They are at the root of the site and are
                        shared with self-service:
                    </p>
                    <ul className="list-disc list-inside space-y-1 text-ink mt-2">
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/login</code> — the username and password form. It links to /claim, and offers sign-in with a client certificate where mTLS is on</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/claim</code> — claim an account with a one-time claim token and set its password</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-setup</code> — first-time MFA enrollment: an authenticator app, a security key or a client certificate</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-verify</code> — the second factor at sign-in</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-callback</code> — where a sign-in with a client certificate returns to the console</li>
                    </ul>
                </div>
            </section>
        </div>
    );
}
