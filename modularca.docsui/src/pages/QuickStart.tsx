import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { UPSTREAM_SOURCE_URL } from '@shared/components/sourceUrls';
import { Step, StepList, CodeBlock, Notice, Code, Ui, ConsoleLink, ExternalLink, proseLinkClass } from '../components/DocBlocks';

/**
 * The deploy guide in the source repository, at the commit this build was made from when that is
 * known, so the guide a reader opens describes the version they run.
 */
const SOURCE_REF = __APP_COMMIT__ && __APP_COMMIT__ !== 'unknown' ? __APP_COMMIT__ : 'HEAD';
const DEPLOY_GUIDE = `${UPSTREAM_SOURCE_URL}/blob/${SOURCE_REF}/packaging/README-DEPLOY.md`;

const CSR_COMMAND = `openssl req -new -newkey rsa:2048 -nodes \\
  -keyout <host.example.com>.key -out <host.example.com>.csr \\
  -subj "/CN=<host.example.com>" \\
  -addext "subjectAltName=DNS:<host.example.com>"`;

const ROOT_DOWNLOAD_COMMAND = `curl -fsS -H 'Accept: application/x-pem-file' \\
  -o root.pem http://<ca-host>:<http-port>/ca/<root-ca-label>`;

const CERTBOT_COMMAND = `REQUESTS_CA_BUNDLE=<path-to>/root.pem certbot certonly --standalone \\
  --non-interactive --agree-tos --register-unsafely-without-email \\
  --server https://<ca-host>:<https-port>/acme/<ca-label>/directory \\
  -d <host.example.com>`;

function DocLink({ to, children }: { to: string; children: ReactNode }) {
    return <Link to={to} className={proseLinkClass}>{children}</Link>;
}

function NextGroup({ title, children }: { title: string; children: ReactNode }) {
    return (
        <section className="bg-raised border border-line rounded-lg p-5">
            <h3 className="font-semibold text-ink mb-3">{title}</h3>
            <ul className="space-y-2 text-sm text-ink-muted list-disc pl-5">{children}</ul>
        </section>
    );
}

export default function QuickStart() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">Quick Start</h1>
            <p className="text-ink-muted mb-4">
                For an administrator whose instance has just finished setup. These nine steps, in order, take a new
                instance to a certificate authority that issues, renews and revokes. Each step says what to do,
                where in the console, and what you see when it worked.
            </p>
            <div className="mb-10">
                <Notice>
                    The console asks for your second factor again before sensitive actions, such as creating a CA,
                    approving a request, revoking a certificate, taking a backup or adding a user.
                </Notice>
            </div>

            <StepList>
                <Step number={1} title="Set up your second factor" id="second-factor">
                    <p>
                        An administrator must have a second factor. The first time you sign in, the console sends you
                        to the <ConsoleLink to="/mfa-setup">second-factor setup page</ConsoleLink>, titled{' '}
                        <Ui>Multi-Factor Authentication Setup Required</Ui>. If your password was generated for you,
                        the sign-in page makes you change it first.
                    </p>
                    <ul className="list-disc pl-5 space-y-1">
                        <li>
                            Under <Ui>Authenticator App (TOTP)</Ui>, select <Ui>Set up Authenticator App</Ui>, scan the
                            QR code and enter the code your app shows.
                        </li>
                        <li>
                            Or, where the page offers <Ui>Security Key (WebAuthn)</Ui>, select{' '}
                            <Ui>Register Security Key</Ui>.
                        </li>
                    </ul>
                    <p>
                        The authenticator app path shows one-time recovery codes once. Save them, then select{' '}
                        <Ui>I have saved my recovery codes — continue to login</Ui> and sign in again with your new
                        factor.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the sign-in ends on the{' '}
                        <ConsoleLink to="/admin/dashboard">Dashboard</ConsoleLink>. Add a further factor later on the{' '}
                        <Ui>Security</Ui> tab of <ConsoleLink to="/admin/account">My Account</ConsoleLink>.
                    </p>
                </Step>

                <Step number={2} title="Check that the instance is healthy" id="health">
                    <p>
                        Open <ConsoleLink to="/admin/health">System Health</ConsoleLink>. The <Ui>Health Checks</Ui>{' '}
                        card gives one overall status and a row for each part: <Ui>Database</Ui>,{' '}
                        <Ui>Audit Database</Ui>, <Ui>Keystore</Ui>, <Ui>Signer</Ui>, <Ui>TLS Certificate</Ui> and{' '}
                        <Ui>Disk Space</Ui>.
                    </p>
                    <p>
                        <Ui>It is healthy when</Ui> the overall status reads <Ui>Healthy</Ui> and the signer line
                        reads &ldquo;unlocked&rdquo; with a count of keys. A signer that reads &ldquo;locked&rdquo;
                        cannot issue anything.
                    </p>
                    <p>
                        On the same page, the <Ui>Disaster Recovery</Ui> card shows <Ui>Last Backup</Ui> as{' '}
                        <Ui>Never</Ui> until the first backup exists (step 8). The{' '}
                        <ConsoleLink to="/admin/dashboard">Dashboard</ConsoleLink> repeats the essentials: its{' '}
                        <Ui>System Health</Ui> strip shows <Ui>Database</Ui> as &ldquo;Connected&rdquo;, above counters
                        for total, active, expiring, expired and revoked certificates.
                    </p>
                </Step>

                <Step number={3} title="Find your CA, and add an intermediate CA under it" id="authorities">
                    <p>
                        Open <ConsoleLink to="/admin/authorities/manage">Authorities</ConsoleLink> (the page is titled{' '}
                        <Ui>CA Management</Ui>). The <Ui>Certificate Authorities</Ui> table lists the root CA that
                        setup made, with <Ui>Type</Ui> &ldquo;Root&rdquo; and <Ui>Status</Ui> &ldquo;Enabled&rdquo;.
                        Select its row to see its <Ui>Label</Ui>: the short name that appears in the CA&rsquo;s ACME,
                        CRL and CA certificate addresses.
                    </p>
                    <p>
                        The root can issue certificates as it is, so this part is optional. Adding an intermediate CA
                        lets you issue from the intermediate and keep the root for signing CAs. Client-certificate
                        sign-in for a group also needs one: the instance refuses a root CA for that.
                    </p>
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>Select <Ui>+ New</Ui> above the table. The <Ui>New certificate authority</Ui> panel opens.</li>
                        <li>Choose the <Ui>Space</Ui>, then select <Ui>Intermediate CA</Ui>.</li>
                        <li>
                            Enter a <Ui>Common Name</Ui> and choose the root as <Ui>Parent CA</Ui>. Leave{' '}
                            <Ui>Label</Ui> empty to have one made from the common name.
                        </li>
                        <li>Select <Ui>Create Intermediate CA</Ui>.</li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the panel says &ldquo;Intermediate CA created successfully&rdquo; and
                        the table has a new row of type &ldquo;Intermediate&rdquo;. If the button reads{' '}
                        <Ui>Start Intermediate CA Ceremony</Ui> instead, the space requires a key ceremony, and
                        another administrator has to approve it first (step 9).
                    </p>
                    <p>
                        More: <DocLink to="/architecture/ca-hierarchy">CA Hierarchy</DocLink>.
                    </p>
                </Step>

                <Step number={4} title="Know the three kinds of profile" id="profiles">
                    <p>
                        Every certificate is issued under three profiles. Open{' '}
                        <ConsoleLink to="/admin/profiles">Profiles</ConsoleLink> (titled <Ui>Profile Management</Ui>)
                        and look at the first three tabs. A new instance has enough of each to issue with; you do not
                        need to create any yet.
                    </p>
                    <dl className="space-y-3">
                        <div>
                            <dt><Ui>Request Profiles</Ui></dt>
                            <dd>
                                The rules for the names in a request, and whether it needs approval. Out of the box:
                                &ldquo;Web Server (ACME)&rdquo;, &ldquo;Enterprise Server (EST)&rdquo;, &ldquo;MDM Device
                                (SCEP)&rdquo;, &ldquo;Enterprise User (CMP)&rdquo;, &ldquo;Web TLS (Internal)&rdquo; and
                                &ldquo;Code Signing&rdquo;, the one that requires approval.
                            </dd>
                        </div>
                        <div>
                            <dt><Ui>Signing Profiles</Ui></dt>
                            <dd>
                                The CA that signs, and the key algorithms and extended key usages it allows. Each CA
                                gets one when it is created, the root included.
                            </dd>
                        </div>
                        <div>
                            <dt><Ui>Certificate Profiles</Ui></dt>
                            <dd>
                                What the certificate is for and how long it may last. Out of the box: &ldquo;TLS
                                Server&rdquo; (up to 397 days), &ldquo;Device Client&rdquo; (2 years), &ldquo;User
                                Authentication and Email&rdquo; (1 year), &ldquo;Code Signing&rdquo; (1 year) and a
                                general &ldquo;Main Certificate Profile&rdquo;, beside the profiles the CAs use for
                                their own certificates.
                            </dd>
                        </div>
                    </dl>
                </Step>

                <Step number={5} title="Issue a first certificate in the console" id="first-certificate">
                    <p>On the machine that will use the certificate, make a key and a certificate request (CSR):</p>
                    <CodeBlock label="Command that makes a key and a certificate request with OpenSSL">{CSR_COMMAND}</CodeBlock>
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>
                            Open <ConsoleLink to="/admin/certificates/request">Request Certificate</ConsoleLink>.
                        </li>
                        <li>
                            Under <Ui>Step 1: CA and Profiles</Ui>, choose the <Ui>Certificate Authority</Ui>, the{' '}
                            <Ui>Request Profile</Ui> &ldquo;Web Server (ACME)&rdquo; and the{' '}
                            <Ui>Certificate Profile</Ui> &ldquo;TLS Server&rdquo;. The <Ui>Signing Profile</Ui> follows
                            the CA.
                        </li>
                        <li>
                            Under <Ui>Step 2: Key</Ui>, keep <Ui>Paste CSR</Ui> and paste the contents of the{' '}
                            <Code>.csr</Code> file.
                        </li>
                        <li>
                            Check the names under <Ui>Step 3: Certificate Fields</Ui>, wait for &ldquo;All checks
                            passed&rdquo;, and select <Ui>Request Certificate</Ui>.
                        </li>
                        <li>
                            Open <ConsoleLink to="/admin/certificates/requests">Pending Requests</ConsoleLink>, open the
                            request&rsquo;s page, and select <Ui>Approve</Ui>.
                        </li>
                        <li>
                            Select <Ui>Issue Certificate</Ui>, then <Ui>Issue</Ui> in the confirmation.
                        </li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the console opens the new certificate&rsquo;s page. Download it there
                        with <Ui>PEM</Ui>, <Ui>DER</Ui> or <Ui>Full Chain</Ui>.
                    </p>
                    <Notice>
                        You can approve your own request only if setup was told that one person administers the
                        instance. Otherwise the console answers &ldquo;You cannot approve your own request&rdquo;, and
                        another administrator approves it (step 9).
                    </Notice>
                    <p>
                        To have the CA make the key instead, choose <Ui>Generate Key Pair</Ui> in step 2 of the form;
                        the request&rsquo;s page then offers the certificate and key as one <Code>.pfx</Code> file once
                        it is issued. To replace a certificate later, select <Ui>Reissue</Ui> on its page; the{' '}
                        <ConsoleLink to="/admin/certificates/expiry">Expiry Calendar</ConsoleLink> shows what is due.
                    </p>
                    <p>
                        More: <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink>.
                    </p>
                </Step>

                <Step number={6} title="Get a certificate with an ACME client" id="acme">
                    <p>
                        ACME lets a server ask for its own certificate and renew it without you. Three things first:
                    </p>
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>
                            <Ui>The protocol is on for the CA.</Ui> Open{' '}
                            <ConsoleLink to="/admin/authorities/protocols">Protocol Config</ConsoleLink>, choose the CA
                            under <Ui>Select Certificate Authority</Ui>, and expand <Ui>ACME</Ui>. It should read{' '}
                            &ldquo;Enabled&rdquo;. If it does not, turn on <Ui>Enabled</Ui> and select <Ui>Update</Ui>.
                            The instance-wide switch is the <Code>ACME.Enabled</Code> flag on the <Ui>Features</Ui> tab
                            of <ConsoleLink to="/admin/settings?tab=Features">Settings</ConsoleLink>.
                        </li>
                        <li>
                            <Ui>You have the directory URL.</Ui> Open <ConsoleLink to="/admin/acme">ACME</ConsoleLink>,
                            choose the CA in the <Ui>ACME Endpoints</Ui> card, and copy <Ui>Directory URL</Ui>. Its
                            shape is <Code>{'https://<ca-host>:<https-port>/acme/<ca-label>/directory'}</Code>.
                        </li>
                        <li>
                            <Ui>The client trusts this instance.</Ui> On a default install the console&rsquo;s own
                            certificate chains to your root CA, so give the client the root certificate:
                        </li>
                    </ol>
                    <CodeBlock label="Command that downloads the root CA certificate as PEM">{ROOT_DOWNLOAD_COMMAND}</CodeBlock>
                    <Notice tone="warn">
                        The CA checks each name by fetching a file from that host on port 80, and by default refuses
                        private and loopback addresses. For internal hosts, turn on{' '}
                        <Ui>Allow Private Address Validation (HTTP-01)</Ui> in the ACME card of Protocol Config.
                    </Notice>
                    <p>Then, on the host that needs the certificate, with port 80 free and reachable from the CA:</p>
                    <CodeBlock label="Command that requests a certificate with certbot">{CERTBOT_COMMAND}</CodeBlock>
                    <p>
                        <Ui>It worked when</Ui> certbot reports success and writes the certificate under{' '}
                        <Code>{'/etc/letsencrypt/live/<host.example.com>/'}</Code>, and the certificate appears in{' '}
                        <ConsoleLink to="/admin/certificates">All Certificates</ConsoleLink>. The{' '}
                        <Ui>Protocol Audit - ACME</Ui> table on the ACME page records each request.
                    </p>
                    <p>
                        Renewal is then the client&rsquo;s own: certbot renews with <Code>certbot renew</Code> on its
                        usual schedule, against the same directory. Each build of ModularCA is tested for first issuance
                        over http-01 with certbot, acme.sh, Caddy and Traefik.
                    </p>
                </Step>

                <Step number={7} title="Revoke a certificate, and see where its status is published" id="revoke">
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>
                            Open <ConsoleLink to="/admin/certificates">All Certificates</ConsoleLink> and open the
                            certificate&rsquo;s page.
                        </li>
                        <li>
                            Select <Ui>Revoke</Ui>, choose a <Ui>Revocation Reason</Ui>, and confirm with{' '}
                            <Ui>Revoke</Ui>. &ldquo;Certificate Hold&rdquo; is the one reason that can be lifted again.
                        </li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the certificate&rsquo;s page shows it as revoked and the{' '}
                        <Ui>Revoked</Ui> counter on the Dashboard goes up.
                    </p>
                    <p>
                        The CA signs a fresh revocation list (CRL) as part of the revocation, and again on its
                        schedule. Its OCSP responder answers for single certificates. Both addresses are written into
                        every certificate the CA issues, built from the CA&rsquo;s public base URL:
                    </p>
                    <ul className="list-disc pl-5 space-y-1">
                        <li>CRL: <Code>{'<public-base-url>/crl/<ca-label>'}</Code></li>
                        <li>OCSP: <Code>{'<public-base-url>/ocsp'}</Code></li>
                        <li>CA certificate: <Code>{'<public-base-url>/ca/<ca-label>'}</Code></li>
                    </ul>
                    <p>
                        Open <ConsoleLink to="/admin/distribution">CA Distribution</ConsoleLink>: the <Ui>CRL</Ui> tab
                        has <Ui>Download Full CRL</Ui> for each CA under <Ui>Current CRLs</Ui>, and the{' '}
                        <ConsoleLink to="/admin/distribution?tab=serviceurls">Service URLs</ConsoleLink> tab shows each
                        CA&rsquo;s <Ui>Public Base URL</Ui>.
                    </p>
                    <Notice>
                        By default these addresses use plain HTTP, on the instance&rsquo;s HTTP port (8080 unless you
                        changed it). Every system that checks your certificates must be able to reach that port, or
                        revocation checking fails.
                    </Notice>
                </Step>

                <Step number={8} title="Take a backup, and move its key off the host" id="backup">
                    <p>
                        Open <ConsoleLink to="/admin/backup">Backup &amp; Restore</ConsoleLink> and select{' '}
                        <Ui>Create Backup Now</Ui>.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the card says &ldquo;Backup created successfully&rdquo; with a file
                        name, and the file is listed under <Ui>Backup History</Ui>. By default the instance also takes
                        a backup every day at 02:00 UTC and keeps the last ten, in its <Code>backups/</Code> directory.
                    </p>
                    <p>
                        The <Ui>Backup Encryption</Ui> card on the same page shows the current mode and, as{' '}
                        <Ui>Key file</Ui>, where the key that encrypts every archive lives: <Code>backup.key</Code> in
                        the instance&rsquo;s <Code>config/</Code> directory, unless you set a backup password there
                        instead.
                    </p>
                    <Notice tone="warn">
                        A restore needs an archive, the backup key or password, and the keystore passphrases in{' '}
                        <Code>keystore.yaml</Code>. The last two are not in the archive. Copy all three off the host,
                        and keep archives apart from the other two.
                    </Notice>
                    <p>
                        The restore procedures are in the deploy guide, under{' '}
                        <ExternalLink href={`${DEPLOY_GUIDE}#backup-and-recovery`}>
                            Backup and recovery (deploy guide, source repository)
                        </ExternalLink>.
                    </p>
                </Step>

                <Step number={9} title="Add a second administrator" id="second-administrator">
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>
                            Open <ConsoleLink to="/admin/users">Users</ConsoleLink> and select <Ui>+ New</Ui>.
                        </li>
                        <li>
                            In the <Ui>New User</Ui> form, fill in <Ui>Username</Ui>, <Ui>Email</Ui>, <Ui>Password</Ui>,{' '}
                            <Ui>First Name</Ui> and <Ui>Last Name</Ui>.
                        </li>
                        <li>
                            Under <Ui>Groups</Ui>, select <Ui>System Super Admin</Ui>, the group your own account is
                            in, and select <Ui>Create</Ui>.
                        </li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the account is listed on the <Ui>People</Ui> tab. At their first
                        sign-in the new administrator sets up their own second factor, as you did in step 1.
                    </p>
                    <p>
                        With two administrators, each can check the other. If setup was told that one person
                        administers the instance, the Dashboard now says the instance is still set up for one, with a{' '}
                        <Ui>Review in Settings</Ui> link. On the{' '}
                        <ConsoleLink to="/admin/settings?tab=Security">Security tab of Settings</ConsoleLink>:
                    </p>
                    <ul className="list-disc pl-5 space-y-1">
                        <li>
                            In <Ui>Key Ceremonies</Ui>, turn on <Ui>Require key ceremonies for instance CAs</Ui>. A key
                            ceremony makes other administrators approve before a CA is created, revoked or deleted;
                            whoever starts one can never approve it. Each space has its own switch, on its page under{' '}
                            <ConsoleLink to="/admin/spaces">Spaces &amp; Quotas</ConsoleLink>.
                        </li>
                        <li>
                            In <Ui>Security Policy</Ui>, turn off <Ui>Allow System Super Self-Approval</Ui>. A
                            certificate request then needs the approval of someone other than its requester.
                        </li>
                    </ul>
                    <p>
                        Waiting ceremonies are approved and executed on{' '}
                        <ConsoleLink to="/admin/ceremonies">Ceremonies</ConsoleLink>; waiting requests on{' '}
                        <ConsoleLink to="/admin/certificates/requests">Pending Requests</ConsoleLink>.
                    </p>
                </Step>
            </StepList>

            <section className="mt-12" aria-labelledby="next-heading">
                <h2 id="next-heading" className="text-2xl font-semibold text-ink mb-2">Where to go next</h2>
                <p className="text-sm text-ink-muted mb-4">
                    Console links open the console; the others stay in this documentation or open the deploy guide in
                    the source repository. Where a guide here and the console disagree, the console is right.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <NextGroup title="Automate enrollment">
                        <li>
                            <ConsoleLink to="/admin/authorities/protocols">Protocol Config</ConsoleLink>: ACME, EST,
                            SCEP, CMP and Windows autoenrollment, per CA.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/acme">ACME</ConsoleLink>: directory URLs and external account
                            binding (EAB) keys.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/enrollment">Enrollment</ConsoleLink>: tokens and credentials for
                            the other protocols.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/authorities/windows">Windows Autoenrollment</ConsoleLink> and{' '}
                            <ConsoleLink to="/admin/templates">Templates</ConsoleLink>: certificates for
                            domain-joined Windows machines.
                        </li>
                        <li>
                            <DocLink to="/api/protocols">API reference: Protocols</DocLink>.
                        </li>
                    </NextGroup>

                    <NextGroup title="Manage people and roles">
                        <li>
                            <ConsoleLink to="/admin/users">Users</ConsoleLink>,{' '}
                            <ConsoleLink to="/admin/groups">Groups</ConsoleLink> and{' '}
                            <ConsoleLink to="/admin/roles">Roles</ConsoleLink>: who may do what, on which CA.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/ceremonies">Ceremonies</ConsoleLink>: approvals that need more
                            than one administrator.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/spaces">Spaces &amp; Quotas</ConsoleLink>: delegate a part of the
                            instance to its own administrators.
                        </li>
                        <li>
                            <ConsoleLink to="/user/dashboard">Self-service portal</ConsoleLink>: what a person without
                            an administrative role sees. Guide: <DocLink to="/ui/user">User UI</DocLink>.
                        </li>
                        <li>
                            <DocLink to="/architecture/space-model">Space Model</DocLink> and{' '}
                            <DocLink to="/api/groups-permissions">API reference: Groups &amp; Permissions</DocLink>.
                        </li>
                    </NextGroup>

                    <NextGroup title="Look after your CAs">
                        <li>
                            <ConsoleLink to="/admin/authorities/manage">Authorities</ConsoleLink>: each CA&rsquo;s page
                            says when its certificate, key and profiles run out.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/profiles">Profiles</ConsoleLink>: tighten or add request, signing
                            and certificate profiles.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/distribution">CA Distribution</ConsoleLink>: CRL schedules, LDAP
                            publishing and service URLs.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/certificates/expiry">Expiry Calendar</ConsoleLink> and{' '}
                            <ConsoleLink to="/admin/intel/compliance">Compliance</ConsoleLink>: what is running out,
                            and compliance findings.
                        </li>
                        <li>
                            <DocLink to="/architecture/ca-hierarchy">CA Hierarchy</DocLink> and{' '}
                            <ExternalLink href={`${DEPLOY_GUIDE}#renewing-a-ca-certificate`}>
                                Renewing a CA certificate (deploy guide)
                            </ExternalLink>.
                        </li>
                    </NextGroup>

                    <NextGroup title="Keep it running">
                        <li>
                            <ConsoleLink to="/admin/health">System Health</ConsoleLink>,{' '}
                            <ConsoleLink to="/admin/audit">Audit Logs</ConsoleLink> and{' '}
                            <ConsoleLink to="/admin/schedules">Schedules</ConsoleLink>: what the instance is doing.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/notifications">Notifications</ConsoleLink>: email notifications.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/settings">Settings</ConsoleLink> and{' '}
                            <ConsoleLink to="/admin/webtls">Web TLS Certificate</ConsoleLink>: instance configuration
                            and the console&rsquo;s own certificate.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/backup">Backup &amp; Restore</ConsoleLink>: backups on demand and
                            the backup key.
                        </li>
                        <li>
                            In the <ExternalLink href={DEPLOY_GUIDE}>deploy guide (source repository)</ExternalLink>:{' '}
                            <ExternalLink href={`${DEPLOY_GUIDE}#upgrading`}>Upgrading</ExternalLink>,{' '}
                            <ExternalLink href={`${DEPLOY_GUIDE}#backup-and-recovery`}>Backup and recovery</ExternalLink>,{' '}
                            <ExternalLink href={`${DEPLOY_GUIDE}#the-signers-issuance-journal`}>
                                The signer&rsquo;s issuance journal
                            </ExternalLink>,{' '}
                            <ExternalLink href={`${DEPLOY_GUIDE}#firewall-and-ports`}>Firewall and ports</ExternalLink>{' '}
                            and <ExternalLink href={`${DEPLOY_GUIDE}#break-glass`}>Break-glass</ExternalLink>.
                        </li>
                    </NextGroup>

                    <NextGroup title="Use the API">
                        <li>
                            <DocLink to="/api">API reference</DocLink>, starting with{' '}
                            <DocLink to="/api/authentication">Authentication</DocLink> and{' '}
                            <DocLink to="/api/certificates">Certificates</DocLink>.
                        </li>
                        <li>
                            <DocLink to="/api/integration">API reference: Integration</DocLink>, for tools that use an
                            API key.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/settings?tab=Integrations">Integrations tab of Settings</ConsoleLink>:
                            turn on the <Ui>Integration API</Ui> and create its API keys.
                        </li>
                    </NextGroup>

                    <NextGroup title="Learn the console">
                        <li>
                            <ConsoleLink to="/admin/dashboard">Dashboard</ConsoleLink>: <Ui>Crash course</Ui> visits
                            the pages used most, and <Ui>Walkthrough</Ui>, beside a page's heading, points
                            out the parts of that page. Neither changes anything.
                        </li>
                        <li>
                            <DocLink to="/ui/admin">Admin UI guide</DocLink>: a page-by-page tour. Parts of it describe
                            an earlier layout of the navigation.
                        </li>
                        <li>
                            <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink>: how a
                            request becomes a certificate.
                        </li>
                    </NextGroup>
                </div>
            </section>
        </div>
    );
}
