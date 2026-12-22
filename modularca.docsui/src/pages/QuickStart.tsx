import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { UPSTREAM_SOURCE_URL } from '@shared/components/sourceUrls';
import { sourceRef } from '../runningVersion';
import { useRunningVersion } from '../useRunningVersion';
import { Step, StepList, CodeBlock, Notice, Code, Ui, ConsoleLink, ExternalLink, proseLinkClass } from '../components/DocBlocks';

/**
 * The deploy guide in the source repository, at the commit the running build was made from when
 * the shell has read it after the session check, so the guide a reader opens describes the version
 * they run; on the default branch until then.
 */
const deployGuide = (ref: string) => `${UPSTREAM_SOURCE_URL}/blob/${ref}/packaging/README-DEPLOY.md`;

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

const ACMESH_ISSUE_COMMAND = `acme.sh --issue --standalone \\
  --server https://<ca-host>:<https-port>/acme/<ca-label>/directory \\
  --ca-bundle <path-to>/root.pem \\
  -d <host.example.com>`;

const ACMESH_EAB_COMMAND = `acme.sh --register-account \\
  --server https://<ca-host>:<https-port>/acme/<ca-label>/directory \\
  --ca-bundle <path-to>/root.pem \\
  --eab-kid <key-id> \\
  --eab-hmac-key <hmac-key>`;

const ACMESH_INSTALL_COMMAND = `acme.sh --install-cert -d <host.example.com> \\
  --key-file <path-to>/<host.example.com>.key \\
  --fullchain-file <path-to>/<host.example.com>-fullchain.pem`;

const ISSUER_DOWNLOAD_COMMAND = `curl -fsS -H 'Accept: application/x-pem-file' \\
  -o issuer.pem <public-base-url>/ca/<ca-label>

# issued by a root CA: the chain is the root itself
cp issuer.pem ca-chain.pem
# issued by an intermediate CA: add the root from step 6
cat issuer.pem root.pem > ca-chain.pem`;

const OCSP_COMMAND = `# the OCSP address the certificate carries
openssl x509 -in cert.pem -noout -ocsp_uri

openssl ocsp -issuer issuer.pem -cert cert.pem -CAfile ca-chain.pem \\
  -url <public-base-url>/ocsp`;

const CRL_COMMAND = `# the CRL address the certificate carries
openssl x509 -in cert.pem -noout -ext crlDistributionPoints

curl -fsS -H 'Accept: application/x-pem-file' \\
  -o ca.crl.pem <public-base-url>/crl/<ca-label>

# when it was signed, when the next is due, and the revoked serial numbers
openssl crl -in ca.crl.pem -noout -text

# check the certificate against it
openssl verify -crl_check -CAfile ca-chain.pem -CRLfile ca.crl.pem cert.pem`;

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
    const DEPLOY_GUIDE = deployGuide(sourceRef(useRunningVersion()));
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">Quick Start</h1>
            <p className="text-ink-muted mb-4">
                For an administrator whose instance has just finished setup. These nine steps, in order, take a new
                instance to a certificate authority that issues, renews and revokes. Each step says what to do,
                where in the console, and what you see when it worked.
            </p>
            <p className="text-ink-muted mb-4">
                The steps need a system administrator, such as the account setup made. An administrator of one space
                or one CA does not see System Health, Backup &amp; Restore, Users or Settings. Operators have{' '}
                <DocLink to="/quick-start/operator">a Quick Start of their own</DocLink>; what changed in this
                version is in <DocLink to="/whats-new">What&apos;s New in 0.5.0</DocLink>.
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
                        factor. Setting up that first factor ends every session of your account, in any browser, and
                        the sign-in page says so.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the sign-in ends on the{' '}
                        <ConsoleLink to="/admin/dashboard">Dashboard</ConsoleLink>. Add a further factor later on the{' '}
                        <Ui>Security</Ui> tab of <ConsoleLink to="/admin/account">My Account</ConsoleLink>.
                    </p>
                </Step>

                <Step number={2} title="Check that the instance is healthy" id="health">
                    <p>
                        Open <ConsoleLink to="/admin/health">System Health</ConsoleLink>. A headline at the top gives the
                        server&rsquo;s status, or how many things need attention, and <Ui>Needs attention</Ui> lists
                        each, with a link to where it is fixed. The cards with nothing to report fold into one{' '}
                        <Ui>Healthy</Ui> line; select it to open them.
                    </p>
                    <p>
                        The <Ui>Health Checks</Ui> card has a row for each part: <Ui>Database</Ui>,{' '}
                        <Ui>Audit Database</Ui>, <Ui>Keystore</Ui>, <Ui>Signer</Ui>, <Ui>Signer Journal</Ui>,{' '}
                        <Ui>TLS Certificate</Ui> and <Ui>Disk Space</Ui>.
                    </p>
                    <p>
                        <Ui>It is healthy when</Ui> Needs attention lists nothing but the backup (below), and the signer
                        line reads &ldquo;unlocked&rdquo; with a count of keys. A signer that reads &ldquo;locked&rdquo;
                        cannot issue anything.
                    </p>
                    <p>
                        Until the first backup exists (step 8), <Ui>Backups</Ui> reads <Ui>None</Ui>, in red, with
                        &ldquo;No backup has been made.&rdquo;, and Needs attention lists it.
                    </p>
                </Step>

                <Step number={3} title="Find your CAs" id="authorities">
                    <p>
                        Open <ConsoleLink to="/admin/authorities/manage">Authorities</ConsoleLink>. The <Ui>Certificate Authorities</Ui> table lists the CAs that
                        setup made: the root CA, with <Ui>Type</Ui> &ldquo;Root&rdquo;, and under it the Issuing CA, with{' '}
                        <Ui>Type</Ui> &ldquo;Intermediate&rdquo;, both with <Ui>Status</Ui> &ldquo;Enabled&rdquo;. Select a row
                        to see its <Ui>Label</Ui>: the short name that appears in the CA&rsquo;s ACME, CRL and CA
                        certificate addresses.
                    </p>
                    <p>
                        The Issuing CA is the default CA. It signed the console&rsquo;s own certificate, and it issues
                        what you request in the console and what clients ask for over ACME, EST and the other protocols.
                        The root signs CAs and keeps its OCSP responder; its own enrollment protocols start off. Clients
                        install and trust the root only. If setup was told not to make an Issuing CA, the table lists the
                        root alone, and the root does all of this itself.
                    </p>
                    <p>
                        Add another intermediate CA when you want one for a separate purpose, site or team:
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
                        An <Ui>(i)</Ui> beside each field of the panel opens what the field is for, underneath it:{' '}
                        <Ui>Space</Ui>, root or intermediate, <Ui>Common Name</Ui>, <Ui>Key Algorithm</Ui>,{' '}
                        <Ui>Key Size</Ui>, <Ui>Validity</Ui>, <Ui>Label</Ui>, <Ui>Parent CA</Ui> and key ceremonies.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the panel says &ldquo;Intermediate CA created successfully&rdquo; and
                        the table has a new row of type &ldquo;Intermediate&rdquo;. If the button reads{' '}
                        <Ui>Start Intermediate CA Ceremony</Ui> instead, the space requires a key ceremony, and
                        another administrator has to approve it first (step 9). Client-certificate sign-in for a group
                        needs an intermediate CA, such as the Issuing CA: the instance refuses a root CA for that.
                    </p>
                    <p>
                        More: <DocLink to="/architecture/ca-hierarchy">CA Hierarchy</DocLink>.
                    </p>
                </Step>

                <Step number={4} title="Know the three kinds of profile" id="profiles">
                    <p>
                        Every certificate is issued under three profiles. Open{' '}
                        <ConsoleLink to="/admin/profiles">Profiles</ConsoleLink>
                        and look at the Certificate, Signing and Request tabs under X.509. A new instance has enough
                        of each to issue with; you do not need to create any yet.
                    </p>
                    <dl className="space-y-3">
                        <div>
                            <dt><Ui>Request</Ui></dt>
                            <dd>
                                The rules for the names in a request, and whether it needs approval. Out of the box:
                                &ldquo;Web TLS&rdquo;, for websites and services over ACME or by hand, needs no approval
                                either way. &ldquo;Enterprise Server (EST)&rdquo;, &ldquo;MDM Device (SCEP)&rdquo; and
                                &ldquo;Enterprise User (CMP)&rdquo; need none over their protocols, whose own check stands
                                in for an approver, but a request made by hand under them, in the console or through the
                                API, waits for an approver other than the requester. &ldquo;Code Signing&rdquo; always
                                waits for one.
                            </dd>
                        </div>
                        <div>
                            <dt><Ui>Signing</Ui></dt>
                            <dd>
                                The CA that signs, and the key algorithms and extended key usages it allows. Each CA
                                gets one when it is created, the root included.
                            </dd>
                        </div>
                        <div>
                            <dt><Ui>Certificate</Ui></dt>
                            <dd>
                                What the certificate is for and how long it may last. Out of the box: &ldquo;TLS
                                Server&rdquo; (up to 397 days), &ldquo;TLS Server and Client&rdquo; (up to 397 days, for
                                EST devices), &ldquo;Device Client&rdquo; (2 years), &ldquo;User Authentication and
                                Email&rdquo; (1 year), &ldquo;Code Signing&rdquo; (1 year) and a general &ldquo;Main
                                Certificate Profile&rdquo;, beside the profiles the CAs use for their own certificates.
                                Each of these gives a certificate 365 days when the request names no validity.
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
                            Under <Ui>Step 1: CA and Profiles</Ui>, check the <Ui>Certificate Authority</Ui>: the form
                            starts on the default CA, marked &ldquo;(default)&rdquo;. Then choose the{' '}
                            <Ui>Request Profile</Ui> &ldquo;Web TLS&rdquo; and the{' '}
                            <Ui>Certificate Profile</Ui> &ldquo;TLS Server&rdquo;. The <Ui>Signing Profile</Ui> follows
                            the CA. The line under each field says what it is for.
                        </li>
                        <li>
                            Under <Ui>Step 2: Key</Ui>, keep <Ui>Paste CSR</Ui> and paste the contents of the{' '}
                            <Code>.csr</Code> file.
                        </li>
                        <li>
                            Check the names under <Ui>Step 3: Certificate Fields</Ui>, wait for &ldquo;All checks
                            passed&rdquo;, and select <Ui>Issue Certificate</Ui>. Web TLS needs no approval, so the
                            certificate is issued in this one step; the line beside the button says so.
                        </li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the form says the certificate has been issued. <Ui>View Certificate</Ui>{' '}
                        opens its page; download it there with <Ui>PEM</Ui>, <Ui>DER</Ui> or <Ui>Full Chain</Ui>.
                    </p>
                    <Notice>
                        Under a request profile that needs approval by hand, such as Code Signing or Enterprise
                        Server (EST), the button reads{' '}
                        <Ui>Request Certificate</Ui> and the request waits under{' '}
                        <ConsoleLink to="/admin/certificates/requests">Certificate Requests</ConsoleLink> for an
                        approver other than you; once it is approved, <Ui>Issue</Ui> signs it. You can approve your own
                        request only as a member of System Super Admin while <Ui>Allow System Super
                        Self-Approval</Ui> is on, which setup turns on when told that one person administers the
                        instance (step 9).
                    </Notice>
                    <Notice tone="warn">
                        If setup put the instance in <Ui>PQC Only</Ui>, the RSA key above is refused: the form says
                        only ML-DSA, SLH-DSA, Composite ML-DSA and ML-KEM keys are accepted. Make the CSR with a
                        post-quantum key that the certificate profile lists, or choose <Ui>Generate Key Pair</Ui> and
                        let the server make one. Step 6 does not work either: certbot, acme.sh, Caddy and Traefik make
                        RSA or ECDSA keys, and the ACME page says that they are refused.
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
                            <ConsoleLink to="/admin/authorities/protocols">Protocol Config</ConsoleLink> and find the CA
                            in the table (the Issuing CA on a new install; the root&rsquo;s ACME starts off). Its{' '}
                            <Ui>ACME</Ui> cell should read &ldquo;On&rdquo;. If it does not, select the cell, turn on{' '}
                            <Ui>Enabled</Ui> and select <Ui>Update</Ui>.
                            The instance-wide switch is the <Code>ACME.Enabled</Code> flag on the <Ui>Features</Ui> tab
                            of <ConsoleLink to="/admin/settings?tab=Features">Settings</ConsoleLink>.
                        </li>
                        <li>
                            <Ui>You have the directory URL.</Ui> Open <ConsoleLink to="/admin/acme">ACME</ConsoleLink>.{' '}
                            <Ui>Client address</Ui> lists the <Ui>Directory URL</Ui> of each CA that serves ACME; copy the
                            one of your CA, or choose the CA under <Ui>certbot example for</Ui> and copy the certbot
                            command. Check that it reads <Ui>Answering</Ui>. Its shape is <Code>{'https://<ca-host>:<https-port>/acme/<ca-label>/directory'}</Code>.
                            People with no administrative role find the same URL on the self-service{' '}
                            <ConsoleLink to="/user/acme">ACME</ConsoleLink> page, under <Ui>CA Information</Ui>; the
                            public pages no longer show it.
                        </li>
                        <li>
                            <Ui>The client trusts this instance.</Ui> On a default install the console&rsquo;s own
                            certificate chains to your root CA, and the server sends the Issuing CA&rsquo;s certificate
                            with it, so give the client the root certificate alone:
                        </li>
                    </ol>
                    <CodeBlock label="Command that downloads the root CA certificate as PEM">{ROOT_DOWNLOAD_COMMAND}</CodeBlock>
                    <Notice tone="warn">
                        The CA checks each name by fetching a file from that host on port 80, and by default refuses
                        private and loopback addresses. For internal hosts, turn on{' '}
                        <Ui>Allow Private Address Validation (HTTP-01)</Ui> in the ACME settings of Protocol Config.
                    </Notice>
                    <p>
                        With <Ui>Require External Account Binding</Ui> on in the ACME settings of Protocol Config, or{' '}
                        <Ui>External Account Required</Ui> on for the whole instance on the <Ui>Settings</Ui> tab of the
                        ACME page, a client must register with an EAB key or it is refused. Create one for that CA on the{' '}
                        <Ui>Account keys (EAB)</Ui> tab of the <ConsoleLink to="/admin/acme">ACME</ConsoleLink> page and
                        hand its key ID and HMAC key to whoever runs the client; the self-service ACME page tells them
                        the CA requires it, and so does the CA&rsquo;s directory.
                    </p>
                    <p>Then, on the host that needs the certificate, with port 80 free and reachable from the CA:</p>
                    <CodeBlock label="Command that requests a certificate with certbot">{CERTBOT_COMMAND}</CodeBlock>
                    <p>
                        <Ui>It worked when</Ui> certbot reports success and writes the certificate under{' '}
                        <Code>{'/etc/letsencrypt/live/<host.example.com>/'}</Code>, and the certificate appears in{' '}
                        <ConsoleLink to="/admin/certificates">Leaf Certificates</ConsoleLink>. The ACME tab of{' '}
                        <ConsoleLink to="/admin/audit?tab=ACME">Audit Logs</ConsoleLink> records each request, and the
                        account appears on the <Ui>Accounts</Ui> tab of the ACME page.
                    </p>
                    <p>
                        Renewal is then the client&rsquo;s own: certbot renews with <Code>certbot renew</Code> on its
                        usual schedule, against the same directory. The project&rsquo;s CI tests first issuance over
                        http-01 with certbot, acme.sh, Caddy and Traefik.
                    </p>
                    <p>
                        <Ui>The same with acme.sh.</Ui> <Code>--server</Code> takes the directory URL, and{' '}
                        <Code>--ca-bundle</Code> the root certificate you downloaded above, so that acme.sh trusts
                        this instance. Standalone mode answers the http-01 check itself on port 80:
                    </p>
                    <CodeBlock label="Command that requests a certificate with acme.sh">{ACMESH_ISSUE_COMMAND}</CodeBlock>
                    <p>
                        Where the CA requires external account binding, register the account first, with the key ID
                        and the HMAC key of an EAB key from the <ConsoleLink to="/admin/acme">ACME</ConsoleLink> page.
                        The console shows the HMAC key once, when the key is created, and an EAB key registers one
                        account, at the CA it was created for. Then run the issue command above.
                    </p>
                    <CodeBlock label="Command that registers an acme.sh account with an external account binding">{ACMESH_EAB_COMMAND}</CodeBlock>
                    <p>
                        <Ui>It worked when</Ui> acme.sh prints the paths of the certificate, the key and the full
                        chain it saved, and the certificate appears in{' '}
                        <ConsoleLink to="/admin/certificates">Leaf Certificates</ConsoleLink>. Copy them to where
                        your server reads them with acme.sh&rsquo;s own install command, not by hand, so that a
                        renewal puts the new files in the same place:
                    </p>
                    <CodeBlock label="Command that copies the issued certificate and key to where a server reads them">{ACMESH_INSTALL_COMMAND}</CodeBlock>
                </Step>

                <Step number={7} title="Revoke a certificate, and see where its status is published" id="revoke">
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>
                            Open <ConsoleLink to="/admin/certificates">Leaf Certificates</ConsoleLink> and open the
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
                        Open <ConsoleLink to="/admin/distribution">CA Distribution</ConsoleLink>: on the <Ui>CRL</Ui>{' '}
                        tab, the <Ui>CRLs</Ui> table has a <Ui>Download</Ui> column with <Ui>Full</Ui> and, once one is
                        published, <Ui>Delta</Ui> for each CA. The{' '}
                        <ConsoleLink to="/admin/distribution?tab=serviceurls">Service URLs</ConsoleLink> tab, shown to a
                        system administrator, gives each CA&rsquo;s <Ui>Public Base URL</Ui>.
                    </p>
                    <Notice>
                        By default these addresses use plain HTTP, on the instance&rsquo;s HTTP port (8080 unless you
                        changed it). Every system that checks your certificates must be able to reach that port, or
                        revocation checking fails.
                    </Notice>
                    <p>
                        <Ui>Check a certificate&rsquo;s status with OpenSSL.</Ui> This is what a relying system
                        does, so it also proves that the addresses can be reached. The CRL and CA certificate
                        addresses name the CA by its label; the OCSP address is the same for every CA, and the
                        responder finds the CA from the request. You need the certificate as <Code>cert.pem</Code>,
                        the certificate of the CA that issued it, and a file with that CA and the root above it:
                    </p>
                    <CodeBlock label="Commands that download the issuing CA certificate and build the chain file">{ISSUER_DOWNLOAD_COMMAND}</CodeBlock>
                    <p>Ask the OCSP responder about the one certificate:</p>
                    <CodeBlock label="Commands that check a certificate's status over OCSP with OpenSSL">{OCSP_COMMAND}</CodeBlock>
                    <p>
                        OpenSSL prints <Code>Response verify OK</Code> when the answer is signed by a responder
                        the chain file vouches for, then <Code>cert.pem: good</Code>, or{' '}
                        <Code>cert.pem: revoked</Code> with the revocation time and reason.
                    </p>
                    <p>
                        The answer is signed by the CA&rsquo;s OCSP responder certificate, which that CA issued
                        itself, and it carries that certificate and the CA&rsquo;s own. (Where the security
                        policy allows it and a CA has no responder certificate, the CA signs the answer
                        itself.) That is why the chain
                        file needs only the CA and, for an intermediate, the root above it. OpenSSL adds a
                        nonce to its request and the responder sends the same nonce back, so the command needs
                        no <Code>-no_nonce</Code>.
                    </p>
                    <p>Or fetch the CRL and check the certificate against it:</p>
                    <CodeBlock label="Commands that download a CA's CRL and check a certificate against it with OpenSSL">{CRL_COMMAND}</CodeBlock>
                    <p>
                        <Code>openssl verify</Code> ends with <Code>cert.pem: OK</Code> for a certificate that is
                        not on the list, and reports &ldquo;certificate revoked&rdquo; for one that is. Without
                        the <Code>Accept</Code> header the CRL address answers in DER, the form relying systems
                        fetch; read that file with <Code>openssl crl -inform DER</Code>.
                    </p>
                    <p>
                        To find a certificate from OpenSSL&rsquo;s output in the console, use its serial
                        number. <Code>openssl x509 -in cert.pem -noout -serial</Code> prints it as the console
                        shows it: upper-case hex in whole octets, such as <Code>02C06F</Code>. A search or an
                        address in the console takes the serial with or without its leading zero, in either
                        case, with or without colons.
                    </p>
                </Step>

                <Step number={8} title="Take a backup, and move its key off the host" id="backup">
                    <p>
                        Open <ConsoleLink to="/admin/backup">Backup &amp; Restore</ConsoleLink> and select{' '}
                        <Ui>Create Backup Now</Ui>.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the page says &ldquo;Backup created:&rdquo; with the file name, and the
                        file is listed under <Ui>Backup History</Ui>. By default the instance also takes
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
                            In the <Ui>New user</Ui> form, fill in <Ui>Username</Ui>, <Ui>Email</Ui>,{' '}
                            <Ui>First name</Ui> and <Ui>Last name</Ui>. Under <Ui>Password</Ui>, keep{' '}
                            <Ui>Generate a temporary password, shown once</Ui>, or choose <Ui>Set a password</Ui>.
                        </li>
                        <li>
                            Under <Ui>Groups</Ui>, search for and pick <Ui>System Super Admin</Ui>, the group your own
                            account is in, and select <Ui>Create user</Ui>. An administrator who is not a system
                            super-administrator cannot pick a privileged group here: they create the account first,
                            then add it to the group, which opens a ceremony.
                        </li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the account is listed on the <Ui>People</Ui> tab. Hand the temporary
                        password to the new administrator yourself: it is shown once, and they change it at their first
                        sign-in, then set up their own second factor, as you did in step 1.
                    </p>
                    <p>
                        With two administrators, each can check the other. If setup was told that one person
                        administers the instance, the Dashboard now shows an amber notice that the instance is still
                        set up for one, naming what is off, with a link to where each is changed:
                    </p>
                    <ul className="list-disc pl-5 space-y-1">
                        <li>
                            Key ceremonies make other administrators approve before a CA is created, renewed, re-keyed or
                            revoked; whoever starts one can never approve it. Each scope has its own switch. The root and
                            the Issuing CA that setup made are in the organization&rsquo;s first space, so first open{' '}
                            <ConsoleLink to="/admin/spaces">Spaces Policy</ConsoleLink>, open that space&rsquo;s page and
                            turn on <Ui>Require key ceremonies for this space&rsquo;s CAs</Ui>. Then, in the{' '}
                            <Ui>Instance</Ui> card, turn on <Ui>Require key ceremonies for instance CAs</Ui> for the CAs
                            that belong to no space, such as the system signing CA. Save each. A space created later has
                            its own switch on its page.
                        </li>
                        <li>
                            On the <ConsoleLink to="/admin/settings?tab=Security">Security tab of Settings</ConsoleLink>,
                            in <Ui>Self-approval</Ui>, turn off <Ui>Allow System Super Self-Approval</Ui>. A
                            certificate request then needs the approval of someone other than its requester.
                        </li>
                    </ul>
                    <p>
                        Waiting ceremonies are approved and executed on{' '}
                        <ConsoleLink to="/admin/ceremonies">Ceremonies</ConsoleLink>; waiting requests on{' '}
                        <ConsoleLink to="/admin/certificates/requests">Certificate Requests</ConsoleLink>.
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
                            <ConsoleLink to="/admin/acme">ACME</ConsoleLink>: directory URLs, ACME accounts and
                            external account binding (EAB) keys.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/enrollment">Enrollment Credentials</ConsoleLink>: public enrollment
                            page links, SCEP challenge passwords and CMP shared secrets.
                        </li>
                        <li>
                            <ConsoleLink to="/admin/authorities/windows">Windows Autoenrollment</ConsoleLink>, with its
                            Templates tab: certificates for domain-joined Windows machines.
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
                            <ConsoleLink to="/admin/spaces">Spaces Policy</ConsoleLink>: delegate a part of the
                            instance to its own administrators.
                        </li>
                        <li>
                            <ConsoleLink to="/user/dashboard">Self-service portal</ConsoleLink>: what a person without
                            an administrative role sees. Guide: <DocLink to="/ui/user">Self-Service</DocLink>.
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
                            out the parts of that page. <Ui>Elaborate</Ui>, on a stop that has it, goes through
                            the parts of that section one at a time. None of them changes anything.
                        </li>
                        <li>
                            The console works on a phone: below a width of 768 pixels each row of a table becomes a
                            card, with the remaining columns behind <Ui>All fields</Ui>.
                        </li>
                        <li>
                            This documentation needs sign-in and shows each account the pages for its role:
                            administrator, operator, auditor or requester. The book icon beside ModularCA at the top of the
                            sidebar (in the menu on a phone) opens it.
                        </li>
                        <li>
                            The public pages, at <Code>/public</Code>, need no sign-in: a page headed with your
                            organization&rsquo;s name that lists the published CAs, <Ui>CA Certificates</Ui> with each
                            SHA-256 fingerprint, and <Ui>CRL Downloads</Ui>. Give relying parties that address. Guide:{' '}
                            <DocLink to="/ui/public">Public Pages</DocLink>.
                        </li>
                        <li>
                            <DocLink to="/ui/admin">Management Console guide</DocLink>: a page-by-page tour.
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
