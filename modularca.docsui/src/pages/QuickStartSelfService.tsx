import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Step, StepList, CodeBlock, Notice, Code, Ui, ConsoleLink, proseLinkClass } from '../components/DocBlocks';

const CSR_COMMAND = `openssl req -new -newkey rsa:2048 -nodes \\
  -keyout <host.example.com>.key -out <host.example.com>.csr \\
  -subj "/CN=<host.example.com>" \\
  -addext "subjectAltName=DNS:<host.example.com>"`;

const FINGERPRINT_COMMAND = 'openssl x509 -noout -fingerprint -sha256 -in file.pem';

const ACMESH_COMMAND = `acme.sh --issue --standalone \\
  --server <directory-url> \\
  --ca-bundle <path-to>/root.pem \\
  -d <host.example.com>`;

const ACMESH_EAB_COMMAND = `acme.sh --register-account \\
  --server <directory-url> \\
  --ca-bundle <path-to>/root.pem \\
  --eab-kid <key-id> \\
  --eab-hmac-key <hmac-key>`;

const STATUS_COMMAND = `openssl ocsp -issuer issuer.pem -cert cert.pem -CAfile chain.pem \\
  -url "$(openssl x509 -in cert.pem -noout -ocsp_uri)"`;

function DocLink({ to, children }: { to: string; children: ReactNode }) {
    return <Link to={to} className={proseLinkClass}>{children}</Link>;
}

/**
 * The Quick Start for a person with no administrative role, who uses the self-service side of the
 * console (`/user`). Every label is written as the console shows it; the page sources are under
 * `modularca.adminui/src/pages/self/` and the shared request form.
 */
export default function QuickStartSelfService() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">Quick Start: self-service</h1>
            <p className="text-ink-muted mb-4">
                For a person who requests and uses certificates and has no administrative role. These seven steps,
                in order, take you from your first sign-in to a certificate you have installed, and on to renewing
                and revoking it. Each step says what to do, where in the console, and what you see when it worked.
            </p>
            <div className="mb-10">
                <Notice>
                    The console asks for your second factor again before two actions on this page: revoking a
                    certificate, and downloading a private key the CA generated for you.
                </Notice>
            </div>
            <p className="text-ink-muted mb-10">
                The console works on a phone as well: below a width of 768 pixels each row of a table becomes a
                card, and <Ui>All fields</Ui> on the card shows the columns that did not fit.
            </p>

            <StepList>
                <Step number={1} title="Sign in, and set up a second factor if you are asked to" id="sign-in">
                    <p>
                        Sign in with the account your administrator gave you. If the account still needs a second
                        factor, the console sends you to the{' '}
                        <ConsoleLink to="/mfa-setup">second-factor setup page</ConsoleLink>, titled{' '}
                        <Ui>Multi-Factor Authentication Setup Required</Ui>, before anything else.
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
                        <ConsoleLink to="/user/dashboard">Dashboard</ConsoleLink>, which greets you with{' '}
                        <Ui>Welcome</Ui> and shows the cards <Ui>Active Certificates</Ui>, <Ui>Expiring</Ui> and{' '}
                        <Ui>Revoked</Ui>.
                    </p>
                    <p>
                        <Ui>How long you stay signed in.</Ui> After a time with no activity in any console tab (30
                        minutes unless your administrator set another), the console signs you out. A minute before,
                        a dialog titled <Ui>Idle sign-out</Ui> counts down: select <Ui>Stay signed in</Ui> to keep
                        working. <Ui>Logout</Ui>, at the foot of the sidebar, ends every session of your account, on
                        this device and every other.
                    </p>
                </Step>

                <Step number={2} title="Request a certificate" id="request">
                    <p>
                        Open <ConsoleLink to="/user/request">Request Certificate</ConsoleLink>. The form has three
                        parts.
                    </p>
                    <ol className="list-decimal pl-5 space-y-2">
                        <li>
                            <Ui>Step 1: CA and Profiles</Ui>. Choose the <Ui>Certificate Authority</Ui>, then a{' '}
                            <Ui>Request Profile</Ui>, a <Ui>Certificate Profile</Ui> and a <Ui>Signing Profile</Ui>.
                            When there is only one CA you can request from, it is already filled in. With several, the
                            form starts on the default CA, marked &ldquo;(default)&rdquo;, when you can request from it;
                            otherwise it starts empty. The card{' '}
                            <Ui>What These Profiles Allow</Ui> shows the rules your request is held to. A{' '}
                            <Ui>Requires Approval</Ui> badge means the request must also be formally approved before
                            it can be issued. If the form says &ldquo;No CA has a signing profile you can request
                            against.&rdquo;, ask an administrator to add you to a group on the CA you need.
                        </li>
                        <li>
                            <Ui>Step 2: Key</Ui>. Choose one of <Ui>Paste CSR</Ui>, <Ui>Upload CSR File</Ui> or{' '}
                            <Ui>Generate Key Pair</Ui> (both ways are described below).
                        </li>
                        <li>
                            <Ui>Step 3: Certificate Fields</Ui>. Check the <Ui>Subject DN</Ui> and the{' '}
                            <Ui>Subject Alternative Names</Ui>. With a CSR they are filled in from it; add a name with{' '}
                            <Ui>+ Add SAN</Ui>. The card reads <Ui>All checks passed</Ui> when the fields fit the
                            profiles.
                        </li>
                    </ol>
                    <p>
                        The line under each field says what the field is for.
                    </p>
                    <p>
                        <Ui>Post-quantum only.</Ui> Where the CA is in PQC Only mode, a notice under the profiles
                        says that only ML-DSA, SLH-DSA, Composite ML-DSA and ML-KEM keys are accepted and that
                        classical keys are not offered. The RSA command below then makes a CSR the CA refuses: make
                        your key with one of those algorithms, or use <Ui>Generate Key Pair</Ui>.
                    </p>
                    <p>
                        <Ui>With a CSR.</Ui> Make the key and the certificate signing request on the machine that
                        will use the certificate, so the private key never leaves it:
                    </p>
                    <CodeBlock label="Command that makes a private key and a certificate signing request">{CSR_COMMAND}</CodeBlock>
                    <p>
                        Paste the contents of the <Code>.csr</Code> file under <Ui>Paste CSR</Ui>, or choose the file
                        under <Ui>Upload CSR File</Ui>, then select <Ui>Request Certificate</Ui>.
                    </p>
                    <p>
                        <Ui>With Generate Key Pair.</Ui> Choose a <Ui>Key Algorithm</Ui> and a <Ui>Key Size</Ui> or{' '}
                        <Ui>Curve</Ui> from the ones your profiles accept, fill in the certificate fields, and select{' '}
                        <Ui>Generate Key &amp; Request Certificate</Ui>. The CA generates the private key and holds
                        it only until the certificate is issued and you download it (step 3).
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the form is replaced by a confirmation: &ldquo;Your certificate request
                        has been submitted and is being processed&rdquo;, or, for a request that needs approval,
                        &ldquo;Your certificate request has been submitted and will be reviewed by an
                        administrator&rdquo;. Select <Ui>View My Requests</Ui> to follow it.
                    </p>
                    <p>
                        <Ui>Or let a server ask for itself.</Ui> Where a CA offers you ACME,{' '}
                        <ConsoleLink to="/user/acme">ACME</ConsoleLink>, under <Ui>CA Information</Ui>, shows its{' '}
                        <Ui>Directory URL</Ui>, the endpoints behind it, and example commands for certbot, acme.sh
                        and win-acme. If the page says the CA requires external account binding, ask your
                        administrator for an EAB key ID and HMAC key first.
                    </p>
                    <p>
                        With acme.sh, on the host that needs the certificate, with port 80 free and reachable from
                        the CA: put the <Ui>Directory URL</Ui> after <Code>--server</Code>, and give{' '}
                        <Code>--ca-bundle</Code> the root CA certificate from step 5, so that acme.sh trusts this
                        instance.
                    </p>
                    <CodeBlock label="Command that requests a certificate with acme.sh">{ACMESH_COMMAND}</CodeBlock>
                    <p>
                        Where the CA requires external account binding, register once with the key ID and HMAC key
                        you were given, then run the command above:
                    </p>
                    <CodeBlock label="Command that registers an acme.sh account with an external account binding">{ACMESH_EAB_COMMAND}</CodeBlock>
                </Step>

                <Step number={3} title="Follow the request" id="status">
                    <p>
                        Open <ConsoleLink to="/user/requests">My Requests</ConsoleLink>. The <Ui>Requests</Ui> table has one row for each request, with its{' '}
                        <Ui>Status</Ui>, <Ui>Subject</Ui>, <Ui>Issued Serial</Ui> and the date it was{' '}
                        <Ui>Submitted</Ui>. The{' '}
                        <ConsoleLink to="/user/dashboard">Dashboard</ConsoleLink> lists the latest five under{' '}
                        <Ui>Recent Requests</Ui>.
                    </p>
                    <p>
                        You request; you do not issue. Every request waits until an operator of the CA issues it; a
                        request whose profile requires approval, or that EST, SCEP or CMP uses, is approved first by
                        someone other than you. On the Management Console an operator issues in one step under a
                        request profile that needs no approval. There is
                        nothing for you to do meanwhile. A row that was turned down opens to &ldquo;This
                        request was rejected by an administrator&rdquo;.
                    </p>
                    <p>
                        <Ui>It is issued when</Ui> the row shows a serial number under <Ui>Issued Serial</Ui>. Select
                        the row and follow <Ui>View in My Certificates</Ui>.
                    </p>
                    <p>
                        If you chose <Ui>Generate Key Pair</Ui>, the <Ui>Private Key</Ui> column reads{' '}
                        <Ui>Held by the CA</Ui> until the certificate is issued, then <Ui>Ready to download</Ui>.
                        Select the row, enter a <Ui>PKCS#12 password</Ui> of at least 8 characters twice, and select{' '}
                        <Ui>Download certificate and key (.pfx)</Ui>. The console asks for your second factor first.
                    </p>
                    <Notice tone="warn">
                        The private key can be downloaded once. The CA deletes its copy the moment the file is
                        delivered, and the column then reads <Ui>Delivered</Ui>. Keep the <Code>.pfx</Code> file and
                        its password.
                    </Notice>
                </Step>

                <Step number={4} title="Download the certificate" id="download">
                    <p>
                        Open <ConsoleLink to="/user/certificates">My Certificates</ConsoleLink>. The{' '}
                        <Ui>Certificates</Ui> table lists yours with <Ui>Status</Ui>, <Ui>Subject</Ui>,{' '}
                        <Ui>Algorithm</Ui> and <Ui>Expires</Ui>. Select a row to see its details and the download
                        buttons:
                    </p>
                    <ul className="list-disc pl-5 space-y-1">
                        <li><Ui>PEM</Ui>: the certificate as text, saved as a <Code>.pem</Code> file.</li>
                        <li><Ui>DER</Ui>: the same certificate in binary, saved as a <Code>.cer</Code> file.</li>
                        <li>
                            <Ui>Full Chain</Ui>: the certificate together with the CA certificates above it, saved as
                            a <Code>-fullchain.pem</Code> file. Most servers want this one.
                        </li>
                    </ul>
                    <p>
                        <Ui>It worked when</Ui> the row&rsquo;s status reads <Ui>Active</Ui> and the file is in your
                        downloads. If you made a CSR, the private key that goes with the certificate is the{' '}
                        <Code>.key</Code> file from step 2, still on the machine where you made it.
                    </p>
                </Step>

                <Step number={5} title="Install the root CA, after comparing its fingerprint" id="trust">
                    <p>
                        A machine trusts your certificate only if it trusts the root CA its chain leads to. Install
                        and trust the root; an intermediate CA, such as the one that issued your certificate, is
                        for building the chain and does not need to be installed on clients. A server that uses
                        your certificate must send the intermediate with it. Open{' '}
                        <ConsoleLink to="/user/authorities">Trusted CAs</ConsoleLink>. The table lists each CA
                        certificate with its <Ui>Type</Ui> (&ldquo;Root&rdquo; or &ldquo;Intermediate&rdquo;, or &ldquo;Link&rdquo; for a re-keyed root&apos;s link certificate),{' '}
                        <Ui>Common Name</Ui>, <Ui>SHA-256 Fingerprint</Ui> and <Ui>Expires</Ui>.
                    </p>
                    <p>
                        Select the root CA&rsquo;s row and download it with <Ui>PEM</Ui> or <Ui>DER</Ui>;{' '}
                        <Ui>Trust Chain</Ui> saves the CA together with the ones above it. Before you install the
                        file, compare its fingerprint with the value your administrator published through another
                        channel. The row shows the <Ui>SHA-256 fingerprint</Ui> with a <Ui>Copy</Ui> button, and this
                        command prints the fingerprint of the file you downloaded:
                    </p>
                    <CodeBlock label="Command that prints the SHA-256 fingerprint of a downloaded certificate">{FINGERPRINT_COMMAND}</CodeBlock>
                    <p>
                        <Ui>It is safe to install when</Ui> the three values agree: the one on the page, the one the
                        command prints, and the one your administrator published. Then add the file to the trust
                        store of the machine or application that has to trust your certificate.
                    </p>
                </Step>

                <Step number={6} title="Renew, and revoke" id="renew-revoke">
                    <p>
                        Both are on <ConsoleLink to="/user/certificates">My Certificates</ConsoleLink>, in the
                        details of a certificate&rsquo;s row. The{' '}
                        <ConsoleLink to="/user/dashboard">Dashboard</ConsoleLink> lists the certificates that are
                        about to run out under <Ui>Expiring Soon</Ui>.
                    </p>
                    <p>
                        <Ui>Renew.</Ui> Select <Ui>Renew</Ui>, then <Ui>Submit Renewal</Ui>. This submits a new
                        request with the same subject, names and profile as the certificate; you are not asked for
                        anything else, and the existing certificate is left unchanged.{' '}
                        <Ui>It worked when</Ui> the console says &ldquo;Renewal request submitted&rdquo; and takes
                        you to your requests. The new request waits for an operator to issue it, as in step 3.
                    </p>
                    <p>
                        <Ui>Revoke.</Ui> Revoke a certificate when its private key may have been exposed or it is no
                        longer needed. Select <Ui>Revoke</Ui>, choose a <Ui>Reason</Ui> (such as{' '}
                        <Ui>Key compromise</Ui> or <Ui>Superseded (replaced)</Ui>), and confirm with <Ui>Revoke</Ui>.
                        The console asks for your second factor. <Ui>It worked when</Ui> the console says
                        &ldquo;Certificate revoked&rdquo; and the row&rsquo;s status reads <Ui>Revoked</Ui>.
                    </p>
                    <Notice tone="warn">
                        Revocation is permanent and cannot be undone. The CA publishes a new certificate revocation
                        list at once; systems that cached the earlier list, or an earlier OCSP answer, stop trusting
                        the certificate when their copy is refreshed.
                    </Notice>
                    <p>
                        <Ui>Check what other systems are told.</Ui> With OpenSSL you can ask the CA&rsquo;s OCSP
                        responder about a certificate, at the address the certificate itself carries. Save the
                        certificate&rsquo;s <Ui>PEM</Ui> download as <Code>cert.pem</Code>. From{' '}
                        <ConsoleLink to="/user/authorities">Trusted CAs</ConsoleLink>, save the <Ui>PEM</Ui>{' '}
                        download of the CA that issued it as <Code>issuer.pem</Code> and its <Ui>Trust Chain</Ui>{' '}
                        download as <Code>chain.pem</Code>. Then:
                    </p>
                    <CodeBlock label="Command that asks the CA's OCSP responder for the status of a certificate">{STATUS_COMMAND}</CodeBlock>
                    <p>
                        OpenSSL prints <Code>Response verify OK</Code> when the answer is signed by a responder
                        the chain file vouches for, then <Code>cert.pem: good</Code>, or{' '}
                        <Code>cert.pem: revoked</Code> with the time and the reason. <Code>openssl x509 -in cert.pem -noout -serial</Code> prints
                        the certificate&rsquo;s serial number as the console shows it, in whole octets of
                        upper-case hex, such as <Code>02C06F</Code>. The machine you run it on must be able to reach the address; if the
                        command reports that it cannot, ask your administrator where the CA publishes its status.
                    </p>
                </Step>

                <Step number={7} title="Let the console show you around" id="tours">
                    <p>
                        On the <ConsoleLink to="/user/dashboard">Dashboard</ConsoleLink>, <Ui>Crash course</Ui> visits
                        the pages used most: the dashboard, <Ui>Request Certificate</Ui>, <Ui>My Certificates</Ui> and{' '}
                        <Ui>Trusted CAs</Ui>. The first time you sign in, the dashboard offers it in a card titled{' '}
                        <Ui>New to ModularCA?</Ui>; after that the button stays on the dashboard.
                    </p>
                    <p>
                        <Ui>Walkthrough</Ui>, beside the heading of{' '}
                        <ConsoleLink to="/user/request">Request Certificate</ConsoleLink> and{' '}
                        <ConsoleLink to="/user/certificates">My Certificates</ConsoleLink>, points at the parts of
                        that page in turn and says what each is for. Where a stop has <Ui>Elaborate</Ui>, it goes
                        through the parts of that section one at a time, and <Ui>Back to section</Ui> returns.
                    </p>
                    <p>None of them changes anything: a tour points and never acts.</p>
                    <p>
                        More: the <DocLink to="/ui/user">Self-Service guide</DocLink>, and{' '}
                        <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink> for how a
                        request becomes a certificate. This documentation opens from the book icon beside ModularCA at
                        the top of the console&rsquo;s sidebar (in the menu on a phone); it needs your sign-in and
                        shows the pages for your role.
                    </p>
                </Step>
            </StepList>
        </div>
    );
}
