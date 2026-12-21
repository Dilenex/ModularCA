import { Link } from 'react-router-dom';
import { proseLinkClass } from '../components/DocBlocks';

/** Where a section's hand-kept endpoint list used to be: the API reference page that holds those calls. */
function ApiPointer() {
    return (
        <p className="text-sm text-ink-muted">
            The calls behind this page are on the <Link to="/api/public" className={proseLinkClass}>Public</Link> page
            of the API Reference.
        </p>
    );
}

export default function PublicUiGuide() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Public Pages Guide
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                The public pages are served at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/public</code> and
                gives anyone, without signing in, what a relying party needs to trust and check certificates:
                the CA certificates, the CRLs, and the addresses clients check revocation at. It says nothing
                else about the instance. The top navigation bar has 3 items: Home, CA Certificates, and CRL
                Downloads. The header also has a dark mode toggle and a Sign in link to the self-service
                side of the console (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/user/</code>), and stays at
                the top of the screen while the page scrolls. On a small screen the navigation is behind a
                menu button. Each browser tab is titled with the page heading followed by whose CA this is
                (see the landing page below); the landing page&apos;s tab carries that name alone.
            </p>
            <p className="text-ink leading-relaxed mb-8">
                This is the address to give relying parties: the people and systems that must trust and check
                the certificates the instance issues. Nothing on these pages needs a sign-in.
            </p>

            {/* Landing */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Landing Page</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /public/
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The public landing page. It leads with whose CA this is, says what the pages are for, and
                    links to the two public resources. The name comes from the CA certificates themselves:
                    the organization (O) every listed root names, or with none the common name of the only
                    root; without either the page is headed Certificate Authority. There is no setting for it.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Whose CA this is, and the common names of the CAs published</li>
                    <li>Links to CA Certificates and CRL Downloads</li>
                    <li>ModularCA as a product credit, and the source code notice, in the footer</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The page does not list the enrollment protocols the instance serves, and it has no ACME
                    page. A signed-in person finds the ACME directory URL of each CA that offers ACME in the
                    console, under ACME in the self-service navigation (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/user/acme</code>).
                    ACME clients reach the directory itself exactly as before.
                </p>
            </section>

            {/* CA Certificates */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">CA Certificates</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /public/certificates
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Download CA certificates for trust store configuration. Relying parties use these to
                    validate certificates issued by the CAs in this deployment. The page says to install and
                    trust the root CA certificate; intermediate CA certificates are for building chains, so
                    clients need not install them, but a server using a certificate from one must send it with
                    its own.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>List of the enabled CA certificates, roots first, each named by its common name and marked Root CA or Intermediate CA, with its serial number and expiry date</li>
                    <li>Selecting a CA shows its full subject, issuer, validity, key algorithm and SHA-256 fingerprint, and the CRL distribution point and OCSP responder addresses its certificates carry, each with Copy</li>
                    <li>Compare the fingerprint with a value published through another channel before trusting a download</li>
                    <li>Download a CA certificate in PEM or DER format</li>
                    <li>Windows, iPhone, iPad and Android install the DER file; most Linux tools and servers expect PEM</li>
                </ul>
                <ApiPointer />
            </section>

            {/* CRL Downloads */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">CRL Downloads</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /public/crl
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Download Certificate Revocation Lists for offline revocation checking. Each CA publishes
                    its own CRL on a configured schedule.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>One entry per CA, named by its common name, with its full subject, the number of its current CRL, when it was issued and when the next is due</li>
                    <li>A CRL past its next update time is marked in amber</li>
                    <li>Download the full CRL, or the delta CRL where the CA has a current one</li>
                    <li>The CRL distribution point the CA writes into its certificates, and its OCSP responder where it answers OCSP, each with Copy</li>
                </ul>
                <ApiPointer />
            </section>

            {/* What the anonymous endpoints say */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">What the Public Endpoints Return</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The pages read two anonymous endpoints. Neither names a protocol or an enrollment
                    endpoint.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The instance information: the public domain, the HTTPS base URL, and the source code link and license</li>
                    <li>The CA list: names, serial, subject, issuer, validity, algorithms, SHA-256 fingerprint, the number and dates of the current CRL, whether it is past due, whether a current delta CRL exists, and the CDP, OCSP and CA issuer URLs that every issued certificate carries. A CA that is disabled, in a disabled space or beneath a disabled CA is listed and downloads like any other, and the list does not say which: &quot;A disabled CA stops issuing, but continues responding and revoking through the protocols it has enabled.&quot; Its CRLs stay available, and it answers OCSP while its OCSP is on</li>
                </ul>
                <ApiPointer />
            </section>
        </div>
    );
}
