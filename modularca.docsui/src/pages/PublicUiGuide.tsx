export default function PublicUiGuide() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Public UI Guide
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                The Public UI is served at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/public</code> and
                gives anyone, without signing in, what a relying party needs to trust and check certificates:
                the CA certificates and the CRLs. It says nothing else about the instance. The top navigation
                bar has 3 items: Home, CA Certificates, and CRL Downloads. A dark mode toggle is available in
                the header, which stays at the top of the screen while the page scrolls. On a small screen
                the navigation is behind a menu button.
            </p>

            {/* Landing */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Landing Page</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /public/
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The public landing page. It describes the product in one sentence and links to the two
                    public resources.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The product name and a one-line description</li>
                    <li>Links to CA Certificates and CRL Downloads</li>
                    <li>The source code notice in the footer</li>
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
                    <li>List of the enabled CA certificates, roots first, each marked Root CA or Intermediate CA, with its serial number and expiry date</li>
                    <li>Selecting a CA shows its issuer, validity, key algorithm and SHA-256 fingerprint</li>
                    <li>Compare the fingerprint with a value published through another channel before trusting a download</li>
                    <li>Download a CA certificate in PEM or DER format</li>
                    <li>Windows, iPhone, iPad and Android install the DER file; most Linux tools and servers expect PEM</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/public/ca<br />
                    GET /api/v1/public/ca/&#123;serial&#125;
                </div>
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
                    <li>One entry per CA, with when its CRL was last generated</li>
                    <li>Download the full CRL or the delta CRL</li>
                    <li>The download links are the CRL distribution point URLs, usable by automated fetchers</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/public/crl/&#123;serial&#125;<br />
                    GET /api/v1/public/crl/&#123;serial&#125;/delta
                </div>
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
                    <li>The CA list: names, serial, subject, issuer, validity, algorithms, SHA-256 fingerprint, last CRL time, and the CDP, OCSP and CA issuer URLs that every issued certificate carries</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/public/info<br />
                    GET /api/v1/public/ca
                </div>
            </section>
        </div>
    );
}
