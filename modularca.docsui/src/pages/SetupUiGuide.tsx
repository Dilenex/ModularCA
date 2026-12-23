import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Diagram, Edge, Node } from '../components/Diagrams';
import { proseLinkClass } from '../components/DocBlocks';

function DocLink({ to, children }: { to: string; children: ReactNode }) {
    return <Link to={to} className={proseLinkClass}>{children}</Link>;
}

export default function SetupUiGuide() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Setup Wizard Guide
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                The setup wizard is served at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/setup</code> while the instance is not set up yet.
                Whoever installs ModularCA runs it once, from the host or a machine near it, with a token only the
                host shows; the account it creates is the first system administrator. When setup is done the server
                restarts out of setup mode and the wizard is no longer served.
            </p>

            <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-8">
                <p className="text-ink text-sm mb-2">
                    <span className="font-semibold">Important:</span> The wizard sets up an instance once. Two cases
                    bring it back:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink text-sm">
                    <li>A configured instance that holds no CA (an empty restore, a wrong database in db.yaml) starts with the wizard open for recovery, with a token of its own printed at start</li>
                    <li>A reset: with the service stopped, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--reset --force --confirm-db-name &lt;database-name&gt;</code> drops the tables of the application database and deletes the keystores and configuration, and the next start opens the wizard. The audit database is kept, by the reset and by the setup that follows, unless that setup is run with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--wipe-audit</code>. See <DocLink to="/architecture/config-lifecycle">Configuration Lifecycle</DocLink></li>
                </ul>
            </div>

            <div className="border-l-4 border-crit bg-crit-soft p-4 rounded-r mb-8">
                <p className="text-ink text-sm">
                    <span className="font-semibold">Security Warning:</span> By default the wizard admits callers
                    on this machine and on private networks; start the server with{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--setup-loopback-only</code> to admit this machine alone. Either way
                    every setup call needs the setup token. The wizard shows a warning banner when it is reached
                    by an address that is not loopback. The cleartext passwords (database superuser, administrator
                    account) are cleared from the page once setup succeeds.
                </p>
            </div>

            {/* Wizard Overview */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Wizard Flow</h2>
                <p className="text-ink leading-relaxed mb-4">
                    Welcome and Database come first and are not numbered. The progress bar then numbers eight
                    steps, 1 Organization to 8 Review, and the headings below use those numbers.
                </p>
                <Diagram
                    label="The ten steps of the setup wizard in order: Welcome, Database, Organization, Root CA, Issuing CA, Admin, Security, Network, Web TLS, Review."
                    width={824} height={178} minWidth={680}
                    caption={<>
                        The wizard runs Welcome, where the setup token is entered, then Database, which is skipped
                        when the database is already configured. The eight steps its progress indicator numbers
                        follow: Organization, Root CA, Issuing CA, Admin, Security, Network, Web TLS and Review.
                    </>}>
                    <Node cx={84} y={14} title="Welcome" sub="the setup token" w={140} />
                    <Edge d="M154 41 H176" />
                    <Node cx={248} y={14} title="Database" sub="skipped if set up" w={140} />
                    <Edge d="M318 41 H340" />
                    <Node cx={412} y={14} title="Organization" sub="shown as step 1" w={140} />
                    <Edge d="M482 41 H504" />
                    <Node cx={576} y={14} title="Root CA" sub="step 2" w={140} />
                    <Edge d="M646 41 H668" />
                    <Node cx={740} y={14} title="Issuing CA" sub="step 3" w={140} />
                    <Edge d="M740 68 V89 H84 V108" />
                    <Node cx={84} y={110} title="Admin" sub="step 4" w={140} />
                    <Edge d="M154 137 H176" />
                    <Node cx={248} y={110} title="Security" sub="step 5" w={140} />
                    <Edge d="M318 137 H340" />
                    <Node cx={412} y={110} title="Network" sub="step 6" w={140} />
                    <Edge d="M482 137 H504" />
                    <Node cx={576} y={110} title="Web TLS" sub="step 7" w={140} />
                    <Edge d="M646 137 H668" />
                    <Node cx={740} y={110} title="Review" sub="step 8" w={140} />
                </Diagram>
                <p className="text-ink leading-relaxed">
                    You can go back to an earlier step to change a value before the final submission.
                    The Database step is automatically skipped when the backend reports that database
                    configuration already exists (e.g., from a <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">setup-database.yaml</code> file).
                </p>
            </section>

            {/* Welcome */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Welcome</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The welcome step checks that the server answers and validates the setup token. The server
                    makes a new token each time it starts in setup mode, prints it to its console log, and accepts
                    it for 30 minutes. Past that, restart the server for a new one.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Setup Token Requirement</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Every request to the setup API must include the setup token in
                    the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-Setup-Token</code> header.
                    The Welcome step prompts for this token and validates it against the server before
                    proceeding.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Server Status Check</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Asks the server for its setup status</li>
                    <li>Reports whether the database is already connected</li>
                    <li>Detects whether database configuration is needed (missing <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">setup-database.yaml</code>)</li>
                    <li>Detects stale database from a previous installation</li>
                </ul>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Tip:</span> The setup token is printed to the server
                        console log at each start in setup mode. Copy it from the server terminal and paste it into
                        the Welcome step. The setup calls are under <DocLink to="/api/setup">Setup</DocLink> in the
                        API Reference.
                    </p>
                </div>
            </section>

            {/* Database */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Database</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The PostgreSQL server and the superuser setup creates the databases with. The step is skipped
                    when the server already has a database configuration (the Welcome step checks this).
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Configuration Fields</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Host:</strong> the database server (default: localhost)</li>
                    <li><strong>Port:</strong> default 5432</li>
                    <li><strong>Superuser Username:</strong> pre-filled with postgres; the account that creates the databases and their users</li>
                    <li><strong>Superuser Password:</strong> its password</li>
                    <li><strong>TLS Mode:</strong> Require (recommended, the default), Prefer, VerifyCA, VerifyFull or Disable. Choose Disable only on a trusted loopback where PostgreSQL has no TLS</li>
                    <li>Under <strong>Advanced: Database names &amp; app users</strong>, folded at first: App Database Name (modularca-app), App DB Username (modularca_app), Audit Database Name (modularca-audit), Audit DB Username (modularca_audit), and <strong>Erase existing audit history</strong>, off by default, so audit records from a previous install on this host are kept</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Test Connection</strong> tries the settings. Once it connects, <strong>Save &amp;
                    Continue</strong> writes them to <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/setup-database.yaml</code> and restarts the
                    server, which then opens the next step.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">A database left by a previous install</h3>
                <p className="text-ink leading-relaxed mb-3">
                    When the application database already holds certificate authorities, the step offers to drop it
                    before continuing. Only the application database is dropped; the audit database and its history are
                    kept unless <strong>Erase existing audit history</strong> is ticked first, as a command-line reset
                    keeps them unless given <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--wipe-audit</code>.
                </p>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Tip:</span> The superuser credentials are used only during
                        setup, to create the databases and application users. Setup deletes
                        setup-database.yaml, which holds them, when it completes.
                    </p>
                </div>
            </section>

            {/* Step 1: Organization */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 1: Organization</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Configure the organization identity that will appear in CA certificates. Your CAs go into
                    a first space named after it; spaces group CAs for delegated administration.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Configuration Fields</h3>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li><strong>Organization Name:</strong> The O (Organization) field for certificates and the name of the first space (required)</li>
                    <li><strong>Organization Description:</strong> Optional description for display purposes</li>
                </ul>
            </section>

            {/* Step 2: Root CA */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 2: Root CA</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Configure the root Certificate Authority. This is the trust anchor for the entire PKI
                    hierarchy. The root CA's private key is generated and stored in the configured keystore.
                    The Common Name auto-fills from the organization name (e.g., "Acme Corp Root CA").
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Subject Fields</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Common Name (CN):</strong> Root CA display name (required, auto-filled). A CA name may not hold a comma, and the step says so at once. The organization may: &ldquo;Example, Inc.&rdquo; auto-fills &ldquo;Example Inc. Root CA&rdquo;, and the certificates still carry O=Example, Inc.</li>
                    <li><strong>Organizational Unit (OU):</strong> Department or division</li>
                    <li><strong>Locality (L):</strong> City</li>
                    <li><strong>State (ST):</strong> State or province</li>
                    <li><strong>Country (C):</strong> Two-letter country code</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Key Algorithm</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>ECDSA:</strong> P-256, P-384, P-521 (recommended: P-384)</li>
                    <li><strong>RSA:</strong> 3072, 4096, 7680, 8192. A CA&apos;s RSA key is at least 3072 bits: NIST SP 800-57 accepts RSA 2048 only through 2030, and a root made today is relied on well beyond that</li>
                    <li><strong>Ed25519:</strong> Fixed key size (no size selection)</li>
                    <li><strong>ML-DSA (FIPS 204):</strong> ML-DSA-44, ML-DSA-65, ML-DSA-87 (post-quantum lattice-based, formerly CRYSTALS-Dilithium)</li>
                    <li><strong>SLH-DSA (FIPS 205):</strong> twelve sets, the six SHA2 and the six SHAKE ones, each 128, 192 or 256 in an f and an s form, listed as SHA2-128F, SHAKE-192S and so on (post-quantum hash-based, formerly SPHINCS+). The s sets are marked high compute: a key, and every signature made with it, takes seconds</li>
                    <li><strong>Composite ML-DSA (RFC 10073), experimental:</strong> ML-DSA-65 with ECDSA P-256, ML-DSA-65 with ECDSA P-384, ML-DSA-87 with ECDSA P-384, ML-DSA-65 with Ed25519, ML-DSA-65 with RSA 3072 PSS and ML-DSA-65 with RSA 4096 PSS. One key and one signature made of an ML-DSA half and a classical half; both halves must verify. A composite has no key size: in place of Key Size the step shows Algorithm, with ML-DSA-65 with ECDSA P-384 selected first, and marks the two with an RSA half as high compute</li>
                </ul>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Default to post-quantum keys:</strong> a box of its own above Key Algorithm. Ticked, it selects ML-DSA-65 for the root and pre-selects ML-DSA-65 for a new CA, and for a generated certificate key where its profile allows it. Classical algorithms stay selectable; profiles, existing CAs, the Web TLS certificate and SSH are not changed. PQC Only ticks and locks it (below)</li>
                    <li><strong>Validity Period (years):</strong> Root CA certificate lifetime (default: 25 years)</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The step warns beside Ed25519 that browsers do not accept such a root, beside ML-DSA that
                    few browsers do (Edge on Windows 11 was seen to, Firefox was not), beside SLH-DSA that no
                    browser has been tested with one, and beside Composite ML-DSA that it is experimental and has
                    not been tested in any browser. Where this server&apos;s platform cannot check a certificate chain signed with
                    the chosen algorithm, it also says that certificate sign-in and mTLS will refuse every
                    certificate issued under that root. On Windows that is the case for Ed25519. Neither
                    warning stops the wizard.
                </p>
                <div className="border-l-4 border-accent bg-accent-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Post-Quantum Cryptography:</span> ML-DSA and SLH-DSA
                        are NIST FIPS 204/205 post-quantum signature algorithms. Selecting a PQC algorithm
                        shows security-level options instead of traditional key sizes. Ed25519 has a fixed
                        key size so the key size field is hidden when selected.
                    </p>
                </div>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Warning:</span> The root CA key algorithm and size cannot
                        be changed after creation. ECDSA P-384 is recommended for new deployments as it provides
                        strong security with efficient performance.
                    </p>
                </div>
                <h3 className="text-lg font-semibold text-ink mb-2">A post-quantum or composite root</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Composite ML-DSA is new in 0.5.0 and experimental. The setup API takes a composite root
                    in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">rootCa.keyAlgorithm</code>, by its name
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-ECDSA-P384-SHA512</code>), with no key
                    size; a size that is sent is ignored. A name that is no algorithm, or a composite whose RSA half is
                    under 3072 bits, is refused before any setup work.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Under a composite root the system signing CA, the root&apos;s OCSP responder and its timestamp signer get ML-DSA keys of the composite&apos;s level (ML-DSA-65 under MLDSA65), not composite keys</li>
                    <li>Under any root whose key is not RSA, a composite with an RSA half included, the root CA starts with SCEP off. SCEP has no post-quantum path; use EST or CMP</li>
                    <li>The instance&apos;s own web certificate is issued at the first start by the Issuing CA under this root, or by the root itself without one (see the Issuing CA and Web TLS steps). Either way its chain carries a signature made with the root&apos;s key, so the choice made here decides which browsers accept the console&apos;s certificate</li>
                </ul>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Warning:</span> Few browsers validate a chain under an
                        ML-DSA root, and none has been tested with an SLH-DSA or composite root. Choose such a
                        root only for a test instance or for clients you have tested.
                    </p>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    A post-quantum root also decides which devices can enroll. SCEP, EST, ACME, CMP and Windows
                    autoenrollment are answered only over HTTPS; a plain HTTP request is redirected (308). While
                    the console&apos;s web certificate chains to a post-quantum root, a client whose TLS library
                    does not support post-quantum signatures cannot complete the handshake, so it cannot enroll,
                    whatever key it asks for. They can enroll once the web certificate is reissued with an ECDSA
                    or RSA key from a CA with a classical chain. CRLs, OCSP, CA certificate downloads and
                    timestamps are also served over plain HTTP and are not affected. The step says this in an
                    amber warning.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">PQC Only for the whole instance</h3>
                <p className="text-ink leading-relaxed mb-3">
                    New in 0.5.0. The first box under Key Configuration puts the whole instance in PQC Only
                    mode from setup on: every CA must have a post-quantum key under post-quantum CAs, and
                    certificates must have post-quantum keys (ML-DSA, SLH-DSA, Composite ML-DSA, and ML-KEM for
                    an encryption certificate). Ticking it ticks &ldquo;Default to post-quantum keys&rdquo; and
                    locks it, selects ML-DSA-65 for the root, and leaves only ML-DSA, SLH-DSA and Composite
                    ML-DSA in the Key Algorithm list. It is sent as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">pqcOnly</code>, and the review shows it.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The instance is in the mode from the moment setup begins, before the root is made, so every certificate setup makes falls in it</li>
                    <li>The certificate profiles setup makes list classical algorithms (RSA, ECDSA, EdDSA) beside the post-quantum ones, as in any setup, but the mode holds them: the console shows them grayed out, they cannot be used or changed, and they work again when the mode is turned off</li>
                    <li>The signing profiles setup makes list post-quantum keys only. One also lists RSA and ECDSA, for the console certificate while the mode is on: that of the CA that signs that certificate, the Issuing CA&apos;s, or the root&apos;s without one. After the mode is turned off, add the classical keys a CA should sign to its signing profile</li>
                    <li>An encryption certificate profile, &ldquo;Encryption (ML-KEM)&rdquo; (keyEncipherment, emailProtection, ML-KEM-768 and ML-KEM-1024, at most a year), and a request profile, &ldquo;Encryption Key (ML-KEM)&rdquo;, that defaults to it, for the console and the API</li>
                    <li>SCEP is not set up (no request profile, no protocol row for any CA) and Windows autoenrollment starts off: the Security step greys both out</li>
                    <li>The system signing CA and the root&apos;s OCSP responder and timestamp signer get the root&apos;s algorithm, ML-DSA of the composite&apos;s level under a composite root, so they are post-quantum as well. The Issuing CA must have a post-quantum key too, and its responder and signer follow its key the same way</li>
                    <li>SSH CAs sign nothing while the whole instance is in the mode, and none can be created</li>
                    <li>The mode can be turned off later in the management console, in Settings, through a ceremony unless a system super-administrator does it</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The server refuses what the mode refuses, with an <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MCA-POL</code> code,
                    before any setup work: an explicit <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">rootCa.defaultKeyFamily</code> of
                    Classical and a root key that is not post-quantum (MCA-POL-002), an Issuing CA key that is
                    not post-quantum (MCA-POL-002, naming <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">issuingCa.keyAlgorithm</code>), a console key that is
                    neither post-quantum nor RSA or ECDSA (MCA-POL-002), and SCEP or MSAE turned on (MCA-POL-004).
                </p>
            </section>

            {/* Step 3: Issuing CA */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 3: Issuing CA</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Configure the Issuing CA: an intermediate CA under the root. The step says why: &ldquo;This
                    CA signs the certificate that protects this server&apos;s web console, so your root key
                    isn&apos;t used for everyday signing.&rdquo; It is also the default CA for new certificates and
                    for the enrollment protocols.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Create an Issuing CA (recommended):</strong> ticked by default. Cleared, the step shows a cyan notice and no other field: the root signs the console&apos;s certificate and everything enrolled, and is the default CA, as on an install made before this step existed. An intermediate CA can be added later in the console</li>
                    <li><strong>Common Name:</strong> required. It starts as the organization name followed by &ldquo;Issuing CA 1&rdquo;, with any comma left out (&ldquo;Example, Inc.&rdquo; gives &ldquo;Example Inc. Issuing CA 1&rdquo;), or as &ldquo;ModularCA Issuing CA 1&rdquo; when that name would be refused (&ldquo;Müller GmbH&rdquo;, &ldquo;Space Systems&rdquo;, a long name), and follows the organization name until you edit it. The hint under it shows the label made from it, which is the path of the CA&apos;s CRL and certificate addresses</li>
                    <li><strong>Key Algorithm and Key Size:</strong> the choices of the root step. The key follows the root step until you change it; the hint says which</li>
                    <li><strong>Validity Period (years):</strong> 10 by default, from 1 to 50</li>
                    <li><strong>Subject DN Preview:</strong> the common name, then O, OU, L, ST and C as the root has them</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">The key that follows the root</h3>
                <table className="w-full text-sm text-ink mb-3">
                    <thead>
                        <tr className="border-b border-line text-left">
                            <th className="py-2 pr-4">Root key</th>
                            <th className="py-2">Issuing CA key</th>
                        </tr>
                    </thead>
                    <tbody>
                        <tr className="border-b border-line"><td className="py-2 pr-4">ECDSA</td><td className="py-2">The same curve</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4">RSA</td><td className="py-2">RSA of the same size, at most 4096 bits. SCEP needs an RSA CA</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4">Ed25519, ML-DSA, Composite ML-DSA</td><td className="py-2">The same algorithm or parameter set</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4">SLH-DSA 128 or 192</td><td className="py-2">ML-DSA-65, so the certificates it issues do not carry an SLH-DSA signature</td></tr>
                        <tr><td className="py-2 pr-4">SLH-DSA 256</td><td className="py-2">ML-DSA-87</td></tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed mb-3">
                    A key the root step would refuse is refused here too: RSA under 3072 bits and Ed448. With PQC
                    Only the key must be ML-DSA, SLH-DSA or Composite ML-DSA.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">What the step checks</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The name may not hold a comma, be empty, or be longer than 64 characters (the server checks the length)</li>
                    <li>It may not be the root&apos;s name, or give the root&apos;s label: a name that differs from it only in case or punctuation is refused. &ldquo;Example CA R1 S1&rdquo; under &ldquo;Example CA R1&rdquo; is fine</li>
                    <li>It may not be the system signing CA&apos;s name or label</li>
                    <li>Its label must be 1 to 63 characters of a to z, 0 to 9 and hyphens, and may not start with system-, space- or org-</li>
                    <li>A validity longer than the root&apos;s is not refused. It is shortened to end with the root, and the step says so: &ldquo;Shortened to end with the root, after n years.&rdquo; The certificate always ends at least five minutes before the root&apos;s</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Notices</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Amber, for an SLH-DSA key: every certificate this CA issues carries an SLH-DSA signature of 8 to 50 KB</li>
                    <li>Amber, on the review, for a post-quantum key: the same warning as for a post-quantum root, that only some browsers open the console</li>
                    <li>Cyan, on the Security step, when SCEP is ticked and the Issuing CA&apos;s key is not RSA: SCEP stays off</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">What setup makes</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>An intermediate CA signed by the root, with path length 0 and no extended key usage, in the organization&apos;s space. Its certificate carries the root&apos;s CRL, OCSP and CA certificate addresses, or none when plain HTTP is off. Addresses added or corrected on the root afterwards reach it only when it is renewed (<strong>Renew certificate</strong> on its page), which writes them from the root&apos;s current ones</li>
                    <li>Its own CRL schedule, OCSP responder and timestamp certificates, service URLs under its own label, and its four CA groups. The first administrator joins its administrator group</li>
                    <li>Its signing profile is linked to the certificate profiles for servers, users and devices and to the Web TLS Certificate Profile, which is why it signs the console&apos;s certificate at the first start. The root&apos;s signing profile keeps the CA, OCSP and timestamp profiles</li>
                    <li>It is the default CA. ACME, EST and the other protocols reached without a CA label, and the console&apos;s request form, use it</li>
                    <li>Its protocol settings are what the root&apos;s were without it, including the answer to the ACME private-network question. The root keeps a row for each protocol, but only OCSP is on. An administrator can turn the root&apos;s enrollment protocols on later in Protocol Config</li>
                    <li>The root can still be chosen for a certificate in the console; it is no longer the default</li>
                </ul>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Trust:</span> clients install and trust the root only. The
                        server sends its certificate with the Issuing CA&apos;s, and never the root&apos;s, so the
                        Issuing CA&apos;s certificate does not need to be installed. The review&apos;s success view
                        says so and links to the root&apos;s certificate at{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">http://&lt;host&gt;:&lt;http-port&gt;/ca/&lt;root-label&gt;</code>,
                        unless plain HTTP is off.
                    </p>
                </div>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Scripts:</span> an ACME or EST client pointed at the
                        root&apos;s label (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/acme/&lt;root-label&gt;/directory</code>)
                        is refused on a new install, because the root&apos;s ACME and EST start off. Use the Issuing
                        CA&apos;s label, the path without a label, or set the instance up without an Issuing CA.
                    </p>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The setup API takes the step as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">issuingCa</code>,
                    and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">bootstrap.yaml</code> as{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">IssuingCA</code>. Either left out gives an
                    Issuing CA with the defaults above; <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">create: false</code>{' '}
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Create: false</code>) leaves the root as the only CA for
                    certificates. Setup refuses a name or key it could not use before anything is changed, and the
                    review then offers <strong>Change the Issuing CA</strong>. An upgrade never adds an Issuing CA to an
                    existing install.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    On a Windows host, .NET adds the Issuing CA&apos;s certificate to the machine&apos;s
                    intermediate CA store (the user&apos;s, when the machine&apos;s cannot be written) when the
                    server prepares its console certificate for TLS. A test machine set up many times
                    collects the old ones there; remove them with the certificate manager
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">certlm.msc</code>, Intermediate
                    Certification Authorities).
                </p>
            </section>

            {/* Step 4: Admin */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 4: Admin Account</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Create the initial administrator account. This account has full system access and is used
                    to log in after setup completes.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Configuration Fields</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Username:</strong> Admin login name (default: admin)</li>
                    <li><strong>Email:</strong> Administrator email address</li>
                    <li><strong>Password:</strong> Must meet the password policy a new install starts with (NIST SP 800-63B):</li>
                </ul>
                <div className="bg-raised rounded p-4 text-sm mb-3 ml-6">
                    <ul className="list-disc list-inside space-y-1 text-ink">
                        <li>At least 15 characters. Length is the requirement: a phrase of several words is fine, and no particular kinds of character are required</li>
                        <li>Not a commonly used password. The server checks it against the bundled blocklist when setup runs and refuses a match (a keyboard run, &ldquo;password&rdquo; and its variants, the product&apos;s name)</li>
                    </ul>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Confirm Password:</strong> Must match the password field</li>
                    <li>
                        <strong>Will more than one person administer this CA?</strong> Required, with no
                        answer pre-selected: <em>Just me</em> or <em>Several people</em>
                    </li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The answer decides whether key ceremonies start on. A key ceremony makes a second
                    administrator approve before a CA is created, revoked or deleted, and whoever starts one
                    can never approve it. With <em>Just me</em> they start off, for the instance and for the
                    first space, because nobody else could approve one, and Allow System Super Self-Approval is
                    turned on, so you may approve your own certificate requests for the same reason; with{' '}
                    <em>Several people</em> ceremonies start on and requests need someone else to approve them.
                    Either way the choice is recorded in the audit log, and it can be changed later in the
                    Management Console. The root and the Issuing CA that setup makes belong to the first space, named
                    after your organization, so their switch is &ldquo;Require key ceremonies for this space&apos;s
                    CAs&rdquo; on that space&apos;s page under Spaces Policy; the Instance card of Spaces Policy holds the switch for the instance&apos;s
                    own CAs. Self-approval is under Settings, Security, Self-approval. Turn ceremonies on, and
                    self-approval off, once a second administrator exists.
                </p>
            </section>

            {/* Step 5: Security */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 5: Security &amp; Features</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Enable or disable protocols, configure backup and authentication settings. These can be
                    changed later on the Management Console&apos;s Settings page.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Protocols</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>CRL:</strong> Certificate Revocation Lists (default: on)</li>
                    <li><strong>OCSP:</strong> Online Certificate Status Protocol responder (default: on)</li>
                    <li><strong>ACME:</strong> Automatic Certificate Management Environment (default: off)</li>
                    <li><strong>EST:</strong> Enrollment over Secure Transport (default: off)</li>
                    <li><strong>SCEP:</strong> Simple Certificate Enrollment Protocol (default: off)</li>
                    <li><strong>CMP:</strong> Certificate Management Protocol (default: off)</li>
                    <li><strong>MSAE:</strong> Windows autoenrollment (default: off)</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    These switches are for the whole instance. SCEP runs only on a CA whose key is RSA, so
                    with any other key the CA that serves enrollment, the Issuing CA or the root without one,
                    starts with SCEP off, whatever is ticked here; the step says so in a cyan notice. With
                    PQC Only chosen on the Root CA step, SCEP and MSAE cannot be ticked: SCEP is not set up, and MSAE
                    starts off and can be turned on later in the CA&apos;s protocol settings.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Ticking ACME asks one more question: <strong>Will ACME clients be on a private
                    network?</strong> The default is <em>No</em>, and HTTP-01 validation then refuses
                    private, loopback and link-local addresses. Choose <em>Yes</em> for an internal CA,
                    whose servers have addresses such as 10.x or 192.168.x: validation may then reach
                    those addresses, and looks names up in this host&apos;s hosts file as well as DNS.
                    Leave it on <em>No</em> for a CA that validates public names, because with it on
                    whoever can request a certificate can make this server fetch from addresses inside
                    your network. The answer applies to the Issuing CA the wizard creates, or to the root
                    without one, and is written
                    to the audit log when it is <em>Yes</em>. Change it later, per CA, in the console
                    under the CA&apos;s protocol settings.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Backup</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Enable Automatic Backups:</strong> Toggle automatic backup scheduling (default: on)</li>
                    <li><strong>Backup Schedule:</strong> Cron expression for backup timing (default: 0 2 * * * — daily at 2:00 AM)</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">WebAuthn / Passkeys</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Enable WebAuthn:</strong> Allow FIDO2/passkey authentication for MFA (default: on)</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Security Settings</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Max Failed Login Attempts:</strong> Account lockout threshold (default: 5)</li>
                    <li><strong>Lockout Duration:</strong> Minutes to lock account after threshold (default: 15)</li>
                    <li><strong>Enable Swagger:</strong> Turns on the interactive /swagger page, where API calls can be tried from the browser (default: off). The API Reference in these docs is there either way.</li>
                </ul>
            </section>

            {/* Step 6: Network */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 6: Network &amp; Advanced</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Configure network settings, ports, mTLS, backup storage, and logging parameters.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Public Domain</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Public Domain:</strong> Hostname or IP used to build certificate AIA/CDP URLs and the console&apos;s redirects (required). Hostname only — no scheme, no port, no trailing slash.</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Ports &amp; Networking</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>HTTPS Port:</strong> the port the server listens on for HTTPS: the console, the API and ACME (default: 8443)</li>
                    <li><strong>HTTP Port:</strong> the port the server listens on for plain HTTP: CRL, OCSP and AIA (default: 8080; 0 turns plain HTTP off). With 0, no CRL, OCSP or AIA address is published; service URLs added afterwards also mean renewing the Issuing CA, when setup makes one</li>
                    <li><strong>Listen Address:</strong> the address to bind to (default: 0.0.0.0, every interface; 127.0.0.1 for this machine only)</li>
                    <li><strong>Enable mTLS client-certificate login:</strong> lets people sign in to the console with a client certificate the instance issued. It is served on the HTTPS port, by host name (SNI), with no port of its own, so it needs a Public Domain that is a host name, not an address; the box is disabled otherwise. It can be changed later in the console</li>
                    <li><strong>mTLS Auth Subdomain:</strong> shown once mTLS is ticked. A short form such as <em>mtls</em> is joined to the Public Domain; a full host name is used as it is. The name needs DNS, and the Web TLS step adds it to the certificate&apos;s names</li>
                    <li><strong>Reverse Proxy: Public-facing ports</strong>, folded at first: HTTPS Public Port and HTTP Public Port, the ports clients connect to, used in the addresses written into certificates. Left blank they follow the two ports above; set them only when a proxy (for example on 443 and 80) forwards to other ports</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Backup Storage</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Backup Output Path:</strong> Directory for backup files (default: backups)</li>
                    <li><strong>Retention Count:</strong> Number of backups to keep (default: 10)</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Logging</h3>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li><strong>Log Level:</strong> Debug, Information, Warning, or Error (default: Information)</li>
                    <li><strong>Log Retention:</strong> Days to retain log entries (default: 30)</li>
                </ul>
            </section>

            {/* Step 7: Web TLS */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 7: Web TLS Certificate</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Configure the TLS certificate that secures the console and the API. This
                    certificate is issued at the first start after setup by the Issuing CA, or by the root CA
                    when setup made no Issuing CA.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Subject Fields</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The Common Name and the Subject Alternative Names are pre-filled from the Network step: the
                    Public Domain (a host name becomes the Common Name and a DNS name, an address an IP name), the
                    mTLS host name when mTLS is ticked, this host&apos;s own name, the address you reached the
                    wizard by, and DNS:localhost and IP:127.0.0.1 last. Without a host name for a Public Domain the
                    Common Name is modularca.local. <strong>Reset from Network settings</strong> fills them in
                    again after you change the Network step.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Common Name:</strong> required</li>
                    <li><strong>Organization, Organizational Unit:</strong> optional; leave them blank if the certificate should carry no organizational identity</li>
                    <li><strong>Locality, State:</strong> optional</li>
                    <li><strong>Country:</strong> a two-letter code, pre-filled with US</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Subject Alternative Names</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>One SAN per line, prefixed with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">DNS:</code> or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">IP:</code></li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Key Algorithm</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>ECDSA:</strong> P-256 (default), P-384, P-521</li>
                    <li><strong>RSA:</strong> 2048, 3072, 4096, 7680, 8192</li>
                    <li><strong>Ed25519:</strong> Fixed key size</li>
                    <li><strong>ML-DSA (FIPS 204):</strong> ML-DSA-44, ML-DSA-65, ML-DSA-87 (post-quantum)</li>
                    <li><strong>SLH-DSA (FIPS 205):</strong> 128f, 128s, 192f, 192s, 256f, 256s (post-quantum)</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Choose ECDSA or RSA for a console every browser must open. Only some browsers open the
                    console over an ML-DSA certificate: Chrome and Edge on Windows 11 were seen to, Firefox was not (see the
                    Overview for what was seen). No browser has been tested with an SLH-DSA server certificate, and
                    some hosts cannot load an Ed25519 or SLH-DSA key, so the console may be unreachable. The wizard
                    warns when one of these is chosen. After setup, a reissue may choose ECDSA, RSA or ML-DSA; a
                    scheduled renewal keeps an RSA, ECDSA or ML-DSA key and replaces any other with ECDSA P-256.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    An ML-DSA or SLH-DSA key here also stops classical devices from enrolling. SCEP, EST, ACME,
                    CMP and Windows autoenrollment run only over HTTPS, and a client without post-quantum TLS
                    support cannot complete the handshake with this certificate. Reissue it with an ECDSA or RSA
                    key, from a CA with a classical chain, before such devices enroll. The step warns of this in
                    amber when one of the two is chosen.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Locked out over an ML-DSA console certificate: on the host, move{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/api-tls.pfx</code> aside and
                    restart. The instance starts on a temporary certificate and issues a replacement with an ECDSA
                    P-256 key, with the subject, names and lifetime of the last console certificate. A replacement
                    issued at start never keeps an ML-DSA key.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The step looks only at this certificate&apos;s own key. The review warns about a post-quantum
                    root or Issuing CA. The certificate is issued under the root at the first start, so under an
                    ML-DSA, SLH-DSA or Composite ML-DSA root or Issuing CA its chain is post-quantum whatever
                    key is chosen here, and only some browsers accept it. Until it is issued the instance serves a
                    temporary self-signed certificate. For a post-quantum chain the instance also tests whether this
                    server&apos;s TLS stack can present the certificate, and for a post-quantum key it presents it once
                    in a test handshake over loopback; where either fails, the certificate is not put in service,
                    the temporary one stays, and the server log says why.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    On Windows, as measured on Windows 11 (Schannel, .NET 10), a TLS handshake fails inside the
                    operating system&apos;s TLS stack when the peer&apos;s certificate is signed by an ML-DSA or
                    composite CA. On Linux an instance served its console over an ML-DSA chain (see the
                    Overview); mutual TLS and certificate sign-in there are unmeasured. For a console that every
                    browser accepts, choose an RSA or ECDSA root on the Root CA step; a composite root can be created afterwards in the management console.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">What the server sends</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The server sends the certificate with the intermediate CA certificates above it, never the
                    root, so a client that trusts the root builds the chain without fetching anything. A
                    certificate the root issued directly is sent alone, as before. With some post-quantum chains
                    the platform&apos;s TLS stack cannot send the intermediate; the certificate is then sent
                    alone, a client must find the Issuing CA&apos;s certificate itself, and the server log has a
                    warning that says so.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Under PQC Only</h3>
                <p className="text-ink leading-relaxed mb-3">
                    With PQC Only chosen on the Root CA step, the step says in one notice what the mode makes of the key
                    chosen, and the review repeats it. The certificate is issued at the first start with that key either way.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>ECDSA or RSA:</strong> the mode&apos;s one named exception. The certificate is issued and listed as the exception in the readiness report</li>
                    <li><strong>ML-DSA or SLH-DSA:</strong> inside the mode; it needs no exception and is judged like any other certificate. The browser warnings above still apply</li>
                    <li><strong>Ed25519:</strong> neither, so the mode would refuse to issue it: the step does not go on, and the server refuses it with MCA-POL-002. Without the mode it is issued as before</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Validity</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Validity (days):</strong> Certificate lifetime (default: 365; the profile allows up to 397). Apple devices refuse a TLS server certificate valid for more than 825 days, from any CA</li>
                </ul>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Note:</span> Setup checks the subject and the names
                        against the rules for the console&apos;s certificate: a common name, organization fields if
                        you want them, and at least one DNS name or IP address. The certificate is issued at the first
                        start, under the Web TLS Certificate Profile and the Issuing CA&apos;s signing profile, or
                        the root CA&apos;s when setup made no Issuing CA.
                    </p>
                </div>
            </section>

            {/* Step 8: Review */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step 8: Review &amp; Submit</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Review all configuration before submitting. The review step displays a summary of every
                    setting from the previous steps. Use the Back button to return and adjust any values.
                    The step has no Next button: <strong>Initialize ModularCA</strong> runs the setup.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">What Happens on Initialize ModularCA</h3>
                <ol className="list-decimal list-inside space-y-1 text-ink mb-3">
                    <li>Databases and application users are created using the root credentials</li>
                    <li>Database schema is applied (migrations)</li>
                    <li>Root CA key pair is generated and stored in the keystore</li>
                    <li>Root CA self-signed certificate is created</li>
                    <li>The system signing CA is created: a self-signed root of its own, which signs the instance&apos;s keystore files and is not part of the CA hierarchy</li>
                    <li>Unless the Issuing CA step was cleared, the Issuing CA&apos;s key pair is generated and the root signs its certificate. It becomes the default CA</li>
                    <li>The Web TLS certificate is issued by the Issuing CA, or by the root without one, at the first start after setup</li>
                    <li>Administrator account is created</li>
                    <li>The first space, the system groups and the instance CA policy are initialized; with PQC Only, the instance policy is in the mode since setup began</li>
                    <li>Configuration files are written (db.yaml, config.yaml, bootstrap.yaml), and setup-database.yaml is deleted</li>
                    <li>Cleartext passwords are cleared from the page</li>
                    <li>The server restarts out of setup mode. The page says so and offers <strong>Go to Login</strong>; if the sign-in page does not load, wait a few seconds and try again, and restart the server yourself if it does not restart</li>
                </ol>
                <p className="text-ink leading-relaxed mb-3">
                    The review has an Issuing CA card: the name, label, issuer, key, validity and what it signs,
                    or &ldquo;No&rdquo; with the cyan notice when the step was cleared. The success view tells you to
                    trust the root CA certificate, by name, on the computers that will use this server, says that
                    the Issuing CA&apos;s certificate does not need to be installed, and links to the root&apos;s
                    certificate unless plain HTTP is off. Under the link it shows the root certificate&apos;s SHA-256
                    fingerprint with a <strong>Copy</strong> button, in the form{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">openssl x509 -noout -fingerprint -sha256</code>{' '}
                    prints and the console&apos;s Trusted CAs page shows: compare it with the downloaded certificate
                    before installing it. An amber notice says to copy{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/keystore.yaml</code> and{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/backup.key</code> off the host, apart
                    from the backup archives: a restore needs both. When setup refuses a name or key of the root or the
                    Issuing CA, the error offers <strong>Change the root CA</strong> or <strong>Change the Issuing CA</strong>.
                </p>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Tip:</span> The bootstrap process typically takes 10-30
                        seconds depending on the key algorithm chosen. ECDSA key generation is significantly
                        faster than RSA-4096. Post-quantum algorithms (ML-DSA, SLH-DSA) have varying
                        generation times depending on the security level selected.
                    </p>
                </div>
            </section>
        </div>
    );
}
