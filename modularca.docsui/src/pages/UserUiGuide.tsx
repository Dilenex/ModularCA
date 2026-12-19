import { ConsoleLink, Ui } from '../components/DocBlocks';

export default function UserUiGuide() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                User UI Guide
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                The User UI is served at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/user</code> and
                provides a self-service portal for end users to request, manage, and download their certificates.
                All routes require authentication with step-up MFA support (TOTP and WebAuthn) for
                sensitive operations. The sidebar has three sections: Overview, Certificates and CA
                Information. Overview holds the Dashboard; Certificates holds Request Certificate, My
                Certificates and Request Status; CA Information holds Trusted CAs and ACME. My Account is
                outside the sections. SSH certificates are a tab on Request Certificate and on My
                Certificates.
            </p>

            {/* Tours, field help and small screens */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Tours, Field Help and Small Screens</h2>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><Ui>Crash course</Ui>, on the <ConsoleLink to="/user/dashboard">Dashboard</ConsoleLink>, visits the dashboard, Request Certificate, My Certificates and Trusted CAs. The dashboard offers it in a card until you start or dismiss it; the button stays after that</li>
                    <li><Ui>Walkthrough</Ui>, beside the heading of <ConsoleLink to="/user/request">Request Certificate</ConsoleLink> and <ConsoleLink to="/user/certificates">My Certificates</ConsoleLink>, points out the parts of that page one stop at a time</li>
                    <li><Ui>Elaborate</Ui>, on a stop that has it, goes through the parts of that section one at a time; <Ui>Back to section</Ui> or Escape returns to the stop</li>
                    <li>A tour points and never acts: none of the three changes anything but the record that you took it</li>
                    <li>An <Ui>(i)</Ui> beside a field of Request Certificate opens what the field is for, underneath it: the four fields of step 1 and the three ways of supplying a key. It opens on a press, not on hover</li>
                    <li>On a phone, below a width of 768 pixels, each row of a table is a card with a title, a status and two facts; <Ui>All fields</Ui> shows the rest, and <Ui>Sort by</Ui> replaces the column headings</li>
                    <li>The book icon in the top bar opens this documentation in a new tab. It needs your sign-in and shows the pages for your role</li>
                </ul>
            </section>

            {/* Dashboard */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Dashboard</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/dashboard&nbsp;&nbsp;(also /user/)
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Your own certificates and requests at a glance.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Two links at the top: <Ui>Request Certificate</Ui> and <Ui>View My Certificates</Ui></li>
                    <li>Three cards that count your certificates: <Ui>Active Certificates</Ui>, <Ui>Expiring</Ui> (with how many of those are already replaced) and <Ui>Revoked</Ui></li>
                    <li><Ui>Expiring Soon</Ui> lists the certificates in their expiry warning, each marked <Ui>Replaced</Ui> or <Ui>Not replaced</Ui></li>
                    <li><Ui>Recent Requests</Ui> shows your five latest requests with their status, subject and date, and <Ui>View all</Ui> opens Request Status</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/me<br />
                    GET /api/v1/user/certificates<br />
                    GET /api/v1/user/requests
                </div>
            </section>

            {/* Request Certificate */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Request Certificate</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/request
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Submit a certificate request. A request is not issued by itself: it waits until an
                    operator of the CA issues it. Where its request profile requires approval, it has to be
                    approved first.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Upload a PEM-encoded CSR file or paste CSR text</li>
                    <li>Choose the issuing CA first, then the request, signing and certificate profile that go with it. The CA is already chosen when you can request from only one. With several, the form starts on the default CA, marked (default), when you can request from it and it is in scope; otherwise it starts empty. Changing the CA clears the profiles</li>
                    <li>Fill in subject fields within allowed constraints</li>
                    <li>Add Subject Alternative Names</li>
                    <li>For a key the server generates, choose the key algorithm and its size or curve from the ones the chosen profiles allow</li>
                    <li>Instead of a CSR, have the server generate the key. The key is then held with the request until the certificate is issued, and you download both once, from Request Status</li>
                    <li>Follow the request under Request Status after submitting it</li>
                </ul>
                <div className="border-l-4 border-accent bg-accent-soft p-4 rounded-r mb-3">
                    <h3 className="text-lg font-semibold text-accent-ink mb-2">Key algorithms, post-quantum included</h3>
                    <p className="text-ink leading-relaxed mb-2">
                        Under <Ui>Generate Key Pair</Ui>, <Ui>Key Algorithm</Ui> lists only the keys the signing
                        profile and the certificate profile you chose both allow. The keys that were left out
                        are listed underneath, each with the reason. The most the server can generate is:
                    </p>
                    <ul className="list-disc list-inside space-y-1 text-ink mb-2">
                        <li><strong>RSA</strong> 2048, 3072, 4096, 7680 and 8192 bits; the form says that the two largest take a long time to generate</li>
                        <li><strong>ECDSA</strong> P-256, P-384 and P-521</li>
                        <li><strong>Ed25519</strong> and <strong>Ed448</strong></li>
                        <li><strong>ML-DSA-44, ML-DSA-65, ML-DSA-87</strong> (FIPS 204) and <strong>SLH-DSA-SHA2-128F</strong> (FIPS 205), the post-quantum signature algorithms</li>
                        <li>A <strong>Composite ML-DSA</strong> algorithm (RFC 10073, experimental), only where the certificate profile lists it by name. The profiles a new install starts with for servers, users and devices list none</li>
                    </ul>
                    <p className="text-ink leading-relaxed mb-2">
                        An algorithm that has one size only, such as Ed25519 or ML-DSA-65, shows no size field.
                    </p>
                    <p className="text-ink leading-relaxed mb-2">
                        A Composite ML-DSA key is one key and one signature made of an ML-DSA half and a classical
                        half, and a signature made with it verifies only when both halves do. It has no size. A CSR you
                        upload may carry one where the two profiles allow the algorithm; a CSR that cannot be read is
                        refused with code MCA-REQ-005, and one whose signature does not verify, in either half, with
                        MCA-REQ-001.
                    </p>
                    <p className="text-ink leading-relaxed">
                        A certificate with a post-quantum or composite key, or one issued by a CA with such a key, is
                        checked only by software that knows the algorithm: few browsers check an ML-DSA one, and none
                        has been tested with SLH-DSA or a composite.
                        Windows autoenrollment refuses a request for a composite key, and SCEP is served only by a
                        CA whose key is RSA. Ask for a composite key only for software you have tested. A post-quantum or composite key the server generated arrives in a
                        PKCS#12 file written with PBES2, AES-256 and an HMAC-SHA-256 MAC, not the older 3DES form, so
                        the program that imports it must read that form.
                    </p>
                </div>
                <div className="border-l-4 border-accent bg-accent-soft p-4 rounded-r mb-3">
                    <h3 className="text-lg font-semibold text-accent-ink mb-2">Your own ML-KEM key</h3>
                    <p className="text-ink leading-relaxed mb-2">
                        An ML-KEM key (FIPS 203) only encrypts keys; it cannot sign, so it cannot sign a CSR. Where the
                        certificate profile offers ML-KEM, <Ui>I Have an ML-KEM Key</Ui> requests a certificate for a key you
                        made yourself, so its private key never reaches the CA. You prove you hold it with a challenge
                        that is specific to ModularCA (no standard defines one outside CMP): paste the public key, the
                        CA encapsulates a secret to it, and you answer with an HMAC under that secret. With OpenSSL 3.5
                        or later, in a POSIX shell:
                    </p>
                    <pre className="bg-sunken rounded p-3 data-mono text-xs overflow-x-auto mb-2">{`openssl genpkey -algorithm ML-KEM-768 -out mlkem-key.pem
openssl pkey -in mlkem-key.pem -pubout -out mlkem-pub.pem
# paste mlkem-pub.pem, get the challenge, save challenge.bin and token.txt, then:
openssl pkeyutl -decap -inkey mlkem-key.pem -in challenge.bin -out secret.bin
openssl dgst -sha256 -mac HMAC -macopt hexkey:$(od -An -v -tx1 secret.bin | tr -d ' \\n') token.txt
rm secret.bin`}</pre>
                    <p className="text-ink leading-relaxed">
                        Paste the 64 hexadecimal characters after <code>=</code> as the proof and submit within ten
                        minutes. A challenge is accepted once. The request is approved and issued like any other; there
                        is no .pfx, because the CA never had the private key: download the certificate from My
                        Certificates.
                    </p>
                </div>
                <div className="bg-sunken rounded p-4 data-mono">
                    POST /api/v1/user/requests<br />
                    POST /api/v1/user/requests/kem/challenge<br />
                    POST /api/v1/user/requests/kem<br />
                    GET /api/v1/user/request-profiles<br />
                    GET /api/v1/user/signing-profiles
                </div>
            </section>

            {/* My Certificates */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">My Certificates</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/certificates
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    View all certificates issued to the current user. Supports filtering by status (all, active,
                    revoked, expired) to quickly locate specific certificates.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>List of issued certificates with status indicators</li>
                    <li>Filter certificates by status: all, active, revoked, or expired</li>
                    <li>View certificate details (subject, SANs, validity, serial number)</li>
                    <li>Download certificate in PEM, DER, or full-chain format</li>
                    <li><Ui>Export PFX</Ui> is shown only on a certificate whose private key the CA has stored with it. A key the server generates today is never stored that way (see below), so a certificate you request now does not show the button. Where it is shown, it gives a PKCS#12 file with the certificate and the key under a password you choose, asks for step-up MFA, and can be used again</li>
                    <li>View certificate expiry dates</li>
                </ul>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <h3 className="text-lg font-semibold text-warn mb-2">MFA Step-Up on a Download with a Private Key</h3>
                    <p className="text-ink leading-relaxed mb-2">
                        Downloading a PKCS#12 / PFX file, which contains the private key, requires MFA step-up
                        verification: you confirm with your second factor before the file downloads. A stolen
                        session alone therefore cannot take a private key.
                    </p>
                    <p className="text-ink leading-relaxed">
                        A key the server generates for a new request is not kept with the certificate. It is
                        held on the request and handed over once: when the certificate is issued, Request Status
                        offers the .pfx download, and the held key is deleted with that download. A second
                        attempt is refused, because the key has been delivered.
                    </p>
                </div>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/user/certificates<br />
                    GET /api/v1/user/certificates/&#123;serial&#125;/file<br />
                    POST /api/v1/user/certificates/&#123;serial&#125;/export
                </div>
            </section>

            {/* Request Status */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Request Status</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/requests
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Follow your certificate requests until they are issued.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>View all submitted requests with current status</li>
                    <li>The status of each request, shown as the server stores it: Pending, PendingApproval, Approved, Issued, Rejected, or Cancelled for a request that was canceled</li>
                    <li>A request is canceled by an operator; this page has no cancel action</li>
                    <li>For a request whose key the server generated: whether the key is held by the CA, ready to download or already delivered, and the one .pfx download once the certificate is issued</li>
                </ul>
                <div className="border-l-4 border-accent bg-accent-soft p-4 rounded-r mb-3">
                    <h3 className="text-lg font-semibold text-accent-ink mb-2">Taking the key encrypted to your ML-KEM certificate</h3>
                    <p className="text-ink leading-relaxed mb-2">
                        Instead of the .pfx, <Ui>Encrypt to my ML-KEM certificate</Ui> delivers the key encrypted to one of
                        your own ML-KEM-768 or ML-KEM-1024 certificates, one you requested with your own key (see
                        Request Certificate). No password travels with the file, so a recording of the session does not
                        give the key away. It is the same one delivery: after either form, the CA no longer holds the key.
                        The file holds the private key only; download the certificate and its chain as usual.
                    </p>
                    <p className="text-ink leading-relaxed mb-2">
                        Few tools open this yet (OpenSSL 3.5 does not), so here is the structure, for an opener of your own:
                    </p>
                    <ul className="list-disc list-inside space-y-1 text-ink mb-2">
                        <li>A DER ContentInfo of type AuthEnvelopedData (RFC 5083, 1.2.840.113549.1.9.16.1.23), version 0, with one recipient: <code>ori [4]</code> of type id-ori-kem (1.2.840.113549.1.9.16.13.3) holding a KEMRecipientInfo (RFC 9629)</li>
                        <li>The KEMRecipientInfo: version 0; rid <code>[0]</code>, your certificate&apos;s subject key identifier; kem, your certificate&apos;s ML-KEM identifier; kemct, the ML-KEM ciphertext; kdf HKDF with SHA-256 (1.2.840.113549.1.9.16.3.28); kekLength 32; no ukm; wrap AES-256 key wrap (2.16.840.1.101.3.4.1.45); encryptedKey, 40 bytes</li>
                        <li>Decapsulate kemct with your private key to the 32-byte shared secret. The key-encryption key is HKDF-SHA-256 with an empty salt over the secret, 32 bytes long, its info the DER of <code>SEQUENCE &#123; AlgorithmIdentifier(AES-256 key wrap), INTEGER 32 &#125;</code> (RFC 9629 CMSORIforKEMOtherInfo). Unwrap encryptedKey with it (RFC 3394) to the 32-byte content key</li>
                        <li>The encrypted content: type id-ct-KP-aKeyPackage (2.16.840.1.101.2.1.2.78.5), AES-256-GCM with a 12-byte nonce and a 16-byte tag (RFC 5084); the tag is the message&apos;s mac. The authenticated attributes carry the content type; the additional authenticated data is their DER encoded as a SET OF (tag 0x31, not the <code>[1]</code> they are stored under)</li>
                        <li>The plaintext is an RFC 5958 asymmetric key package with one OneAsymmetricKey: a PKCS#8 private key, which PEM-encoded is a <code>-----BEGIN PRIVATE KEY-----</code> file</li>
                    </ul>
                    <p className="text-ink leading-relaxed">
                        ModularCA checks its own reader against the worked example of RFC 9936 Appendix C, which uses
                        ML-KEM-512, AES-128 key wrap and AES-128-GCM; a key is never delivered that way: ML-KEM-512 is
                        not accepted as a recipient.
                    </p>
                </div>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/user/requests<br />
                    POST /api/v1/user/requests/&#123;id&#125;/pkcs12<br />
                    POST /api/v1/user/requests/&#123;id&#125;/key-cms<br />
                    GET /api/v1/user/requests/kem-recipients
                </div>
            </section>

            {/* SSH Certificates */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">SSH Certificates</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Routes: /user/request?tab=SSH, /user/certificates?tab=SSH (the old /user/ssh path redirects to the second until 0.5)
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Request, view and download your SSH certificates for server access. SSH has no menu entry of its
                    own: the request form is the SSH tab of Request Certificate, and the list of your SSH certificates
                    is the SSH tab of My Certificates. Both tabs are shown to you when you may request from an SSH CA;
                    without that right the two pages show no tabs.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Request a certificate for your own public key</li>
                    <li>View the SSH certificates issued for you, with their serial, SSH CA, login names and validity</li>
                    <li>Download a certificate again</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Requesting a certificate</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The form is on the SSH tab of Request Certificate; Request New on the SSH tab of My Certificates opens it. It asks for three things:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Your public key:</span> the contents of the .pub file of the key you use, for example <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">~/.ssh/id_ed25519.pub</code>. The private key never leaves your machine.</li>
                    <li><span className="font-semibold">Log in as:</span> the accounts the certificate lets you log in to, called login names (OpenSSH calls them principals). The list holds every login name you hold on the SSH CA and nothing else: your own username where the SSH CA allows it, and each name an administrator granted to you or to a group you are in. Each row says where the name comes from and how long a certificate carrying it may last. A name the chosen profile does not allow is shown but cannot be ticked. If you need an account that is not listed, ask an administrator of the SSH CA to grant it.</li>
                    <li><span className="font-semibold">Valid for:</span> it starts at the most allowed for the names you ticked. A name with a short limit shortens the whole certificate, and the form names it and says how long the certificate could last without it. No certificate outlives a grant that has an end; leave the field empty for one that ends when the grant does.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The SSH CA is asked for only when you may request from more than one, and a profile only when there is
                    a real choice. Only profiles for user certificates, and profiles that serve either type, are offered:
                    a profile for host certificates is never one of the choices. &ldquo;Your name in host logs&rdquo; is your username. The CA writes it into the certificate and it
                    cannot be changed: every host records it with each login, whichever account you use. The form shows the
                    line a host will write, for example when alice logs in as root:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3 overflow-x-auto">
                    <pre className="text-ink">{`Accepted publickey for root from 192.0.2.10 port 51122 ssh2: ED25519-CERT SHA256:[key] ID alice (serial 8841) CA ED25519 SHA256:[CA key]`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    This is how a shared account works: several people may log in as
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> deploy</code> or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">root</code>,
                    each with their own key and their own certificate, and the host log still names the person.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    After signing, the certificate opens on its own page with Copy and Download. Save it beside the private key,
                    under the key file&apos;s name with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">-cert.pub</code> added:
                    for <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">~/.ssh/id_ed25519</code> that is
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> ~/.ssh/id_ed25519-cert.pub</code>. ssh then presents it by
                    itself. The certificate also appears on the SSH tab of My Certificates, where it can be downloaded again. A certificate an
                    administrator signs for you appears there too.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    If you hold no login name on an SSH CA, the form says so: an administrator of the SSH CA has to grant
                    one, or turn on logging in as your own username. Your certificates are revoked when a login name they
                    carry is taken from you, and all of them when your account is disabled or renamed. Those on an SSH CA are
                    also revoked when you may no longer request from it.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Through the API</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GET /api/v1/user/ssh/request-options</code> answers what the form shows: the name the CA will write, and per SSH CA your login names and the profiles you can request with</li>
                    <li>A request names at least one login name in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">principals</code>, each one you hold; a name you do not hold is refused with 400, naming it</li>
                    <li>A request must not send <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keyId</code>: the CA writes it, and a value other than your username is refused with 400</li>
                    <li>The certificate carries exactly the extensions the profiles and your request name. None is added by default, so a certificate that names no permit-pty opens no interactive shell. Ask your administrator to add the permits you need to the signing profile</li>
                    <li>When signing is unavailable the answer is 503 with the reason in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">error</code>: the signer is locked (try again shortly), or the SSH CA key is awaiting import into the signer (an administrator has to act)</li>
                    <li>When the certificate itself is refused the answer is 400, with the reason in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">error</code> or, for a login name or a validity that is not allowed, in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">detail</code></li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/user/ssh/request-options<br />
                    POST /api/v1/user/ssh/sign-user<br />
                    GET /api/v1/user/ssh/certificates<br />
                    GET /api/v1/user/ssh/certificates/&#123;id&#125;/download
                </div>
            </section>

            {/* Trusted CAs */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Trusted CAs</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/authorities
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    View information about the Certificate Authorities available in the deployment. Provides
                    CA certificates for trust configuration. The page says to install and trust the root CA
                    certificate; intermediate CA certificates are for building chains, so clients need not
                    install them, but a server using a certificate from one must send it with its own. A CA&apos;s
                    details say which it is. A certificate is a Root only when the server finds it signed by
                    its own key; a re-keyed root&apos;s link certificates, which carry the root&apos;s name as
                    issuer and subject, show as Link and are not to be installed as roots.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>List of available CAs the user can request certificates from</li>
                    <li>The SHA-256 fingerprint of each CA certificate, with a Copy button, to compare before installing a download</li>
                    <li>Download the root CA certificate for trust store installation, and intermediate certificates where a chain file needs them</li>
                    <li>View CA certificate details and chain</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/user/authorities
                </div>
            </section>

            {/* ACME */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">ACME</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/acme
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    <ConsoleLink to="/user/acme">ACME</ConsoleLink>, under CA Information, is where a signed-in
                    person finds what to give an ACME client, so that a server can request and renew its own
                    certificate. It lists the CAs that offer ACME to you. Until 0.4.6 this was a public page; it
                    now needs sign-in.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Choose the Certificate Authority, when more than one offers ACME to you</li>
                    <li><Ui>Directory URL</Ui>, with a Copy button: the one address an ACME client needs</li>
                    <li><Ui>Endpoints</Ui>: the addresses that directory lists, read from the directory itself</li>
                    <li><Ui>Client Configuration</Ui>: example commands for certbot, acme.sh and win-acme with the directory URL filled in</li>
                    <li>A notice when the CA requires external account binding: the client then needs an EAB key ID and HMAC key from an administrator, and is refused without them</li>
                    <li>When no CA offers ACME to you, the page says so; an administrator enables ACME for a CA</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    The client must trust the certificate this server presents. If a CA of this instance issued
                    it, install and trust the root CA certificate it chains to, from{' '}
                    <ConsoleLink to="/user/authorities">Trusted CAs</ConsoleLink>, in the trust store of the client
                    first. Intermediate CA certificates are for building chains and do not need to be installed.
                </p>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/user/acme
                </div>
            </section>

            {/* My Security */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">My Account</h2>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    Route: /user/account&nbsp;&nbsp;(the old /user/security opens it)
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Your own account: its details, its security settings and its badges. Sensitive operations
                    under Security require MFA step-up verification to prevent unauthorized changes.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Change password (requires MFA step-up)</li>
                    <li>Enroll or manage TOTP authenticator app</li>
                    <li>Remove TOTP authenticator (requires MFA step-up; signs the account out everywhere)</li>
                    <li>Register WebAuthn/FIDO2 security keys</li>
                    <li>Remove WebAuthn security keys (requires MFA step-up; signs the account out everywhere)</li>
                    <li>Revoke mTLS credentials (requires MFA step-up; signs the account out everywhere)</li>
                    <li>Sign out, which ends every session of the account on every device</li>
                </ul>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <h3 className="text-lg font-semibold text-warn mb-2">MFA Step-Up on Security Operations</h3>
                    <p className="text-ink leading-relaxed">
                        Password changes, TOTP removal, WebAuthn key removal, and mTLS credential revocation
                        all require you to confirm with your second factor before the operation proceeds.
                        This prevents an attacker with a stolen session from locking the real user out or
                        downgrading their security posture.
                    </p>
                </div>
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
                        The User UI includes the same authentication flow as the Management Console:
                    </p>
                    <ul className="list-disc list-inside space-y-1 text-ink mt-2">
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/login</code> — Login form, shared with the management console</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/claim</code> — Claim an account with a one-time claim token and set its password</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-setup</code> — First-time MFA enrollment</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-verify</code> — MFA challenge verification</li>
                        <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/mfa-callback</code> — WebAuthn callback handler</li>
                    </ul>
                </div>
            </section>
        </div>
    );
}
