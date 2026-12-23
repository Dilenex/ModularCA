import { Diagram, Edge, Label, Node, Sequence } from '../components/Diagrams';

export default function CertIssuanceFlow() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Certificate Issuance Flow
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                A certificate is issued along one of several paths: a request made in the management console or
                in self-service that an operator approves where required and issues; enrollment through a
                protocol (ACME, EST, SCEP, CMP, Windows autoenrollment); the public enrollment page with an
                enrollment credential; cert-manager; and reissue, one at a time or in
                bulk. Every path goes through the same profile checks and the same signer.
            </p>

            {/* Core Flow */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Core Issuance Pipeline</h2>
                <Diagram
                    label="The path of a certificate request: request, approval when the profile requires it, issuance checks, signing, storage. Approval and the checks can each end it."
                    width={882} height={198} minWidth={720}
                    caption={<>
                        A request arrives from the console, the API or an enrollment protocol. When its request
                        profile requires approval it waits for the approvals it needs, and a rejected request ends
                        there. Issuance then holds the request to its profiles, the certificate quota of the CA,
                        the state of the CA and its space, the certificate policy and the name constraints, and
                        refuses with the reason when one of them fails. The signer signs with the key of the
                        issuing CA, records the certificate in its journal, and the certificate is stored. After that
                        it is sent to Certificate Transparency logs, where those are set up, and written to the audit log.
                    </>}>
                    <Node cx={89} y={14} title="Request" sub="console, API, protocol" w={150} />
                    <Edge d="M164 41 H188" />
                    <Node cx={265} y={14} title="Approval" sub="if the profile asks" w={150} />
                    <Edge d="M340 41 H364" />
                    <Node cx={441} y={14} title="Issuance checks" sub="profiles, quota, names" w={150} />
                    <Edge d="M516 41 H540" />
                    <Node cx={617} y={14} title="Signer" sub="signs, then journals it" w={150} />
                    <Edge d="M692 41 H716" />
                    <Node cx={793} y={14} title="Stored" sub="then CT and audit" w={150} />
                    <Edge d="M265 68 V128" />
                    <Label x={273} y={102} anchor="start">rejected</Label>
                    <Node cx={265} y={130} title="Rejected" sub="no certificate" tone="leaf" w={150} />
                    <Edge d="M441 68 V128" />
                    <Label x={449} y={102} anchor="start">a check fails</Label>
                    <Node cx={441} y={130} title="Refused" sub="the error says why" tone="leaf" w={150} />
                </Diagram>
            </section>

            {/* Step-by-step */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Detailed Steps</h2>

                <h3 className="text-lg font-semibold text-ink mb-2">1. CSR Submission</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The process begins with a Certificate Signing Request (CSR). This can arrive through
                    several channels:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>Management Console:</strong> Request Certificate, at /admin/certificates/request. This makes a request; it is issued from Certificate Requests</li>
                    <li><strong>Self-service:</strong> Request Certificate, at /user/request. Every self-service request waits for an operator of the CA to approve it where its profile requires that, and to issue it</li>
                    <li><strong>REST API:</strong> POST /api/v1/user/requests or POST /api/v1/user/requests/upload makes a request for yourself; POST /api/v1/admin/certificates/issue issues one that is waiting</li>
                    <li><strong>ACME:</strong> the CSR arrives when the client finalizes its order</li>
                    <li><strong>EST:</strong> the CSR arrives at /.well-known/est/&lt;ca-label&gt;/simpleenroll</li>
                    <li><strong>SCEP:</strong> the CSR arrives wrapped in PKCS#7</li>
                    <li><strong>CMP:</strong> the request arrives as a certificate request message</li>
                    <li><strong>Windows autoenrollment:</strong> a domain-joined machine or user enrolls through a certificate template, which names the profiles</li>
                    <li><strong>Public enrollment page:</strong> an enrollment credential&apos;s link or QR code opens a page for pasting a CSR (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/public/enroll/&#123;token&#125;</code>); it issues under the profiles the credential names</li>
                    <li><strong>cert-manager:</strong> with an API key, at POST /api/v1/integration/cert-manager/sign</li>
                    <li><strong>Integration API:</strong> reads, renews and revokes certificates with an API key. It does not issue a new certificate in this release</li>
                    <li><strong>Reissue and bulk reissue:</strong> a new certificate over the same key, for one certificate from its page, or for many from a CA&apos;s Issued Certificates tab</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">2. Request Approval</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Whether a request needs approval is a setting of the request profile it was made under:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>Approval required:</strong> the request waits on the Certificate Requests page and is refused at issuance until it has the approvals it needs</li>
                    <li><strong>No approval required:</strong> the request is pending, and an operator of the CA can issue it as it is</li>
                    <li><strong>A child profile</strong> cannot switch off the approval its parent profile requires</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">3. Profile Resolution and Validation</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The effective profile is resolved
                    by <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ProfileResolutionService</code>,
                    which merges a child profile with its inherited parent. When inheritance is enabled, the
                    child can only impose equal or stricter constraints -- looser overrides are rejected during
                    inheritance validation. Three profile types participate: certificate profiles (extensions, validity,
                    key constraints), request profiles (approval mode, DN rules, SAN rules), and signing profiles
                    (CA binding, algorithm restrictions).
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>The key itself must be one the system accepts (see the algorithm sections below). Its algorithm must be allowed by the certificate profile and by the signing profile; its size and the signature algorithm by the certificate profile. An empty list in a profile allows everything the system accepts</li>
                    <li>The per-CA certificate limit is checked
                        via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">IQuotaService</code> (skipped for infrastructure certificates)</li>
                    <li>The CA, its space and every CA above it must be enabled, and the spaces of those CAs too: a disabled CA or space stops the CAs beneath it from issuing</li>
                    <li>The certificate profile must be in the issuing CA&apos;s scope (unbound, the CA&apos;s space&apos;s, or bound to the CA)
                        via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertProfileScope</code></li>
                    <li>A profile marked as a CA profile is refused for an end-entity certificate</li>
                    <li>A request that names no validity gets the certificate profile&apos;s Default validity, held within its shortest and longest. On an end-entity profile an empty default means 365 days, capped by the profile&apos;s longest. A new install sets 365 days on each built-in end-entity profile whose longest allows it</li>
                    <li>The requested validity must not be over the certificate profile&apos;s maximum (one year when the profile sets none), nor under its minimum</li>
                    <li>The validity is then shortened to the ceiling of the space or the instance, and to end five minutes before the issuing CA&apos;s certificate does, with a warning. A validity shortened that way is checked against the profile&apos;s minimum again</li>
                    <li>Subject and SAN overrides are validated again, and the final names are held to the request profile&apos;s rules</li>
                    <li>SANs are DNS names, IP addresses, URIs, email addresses and UPNs. A wildcard needs a certificate profile that allows wildcards</li>
                    <li>System-wide certificate policy rules are evaluated
                        via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ICertPolicyService</code>: an error refuses the request, a warning is logged</li>
                    <li>The names are checked against the name constraints of every CA in the path, up to the root (RFC 5280 section 4.2.1.10)</li>
                    <li>Extended key usages are the certificate profile&apos;s, less any the signing profile does not allow. Key usage comes from the certificate profile</li>
                    <li>Where the instance or the issuing CA&apos;s space is in PQC Only mode, a key that is not post-quantum is refused with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MCA-POL-002</code>, and an issuing CA, or a CA above it, whose key is not post-quantum with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MCA-POL-003</code>. A profile of such a scope saved with a classical algorithm added is refused with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MCA-POL-006</code>. Each refusal starts with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">[PqcOnly]</code>. The console&apos;s own Web TLS certificate is the one exception: it may keep an RSA or ECDSA key</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">4. CA Signing</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The signer signs the certificate with the private key of the issuing CA. CA keys are
                    kept by the signer, in its keystore files or in an HSM, and the rest of the product asks
                    the signer to sign and never reads a CA key. The signer also writes what it signed into its
                    journal. At every start each node asks the signer for the certificate records the journal holds,
                    and writes back any certificate the database has lost: it is marked &ldquo;restored&rdquo; and audited
                    as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertificateRestoredFromJournal</code>. The
                    certificate includes:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>Subject from the validated CSR (with optional subject/SAN overrides applied)</li>
                    <li>Extensions from the effective profile (key usage, EKU, basic constraints)</li>
                    <li>Authority Information Access (AIA) pointing to OCSP and CA issuer</li>
                    <li>CRL Distribution Points</li>
                    <li>Subject Key Identifier and Authority Key Identifier</li>
                    <li>Certificate Policies OIDs and qualifier URLs</li>
                    <li>A positive serial number of 128 random bits. ModularCA stores and shows a serial as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">openssl x509 -serial</code> prints it: upper-case hex in whole octets (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">02C06F</code>, not <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">2C06F</code>). A serial you type or send is accepted in either form, in any case, with or without colons</li>
                    <li>RSA signature padding mode (PSS by default, configurable to PKCS#1 v1.5
                        via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertPolicy.RsaSignaturePadding</code>)</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">5. Storage, CT Submission, and Audit</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The signed certificate is stored in the database by itself; the chain to its root is built
                    when a download or a protocol asks for it. If Certificate Transparency is configured, the certificate is
                    submitted to CT logs in the background, which never holds up issuance. A unified{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertificateIssued</code> audit
                    entry is created regardless of issuance path (Management Console, REST API, ACME, EST, SCEP, CMP),
                    providing a single source of truth. A reissue also writes{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertificateReissued</code>. A private key the server generated is not stored with
                    the certificate: it stays held on the request until its one download, as Server-Side Key
                    Generation describes below.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">6. Reissuance</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Certificate reissuance creates a new certificate over the same key with the same subject and SANs (or overrides)
                    while revoking the previous certificate with reason <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Superseded</code>.
                    The revocation uses the full revocation pipeline (CRL trigger, audit, notifications). Reissuance
                    requires step-up MFA
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">reissue-cert</code> operation).
                </p>
            </section>

            {/* Protocol Flows */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Protocol Enrollment Flows</h2>

                <h3 className="text-lg font-semibold text-ink mb-2">ACME (RFC 8555)</h3>
                <Sequence
                    label="An ACME client obtaining a certificate: directory, account, order, authorization, challenge, finalize, download."
                    actors={['ACME client', 'ModularCA']} colWidth={300}
                    steps={[
                        { from: 0, to: 1, text: 'GET directory' },
                        { from: 1, to: 0, reply: true, text: '200 endpoint URLs' },
                        { from: 0, to: 1, text: 'POST new-account', sub: 'account key, and EAB if required' },
                        { from: 1, to: 0, reply: true, text: '201 account' },
                        { from: 0, to: 1, text: 'POST new-order', sub: 'identifiers' },
                        { from: 1, to: 0, reply: true, text: '201 order', sub: 'with its authorizations' },
                        { from: 0, to: 1, text: 'POST authz/{id}' },
                        { from: 1, to: 0, reply: true, text: '200 challenges', sub: 'http-01, dns-01' },
                        { from: 0, to: 1, text: 'POST challenge/{id}', sub: 'the answer is in place' },
                        { from: 1, to: 0, reply: true, text: '200 challenge, processing' },
                        { at: 1, note: 'Validate over HTTP or DNS', sub: 'in the background' },
                        { from: 0, to: 1, text: 'POST order/{id}', sub: 'repeated until the order is ready' },
                        { from: 0, to: 1, text: 'POST order/{id}/finalize', sub: 'the CSR' },
                        { at: 1, note: 'Issuance checks, then sign' },
                        { from: 1, to: 0, reply: true, text: '200 order', sub: 'with the certificate address' },
                        { from: 0, to: 1, text: 'POST cert/{id}' },
                        { from: 1, to: 0, reply: true, text: '200 PEM chain' },
                    ]}
                    caption={<>
                        Every address is under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/acme/&lt;ca-label&gt;/</code>, and
                        every POST is signed with the account key and carries a fresh nonce. The client reads the directory,
                        registers an account (with an external account binding when the CA requires one), and
                        opens an order for its names. For each name it reads the authorization, puts the answer
                        to an http-01 or dns-01 challenge in place and tells the server, which validates in the
                        background while the client polls the order. Once the order is ready the client sends
                        the CSR to finalize; the request goes through the same issuance checks as any other, and
                        the client downloads the chain.
                    </>} />
                <p className="text-ink leading-relaxed mb-3">
                    A client is given one address, the directory of the CA:{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">https://&lt;ca-host&gt;:&lt;https-port&gt;/acme/&lt;ca-label&gt;/directory</code>.
                    The ACME page of the console shows it for each CA that offers ACME, with the port left out when it
                    is 443. ModularCA offers the http-01 and dns-01 challenges. The client must also trust the
                    certificate this instance presents: where a CA of the instance issued it, give the client that
                    root CA certificate. With acme.sh, which answers the http-01 check itself in standalone mode:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3 overflow-x-auto">
                    <pre className="text-ink">{`acme.sh --issue --standalone \\
  --server https://<ca-host>:<https-port>/acme/<ca-label>/directory \\
  --ca-bundle <path-to>/root.pem \\
  -d <host.example.com>`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Where the CA requires external account binding, new-account refuses a client that brings none.
                    Register the account first, with the key ID and the HMAC key of an EAB key that an
                    administrator created, then issue as above. An EAB key registers one account.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4 overflow-x-auto">
                    <pre className="text-ink">{`acme.sh --register-account \\
  --server https://<ca-host>:<https-port>/acme/<ca-label>/directory \\
  --ca-bundle <path-to>/root.pem \\
  --eab-kid <key-id> \\
  --eab-hmac-key <hmac-key>`}</pre>
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">EST (RFC 7030)</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Enrollment over Secure Transport. A client enrolls with HTTP Basic authentication or with
                    a client certificate, and each CA&apos;s protocol settings decide what it accepts. The CA
                    certificates and the CSR attributes are served without credentials.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Where a CA&apos;s EST takes a password, an enrollment request without one, or with one that
                    is refused, is answered 401 with a <code>WWW-Authenticate: Basic</code> challenge (RFC 7030
                    section 3.2.3). A client may send its password with the first request or wait for the
                    challenge. Refused passwords count toward the account&apos;s lockout, as at sign-in.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    GET  /.well-known/est/&lt;ca-label&gt;/cacerts&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;-- the CA certificates<br />
                    GET  /.well-known/est/&lt;ca-label&gt;/csrattrs&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;-- the CSR attributes<br />
                    POST /.well-known/est/&lt;ca-label&gt;/simpleenroll&nbsp;&nbsp;-- submit a CSR (PKCS#10)<br />
                    POST /.well-known/est/&lt;ca-label&gt;/simplereenroll -- renew a certificate
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">SCEP (RFC 8894)</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Simple Certificate Enrollment Protocol is used primarily by network devices. Requests
                    are wrapped in PKCS#7 CMS envelopes for confidentiality and authenticity.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    GET  /scep/&lt;ca-label&gt;?operation=GetCACert<br />
                    GET  /scep/&lt;ca-label&gt;?operation=GetCACaps<br />
                    POST /scep/&lt;ca-label&gt;?operation=PKIOperation&nbsp;&nbsp;-- PKCS#7 CSR envelope
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    SCEP runs only on a CA whose key is RSA; for any other CA these addresses answer 409 with
                    the reason. SCEP is classical only: the client encrypts its request to the CA certificate with
                    RSA key transport, so there is no post-quantum path, and a Composite ML-DSA CA with an RSA half
                    is refused like every other. Devices that have to enroll at an ML-DSA, SLH-DSA or composite CA
                    should move to EST or CMP.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    GetCACert answers with the CA certificate alone for a root, and with the CA certificate and the
                    certificates above it for any other CA. Some clients encrypt their request to every certificate
                    in that answer and stop at one whose key is not RSA, as micromdm&apos;s <code>scepclient</code> does
                    for an RSA issuing CA under an ECDSA or post-quantum root. Tell such a client which certificate
                    is the CA&apos;s, by its SHA-256 fingerprint: for <code>scepclient</code>,{' '}
                    <code>-ca-fingerprint</code>. The CA&apos;s page in the console shows it as the SHA-256 thumbprint.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A device may keep one transaction id for one key, as clients that derive the id from the key do.
                    A renewal signed with the certificate an exchange issued may carry that exchange&apos;s id; any
                    other request that repeats an id within ten minutes is refused as a replay.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The answer is encrypted too (RFC 8894 section 3.3.2). A certificate that a PKCSReq, a RenewalReq or a
                    poll (GetCertInitial) collects comes as a certs-only PKCS#7 inside an EnvelopedData encrypted to the
                    certificate the device signed its message with: its self-signed certificate on first enrollment, the
                    certificate it renews on renewal.
                </p>
                <ul className="list-disc pl-5 space-y-1 text-ink mb-3">
                    <li>An RSA key of at least 2048 bits receives the content key by RSA key transport (PKCS#1 v1.5), as every SCEP client expects</li>
                    <li>A P-256, P-384 or P-521 key receives it by ECDH key agreement (RFC 5753, ephemeral-static, a SHA-2 KDF and AES key wrap). RFC 8894 describes a password recipient for such a key instead, which no renewal or poll could use</li>
                    <li>The content is encrypted with AES-CBC, of the key size the device used for its own request when that was AES, and AES-128 otherwise. GetCACaps lists <code>AES</code>; DES and triple DES are never used for an answer</li>
                    <li>A message signed with any other key (a shorter RSA key, another curve, Ed25519, Ed448, ML-DSA, SLH-DSA, composite) cannot receive an encrypted answer, so it is refused with <code>badAlg</code> before anything is stored or issued. A device whose own key is of that kind can sign its SCEP messages with an RSA certificate of its own</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Such a split enrollment works only when the certificate is issued at once. A poll is accepted only when
                    it is signed with the key the certificate is for, and that key cannot receive the answer. So where the
                    request profile requires approval, the request is refused with <code>badAlg</code> before an approver
                    sees it. The certificate it gets cannot be renewed over SCEP either, because a renewal is signed with
                    the certificate being renewed. Renew it over EST, or enroll again.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A CA that is disabled, or in a disabled space, stops issuing but keeps answering SCEP while SCEP is
                    on for it: GetCACert and GetCACaps (the same list), and polls for requests it already holds. A
                    PKCSReq or RenewalReq there is refused with <code>badRequest</code>. GetCACert and GetCACaps for such
                    a CA whose key is not RSA, or that has SCEP off, answer 400 as for a CA that does not exist, not
                    409 with the reason.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">CMP (RFC 4210)</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Certificate Management Protocol supports initialization requests, certificate requests,
                    key update requests, and revocation. Uses ASN.1-encoded PKI messages.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    POST /cmp/&lt;ca-label&gt;&nbsp;&nbsp;-- PKIMessage (ir, cr, kur, rr)
                </div>
            </section>

            {/* Issuance Modes */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Issuance Modes</h2>
                <p className="text-ink leading-relaxed mb-3">
                    A request brings its own key as a CSR, or asks the server to generate one. Whether it
                    then waits for approval is set by its request profile.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">CSR-Based Issuance</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The user or admin uploads a PKCS#10 Certificate Signing Request generated externally.
                    The private key never leaves the requester's system.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>A request made in the management console or through the REST API</li>
                    <li>A self-service request made in the console or through the REST API</li>
                    <li>Protocol-based enrollment (ACME, EST, SCEP, CMP)</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Server-Side Key Generation</h3>
                <p className="text-ink leading-relaxed mb-3">
                    When the client cannot generate a key pair (or chooses not to), ModularCA generates
                    the key pair on the server and creates a CSR from it. The key is held on the request,
                    protected by ASP.NET Core Data Protection, until the certificate is issued and downloaded
                    with the key as one PKCS#12 file. It is then deleted.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A requester uses the self-service addresses: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/requests/request-with-key</code> makes the
                    request, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/requests/&#123;id&#125;/pkcs12</code> downloads the certificate and key once.
                    An operator uses <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/certificates/issue-with-key</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/requests/&#123;id&#125;/pkcs12</code>, as drawn below. Your own certificates are renewed with
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/certificates/&#123;serial&#125;/renew</code> and revoked with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/certificates/&#123;serial&#125;/revoke</code>.
                </p>
                <Sequence
                    label="Server-side key generation: the request that makes the key, and the one download that hands it over."
                    actors={['Console', 'ModularCA']} colWidth={300}
                    steps={[
                        { from: 0, to: 1, text: 'POST certificates/issue-with-key', sub: 'profiles, subject, SANs, key type' },
                        { at: 1, note: 'Generate the key and a CSR', sub: 'hold the key on the request' },
                        { from: 1, to: 0, reply: true, text: '200 requestId, csr', sub: 'keyHeld: true' },
                        { divider: 'later, once the request is approved and issued' },
                        { from: 0, to: 1, text: 'POST requests/{id}/pkcs12', sub: 'password, X-MFA-Token' },
                        { at: 1, note: 'Build the PKCS#12', sub: 'delete the held key in the same save' },
                        { from: 1, to: 0, reply: true, text: '200 application/x-pkcs12' },
                    ]}
                    caption={<>
                        Both addresses are the operator&apos;s, under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/api/v1/admin/</code>. The
                        first request makes the key pair and a CSR on the server and answers with a request, not a
                        certificate: the key is held on that request, wrapped with Data Protection and never put
                        in the keystore. The request is then approved and issued like any other. One download,
                        with a password and step-up MFA, returns the certificate, its chain and the key as a
                        PKCS#12 file, and deletes the held key in the same save.
                    </>} />
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Security note:</span> The CA holds the generated key only
                        until the certificate is issued and the .pfx is downloaded once; a second download reports the
                        date the key left. The key still crosses the network in that file, so always use TLS, and prefer
                        client-side key generation with CSR upload where the client can do it.
                    </p>
                </div>

                <h3 className="text-lg font-semibold text-ink mt-4 mb-2">Approval Modes</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Each request profile says whether requests made under it require approval. What that
                    means depends on how the request arrived:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>Console and API requests, approval not required:</strong> the request is stored
                        as Pending. Nothing issues it by itself: an operator of the CA issues it from Certificate
                        Requests, with no approval step in between.</li>
                    <li><strong>Console and API requests, approval required:</strong> the request is stored as
                        Pending Approval and is refused at issuance until it has been approved.</li>
                    <li><strong>Enrollment protocols, approval not required:</strong> the certificate is issued
                        in the same exchange, once the request has passed its checks.</li>
                    <li><strong>Enrollment protocols, approval required:</strong> the request is stored and waits
                        for an approver, who is notified; the client is told to come back for it.</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mt-4 mb-2">Where the Request Profile Is Enforced</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A request records the request profile it was made under, and the server holds it to that
                    profile three times: when it is submitted, when it is approved and when it is issued. Each
                    time the names checked are the ones the certificate would carry, with any subject or SAN
                    override applied, so an override cannot carry a name past the profile.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>Console and API requests</strong> must name a request profile
                        (<code>requestProfileId</code>); one without is refused. The certificate profile must be
                        the request profile's default or in its allowed list. A request profile that names no
                        certificate profile takes any for an operator and cannot be used for self-service.</li>
                    <li><strong>Fixed and default values</strong> are supplied by the server: a field the profile
                        fixes carries the fixed value, and a field it gives a default for carries the default when
                        the request left it out. This applies to the enrollment protocols as well.</li>
                    <li><strong>Subject alternative names:</strong> a type the profile does not list is refused,
                        and a profile that lists no type allows none.</li>
                    <li><strong>A changed profile</strong> applies to requests still waiting: one that no longer
                        satisfies it is refused at approval or issuance with the reason. A request profile cannot
                        be deleted while requests are waiting under it.</li>
                    <li><strong>Not covered:</strong> automatic renewals, the API-key integration route and
                        requests stored before this version carry no request profile and are not checked
                        against one.</li>
                </ul>
            </section>

            {/* Key algorithms */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Key Algorithms, Post-Quantum Included</h2>
                <p className="text-ink leading-relaxed mb-3">
                    One system-wide list decides which keys ModularCA accepts at all, for a CA&apos;s key and for
                    the key in a certificate request alike. The profiles then narrow it: a key is accepted only
                    when the certificate profile and the signing profile both allow it.
                </p>
                <div className="overflow-x-auto mb-4">
                    <table className="min-w-full text-sm text-ink">
                        <thead>
                            <tr className="border-b border-line-strong">
                                <th className="text-left py-2 pr-4 font-semibold">Algorithm</th>
                                <th className="text-left py-2 font-semibold">Accepted</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 font-semibold">RSA</td>
                                <td className="py-2">2048, 3072, 4096, 7680 and 8192 bits. A new CA key is at least 3072. Signatures use PSS padding by default, or PKCS#1 v1.5 with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertPolicy.RsaSignaturePadding</code></td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 font-semibold">ECDSA</td>
                                <td className="py-2">P-256, P-384 and P-521</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 font-semibold">Edwards curves</td>
                                <td className="py-2">Ed25519 and Ed448. Neither is post-quantum</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 font-semibold">ML-DSA (FIPS 204)</td>
                                <td className="py-2">ML-DSA-44, ML-DSA-65 and ML-DSA-87</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 font-semibold">SLH-DSA (FIPS 205)</td>
                                <td className="py-2">The twelve parameter sets: SHA2 and SHAKE, at 128, 192 and 256 bits, each in a fast (F) and a small (S) form</td>
                            </tr>
                            <tr>
                                <td className="py-2 pr-4 font-semibold">Composite ML-DSA (RFC 10073), experimental</td>
                                <td className="py-2">The eighteen algorithms of the RFC, each by its name without <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">id-</code>, such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-ECDSA-P384-SHA512</code>. No size. A new CA key may not have an RSA half under 3072 bits</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                <h3 className="text-lg font-semibold text-ink mb-2">What is offered where</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>A new CA in the console</strong> (New certificate authority under Authorities): RSA, ECDSA, Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87 and, of SLH-DSA, the six SHA2 sets (128F, 128S, 192F, 192S, 256F, 256S). The form marks the three S sets as high compute, because a key and every signature made with it take seconds, and warns that few systems can validate a post-quantum certificate yet. From 0.5.0 it also lists six Composite ML-DSA algorithms under Composite ML-DSA (experimental): ML-DSA-65 with ECDSA P-256 or P-384, ML-DSA-87 with ECDSA P-384, ML-DSA-65 with Ed25519, and ML-DSA-65 with RSA 3072 or 4096 (PSS)</li>
                    <li><strong>The first CA in the setup wizard:</strong> RSA, ECDSA, Ed25519, ML-DSA and, of SLH-DSA, the same six SHA2 sets. From 0.5.0 it also offers the six composites, under Composite ML-DSA (experimental). The wizard does not offer Ed448</li>
                    <li><strong>The API</strong> accepts every key on the list above for a new CA but Ed448: from 0.5.0 a new CA with an Ed448 key is refused with 400, in the console, the API, a key ceremony and a bootstrap file. A CA that already has such a key keeps issuing. A composite whose RSA half is under 3072 bits is refused for a new CA too</li>
                    <li><strong>A CA key on an HSM</strong> (PKCS#11) can be RSA, ECDSA, Ed25519 or Ed448. ML-DSA, SLH-DSA and Composite ML-DSA keys are software keys only</li>
                    <li><strong>A request with its own key</strong> (a CSR) may carry any key on the list that the two profiles allow. The signing profile made with each CA and the profile editor list the twelve sets of SLH-DSA: the six SHA2 sets and, from 0.5.0, the six SHAKE sets. The certificate profiles a new install starts with for servers, users and devices list one, SLH-DSA-SHA2-128F; add another set to a profile to issue with it. The same holds for Composite ML-DSA: the signing profile made with each CA lists the six composites the console offers, and those certificate profiles list none as a key until an administrator adds one</li>
                    <li><strong>A profile that already exists is not changed.</strong> One made by a version before 0.5.0 lists SLH-DSA-SHA2-128F as its only SLH-DSA set. Because an intermediate CA&apos;s key is checked against its parent&apos;s signing profile and the CA certificate profile, an intermediate with another set is refused under such a parent until an administrator adds the set to both profiles. A profile made before 0.5.0 lists no composite, so a composite intermediate is refused there with code MCA-PRF-000 until the parent&apos;s signing profile and the CA certificate profile (its key algorithms and its signature algorithms) list the algorithm. A root is checked against no profile</li>
                    <li><strong>A key the server generates</strong> is one of RSA 2048, 3072, 4096, 7680 or 8192, ECDSA P-256, P-384 or P-521, Ed25519, Ed448, ML-DSA-44, ML-DSA-65, ML-DSA-87 or SLH-DSA-SHA2-128F, and the request form offers only those the chosen profiles allow. From 0.5.0 a Composite ML-DSA key, and any of the other eleven SLH-DSA sets, is offered as well, exactly when the certificate profile lists the algorithm by name. The key a form starts on is the first one the profiles allow, or ML-DSA-65 where they allow it once the instance&apos;s default key family (Settings, Certificate Policy) is PostQuantum</li>
                    <li><strong>SCEP</strong> is served only by a CA whose key is RSA, and a CA with any other key starts with SCEP off</li>
                    <li><strong>Key usages follow the key.</strong> A certificate profile lists the usages its certificates carry, and the profiles a new install starts with list keyEncipherment. From 0.5.0 an end-entity certificate leaves out the usages its key cannot perform: keyEncipherment and dataEncipherment for every key but RSA, and keyAgreement as well for Ed25519, Ed448, ML-DSA and SLH-DSA. A profile whose usages leave such a key none is refused with MCA-CFG-024</li>
                    <li><strong>The timestamp service</strong> of a CA whose key is Ed448, made before 0.5.0, answers every request with a rejection: its timestamp certificate has an Ed448 key, and this version cannot sign a timestamp token with one</li>
                    <li><strong>The Web TLS certificate</strong> of the instance is reissued and renewed with an RSA, ECDSA or ML-DSA key only</li>
                    <li><strong>On Windows</strong> the platform cannot check a chain signed with Ed25519 or Ed448, so certificate sign-in, mTLS, EST re-enrollment and SCEP renewal refuse a certificate of such a CA and name the algorithm</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">Post-quantum and Composite ML-DSA</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A Composite ML-DSA key (RFC 10073, from 0.5.0) is one key made of an ML-DSA half and a classical
                    half, and its signature is one value holding both signatures. Wherever ModularCA verifies one, on
                    a certificate, a CRL, an OCSP request or a certificate request, both halves must verify. The
                    name, such as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MLDSA65-ECDSA-P384-SHA512</code>, is
                    the key algorithm and the signature algorithm, and there is no separate size. Composite ML-DSA
                    is experimental.
                </p>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Warning:</span> Few browsers validate a certificate chain
                        signed with ML-DSA, and none has been tested with SLH-DSA or a composite. A client that does
                        not know the composite algorithm cannot check the certificate at all: RFC 10073 gives no
                        backward compatibility.
                    </p>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>What works under a composite CA:</strong> issuance for classical, ML-DSA and composite subject keys, full and delta CRLs, OCSP, renewal of the CA certificate, reissue, revocation, and enrollment over ACME, EST and CMP, which a client reaches over the instance&apos;s Web TLS certificate</li>
                    <li><strong>The connection is not the CA&apos;s.</strong> A client reaches ACME, EST and CMP over the instance&apos;s Web TLS certificate, whatever CA it enrolls at. Keep that certificate under a CA with a classical chain</li>
                    <li><strong>TLS handshakes on Windows.</strong> Measured on Windows 11 (Schannel, .NET 10): a handshake fails inside the operating system&apos;s TLS stack when a peer&apos;s certificate is signed by an ML-DSA or composite CA. Mutual TLS, certificate sign-in and EST with a client certificate therefore do not complete under such a CA on that platform. Where the handshake does reach the server, the chain is checked in managed code, the same on every platform. Linux is unmeasured</li>
                    <li><strong>Requests.</strong> A request over a composite key is accepted by upload, ACME, EST and CMP where the profiles allow the algorithm. A CSR that cannot be read is refused with code MCA-REQ-005 and one whose signature does not verify with MCA-REQ-001; ACME answers both with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">badCSR</code>, EST with 400, and CMP a spoiled proof of possession with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">badPOP</code></li>
                    <li><strong>RSA inside a composite.</strong> The smallest RSA size a certificate profile names, and the certificate policy&apos;s MinRsaKeySize, apply to the RSA half</li>
                    <li><strong>Not served:</strong> SCEP at a CA whose key is not RSA, and Windows autoenrollment for a composite key, because its CMC request is a CMS signature and no standard defines a composite one</li>
                    <li><strong>The CA&apos;s own certificates.</strong> A composite CA&apos;s OCSP responder and timestamp signer hold ML-DSA keys of the composite&apos;s level, in certificates the composite CA signs. From 0.5.0 an ML-DSA or SLH-DSA CA gives them keys of its own parameter set (ML-DSA-87 under an ML-DSA-87 CA); before, they were ML-DSA-65 and SLH-DSA-SHA2-128F whatever the CA&apos;s set</li>
                    <li><strong>PKCS#12.</strong> A file with an ML-DSA, SLH-DSA or composite key is written with PBES2 (PBKDF2 with HMAC-SHA-256, AES-256-CBC) and an HMAC-SHA-256 MAC, 200,000 iterations each. A file with any other key keeps the older form, 3DES for the key, 40-bit RC2 for the certificates and a SHA-1 MAC, for the clients that read nothing newer</li>
                </ul>
            </section>

            {/* ML-KEM */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">ML-KEM Encryption Certificates</h2>
                <p className="text-ink leading-relaxed mb-3">
                    From 0.5.0 a certificate can certify an ML-KEM key (FIPS 203: ML-KEM-512, ML-KEM-768 or
                    ML-KEM-1024). An ML-KEM key encrypts keys and cannot sign, so it never signs a CSR, and no
                    enrollment protocol enrolls one. A certificate profile must list the algorithm before it is offered.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li><strong>A key the CA generates:</strong> asked for on Request Certificate. No CSR is made: the request holds the public key, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/certificates/issue-with-key</code> answers with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">csr: null</code>. The key is delivered once, as every key the CA generates</li>
                    <li><strong>A key you made yourself:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/requests/kem/challenge</code>, then <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/requests/kem</code> with the answer. The CA encapsulates a secret to the key and you prove you hold the key with an HMAC under that secret, once. The request holds no private key and is approved and issued like any other</li>
                    <li><strong>Key delivery by CMS:</strong> wherever the one-time PKCS#12 of a server-generated key is offered, the key can instead be taken encrypted to an ML-KEM-768 or ML-KEM-1024 certificate your own account holds, made from a key you proved by challenge: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/user/requests/&#123;id&#125;/key-cms</code>, or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/requests/&#123;id&#125;/key-cms</code>. It is the same one delivery</li>
                </ul>
            </section>

            {/* ECDSA Named Curves */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">ECDSA Named Curves</h2>
                <p className="text-ink leading-relaxed mb-3">
                    ModularCA accepts three elliptic curves, for CA keys and for the keys in requests. A key
                    on any other curve is refused. Keys the server generates name their curve by its OID.
                </p>
                <div className="overflow-x-auto mb-4">
                    <table className="min-w-full text-sm text-ink">
                        <thead>
                            <tr className="border-b border-line-strong">
                                <th className="text-left py-2 pr-4 font-semibold">Curve</th>
                                <th className="text-left py-2 pr-4 font-semibold">OID</th>
                                <th className="text-left py-2 font-semibold">Aliases</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4">P-256</td>
                                <td className="py-2 pr-4 data-mono">1.2.840.10045.3.1.7</td>
                                <td className="py-2">secp256r1, prime256v1</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4">P-384</td>
                                <td className="py-2 pr-4 data-mono">1.3.132.0.34</td>
                                <td className="py-2">secp384r1</td>
                            </tr>
                            <tr>
                                <td className="py-2 pr-4">P-521</td>
                                <td className="py-2 pr-4 data-mono">1.3.132.0.35</td>
                                <td className="py-2">secp521r1</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </section>

            {/* Key Wrapping */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Key Wrapping</h2>
                <p className="text-ink leading-relaxed mb-3">
                    This is the format of a private key that an earlier version generated and kept with its
                    certificate. No new key is wrapped this way; a key generated now is held as Server-Side
                    Key Generation describes. The signer still reads the old format to export such a key, which
                    is what Export PFX in self-service does. It cannot when the CA that wrapped the key keeps
                    its own key on an HSM.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Wrapping Process</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>The private key is encrypted with AES-256-GCM under a random 256-bit AES key and a 12-byte IV</li>
                    <li>That AES key is then wrapped for the CA. Under an RSA CA it is encrypted with RSA-OAEP (SHA-256)</li>
                    <li>Under any other CA, HKDF-SHA256 derives a 256-bit wrapping key from the secondary keystore passphrase, a random 32-byte salt and the CA's public key</li>
                    <li>The AES key is encrypted with AES-256-GCM under that wrapping key and a second 12-byte IV, which adds a 16-byte tag</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Storage Format</h3>
                <Diagram
                    label="The wrapped AES key of a non-RSA CA, left to right: a 32-byte HKDF salt, a 12-byte IV, then the 48 bytes of the encrypted AES key and its GCM tag."
                    width={612} height={82} minWidth={480}
                    caption={<>
                        The blob that wraps the AES key under a CA whose key is not RSA is 92 bytes: the 32-byte
                        HKDF salt, the 12-byte IV of the wrap, then the 32-byte AES key encrypted with AES-256-GCM
                        and its 16-byte tag. Under an RSA CA the AES key is wrapped with RSA-OAEP instead and has
                        no such layout.
                    </>}>
                    <Node cx={109} y={14} title="HKDF salt" sub="32 bytes" w={190} />
                    <Node cx={264} y={14} title="IV" sub="12 bytes" w={120} />
                    <Node cx={461} y={14} title="Wrapped AES key" sub="48 bytes, GCM tag included" w={274} />
                </Diagram>
                <p className="text-ink leading-relaxed mb-3">
                    The salt gives each wrapped key a wrapping key of its own, even though the passphrase is
                    the same. The GCM tag is checked on unwrapping, so a blob that was altered is refused.
                </p>
            </section>

            {/* Name Constraint Validation */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Name Constraint Validation</h2>
                <p className="text-ink leading-relaxed mb-3">
                    A CA certificate can carry the Name Constraints extension (RFC 5280 section 4.2.1.10). You
                    give the permitted and excluded names when you create the CA, in the Name Constraints
                    field of New certificate authority, and ModularCA writes them into the CA&apos;s certificate
                    as a critical extension. Before it signs a certificate, ModularCA checks the subject and
                    every subject alternative name against the permitted and excluded subtrees of every CA in
                    the path, up to the root.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>Each name must fall within a permitted subtree of its type, where a CA defines any for that type</li>
                    <li>No name may fall within any excluded subtree</li>
                    <li>An email address in the subject is checked as an email name</li>
                    <li>The check runs before the signing step</li>
                    <li>A request that breaks a constraint is refused with an error that gives the name, the CA and the subtrees</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">.example.com</code> covers the names under example.com; <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">example.com</code> covers that name and the names under it</li>
                </ul>
                <div className="overflow-x-auto mb-4">
                    <table className="min-w-full text-sm text-ink">
                        <caption className="text-left text-ink-muted pb-2">
                            Example: the CA permits the DNS subtree <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">.example.com</code>.
                        </caption>
                        <thead>
                            <tr className="border-b border-line-strong">
                                <th className="text-left py-2 pr-4 font-semibold">Requested name</th>
                                <th className="text-left py-2 font-semibold">Result</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">www.example.com</td>
                                <td className="py-2">Allowed: inside the permitted subtree</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">api.example.com</td>
                                <td className="py-2">Allowed: inside the permitted subtree</td>
                            </tr>
                            <tr>
                                <td className="py-2 pr-4 data-mono">evil.example.org</td>
                                <td className="py-2">Refused: outside every permitted subtree</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </section>

            {/* Certificate Extension Builder */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Certificate Extension Builder</h2>
                <p className="text-ink leading-relaxed mb-3">
                    These are the extensions ModularCA writes into a certificate, and when:
                </p>
                <div className="overflow-x-auto mb-4">
                    <table className="min-w-full text-sm text-ink">
                        <thead>
                            <tr className="border-b border-line-strong">
                                <th className="text-left py-2 pr-4 font-semibold">Extension</th>
                                <th className="text-left py-2 pr-4 font-semibold">Critical</th>
                                <th className="text-left py-2 font-semibold">When it is written, and from what</th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">BasicConstraints</td>
                                <td className="py-2 pr-4">Yes</td>
                                <td className="py-2">Always. An end-entity certificate says it is not a CA. A CA certificate says it is, with the signing profile&apos;s Max Path Length when one is set; an intermediate CA gets a path length of 0</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">KeyUsage</td>
                                <td className="py-2 pr-4">Yes</td>
                                <td className="py-2">When the certificate profile names any key usage. A CA certificate always has keyCertSign and cRLSign</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">ExtendedKeyUsage</td>
                                <td className="py-2 pr-4">No, unless the signing profile marks it critical</td>
                                <td className="py-2">When the certificate profile names any that the signing profile allows. Never on a CA certificate</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">SubjectKeyIdentifier</td>
                                <td className="py-2 pr-4">No</td>
                                <td className="py-2">Always. An identifier made from the subject&apos;s public key</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">AuthorityKeyIdentifier</td>
                                <td className="py-2 pr-4">No</td>
                                <td className="py-2">Always. Made from the issuing CA&apos;s public key; a root&apos;s names its own key</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">SubjectAlternativeNames</td>
                                <td className="py-2 pr-4">No</td>
                                <td className="py-2">When the request has any: DNS names, IP addresses, URIs, email addresses and UPNs. A request with SANs and an empty subject is given a common name from its first DNS name</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">CRLDistributionPoints</td>
                                <td className="py-2 pr-4">No</td>
                                <td className="py-2">When the issuing CA has a Public Base URL: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">&lt;public-base-url&gt;/crl/&lt;ca-label&gt;</code>. Not on a root certificate</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">AuthorityInfoAccess</td>
                                <td className="py-2 pr-4">No</td>
                                <td className="py-2">On the same condition: the OCSP address <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">&lt;public-base-url&gt;/ocsp</code> and the CA certificate address <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">&lt;public-base-url&gt;/ca/&lt;ca-label&gt;</code>. Not on a root certificate</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">CertificatePolicies</td>
                                <td className="py-2 pr-4">No, unless a policy is marked critical</td>
                                <td className="py-2">When the signing profile lists policy OIDs, each with an optional CPS address and user notice</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">NameConstraints</td>
                                <td className="py-2 pr-4">Yes</td>
                                <td className="py-2">On a CA certificate created with name constraints</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">InhibitAnyPolicy</td>
                                <td className="py-2 pr-4">Yes</td>
                                <td className="py-2">When the signing profile sets Inhibit Any Policy</td>
                            </tr>
                            <tr className="border-b border-line">
                                <td className="py-2 pr-4 data-mono">OCSP no-check</td>
                                <td className="py-2 pr-4">No</td>
                                <td className="py-2">On every certificate with the OCSPSigning extended key usage, such as a CA&apos;s OCSP responder certificate</td>
                            </tr>
                            <tr>
                                <td className="py-2 pr-4">Extensions the request supplies</td>
                                <td className="py-2 pr-4">As the request says</td>
                                <td className="py-2">An extension the profiles govern is refused in a request</td>
                            </tr>
                        </tbody>
                    </table>
                </div>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        Key usage and extended key usage come from the certificate profile as resolved with
                        its parent, where a child may only be stricter. Path length, the criticality of
                        extended key usage, policies and Inhibit Any Policy come from the signing profile. The
                        CRL, OCSP and CA certificate addresses come from the CA&apos;s Public Base URL, on the
                        Service URLs tab of CA Distribution.
                    </p>
                </div>
            </section>
        </div>
    );
}
