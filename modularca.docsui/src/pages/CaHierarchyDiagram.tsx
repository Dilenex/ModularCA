import { Diagram, Edge, Node } from '../components/Diagrams';
import { Code, ConsoleLink, Notice, Ui } from '../components/DocBlocks';

/**
 * The CA Hierarchy page.
 *
 * Its diagrams are drawn with the shared pieces in `../components/Diagrams`, which says how a
 * diagram is built: inline SVG in the theme's variables, with a label and a caption in words.
 *
 * Every statement here was checked against the server (CaCreationService, the signer's rules in
 * InProcessSigningService, BootstrapService, IssuerChainResolver) when the page was rewritten for
 * 0.4.6. The page it replaced described three tiers, a system signing CA under the root, and
 * cross-certification, none of which the product has. The Issuing CA that setup makes was added
 * after checking BootstrapIssuingCa, WebTlsCertificateFile and requestCaPicker.
 */

const h2 = 'text-2xl font-bold text-ink mb-3';
const list = 'list-disc pl-5 space-y-1 text-ink mb-3';
const para = 'text-ink leading-relaxed mb-3';

export default function CaHierarchyDiagram() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">CA Hierarchy</h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                ModularCA runs a two-level hierarchy: a root CA that clients trust, and intermediate CAs
                under it that issue certificates. An instance may have several roots and many
                intermediates. Beside them stands one CA that issues nothing, the system signing CA, and
                the SSH CAs, which are separate from X.509 altogether.
            </p>

            <section className="mb-10">
                <h2 className={h2}>The two levels</h2>
                <Diagram label="A root CA signs two intermediate CAs, the Issuing CA that setup made and one added later, and each intermediate issues certificates. The root can also issue certificates itself."
                    width={600} height={300} minWidth={500}
                    caption={<>A root CA signs intermediate CAs, and the intermediates issue certificates. Setup makes the first, the Issuing CA, which is the default CA. The dashed line is the root issuing a certificate itself, which is allowed and best kept for a lab.</>}>
                    <Node cx={300} y={14} title="Root CA" sub="self-signed, trusted by clients" tone="anchor" w={212} />
                    <Edge d="M300 68 V96 H110 V122" />
                    <Edge d="M300 68 V122" />
                    <Edge d="M300 68 V96 H490 V226" dashed />
                    <Node cx={110} y={124} title="Issuing CA" sub="from setup, the default" />
                    <Node cx={300} y={124} title="Intermediate CA" sub="issues certificates" />
                    <Edge d="M110 178 V226" />
                    <Edge d="M300 178 V226" />
                    <Node cx={110} y={228} title="Certificates" sub="servers, users, devices" tone="leaf" />
                    <Node cx={300} y={228} title="Certificates" sub="servers, users, devices" tone="leaf" />
                    <Node cx={490} y={228} title="Certificates" sub="issued by the root itself" tone="leaf" />
                </Diagram>
                <p className={para}>
                    There is no third level. An intermediate CA here is what other products call an
                    issuing CA: it signs certificates for servers, users and devices, and it cannot sign
                    another CA. A hierarchy grows sideways, by adding intermediates under a root: one
                    for each purpose, site or team.
                </p>
            </section>

            <section className="mb-10">
                <h2 className={h2}>Root CA</h2>
                <p className={para}>
                    A root CA is where trust starts. Its certificate is self-signed, and a machine trusts
                    everything under it once that certificate is installed there. The first root is made
                    by the setup wizard, at its Root CA step; a system administrator can add others on{' '}
                    <ConsoleLink to="/admin/authorities/manage">Authorities</ConsoleLink>.
                </p>
                <ul className={list}>
                    <li>It signs the certificates of the intermediate CAs under it.</li>
                    <li>It can issue certificates itself. On a new install it is not the default CA, and its own ACME, EST, SCEP, CMP and Windows autoenrollment start off; its OCSP responder stays on. An administrator can turn the protocols on in Protocol Config.</li>
                    <li>Its certificate can be renewed over the key it has, so what trusts the key keeps trusting it.</li>
                    <li>People install it from <ConsoleLink to="/user/authorities">Trusted CAs</ConsoleLink>, which shows its SHA-256 fingerprint to compare.</li>
                </ul>
                <Notice>
                    Issue from an intermediate and keep the root for signing CAs. An intermediate that is
                    compromised is revoked at the root and replaced; a root that is compromised means
                    installing a new trust anchor on every machine.
                </Notice>
            </section>

            <section className="mb-10">
                <h2 className={h2}>The Issuing CA setup makes</h2>
                <p className={para}>
                    First-time setup makes one intermediate CA under the root, the Issuing CA, unless it is told
                    not to: the wizard&apos;s Issuing CA step, <Code>issuingCa.create</Code> in the setup API, or{' '}
                    <Code>IssuingCA.Create</Code> in <Code>bootstrap.yaml</Code>. Left out, it is made. It is an
                    ordinary intermediate CA, as the rules below describe, with these roles on a new install:
                </p>
                <ul className={list}>
                    <li>It signs the console&rsquo;s own web certificate, at the first start.</li>
                    <li>It is the default CA: the console&rsquo;s request form starts on it, and ACME, EST and the other protocols reached without a CA label use it.</li>
                    <li>Its name is the organization&rsquo;s followed by &ldquo;Issuing CA 1&rdquo; unless setup is given one, or &ldquo;ModularCA Issuing CA 1&rdquo; when the organization&rsquo;s would not make a usable CA name. Its key follows the root&rsquo;s, and it is valid for 10 years by default, never past the root&rsquo;s end.</li>
                    <li>It is in the organization&rsquo;s space and has its own groups, CRL, OCSP responder and timestamp certificates.</li>
                </ul>
                <p className={para}>
                    Clients install and trust the root only. The server sends its web certificate with the
                    Issuing CA&rsquo;s certificate and never the root&rsquo;s. Without an Issuing CA, the root signs
                    the console&rsquo;s certificate and is the default CA, as on installs made before it existed. An
                    upgrade never adds one to an existing install.
                </p>
            </section>

            <section className="mb-10">
                <h2 className={h2}>Intermediate CAs</h2>
                <p className={para}>
                    An intermediate CA is signed by a root and does the issuing. Create one on{' '}
                    <ConsoleLink to="/admin/authorities/manage">Authorities</ConsoleLink> with <Ui>+ New</Ui>,
                    choosing <Ui>Intermediate CA</Ui> and the root as <Ui>Parent CA</Ui>.
                </p>
                <ul className={list}>
                    <li>Its parent is always a root. Its own certificate carries a path length of 0, so it signs end-entity certificates only.</li>
                    <li>Creating a CA under an intermediate is refused, with error <Code>MCA-CFG-023</Code>. The signer refuses to sign such a certificate as well.</li>
                    <li>Its certificate never runs past its parent&rsquo;s: a longer validity is cut back to the parent&rsquo;s expiry.</li>
                    <li>It belongs to a space, which decides who may manage it and whether creating it takes a key ceremony.</li>
                    <li>It has its own revocation list and its own OCSP responder and timestamp certificates, which it issues to itself when it is created.</li>
                    <li>Its label, the short name in its CRL, OCSP and enrollment addresses, is permanent from the moment it is created.</li>
                </ul>
            </section>

            <section className="mb-10">
                <h2 className={h2}>The system signing CA</h2>
                <Diagram label="The system signing CA is a root of its own. It signs the instance's keystore files and nothing else."
                    width={420} height={170} minWidth={340}
                    caption={<>The system signing CA stands apart from the hierarchy above. It signs the keystore files of this instance, and no client trusts it.</>}>
                    <Node cx={210} y={14} title="System signing CA" sub="a root of its own, internal" tone="internal" w={220} />
                    <Edge d="M210 68 V98" />
                    <Node cx={210} y={100} title="Keystore files" sub="checked at every start" tone="leaf" w={220} />
                </Diagram>
                <p className={para}>
                    Every instance has one CA that is not part of the hierarchy: the system signing CA,
                    made when the instance is first set up. It is a self-signed root of its own, under no
                    other CA, and it has one job. The files that hold the CA private keys are signed with
                    it, and at each start the instance checks that signature before it trusts a key, so a
                    keystore that was altered or swapped is refused.
                </p>
                <ul className={list}>
                    <li>It issues nothing: no CA certificates and no certificates for servers, users or devices.</li>
                    <li>It cannot be chosen as the parent of a new CA.</li>
                    <li>It is listed on Authorities as a root with no space. Nobody needs to install its certificate anywhere.</li>
                </ul>
                <p className={para}>
                    It is kept apart on purpose. The keystore holds the root&rsquo;s private key, so the
                    keystore cannot be vouched for by that same root. The console&rsquo;s own web
                    certificate and each CA&rsquo;s OCSP responder certificate come from your CAs, not
                    from this one.
                </p>
            </section>

            <section className="mb-10">
                <h2 className={h2}>SSH CAs</h2>
                <p className={para}>
                    An SSH CA signs SSH certificates, which are a different format from X.509 and chain
                    to nothing: a server or a client trusts the SSH CA&rsquo;s public key directly. SSH CAs
                    are created on <ConsoleLink to="/admin/authorities/manage">Authorities</ConsoleLink>,
                    on its <Ui>SSH</Ui> tab, and have no parent and no children.
                </p>
                <ul className={list}>
                    <li>They sign user certificates, for signing in to a host, and host certificates, for a host to prove itself.</li>
                    <li>Their keys are Ed25519, ECDSA or RSA of at least 3072 bits, kept in a keystore of their own (<Code>ssh-ca.keystore</Code>) that the signer holds.</li>
                    <li>A certificate names the principals it is valid for: user names or host names.</li>
                    <li>Revoked SSH certificates are published in a key revocation list (KRL).</li>
                </ul>
            </section>

            <section className="mb-10">
                <h2 className={h2}>CAs from outside</h2>
                <p className={para}>
                    <ConsoleLink to="/admin/trust-anchors">Trust Anchors</ConsoleLink> imports the
                    certificates of CAs that this instance does not run, for validating chains that lead
                    to them. ModularCA does not cross-certify: no CA here signs a certificate for another
                    organization&rsquo;s CA key, and no CA made elsewhere is brought in to issue here.
                </p>
            </section>

            <section className="mb-10">
                <h2 className={h2}>Key ceremonies</h2>
                <p className={para}>
                    A space, or the instance, can require a key ceremony for creating a CA. Submitting the
                    form then creates nothing: it opens a ceremony on{' '}
                    <ConsoleLink to="/admin/ceremonies">Ceremonies</ConsoleLink>, which other
                    administrators approve. Whoever started it can never approve it. Once it has the
                    approvals it needs, it is executed, and only then is the key generated and the CA
                    created.
                </p>
            </section>

            <section className="mb-10">
                <h2 className={h2}>What a chain download holds</h2>
                <p className={para}>
                    The <Ui>Full Chain</Ui> download of a certificate is a PEM file: the certificate first,
                    then the CA certificates that issued it, in order.
                </p>
                <ul className={list}>
                    <li>For a certificate from an intermediate: the certificate, then the intermediate&rsquo;s. The root is left out, because a machine must already trust it.</li>
                    <li>For a certificate issued by a root itself: the certificate, then the root&rsquo;s.</li>
                </ul>
                <p className={para}>
                    Each certificate also carries the address of its issuer&rsquo;s certificate
                    (<Code>&lt;public-base-url&gt;/ca/&lt;ca-label&gt;</Code>), so a client that was given
                    only the certificate can fetch the intermediate.
                </p>
            </section>
        </div>
    );
}
