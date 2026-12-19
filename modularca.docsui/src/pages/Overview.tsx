import { Link } from 'react-router-dom';
import { Code, ConsoleLink, Notice, Ui, proseLinkClass } from '../components/DocBlocks';
import { useRunningVersion } from '../useRunningVersion';

const quickLinks = [
    {
        title: 'Quick Start',
        description: 'What to do first on a new instance: from the first sign-in to a certificate authority that issues, renews and revokes.',
        to: '/quick-start',
        icon: (
            <svg aria-hidden="true" className="w-8 h-8 text-accent-ink" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M13 10V3L4 14h7v7l9-11h-7z" />
            </svg>
        ),
    },
    {
        title: 'API Reference',
        description: 'Every REST endpoint your account may read about, generated from the API itself. Always here, whether or not the interactive /swagger page is on.',
        to: '/api/authentication',
        icon: (
            <svg aria-hidden="true" className="w-8 h-8 text-accent-ink" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M10 20l4-16m4 4l4 4-4 4M6 16l-4-4 4-4" />
            </svg>
        ),
    },
    {
        title: 'UI Guide',
        description: 'User guides for the Management Console and the User, Public, and Setup web interfaces.',
        to: '/ui/admin',
        icon: (
            <svg aria-hidden="true" className="w-8 h-8 text-accent-ink" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M9.75 17L9 20l-1 1h8l-1-1-.75-3M3 13h18M5 17h14a2 2 0 002-2V5a2 2 0 00-2-2H5a2 2 0 00-2 2v10a2 2 0 002 2z" />
            </svg>
        ),
    },
    {
        title: 'Architecture',
        description: 'Deep dives into authentication flows, certificate issuance, CA hierarchy, and the instance and space model.',
        to: '/architecture/auth-flow',
        icon: (
            <svg aria-hidden="true" className="w-8 h-8 text-accent-ink" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={1.5} d="M19.428 15.428a2 2 0 00-1.022-.547l-2.387-.477a6 6 0 00-3.86.517l-.318.158a6 6 0 01-3.86.517L6.05 15.21a2 2 0 00-1.806.547M8 4h8l-1 1v5.172a2 2 0 00.586 1.414l5 5c1.26 1.26.367 3.414-1.415 3.414H4.828c-1.782 0-2.674-2.154-1.414-3.414l5-5A2 2 0 009 10.172V5L8 4z" />
            </svg>
        ),
    },
];

export default function Overview() {
    // Read by the shell after the session check; the docs' files carry no version.
    const running = useRunningVersion();
    return (
        <div className="max-w-4xl mx-auto">
            <div className="mb-10">
                <h1 className="text-2xl font-semibold text-ink mb-4">
                    ModularCA Documentation
                </h1>
                <p className="text-lg text-ink-muted leading-relaxed">
                    ModularCA is a modular Certificate Authority platform built on .NET, run as one instance
                    per organization, with spaces to delegate administration within it.
                    It issues X.509 and SSH certificates from a two-level CA hierarchy, root CAs and the
                    intermediate CAs they sign, with profile-based policy enforcement and fine-grained group
                    and role authorization.
                    This documentation covers the first steps on a new instance, the REST API, the web
                    interfaces, and the architectural design.
                </p>
            </div>

            {/* Feature Highlights */}
            <div className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-4">Feature Highlights</h2>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div className="p-4 bg-raised border border-line rounded-lg">
                        <h3 className="text-sm font-semibold text-ink mb-2">Post-Quantum Cryptography</h3>
                        <p className="text-sm text-ink-muted">
                            ML-DSA and SLH-DSA keys for certificate authorities and for the certificates they
                            issue, alongside RSA, ECDSA, Ed25519 and Ed448. From 0.4.7, Composite ML-DSA
                            (RFC 10073) as an experimental option. Few clients validate any of these yet; see
                            below.
                        </p>
                    </div>
                    <div className="p-4 bg-raised border border-line rounded-lg">
                        <h3 className="text-sm font-semibold text-ink mb-2">MFA Step-Up Verification</h3>
                        <p className="text-sm text-ink-muted">
                            All sensitive operations (CA signing, key export, user management) require
                            MFA step-up verification before execution.
                        </p>
                    </div>
                    <div className="p-4 bg-raised border border-line rounded-lg">
                        <h3 className="text-sm font-semibold text-ink mb-2">Delegated Authorization</h3>
                        <p className="text-sm text-ink-muted">
                            CA-scoped group authorization with auto-generated groups per CA label,
                            space-wide groups for delegated administration, and system groups for global
                            access control.
                        </p>
                    </div>
                    <div className="p-4 bg-raised border border-line rounded-lg">
                        <h3 className="text-sm font-semibold text-ink mb-2">Protocol Support</h3>
                        <p className="text-sm text-ink-muted">
                            ACME (RFC 8555), EST (RFC 7030), SCEP (RFC 8894), CMP (RFC 4210), and Windows autoenrollment (MS-WSTEP) for
                            automated certificate enrollment and management.
                        </p>
                    </div>
                    <div className="p-4 bg-raised border border-line rounded-lg">
                        <h3 className="text-sm font-semibold text-ink mb-2">SSH Certificate Authority</h3>
                        <p className="text-sm text-ink-muted">
                            Issue and manage SSH user and host certificates. A user gets only the login names
                            they hold, validity is limited by profile and by login name, and the CA writes the
                            key ID that hosts log.
                        </p>
                    </div>
                    <div className="p-4 bg-raised border border-line rounded-lg">
                        <h3 className="text-sm font-semibold text-ink mb-2">Active Directory / LDAP Integration</h3>
                        <p className="text-sm text-ink-muted">
                            LDAP authentication, group synchronization from AD, and certificate/CRL
                            publishing to directory services.
                        </p>
                    </div>
                    <div className="p-4 bg-raised border border-line rounded-lg md:col-span-2">
                        <h3 className="text-sm font-semibold text-ink mb-2">Backup Encryption</h3>
                        <p className="text-sm text-ink-muted">
                            Every backup archive is encrypted with AES-256-GCM, under a key file or a
                            password. There is no setting that turns the encryption off.
                        </p>
                    </div>
                </div>
            </div>

            {/* Post-quantum and composite */}
            <div className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-4">Post-Quantum and Composite ML-DSA</h2>
                <div className="space-y-3 text-sm text-ink-muted">
                    <p>
                        A certificate authority can hold a post-quantum key: ML-DSA, SLH-DSA or, from 0.4.7,
                        Composite ML-DSA, which is experimental. A composite key is one key made of an ML-DSA half
                        and a classical half (ECDSA, Ed25519 or RSA in the six the console offers). A signature made
                        with it verifies only when both halves do.
                    </p>
                    <Notice tone="warn">
                        Few browsers validate a certificate chain signed with ML-DSA, and none has been tested
                        with SLH-DSA or a composite. A client that does not know the composite algorithm cannot
                        check the certificate at all.
                    </Notice>
                    <p>
                        Seen to work in December 2026: Edge 158 on Windows 11 build 26300.9974 opened the console
                        of a 0.4.7 test build on Linux whose root is ML-DSA-87 and whose console certificate has an
                        ML-DSA-65 key, with the root in the Windows root store. Firefox 161 failed the handshake
                        with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SSL_ERROR_NO_CYPHER_OVERLAP</code>,
                        with or without the root imported. On December 16, 2026, Chrome on Windows 11 opened a console
                        whose certificate has an ML-DSA-65 key; its version was not recorded. Safari, phones and released
                        Windows builds have not been tested.
                    </p>
                    <ul className="list-disc pl-5 space-y-2">
                        <li>
                            <Ui>What works under such a CA:</Ui> issuing certificates, revocation lists, OCSP, and
                            enrollment over ACME, EST and CMP. A client reaches those over the instance&apos;s own
                            web certificate; under a post-quantum chain only some browsers open it, so a console
                            that every browser must open stays under a CA with a classical chain.
                        </li>
                        <li>
                            <Ui>What does not, or is not known to:</Ui> browser trust beyond the one browser seen to work above; SCEP, which needs a CA whose key is RSA; Windows
                            autoenrollment with a composite key; and, on Windows as measured (Windows 11, Schannel,
                            .NET 10), any TLS handshake that presents a certificate signed by an ML-DSA or composite
                            CA, so mutual TLS, certificate sign-in and EST with a client certificate. On Linux the
                            console was served over an ML-DSA chain, as above; mutual TLS and certificate sign-in there
                            are unmeasured.
                        </li>
                    </ul>
                    <p>
                        <Link to="/architecture/certificate-issuance" className={proseLinkClass}>Certificate Issuance</Link>{' '}
                        has the details: the algorithm names, what the profiles list, and the form of a PKCS#12 file.
                    </p>
                </div>
            </div>

            {/* New in 0.4.6 */}
            <div className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-4">New in 0.4.6</h2>
                <ul className="list-disc pl-5 space-y-2 text-sm text-ink-muted">
                    <li>
                        <Ui>This documentation needs sign-in.</Ui> It opens from the book icon in the top bar of
                        the console, in a new tab, and shows each account the pages for its role: administrator,
                        operator, auditor or requester. An account that still has to set up its second factor
                        cannot read it until it has.
                    </li>
                    <li>
                        <Ui>ACME is a self-service page.</Ui> <ConsoleLink to="/user/acme">ACME</ConsoleLink>, under{' '}
                        <Ui>CA Information</Ui>, shows a signed-in person the directory URL of each CA that offers
                        them ACME, the endpoints that directory lists, and examples for certbot, acme.sh and
                        win-acme. It says when a CA requires external account binding. It used to be a public page
                        and no longer is.
                    </li>
                    <li>
                        <Ui>The console shows you around.</Ui> <Ui>Crash course</Ui>, on each dashboard, visits the
                        pages used most. <Ui>Walkthrough</Ui>, beside a page heading, points out the parts of that
                        page, and <Ui>Elaborate</Ui> on a stop goes through the parts of that section one at a time.
                        None of them changes anything.
                    </li>
                    <li>
                        <Ui>An (i) beside a field says what the field is for.</Ui> It opens the explanation under
                        the field when pressed, on{' '}
                        <ConsoleLink to="/user/request">Request Certificate</ConsoleLink> and on the form that
                        creates a certificate authority.
                    </li>
                    <li>
                        <Ui>The public pages say less.</Ui> Without sign-in, <Code>/public</Code> shows one sentence
                        about the product, <Ui>CA Certificates</Ui> with the SHA-256 fingerprint of each, and{' '}
                        <Ui>CRL Downloads</Ui>. It lists no enrollment protocol.
                    </li>
                    <li>
                        <Ui>The console works on a phone.</Ui> Below a width of 768 pixels each row of a table
                        becomes a card, with the remaining columns behind <Ui>All fields</Ui>.
                    </li>
                    <li>
                        <Ui>Protocol Config has a map and defaults.</Ui> In the management console, the page
                        shows which CA runs which protocol. Selecting a protocol with no CA selected sets what that protocol
                        starts with on a CA created later, for the instance or for one space. A CA whose key is
                        not RSA starts with SCEP off.
                    </li>
                    <li>
                        <Ui>A CA key can be any of six SLH-DSA sets.</Ui> The form for a new certificate authority,
                        the profile editor and the setup wizard offer the six SHA2 sets, and mark the three S sets
                        as high compute. A profile that already exists is not changed.
                    </li>
                    <li>
                        <Ui>Serial numbers are in whole octets.</Ui> A serial is stored and returned as upper-case
                        hex in whole octets, as <Code>openssl x509 -serial</Code> prints it: <Code>02C06F</Code>,
                        not <Code>2C06F</Code>. A search, an address or an API call takes either form.
                    </li>
                </ul>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-10">
                {quickLinks.map((link) => (
                    <Link
                        key={link.title}
                        to={link.to}
                        className="block p-6 bg-raised border border-line rounded-lg hover:border-accent transition-colors"
                    >
                        <div className="mb-3">{link.icon}</div>
                        <h3 className="text-lg font-semibold text-ink mb-2">
                            {link.title}
                        </h3>
                        <p className="text-sm text-ink-muted">
                            {link.description}
                        </p>
                    </Link>
                ))}
            </div>

            {running && (
            <div className="p-4 bg-raised border border-line rounded-lg">
                <div className="flex items-center gap-3">
                    <svg aria-hidden="true" className="w-5 h-5 text-ink-muted" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M13 16h-1v-4h-1m1-4h.01M21 12a9 9 0 11-18 0 9 9 0 0118 0z" />
                    </svg>
                    <div>
                        <span className="text-sm font-medium text-ink">Version</span>
                        <span className="ml-2 text-sm text-ink-muted">{running.version}</span>
                    </div>
                </div>
            </div>
            )}
        </div>
    );
}
