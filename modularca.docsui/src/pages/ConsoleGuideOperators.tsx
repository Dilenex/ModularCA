// The Management Console guide, the part for administrators and operators: the pages that request, enroll and approve.
// Content unit "ui-console-operators"; its audiences are in ../docs/catalog.ts. The reader merges the parts an
// account may read into one page, in the order of the console's menu (see GuideSection.order).
import type { GuideSection } from '../components/consoleGuide';

function RequestCertificate() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Request Certificate</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/certificates/request
            </div>
            <p className="text-ink leading-relaxed mb-3">
                Make a certificate request. Under a profile that requires approval the form does not issue the certificate: the request goes to
                Certificate Requests, where it is approved and then issued. The form has four steps, and the
                line under each field says what it is for. With no CA offered, the form says &ldquo;No CA has a
                signing profile you can request against.&rdquo;
            </p>
            <p className="text-ink leading-relaxed mb-3">
                Where the CA&apos;s space or the instance is in PQC Only, the form says so: only ML-DSA, SLH-DSA,
                Composite ML-DSA and ML-KEM keys are accepted, a request with an RSA, ECDSA or EdDSA key is
                refused, and classical keys are not offered. Paste a CSR made with a post-quantum key, or let the
                server generate one.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Step 1: CA and Profiles.</strong> Choose the issuing CA first, then the request, signing and certificate profile that go with it. The CA is already chosen when you can use only one or the console is scoped to one; under a space scope the space&apos;s CAs are offered. A CA that issues nothing is marked (disabled) or (not issuing), and a request to it is not submitted. With several, the form starts on the default CA, marked (default), when you can request from it and the scope offers it, and otherwise starts empty; once you choose a CA, your choice stands. On a new install the default CA is the Issuing CA that setup made. Changing the CA clears the profiles. What These Profiles Allow, beside it, shows what the server will hold the request to; on a wide screen it stays in view while you fill in the later steps</li>
                <li>What These Profiles Allow gives a name rule in words, such as &ldquo;a host name in lower case&rdquo;, with the pattern itself on hover. Once a key is chosen or a CSR is read, its key usages are those that key can perform, as issuance writes them: an ML-DSA, SLH-DSA, Ed25519 or Ed448 key leaves out Key Encipherment, Data Encipherment and Key Agreement, an ECDSA key the first two, and a line names what is left out</li>
                <li><strong>Step 2: Key.</strong> Paste CSR, Upload CSR File, or Generate Key Pair, which has the server make the key</li>
                <li><strong>Step 3: Certificate Fields.</strong> The subject (CN, O, OU, L, ST, C) and the Subject Alternative Names: DNS, IP, email, URI and UPN. Each box shows the field&apos;s full name until you type, and a required field is marked with an asterisk. A field&apos;s errors appear once you leave it or press Request Certificate, not while you type. A field the request profile does not allow is not offered, unless a pasted CSR carries it</li>
                <li><strong>Step 4: Validity.</strong> Not Before and Not After, within the ceiling the form shows. Not After is filled in from the certificate profile&apos;s default validity, within the profiles&apos; limits, and follows Not Before until you change it</li>
                <li>While Request Certificate cannot be pressed, a line beside it names the first thing still missing</li>
                <li>A key the server generated is held with the request. Once the certificate is issued, both are downloaded once from the request (see Certificate Requests)</li>
            </ul>
            <p className="text-ink leading-relaxed mb-3">
                The page has two tabs, X.509 and SSH, for whoever can use both. The SSH tab
                (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/certificates/request?tab=SSH</code>) signs an
                SSH key for a user of the console, a service identity or a host. It is shown to whoever may sign on at
                least one SSH CA. The SSH section of this guide, for administrators, describes it.
            </p>
            <h3 className="text-lg font-semibold text-ink mb-2">Key algorithms</h3>
            <p className="text-ink leading-relaxed mb-3">
                With Generate Key Pair, Key Algorithm lists only the keys that the chosen signing profile
                and certificate profile both allow. The most the server can generate is:
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>RSA</strong> 2048, 3072, 4096, 7680 and 8192 bits. The form marks the two largest as high compute</li>
                <li><strong>ECDSA</strong> P-256, P-384 and P-521</li>
                <li><strong>Ed25519</strong> and <strong>Ed448</strong></li>
                <li><strong>ML-DSA-44, ML-DSA-65, ML-DSA-87</strong> and <strong>SLH-DSA-SHA2-128F</strong>, the post-quantum signature algorithms; the other eleven SLH-DSA sets (SHA2 and SHAKE) only where the certificate profile lists them by name</li>
                <li><strong>ML-KEM-512, ML-KEM-768</strong> and <strong>ML-KEM-1024</strong>, encryption keys, only where the certificate profile lists them (see ML-KEM encryption certificates under Authorities, for administrators)</li>
                <li>A <strong>Composite ML-DSA</strong> algorithm (experimental), only where the certificate profile lists it by name. The certificate profiles a new install starts with for servers, users and devices list none; see Post-quantum and Composite ML-DSA keys under Authorities, for administrators</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/request-profiles<br />
                GET /api/v1/admin/signing-profiles<br />
                GET /api/v1/admin/cert-profiles<br />
                GET /api/v1/admin/certificates/key-options<br />
                POST /api/v1/admin/requests/upload<br />
                POST /api/v1/admin/certificates/issue-with-key
            </div>
        </section>
    );
}

function EnrollmentCredentials() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Enrollment Credentials</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/enrollment
            </div>
            <p className="text-ink leading-relaxed mb-3">
                Enrollment credentials: the links, tokens and shared secrets a client enrolls with. The
                page creates, lists and revokes them. It is shown to those who may revoke certificates
                (cert.revoke) at a CA in the scope, which is what its endpoints ask.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>+ New enrollment credential</strong> opens the form beside the list. It starts with the Protocol; a protocol switched off instance-wide is not offered:
                    <ul className="list-disc list-inside ml-6 mt-1 space-y-1">
                        <li><strong>Public enrollment page (QR):</strong> a link and QR code that open a browser page for pasting a CSR. No client software is needed. It is for one CA and names a Signing profile, a Certificate profile and a Request profile; the page issues under exactly those, the request profile&apos;s name rules and approval included. They are filled from the CA&apos;s protocol settings (EST first, then ACME, CMP, SCEP and MSAE, those switched on first), and the form says which. When those settings pair their request profile with a certificate profile it does not allow, the form takes the certificate profile the request profile points at, and says so. A setting that names no request profile leaves you to choose one</li>
                        <li><strong>SCEP:</strong> a token the client sends as its SCEP challenge password. It issues under the CA&apos;s SCEP settings, and may be accepted at one CA, at every CA of a space or at the CAs not in a space. It is not offered where SCEP cannot run: switched off instance-wide, a CA key that is not RSA, or PQC Only</li>
                        <li><strong>CMP (shared secret):</strong> a reference value and a shared secret for a CMP client, at one CA. It issues under the CA&apos;s CMP settings; the Signing profile, one of the CA&apos;s own, names the CA</li>
                    </ul>
                </li>
                <li>EST is not a choice: an EST client signs in with a client certificate or HTTP Basic (see the EST settings under Protocol Config) and never presents an enrollment token. A token an earlier version stored for EST is still listed, with EST as its Protocol, and can be revoked; no client can use it</li>
                <li>Every credential has an optional Name, Valid for (a number of hours or days; a day for a token, 30 days for CMP), and Uses, or the Unlimited uses switch. A token also has optional Subject and SAN restrictions. Create and Cancel sit under the form</li>
                <li>The token or secret is shown once, when it is made, with Copy buttons: for a page token the token, the enrollment link and its QR code; for SCEP the challenge password and the CA&apos;s SCEP address; for CMP the reference value, the secret and an OpenSSL command. The link and the addresses are on the public HTTPS name clients use, not the console&apos;s own address. Only a hash of a token is stored</li>
                <li>The table lists every credential in the scope you may manage, usable or not, a page at a time, and Find looks for a name or CMP reference value. Holding cert.revoke on one CA shows that CA&apos;s credentials, not the rest of its space. Each row has its Status (Active, Used up, Expired or Revoked), Protocol, where it is accepted, Uses, the Requests made with it, who created it (shown to its creator and to those who hold cert.revoke instance-wide) and when it expires. A public enrollment page token made before 0.5.0 is marked Before 0.5.0: it keeps the earlier rule, its own profiles when it names both, else a protocol setting of its CA with that setting&apos;s request profile when the token names none, until it expires, is used up or is revoked. One that names neither a CA nor both profiles is Expired, with the reason &quot;Made before 0.5.0 without a CA; no longer valid. Create a new token.&quot;, and is refused as an expired token is. While one would otherwise still work, the Dashboard warns in amber with the count and a link to this page showing only those tokens, in every scope you manage; revoke them and give their holders new tokens</li>
                <li>The side panel shows what a credential issues under, and its Related tab lists the requests made with it since 0.5.0. Revoke works on any credential not yet revoked</li>
                <li>A CMP reference value is held per CA, and only by a usable credential: one that expired, was used up or was revoked does not stop a new credential from taking it</li>
                <li>The request profile must allow the certificate profile when it names any (its default or its allowed list), as for a request made in the console. A token whose CA or profiles stop being usable is refused before it is spent</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/enrollment-tokens<br />
                GET /api/v1/admin/enrollment-tokens/by-ca/&#123;caId&#125;/defaults<br />
                GET /api/v1/admin/enrollment-tokens/&#123;id&#125;/requests<br />
                POST /api/v1/admin/enrollment-tokens<br />
                POST /api/v1/admin/enrollment-tokens/cmp-secret<br />
                DELETE /api/v1/admin/enrollment-tokens/&#123;id&#125;
            </div>
        </section>
    );
}

function Ceremonies() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Ceremonies</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/ceremonies
            </div>
            <p className="text-ink leading-relaxed mb-3">
                The approvals that sensitive operations wait for: key ceremonies, such as creating or
                revoking a CA where its scope requires one, and the approvals for promoting, demoting or
                deleting a privileged user.
            </p>
            <p className="text-ink leading-relaxed mb-3">
                The page is for holders of ca.approve across a space or the instance, administrators and
                operators, and for holders of ca.manage, who see the ceremonies they started. A ceremony
                about CA keys is seen, approved, rejected and executed with ca.approve, and started with
                ca.manage, which only administrators hold. An operator
                therefore approves every kind of CA ceremony but starts none. Since 0.5.0 an operator
                of one CA (ca.approve on that CA alone) sees and approves the ceremonies that act on that
                CA when it belongs to a space and the ceremony is that space's: renewing, re-keying,
                revoking it, retiring one of its keys, and creating a CA of the same space under it; not
                a new root, a cross-certification (a system approver's), a CA for another space or the
                instance, or anything on an instance CA. Security-settings ceremonies still need an
                administrator of their scope, and a privileged-account change an administrator or a
                manager whose rank covers it: no operator approves one, not even for another operator.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>A ceremony is opened by the action it guards, for example New certificate authority under Authorities, and then appears here. While there are none, the page says which actions start one</li>
                <li>Its type is CA, Security settings (a space&apos;s or the instance&apos;s ceremony policy) or Privileged accounts. The Type filter offers only the types you could ever see</li>
                <li>Someone who is not a system administrator reads, in the notice above the list, what they could be asked to approve: an operator with key ceremonies off is told no CA change needs them, an operator of one CA that they may be asked to approve key ceremonies for that CA, and a security-settings or account change is named only to who may approve one</li>
                <li>It needs the number of approvals its scope sets. The person who started it is not counted and cannot approve</li>
                <li>It is pending for up to 24 hours. Approving changes nothing yet: executing is a separate step, which its initiator or an approver takes within seven days, or it expires</li>
                <li>Status: Pending (blue), Approved and waiting to be executed (amber), Executed (green), Rejected (red), Expired or Canceled (gray). Waiting on says what each open one needs next, such as &ldquo;Waiting for 1 more approver&rdquo; or &ldquo;Nobody can approve this&rdquo;, and Expires when it lapses</li>
                <li>Needs my action, Pending and All, and the type, filter the list on the server, which pages it; each count covers only the ceremonies you may see</li>
                <li>Select a row to open its drawer, named for what it does. Approve, Execute, Cancel ceremony and Reject are at the foot of the drawer, each only when you may take it. A link to /admin/ceremonies/&lt;id&gt; opens that drawer</li>
                <li>When key ceremonies are off for the scope in the top bar (a space, the space of a CA, or the instance), a notice says so; a system administrator also sees it when they are on but too few others could approve one, and a link to the setting</li>
            </ul>
            <h3 className="text-lg font-semibold text-ink mb-2">With one administrator</h3>
            <p className="text-ink leading-relaxed mb-3">
                Whoever starts a ceremony can never approve it, so a ceremony needs at least one other
                account that can approve. When too few can, the action that would have opened the
                ceremony is refused instead and nothing is started: &ldquo;You&apos;re the only
                administrator who can approve this&rdquo; (code MCA-CFG-020), or &ldquo;This needs N
                approvals and only M other administrators can approve&rdquo; (MCA-CFG-021). Service
                identities and disabled or locked accounts do not count.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li>The refusal appears where the action was taken, with links to the next step you are allowed to take</li>
                <li>A system super-administrator can turn the requirement off: the Instance card of Spaces Policy for instance CAs, and the Key Ceremonies section of a space&apos;s page for that space</li>
                <li>Or add a second administrator under Users, then try again</li>
                <li>Both switches warn before you turn the requirement on while nobody else could approve; the warning does not block the save</li>
                <li>A ceremony that was already pending and can no longer be approved says so in its drawer, where its initiator can cancel it</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/ceremonies<br />
                POST /api/v1/admin/ceremonies/&#123;id&#125;/approve<br />
                POST /api/v1/admin/ceremonies/&#123;id&#125;/execute<br />
                GET /api/v1/admin/ceremonies/approvers<br />
                GET /api/v1/admin/ceremonies/requirement
            </div>
        </section>
    );
}

export const sections: GuideSection[] = [
    { order: 90, Section: RequestCertificate },
    { order: 230, Section: EnrollmentCredentials },
    { order: 250, Section: Ceremonies },
];
