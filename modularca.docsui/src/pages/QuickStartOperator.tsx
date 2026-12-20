import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Step, StepList, Notice, Ui, ConsoleLink, proseLinkClass } from '../components/DocBlocks';

function DocLink({ to, children }: { to: string; children: ReactNode }) {
    return <Link to={to} className={proseLinkClass}>{children}</Link>;
}

/**
 * The operator's Quick Start: what an account with the Operator role does first. The console pages
 * it names are the ones the console shows that role (modularca.adminui/src/nav.ts and gates.ts).
 */
export default function QuickStartOperator() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">Quick Start: operator</h1>
            <p className="text-ink-muted mb-4">
                For an operator: someone who approves, issues and revokes certificates and approves key ceremonies,
                with the Operator role on one CA, a space or the whole instance. An administrator has set up the CAs
                and the profiles; these steps take you from your first sign-in to the work that waits for you.
            </p>
            <div className="mb-10">
                <Notice>
                    The console asks for your second factor again before sensitive actions, such as approving or
                    denying a request, revoking a certificate or approving a ceremony.
                </Notice>
            </div>

            <StepList>
                <Step number={1} title="Sign in and set up your second factor" id="sign-in">
                    <p>
                        The first time you sign in, the console sends you to the{' '}
                        <ConsoleLink to="/mfa-setup">second-factor setup page</ConsoleLink>. Set up an authenticator
                        app or a security key there. If your password was generated for you, the sign-in page makes you
                        change it first. A client certificate can be added later on the <Ui>Security</Ui> tab of{' '}
                        <ConsoleLink to="/admin/account">My Account</ConsoleLink>; it is one of your two sign-in factors
                        and never counts for step-up.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the sign-in ends on the{' '}
                        <ConsoleLink to="/admin/dashboard">Dashboard</ConsoleLink>.
                    </p>
                    <p>
                        After 30 minutes with no activity (unless your administrator changed it) the console warns you,
                        one minute ahead, and signs you out; <Ui>Stay signed in</Ui> keeps the session.{' '}
                        <Ui>Logout</Ui>, at the foot of the sidebar, ends every session of your account, on every
                        device.
                    </p>
                </Step>

                <Step number={2} title="Know the pages you have" id="pages">
                    <p>
                        The sidebar shows only the pages you may use: <Ui>Dashboard</Ui>, <Ui>Leaf Certificates</Ui>,{' '}
                        <Ui>Request Certificate</Ui>, <Ui>Certificate Requests</Ui>, <Ui>Certificate Inventory</Ui>,{' '}
                        <Ui>Post-Quantum Readiness</Ui>, <Ui>Expiry Calendar</Ui>, <Ui>Enrollment Credentials</Ui>, and{' '}
                        <Ui>Ceremonies</Ui> in a section titled <Ui>Approvals</Ui>. <Ui>Scope</Ui>, in the top bar,
                        narrows the pages to one space or one CA; if you operate one CA only, it shows that CA&rsquo;s
                        name.
                    </p>
                </Step>

                <Step number={3} title="Find the requests that wait" id="requests">
                    <p>
                        Every certificate request made in the console, in self-service or through the API waits on{' '}
                        <ConsoleLink to="/admin/certificates/requests">Certificate Requests</ConsoleLink> until an
                        operator issues it. The page opens on Pending. The Dashboard&rsquo;s <Ui>Pending Requests</Ui>{' '}
                        tile counts them and opens the same list.
                    </p>
                </Step>

                <Step number={4} title="Approve or deny, then issue" id="approve">
                    <ol className="list-decimal pl-5 space-y-1">
                        <li>Open a request to see its subject, names, key and profiles.</li>
                        <li>
                            Select <Ui>Approve</Ui> or <Ui>Deny</Ui>, and confirm with your second factor. Approving
                            records your approval; it does not issue. A request whose request profile asks for more than
                            one approval reads <Ui>Partially approved</Ui> until it has them.
                        </li>
                        <li>
                            Once the request is <Ui>Approved</Ui>, select <Ui>Issue Certificate</Ui>, then{' '}
                            <Ui>Issue</Ui> in the confirmation.
                        </li>
                    </ol>
                    <p>
                        <Ui>It worked when</Ui> the console opens the new certificate&rsquo;s page. Several requests can be
                        approved, denied or issued together by ticking their rows.
                    </p>
                    <Notice>
                        You cannot approve your own request: the console answers &ldquo;You cannot approve your own
                        request&rdquo;, and another operator or an administrator of the CA approves it.
                    </Notice>
                </Step>

                <Step number={5} title="Revoke a certificate" id="revoke">
                    <p>
                        Open <ConsoleLink to="/admin/certificates">Leaf Certificates</ConsoleLink>, open the
                        certificate&rsquo;s page, select <Ui>Revoke</Ui>, choose a reason and confirm with your second
                        factor. The reason Certificate Hold can be lifted again with <Ui>Lift hold</Ui>; every other
                        revocation is final. Ticked rows can be revoked together.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the certificate&rsquo;s page shows it as revoked. The CA signs a new
                        revocation list as part of the revocation.
                    </p>
                </Step>

                <Step number={6} title="Hand out enrollment credentials" id="enrollment">
                    <p>
                        On <ConsoleLink to="/admin/enrollment">Enrollment Credentials</ConsoleLink>,{' '}
                        <Ui>+ New enrollment credential</Ui> makes a public enrollment page link with its QR code, a
                        SCEP challenge password or a CMP shared secret, for a client that enrolls on its own. The token
                        or secret is shown once, when it is made; copy it then. Revoke a credential from the list when
                        it is no longer needed.
                    </p>
                </Step>

                <Step number={7} title="Approve the ceremonies you are asked to" id="ceremonies">
                    <p>
                        Where a CA&rsquo;s scope requires key ceremonies, an administrator&rsquo;s change to a CA waits on{' '}
                        <ConsoleLink to="/admin/ceremonies">Ceremonies</ConsoleLink>, under <Ui>Approvals</Ui>, for
                        others to approve. <Ui>Needs my action</Ui> lists the ones waiting for you. Select one to open
                        its drawer, then <Ui>Approve</Ui> or <Ui>Reject</Ui>, with your second factor. Approving changes
                        nothing yet: once it has its approvals, its initiator or an approver selects{' '}
                        <Ui>Execute</Ui> within seven days.
                    </p>
                    <p>
                        An operator of one CA approves the ceremonies about that CA: renewing, re-keying or revoking
                        it, retiring one of its keys, and creating a CA of the same space under it. You never approve a
                        change to a privileged account or to security settings.
                    </p>
                </Step>

                <Step number={8} title="Know what you cannot do" id="limits">
                    <p>
                        Since 0.5.0 an operator changes no CA and none of its settings. You cannot create, renew or
                        re-key a CA, start a ceremony, revoke a CA&rsquo;s own certificate or its OCSP responder, TSA or
                        CMP signer certificate, or change profiles, protocol settings, CRL schedules, service URLs, ACME
                        account keys, users, groups or settings. Audit Logs and Compliance are not shown to you. Ask an
                        administrator of the CA for any of these.
                    </p>
                </Step>
            </StepList>

            <section className="mt-12" aria-labelledby="next-heading">
                <h2 id="next-heading" className="text-2xl font-semibold text-ink mb-2">Where to go next</h2>
                <ul className="space-y-2 text-sm text-ink-muted list-disc pl-5">
                    <li>
                        <DocLink to="/ui/admin">Management Console guide</DocLink>: a section for each page you have.
                    </li>
                    <li>
                        <DocLink to="/quick-start/self-service">Quick Start: self-service</DocLink>: requesting and
                        using certificates of your own.
                    </li>
                    <li>
                        <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink>: how a request
                        becomes a certificate.
                    </li>
                    <li>
                        <DocLink to="/api/certificate-requests">API reference: Certificate Requests</DocLink> and{' '}
                        <DocLink to="/api/certificates">Certificates</DocLink>, for scripts.
                    </li>
                </ul>
            </section>
        </div>
    );
}
