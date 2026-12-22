import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { Step, StepList, Notice, Ui, ConsoleLink, proseLinkClass } from '../components/DocBlocks';

function DocLink({ to, children }: { to: string; children: ReactNode }) {
    return <Link to={to} className={proseLinkClass}>{children}</Link>;
}

/**
 * The auditor's Quick Start: what an account with the Auditor role does first. The console pages
 * it names are the ones the console shows that role (modularca.adminui/src/nav.ts and gates.ts).
 */
export default function QuickStartAuditor() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">Quick Start: auditor</h1>
            <p className="text-ink-muted mb-4">
                For an auditor: someone who reads what the certificate authorities issued and what people and the
                system did, with the Auditor role on one CA, a space or the whole instance. An auditor changes
                nothing; these steps take you from your first sign-in to the records you came to read.
            </p>
            <div className="mb-10">
                <Notice>
                    The Auditor role reads; it does not request, approve, revoke or change anything. The console offers
                    an auditor no button for those, and the server refuses them.
                </Notice>
            </div>

            <StepList>
                <Step number={1} title="Sign in and set up your second factor" id="sign-in">
                    <p>
                        The first time you sign in, the console sends you to the{' '}
                        <ConsoleLink to="/mfa-setup">second-factor setup page</ConsoleLink>. Set up an authenticator
                        app or a security key there. If your password was generated for you, the sign-in page makes you
                        change it first.
                    </p>
                    <p>
                        <Ui>It worked when</Ui> the sign-in ends on the{' '}
                        <ConsoleLink to="/admin/dashboard">Dashboard</ConsoleLink>.
                    </p>
                </Step>

                <Step number={2} title="Know the pages you have" id="pages">
                    <p>
                        The sidebar shows only the pages you may open: <Ui>Dashboard</Ui>, <Ui>Leaf Certificates</Ui>,{' '}
                        <Ui>Certificate Requests</Ui>, <Ui>Certificate Inventory</Ui>, <Ui>Post-Quantum Readiness</Ui>,{' '}
                        <Ui>Expiry Calendar</Ui> and <Ui>Audit Logs</Ui>. An auditor at system scope also has{' '}
                        <Ui>Compliance</Ui>. <Ui>Scope</Ui>, in the top bar, narrows the pages to one space or one CA;
                        if you audit one CA only, it shows that CA&rsquo;s name.
                    </p>
                    <p>
                        Where a page names another page you cannot open, the name is plain text, not a link.
                    </p>
                </Step>

                <Step number={3} title="Read the certificates and requests" id="certificates">
                    <p>
                        <ConsoleLink to="/admin/certificates">Leaf Certificates</ConsoleLink> lists the certificates of
                        the CAs you audit; a row opens the certificate&rsquo;s page, with its names, key, validity and
                        revocation. <ConsoleLink to="/admin/certificates/requests">Certificate Requests</ConsoleLink>{' '}
                        lists the requests and their status. <Ui>Certificate Inventory</Ui>,{' '}
                        <Ui>Post-Quantum Readiness</Ui> and <Ui>Expiry Calendar</Ui> count and chart the same
                        certificates.
                    </p>
                </Step>

                <Step number={4} title="Read the audit log" id="audit">
                    <p>
                        <ConsoleLink to="/admin/audit">Audit Logs</ConsoleLink> holds the records of what people and the
                        system did, on the General tab, and one tab for each enrollment protocol. Narrow them with Range,
                        Action, User and <Ui>More filters</Ui>; a row opens the record. The Events bar at the foot of
                        each page shows the latest entries.
                    </p>
                    <p>
                        On General, <Ui>Export CSV</Ui> saves every row of the current view, with its filters; on the
                        other tabs it saves the rows on the page, or the rows you ticked.
                    </p>
                </Step>

                <Step number={5} title="Read the compliance findings" id="compliance">
                    <p>
                        For an auditor at system scope, <ConsoleLink to="/admin/intel/compliance">Compliance</ConsoleLink>{' '}
                        lists what the daily compliance scan found: weak keys, deprecated algorithms, long validities and
                        certificates in their expiry warning with no renewal. <Ui>Export Report (CSV)</Ui> lists every
                        certificate in scope. Accepting a finding is for a system administrator.
                    </p>
                </Step>

                <Step number={6} title="Know what you cannot do" id="limits">
                    <p>
                        You cannot request, approve, issue, revoke, reissue or retire a certificate, approve a ceremony,
                        or change a CA, a profile, a user, a group or a setting. The self-service pages say your account
                        holds no requester role. Ask an administrator of the CA if you need any of these.
                    </p>
                </Step>
            </StepList>

            <section className="mt-12" aria-labelledby="next-heading">
                <h2 id="next-heading" className="text-2xl font-semibold text-ink mb-2">Where to go next</h2>
                <ul className="space-y-2 text-sm text-ink-muted list-disc pl-5">
                    <li>
                        <DocLink to="/ui/admin">Management Console guide</DocLink>: a section for each page you have,
                        Audit Logs among them.
                    </li>
                    <li>
                        <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink>: how a request
                        becomes a certificate.
                    </li>
                    <li>
                        <DocLink to="/api/audit-compliance">API reference: Audit &amp; Compliance</DocLink>, for scripts
                        that read the audit log.
                    </li>
                </ul>
            </section>
        </div>
    );
}
