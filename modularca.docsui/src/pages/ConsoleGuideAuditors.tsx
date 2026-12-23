// The Management Console guide, the part for administrators and auditors: Compliance and the audit trail.
// Content unit "ui-console-auditors"; its audiences are in ../docs/catalog.ts. The reader merges the parts an
// account may read into one page, in the order of the console's menu (see GuideSection.order).
import type { GuideSection } from '../components/consoleGuide';

function Compliance() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Compliance</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/intel/compliance
            </div>
            <p className="text-ink leading-relaxed mb-3">
                The findings of the compliance scan on the certificates in the console&apos;s scope, for a system
                administrator or a system auditor: an account that may read the audit log at system scope. The
                findings cover every CA, so an auditor of one CA or one space does not see the page. The page
                follows the scope picked in the top bar. The old address /admin/intel/vulnerabilities opens this
                page; there is no separate Vulnerabilities page.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Findings</strong> come from the compliance scan, a scheduled job that runs once a day unless you change it under Schedules. It looks at certificates that are neither revoked nor expired</li>
                <li>The first line says when the scan last ran and how it ended, with a link to its job under Schedules. When the scan is switched off, has never run or failed, the line is a notice instead, so an empty list is never taken for a clean one</li>
                <li>The tiles count the open findings by severity (Critical, Warning, Info) and the accepted ones. Open, Accepted and Closed switch the table between the three states; severity and type filter it. The table is paged on the server and sorted by severity, then newest</li>
                <li>A finding is one of: a weak key or a deprecated signature algorithm (Critical); a validity that is too long, a TLS server certificate with no SANs, or a certificate in its expiry warning with no renewal request (Warning); a wildcard name (Info)</li>
                <li>From 0.5.0, when the Certificate Policy is enabled and has an Algorithm Sunset Rule, a certificate that stays valid after the sunset date of its algorithm gets the finding <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">OutlivesAlgorithmSunset</code> (Warning). It names the rule and the date, follows the rule when its date moves, and is closed by the scan when no rule covers the certificate any more. With no sunset rule, nothing changes</li>
                <li>From 0.5.0, where the instance or a space is in PQC Only mode, a live certificate of that scope issued since the mode was turned on whose key, signature or recorded issuer path is not post-quantum gets the finding <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PqcOnlyBreach</code> (Critical) and raises an alert. The scan reads every key from the certificates themselves; the console&apos;s classical TLS certificate, issued from an infrastructure request under the Web TLS Certificate Profile, is the one exception. It should never be raised; it is closed when the certificate is revoked or the scope leaves the mode</li>
                <li><strong>The scan closes what is fixed.</strong> From 0.5.0, a finding whose problem the scan no longer finds is closed, whatever its type: a renewal requested for an expiring certificate, a threshold changed, a check switched off. So are the findings of a certificate that is revoked or expired. A certificate the scan could not read closes nothing</li>
                <li><strong>Accept</strong>, for a holder of ca.manage at system scope (a system administrator, since the Operator role holds none from 0.5.0), records that a finding has been weighed and the certificate is kept as it is: a reason (required, up to 500 characters) and, if you like, an end date. The scan keeps checking an accepted finding but raises no alert for it and does not list it as open. After the end date it is open again, and a critical one alerts again. <strong>Reopen</strong> ends an acceptance at once. Closed findings have no action. Accepting replaced Resolve in 0.5.0; findings resolved before then are listed as closed</li>
                <li>An accepted finding still lowers the health score, and an accepted PQC Only breach is still listed on Post-Quantum Readiness: the weakness is still there. Accepting and reopening are recorded in the audit log</li>
                <li>The thresholds are on the Compliance Scan card of the Certificates tab of Settings: Enabled, Min RSA Key Size, Warn Over Validity Days and Deprecated Algorithms. The scan reports; it never blocks issuance</li>
                <li>The same card has Score against public TLS validity. It changes the health score shown on Certificate Inventory, not the findings here</li>
                <li>Under the table, one line counts the certificates in scope (active, expired and revoked end-entity certificates, and the CA certificates apart) and links to Certificate Inventory, which has the charts, the expiry bands and the recently issued and revoked certificates</li>
                <li><strong>Export Report (CSV)</strong> lists every certificate in scope, CA certificates included, one row each. Its last column, Type, says CA or End entity. The health score is empty for a revoked certificate</li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/compliance<br />
                GET /api/v1/admin/compliance/summary<br />
                POST /api/v1/admin/compliance/&#123;id&#125;/accept<br />
                POST /api/v1/admin/compliance/&#123;id&#125;/reopen<br />
                POST /api/v1/admin/compliance/report<br />
                POST /api/v1/admin/compliance/export/csv
            </div>
        </section>
    );
}

function AuditLogs() {
    return (
        <section className="mb-10">
            <h2 className="text-2xl font-bold text-ink mb-3">Audit Logs</h2>
            <div className="bg-sunken rounded p-4 data-mono mb-3">
                Route: /admin/audit
            </div>
            <p className="text-ink leading-relaxed mb-3">
                The audit records, in seven tabs: General, EST, SCEP, CMP, ACME, MSAE and Request audit.
            </p>
            <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                <li><strong>Integrity line</strong> (system administrators): above the tabs, the state of the audit hash chain. <strong>Verify now (high compute)</strong> reads every record of every chain and recomputes its hash; the page never runs it on its own, and closing the tab stops it. The line says verified through the last record (cyan) or a break (red), and Details lists each chain with up to ten of its breaks. The result is kept until the browser tab closes. Behind the ingress the verification may run up to 30 minutes before the request is cut</li>
                <li><strong>General:</strong> what people and the system did. Each record has a Timestamp, Status, Actor, Action, Target and Source IP. Action shows the plain name (Signed in) with the code name beside it (UserLogin), which is what exports and log collectors use. The actor links to the account for someone who can manage users; the system never links. A long id in Target (a GUID or a long hex value) is shortened, with the whole value on hover and in the record. A settings change says which settings it changed, by name (Settings: email.smtpHost, email.fromAddress), never their secret values</li>
                <li><strong>EST, SCEP, CMP, ACME and MSAE:</strong> one tab for each enrollment protocol, with the Operation, the subject, the Serial and the CA</li>
                <li><strong>Request audit:</strong> the requests the instance received, with Source IP, Method, Request Path, Protocol and CA. What is recorded here is set under Settings, Logging, Request audit (links still say <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">tab=Network</code>)</li>
                <li>Timestamps are in your browser&apos;s time zone, to the second; hovering one shows it in UTC</li>
                <li>The filter bar holds Range (last hour, 24 hours, 7 days, 30 days) and, on General, Action (grouped by area; type part of the plain or the code name to narrow) and User (part of a username, any case). <strong>More filters</strong> holds the rest, and its button counts those set there: CA, From and To with a time of day (a To time includes the minute it names), and on General Outcome, Target contains (part of a target id or type; a serial is found with or without separators), Revoked serial and Hide routine</li>
                <li><strong>Who sees what:</strong> a system auditor reads every record. An auditor of a space reads the records of its CAs, requests submitted to them included, and on General those about the space itself and its groups, such as a member added, the ceremony requirement switched or the space disabled. An auditor of one CA reads that CA&apos;s records only. A request submitted before 0.5.0 names no CA in its record, so only a system auditor sees it</li>
                <li>One issuance in the console writes two Certificate issued records. One is written by issuance itself, as for every certificate however it was requested, and names the requester. The other names who issued it in the console, with the approvals it had</li>
                <li>Disabling and enabling a CA are recorded as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CaDisabled</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CaEnabled</code>, with how many CAs beneath it stopped or resumed; records from before 0.5.0 say <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CaUpdated</code>. A rule in a log collector has to match both</li>
                <li>A space chosen in the top bar narrows every tab to that space, the protocol and request tabs included, within the CAs whose records you may read</li>
                <li><strong>Hide routine</strong> (General, under More filters, on by default, remembered per browser): leaves out successful rows of scheduled CRL publishing, ACME clean-up, the hub&apos;s reads, session refreshes and backup listings. A failure is never hidden. The table header and a line above it say how many rows are hidden. It changes the view only: the rows stay recorded and in the chain</li>
                <li>On General, <strong>Export CSV</strong> saves every row of the current view, across pages and with the filters and Hide routine applied; <strong>Export everything</strong> ignores them and saves every General row the scope can see. Both stop at 50,000 rows and say so. On the other tabs Export CSV saves the rows on the page, or the rows you ticked</li>
                <li>A row opens the record, with its Outcome as OK or Failed, and the record has a page of its own</li>
                <li>A canceled key ceremony is recorded as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">KeyCeremonyCanceled</code>; records from before 0.5.0 say <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">KeyCeremonyCancelled</code>. The Action filter lists the new name and returns both. A rule in a log collector has to match both</li>
                <li>The scheduler&apos;s count of expired certificates is recorded as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ExpiredCertificatesCounted</code>; records from before 0.5.0 say <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ExpiredCertificatesRevoked</code>, though the job never revoked anything. Both are labeled &quot;Expired certificates counted&quot;, the older one marked as an older record; the Action filter lists both, and either returns both. A rule in a log collector has to match both</li>
                <li>In a record&apos;s details, a value whose name suggests a secret (password, token, key and the like) is stored as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">***</code>. From 0.5.0 the values that only describe a key are kept: its algorithm, size, type and usages, and a profile&apos;s allowed lists. Records written before stay as they were</li>
                <li>
                    <span className="font-semibold">Revoked serial</span> (General tab): finds the records that restored a revocation from the
                    signer&apos;s journal or recorded a serial with no certificate, by the serial. When more than 1,000 revocations
                    are made at once (a large merge after a database was taken back, or Revoke all), they are not written one
                    record each: one record carries up to 500 serials in its details
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RevocationsMergedFromJournalBatch</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RevokedSerialsRecordedBatch</code>),
                    and its target is the certificate authority. This filter finds such a record by a serial inside it; the
                    row&apos;s drawer shows the first fifty serials and the raw JSON holds them all. On a CA&apos;s page,
                    &ldquo;Recorded by&rdquo; beside a serial recorded without its certificate opens this search for that serial.
                </li>
            </ul>
            <div className="bg-sunken rounded p-4 data-mono">
                GET /api/v1/admin/audit<br />
                GET /api/v1/admin/audit/action-types<br />
                GET /api/v1/admin/audit/routine<br />
                GET /api/v1/admin/audit/verify/chains<br />
                GET /api/v1/admin/audit/network<br />
                GET /api/v1/admin/audit/est
            </div>
        </section>
    );
}

export const sections: GuideSection[] = [
    { order: 120, Section: Compliance },
    { order: 280, Section: AuditLogs },
];
