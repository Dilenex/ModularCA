import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { UPSTREAM_SOURCE_URL } from '@shared/components/sourceUrls';
import { sourceRef } from '../runningVersion';
import { useRunningVersion } from '../useRunningVersion';
import { Code, ConsoleLink, ExternalLink, Notice, Ui, proseLinkClass } from '../components/DocBlocks';

const deployGuide = (ref: string) => `${UPSTREAM_SOURCE_URL}/blob/${ref}/packaging/README-DEPLOY.md`;

function DocLink({ to, children }: { to: string; children: ReactNode }) {
    return <Link to={to} className={proseLinkClass}>{children}</Link>;
}

function Group({ title, children }: { title: string; children: ReactNode }) {
    return (
        <section className="mb-8">
            <h2 className="text-xl font-semibold text-ink mb-3">{title}</h2>
            <ul className="list-disc pl-5 space-y-2 text-ink">{children}</ul>
        </section>
    );
}

/** What 0.5.0 changes for the administrators of an instance, since 0.4.5, from the CHANGELOG of its builds. */
export default function WhatsNew() {
    const DEPLOY_GUIDE = deployGuide(sourceRef(useRunningVersion()));
    const upgradeSection = (
        <ExternalLink href={`${DEPLOY_GUIDE}#upgrading-from-045-to-050`}>Upgrading from 0.4.5 to 0.5.0</ExternalLink>
    );
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">What&apos;s New in 0.5.0</h1>
            <p className="text-ink-muted mb-6">
                For administrators: what 0.5.0 changes since 0.4.5, the release before it, in how the instance is run,
                and what to check before and after the upgrade. Its test builds were named 0.4.6 and 0.4.7; 0.5.0
                carries both. The steps of the upgrade, the migrations and how to go back are in the deploy
                guide&apos;s {upgradeSection} (source repository); each item here names the page that has the details.
            </p>

            <div className="mb-8">
                <Notice tone="warn">
                    The Operator role no longer manages CAs. Check who in your groups needs <Code>ca.manage</Code>{' '}
                    before or right after the upgrade.
                </Notice>
            </div>

            <Group title="Changes that need your attention when upgrading from 0.4.5">
                <li>
                    <Ui>Roles.</Ui> The built-in Operator role loses <Code>ca.manage</Code> and gains{' '}
                    <Code>ca.approve</Code>, and approving a certificate request needs <Code>cert.approve</Code> on its
                    CA; the upgrade gives that to whoever held <Code>cert.revoke</Code>. See Roles and approvals below.
                </li>
                <li>
                    <Ui>Serial numbers are stored and shown in whole octets,</Ui> upper-case hex as{' '}
                    <Code>openssl x509 -serial</Code> prints them, so about one in sixteen gains a leading 0; every input
                    still takes the old form. The upgrade stops, writing nothing, if one serial is recorded twice in
                    different text, and names the rows.
                </li>
                <li>
                    <Ui>Access tokens last 7 minutes</Ui> and are no longer a setting (<Code>JWT.ExpirationMinutes</Code>{' '}
                    is retired); the console renews them and signs out at the idle timeout, whose minimum is 5 minutes. A
                    script that signs in with a password refreshes before <Code>expiresAt</Code> or uses an API key.
                </li>
                <li>
                    <Ui>A DPoP proof is accepted for 60 seconds,</Ui> not 300: keep client clocks in step.
                </li>
                <li>
                    <Ui>A protocol set to a certificate profile its request profile does not allow refuses every
                    enrollment</Ui> until an allowed certificate profile is chosen for it under Protocol Config; System
                    Health names each one. A Windows template is held to the same rule when it is saved, and the
                    Windows readiness checklist names each stored template that breaks it.
                </li>
                <li>
                    <Ui>A request whose key the server generates names its subject fields as request profile rules do</Ui> (CN, O,
                    OU, L, ST, C, DC, E, SERIALNUMBER, UID, T, STREET); any other name, an OID among them, is refused.
                    A URI outside ASCII is refused: give it percent-encoded, with an A-label host.
                </li>
                <li>
                    <Ui>Step-up.</Ui> A 403 that asks for step-up names{' '}
                    <Code>/api/v1/auth/mfa/verify-stepup/totp</Code>, or <Code>.../webauthn-options</Code> and then{' '}
                    <Code>.../webauthn</Code>. A client certificate never satisfies step-up.
                </li>
                <li>
                    <Ui>Audit:</Ui> a canceled key ceremony is recorded as <Code>KeyCeremonyCanceled</Code>; earlier
                    records keep <Code>KeyCeremonyCancelled</Code>. A rule in a log collector has to match both.
                </li>
                <li>
                    <Ui>LDAP group sync removes only the memberships it wrote.</Ui> Check the members of the groups it
                    manages after the first sync;{' '}
                    <DocLink to="/architecture/config-lifecycle">Configuration Lifecycle</DocLink> says which existing
                    memberships the upgrade counts as sync&apos;s own.
                </li>
                <li>
                    <ConsoleLink to="/admin/whitelists">IP Access Lists</ConsoleLink>: the Admin, Auth, Setup and Public
                    areas now fall back to the Default rule when their own rule is disabled. So that nothing closed on
                    upgrade, each such area got an enabled rule that admits every address, described &ldquo;Opened by
                    the upgrade to 0.5.0&rdquo;. Narrow or remove those rules.
                </li>
                <li>
                    <Ui>Disabled CAs and spaces.</Ui> A disabled CA stops issuing, but continues responding and
                    revoking through the protocols it has enabled, and so does a CA in a disabled space. It cascades
                    to the CAs it issued, in any space: a CA beneath a disabled CA, or beneath one in a disabled
                    space, issues nothing either, and the console shows it as &ldquo;Not issuing&rdquo; with the
                    reason. CRLs, OCSP, protocol revocation and status requests keep working, enrollment is refused,
                    and every CA certificate can still be downloaded. SCEP&apos;s <Code>GetCACert</Code> and{' '}
                    <Code>GetCACaps</Code> still answer, so a device can poll for a request it made. A CA that is not issuing still has its own OCSP
                    responder certificate reissued and renewed while OCSP is on for the instance and for it, so it
                    keeps answering. A CA that is not issuing has no CA certificate renewed, whoever would sign it:
                    a disabled intermediate is not renewed by its parent, and System Health and the expiry alerts say
                    so. A staged re-key is not activated while its CA is not issuing. A client certificate issued
                    beneath a CA that is not issuing, for any of these reasons, no longer signs in to the console,
                    including one issued under an earlier key of a re-keyed CA, and its holder is told only that it can
                    no longer be used to sign in. Disabling a CA or a space, or revoking or holding a CA&rsquo;s
                    certificate, ends every session of each account whose client certificate it stops, as revoking
                    the certificate does, and an account whose only second factor is such a certificate signs in with its
                    password into a session that can only set up an authenticator app or a security key; setting one up ends
                    that session, and the account signs in again with the new factor. After
                    the upgrade this also holds for a certificate beneath a CA that was already disabled: enable the
                    CA again, or revoke the account&rsquo;s certificate so it sets up a new factor at its next sign-in. Disabling a CA or a space says how many groups&rsquo; mTLS signing
                    CAs and client certificates that stops; where a client certificate is required on some paths and
                    the disable would leave no CA to vouch for one, it asks for an explicit confirmation first. A protocol
                    request that names no CA goes to the default CA whatever its state, and no longer to the next
                    enabled CA. The per-CA CRL switch, which no console page showed, is removed.
                </li>
                <li>
                    <ConsoleLink to="/admin/enrollment">Enrollment Credentials</ConsoleLink>: a public enrollment page
                    token made before 0.5.0 without a CA (it names neither a CA nor both a signing and a certificate
                    profile) no longer works. It went to the default CA, or to the next enabled one; now it is
                    refused as an expired token is. The list shows it as expired with the reason, and the Dashboard warns while one
                    would otherwise still work. Revoke such tokens and create new ones that name a CA.
                </li>
                <li>
                    <Ui>Anonymous readers.</Ui> <Code>GET /api/v1/public/info</Code> no longer returns{' '}
                    <Code>enabledProtocols</Code>, a CA in <Code>GET /api/v1/public/ca</Code> no longer carries{' '}
                    <Code>protocols</Code> and gains <Code>sha256Fingerprint</Code>, and the anonymous list of certificate
                    templates is removed. The documentation needs sign-in.
                </li>
                <li>
                    <Ui>Revocations wait for the signer&apos;s journal.</Ui> While the journal cannot record one, a
                    revocation, hold or release is refused with 503 (<Code>MCA-SGN-001</Code>,{' '}
                    <Code>Retry-After: 30</Code>) and nothing changes; a script that revokes should retry.
                </li>
                <li>
                    <Ui>Devices that renew with a certificate</Ui> (EST, SCEP renewal, a CMP message protected by a
                    signature) are refused when the CA has no record of that certificate or has it as revoked.
                </li>
                <li>
                    <Ui>SCEP answers are encrypted.</Ui> A certificate SCEP hands out now comes in an envelope encrypted
                    to the certificate the device signed its message with, as RFC 8894 asks: RSA key transport, or ECDH
                    for a P-256, P-384 or P-521 key, with AES. A message signed with any other key, an RSA key under
                    2048 bits or an Ed25519 or ML-DSA key among them, is refused with <Code>badAlg</Code>. See SCEP in{' '}
                    <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink>.
                </li>
                <li>
                    <Ui>Key usages and CA keys.</Ui> An end-entity certificate leaves out the key usages its key cannot
                    perform, and a new CA is not made with an Ed448 key; one that has such a key keeps issuing.
                </li>
                <li>
                    <Ui>Rate limits.</Ui> A short address (<Code>/ocsp</Code>, <Code>/tsa</Code>, <Code>/est/</Code> and
                    the others) with no row of its own follows its long form&apos;s row, and the built-in default for{' '}
                    <Code>/ocsp</Code> is 1000 a minute. <Code>/api/v1/auth/totp/verify-setup</Code> has its own budget
                    of 5 requests in five minutes, and the per-username sign-in limit counts wrong passwords only.
                </li>
                <li>
                    <ConsoleLink to="/admin/acme">ACME</ConsoleLink>: a new account key (EAB) is bound to one CA and has
                    an expiry; keys made earlier are still accepted at every CA. The upgrade erases every key that has
                    already registered an account. <Code>tls-alpn-01</Code> is no longer offered.
                </li>
                <li>
                    <ConsoleLink to="/admin/authorities/windows">Windows Autoenrollment</ConsoleLink>: every enabled
                    template is offered to Windows, so the upgrade disabled each enabled template that was not.
                </li>
                <li>
                    <Ui>Removed pages:</Ui> Trust Anchors and the SSH templates tab. Nothing used them; their rows are
                    kept.
                </li>
                <li>
                    <Ui>Keystores.</Ui> <Code>MODULARCA_KEYSTORE_SECONDARY_PASSPHRASE</Code> must be a JSON object
                    naming each keystore, every keystore needs its signer pin and pin MAC, and an older copy of a
                    keystore file is refused. On a split install, upgrade the signer before the node.
                </li>
                <li>
                    <Ui>systemd units.</Ui> <Code>install.sh</Code> replaces a unit an earlier release shipped, unedited,
                    keeps an edited one and adds the drop-ins it lacks, and installs and turns on{' '}
                    <Code>modularca-update.path</Code>. See{' '}
                    <ExternalLink href={`${DEPLOY_GUIDE}#the-systemd-unit-a-tarball-upgrade-keeps`}>
                        The systemd unit a tarball upgrade keeps
                    </ExternalLink>
                    .
                </li>
                <li>
                    <Ui>Password expiry notices</Ui> start with the upgrade where the password policy sets a maximum age:
                    an account is told 14, 7 and 1 days ahead.
                </li>
                <li>
                    The full list, with every migration and what it does to existing data, is the deploy guide&apos;s{' '}
                    {upgradeSection}.
                </li>
            </Group>

            <Group title="Sign-in, sessions and roles">
                <li>
                    <Ui>The Operator role no longer manages CAs.</Ui> It holds <Code>ca.approve</Code>, which approves,
                    rejects and executes ceremonies about CA keys; starting a ceremony, and any change to a CA or its
                    settings, needs <Code>ca.manage</Code>, which the Administrator role holds. An operator of one CA
                    approves that CA&apos;s key ceremonies, and no operator approves a change to a privileged account.
                    To give some operators the earlier abilities, make a custom role that holds <Code>ca.manage</Code>{' '}
                    on <ConsoleLink to="/admin/roles">Roles</ConsoleLink> and give it to a custom group.{' '}
                    <DocLink to="/quick-start/operator">Quick Start: operator</DocLink> is the page to hand to your
                    operators.
                </li>
                <li>
                    <Ui>An idle session warns before it ends:</Ui> a dialog says you will be signed out in under a minute,
                    and Stay signed in keeps the session.
                </li>
                <li>
                    <Ui>Access badges</Ui>, worn from the top bar, narrow what a session may do; widening asks for
                    step-up.
                </li>
                <li>
                    Every account lockout notifies administrators, once per lockout.
                </li>
            </Group>

            <Group title="Certificates and serial numbers">
                <li>
                    <Ui>Serial numbers in whole octets</Ui> everywhere the product stores or shows one.
                </li>
                <li>
                    <Ui>TLS Server and Client</Ui>, a new certificate profile for server and client authentication, and a
                    default validity a certificate profile can name for a request that names none. See{' '}
                    <DocLink to="/architecture/certificate-issuance">Certificate Issuance</DocLink>.
                </li>
                <li>
                    <Ui>Certificates and revocations come back from the signer&apos;s journal</Ui> after a database is
                    restored or a standby takes over; a restored certificate is marked &ldquo;restored&rdquo;.
                </li>
                <li>
                    <Ui>Bulk reissue</Ui> of every live certificate of a CA, from a plan with a dry run.
                </li>
                <li>
                    All Certificates is now <Ui>Leaf Certificates</Ui>, and Pending Requests is Certificate Requests.
                </li>
                <li>
                    <Ui>The built-in request profiles of a new install:</Ui> one &ldquo;Web TLS&rdquo; profile, for
                    websites and services over ACME or by hand, takes the place of Web Server (ACME) and Web TLS
                    (Internal) and needs no approval, by hand or over ACME. Code Signing and Encryption Key (ML-KEM)
                    wait for an approver other than the requester. An upgraded install keeps its request profiles as
                    they are. See{' '}
                    <DocLink to="/quick-start">Quick Start</DocLink>.
                </li>
                <li>
                    <Ui>A request made by hand under a protocol&apos;s request profile needs an approver.</Ui> In the
                    console or through the request API, a request under a profile EST, SCEP or CMP uses waits for an
                    approver other than the requester and cannot be issued in one step; over the protocol it still
                    issues unattended. Web TLS needs none. See{' '}
                    Protocol Config in the <DocLink to="/ui/admin">Management Console guide</DocLink>.
                </li>
                <li>
                    <Ui>A reissue that changes a certificate&apos;s names needs an approver</Ui> where a request made by
                    hand would: it becomes a request awaiting approval, and the certificate it replaces stays valid until
                    the request is issued, which revokes it as superseded unless the operator keeps it. One such request
                    waits per certificate. The same names, or a profile that needs no approval, still reissue at once. See{' '}
                    Leaf Certificates in the <DocLink to="/ui/admin">Management Console guide</DocLink>.
                </li>
            </Group>

            <Group title="CA keys and post-quantum">
                <li>
                    <Ui>CA re-key.</Ui> A CA gets a new key and keeps its name and its place in the chain: a new key is
                    staged, then activated, and the earlier key signs only CRLs and OCSP answers for what it issued. A
                    root gets link certificates between its two keys; subordinates are re-certified by the root&apos;s new
                    key; the system signing CA can be re-keyed too. A CA whose RSA key is under 3072 bits no longer has to
                    be replaced by a new CA. See Re-keying a CA under Authorities in the{' '}
                    <DocLink to="/ui/admin">Management Console guide</DocLink>.
                </li>
                <li>
                    <Ui>Cross-certification</Ui> between two roots of the instance, by a system administrator.
                </li>
                <li>
                    <Ui>A new install gets an Issuing CA</Ui> under the root; an existing install gets no new CA. See{' '}
                    <DocLink to="/architecture/ca-hierarchy">CA Hierarchy</DocLink>.
                </li>
                <li>
                    <Ui>More post-quantum keys:</Ui> SLH-DSA in all twelve sets for a CA key and in profiles,
                    Composite ML-DSA (experimental), and ML-KEM encryption certificates, with key delivery encrypted to
                    an ML-KEM certificate. A profile made before 0.5.0
                    does not list the new algorithms until an administrator adds them.
                </li>
                <li>
                    <Ui>PQC Only</Ui>, for the whole instance (the Certificates tab of{' '}
                    <ConsoleLink to="/admin/settings?tab=Certificates">Settings</ConsoleLink>) or one space. In the mode
                    only post-quantum keys and chains are issued; classical CAs go on publishing CRLs and answering OCSP.
                    It is off after an upgrade.
                </li>
                <li>
                    <ConsoleLink to="/admin/intel/post-quantum">Post-Quantum Readiness</ConsoleLink> reports what is
                    classical, what is post-quantum and what to move next.
                </li>
                <li>
                    Compliance closes a finding once its problem is gone, and records <Ui>Accept</Ui> with a reason where
                    it used to resolve.
                </li>
                <li>
                    The console&apos;s own TLS certificate may have an ML-DSA key; only some browsers open the console over
                    one.
                </li>
            </Group>

            <Group title="Console">
                <li>
                    <Ui>Walkthroughs and a crash course.</Ui> A Walkthrough button on the main pages points out their
                    parts, and each dashboard offers a crash course once.
                </li>
                <li>
                    <Ui>An (i) beside a field</Ui> opens what the field is for, underneath it.
                </li>
                <li>
                    <Ui>A phone layout:</Ui> tables become cards, the top bar fits, and controls are sized for a thumb.
                </li>
                <li>
                    <ConsoleLink to="/admin/update">Software Update</ConsoleLink> uploads a signed release package,
                    verifies it against the release key built into the running version, and has a helper on the host
                    install it (Linux tarball installs).
                </li>
                <li>
                    <ConsoleLink to="/admin/health">System Health</ConsoleLink> opens with what needs attention and is
                    where the instance mode is set.
                </li>
                <li>
                    <Ui>Protocol Configuration</Ui> is a table of CAs by protocol, with defaults for the CAs created
                    from now on.
                </li>
                <li>
                    Backup archives can be downloaded, uploaded and deleted on{' '}
                    <ConsoleLink to="/admin/backup">Backup &amp; Restore</ConsoleLink>.
                </li>
                <li>
                    <Ui>Renamed pages,</Ui> at the same addresses: Whitelists is IP Access Lists, and Spaces &amp; Quotas is
                    Spaces Policy.
                </li>
            </Group>

            <Group title="Documentation">
                <li>
                    <Ui>The documentation needs sign-in and a second factor,</Ui> and each account reads the pages its role
                    is for.
                </li>
                <li>
                    Quick Starts for <DocLink to="/quick-start">administrators</DocLink>,{' '}
                    <DocLink to="/quick-start/operator">operators</DocLink> and{' '}
                    <DocLink to="/quick-start/self-service">self-service</DocLink>; the Setup Guide is retired.
                </li>
                <li>
                    <Ui>The API Reference is generated from the API itself,</Ui> with a search box, and each endpoint says
                    who may call it. See <DocLink to="/api/authentication">Authentication</DocLink> to start.
                </li>
            </Group>

            <Group title="Deployment and upgrades">
                <li>
                    <Ui>Signed releases.</Ui> <Code>SHA256SUMS</Code> is signed with the release key, and the Linux
                    archive carries its own signature; an installed binary checks them with{' '}
                    <Code>--verify-release</Code> and <Code>--verify-package</Code>. See{' '}
                    <ExternalLink href={`${DEPLOY_GUIDE}#checking-a-download`}>Checking a download</ExternalLink>.
                </li>
                <li>
                    From 0.5.0 on, later releases can be installed from the console or with the update helper; the upgrade
                    from 0.4.5 is made from an unpacked archive.
                </li>
                <li>
                    <DocLink to="/architecture/config-lifecycle">Configuration Lifecycle</DocLink> has the setting changes
                    of the upgrade.
                </li>
            </Group>

            <Group title="API and integrations">
                <li>
                    <Code>GET /api/v1/admin/post-quantum/readiness</Code> answers what Post-Quantum Readiness shows.
                </li>
                <li>
                    ACME answers <Code>badCSR</Code> for a finalize request whose CSR it cannot read, and administrators
                    can list and deactivate the ACME accounts of the CAs they manage.
                </li>
                <li>
                    <Code>GET /api/v1/admin/ceremonies</Code> is paged.
                </li>
            </Group>
        </div>
    );
}
