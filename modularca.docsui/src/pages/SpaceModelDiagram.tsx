import { Decision, Diagram, Edge, Group, Label, Node } from '../components/Diagrams';

const code = 'text-sm bg-raised px-1.5 py-0.5 rounded';

export default function SpaceModelDiagram() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Instance and Space Model
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                A ModularCA deployment is one instance, run for one organization. The instance owns its own
                infrastructure CAs (the system signing CA and any SSH CAs) and the system groups; none of
                them belongs to a space. Spaces group the other CAs for delegated administration: a space
                owns the CAs created in it, CAs have groups, and groups contain users with role-based
                permissions. Bootstrap creates the first space, named after the organization, which owns
                the root CA. Spaces were called tenants before 0.4.0.
            </p>

            {/* Model Diagram */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Instance and Spaces</h2>
                <Diagram
                    label="One instance holding, outside any space, the system signing CA, the SSH CAs and the system groups, and a space named Acme that holds a root CA, an intermediate CA and their groups."
                    width={760} height={364} minWidth={640}
                    caption={<>
                        The instance holds everything. Outside any space are the system signing CA, the SSH CAs and
                        the four system groups. The space &ldquo;Acme&rdquo; holds a root CA and the intermediate
                        CA the root signs; each CA has four groups of its own, named with the space, the CA label
                        and a role, and the space has four space-wide groups. People get their rights by being
                        members of these groups. The instance and each space carry their own CA policy.
                    </>}>
                    <Group x={10} y={10} w={740} h={344} title="ModularCA instance" sub="CAs outside a space follow the instance's own CA policy" />
                    <Group x={26} y={64} w={250} h={274} title="No space" sub="instance scope" />
                    <Node cx={151} y={114} title="System signing CA" sub="signs keystore files" tone="internal" w={214} />
                    <Node cx={151} y={184} title="SSH CAs" sub="sign SSH certificates" w={214} />
                    <Node cx={151} y={254} title="System groups" sub="system-super and three more" tone="leaf" w={214} />
                    <Group x={292} y={64} w={442} h={274} title="Space &quot;Acme&quot;" sub="its own CA policy" />
                    <Node cx={397} y={114} title="Acme Root CA" sub="self-signed" tone="anchor" w={180} />
                    <Edge d="M487 141 H535" />
                    <Label x={511} y={133}>signs</Label>
                    <Node cx={627} y={114} title="Acme Issuing CA" sub="intermediate" w={180} />
                    <Edge d="M397 168 V198" />
                    <Label x={405} y={188} anchor="start">its groups</Label>
                    <Node cx={397} y={200} title="acme_root-ca_admin" sub="_operator, _auditor, _user" tone="leaf" w={200} />
                    <Edge d="M627 168 V198" />
                    <Label x={635} y={188} anchor="start">its groups</Label>
                    <Node cx={627} y={200} title="acme_issuing-ca_admin" sub="_operator, _auditor, _user" tone="leaf" w={200} />
                    <Node cx={512} y={270} title="space-acme-admin" sub="-operator, -auditor, -user: space-wide" tone="leaf" w={250} />
                </Diagram>
            </section>

            {/* The Instance */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">The Instance</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Instance-wide settings belong to the instance, not to a space. A CA, group, Kerberos realm,
                    grant or role assignment with no space is at instance scope.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The system signing CA and SSH CAs are instance CAs: they have no space</li>
                    <li>The system groups (system-super, system-admin, system-operator, system-auditor) have no space</li>
                    <li>Instance CA policy lives on the <code className={code}>SecurityPolicy</code> row
                        (the Instance card of Spaces Policy): RequireKeyCeremony, CeremonyRequiredApprovals, MaxValidityDays and ValidityCeilingBehavior</li>
                    <li>Scopes are independent: the instance's policy governs instance CAs only, and a space's policy governs its own CAs only; nothing merges</li>
                    <li>Members of a system group, or of an instance CA's group, see the instance CAs</li>
                </ul>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Upgrading from 0.3.x:</span> release 0.4.0 folds the former System
                        tenant into the instance, and renames tenants to spaces. Their ids are kept, and each space's
                        <code className={code}>org-&lt;slug&gt;-*</code> groups become <code className={code}>space-&lt;slug&gt;-*</code>.
                    </p>
                </div>
            </section>

            {/* Spaces */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Spaces</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Spaces delegate administration within one organization. They share sign-in, backups, the
                    audit trail and instance administrators. For a separate customer, create a separate instance.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Created by system administrators on the Spaces Policy page, or with POST /api/v1/admin/spaces</li>
                    <li>Own their CA hierarchy, profiles and ceilings; their administrators see only what the space holds</li>
                    <li>Are not counted, limited or licensed: one instance may have any number of spaces</li>
                    <li>Can be enabled or disabled without affecting other spaces (the CAs of a disabled space stop issuing, and so do the CAs beneath them in other spaces, but they continue responding and revoking through the protocols they have enabled, CRLs and OCSP included, and their certificates can still be downloaded)</li>
                    <li>Support soft-delete
                        (<code className={code}>IsDeleted</code>), hidden by the soft-delete query filter, which is the only global filter left; it filters no space</li>
                    <li>URL-safe <code className={code}>Slug</code> field, which the console's <code className={code}>?space=</code> scope names</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Space Fields</h3>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Field</th>
                            <th className="text-left py-2 text-ink font-semibold">Description</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">IsEnabled</td>
                            <td className="py-2">Whether the space is active. A disabled space cannot issue certificates</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">RequireKeyCeremony</td>
                            <td className="py-2">When true, creating, revoking, renewing or re-keying one of this space's CAs, retiring one of its keys or cross-certifying it requires a multi-party key ceremony (the instance has its own)</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">CeremonyRequiredApprovals</td>
                            <td className="py-2">Number of approvals a ceremony needs before it can be executed (default: 2). The person who starts the ceremony is not counted and cannot approve</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">MaxValidityDays</td>
                            <td className="py-2">Longest validity a leaf certificate of this space's CAs may carry (0 = unlimited). It is a ceiling, not a quota</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">ValidityCeilingBehavior</td>
                            <td className="py-2">Whether a longer console or API request is shortened to the ceiling (the default) or refused</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">UserCeremonyRequiredApprovals</td>
                            <td className="py-2">The user quorum: how many approvals a controlled-user ceremony (promoting, demoting or deleting a privileged user) on this space's CAs needs. Empty means 1. It is separate from <code className={code}>CeremonyRequiredApprovals</code></td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">PqcOnlySince</td>
                            <td className="py-2">When PQC Only was turned on for the space; empty while it is off. In the mode the space&apos;s CAs, and every certificate they sign, must be post-quantum. The instance&apos;s own PQC Only puts every space in the mode as well</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 data-mono">CanBeDeleted</td>
                            <td className="py-2">Bootstrap-created spaces are protected from deletion</td>
                        </tr>
                    </tbody>
                </table>
            </section>

            {/* Group Naming Convention */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Group Naming Convention</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Auto-generated CA groups are named
                    <code className={code}>&#123;spaceSlug&#125;_&#123;caLabel&#125;_&#123;role&#125;</code>,
                    with underscores between the three segments and a lowercase role. The space slug keeps the
                    names of two spaces' groups apart; the underscores remove the hyphen-boundary ambiguity in a name like
                    <code className={code}>modularca_modularca-root-cert-1_admin</code>.
                    Instance CAs have no space, so their groups use the slug <code className={code}>system</code>,
                    which no space may take. Each space also has four space-wide groups,
                    <code className={code}>space-&#123;slug&#125;-admin</code>, <code className={code}>-operator</code>,
                    <code className={code}>-auditor</code> and <code className={code}>-user</code>. System-level groups use a
                    <code className={code}>system-</code> prefix.
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Scope</th>
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Prefix</th>
                            <th className="text-left py-2 text-ink font-semibold">Examples</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Space-wide</td>
                            <td className="py-2 pr-4 data-mono">{'space-{spaceSlug}-'}</td>
                            <td className="py-2 data-mono">space-acme-admin, space-acme-operator</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">CA-scoped</td>
                            <td className="py-2 pr-4 data-mono">{'{spaceSlug}_{caLabel}_'}</td>
                            <td className="py-2 data-mono">acme_webserver-ca_admin, acme_webserver-ca_operator</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Instance CA</td>
                            <td className="py-2 pr-4 data-mono">{'system_{caLabel}_'}</td>
                            <td className="py-2 data-mono">system_system-signing-ca_admin</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4">System (global)</td>
                            <td className="py-2 pr-4 data-mono">system-</td>
                            <td className="py-2 data-mono">system-admin, system-super</td>
                        </tr>
                    </tbody>
                </table>
            </section>

            {/* Groups and Roles */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">CA-Scoped Groups and Roles</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Authorization is based on CA-scoped groups rather than global roles. When a CA is created,
                    four groups are generated for it, named with the space slug, the CA label and a role, as
                    above. Users are added to groups, and the role of a group determines their permissions.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Auto-Generated Groups per CA</h3>
                <p className="text-ink leading-relaxed mb-3">
                    When a CA with label <code className={code}>webserver-ca</code> is
                    created inside space <code className={code}>acme</code>,
                    these four groups are generated automatically:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    acme_webserver-ca_admin&nbsp;&nbsp;&nbsp;&nbsp;-- Administrator: full control over this CA<br />
                    acme_webserver-ca_operator&nbsp;-- Operator: approve, issue and revoke certificates, approve this CA&apos;s ceremonies<br />
                    acme_webserver-ca_auditor&nbsp;&nbsp;-- Auditor: read the audit trail, certificates, profiles and groups<br />
                    acme_webserver-ca_user&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;-- Requester: self-service certificate requests
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">System Groups</h3>
                <p className="text-ink leading-relaxed mb-3">
                    System groups provide global access across all CAs and spaces in the instance.
                    Their names start with <code className={code}>system-</code>:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    system-super&nbsp;&nbsp;&nbsp;&nbsp;-- Full access to everything (superuser)<br />
                    system-admin&nbsp;&nbsp;&nbsp;&nbsp;-- Full platform administration<br />
                    system-operator -- Approve, issue and revoke certificates on all CAs, and approve their key ceremonies<br />
                    system-auditor&nbsp;&nbsp;-- Read the audit trail, certificates, profiles, CAs and groups of every CA
                </div>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-4">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Important:</span> The <code className={code}>system-super</code> group
                        grants unrestricted access to all resources in every space. Membership should be tightly controlled.
                    </p>
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">Roles</h3>
                <p className="text-ink leading-relaxed mb-3">
                    A group&apos;s permissions come from its roles: its base role, which is its template, and any
                    extra roles a system administrator gives a custom group. A role is a set of capabilities, and a
                    member holds them where the group applies: on one CA, across one space, or on every CA for an
                    instance group. Four roles are built in and cannot be changed; a system administrator can add
                    roles of their own on the Roles page.
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Role</th>
                            <th className="text-left py-2 text-ink font-semibold">What it allows</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Administrator</td>
                            <td className="py-2">Every capability: create and manage CAs, profiles, groups and users, issue and revoke certificates, read the audit trail</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Operator</td>
                            <td className="py-2">Approves, issues, reissues and revokes certificates, manages enrollment credentials, and approves ceremonies about CA keys (ca.approve). It holds no ca.manage, so it changes no CA, profile or CA setting and starts no ceremony</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Auditor</td>
                            <td className="py-2">Reads the audit trail, and views certificates, profiles, CAs and groups. It changes nothing</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 data-mono">Requester</td>
                            <td className="py-2">Requests certificates and views them</td>
                        </tr>
                    </tbody>
                </table>
            </section>

            {/* Quorum Settings */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Quorum Settings</h2>
                <p className="text-ink leading-relaxed mb-3">
                    A key ceremony needs a number of approvals before it can be executed. The rule is the
                    same everywhere: the person who starts a ceremony never approves it, and the required
                    number counts approvers only. A requirement of 1 therefore takes two people, the one who
                    starts and one who approves, and a requirement of 2 takes three.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Creating a root, intermediate or SSH CA, deleting an SSH CA, revoking a CA, and changing the policy of a space or of the instance take the number its space, or the instance, sets (<code className={code}>CeremonyRequiredApprovals</code>, 2 by default)</li>
                    <li>Any other operation on an existing CA takes the quorum of that CA's administrator group, which is 1 by default</li>
                    <li>Renewing a CA's certificate, re-keying the CA and retiring one of its keys take the larger of those two numbers</li>
                    <li>Cross-certifying two roots takes the strictest of each root's scope number and each root's administrator group quorum</li>
                    <li>Since 0.5.0 a ceremony about CA keys is approved by holders of ca.approve, administrators and operators, across the instance or the ceremony&apos;s space, or on the CA itself for a space&apos;s ceremony on one of its CAs. ca.manage alone starts a ceremony and approves none</li>
                    <li>A controlled-user ceremony (promoting, demoting or deleting a privileged user) takes its own number, the user quorum: the system&apos;s and the instance&apos;s on Spaces Policy, a space&apos;s on its page. No operator approves one</li>
                    <li>The number is never less than 1, each person approves once, and nothing approves a ceremony automatically</li>
                    <li>A ceremony that could never get its approvals is refused when it is started: there must be at least as many people who could approve it, other than the one starting it, as it needs</li>
                    <li>Ceremonies are started, approved and executed on the Ceremonies page; the space's numbers are set on its page under Spaces Policy, the instance's in the Instance card of Spaces Policy</li>
                </ul>
                <Diagram
                    label="A ceremony from start to execution: refused at once when too few other people could approve it, pending until it has its approvals, then approved and executed."
                    width={574} height={534} minWidth={460}
                    caption={<>
                        Starting a ceremony is refused, and nothing is created, when fewer people other than the
                        one starting it could approve it than it needs. Otherwise it is pending for up to 24
                        hours while others approve; whoever started it can never approve it. Until it has its
                        approvals it stays pending, or ends rejected, canceled or expired. With them it is
                        approved, and executing it within seven days carries out the operation.
                    </>}>
                    <Node cx={200} y={14} title="Start a ceremony" sub="with step-up MFA" w={230} />
                    <Edge d="M200 68 V88" />
                    <Decision cx={200} cy={132} w={260} h={84} title="Enough approvers" sub="besides the starter?" />
                    <Edge d="M330 132 H368" />
                    <Label x={349} y={124}>no</Label>
                    <Node cx={465} y={105} title="Refused" sub="nothing is created" tone="leaf" w={190} />
                    <Edge d="M200 174 V198" />
                    <Label x={208} y={191} anchor="start">yes</Label>
                    <Node cx={200} y={200} title="Pending" sub="for up to 24 hours" w={230} />
                    <Edge d="M200 254 V274" />
                    <Decision cx={200} cy={318} w={260} h={84} title="Approvals reached?" sub="the starter cannot approve" />
                    <Edge d="M330 318 H368" />
                    <Label x={349} y={310}>not yet</Label>
                    <Node cx={465} y={291} title="Still pending" sub="or rejected, canceled, expired" tone="leaf" w={190} />
                    <Edge d="M200 360 V384" />
                    <Label x={208} y={377} anchor="start">yes</Label>
                    <Node cx={200} y={386} title="Approved" sub="seven days to execute" w={230} />
                    <Edge d="M200 440 V464" />
                    <Node cx={200} y={466} title="Executed" sub="the operation is carried out" w={230} />
                </Diagram>
            </section>

            {/* Quota Enforcement */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Quota Enforcement</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Quotas are configured per CA, on the CA's admin group. Each is a
                    total, not a number per hour or day: it counts what the CA holds at one time and does not
                    reset with time. Request throttling is a different feature, the rate limits.
                    Space-level quotas (max CAs, certificates and users) were removed in 0.4.0.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Quotas of a CA</h3>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Quota</th>
                            <th className="text-left py-2 text-ink font-semibold">Description</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Max Certificates</td>
                            <td className="py-2">The most certificates the CA may have active at one time (set on the CA's admin group). Room comes back when a certificate expires or is revoked</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4">Max Pending Requests</td>
                            <td className="py-2">The most requests that may wait for a decision at the CA at one time (set on the CA's admin group). It is shown beside the number waiting, and it is a soft cap: a guide value that ModularCA records but does not enforce</td>
                        </tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed mb-3">
                    Max Cert Validity, on the same console page, is not a quota. It is a ceiling on how long a
                    leaf certificate may be valid, set per space and for the instance, and nothing is counted
                    against it. A request made in the console or through the API for a longer validity is
                    shortened to the ceiling or refused, whichever the scope's &ldquo;Over the ceiling&rdquo;
                    setting says. A request from an enrollment protocol, an automatic renewal and the renewal
                    of the web certificate are always shortened. CA and infrastructure certificates are not
                    held to the ceiling.
                </p>
                <Diagram
                    label="The certificate quota at issuance: a CA without a limit issues; a CA with one counts its active certificates and issues only when there is room."
                    width={574} height={352} minWidth={460}
                    caption={<>
                        A CA with no certificate limit issues without counting. A CA with a limit counts its
                        active certificates, one issuance at a time so two cannot both take the last place, and
                        issues when there is room. With no room the request is refused with HTTP 409 and error{' '}
                        <code className={code}>MCA-RES-002</code>. Infrastructure certificates, such as a CA&rsquo;s own OCSP
                        responder certificate, skip the check.
                    </>}>
                    <Node cx={200} y={14} title="Issuance" sub="by any path" w={230} />
                    <Edge d="M200 68 V88" />
                    <Decision cx={200} cy={132} w={260} h={84} title="Does the CA have" sub="a certificate limit?" />
                    <Edge d="M330 132 H368" />
                    <Label x={349} y={124}>no</Label>
                    <Node cx={465} y={105} title="Continue" sub="nothing is counted" tone="leaf" w={190} />
                    <Edge d="M200 174 V198" />
                    <Label x={208} y={191} anchor="start">yes</Label>
                    <Decision cx={200} cy={242} w={260} h={84} title="Room for one more" sub="active certificate?" />
                    <Edge d="M330 242 H368" />
                    <Label x={349} y={234}>yes</Label>
                    <Node cx={465} y={215} title="Continue" sub="to the remaining checks" tone="leaf" w={190} />
                    <Edge d="M200 284 V306" />
                    <Label x={208} y={300} anchor="start">no</Label>
                    <Node cx={200} y={308} title="Refused with 409" w={230} />
                </Diagram>
            </section>

            {/* Space Fence */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">The Space Fence</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The isolation boundary is the instance; a space is a scope for delegating administration,
                    not a partition of data. There is no space query filter: each endpoint that lists or reads
                    rows of several spaces applies the caller's fence explicitly, and the fence equals what
                    authorization allows.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>CAs and groups carry a space ID; instance CAs and system groups carry none</li>
                    <li>The fence holds the spaces of the caller's groups, of space-scoped grants and roles on the user, and of the CAs the user holds grants on; instance rows need an instance group or a grant on an instance CA</li>
                    <li>A capability held at system scope (system operator, system auditor and the like) opens every space for that capability only: a system auditor who also operates one CA sees the audit views of every space, and operator configuration only in the space of that CA</li>
                    <li>CA labels and names are unique across the instance, so a label in a URL names one CA</li>
                    <li>A certificate profile is used only by a CA of its own scope, whatever the protocol</li>
                    <li>The Management Console's scope switcher narrows what a caller may see; it never widens it</li>
                </ul>
                <Diagram
                    label="How a signed-in request is fenced: the fence is resolved from the caller's groups, grants and roles, narrowed to the capability the endpoint asks for, and opens every space only when that capability is held at system scope."
                    width={694} height={276} minWidth={560}
                    caption={<>
                        For every signed-in request the fence is resolved from all of the caller&rsquo;s groups,
                        grants and roles. The endpoint narrows it to the capability its policy asks for. A caller
                        who holds that capability at system scope gets the rows of every space and of the
                        instance; anyone else gets the rows of the spaces, and of the instance, only where
                        something confers that capability on them.
                    </>}>
                    <Node cx={104} y={14} title="Signed-in request" sub="a list or a read" w={180} />
                    <Edge d="M194 41 H222" />
                    <Node cx={324} y={14} title="Resolve the fence" sub="groups, grants, roles" w={200} />
                    <Edge d="M424 41 H452" />
                    <Node cx={569} y={14} title="Narrow it" sub="to the endpoint's capability" w={230} />
                    <Edge d="M569 68 V94" />
                    <Decision cx={569} cy={138} w={230} h={84} title="Held at" sub="system scope?" />
                    <Edge d="M454 138 H426" />
                    <Label x={440} y={130}>yes</Label>
                    <Node cx={324} y={111} title="Every space" sub="and the instance's rows" tone="leaf" w={200} />
                    <Edge d="M569 180 V206" />
                    <Label x={577} y={198} anchor="start">no</Label>
                    <Node cx={569} y={208} title="Fenced spaces" sub="where it is conferred" tone="leaf" w={230} />
                </Diagram>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Important:</span> The fence is application-level,
                        not database-level. All spaces share the same database. Each endpoint applies the
                        caller's fence, which the space fence middleware stores for the request.
                    </p>
                </div>
            </section>
        </div>
    );
}
