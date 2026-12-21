import { Diagram, Edge, Label, Node } from '../components/Diagrams';

export default function ConfigLifecycle() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Configuration Lifecycle
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                ModularCA keeps its configuration in a few YAML files, written at setup, and in the database.
                The files hold what a host needs before it can reach the database and what differs from host
                to host; the settings of the whole instance, and its secrets, are stored in the database.
            </p>
            <div className="border-l-4 border-info bg-info-soft p-4 rounded-r mb-8">
                <p className="text-ink text-sm">
                    This page describes work on the host and on the whole instance: its files, the stored
                    settings, host commands, upgrades and resets. Most of it needs a system administrator, or
                    access to the host as the service account. An administrator of one space or one CA can read
                    it but cannot do most of it.
                </p>
            </div>

            {/* Overview Diagram */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">File Progression</h2>
                <Diagram
                    label="Setup reads setup-database.yaml, and bootstrap.yaml when run unattended, and writes db.yaml and config.yaml. Every start reads those two files and then the settings stored in the database."
                    width={818} height={228} minWidth={680}
                    caption={<>
                        Setup, by the wizard or by <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--bootstrap</code>, reads the
                        superuser sign-in from <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">setup-database.yaml</code>, a
                        file put there by hand or written by the database step of the wizard, and deletes it when
                        setup is done; the dashed line is{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">bootstrap.yaml</code>, which only an unattended
                        run reads. Setup writes <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> and{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>. Every start reads{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> to reach the database and{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> for the settings of that host,
                        then takes the instance-wide settings and the secrets from the database.
                    </>}>
                    <Node cx={109} y={20} title="setup-database.yaml" sub="database superuser sign-in" w={190} />
                    <Node cx={109} y={110} title="bootstrap.yaml" sub="input to --bootstrap only" w={190} />
                    <Edge d="M204 47 H219 V83 H232" />
                    <Edge d="M204 137 H219 V101 H232" dashed />
                    <Node cx={309} y={65} title="Setup" sub="wizard or --bootstrap" tone="anchor" w={150} />
                    <Edge d="M384 83 H399 V47 H412" />
                    <Edge d="M384 101 H399 V137 H412" />
                    <Node cx={499} y={20} title="db.yaml" sub="database sign-in" w={170} />
                    <Node cx={499} y={110} title="config.yaml" sub="this host's settings" w={170} />
                    <Edge d="M584 47 H599 V83 H612" />
                    <Edge d="M584 137 H599 V101 H612" />
                    <Node cx={709} y={65} title="A node starts" sub="every start, every host" w={190} />
                    <Edge d="M709 158 V121" />
                    <Node cx={709} y={160} title="Stored settings" sub="in the database" tone="leaf" w={190} />
                </Diagram>
            </section>

            {/* setup-database.yaml */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">setup-database.yaml</h2>
                <div className="flex items-center gap-2 mb-3">
                    <span className="px-2 py-1 text-xs font-medium bg-warn-soft text-warn rounded">Pre-setup</span>
                    <span className="px-2 py-1 text-xs font-medium bg-sunken text-ink-muted rounded">Manual creation</span>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    This file provides the initial database connection information needed to start the setup
                    wizard or an unattended bootstrap. Write it by hand or with a deployment script, or let the
                    database step of the wizard write it from what you type there.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Contents</h3>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# setup-database.yaml
# Deleted after successful setup -- the superuser credentials are not needed again.
SqlRoot:
  Host: localhost
  Port: 5432
  Username: postgres
  Password: "your-superuser-password-here"

SqlApp:
  Database: modularca-app
  Username: modularca_app

SqlAudit:
  Database: modularca-audit
  Username: modularca_audit`}</pre>
                </div>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Security note:</span> This file contains the PostgreSQL superuser
                        password in plain text. Give it restricted file permissions (600). Setup deletes it when it
                        finishes, and so does a reset. The superuser sign-in is not written to any other file.
                    </p>
                </div>
            </section>

            {/* db.yaml */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">db.yaml</h2>
                <div className="flex items-center gap-2 mb-3">
                    <span className="px-2 py-1 text-xs font-medium bg-ok-soft text-ok rounded">Generated by setup</span>
                    <span className="px-2 py-1 text-xs font-medium bg-crit-soft text-crit rounded">Deleted by reset</span>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Generated during the setup wizard. Contains the runtime database connection strings using
                    the application-level credentials (not the superuser). This file is read on every application
                    startup.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Contents</h3>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# db.yaml (generated)
App:
  Host: localhost
  Port: 5432
  Database: modularca-app
  Username: modularca_app
  Password: "..."
  SslMode: Require           # Disable | Allow | Prefer | Require | VerifyCA | VerifyFull
Audit:
  Host: localhost
  Port: 5432
  Database: modularca-audit
  Username: modularca_audit
  Password: "..."
  SslMode: Require`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>Two <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">DbInstance</code> objects (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">App</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Audit</code>), not raw connection strings</li>
                    <li>Passwords are auto-generated during setup</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SslMode</code> defaults to <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Require</code> to enforce TLS on database connections; downgrading weakens transport security</li>
                    <li>Deleted by <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--reset</code> and regenerated by the next setup run &mdash; the database users and grants themselves are left in place</li>
                    <li>Should not be manually edited unless migrating databases</li>
                </ul>
            </section>

            {/* config.yaml */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">config.yaml</h2>
                <div className="flex items-center gap-2 mb-3">
                    <span className="px-2 py-1 text-xs font-medium bg-ok-soft text-ok rounded">Generated by setup</span>
                    <span className="px-2 py-1 text-xs font-medium bg-sunken text-ink-muted rounded">One per host</span>
                    <span className="px-2 py-1 text-xs font-medium bg-crit-soft text-crit rounded">Deleted by reset</span>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Setup writes this file. It holds the settings that belong to one host: its listeners, its
                    files and paths, its logging to disk, its place behind a proxy, the roles it runs and how
                    it reaches the signer. Every host of an instance has its own. The settings of the whole
                    instance are not decided here; they are in the settings store, described in the next
                    section.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">What the file decides</h3>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# config.yaml: the settings of this host (an excerpt; the values are examples)
Http:
  Port: 8080                    # plain HTTP listener; 0 opens none
  TrustedProxyCidrs: ""         # address/prefix list; empty = loopback only. A bad entry stops the start
                                # Only proxies that end TLS: never a passthrough proxy
  ProxyProtocol: false          # plain HTTP listener requires a PROXY header
  ProxyProtocolTrustedCidrs: "" # who may send it; required when either listener takes it

Https:
  Mode: "SelfIssued"            # SelfIssued | Custom | Pending
  ListenAddress: "0.0.0.0"
  Port: 8443
  CertificatePath: "config/api-tls.pfx"
  CertificatePassword: "..."
  ProxyProtocol: false          # HTTPS listener requires a PROXY header, read before TLS

Health:
  LoopbackPort: 0               # loopback-only health listener for --check-ready; 0 = off

Security:
  BehindReverseProxy: false     # true needs Http.TrustedProxyCidrs, or the start is refused

Logging:
  FilePath: "logs/modularca-.log"
  RetentionDays: 30
  MaxFileSizeMb: 100
  ConsoleFormat: "Auto"         # Auto | Systemd | Json | Text
  VerboseErrors: false

Backup:
  OutputPath: "backups"
  EncryptionKeyPath: "config/backup.key"`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>Also kept here: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Roles</code>, the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Signer</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Ingress</code> sections, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Mtls.TrustedCaCertPaths</code>, the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PolicySync</code> section, the Windows event log names, the audit archive path, the backup encryption mode and password file, and the schema wait times under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Schema</code></li>
                    <li>A change to one of these on the Settings page is saved to this file, on the host that served the request. The page marks such a field <strong>This host</strong></li>
                    <li>An instance-wide setting typed into this file is ignored: the start logs a warning that names it, and the control role rewrites the file without it, keeping a copy of the file as it was</li>
                    <li>The two single API keys, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">IntegrationApi.ApiKey</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertManager.ApiKey</code>, are secrets of the settings store, kept as hashes. Only the one-time move out of this file at the first start leaves them out</li>
                    <li>A setting that an environment variable supplies stays as the environment gave it</li>
                </ul>
            </section>

            {/* Settings store */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">The settings store</h2>
                <div className="flex items-center gap-2 mb-3">
                    <span className="px-2 py-1 text-xs font-medium bg-accent-soft text-accent-ink rounded">In the database</span>
                    <span className="px-2 py-1 text-xs font-medium bg-sunken text-ink-muted rounded">One value for the instance</span>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Every setting that has one value for the whole instance is kept in the application
                    database: sign-in and token rules, LDAP sign-in, email, ACME, certificate policy, the
                    schedules, the public name of the instance (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Https.PublicDomain</code>,{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Https.PublicPort</code>), CORS, HSTS and the rest. Only a setting
                    that differs from its built-in default is stored. Each change gets a revision number and is
                    kept in a history with who made it, when, and from where, and each change is written to the
                    audit log.
                </p>
                <Diagram
                    label="Where a setting is kept: the settings of one host in that host's config.yaml, instance-wide settings in the database, and six secrets in the database wrapped by the signer. An environment variable wins over all three."
                    width={760} height={214} minWidth={640}
                    caption={<>
                        A setting is kept in one of three places. A setting of one host stays in that host&apos;s{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>. An instance-wide setting is
                        a row in the database. A secret the node has to use is also in the database, wrapped by
                        the signer, so the database never holds it in the clear. A value an environment variable
                        supplies wins over all three on the node that has the variable.
                    </>}>
                    <Node cx={130} y={20} title="Settings page" sub="or --settings on the host" tone="anchor" w={220} />
                    <Edge d="M130 74 V118" />
                    <Edge d="M240 47 H380 V118" />
                    <Edge d="M240 47 H630 V118" />
                    <Node cx={130} y={120} title="config.yaml" sub="this host's settings" w={220} />
                    <Node cx={380} y={120} title="Database" sub="instance-wide settings" tone="leaf" w={220} />
                    <Node cx={630} y={120} title="Database, wrapped" sub="six secrets, by the signer" tone="leaf" w={220} />
                    <Label x={380} y={200}>An environment variable on a node wins over all three on that node</Label>
                </Diagram>

                <h3 className="text-lg font-semibold text-ink mb-2">The tags on the Settings page</h3>
                <p className="text-ink leading-relaxed mb-3">
                    In the console, Settings shows beside each field where it is kept and when a saved change
                    takes effect:
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Tag</th>
                            <th className="text-left py-2 text-ink font-semibold">Meaning</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 font-semibold">Live</td>
                            <td className="py-2">A saved change takes effect at once on the node that saved it. Other nodes take it at their next start.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 font-semibold">Restart</td>
                            <td className="py-2">A saved change takes effect when the node next starts.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 font-semibold">This host</td>
                            <td className="py-2">Kept in this host&apos;s <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>, not in the database. Other hosts have their own value.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 font-semibold">File</td>
                            <td className="py-2">Read from a file at start and not from the database: a database sign-in setting, or one the signer holds.</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 font-semibold">Environment</td>
                            <td className="py-2">Set by an environment variable on this node, which wins. The field cannot be changed in the console.</td>
                        </tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed mb-3">
                    A card&apos;s header sums this up for the fields the card holds. The same descriptions,
                    without any value, come from{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GET /api/v1/admin/settings</code>.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Retired in 0.5.0:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">JWT.ExpirationMinutes</code> is
                    no longer a setting. An access token lasts 7 minutes, fixed, and the console renews it from minute 5;
                    the Session Idle Timeout is the number an administrator sets. A row an earlier build stored under the
                    old key is cleared once at start, with a line in the log.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Secrets</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Six secrets the node has to use are stored wrapped by the signer: the JWT secret, the LDAP
                    bind password, the email password, the email OAuth2 access token, the email OAuth2 client
                    secret and the webhook endpoints, which carry their signing secrets. A node reads them at
                    its start by asking the signer to unwrap each one, so the signer must be unlocked and in
                    reach. The console never shows a secret; it says only whether one is stored.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>Where the signer is another process and does not answer at the start, the node reads the secrets once it does, without a restart, and reports itself not ready until then</li>
                    <li>The JWT secret is replaced from the console without anyone typing a value (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/settings/jwt-secret/rotate</code>, with step-up MFA). Each node uses the new secret from its next start, when access tokens signed with the old one are refused</li>
                    <li>A history entry for a secret carries a digest of what was stored, never the value</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">The first start, and an upgrade</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The control role moves the instance-wide settings and the secrets out of{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> into the database once, at the first start
                    that finds them there. It then rewrites the file with this host&apos;s settings only and keeps
                    the file as it was, less the moved secrets, as{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml.pre-settings-&lt;time&gt;.bak</code>. From then on
                    the file does not decide an instance-wide setting.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Changing a setting from the host</h3>
                <p className="text-ink leading-relaxed mb-3">
                    When a setting has locked the administrators out of the console, change it on the host.
                    The command writes through the same store as the console, with the same checks, history
                    entry and audit record, under the name of the host and the operating system user. It asks
                    for no step-up. Run it as the service account, never as root. A running service takes the
                    change at its next start.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`sudo -u modularca /opt/modularca/ModularCA.API --settings list
sudo -u modularca /opt/modularca/ModularCA.API --settings get IpWhitelist.Enabled
sudo -u modularca /opt/modularca/ModularCA.API --settings set IpWhitelist.Enabled false --reason "locked out"
sudo -u modularca /opt/modularca/ModularCA.API --settings clear IpWhitelist.Enabled
sudo -u modularca /opt/modularca/ModularCA.API --settings history IpWhitelist.Enabled`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">list</code> shows the settings that have been set; <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">get</code> shows one setting with its value, where it comes from and its default; <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">clear</code> puts a setting back to its built-in default</li>
                    <li>A key is written with dots or with underscores. A value is JSON; plain text is accepted for a text setting</li>
                    <li>A setting that is kept in a file is refused: edit that host&apos;s <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> and restart</li>
                </ul>
            </section>

            {/* Security Policy (DB-backed) */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Security Policy (DB-backed)</h2>
                <div className="flex items-center gap-2 mb-3">
                    <span className="px-2 py-1 text-xs font-medium bg-accent-soft text-accent-ink rounded">Runtime modifiable</span>
                    <span className="px-2 py-1 text-xs font-medium bg-sunken text-ink-muted rounded">Not in config.yaml</span>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Session/lockout, MFA, OCSP responder posture, login banner, and approval policy
                    used to live under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">security:</code> in
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> config.yaml</code>. Those fields moved to the single-row
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> SecurityPolicy</code> table so they can be changed without
                    a restart and without writing a file. Manage via
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> GET/PUT /api/v1/admin/security-policy</code>.
                    The policy is a row of its own, apart from the settings store, so{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--settings</code> on the host does not reach it.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li><span className="font-semibold">Session / lockout:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MaxFailedLoginAttempts</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LockoutMinutes</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SessionIdleTimeoutMinutes</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MaxConcurrentSessions</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MaxSessionLifetimeHours</code></li>
                    <li><span className="font-semibold">Login posture:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LoginResponseDelayMs</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LoginBanner</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LoginBannerTitle</code></li>
                    <li><span className="font-semibold">MFA / step-up:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MfaSessionTtlSeconds</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">StepUpTokenTtlSeconds</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">StepUpFailureThreshold</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">StepUpFailureWindowSeconds</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">WebAuthnChallengeTtlSeconds</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RequireWebAuthnUserVerification</code></li>
                    <li><span className="font-semibold">OCSP responder:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">AllowCaDirectSigning</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RequireNoCheckExtension</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RequireSignedRequests</code>, the default <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">nextUpdate</code> TTLs <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">DefaultGoodResponseTtlMinutes</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">DefaultRevokedResponseTtlMinutes</code>, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MaxSingleRequestsPerRequest</code></li>
                    <li><span className="font-semibold">Quorum and PQC Only:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">UserCeremonyRequiredApprovals</code> (the user quorum for changes on an instance CA) and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PqcOnlySince</code> (when PQC Only was turned on for the instance; empty while it is off)</li>
                    <li><span className="font-semibold">Approval / mTLS:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">AllowSystemSuperSelfApproval</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RequireMtlsOcspCheck</code></li>
                    <li><span className="font-semibold">Keystore KDF:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">KeystoreScryptN / R / P</code> — cost is upgraded in-place on next write; N must be a power of two from 2^14 to 2^20, r 1–32, p 1–16, and one derivation may need at most 1 GiB (128 × N × r bytes), or the save is refused</li>
                    <li><span className="font-semibold">In the console:</span> the Security tab of Settings (Login Protection, Sessions, Step-up and MFA, Login Banner, the revocation check under mTLS, Self-approval), the OCSP responder card on its Certificates tab, and the Instance card and user quorum on Spaces Policy (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RequireKeyCeremony</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CeremonyRequiredApprovals</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MaxValidityDays</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ValidityCeilingBehavior</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">UserQuorum</code>)</li>
                </ul>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r mt-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Note:</span> The bootstrap seeder writes initial values from the setup wizard's
                        security step. On factory reset the row is regenerated from defaults — it does not carry over with audit rows.
                    </p>
                </div>
            </section>

            {/* bootstrap.yaml */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">bootstrap.yaml</h2>
                <div className="flex items-center gap-2 mb-3">
                    <span className="px-2 py-1 text-xs font-medium bg-sunken text-ink-muted rounded">Written by the operator</span>
                    <span className="px-2 py-1 text-xs font-medium bg-sunken text-ink-muted rounded">Input only</span>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Supplies the values an unattended <code>--bootstrap</code> run would otherwise collect
                    interactively: the root CA subject and key parameters, the Issuing CA under it, the default signing profile, the
                    HTTPS API certificate, and which enrollment protocols start enabled. It is an INPUT file,
                    read at bootstrap time and never written back. It records no state, and its presence does
                    not gate the setup wizard -- that decision is made from the database. A factory reset
                    keeps it.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Contents</h3>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# bootstrap.yaml
# Only used by --bootstrap CLI mode. The setup wizard collects these interactively.
CA:
  Subject:
    CN: "ModularCA Root CA"
    O: "ModularCA"
    OU: ["Infrastructure"]
    C: "US"
  Algorithm: ECDSA
  KeySize: 384
  ValidityYears: 10
  # PQC Only for the whole instance from setup on. With it, leave Algorithm
  # out (an ML-DSA-65 root) or name ML-DSA, SLH-DSA or a composite.
  # PqcOnly: true

IssuingCA:
  # An intermediate CA under the root that signs the console certificate
  # and is the default CA. Made with these defaults when the section is
  # left out. Create: false leaves the root as the only CA for certificates.
  Create: true
  # CN: "ModularCA Issuing CA 1"   # left out: "<CA.Subject.O> Issuing CA 1"
  #                                # (or this, if that name is refused)
  # Algorithm: ECDSA               # left out: follows the root's key
  # KeySize: 384
  ValidityYears: 10                # 1 to 50, never past the root's end

SigningProfile:
  Name: "default"
  IsCa: true
  KeyUsages: [digitalSignature, keyCertSign, crlSign]

HttpsApi:
  CN: "ModularCA API"
  # The bare hostname or IP address clients reach this instance by.
  # Omitted, it is the first DNS name under SANs that is not localhost.
  PublicDomain: "ca.example.com"
  SANs: ["DNS:localhost", "IP:127.0.0.1"]
  Port: 8443
  HttpPort: 8080
  # The console certificate's key: ECDSA (the default, P-256), RSA or ML-DSA-44/65/87.
  # KeyAlgorithm: ECDSA
  # KeySize: 256

Features:
  # ACME/EST/SCEP/CMP default to false so a first run does not expose
  # enrollment protocols nobody opted into. CRL/OCSP stay on.

Administration:
  # Will more than one person administer this CA?
  #   true  - key ceremonies start on.
  #   false - key ceremonies start off for the instance and the first space, and a system
  #           super-administrator may approve their own certificate requests.
  # Omitted, key ceremonies start on and self-approval off.
  MultipleAdministrators: true
  # The first administrator gets no password: whoever holds the claim token sets one.
  # The SHA-256 of the token, 64 hex digits, as --new-claim-token prints it.
  # ClaimTokenSha256: "<64 hex digits>"

Acme:
  # Will ACME clients be on a private network? Only read when Features.ACME is true.
  #   true  - http-01 validation may reach private addresses.
  #   false - http-01 validation refuses them.
  # Omitted, it is false.
  AllowPrivateAddressValidation: false`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    <code>Administration.MultipleAdministrators</code> is the unattended form of the setup
                    wizard&apos;s question &ldquo;Will more than one person administer this CA?&rdquo;. A key
                    ceremony makes a second person approve before a CA is created, revoked, renewed or
                    re-keyed; since 0.5.0 that is a holder of ca.approve, an administrator or an operator. The
                    person who starts one can never approve it, so a lone administrator could never
                    finish one. <code>false</code> therefore starts the requirement off, for the instance
                    policy and for the first space; <code>true</code>, or leaving the key out, starts it on.
                    <code>false</code> also lets a system super-administrator approve their own certificate
                    requests (Allow System Super Self-Approval), since nobody else could; that approval
                    completes the request and is recorded as self-approved. The choice is written to the audit log. Turn the requirement on later in the console,
                    on Spaces Policy, once a second administrator exists: on the first space&apos;s page for the CAs
                    setup made, which live in that space, and on the Instance card for the instance&apos;s own CAs.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <code>IssuingCA</code> is the unattended form of the wizard&apos;s Issuing CA step. A file
                    without the section gets an Issuing CA with the defaults shown; only{' '}
                    <code>Create: false</code> leaves it out, and the root then signs the console certificate and
                    is the default CA, as before. The Issuing CA is an intermediate CA under the root, path length
                    0, in the organization&apos;s space. It signs the console certificate at the first start and is
                    the default CA for certificates and the enrollment protocols. The root keeps a row for each
                    protocol, but only OCSP is on; its ACME and EST can be turned on later in the console. A script
                    that uses the root&apos;s ACME or EST path must use the Issuing CA&apos;s label, the path without
                    a label, or <code>Create: false</code>.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><code>CN</code> left out is <code>CA.Subject.O</code> followed by &ldquo;Issuing CA 1&rdquo;, with commas left out, or &ldquo;ModularCA Issuing CA 1&rdquo; without an O or when that name would be refused: a letter outside a to z (&ldquo;Müller GmbH&rdquo;), a label that starts <code>system-</code>, <code>space-</code> or <code>org-</code> (&ldquo;Space Systems&rdquo;), or a name too long for a CA (more than 64 characters, or a label of more than 63). The bootstrap prints a line when it uses that name. A <code>CN</code> written in the file is refused, never replaced; when the name it would use is the root&apos;s, set <code>CN</code> or <code>Create: false</code>. A CA name may not hold a comma; an organization may, and the certificates carry it as written. The name must differ from the root&apos;s and give a different label: &ldquo;Example CA R1 S1&rdquo; under &ldquo;Example CA R1&rdquo; is fine</li>
                    <li><code>Algorithm</code> left out follows the root: the same ECDSA curve, ML-DSA set, composite or Ed25519 key, RSA of the same size up to 4096 bits, and ML-DSA-65 under an SLH-DSA 128 or 192 root or ML-DSA-87 under an SLH-DSA 256 root. Named, <code>KeySize</code> left out is 384 for ECDSA and 4096 for RSA. With <code>CA.PqcOnly</code> the key must be post-quantum</li>
                    <li><code>ValidityYears</code> is 1 to 50. A validity longer than the root&apos;s is shortened to end with it: with the 10-year root above, the two end together</li>
                    <li>Everything is checked before anything is changed. The bootstrap prints the Issuing CA&apos;s subject and the SHA-256 of its public key, or that <code>Create</code> is false. For the root it also prints the certificate&apos;s SHA-256 fingerprint, in the form <code>openssl x509 -noout -fingerprint -sha256</code> gives, to compare with the downloaded root before installing it</li>
                    <li>The Issuing CA&apos;s certificate carries the root&apos;s CRL, OCSP and CA certificate URLs as they are at bootstrap. With no public name or <code>HttpsApi.HttpPort: 0</code>, service URLs corrected or added afterwards reach it only when the Issuing CA is renewed</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    <code>HttpsApi.PublicDomain</code> is the bare hostname or IP address clients reach the
                    instance by, with no scheme, port or path. Bootstrap writes it to{' '}
                    <code>Https.PublicDomain</code> in <code>config.yaml</code>, which the node will not
                    start without, and builds the ACME directory URLs, redirects, the passkey origin and
                    the CRL, OCSP and AIA URLs in issued certificates from it. The first start moves it into
                    the settings store; change it later on Settings, General, Public Domain. Left out, it is the first DNS
                    name under <code>SANs</code> that is not <code>localhost</code>, or{' '}
                    <code>localhost</code> when there is none, which only works from the host itself. A
                    name the SANs do not cover is added to the web certificate. Correcting the URLs later
                    also means renewing the Issuing CA, whose certificate carries the root&apos;s.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <code>CA.PqcOnly</code> (new in 0.5.0) is the unattended form of the wizard&apos;s
                    &ldquo;PQC Only for the whole instance&rdquo;. <code>true</code> puts the whole instance in
                    PQC Only mode from the start: <code>SecurityPolicy.PqcOnlySince</code> is the time the
                    bootstrap began, before the root was made. <code>CA.DefaultKeyFamily</code> left out is
                    then <code>PostQuantum</code> and <code>CA.Algorithm</code> left out is ML-DSA-65. Refused
                    before anything is changed, with an <code>MCA-POL</code> code: <code>DefaultKeyFamily:
                    Classical</code>, a root key that is not ML-DSA, SLH-DSA or Composite ML-DSA
                    (<code>MCA-POL-002</code>), an <code>HttpsApi.KeyAlgorithm</code> that is neither
                    post-quantum nor RSA or ECDSA (<code>MCA-POL-002</code>), and <code>Features.SCEP</code>{' '}
                    or <code>Features.MSAE</code> set to <code>true</code> (<code>MCA-POL-004</code>). The
                    profiles setup makes list only ML-DSA, SLH-DSA and Composite ML-DSA, with no key sizes,
                    except two that the console certificate is issued under: the Web TLS Certificate Profile
                    and the signing profile of the CA that issues it (the Issuing CA&apos;s, or the root&apos;s
                    without one) keep RSA and ECDSA, the keys of the mode&apos;s one
                    exception. That signing profile also lists ML-KEM-768 and ML-KEM-1024, for the
                    certificate profile &ldquo;Encryption (ML-KEM)&rdquo; (keyEncipherment, emailProtection, at
                    most a year) and the request profile &ldquo;Encryption Key (ML-KEM)&rdquo; that defaults to
                    it, for the console and the API. No SCEP request profile or SCEP protocol row is made,
                    and MSAE&apos;s row starts off. The system signing CA and the root&apos;s
                    OCSP responder and timestamp signer get the root&apos;s algorithm (ML-DSA of the
                    composite&apos;s level under a composite root), as without the mode. An
                    <code>IssuingCA.Algorithm</code> that is not post-quantum is refused
                    (<code>MCA-POL-002</code>); left out, it follows the post-quantum root.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <code>HttpsApi.KeyAlgorithm</code> and <code>HttpsApi.KeySize</code> (new in 0.5.0) name
                    the key of the console certificate the first start issues: ECDSA (256, 384 or 521),
                    RSA (2048 to 8192) or ML-DSA-44, ML-DSA-65 or ML-DSA-87, the keys a reissue may choose.
                    Another key is refused before anything is changed. Left out, the first start issues
                    ECDSA P-256, as before. Under PQC Only an RSA or ECDSA console certificate is the one
                    named exception; one with an ML-DSA key needs none.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    <code>Acme.AllowPrivateAddressValidation</code> is the unattended form of the
                    wizard&apos;s question &ldquo;Will ACME clients be on a private network?&rdquo;, and is
                    read only when <code>Features.ACME</code> is <code>true</code>. <code>true</code> lets
                    the first CA&apos;s http-01 validation fetch challenges from private, loopback and
                    link-local addresses and look names up in the host&apos;s hosts file as well as DNS,
                    which an internal CA needs. <code>false</code>, or leaving the key out, refuses those
                    addresses: keep that for a CA that validates public names, because with it on whoever
                    can request a certificate can make the server fetch from addresses inside your
                    network. <code>true</code> is written to the audit log. Change it later, per CA, in the
                    console under the CA&apos;s protocol settings.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>Written by you, read by <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--bootstrap</code>, and never written by the product</li>
                    <li>It records nothing about the instance: no state, no CA identifiers</li>
                    <li>Whether the setup wizard is offered does not depend on this file</li>
                    <li>A reset keeps it, as input for the next bootstrap</li>
                </ul>
            </section>

            {/* Software update from the console */}
            <section className="mb-10" id="software-update">
                <h2 className="text-2xl font-bold text-ink mb-3">Software Update from the Console</h2>
                <p className="text-ink leading-relaxed mb-3">
                    A system administrator can upgrade an instance installed with install.sh from the
                    console&rsquo;s Software Update page (Administration). The page takes one file, the
                    release&rsquo;s <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">modularca-&lt;version&gt;-linux-x64.tar.gz</code>, which carries its own
                    signature at its end and still opens with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">tar -xzf</code>. The service checks the
                    package and stages it in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">updates/</code>; a helper on the host, which runs as root,
                    installs it. The service never replaces its own program files and cannot: they belong to
                    root.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">What is accepted</h3>
                <ul className="list-disc pl-6 text-ink space-y-1 mb-3">
                    <li>A package signed with the ModularCA release key built into the running build, and no
                        other key. Nothing in the console names another key or switches the check off.</li>
                    <li>Unchanged since it was signed: the signature covers the archive&rsquo;s length and
                        SHA-256, the version and the platform, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">linux-x64</code>.</li>
                    <li>A version newer than the one that runs. The version is the signed one; the file name
                        is not relied on.</li>
                    <li>At most 512 MiB, with three times its size free on the disk.</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A refused package is removed, and the page says which check failed. Uploading,
                    discarding and applying each take step-up MFA and are recorded in the audit log:
                    UpdateStaged, UpdateStagingRefused with its reason code, UpdateDiscarded and
                    UpdateRequested; the outcome is recorded at the next start as UpdateApplied or
                    UpdateFailed.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Applying</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Apply update writes a request to <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">updates/apply.request</code>. The path unit
                    {' '}<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">modularca-update.path</code> sees it and starts the helper, which treats
                    everything in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">updates/</code> as untrusted. It copies the package into a root-owned
                    directory, verifies the copy again with the installed build&rsquo;s
                    {' '}<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--verify-package</code>, run in a transient systemd unit under a dynamic
                    user with no network, never as root or as the service account (it refuses when it cannot
                    isolate the check), refuses a version that is not newer, refuses an archive with links, absolute paths or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">..</code>, and runs the new
                    archive&rsquo;s install.sh. The installer rehearses the database migrations first: if
                    they would fail, nothing changes and the current version keeps running. The service
                    restarts, and sessions on the node drop for about a minute. The page follows the restart
                    and shows the outcome. Take a backup first: the Apply dialog says how old the last
                    backup of this instance is, or that there is none.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Last Update shows the helper&apos;s last result: Installed (green), Refused (amber) or
                    Failed (red), the versions, its result message, when it finished, whether the helper
                    verified the signature, and the installer&apos;s output. Earlier Updates lists the runs
                    before it, from their UpdateApplied and UpdateFailed audit records. Copy fingerprint
                    copies the release key&apos;s SHA-256, to compare with the one the release page
                    publishes.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Turning it off</h3>
                <p className="text-ink leading-relaxed mb-3">
                    install.sh installs the helper and turns its path unit on, on every install and upgrade,
                    unless an operator turned it off. To turn it off, so the console only verifies and
                    stages packages:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`sudo systemctl disable --now modularca-update.path`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Later upgrades leave it off. The page then shows the command to run on the host
                    instead. The console cannot install on a Debian package install, in a container, or on
                    an install that install.sh did not make; there it still verifies and stages, and the
                    page shows what to run. A split install&rsquo;s signer host is upgraded on that host.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">From the host</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The same helper upgrades from a package file by hand, and checks the signature first:
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`sudo modularca-apply-update.sh modularca-<version>-linux-x64.tar.gz`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--no-verify-package</code> skips the signature check, for a package you built
                    yourself; every other check still runs and the audit log records that the signature was
                    not verified. <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--allow-downgrade</code> installs a version that is not newer. Neither
                    can be reached from the console. Running install.sh from an unpacked archive checks no
                    signature at all.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    The service and the helper check the signature with the build&rsquo;s own ML-DSA
                    verifier, which needs no OpenSSL; the helper uses the installed build&rsquo;s, so it
                    needs 0.5.0 or later installed and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">systemd-run</code>. To check a download by hand
                    before that, with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SHA256SUMS.sig</code> and the release key&rsquo;s public half,
                    {' '}<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">openssl pkeyutl</code> needs OpenSSL 3.5 or later, as the release key is
                    ML-DSA-65; an earlier OpenSSL cannot read it. Without one, check the file on another
                    machine. packaging/README-DEPLOY.md, &ldquo;Checking a download&rdquo;, has the commands.
                </p>
            </section>

            {/* Resetting an instance */}
            <section className="mb-10" id="reset">
                <h2 className="text-2xl font-bold text-ink mb-3">Resetting an Instance</h2>
                <p className="text-ink leading-relaxed mb-3">
                    A reset takes an instance back to before setup. It destroys every CA key and every
                    record in the application database, and it cannot be undone. What follows it is a new
                    instance, with a new root CA that nothing trusts yet. Use it to start over on a test
                    host, or to rebuild a host whose CA is to be replaced. It is a command on the host; the
                    console has no reset.
                </p>
                <Diagram
                    label="A reset: stop the service, run the reset command, then set the instance up again with the wizard or with bootstrap. The application data, the keystores and the generated configuration files are removed; the audit database, bootstrap.yaml and the backups are kept."
                    width={800} height={236} minWidth={680}
                    caption={<>
                        Stop the service, run the reset, then set the instance up again. The reset drops the
                        tables of the application database and deletes the keystores and the generated
                        configuration files. It keeps the audit database,{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">bootstrap.yaml</code> and the backup archives, and
                        it renames the backup key so that those archives can still be opened.
                    </>}>
                    <Node cx={100} y={20} title="Stop the service" sub="and take a backup" w={170} />
                    <Edge d="M185 47 H213" />
                    <Node cx={300} y={20} title="--reset --force" sub="names the database" tone="anchor" w={170} />
                    <Edge d="M385 47 H413" />
                    <Node cx={500} y={20} title="Set up again" sub="wizard or --bootstrap" w={170} />
                    <Edge d="M585 47 H613" />
                    <Node cx={700} y={20} title="A new instance" sub="new root CA, new keys" w={170} />
                    <Edge d="M260 74 V138" />
                    <Edge d="M340 74 V108 H590 V138" />
                    <Node cx={200} y={140} title="Removed" sub="application data, keystores, generated files" tone="internal" w={330} h={64} />
                    <Node cx={590} y={140} title="Kept" sub="audit database, bootstrap.yaml, backups" tone="leaf" w={330} h={64} />
                </Diagram>

                <h3 className="text-lg font-semibold text-ink mb-2">The command</h3>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`sudo systemctl stop modularca
sudo -u modularca /opt/modularca/ModularCA.API --reset --force --confirm-db-name <application database>`}</pre>
                </div>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Option</th>
                            <th className="text-left py-2 text-ink font-semibold">What it does</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--force</td>
                            <td className="py-2">Required. Without it the command prints its usage and changes nothing.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--confirm-db-name &lt;name&gt;</td>
                            <td className="py-2">Required. The name of the application database, as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> on this host has it under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">App.Database</code>. A name that does not match stops the reset before anything is deleted. <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--expected-db</code> is an older spelling of the same option.</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 data-mono">--ci-no-confirm</td>
                            <td className="py-2">Lets a pipeline leave the database name out. The reset then runs against whatever database <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> names.</td>
                        </tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed mb-3">
                    The reset asks no question once it has these options. It reads the database sign-in
                    from <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> and signs in as the application role,
                    so it needs no superuser password. It has no option that erases the audit history; that
                    belongs to the setup that follows, described below.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">What the reset does, in order</h3>
                <ol className="list-decimal list-inside space-y-1 text-ink mb-3">
                    <li>Appends a line to <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/factory-reset.log</code> with the time, the operating system user, the host and the database name given.</li>
                    <li>Checks the database name, then connects to the database. If it cannot connect it stops, and nothing has been deleted.</li>
                    <li>Checks that the application role owns the tables. If it does not, the reset stops with the command that repairs ownership, and nothing has been deleted.</li>
                    <li>Drops every table of the application database in one transaction. If a drop fails, all of them are rolled back and the keystores are untouched.</li>
                    <li>Deletes the three keystore files in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystores/</code>: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ca-certs.keystore</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ca-trust.keystore</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ssh-ca.keystore</code>. It sets the signer&apos;s journal aside as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">set-aside-reset-&lt;time&gt;</code> and does not delete it.</li>
                    <li>Overwrites and deletes any SSH CA key files still on the node from before 0.4.2.</li>
                    <li>Deletes the web certificate <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/api-tls.pfx</code>, and renames <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/backup.key</code> to <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">backup.key.pre-reset-&lt;time&gt;</code>.</li>
                    <li>Deletes every <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">*.yaml</code> file in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/</code> except <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">bootstrap.yaml</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">bootstrap.yaml.example</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">OIDSeed.yaml</code>.</li>
                </ol>
                <p className="text-ink leading-relaxed mb-3">
                    <span className="font-semibold">Where the signer runs apart from the node,</span> the keystores and the
                    signer&apos;s <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystore.yaml</code> and{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> belong to the signer&apos;s
                    account, and the node&apos;s account cannot reach them. The reset removes what it can reach and ends with a
                    list headed <span className="font-semibold">ACTION REQUIRED</span> that names each of the signer&apos;s files
                    still in place. Remove exactly those on the signer&apos;s host and leave the signer&apos;s journal where it is.
                    Run with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--role signer --signer-dir &lt;dir&gt;</code> by an
                    account that can write that directory, the reset deletes{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystore.yaml</code> and{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> there itself and nothing else in it.
                    The deployment guide has the commands under &ldquo;A factory reset on a split install&rdquo;.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">What is removed and what is kept</h3>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Item</th>
                            <th className="text-left py-2 pr-4 text-ink font-semibold">After a reset</th>
                            <th className="text-left py-2 text-ink font-semibold">Notes</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Application database</td>
                            <td className="py-2 pr-4">Tables dropped</td>
                            <td className="py-2">CAs, certificates, requests, users, groups, profiles, spaces and the stored settings are gone. The database itself, its roles and their grants stay.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Audit database</td>
                            <td className="py-2 pr-4">Kept</td>
                            <td className="py-2">Audit history carries into the next instance unless the setup that follows is told to erase it.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Keystore files</td>
                            <td className="py-2 pr-4">Deleted</td>
                            <td className="py-2">Every CA private key and every SSH CA key. Only a backup taken before the reset still holds them.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">keystore.yaml</td>
                            <td className="py-2 pr-4">Deleted</td>
                            <td className="py-2">It describes the keystores that were just deleted. Setup writes a new one.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">db.yaml</td>
                            <td className="py-2 pr-4">Deleted</td>
                            <td className="py-2">Setup writes it again, with new passwords for both database roles.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">config.yaml</td>
                            <td className="py-2 pr-4">Deleted</td>
                            <td className="py-2">The settings of this host go back to what setup writes. The instance-wide settings went with the application database.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">setup-database.yaml</td>
                            <td className="py-2 pr-4">Deleted, if present</td>
                            <td className="py-2">The superuser sign-in does not outlive a reset. Setup needs it again.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">api-tls.pfx</td>
                            <td className="py-2 pr-4">Deleted</td>
                            <td className="py-2">The web certificate was issued by a CA that no longer exists.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">backup.key</td>
                            <td className="py-2 pr-4">Renamed</td>
                            <td className="py-2">Kept as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">backup.key.pre-reset-&lt;time&gt;</code>, so archives made before the reset can still be opened.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">bootstrap.yaml, bootstrap.yaml.example, OIDSeed.yaml</td>
                            <td className="py-2 pr-4">Kept</td>
                            <td className="py-2">Input for the next setup.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Signer journal</td>
                            <td className="py-2 pr-4">Set aside</td>
                            <td className="py-2">Renamed inside its directory. Nothing removes a journal that was set aside; delete it yourself when you no longer need it.</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4">Backup archives, logs, other files</td>
                            <td className="py-2 pr-4">Kept</td>
                            <td className="py-2">The reset touches nothing else under the install directory.</td>
                        </tr>
                    </tbody>
                </table>
                <div className="border-l-4 border-crit bg-crit-soft p-4 rounded-r mb-4">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Warning:</span> the reset deletes every{' '}
                        <code>*.yaml</code> file in <code>config/</code> that is not one of the three it
                        keeps, including files of your own. Copy anything you want to keep out of that
                        directory first.
                    </p>
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">Before you reset</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Take a backup</span> if anything of this instance may be needed again: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--backup</code>, or Backup in the console. After the reset the old CA keys exist nowhere else.</li>
                    <li><span className="font-semibold">Know what stops working.</span> Certificates this instance issued can no longer be revoked, and it no longer publishes a CRL or answers OCSP for them. ACME accounts, enrollment tokens and user accounts are gone.</li>
                    <li><span className="font-semibold">Stop the service</span> on this host, and every other node of the instance, so that nothing is using the tables or the keystores.</li>
                    <li><span className="font-semibold">Read the database name</span> from <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/db.yaml</code>. The reset needs that file: with neither <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> nor <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> it cannot find the database and stops.</li>
                    <li><span className="font-semibold">Where the signer has a directory of its own</span> (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--signer-dir</code>, or a signer on another host), the reset does not reach it. It deletes the keystores and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystore.yaml</code> under the install directory it runs from. Remove the signer&apos;s own keystore files yourself.</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">After the reset: set up again</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The host is now as it was before setup, apart from what the table above lists as kept.
                    Set it up in one of two ways.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">The wizard.</span> Start the service and open the setup wizard. It asks for the one-time setup token from the service log and for the database superuser sign-in again.</li>
                    <li><span className="font-semibold">Unattended.</span> Put <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/setup-database.yaml</code> back, check <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/bootstrap.yaml</code>, and run <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--bootstrap</code>. Because the application database still exists, bootstrap lists what it will destroy and asks you to type three confirmations before it goes on.</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# keeps the audit history
sudo -u modularca /opt/modularca/ModularCA.API --bootstrap

# erases the audit history as well
sudo -u modularca /opt/modularca/ModularCA.API --bootstrap --wipe-audit`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    Then start the service, sign in as the first administrator, and give every client the
                    new root CA certificate. Enrollment clients, ACME accounts, users and profiles have to
                    be made again.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    On a Windows host, .NET adds the Issuing CA&apos;s certificate to the machine&apos;s
                    intermediate CA store when the server prepares its console certificate, and a reset does
                    not remove it. A test machine set up many times collects old Issuing CAs there, often
                    with the same name. Remove them under Intermediate Certification Authorities in{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">certlm.msc</code>.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">The audit history</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The reset never drops the audit database, and the setup that follows keeps it too. The
                    records of the old instance are then readable in the new one. Erasing them is a separate
                    decision, and it is taken in exactly three places:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--wipe-audit</code> on a <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--bootstrap</code> run. It has no effect on <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--reset</code>.</li>
                    <li>The <strong>Erase existing audit history</strong> checkbox on the database step of the setup wizard, which the wizard shows when it finds a database from a previous installation. Ticked, the wizard drops both databases; left clear, it drops the application database only.</li>
                    <li>The same checkbox, carried into the setup the wizard then runs: the audit database is made new when it was ticked and kept otherwise.</li>
                </ul>
                <p className="text-ink leading-relaxed">
                    A restore from a backup keeps the audit database in the same way, unless it is run with{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--restore-audit</code>.
                </p>
            </section>

            {/* Rate Limiting */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Rate Limiting</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The protocol endpoints are limited per client address. Each limit is a number of requests
                    in a sliding window of minutes. The limits are rows of the{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ProtocolRateLimits</code> table, not settings
                    in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>. A protocol with no row
                    uses its built-in default, except a short address, which first follows its long form&apos;s row
                    (below). In the console they are the <strong>Rate Limiting</strong> card
                    on the Security tab of Settings, which edits the rows that exist; adding or removing a row
                    needs the API.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    GET /api/v1/admin/rate-limit-policy<br />
                    PUT /api/v1/admin/rate-limit-policy<br />
                    DELETE /api/v1/admin/rate-limit-policy/&#123;protocol&#125;
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>All three need ca.manage at system scope (the SystemOperator policy). The Settings page is a system administrator&apos;s, so anyone else with that capability changes the limits through the API only. PUT and DELETE also need step-up MFA and are written to the audit log as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RateLimitPolicyUpdated</code></li>
                    <li>A row carries <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MaxRequests</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">WindowMinutes</code>, each 1 or more. DELETE removes a row, which puts that name back on what it follows when it has no row (below)</li>
                    <li>PUT refuses a protocol name that has no limit of its own with 400 and changes nothing. The names are EST, EST_SHORT, EST_WELLKNOWN, SCEP, SCEP_SHORT, CMP, CMP_SHORT, MSAE, MSAE_SHORT, ACME, ACME_SHORT, PUBLIC_ENROLL, OCSP, OCSP_SHORT, TSA, TSA_SHORT, Integration, CRL, CRL_SHORT, CA, CA_SHORT and HEALTH</li>
                    <li>GET lists the rows in effect, one per name in that spelling. A row stored by an earlier build under another name, or a second row for a name in different case, is not listed and limits nothing. The log names such rows in one warning when the limits are first read, and DELETE removes one by its stored name, with the case it was stored in. Of two rows for one name, the one updated last applies</li>
                    <li>Setup writes six rows, each for a window of one minute: EST 100, SCEP 50, CMP 100, ACME 200, OCSP 1000 and TSA 500</li>
                    <li>A change applies to the next request. No restart is needed</li>
                    <li>A request over the limit is answered 429 with a <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Retry-After</code> header that gives the length of the window in seconds. A limited address also answers with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-RateLimit-Limit</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-RateLimit-Remaining</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-RateLimit-Reset</code></li>
                    <li>The client address is the address of the connection. Behind a reverse proxy it is the forwarded address only when the proxy is trusted (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Http.TrustedProxyCidrs</code>)</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    A row is named after one address prefix, and the short addresses clients use have rows and
                    counts of their own: the short address <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/est/</code> is
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">EST_SHORT</code>. A short address with no row of its own
                    follows its long form&apos;s row, limit and window (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">OCSP_SHORT</code> follows
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">OCSP</code>, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">EST_SHORT</code> and
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">EST_WELLKNOWN</code> follow <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">EST</code>), but
                    keeps its own count; the default below applies only when neither has a row. So on a new
                    install, where setup writes a TSA row of 500, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/tsa</code> is also limited to
                    500. A name that is not in this table limits nothing, and PUT refuses it. The defaults are
                    per minute:
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Row names</th>
                            <th className="text-left py-2 text-ink font-semibold">Default requests per minute</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">EST, EST_SHORT, EST_WELLKNOWN</td><td className="py-2">100</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">SCEP, SCEP_SHORT</td><td className="py-2">50</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">CMP, CMP_SHORT</td><td className="py-2">100</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">MSAE, MSAE_SHORT</td><td className="py-2">100</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">ACME, ACME_SHORT</td><td className="py-2">200</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">OCSP, OCSP_SHORT</td><td className="py-2">1000</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">TSA</td><td className="py-2">500</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">TSA_SHORT, CRL, CRL_SHORT, CA, CA_SHORT, Integration</td><td className="py-2">60</td></tr>
                        <tr className="border-b border-line"><td className="py-2 pr-4 data-mono">HEALTH</td><td className="py-2">120</td></tr>
                        <tr><td className="py-2 pr-4 data-mono">PUBLIC_ENROLL</td><td className="py-2">30</td></tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed mb-3">
                    Sign-in has limits of its own, which are not in this table:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>Fixed limits per client address, which have no setting: for example 10 sign-ins per 5 minutes and 300 token refreshes per 5 minutes</li>
                    <li>A limit per username: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.MaxPerUsernameLoginFailures</code> (20) failed attempts in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.PerUsernameLoginFailureWindowMinutes</code> (30) minutes. It counts the sign-in and password-change requests for the username whose password was wrong, an unknown username included. A right password is not counted, even when the account is then refused as locked or sent to change its password, and it does not clear earlier failures. 0 turns it off. Both are on the Login Protection card of the Security tab of Settings</li>
                </ul>
            </section>

            {/* Security Headers */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Security Headers</h2>
                <p className="text-ink leading-relaxed mb-3">
                    ModularCA sets these headers on its responses. Only HSTS and CORS have settings; the
                    others are fixed.
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Header</th>
                            <th className="text-left py-2 text-ink font-semibold">Policy</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Content-Security-Policy</td>
                            <td className="py-2 text-sm">Sent where the console is served. Scripts, connections and forms from the same origin only; no inline scripts; no framing by any site. Inline styles are still allowed (<code className="bg-sunken px-1.5 py-0.5 rounded">style-src &apos;self&apos; &apos;unsafe-inline&apos;</code>).</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">CORS</td>
                            <td className="py-2 text-sm">Off by default. An administrator must set <code className="bg-sunken px-1.5 py-0.5 rounded">Http.EnableCors</code> and fill <code className="bg-sunken px-1.5 py-0.5 rounded">Http.CorsOrigins</code> with a list of HTTPS origins.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">X-Content-Type-Options</td>
                            <td className="py-2 text-sm">nosniff</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">X-Frame-Options</td>
                            <td className="py-2 text-sm">DENY</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Referrer-Policy</td>
                            <td className="py-2 text-sm">strict-origin-when-cross-origin</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Permissions-Policy</td>
                            <td className="py-2 text-sm">camera, microphone and geolocation are off</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 data-mono">Strict-Transport-Security</td>
                            <td className="py-2 text-sm">On HTTPS responses only. Set by <code className="bg-sunken px-1.5 py-0.5 rounded">Http.Hsts</code>: by default a max-age of 31536000 seconds with includeSubDomains and without preload. A max-age of 0 sends no header.</td>
                        </tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed">
                    The setup wizard&apos;s calls under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/api/v1/setup/</code>,
                    sign-in, certificate sign-in and the password change before sign-in carry a CSRF token in the{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-CSRF-Token</code> header, which must match the
                    CSRF cookie. Calls made once signed in are not checked for it: they carry the access token in the
                    Authorization header, which a browser never sends on its own.
                </p>
            </section>

            {/* LDAP Authentication */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">LDAP Authentication</h2>
                <p className="text-ink leading-relaxed mb-3">
                    ModularCA can check a password against Active Directory or another LDAPv3 directory, with a
                    simple bind. The default filters are written for Active Directory
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">sAMAccountName</code>); another directory needs its
                    own. With a service account (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">BindDn</code>), that account
                    searches for the user and the user is then bound by the DN found. With none, the typed
                    username is bound directly and the search filter is not used.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# The LdapAuth settings (instance-wide: change them in the console under Settings)
LdapAuth:
  Enabled: true
  Host: "ldap.example.com"
  Port: 636
  UseSsl: true
  RequireTls: true              # the default: reject binds that are not over TLS
  BindDn: "CN=svc-modularca,OU=Service Accounts,DC=example,DC=com"
  BindPassword: "..."           # a secret: stored wrapped by the signer, or MODULARCA__LDAPAUTH__BINDPASSWORD
  SearchBaseDn: "DC=example,DC=com"
  SearchFilter: "(&(objectClass=user)(sAMAccountName={0}))"`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>Users authenticate with their AD username and password</li>
                    <li>The service account bind DN is used for search operations only</li>
                    <li>The bind password is one of the wrapped secrets of the settings store. The <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MODULARCA__LDAPAUTH__BINDPASSWORD</code> environment variable, where set, wins on that node</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">RequireTls</code> is on by default and rejects binds that are not over TLS</li>
                    <li>
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Enabled</code> is the instance setting; each account&apos;s
                        password source can override it: <strong>Inherit</strong> (the default) follows it, <strong>Local</strong> checks the
                        local password only and never asks the directory, <strong>Directory</strong> checks LDAP only and never the local
                        password. An Inherit account becomes Directory the first time the directory accepts its password. The administrator
                        created at setup is Local, so break-glass sign-in works through an LDAP outage. See Authentication Flow for the full rule.
                    </li>
                    <li>Turning LDAP off refuses password sign-in for Directory accounts (nothing is counted); set them to Local or Inherit first if they should keep signing in with a local password</li>
                </ul>
            </section>

            {/* LDAP Group Sync */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">LDAP Group Synchronization</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Group sync gives a user memberships in ModularCA groups from the groups the directory puts
                    them in. A mapping names a directory group by its DN and the ModularCA group it stands for.
                    In the console the settings are on the <strong>LDAP Authentication</strong> card of the
                    Security tab of Settings, with the mappings in the table <strong>Group to Role
                    Mappings</strong> (columns LDAP group DN and Local group).
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# The LdapAuth settings for group sync (instance-wide)
LdapAuth:
  GroupSyncEnabled: true
  GroupSyncSchedule: "*/10 * * * *"
  GroupSearchBaseDn: "OU=Groups,DC=example,DC=com"
  GroupSearchFilter: "(&(objectClass=group)(member={0}))"
  # A JSON object: the DN of a directory group, then the name of a ModularCA group.
  GroupToRoleMappings: |
    {
      "CN=PKI-WebServer-Users,OU=Groups,DC=example,DC=com": "acme_webserver-ca_user",
      "CN=PKI-WebServer-Auditors,OU=Groups,DC=example,DC=com": "acme_webserver-ca_auditor"
    }`}</pre>
                </div>
                <h3 className="text-lg font-semibold text-ink mb-2">How a user&apos;s groups are found</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>The user&apos;s DN is found with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SearchFilter</code>. Then <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GroupSearchBaseDn</code> (or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SearchBaseDn</code> when it is empty) is searched with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GroupSearchFilter</code>, where <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">&#123;0&#125;</code> is the user&apos;s DN</li>
                    <li>A mapping matches the whole DN of a group as text, ignoring case. One DN maps to one group</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GroupMemberAttribute</code> is a setting that group sync does not read. The card has no field for it</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">AutoProvisionUsers</code> has no effect: an LDAP sign-in never creates an account. The card has no field for it</li>
                    <li>Both are still settings and still in the API, and saving the card leaves their values as they were</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">When it runs</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>At each password sign-in the directory accepted</li>
                    <li>On <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapAuth.GroupSyncSchedule</code>, every 10 minutes by default, as the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapGroupSync</code> job, for every active account that has signed in. Its timeout is <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Scheduler.JobTimeouts.LdapGroupSync</code>, 120 seconds by default</li>
                    <li>On request: <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/ldap/sync</code> for everyone, or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/admin/ldap/sync/&#123;userId&#125;</code> for one user</li>
                </ul>
                <h3 className="text-lg font-semibold text-ink mb-2">What it grants and what it takes away</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li>A CA&apos;s own groups are named <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">&#123;space&#125;_&#123;ca-label&#125;_&#123;role&#125;</code>, where the role is <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">admin</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">operator</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">auditor</code> or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">user</code> (the Requester role)</li>
                    <li>A mapping cannot name a system group (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">system-super</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">system-admin</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">system-operator</code>, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">system-auditor</code>) or a controlled group, which is one that lets its members manage a CA or the system. Saving such a mapping is refused, and the console does not offer those groups. Privileged memberships are given in the console</li>
                    <li>Sync grants only a group that belongs to a space, and only in a space the user is already a member of. An account with no membership yet is placed in the one enabled space when the instance has exactly one</li>
                    <li>Sync also removes, but only what it gave: a membership records what wrote it, and a membership sync wrote in a CA&apos;s own group is taken away when the directory no longer gives that group. Memberships in system groups, controlled groups and groups you created yourself are left alone</li>
                    <li>A membership from anywhere else is kept whatever the directory says: one an administrator gave, one given when the account was created, one from the first-time setup. When the directory gives a group the user already has, that membership does not become sync&apos;s own</li>
                    <li>The upgrade to 0.5.0 marks an existing membership as sync&apos;s own when nobody is recorded as having given it, the account&apos;s password source is <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Directory</code>, and the group is one sync removes from. Every other existing membership is kept from then on, including one sync wrote for an account with another password source; remove such a membership in the console</li>
                    <li>A user whose directory groups match no mapping is therefore given nothing, and loses the memberships sync gave them</li>
                    <li>When the directory cannot be asked, or does not know the user, nothing is changed</li>
                    <li>A removal revokes the SSH certificates that carried a login name only through that group</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono">
                    GET /api/v1/admin/ldap/group-mappings<br />
                    PUT /api/v1/admin/ldap/group-mappings
                </div>
            </section>

            {/* LDAP Certificate/CRL Publishing */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Certificate / CRL Publishing to LDAP</h2>
                <p className="text-ink leading-relaxed mb-3">
                    LDAP cert/CRL publishing is fully DB-backed — there is no YAML block for it.
                    The master gate and run-wide tunables live in the single-row
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> LdapPublisherPolicy</code> table;
                    per-CA, per-directory connection and target settings live in the
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded"> LdapConfigurations</code> table. Admins manage both via
                    the API — removing or editing <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> has no effect.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapPublisherPolicy</code> — master <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Enabled</code> flag, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SinceFallbackHours</code>, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ConnectionTimeoutSeconds</code></li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapConfigurations</code> — one row per (CA, directory) with bind DN, bind password, and target container DNs</li>
                    <li>When the policy is disabled, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SchedulerService</code> skips <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapPublisherJob</code> dispatch regardless of how many configuration rows exist</li>
                    <li>Publishing bind credentials are independent from <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapAuth.BindDn</code> — each <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapConfigurations</code> row carries its own</li>
                </ul>
            </section>

            {/* Scheduler Jobs */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Scheduler Jobs</h2>
                <p className="text-ink leading-relaxed mb-3">
                    ModularCA runs its maintenance as scheduled jobs. One node at a time holds the
                    scheduler&apos;s lease in the database and runs them. The settings below are instance-wide,
                    so they are in the settings store, not in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# Settings of the scheduler itself, with their defaults
Scheduler.LeaseTtlSeconds: 60                 # the database lease of the node that runs the jobs
Scheduler.MissedRunPolicy: "RunOnce"          # SkipMissed | RunOnce | RunAll
Scheduler.DefaultJobTimeoutSeconds: 120
Scheduler.ConsecutiveFailureAlertThreshold: 3
Scheduler.JobTimeouts:                        # seconds, by job name
  LdapGroupSync: 120
  Compliance: 600
  AutoRenewal: 300
  BackupVerification: 120
  AuditRetention: 600
  CrlExport: 300
  CertExpire: 120
  AcmeCleanup: 120
  ProtocolCleanup: 120
  SshLoginNameSweep: 120
  CertExpiryNotification: 120
  TlsRenewal: 300`}</pre>
                </div>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Job</th>
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Schedule setting, and its default</th>
                            <th className="text-left py-2 text-ink font-semibold">Description</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">AuditRetention</td>
                            <td className="py-2 pr-4 data-mono">Audit.Retention.Schedule<br />0 3 * * *</td>
                            <td className="py-2">Deletes audit rows that are past the retention the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Audit.Retention</code> settings give</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">CertExpire</td>
                            <td className="py-2 pr-4 data-mono">CertPolicy.ExpireCheckSchedule<br />0 1 * * *</td>
                            <td className="py-2">Notes the certificates that have passed their <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">NotAfter</code> in one audit record for each run. It does not revoke them: an expired certificate is not a revoked one. Switched by <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CertPolicy.ExpireCheckEnabled</code>, which leaves the certificate policy enforced at issuance</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">CertExpiryNotification</td>
                            <td className="py-2 pr-4 data-mono">CertExpiryNotification.Schedule<br />0 6 * * *</td>
                            <td className="py-2">Emails subscribers once when a certificate&apos;s expiry warning starts and once when its alert starts (both set by its certificate profile), plus one reminder for each warning day that falls inside the warning; each at most once per certificate</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Compliance</td>
                            <td className="py-2 pr-4 data-mono">ComplianceScan.Schedule<br />0 3 * * *</td>
                            <td className="py-2">Flags weak keys, deprecated signature algorithms, missing SANs, over-long validity, and certificates in their expiry warning with no renewal request. The health score of a certificate is worked out apart from the scan. One of its factors is switched by <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ComplianceScan.ScorePublicTlsValidity</code>, off by default: when on, a TLS server certificate valid for more than 398 days loses 15 points. It is <strong>Score against public TLS validity</strong> on the Compliance Scan card of the Certificates tab of Settings</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">AutoRenewal</td>
                            <td className="py-2 pr-4 data-mono">AutoRenewal.Schedule<br />0 4 * * *</td>
                            <td className="py-2">Renews certificates within <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">AutoRenewal.RenewDaysBeforeExpiry</code> of their expiry, when auto-renewal is on</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">BackupCreation, BackupVerification</td>
                            <td className="py-2 pr-4 data-mono">Backup.Schedule<br />0 2 * * *</td>
                            <td className="py-2">Create an encrypted backup archive and check the archives that exist, on one schedule. <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Backup.CreateOnSchedule</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Backup.VerifyOnSchedule</code> turn each half on or off</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">TlsRenewal</td>
                            <td className="py-2 pr-4 data-mono">Https.RenewalCheckSchedule<br />0 5 * * *</td>
                            <td className="py-2">Renews the server&apos;s own web certificate once it is inside <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Https.RenewalWindow</code></td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">CrlExport</td>
                            <td className="py-2 pr-4">Set per CA</td>
                            <td className="py-2">Generates and publishes each CA&apos;s CRL at the interval that CA&apos;s CRL configuration gives</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">AcmeCleanup</td>
                            <td className="py-2 pr-4 data-mono">Acme.CleanupSchedule<br />*/5 * * * *</td>
                            <td className="py-2">Removes expired ACME orders and nonces, and settles challenges that were left in progress</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">ProtocolCleanup</td>
                            <td className="py-2 pr-4 data-mono">ProtocolCleanup.Schedule<br />*/15 * * * *</td>
                            <td className="py-2">Removes enrollment request rows a failed protocol issuance left behind (EST, MSAE, SCEP, CMP, ACME) after <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ProtocolCleanup.OrphanRequestGraceMinutes</code>, and sweeps expired SCEP and CMP transactions, held request keys that can no longer be delivered, and retired Kerberos realm keys</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">SshLoginNameSweep</td>
                            <td className="py-2 pr-4 data-mono">SshLoginNameSweep.Schedule<br />*/15 * * * *</td>
                            <td className="py-2">Revokes the live SSH certificates whose user is disabled, renamed or deleted or may no longer request from the SSH CA, or that carry a login name their user no longer holds. The change itself normally revokes them at once; the sweep catches what a stopped node left behind, and a right lost in a way that revokes nothing by itself</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">LdapGroupSync</td>
                            <td className="py-2 pr-4 data-mono">LdapAuth.GroupSyncSchedule<br />*/10 * * * *</td>
                            <td className="py-2">Refreshes group memberships from the directory, when <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LdapAuth.GroupSyncEnabled</code> is on</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 data-mono">LdapPublisher</td>
                            <td className="py-2 pr-4">Set per directory</td>
                            <td className="py-2">Publishes CA certificates and CRLs to LDAP directories, when the LDAP publisher policy is on</td>
                        </tr>
                    </tbody>
                </table>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Note:</span> A job that fails raises a scheduler alert. It
                        is a warning until the job has failed{' '}
                        <code>Scheduler.ConsecutiveFailureAlertThreshold</code> times in a row (3 by default),
                        and critical from then on. In the console, Schedules lists the jobs and can run one now.
                    </p>
                </div>
            </section>

            {/* Environment Variable Overlay */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Environment Variable Overlay</h2>
                <p className="text-ink leading-relaxed mb-3">
                    After the files are read, a node checks for the environment variables below and applies
                    any that are set. This lets a secret be supplied without writing it to disk or to the
                    database. A value the environment supplies wins on that node: it is not written back to{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>, the settings store does not replace it,
                    and the Settings page shows the field with an <strong>Environment</strong> tag and does not
                    let it be changed.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`# Secrets and database settings
MODULARCA__JWT__SECRET              -> JWT.Secret
MODULARCA__DB__APP__PASSWORD        -> DB.App.Password
MODULARCA__DB__AUDIT__PASSWORD      -> DB.Audit.Password
MODULARCA__DB__APP__SSLMODE         -> DB.App.SslMode
MODULARCA__DB__AUDIT__SSLMODE       -> DB.Audit.SslMode
MODULARCA__LDAPAUTH__BINDPASSWORD   -> LdapAuth.BindPassword
MODULARCA__EMAIL__PASSWORD          -> Email.Password
MODULARCA__EMAIL__OAUTH2CLIENTSECRET -> Email.OAuth2ClientSecret
MODULARCA__EMAIL__OAUTH2ACCESSTOKEN -> Email.OAuth2AccessToken
MODULARCA__EMAIL__OAUTH2CLIENTID    -> Email.OAuth2ClientId
MODULARCA__INTEGRATIONAPI__APIKEY   -> IntegrationApi.ApiKey
MODULARCA__CERTMANAGER__APIKEY      -> CertManager.ApiKey
MODULARCA__HSM__PIN                 -> Hsm.Pin

# Settings of one host
MODULARCA__HEALTH__LOOPBACKPORT             -> Health.LoopbackPort
MODULARCA__HTTP__PROXYPROTOCOL              -> Http.ProxyProtocol
MODULARCA__HTTPS__PROXYPROTOCOL             -> Https.ProxyProtocol
MODULARCA__HTTP__PROXYPROTOCOLTRUSTEDCIDRS  -> Http.ProxyProtocolTrustedCidrs
MODULARCA__SIGNER__JOURNAL__DIRECTORY       -> Signer.Journal.Directory`}</pre>
                </div>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r mb-4">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Note:</span> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Https.CertificatePassword</code> has
                        no environment variable, on purpose. It is the password of the web certificate file
                        (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">api-tls.pfx</code>) and is kept in{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> beside the path of that file.
                        The instance writes the file under a new random password when it issues the web
                        certificate at start, and when a reissue from the console finds a file that the
                        password in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> does not open,
                        so a password fixed in the environment would no longer open the file at the next
                        start. Otherwise a reissue keeps the password the file already has, as the scheduled
                        renewal does, and changes that one file alone.
                    </p>
                </div>
            </section>

            {/* Runtime Config API */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Settings API</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The Settings page works through <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/api/v1/admin/config</code>,
                    which needs a system administrator. One read returns the configuration in force with
                    secrets redacted, and each card has a write of its own. A write changes the running
                    configuration, then saves it: an instance-wide setting to the settings store, a setting
                    of the host to that host&apos;s <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>. Every write needs
                    step-up MFA and is written to the audit log.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`GET  /api/v1/admin/config            -- the configuration in force (secrets redacted)
GET  /api/v1/admin/settings          -- where each setting is kept and when a change applies (no values)
PUT  /api/v1/admin/config/logging
PUT  /api/v1/admin/config/http
PUT  /api/v1/admin/config/https
PUT  /api/v1/admin/config/security
PUT  /api/v1/admin/config/tokens
PUT  /api/v1/admin/config/scheduler
PUT  /api/v1/admin/config/email
PUT  /api/v1/admin/config/ldap-auth
...`}</pre>
                </div>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>Whether a change is live or waits for a restart is a property of each setting; the Settings page shows it as the Live or Restart tag, from <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GET /api/v1/admin/settings</code></li>
                    <li>A change the settings store refuses is answered 400, or 409 when other writes kept getting in first, and nothing is saved</li>
                    <li>The session, lockout, MFA and OCSP responder rules are not here: they are the security policy, above</li>
                </ul>
            </section>

            {/* CLI Flags */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">CLI Flags</h2>
                <p className="text-ink leading-relaxed mb-3">
                    The application binary supports several CLI flags for operational tasks. The table is a
                    selection of the host commands most often needed, not every flag.
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Flag</th>
                            <th className="text-left py-2 text-ink font-semibold">Description</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--reset --force --confirm-db-name {'{name}'}</td>
                            <td className="py-2">Factory reset: drops the tables of the application database and deletes the keystores, keystore.yaml, db.yaml and config.yaml. The audit database is kept. See Resetting an Instance, above, for everything it removes and keeps.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--bootstrap [--wipe-audit]</td>
                            <td className="py-2">Set the instance up unattended, from bootstrap.yaml and setup-database.yaml. An audit database that already exists is kept unless --wipe-audit is given.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--backup [output-path]</td>
                            <td className="py-2">Create an encrypted backup archive, in Backup.OutputPath (backups/ by default) unless a path inside the install directory is given. The keystores are exported through the signer, the SSH keystore (ssh-ca.keystore) with them, which is where SSH CA keys travel. The Data Protection key ring goes in wrapped by the signer, and so does any SSH CA key file still awaiting import, never in plaintext; so run it on the host that holds the keystore and keystore.yaml. The archived config.yaml carries no DB section.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--restore {'{archive}'} [--password {'{pwd}'}]</td>
                            <td className="py-2">Restore from an encrypted backup into the databases this host&rsquo;s own db.yaml names, with its credentials; a host without db.yaml is refused. Interactive password prompt for StoredPassword archives when key file is missing. Before anything changes it lists what it replaces and the keys it would set aside, and saves the databases it replaces, the live keystores and config/ to backups/pre-restore-&lt;timestamp&gt;.enc, encrypted in the backup format: --restore of that file goes back. A plain ZIP is refused unless the command line gives --allow-unencrypted-archive. Every session ends. CRL numbers are raised past anything published since the backup, and the wrapped key ring is unwrapped at the next start, once the restored keystore is unlocked. An archive made before 0.4.2 brings back its SSH CA key files instead of an SSH keystore; the next start imports them into the signer (see Upgrading to 0.4.2).</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--upgrade-check [--read-only] [--config-dir {'{dir}'}]</td>
                            <td className="py-2">Report whether this build can upgrade the installed databases, and change nothing. Run it as the service account, never as root; install.sh runs it before it replaces anything. From 0.4.2 it also reports the SSH CA keys that are still files on the node, and the SSH signing profiles whose certificates become narrower (see Upgrading to 0.4.2). It exits 0 on a pass, 3 when the upgrade is refused and 75 when a database could not be reached. Its dry run holds the migrations&rsquo; locks, so run it with the service stopped. With --read-only it rehearses nothing and takes no migration lock, so it can run beside a serving node: it then exits 5, with a last line starting &ldquo;UPGRADE PENDING, NOT REHEARSED&rdquo; that lists the pending migrations, when the check must still be run without --read-only, with the service stopped.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--settings list | get | set | clear | history</td>
                            <td className="py-2">Read and change the stored settings from the host. See The settings store, above.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--setup-loopback-only</td>
                            <td className="py-2">Serve the setup wizard to this machine only. Without it the wizard also answers private networks. --setup-local is still accepted and does nothing: it asked for what is now the default.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--verify-package {'{package.tar.gz}'} [--public-key {'{pem}'}]</td>
                            <td className="py-2">Check a release package&rsquo;s signature against the release key built into this binary, and that the archive is unchanged. Prints the signed version, platform and SHA-256. Exits 0 when verified, 2 when the file carries no signature, 3 when it is refused, 1 on a usage error. It reads only the named file, so any user may run it. See Software Update from the Console, above.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--backfill-keystore-pins [--write]</td>
                            <td className="py-2">Backfill SPKI SHA-256 pins for legacy keystore rows. Dry-run by default.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--check-ready [--live]</td>
                            <td className="py-2">For a container&rsquo;s health command. Asks the local node&rsquo;s health and exits 0 when every check passes, 1 when the node is not ready, and 7 when it serves but is degraded. With --live it asks only whether the process answers. With --role signer it checks that the local signer is listening.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--unlock-user {'{username}'}</td>
                            <td className="py-2">Unlock an account and end its sessions, as the console&rsquo;s unlock does, for when nobody left can unlock it. It does not enable a disabled account. Audited as UserUnlockedOnHost.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--set-password-source {'{username}'} Inherit|Local|Directory</td>
                            <td className="py-2">Set an account&rsquo;s password source, which nobody can change for themselves in the console. Ends the account&rsquo;s sessions. Audited as UserPasswordSourceSetOnHost.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--new-claim-token, --issue-claim-token {'{username}'} [--claim-lifetime-hours {'{hours}'}]</td>
                            <td className="py-2">--new-claim-token prints a claim token and the bootstrap.yaml line with its hash, and touches nothing. --issue-claim-token gives an existing account a new claim and prints the token once: the way in again when a bootstrap claim expired unused. Audited as UserClaimTokenIssuedOnHost, without the token.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--role signer --journal-head | --journal-verify</td>
                            <td className="py-2">Read the signer&rsquo;s journal from its files and exit: print its head as JSON, or verify the whole journal and report the first fault. They write nothing and need no signer, keystore or database.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--role signer --rekey-identity prepare | promote | finish</td>
                            <td className="py-2">Rotate the identity of the channel between the nodes and the signer, in three steps.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--restore {'{archive}'} --restore-audit</td>
                            <td className="py-2">With --restore: also replace this host&rsquo;s audit database with the archive&rsquo;s.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--role signer --signer-dir {'{dir}'} --migrate-signer-dir</td>
                            <td className="py-2">Move an existing split install&rsquo;s signer onto its own directory, copying only what the signer reads. It changes nothing under config/.</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">--setup-bind {'{address}'}</td>
                            <td className="py-2">The address the setup wizard listens on, in place of every interface.</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4 data-mono">--verify-release {'{SHA256SUMS}'} [{'{archive}'} ...] [--public-key {'{pem}'}]</td>
                            <td className="py-2">Check the ML-DSA-65 signature over a release&rsquo;s SHA256SUMS file with the release key built into this binary, and that each named archive matches its line. Needs no OpenSSL, unlike <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">openssl pkeyutl</code>, which needs 3.5 or later for this key.</td>
                        </tr>
                    </tbody>
                </table>
            </section>

            {/* Setup Wizard vs CLI */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Setup Wizard vs. Unattended Bootstrap</h2>
                <p className="text-ink leading-relaxed mb-3">
                    An instance is set up in one of two ways. Both create the databases and their roles,
                    the root CA, the Issuing CA under it unless told not to, the keystores and the first
                    administrator, and both write{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">db.yaml</code> and{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code>.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Setup wizard</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>A node that finds no finished setup starts in setup mode and serves the wizard at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/setup</code></li>
                    <li>The wizard asks for a one-time setup token, which the node prints to its log at that start and nowhere else. The token is good for 30 minutes; restart the service for a new one</li>
                    <li>The wizard is reachable from private networks by default. Start the node with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--setup-loopback-only</code> to serve it to the host itself only</li>
                    <li>The Setup UI guide describes each step</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Unattended bootstrap</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-4">
                    <li>Reads <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/bootstrap.yaml</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/setup-database.yaml</code>; no browser is needed</li>
                    <li>Checks what it can before it changes anything, and says why when it refuses: for example a database sign-in that is not a superuser</li>
                    <li>Where a keystore or the application database already exists, it lists what it will destroy and asks for three typed confirmations</li>
                    <li>The first administrator is <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">superadmin</code>. Its password is never printed: bootstrap leaves a generated one in the file <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config/initial-admin-password</code>, readable by the service account only, and the account must change it at first sign-in. With <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Administration.ClaimTokenSha256</code> in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">bootstrap.yaml</code> the account has no password, and whoever holds the claim token sets one at the sign-in page</li>
                </ul>

                <div className="bg-sunken rounded p-4 data-mono">
                    <pre className="text-ink">{`sudo -u modularca /opt/modularca/ModularCA.API --bootstrap`}</pre>
                </div>
            </section>

            {/* Upgrading to 0.5.0 */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Upgrading to 0.5.0</h2>
                <ul className="list-disc list-inside space-y-1 text-ink">
                    <li>The Operator role no longer holds ca.manage and holds ca.approve in its place. An operator approves, issues, reissues and revokes certificates and approves ceremonies about CA keys, but no longer creates, renews or re-keys a CA, starts a ceremony, or changes profiles, protocol settings or a CA&apos;s settings. The upgrade makes the same change on the Operator role of an existing install. To give a group of operators some of that back, give a custom group a custom role that holds ca.manage</li>
                    <li><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">JWT.ExpirationMinutes</code> is retired. An access token lasts 7 minutes, whatever was set; a stored value is cleared once at start, with a line in the log</li>
                </ul>
            </section>

            {/* Upgrading to 0.4.2 */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Upgrading to 0.4.2</h2>
                <p className="text-ink leading-relaxed mb-3">
                    This section is for an install that still runs a release older than 0.4.2 and has an SSH CA.
                    Any other install has nothing to do here. The deploy guide,{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">packaging/README-DEPLOY.md</code>, has the steps of
                    each upgrade in order; this section explains what the upgrade does with SSH CA keys, which
                    the product still does at every start.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Before 0.4.2 each SSH CA key was a plaintext file on the node. Since then the signer holds
                    the keys in a keystore file of its own,{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keystores/ssh-ca.keystore</code>, and signs every SSH
                    certificate itself. The Management Console guide describes how SSH works now, under SSH: where keys
                    are held, login names, exact extensions and the revocation list.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Before you upgrade</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">Upgrade the signer before the node.</span> In front of a signer older than 0.4.2 the node imports no key: every SSH CA key stays &ldquo;awaiting import&rdquo; with the reason &ldquo;The signer predates the SSH keystore and must be upgraded first&rdquo;, and SSH signing answers 503 until the signer is upgraded.</li>
                    <li><span className="font-semibold">Run the upgrade check</span> on the host that runs the control role, since that is where the key files are. install.sh runs it for you.</li>
                    <li><span className="font-semibold">Take a backup.</span> Keep in mind that this backup, like every one before it, still holds the SSH CA keys as plaintext files.</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono mb-3">
                    <pre className="text-ink">{`sudo -u modularca <new build>/ModularCA.API --upgrade-check --config-dir /opt/modularca/config`}</pre>
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    The check reports three things about SSH:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">SSH CA keys:</span> the keys that will be imported into the signer. A key file that is missing or does not hold its SSH CA&apos;s key refuses the upgrade; put the file in place and run the check again.</li>
                    <li><span className="font-semibold">SSH signing profiles:</span> a note. It lists the signing profiles whose user certificates will carry fewer permits, because none of permit-X11-forwarding, permit-agent-forwarding, permit-port-forwarding, permit-pty and permit-user-rc is added by default any more. To keep a permit, name it in the signing profile&apos;s default extensions.</li>
                    <li><span className="font-semibold">SSH login names:</span> a note about what a request may name from now on. See Login names in the Management Console guide.</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">The import at first start</h3>
                <p className="text-ink leading-relaxed mb-3">
                    At a start, the node with the control role imports each SSH CA key that is still a file. For
                    each key the node:
                </p>
                <ol className="list-decimal list-inside space-y-1 text-ink mb-3">
                    <li>reads the file, which must be an unencrypted OpenSSH private key whose public half is the one the SSH CA publishes;</li>
                    <li>hands the key to the signer;</li>
                    <li>checks that the signer now lists that key for the SSH CA;</li>
                    <li>records the SSH CA as held by the signer, and records the import with the path the file had;</li>
                    <li>overwrites the key file with zeros, deletes it and its <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">.pub</code>, and writes the audit entry <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SshCaKeyImported</code>.</li>
                </ol>
                <p className="text-ink leading-relaxed mb-3">
                    Every step can be repeated, so a node that stops part way finishes at a later pass. A key
                    whose file is missing, unreadable, encrypted or holds another key stays as it is, with its
                    reason, and the other keys are imported all the same. The node tries again later without a
                    restart.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A key that was not imported is <span className="font-semibold">awaiting import</span>. It
                    signs nothing until it is imported: signing with it answers 503, &ldquo;SSH CA key awaiting
                    import into the signer&rdquo;. The console shows such a key on the SSH tab of Authorities and
                    on the key&apos;s own page, with the reason, and the readiness payload lists it
                    under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">checks.signer.sshKeys.awaitingImport</code>.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">The plaintext notice</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Importing a key does not undo the time it spent in plaintext. The file is overwritten before
                    it is deleted, and that is all the software can do: on solid-state drives, copy-on-write
                    filesystems, snapshots and filesystem backups an overwrite does not guarantee that the data
                    is gone, and every backup made before the import still holds the keys. The SSH tab of
                    Authorities shows a notice on an install that had such keys; the same is available
                    from <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">GET /api/v1/admin/ssh/plaintext-notice</code>.
                </p>
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-3">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Rotation is the only remedy.</span> Nothing can prove that no copy
                        of a key that was stored in plaintext remains, so the only way to be rid of the exposure is to
                        stop trusting the key: create a new SSH CA, replace the old public key with the new one in your
                        servers&apos; <code>TrustedUserCAKeys</code> and your clients&apos; <code>@cert-authority</code> lines,
                        reissue the certificates, and disable the old SSH CA. The product tells you and does not
                        rotate for you.
                    </p>
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">What scripts and people notice</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">The CA writes the name hosts log.</span> A <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">keyId</code> in an API request is refused with 400, unless it is exactly what the CA would write. Scripts that send one have to stop sending it.</li>
                    <li><span className="font-semibold">A user gets only the login names they hold.</span> Grant the accounts people use, on the SSH CA key&apos;s page under Login names, before they next ask for a certificate.</li>
                    <li><span className="font-semibold">A certificate follows its login names.</span> The <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SshLoginNameSweep</code> job runs every 15 minutes by default and revokes certificates whose holder no longer holds the name.</li>
                    <li><span className="font-semibold">The revocation list is always served.</span> The public KRL address answers 200 with a valid list, also when nothing is revoked, and answers 304 to a request that names its ETag, so a host can poll it often.</li>
                    <li><span className="font-semibold">SSH has no menu entry of its own.</span> It is a tab on Authorities, Leaf Certificates and Request Certificate. The old addresses under <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/admin/ssh</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/user/ssh</code> redirect to the new ones until 0.5.</li>
                    <li><span className="font-semibold">The SSH CA settings are gone.</span> An <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SshCa</code> section left in <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">config.yaml</code> is not used.</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Backup and restore</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><span className="font-semibold">A backup carries <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ssh-ca.keystore</code>.</span> The signer exports it with its other keystore files.</li>
                    <li><span className="font-semibold">An archive made before 0.4.2</span> holds SSH CA key files and no SSH keystore. Restoring it brings the files back, and the import described above takes them at the next start.</li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Break-glass</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The break-glass keystore tool, <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ModularCA.Keystore.Unlocker</code>,
                    opens <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">ssh-ca.keystore</code> too, with one difference: it needs
                    the application database, so a backup that holds the SSH keystore is only as good as the
                    database dump beside it. The deploy guide describes the tool under Break-glass.
                </p>
            </section>
        </div>
    );
}
