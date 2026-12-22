import { Sequence } from '../components/Diagrams';

export default function AuthFlowDiagram() {
    return (
        <div className="max-w-4xl mx-auto">
            <h1 className="text-2xl font-semibold text-ink mb-4">
                Authentication Flow
            </h1>
            <p className="text-lg text-ink-muted leading-relaxed mb-8">
                ModularCA uses a multi-layered authentication model combining password-based login (local or LDAP),
                multi-factor authentication (MFA via TOTP, WebAuthn, and mTLS), JWT tokens with refresh rotation,
                certificate-based login, and operation-scoped step-up MFA for sensitive actions. The sign-in endpoints
                are served at both <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/auth/*</code>, the
                short address this page uses, and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/api/v1/auth/*</code>.
            </p>

            {/* Flow Diagram */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Authentication Sequence</h2>
                <Sequence
                    label="Signing in with a password and an authenticator code, then calling the API with the access token."
                    actors={['Browser', 'ModularCA']} colWidth={300}
                    steps={[
                        { from: 0, to: 1, text: 'POST /auth/login', sub: 'username, password, X-CSRF-Token' },
                        { at: 1, note: 'Check the password', sub: 'local hash or the directory' },
                        { from: 1, to: 0, reply: true, text: '200 requiresMfa: true', sub: 'mfaToken, availableMethods' },
                        { from: 0, to: 1, text: 'POST /auth/totp/verify', sub: 'mfaToken, code' },
                        { at: 1, note: 'Check the code', sub: 'the mfaToken is spent' },
                        { from: 1, to: 0, reply: true, text: '200 token, refreshToken', sub: 'expiresAt' },
                        { from: 0, to: 1, text: 'GET /api/v1/user/certificates', sub: 'Authorization: Bearer token' },
                        { from: 1, to: 0, reply: true, text: '200 certificates' },
                    ]}
                    caption={<>
                        The browser posts the username and password, with the CSRF header described under
                        Password Authentication. For an account with a second factor the
                        answer carries no session: it says <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">requiresMfa</code> and
                        gives a short-lived <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">mfaToken</code>, which the browser
                        sends back with the authenticator code. Only then does the server return the access token
                        and the refresh token, and the access token goes on every API request as a Bearer header.
                        A security key takes the same place as the code, at{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/auth/webauthn/assertion</code>. An account with no
                        second factor receives its tokens from the first answer.
                    </>} />
            </section>

            {/* Authentication Methods */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Authentication Methods</h2>

                <h3 className="text-lg font-semibold text-ink mb-2 mt-4">Password Authentication (Local + LDAP)</h3>
                <p className="text-ink leading-relaxed mb-3">
                    The primary login factor. Each account has a <strong>password source</strong> that decides who
                    checks its password: the directory (LDAP), the local password hash, or the instance LDAP
                    setting. Interactive login and EST Basic authentication follow the same rule. WebAuthn and mTLS
                    sign-in do not depend on the directory.
                </p>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Source</th>
                            <th className="text-left py-2 text-ink font-semibold">How the password is checked</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Inherit</td>
                            <td className="py-2">
                                The default, and what every account had before 0.4.4. With LDAP off, the local hash
                                decides. With LDAP on, the directory is asked first: an accepted bind signs in; a refused
                                bind is final; the local hash decides only for an account the directory has no entry for,
                                which needs a service account (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">BindDn</code>) to look users up, since with a direct
                                bind an unknown user and a wrong password look the same; an unreachable directory refuses
                                the sign-in without counting a failed attempt.
                            </td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Local</td>
                            <td className="py-2">
                                The local hash only. The directory is never asked, even with LDAP on, so the account
                                signs in through an LDAP outage and in direct-bind mode. Use it for break-glass
                                accounts. The administrator a new install creates at setup is Local.
                            </td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4 data-mono">Directory</td>
                            <td className="py-2">
                                The directory only; the local hash is never consulted. A refused bind, or a directory
                                that no longer has the account, refuses the sign-in and counts a failed attempt; an
                                unreachable directory, or LDAP sign-in turned off, refuses it without counting one.
                                The account cannot set a local password, by self-service or by an administrator's
                                reset, and the forced-change and expiry flags of the local password do not apply.
                            </td>
                        </tr>
                    </tbody>
                </table>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>Learning.</strong> When the directory accepts the password of an Inherit account, the
                    account becomes Directory (audited as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">UserPasswordSourceLearned</code>). From then on,
                    deleting its directory entry rather than disabling it cannot bring a stale local password, such
                    as the one handed out at account creation, back into use. An administrator can see and change
                    the source on the user's page (Edit); the change takes the same step-up and, for a privileged
                    account, the same controlled-user ceremony as the user's other credential settings, is audited
                    as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">UserPasswordSourceChanged</code>, and ends the user's sessions. Nobody can change their
                    own source in the console; the only administrator of an install sets theirs on the host with{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--set-password-source &lt;username&gt; Local</code>, audited as{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">UserPasswordSourceSetOnHost</code>. Upgrading leaves every existing account, the existing bootstrap administrator
                    included, as Inherit; set a break-glass account to Local by hand.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    Local passwords are hashed using
                    PBKDF2 with HMAC-SHA512 at 600,000 iterations (an older hash at 100,000 iterations is
                    rehashed at a successful login). The password policy of a new install is the NIST SP 800-63B preset: at least 15
                    characters, no required character classes, no scheduled expiry, and a check of every new password
                    against the bundled blocklist. An install made before 0.4.5 keeps the policy it has stored. The
                    policy applies when a password is set or changed, never at sign-in.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    POST /auth/login<br />
                    X-CSRF-Token: (the value of the CSRF cookie)<br />
                    {`{ "username": "admin", "password": "..." }`}
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    <strong>The CSRF token.</strong> Sign-in, certificate sign-in and the password change before
                    sign-in need a double-submit token. Every response sets a cookie,{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">__Host-CSRF-TOKEN</code> over HTTPS
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CSRF-TOKEN</code> over plain HTTP). A POST to one
                    of these addresses must send the cookie&apos;s value in an{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-CSRF-Token</code> header; without it, or with
                    another value, the answer is 403. A script first makes any request, such as a GET of the sign-in page,
                    keeps the cookie, and then sends it back with the header. Calls made with a Bearer token need no CSRF token.
                </p>
                <p className="text-ink leading-relaxed mb-3">
                    A sign-in refused for a wrong username or password, or for a disabled or locked account,
                    is held to a response budget
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.LoginResponseDelayMs</code>, 500 ms
                    by default; 0 turns it off), and a dummy password is hashed where there is no hash to check,
                    so a refusal for an unknown username takes as long as one for a wrong password. Input is shape-validated (unicode normalization, homoglyph
                    rejection) before the database is touched.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">TOTP (Time-based One-Time Password)</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Software-based MFA using authenticator apps (Google Authenticator, Authy, etc.).
                    A shared secret is generated during enrollment and stored encrypted via ASP.NET Data
                    Protection. A code has 6 digits and changes every 30 seconds. A TOTP code is checked in
                    three places, and how much clock drift is tolerated depends on the place:
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Sign-in</strong> (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/auth/totp/verify</code>) accepts the current code and the one before or after it: one 30-second step either way, so three codes at any moment</li>
                    <li><strong>Confirming enrollment</strong> (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/auth/totp/verify-setup</code>) accepts the same three</li>
                    <li><strong>Step-up</strong> (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">/auth/mfa/verify-stepup/totp</code>) tolerates 15 seconds either way: the current code, and the previous one in the first 15 seconds of a step or the next one in its last 15 seconds. It never accepts more than two codes at a time</li>
                    <li>Changing the password, removing the authenticator app or a security key, and removing a client certificate check no code of their own. They need a step-up, so the 15-second rule is the one that applies to them</li>
                    <li>A code is good once. A code that was used, or an older one, is refused in all three places, so a code used to sign in cannot be used again for a step-up</li>
                    <li>Five wrong codes within five minutes at sign-in answer 429, and the sign-in has to start again. A wrong or replayed code also counts toward account lockout</li>
                </ul>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    POST /auth/totp/setup&nbsp;&nbsp;(returns QR code + secret)<br />
                    POST /auth/totp/verify-setup&nbsp;&nbsp;(complete enrollment)<br />
                    POST /auth/totp/verify&nbsp;&nbsp;{`{ "code": "123456" }`}&nbsp;&nbsp;(login-flow verification)
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">WebAuthn / FIDO2</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Hardware security key or platform authenticator (Touch ID, Windows Hello). Uses
                    public-key cryptography -- the private key never leaves the authenticator device.
                    This is the strongest MFA option.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    POST /auth/webauthn/register-options&nbsp;&nbsp;(credential creation challenge)<br />
                    POST /auth/webauthn/register&nbsp;&nbsp;(complete registration)<br />
                    POST /auth/webauthn/assertion-options&nbsp;&nbsp;(login assertion challenge)<br />
                    POST /auth/webauthn/assertion&nbsp;&nbsp;(verify assertion, issue JWT)<br />
                    GET&nbsp;&nbsp;/auth/webauthn/credentials&nbsp;&nbsp;(list registered keys)<br />
                    DELETE /auth/webauthn/credentials/{'{id}'}
                </div>
                <p className="text-ink leading-relaxed mb-3">
                    WebAuthn includes per-user brute-force protection: after reaching the configurable failure
                    threshold the MFA token is consumed and the user must restart the login flow. User verification
                    (PIN/biometric) can be enforced
                    via the DB-backed <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.RequireWebAuthnUserVerification</code> (tune via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PUT /admin/security-policy</code>).
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Mutual TLS (mTLS) / Certificate Login</h3>
                <p className="text-ink leading-relaxed mb-3">
                    Client certificate authentication via the dedicated <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/cert-login</code> endpoint.
                    The client presents a certificate during the TLS handshake. The server validates the
                    certificate thumbprint against enrolled mTLS credentials, then performs full chain
                    validation against the credential's signing CA (not just thumbprint equality).
                    A certificate is one factor and never opens a session on its own. When the account has an
                    authenticator app or security key, the answer is an MFA challenge for it; otherwise the
                    request is refused with 403 and the user is told to sign in with their password and set
                    one up. After a password, a certificate can be the second factor, except for a member of a
                    group <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">WebAuthn.EnforceForGroups</code> names
                    and for a system-group member who has an authenticator app or security key. A system-group
                    member with neither gets a session confined to enrolling one. A certificate never satisfies
                    step-up.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    POST /auth/cert-login&nbsp;&nbsp;(no request body; client cert in TLS handshake)
                </div>
                <div className="border-l-4 border-info bg-info-soft p-4 rounded-r mb-4">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Security:</span> Chain validation
                        uses <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MtlsChainValidator.ValidateAgainstCredentialCaAsync</code> to
                        ensure the certificate chains to the exact CA it was enrolled under. OCSP revocation
                        checks can be enforced
                        via the DB-backed <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.RequireMtlsOcspCheck</code>.
                        Independently of that setting, every mTLS sign-in reads the certificate&apos;s own
                        status: a certificate revoked by any path, or on hold, is refused and the attempt audited
                        (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">mtls_certificate_revoked</code>), and a
                        credential whose certificate record no longer exists is refused too. So is a certificate
                        issued beneath a CA that is revoked or on hold (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">mtls_issuer_revoked</code>),
                        disabled or deleted (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">mtls_issuer_disabled</code>), or in a disabled or
                        deleted space (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">mtls_issuer_space_disabled</code>), whether that is the issuing CA
                        or one above it; such a certificate does not count as a sign-in factor either.
                        Failed chain validation increments the failed login counter and can trigger account lockout.
                    </p>
                </div>

                <h3 className="text-lg font-semibold text-ink mb-2">Account Lockout</h3>
                <p className="text-ink leading-relaxed mb-3">
                    An account keeps one count of failed attempts, in the database, and is locked when the
                    count reaches <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.MaxFailedLoginAttempts</code> (5
                    by default). The smallest value is 1, so lockout cannot be turned off: given 0, the security-policy
                    endpoint keeps the stored value and the bootstrap keeps the default.
                </p>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>What counts:</strong> a wrong local password, a bind the directory refused, a Directory account the directory no longer has, a wrong old password on the password change before sign-in, a client certificate whose chain does not validate (at certificate sign-in and as a second factor), a wrong or replayed authenticator app code and a failed or unknown security key at sign-in, a wrong recovery code, and a wrong password over HTTP Basic on EST or Windows autoenrollment</li>
                    <li><strong>What does not count:</strong> an unknown username, an unreachable directory, LDAP turned off for a Directory account, a revoked or unknown client certificate, and step-up attempts, which have a limit of their own. Sign-in codes and security keys also have a per-account limit of their own (5 codes per 5 minutes; the step-up failure threshold of security-key attempts per 15 minutes) that a new sign-in does not reset</li>
                    <li><strong>Temporary lockout:</strong> with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.LockoutMinutes</code> above 0 (15
                        by default) the account is locked for that many minutes. The lock ends by itself, and the count starts again at the next attempt after it</li>
                    <li><strong>Hard lock:</strong> with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">LockoutMinutes = 0</code> the
                        account stays locked until an administrator unlocks it on the user&apos;s page, or someone on the host runs <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">--unlock-user &lt;username&gt;</code>, which also ends the account&apos;s sessions</li>
                    <li>A completed sign-in sets the count back to zero: a correct password when the account has no second factor, otherwise the second factor. A correct password alone leaves the count as it is. An administrator&apos;s unlock also clears a temporary lock</li>
                    <li>Whether an account is disabled or locked is told only to someone who gave the right password</li>
                    <li>Every lockout sends the account-locked notification, whichever of these set it: a wrong password at sign-in, a wrong old password on the password change before sign-in or when a signed-in user changes their password, a client certificate whose chain does not validate (at certificate sign-in and as a second factor), a wrong authenticator app code or security key at sign-in, a wrong recovery code, or a wrong password over HTTP Basic on EST or Windows autoenrollment</li>
                    <li>The notification is sent once per lockout, by the attempt that locks the account. Further failed attempts against an account that is already locked send none, so a device that keeps retrying a wrong password is reported once. A new lockout after the previous one has ended sends it again</li>
                    <li><strong>Concurrent session limit:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.MaxConcurrentSessions</code> (3
                        by default); a new sign-in keeps the newest sessions and ends the older ones</li>
                    <li><strong>Where it is set:</strong> the Login Protection and Sessions cards on the Security tab of Settings, or <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PUT /api/v1/admin/security-policy</code>, not config.yaml</li>
                </ul>
                <p className="text-ink leading-relaxed mb-3">
                    Apart from lockout, sign-in requests are limited by number, and a request over a limit is
                    answered 429: 10 sign-ins per 5 minutes from one client address, successful ones included,
                    and 20 failed sign-in or password-change attempts per 30 minutes for one username, after
                    which further requests for that username are refused until earlier failures leave the window
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.MaxPerUsernameLoginFailures</code>,{' '}
                    <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.PerUsernameLoginFailureWindowMinutes</code>;
                    the Login Protection card of Settings).
                </p>
            </section>

            {/* JWT Claims */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">JWT Token Structure</h2>
                <p className="text-ink leading-relaxed mb-3">
                    After successful authentication (password + MFA), the server issues a signed JWT access
                    token and an opaque refresh token.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Access Token Claims</h3>
                <div className="bg-sunken rounded p-4 data-mono mb-4">
                    <pre className="text-ink">{`{
  "sub": "user-uuid",              // User ID (NameIdentifier)
  "jti": "unique-token-id",        // JWT ID (used for revocation + step-up binding)
  "username": "admin",             // Username
  "stamp": "...",                  // The account's security stamp; a disable, lock or reset changes it
  "ghash": "...",                  // Digest of the group memberships; a membership change invalidates the token
  "groups": [                      // One entry per group, by name (CA-scoped and system)
    "system-admin",
    "acme_webserver-ca_operator"
  ],
  "ip": "192.0.2.10",              // Only when Security.BindJwtToIp is on, with "ipm", the binding mode
  "mfa_setup_required": "true",    // Only while the account still has to set up a second factor
  "auth_factors": "password+totp", // The factors that opened the session, first factor first
  "badge": "badge-uuid",           // Only while an access badge is worn, with "badgen", its name
  "iat": 1712937600,               // Issued at
  "exp": 1712938020,               // Expires 7 minutes after issue (fixed)
  "iss": "ModularCA",              // Issuer (JWT.Issuer)
  "aud": "ModularCA-API"           // Audience (JWT.Audience)
}`}</pre>
                </div>

                <p className="text-ink leading-relaxed mb-3">
                    Putting on an access badge, taking it off or switching to another
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /api/v1/auth/badge</code>) mints a new access
                    token that carries the badge, and records it on the session&apos;s refresh token so later refreshes keep it.
                    Narrowing what the session may do needs nothing more; broadening it asks for step-up
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">switch-badge</code>).
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Token Lifecycle</h3>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Token</th>
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Lifetime</th>
                            <th className="text-left py-2 text-ink font-semibold">Storage</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Access Token (JWT)</td>
                            <td className="py-2 pr-4">7 minutes, fixed; the console renews it from minute 5</td>
                            <td className="py-2">The console keeps it in the browser's local storage</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">Refresh Token</td>
                            <td className="py-2 pr-4">Configurable (Tokens.RefreshTokenDays, 7 by default); never past SecurityPolicy.MaxSessionLifetimeHours from the sign-in, which wins</td>
                            <td className="py-2">Stored SHA-256 hashed in DB; plaintext sent to client</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">MFA Session Token</td>
                            <td className="py-2 pr-4">Configurable (SecurityPolicy.MfaSessionTtlSeconds, 60-900s)</td>
                            <td className="py-2">Distributed cache (Redis/memory)</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4">Step-Up Token</td>
                            <td className="py-2 pr-4">Configurable (SecurityPolicy.StepUpTokenTtlSeconds, 30-300s)</td>
                            <td className="py-2">Distributed cache; single-use, session-bound via JWT jti</td>
                        </tr>
                    </tbody>
                </table>
            </section>

            {/* Refresh Flow */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Refresh Token Flow</h2>
                <p className="text-ink leading-relaxed mb-3">
                    An access token lasts 7 minutes. From minute 5 the console uses the refresh token to obtain a
                    new access token, so the person does not sign in again. A request that is answered 401 is
                    retried once after a renewal; a second 401 drops the tokens and returns to the sign-in page.
                </p>
                <Sequence
                    label="The console exchanging its refresh token for a new pair from minute 5 of the access token's 7."
                    actors={['Console', 'ModularCA']} colWidth={300}
                    steps={[
                        { at: 0, note: 'Access token at minute 5', sub: 'two minutes left' },
                        { from: 0, to: 1, text: 'POST /auth/refresh', sub: 'refreshToken, DPoP proof' },
                        { at: 1, note: 'Revoke it, store its successor', sub: 'same family, one transaction' },
                        { from: 1, to: 0, reply: true, text: '200 token, refreshToken', sub: 'expiresAt' },
                        { from: 0, to: 1, text: 'The API request', sub: 'Authorization: Bearer token' },
                        { from: 1, to: 0, reply: true, text: '200' },
                    ]}
                    caption={<>
                        One timer per tab renews when the access token has two minutes left, and a request made
                        after that renews first. The console posts the refresh token, with a DPoP proof from the
                        key the session is bound to. The server revokes that refresh token, stores its successor
                        in the same family, and returns a new access token, the new refresh token and the idle
                        timeout in force. A request then goes out with the new access token.
                    </>} />
                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r mb-4">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Security note:</span> Refresh tokens are rotated on
                        each use (rotation strategy). If a refresh token is reused, all tokens in that rotation
                        family are invalidated and every session of the account ends. The one exception is a lost
                        answer: the same token presented again within 30 seconds, with a proof from the key the
                        session is bound to, while its successor is unused, gets the same answer again.
                    </p>
                </div>
                <h3 className="text-lg font-semibold text-ink mb-2">Refresh Token Security</h3>
                <ul className="list-disc list-inside space-y-1 text-ink mb-3">
                    <li><strong>Stored hashed:</strong> Refresh tokens are stored as SHA-256 hashes; only the plaintext is sent to the client once</li>
                    <li><strong>Family tracking:</strong> Each rotation chain shares a <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">FamilyId</code>;
                        reuse of any revoked sibling revokes the entire family</li>
                    <li><strong>Maximum session lifetime:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.MaxSessionLifetimeHours</code> limits
                        how long a rotation chain can extend from the original login (12 hours on a new install). It wins over the refresh
                        token lifetime: every refresh token, and the access token issued with it, expires at that horizon at the latest</li>
                    <li><strong>Idle timeout:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.SessionIdleTimeoutMinutes</code> (30
                        by default; 0 for none, at least 5): the console warns a minute before and then signs out, ending only that browser&apos;s
                        session (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/session/end</code>); the refresh refuses a session idle for longer</li>
                    <li><strong>Client address:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.BindRefreshTokenToIp</code> (on
                        by default) records a refresh that comes from another address than the last one in the audit log. It never refuses the refresh.
                        Addresses are compared as addresses, so an IPv4 client seen in its IPv6-mapped form counts as the same address</li>
                    <li><strong>Fingerprint binding:</strong> <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.BindRefreshTokenToFingerprint</code> (on
                        by default) binds the token to a hash of the browser&apos;s User-Agent. A refresh from another one is refused and the token revoked, unless <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.AllowRefreshTokenMismatch</code> is on, which logs it and lets it through</li>
                    <li><strong>Account status enforced on refresh:</strong> Locked, disabled, or temporarily locked users cannot refresh</li>
                    <li><strong>Proof of possession (DPoP):</strong> every sign-in that carries a <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">DPoP</code> proof
                        binds the session to the browser&apos;s non-extractable key (password, certificate, TOTP, WebAuthn, and the
                        mTLS redirect sign-in at <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/mtls/exchange</code>). A bound session
                        refreshes only with a proof from that key; <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">Security.EnforceRefreshTokenPoP</code> is
                        on by default (off = observe and log only). Only the refresh token is bound: an access token is a plain bearer token.
                        The console&apos;s key is an ECDSA P-256 key made by the browser as non-extractable and kept in IndexedDB. A proof names the
                        method and address of the request, is accepted for 60 seconds after it was made (and up to 60 seconds ahead of the server&apos;s
                        clock), and is accepted once. The console makes a new proof for each request, so a client whose clock is within a
                        minute of the server&apos;s is not affected; a bound session on a client whose clock is further off cannot refresh. A sign-in with no proof, from a client that cannot make one, gets a session that is not bound and
                        is not checked. The sign-in and refresh answers say whether the session is bound (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">dpopBound</code>).
                        The console never sends a bound session&apos;s refresh without a proof: when the browser cannot make one, it tries again and keeps the
                        session, and a refresh refused for its proof is tried once more with a fresh proof before the session ends. The audit row of a
                        refused refresh says what was wrong with the proof</li>
                    <li><strong>Rate limited:</strong> per client address, 300 refreshes per 5 minutes</li>
                </ul>
            </section>

            {/* Step-Up MFA */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">Step-Up MFA</h2>
                <p className="text-ink leading-relaxed mb-3">
                    Certain sensitive operations require additional MFA verification even when the user is
                    already authenticated. This is managed by the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">StepUpMfaProvider</code> context
                    on both sides of the console, the management side and the self-service side.
                </p>
                <h3 className="text-lg font-semibold text-ink mb-2">Operations Requiring Step-Up (StepUpOps Registry)</h3>
                <p className="text-ink leading-relaxed mb-3">
                    All step-up operations are defined in one registry
                    (<code className="text-sm bg-sunken px-1.5 py-0.5 rounded">StepUpOps</code>), and the endpoint that issues
                    a step-up token rejects any operation name that is not in it. The list below is a selection by
                    area, not the whole registry: groups, roles, spaces, schedules, CRL schedules, LDAP publishers,
                    API keys, SSH signing, access badges and the JWT secret have operations of their own.
                </p>
                <div className="bg-sunken rounded p-4 data-mono mb-4 overflow-x-auto">
                    <pre className="text-ink">{`Certificate:  revoke-cert, hold-cert, unhold-cert, reissue-cert, export-cert,
              retire-cert, undo-retire-cert, bulk-reissue
Request:      approve-request, reject-request
User:        create-user, update-user, delete-user
Group:        add-group-member, remove-group-member
Password/MFA: reset-password, reset-mfa, change-password
Backup:       create-backup, restore-backup, set-backup-password, change-backup-encryption-mode,
              download-backup, upload-backup, delete-backup-upload
CA:           create-ca, update-ca, revoke-ca, renew-ca-certificate, rekey-ca,
              create-ssh-ca, disable-ssh-ca
PQC Only:     change-pqc-only
Update:       stage-update, apply-update
Profile:      update-signing-profile, delete-signing-profile, update-cert-profile,
              delete-cert-profile, update-request-profile, delete-request-profile
Whitelist:    create-whitelist, update-whitelist, delete-whitelist
Policy:       policy-sync, policy-import
Config:       update-protocol-config, update-config, restart
Ceremony:     initiate-ceremony, approve-ceremony, reject-ceremony,
              cancel-ceremony, execute-ceremony, disable-ceremony-requirement
MFA enroll:   totp-setup, totp-verify-setup, totp-remove,
              webauthn-register, webauthn-delete, mtls-enroll, mtls-delete`}</pre>
                </div>
                <p className="text-ink leading-relaxed">
                    The step-up token is short-lived (configurable, default 90s, max 300s) and scoped to
                    the current JWT session via the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">jti</code> claim.
                    It is passed via the <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-MFA-Token</code> header
                    on the protected request.
                </p>
            </section>

            {/* MFA Step-Up Verification Flow */}
            <section className="mb-10">
                <h2 className="text-2xl font-bold text-ink mb-3">MFA Step-Up Verification Flow</h2>
                <p className="text-ink leading-relaxed mb-3">
                    When an authenticated user initiates a sensitive operation (e.g., revoke certificate, delete
                    user, export PFX), the API challenges them with a step-up MFA verification. The UI handles
                    this transparently by intercepting the 403 response, prompting for MFA, obtaining a scoped
                    token, and retrying the original request.
                </p>

                <h3 className="text-lg font-semibold text-ink mb-2">Flow Steps</h3>
                <ol className="list-decimal list-inside space-y-2 text-ink mb-6">
                    <li>User initiates a sensitive operation (e.g., revoke certificate, delete user, export PFX)</li>
                    <li>API returns HTTP 403 with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">{`{ requiresStepUp: true }`}</code></li>
                    <li>UI detects the response and opens the Step-Up MFA Modal</li>
                    <li>User enters 6-digit TOTP code (or taps security key)</li>
                    <li>UI calls <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/mfa/verify-stepup/totp</code> with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">{`{ code, operation, targetId }`}</code></li>
                    <li>API validates TOTP code and returns a scoped, single-use MFA token (configurable TTL, default 90s)</li>
                    <li>Token is cached as <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">{`mfa-stepup:{userId}:{jti}:{operation}:{targetId}`}</code></li>
                    <li>UI retries the original request with <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-MFA-Token</code> header</li>
                    <li>API validates and consumes (single-use) the token, then processes the request</li>
                </ol>

                <h3 className="text-lg font-semibold text-ink mb-2">Sequence Diagram</h3>
                <Sequence
                    label="A sensitive request refused for want of a step-up token, the verification that issues one, and the same request accepted with it."
                    actors={['Console', 'ModularCA', 'Cache']} colWidth={290}
                    steps={[
                        { from: 0, to: 1, text: 'A sensitive request', sub: 'no X-MFA-Token header' },
                        { from: 1, to: 0, reply: true, text: '403 requiresStepUp: true' },
                        { at: 0, note: 'Ask for a code or a security key' },
                        { from: 0, to: 1, text: 'POST /auth/mfa/verify-stepup/totp', sub: 'code, operation, targetId' },
                        { at: 1, note: 'Check the code' },
                        { from: 1, to: 2, text: 'Store the step-up token', sub: 'user, session, operation, target' },
                        { from: 1, to: 0, reply: true, text: '200 mfaToken', sub: 'expiresInSeconds' },
                        { from: 0, to: 1, text: 'The same request again', sub: 'X-MFA-Token: mfaToken' },
                        { from: 1, to: 2, text: 'Compare the token and spend it' },
                        { at: 1, note: 'Carry out the operation' },
                        { from: 1, to: 0, reply: true, text: '200' },
                    ]}
                    caption={<>
                        The nine steps above, drawn: the first request is refused with 403 and{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">requiresStepUp</code>; the console asks for a
                        code and posts it with the operation and its target; the server keeps the token it
                        returns in the cache under the user, the session, the operation and the target; the
                        console repeats the request with the token in{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">X-MFA-Token</code>; the server compares it,
                        spends it and carries out the operation.
                    </>} />

                <h3 className="text-lg font-semibold text-ink mb-2">Key Security Properties</h3>
                <ul className="list-disc list-inside space-y-2 text-ink mb-4">
                    <li>
                        <span className="font-semibold">Operation-scoped:</span> A token issued
                        for <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">revoke-cert</code> cannot
                        be used for <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">delete-user</code>
                    </li>
                    <li>
                        <span className="font-semibold">Target-scoped:</span> A token for certificate ABC cannot be
                        used for certificate XYZ
                    </li>
                    <li>
                        <span className="font-semibold">Single-use:</span> The token is consumed (deleted from cache)
                        on successful validation and cannot be replayed
                    </li>
                    <li>
                        <span className="font-semibold">Session-bound:</span> When the JWT
                        includes a <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">jti</code> claim,
                        the step-up token is bound to that session and cannot be replayed from a different JWT
                    </li>
                    <li>
                        <span className="font-semibold">Short-lived:</span> Tokens expire after the configured TTL
                        (default 90s, max 300s) via cache TTL, even if unused
                    </li>
                    <li>
                        <span className="font-semibold">Timing-safe comparison:</span> Token validation
                        uses <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">CryptographicOperations.FixedTimeEquals</code> to
                        prevent timing side-channel attacks
                    </li>
                    <li>
                        <span className="font-semibold">Rate-limited:</span> Per-user sliding-window failure
                        counter (configurable
                        via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">SecurityPolicy.StepUpFailureThreshold</code> and <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">StepUpFailureWindowSeconds</code> — both DB-backed, edited via <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">PUT /admin/security-policy</code>).
                        When the threshold is reached, all step-up attempts return 429 until the window expires.
                    </li>
                </ul>

                <h3 className="text-lg font-semibold text-ink mb-2">Supported Verification Methods</h3>
                <table className="w-full border-collapse mb-4">
                    <thead>
                        <tr className="border-b border-line">
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Method</th>
                            <th className="text-left py-2 pr-4 text-ink font-semibold">Endpoint</th>
                            <th className="text-left py-2 text-ink font-semibold">Notes</th>
                        </tr>
                    </thead>
                    <tbody className="text-ink">
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">TOTP</td>
                            <td className="py-2 pr-4"><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/mfa/verify-stepup/totp</code></td>
                            <td className="py-2">6-digit code; 15 seconds of clock drift tolerated either way</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">WebAuthn (options)</td>
                            <td className="py-2 pr-4"><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/mfa/verify-stepup/webauthn-options</code></td>
                            <td className="py-2">Returns assertion challenge for step-up</td>
                        </tr>
                        <tr className="border-b border-line">
                            <td className="py-2 pr-4">WebAuthn (verify)</td>
                            <td className="py-2 pr-4"><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/mfa/verify-stepup/webauthn</code></td>
                            <td className="py-2">Hardware key or platform authenticator assertion</td>
                        </tr>
                        <tr>
                            <td className="py-2 pr-4">Client certificate</td>
                            <td className="py-2 pr-4"><code className="text-sm bg-sunken px-1.5 py-0.5 rounded">POST /auth/mfa/verify-stepup/mtls</code></td>
                            <td className="py-2">Not accepted: refuses every operation with 403 <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">MTLS_STEP_UP_NOT_ACCEPTED</code></td>
                        </tr>
                    </tbody>
                </table>

                <div className="border-l-4 border-warn bg-warn-soft p-4 rounded-r">
                    <p className="text-ink text-sm">
                        <span className="font-semibold">Security note:</span> The cache
                        key <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">{`mfa-stepup:{userId}:{jti}:{operation}:{targetId}`}</code> ensures
                        that each token is bound to a specific user, JWT session, operation type, and target
                        resource. This prevents any form of token reuse across different contexts or sessions.
                        Every access token the server issues carries a{' '}
                        <code className="text-sm bg-sunken px-1.5 py-0.5 rounded">jti</code>. For a token without one, the key
                        leaves out the session and still binds the user, the operation and the target.
                    </p>
                </div>
            </section>
        </div>
    );
}
