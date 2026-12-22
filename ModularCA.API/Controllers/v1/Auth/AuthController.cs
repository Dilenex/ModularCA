using System.Diagnostics;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using FluentValidation;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Fido2NetLib;
using Fido2NetLib.Objects;
using ModularCA.API.Middleware;
using ModularCA.API.Services;
using ModularCA.API.Validation.Users;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Models;
using ModularCA.Auth.Services;
using ModularCA.Auth.Utils;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Auth
{
    /// <summary>
    /// Authentication endpoints for JWT login, token refresh, certificate-based authentication,
    /// pre-JWT password change for forced password reset on first login, and claiming an account
    /// with a one-time claim token.
    /// Exposed at both <c>/auth/*</c> (canonical public short URL) and <c>/api/v1/auth/*</c>
    /// (legacy path, kept active during the frontend migration).
    /// </summary>
    [ApiController]
    [Route("api/v1/auth")]
    [Route("auth")]
    [NodeRole(ProcessRole.Control)]
    public class AuthController : ControllerBase
    {
        private readonly ModularCADbContext _db;
        private readonly IJwtTokenService _jwt;
        private readonly ICurrentUserService _currentUser;
        private readonly IAuditService _audit;
        private readonly SystemConfig _config;
        private readonly ILdapAuthService _ldapAuth;
        private readonly ModularCA.Core.Services.ILdapGroupSyncService _groupSync;
        private readonly ModularCA.Core.Services.INotificationService _notifications;
        private readonly IPasswordPolicyService _passwordPolicy;
        private readonly ISecurityPolicyService _securityPolicy;
        private readonly IFido2? _fido2;
        // SECURITY: IDistributedCache is required — AddDistributedMemoryCache() is registered
        // unconditionally in StartModularCA.cs as a fail-closed fallback when Redis isn't
        // configured, and a post-build sanity check refuses to boot if it can't be resolved.
        // The MFA step-up path (availableMfaMethods.Count > 0) depends on this cache to issue
        // short-lived MFA tokens; if cache were missing, the branch would previously fall
        // through to full JWT issuance and silently bypass MFA. Do not mark this nullable.
        private readonly IDistributedCache _cache;
        private readonly IValidator<ModularCA.Auth.Models.LoginRequest> _loginValidator;
        private readonly IValidator<PreJwtChangePasswordRequest> _changePasswordValidator;

        /// <summary>
        /// Initializes the authentication controller with required services.
        /// IFido2 is only injected when WebAuthn is enabled.
        /// IDistributedCache is always required: a concrete implementation
        /// (Redis or in-process memory) is registered unconditionally at startup
        /// and validated post-build so the MFA step-up branch cannot silently
        /// fall through to full JWT issuance when TOTP/WebAuthn methods exist.
        /// <see cref="IValidator{LoginRequest}"/> and
        /// <see cref="IValidator{PreJwtChangePasswordRequest}"/> are now injected so shape
        /// validation happens before the auth path touches the DB.
        /// </summary>
        public AuthController(ModularCADbContext db, IJwtTokenService jwt, ICurrentUserService currentUser,
            IAuditService audit, SystemConfig config, ILdapAuthService ldapAuth,
            ModularCA.Core.Services.ILdapGroupSyncService groupSync,
            ModularCA.Core.Services.INotificationService notifications,
            IPasswordPolicyService passwordPolicy,
            ISecurityPolicyService securityPolicy,
            IValidator<ModularCA.Auth.Models.LoginRequest> loginValidator,
            IValidator<PreJwtChangePasswordRequest> changePasswordValidator,
            IDistributedCache cache,
            IFido2? fido2 = null)
        {
            _db = db;
            _jwt = jwt;
            _currentUser = currentUser;
            _audit = audit;
            _config = config;
            _ldapAuth = ldapAuth;
            _groupSync = groupSync;
            _notifications = notifications;
            _passwordPolicy = passwordPolicy;
            _securityPolicy = securityPolicy;
            _loginValidator = loginValidator;
            _changePasswordValidator = changePasswordValidator;
            _cache = cache ?? throw new ArgumentNullException(nameof(cache),
                "IDistributedCache must be registered — MFA step-up tokens cannot be issued without it. " +
                "Check StartModularCA.cs cache registration.");
            _fido2 = fido2;
        }

        /// <summary>
        /// Returns the system use notification that sign-in pages show before a user signs in.
        /// </summary>
        /// <remarks>
        /// No sign-in needed. The answer is <c>banner</c> (the notice text) and <c>title</c>, each
        /// null when the security policy sets none.
        /// </remarks>
        [AllowAnonymous]
        [HttpGet("login-banner")]
        [ProducesResponseType(typeof(AuthLoginBanner), 200)]
        public async Task<IActionResult> GetLoginBanner()
        {
            var policy = await _securityPolicy.GetAsync();
            var banner = string.IsNullOrWhiteSpace(policy.LoginBanner) ? null : policy.LoginBanner;
            var title = string.IsNullOrWhiteSpace(policy.LoginBannerTitle) ? null : policy.LoginBannerTitle;
            return Ok(new { banner, title });
        }

        /// <summary>
        /// Signs in with a username and password and returns the session's tokens, or asks for a second factor.
        /// </summary>
        /// <remarks>
        /// <para>
        /// No access token is needed, but the request must carry an <c>X-CSRF-Token</c> header
        /// holding the value of the CSRF cookie the server sets on any response
        /// (<c>__Host-CSRF-TOKEN</c> over HTTPS, <c>CSRF-TOKEN</c> over plain HTTP); without it the
        /// answer is 403. A <c>DPoP</c> proof header for this URL, when sent, binds the session's
        /// refresh token to the proving key, and every refresh must then prove the same key.
        /// </para>
        /// <para>
        /// Without a second factor the answer is <c>token</c> (an access token that lasts 7
        /// minutes), <c>expiresAt</c>, <c>refreshToken</c>, <c>idleTimeoutMinutes</c> (the
        /// security policy's idle timeout, 0 for none) and <c>dpopBound</c>, true when the proof
        /// bound the session to its key. <c>mfaSetupRequired</c> is true when the
        /// account must set up a second factor before anything else: a member of a system group
        /// needs an authenticator app or a security key, anyone else any second factor, a client
        /// certificate included. <c>mtlsOnlyWarning</c> is true when a client certificate is the
        /// account's only second factor. The session starts with the account's default badge when
        /// it has one. Where the security policy limits concurrent sessions (3 unless changed),
        /// the oldest sessions beyond the limit end.
        /// </para>
        /// <para>
        /// With a second factor set up, the answer is <c>requiresMfa</c>, an <c>mfaToken</c> (good
        /// for the security policy's MFA session lifetime, 5 minutes unless changed) and
        /// <c>availableMethods</c>: <c>totp</c> (complete with <c>totp/verify</c>),
        /// <c>webauthn</c> (<c>webauthn/assertion-options</c>, then <c>webauthn/assertion</c>)
        /// or <c>mtls</c> (<c>mtls/verify</c>). With one method it is also named as
        /// <c>method</c>, and for a security key the WebAuthn options come with it as
        /// <c>assertionOptions</c>. A client certificate is offered after a password only outside
        /// the groups the WebAuthn settings enforce a second factor for, and to a member of a
        /// system group only when they have neither an authenticator app nor a security key. The
        /// failed-attempt count clears only when the second factor succeeds.
        /// </para>
        /// <para>
        /// The password is checked by the account's password source: a Local account against its
        /// local password only, a Directory account against the directory only, and an Inherit
        /// account by the instance's setting. With LDAP sign-in on, an Inherit account asks the
        /// directory first: a password it refuses is final, and the local password counts only
        /// when the directory has no entry for the account. An Inherit account the directory
        /// accepts becomes a Directory account. With LDAP group sync on, a directory sign-in
        /// brings the account's groups up to date.
        /// </para>
        /// <para>
        /// 401 "Invalid username or password" for an unknown user, a wrong password, or a directory
        /// that cannot be reached (which counts no failed attempt); every refusal takes about the
        /// same time. Account states are told only after the password is right: 403 for a disabled
        /// or locked account, a password that must be changed first (<c>requirePasswordChange</c>;
        /// use <c>change-password</c>), an expired password (<c>passwordExpired</c>), or a second
        /// factor that is required and not set up (<c>requiresMfaEnrollment</c>). An account whose
        /// only second factor is a client certificate stopped by a CA above it (revoked, on hold,
        /// disabled, deleted, in a disabled space, or beneath one) gets a session confined to
        /// setting up another factor, with <c>mfaSetupRequired</c> and
        /// <c>certificateFactorStopped</c>; the sign-in is audited with reason
        /// <c>factor_setup_after_stopped_certificate</c>. The forced
        /// change and the expiry concern the local password only. Wrong passwords lock the account
        /// at the security policy's threshold and send the account-locked notification. Limited to
        /// 10 requests in 5 minutes per address, and in failures per username (20 unless changed);
        /// 429 beyond either.
        /// </para>
        /// </remarks>
        /// <param name="request">The username and password.</param>
        [AllowAnonymous]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("login")]
        public async Task<IActionResult> Login([FromBody] ModularCA.Auth.Models.LoginRequest request)
        {
            // Wall-clock budget so the response always takes the same
            // amount of time regardless of which validation branch fires.
            var sw = Stopwatch.StartNew();
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
            // Read before the password is checked, so an end of every session made meanwhile refuses the second factor.
            var firstFactorAt = DateTime.UtcNow;

            // Shape-validate before we touch the DB. This blocks unicode
            // homoglyph / overlong / control-char username probes before they can seed audit
            // log entries or drive user-enumeration side channels.
            request.Username = UserFieldValidators.NormalizeIdentity(request.Username) ?? request.Username;
            var loginValidation = await _loginValidator.ValidateAsync(request);
            if (!loginValidation.IsValid)
            {
                MetricsService.AuthLoginFailures.WithLabels("invalid_input").Inc();
                MetricsService.AuthLoginTotal.WithLabels("password", "false").Inc();
                // Burn a dummy hash so the timing matches the real-user path — an attacker
                // cannot separate "invalid shape" from "user not found" from "wrong password"
                // by wall-clock.
                PasswordUtil.DummyVerify(request.Password ?? string.Empty);
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == request.Username);

            // Collapse user-not-found and all account-state pre-checks into
            // a single generic 401 so the public login endpoint does not leak account state.
            // Distinguishing errors (disabled/locked/password_change_required/password_expired)
            // only surface AFTER a correct password has been verified.
            if (user == null)
            {
                MetricsService.AuthLoginFailures.WithLabels("user_not_found").Inc();
                MetricsService.AuthLoginTotal.WithLabels("password", "false").Inc();
                await _audit.LogAsync(AuditActionType.UserLoginFailed, null, request.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "user_not_found" },
                    errorMessage: "LoginFailed");
                PasswordUtil.DummyVerify(request.Password ?? string.Empty);
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            // Clear expired lockout BEFORE evaluating account state gates so a user whose
            // temporary lockout has elapsed can verify their password normally.
            await ModularCA.Core.Helpers.AccountLockout.ClearElapsedAsync(_db, user, DateTime.UtcNow);

            // Pre-compute account gating flags — do NOT return yet. These are applied
            // AFTER password verification so an attacker who doesn't have the password
            // cannot enumerate disabled/locked/change-required accounts.
            bool isDisabled = !user.IsActive || user.IsServiceIdentity;
            bool isHardLocked = user.IsLocked;
            bool isTempLocked = user.LockoutEndUtc.HasValue && user.LockoutEndUtc > DateTime.UtcNow;

            // Password verification by the account's password source (see PasswordCredentialCheck):
            // a Local account checks the local hash only, a Directory account the directory only,
            // and an Inherit account asks the directory first when LDAP is on, where a refused bind
            // is final and an unreachable directory refuses the sign-in.
            var passwordCheck = await PasswordCredentialCheck.VerifyAsync(
                _config, _ldapAuth, request.Username, request.Password, user.PasswordHash, user.PasswordSource);
            var ldapAuthenticated = passwordCheck == PasswordCheckResult.ValidViaLdap;

            if (passwordCheck == PasswordCheckResult.DirectoryUnavailable)
            {
                // The password was never checked, so no failed attempt is counted: an outage must
                // not lock accounts. The answer is the same generic 401 as a wrong password.
                MetricsService.AuthLoginTotal.WithLabels("ldap", "false").Inc();
                MetricsService.AuthLoginFailures.WithLabels("directory_unavailable").Inc();
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "directory_unavailable" },
                    errorMessage: "LoginFailed");
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            if (passwordCheck is PasswordCheckResult.Invalid or PasswordCheckResult.NotInDirectory)
            {
                // A Directory account the directory has no entry for is a wrong password, counted
                // like one, under its own reason so an operator can tell a deleted entry apart.
                var failureReason = passwordCheck == PasswordCheckResult.NotInDirectory ? "not_in_directory" : "invalid_password";
                MetricsService.AuthLoginTotal.WithLabels(ldapAuthenticated ? "ldap" : "password", "false").Inc();
                MetricsService.AuthLoginFailures.WithLabels(failureReason).Inc();

                // Atomic increment via provider-agnostic ExecuteUpdateAsync.
                // Replaces an earlier raw-SQL UPDATE that used PostgreSQL-style double-quoted
                // identifiers — those fail on stock MySQL (quotes become string literals unless
                // ANSI_QUOTES is set), silently disabling the failed-login lockout counter.
                await _db.Users
                    .Where(u => u.Id == user.Id)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginAttempts, u => u.FailedLoginAttempts + 1));
                await _db.Entry(user).ReloadAsync();

                var maxAttempts = (await _securityPolicy.GetAsync()).MaxFailedLoginAttempts;
                var lockoutMinutes = (await _securityPolicy.GetAsync()).LockoutMinutes;

                if (maxAttempts > 0 && user.FailedLoginAttempts >= maxAttempts)
                {
                    // Sets the lock on the entity, and says whether this attempt caused it: a
                    // further wrong password against an account already locked notifies nobody.
                    var causedLock = await ModularCA.Core.Helpers.AccountLockout.LockAtThresholdAsync(_db, user, maxAttempts, lockoutMinutes, DateTime.UtcNow);
                    if (lockoutMinutes > 0)
                    {
                        // Collapse account-state reason into DetailsJson
                        // so the audit log does not leak enumeration info into the summary
                        // column that auditors/SIEMs ingest unfiltered.
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                            sourceIp: sourceIp, success: false,
                            details: new { reason = "temp_lockout", attempts = user.FailedLoginAttempts, lockoutMinutes },
                            errorMessage: "LoginFailed");
                        if (causedLock)
                            await _notifications.NotifyAccountLockedAsync(user.Username,
                                $"Temporarily locked for {lockoutMinutes} minutes after {user.FailedLoginAttempts} failed attempts from {sourceIp}");
                    }
                    else
                    {
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                            sourceIp: sourceIp, success: false,
                            details: new { reason = "hard_lockout", attempts = user.FailedLoginAttempts },
                            errorMessage: "LoginFailed");
                        if (causedLock)
                            await _notifications.NotifyAccountLockedAsync(user.Username,
                                $"Permanently locked after {user.FailedLoginAttempts} failed attempts from {sourceIp}");
                    }
                }
                else
                {
                    await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                        sourceIp: sourceIp, success: false,
                        details: new { reason = failureReason },
                        errorMessage: "LoginFailed");
                }

                _db.Users.Update(user);
                await _db.SaveChangesAsync();
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            // An Inherit account the directory just accepted is a directory account from now on, so
            // deleting its entry or turning LDAP off cannot bring a stale local password back.
            if (ldapAuthenticated)
                await PasswordCredentialCheck.LearnDirectorySourceAsync(_db, _audit, user, sourceIp, "login");

            // --- Password verified. Now apply the gates that were deferred above so an
            // attacker cannot enumerate account state without a correct password. ---

            if (isDisabled)
            {
                MetricsService.AuthLoginFailures.WithLabels("account_disabled").Inc();
                MetricsService.AuthLoginTotal.WithLabels("password", "false").Inc();
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "account_disabled" },
                    errorMessage: "LoginFailed");
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new { error = "Account is disabled" });
            }
            if (isHardLocked)
            {
                MetricsService.AuthLoginFailures.WithLabels("account_locked").Inc();
                MetricsService.AuthLoginTotal.WithLabels("password", "false").Inc();
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "account_locked" },
                    errorMessage: "LoginFailed");
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new { error = "Account is locked. Contact an administrator." });
            }
            if (isTempLocked)
            {
                MetricsService.AuthLoginFailures.WithLabels("account_temporarily_locked").Inc();
                MetricsService.AuthLoginTotal.WithLabels("password", "false").Inc();
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "account_temporarily_locked" },
                    errorMessage: "LoginFailed");
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new { error = "Account is temporarily locked. Try again later." });
            }

            // Rehash-on-verify. If the stored hash is below the current
            // minimum iteration count (legacy 100k or anything pre-600k), transparently
            // rehash with the modern parameters and save. LDAP-authenticated logins skip
            // this — they don't use the local hash at all.
            if (!ldapAuthenticated && PasswordUtil.NeedsRehash(user.PasswordHash))
            {
                user.PasswordHash = PasswordUtil.HashPassword(request.Password);
            }

            // Password policy checks (after successful password verification). They concern the
            // local password, so they apply only when the local hash answered: a password the
            // directory accepted is the directory's to rotate and expire, and a Directory account
            // cannot set a local one, so holding it to these would lock it out for good.
            if (!ldapAuthenticated && user.PasswordChangeOnNextLogon)
            {
                MetricsService.AuthLoginFailures.WithLabels("password_change_required").Inc();
                // Reset failed attempts on correct password even if forced to change
                user.FailedLoginAttempts = 0;
                user.LockoutEndUtc = null;
                _db.Users.Update(user);
                await _db.SaveChangesAsync();
                return StatusCode(403, new { error = "Password change required", requirePasswordChange = true });
            }

            // Expiry follows the password policy as it stands: with no maximum age, no account is
            // expired, whatever date an earlier policy stamped on it.
            if (!ldapAuthenticated && ModularCA.Shared.Utils.PasswordExpiry.StampedDatePassed(user, DateTime.UtcNow)
                && ModularCA.Shared.Utils.PasswordExpiry.IsExpired(user, await _passwordPolicy.GetPolicyAsync(), DateTime.UtcNow))
            {
                MetricsService.AuthLoginFailures.WithLabels("password_expired").Inc();
                user.FailedLoginAttempts = 0;
                user.LockoutEndUtc = null;
                _db.Users.Update(user);
                await _db.SaveChangesAsync();
                return StatusCode(403, new { error = "Password has expired", passwordExpired = true });
            }

            // LDAP group sync (if LDAP authenticated and group sync enabled)
            if (ldapAuthenticated && _config.LdapAuth.GroupSyncEnabled)
            {
                var ldapGroups = await _ldapAuth.GetUserGroupsAsync(request.Username);
                await _groupSync.SyncUserGroupsAsync(user.Id, ldapGroups);
            }

            // === MFA Check ===
            var hasTotpSecret = await _db.TotpSecrets.AnyAsync(t => t.UserId == user.Id && t.IsVerified);
            var hasWebAuthnCredentials = _config.WebAuthn.Enabled && _fido2 != null
                && await _db.Fido2Credentials.AnyAsync(c => c.UserId == user.Id);
            var hasMtls = await _db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow)).AnyAsync(c => c.UserId == user.Id);

            var userGroups = await _db.CaGroupMembers
                .Where(gm => gm.UserId == user.Id)
                .Include(gm => gm.Group)
                    .ThenInclude(g => g.Grants)
                .Select(gm => gm.Group)
                .ToListAsync();
            var isAdminRole = userGroups.Any(g => g.IsSystemGroup);
            var mfaEnforced = SignInFactors.IsMfaEnforced(_config.WebAuthn.EnforceForGroups, userGroups);

            var availableMfaMethods = new List<string>();
            if (hasTotpSecret) availableMfaMethods.Add("totp");
            if (hasWebAuthnCredentials) availableMfaMethods.Add("webauthn");
            if (hasMtls && SignInFactors.CertificateMayFollowPassword(isAdminRole, mfaEnforced, hasTotpSecret, hasWebAuthnCredentials))
                availableMfaMethods.Add("mtls");

            if (availableMfaMethods.Count == 0 && mfaEnforced)
            {
                MetricsService.AuthLoginFailures.WithLabels("mfa_required_not_enrolled").Inc();
                // MFA required but no methods configured
                user.FailedLoginAttempts = 0;
                _db.Users.Update(user);
                await _db.SaveChangesAsync();
                return StatusCode(403, new
                {
                    error = "Multi-factor authentication is required for your role but no MFA methods are configured. Set up TOTP or a security key.",
                    requiresMfaEnrollment = true
                });
            }

            // A client certificate stopped by a CA above it, the account's only second factor: the
            // password opens a session confined to setting up another factor, for every account,
            // and the sign-in is audited as such.
            var certificateFactorStopped = availableMfaMethods.Count == 0 && !hasMtls
                && await ModularCA.Core.Helpers.MtlsCredentialStatus.HoldsIssuerStoppedAsync(_db, user.Id, DateTime.UtcNow);

            // SECURITY: do NOT add a `_cache != null` guard here. _cache is non-nullable and is
            // validated at startup. If MFA methods are enrolled we MUST take the MFA step-up
            // branch; falling through to JWT issuance would silently bypass MFA.
            if (availableMfaMethods.Count > 0)
            {
                // Issue a temporary MFA token (not a full JWT — short-lived, only valid for MFA verification)
                // TTL is now driven by SecurityPolicyEntity.MfaSessionTtlSeconds (default 300 s, DB-backed)
                // and clamped to a sane operator range. Centralized so all six call sites that
                // hard-coded TimeSpan.FromMinutes(5) read from a single knob.
                var mfaToken = ModularCA.Auth.Utils.PendingMfaToken.NewToken();
                var mfaSessionTtl = Math.Clamp((await _securityPolicy.GetAsync()).MfaSessionTtlSeconds, 60, 900);
                await ModularCA.Auth.Utils.PendingMfaToken.StoreAsync(_cache, mfaToken, user.Id,
                    ModularCA.Auth.Utils.PendingMfaToken.Password, TimeSpan.FromSeconds(mfaSessionTtl), ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore), firstFactorAt: firstFactorAt);

                // The failed-attempt count stays until the second factor completes: clearing it
                // here gave every correct password a fresh set of second-factor guesses.
                await _db.SaveChangesAsync();

                if (availableMfaMethods.Count == 1)
                {
                    // Only one method — prompt for it directly
                    var method = availableMfaMethods[0];
                    var response = new Dictionary<string, object>
                    {
                        { "requiresMfa", true },
                        { "mfaToken", mfaToken },
                        { "method", method },
                        { "availableMethods", availableMfaMethods }
                    };

                    // If WebAuthn, include assertion options
                    if (method == "webauthn" && _fido2 != null)
                    {
                        var existingKeys = await _db.Fido2Credentials
                            .Where(c => c.UserId == user.Id)
                            .Select(c => new PublicKeyCredentialDescriptor(c.CredentialId))
                            .ToListAsync();
                        // The same posture as WebAuthnController's assertion-options endpoint. These
                        // options are cached under the key its verify step reads, and Fido2 enforces
                        // user verification only when the original options asked for Required, so
                        // the hard-coded Preferred here let a security key sign in without its PIN
                        // under RequireWebAuthnUserVerification.
                        var webAuthnPolicy = await _securityPolicy.GetAsync();
                        var assertionOptions = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
                        {
                            AllowedCredentials = existingKeys,
                            UserVerification = WebAuthnPosture.For(webAuthnPolicy.RequireWebAuthnUserVerification)
                        });
                        await _cache.SetStringAsync($"webauthn:assert:{user.Id}", assertionOptions.ToJson(),
                            new DistributedCacheEntryOptions
                            {
                                AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(Math.Clamp(webAuthnPolicy.WebAuthnChallengeTtlSeconds, 30, 600))
                            });
                        // Embed as a parsed JsonNode so the global JsonStringEnumConverter does
                        // not stringify the WebAuthn enums (alg/type) into values the browser
                        // rejects. ToJson() is the library's spec-correct serializer.
                        response["assertionOptions"] = System.Text.Json.Nodes.JsonNode.Parse(assertionOptions.ToJson())!;
                    }

                    return Ok(response);
                }
                else
                {
                    // Multiple methods — let client choose
                    return Ok(new
                    {
                        requiresMfa = true,
                        mfaToken,
                        availableMethods = availableMfaMethods,
                        message = "Select an MFA method to continue"
                    });
                }
            }

            // Successful login — issue tokens (roles refreshed after sync)
            var mfaSetupRequired = SignInFactors.SetupRequired(isAdminRole, hasTotpSecret, hasWebAuthnCredentials, hasMtls);
            var mtlsOnlyWarning = hasMtls && !hasTotpSecret && !hasWebAuthnCredentials;

            // Reuse userGroups (already queried above) instead of a duplicate DB round-trip
            var groups = userGroups;
            // A default access badge starts the session narrowed; badgeless otherwise.
            var defaultBadge = await HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Authorization.AccessBadgeService>().GetDefaultClaimAsync(user.Id);
            var passwordOnly = SignInFactors.Of(SignInFactors.Password);
            var (Token, ExpiresAt) = _jwt.GenerateToken(user, groups, sourceIp, mfaSetupRequired: mfaSetupRequired, badge: defaultBadge, factors: passwordOnly);
            var userAgentHash = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
            var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash,
                await HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Services.IDpopProofService>().GetValidatedJktAsync(HttpContext),
                factors: passwordOnly, sessionEndTag: ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore));
            refreshToken.AccessBadgeId = defaultBadge?.Id;
            var refreshPlaintext = refreshToken.PlaintextTokenForClient ?? refreshToken.Token;

            user.FailedLoginAttempts = 0;
            user.LockoutEndUtc = null;
            user.LastLoginAt = DateTime.UtcNow;

            _db.RefreshTokens.Add(refreshToken);
            _db.Users.Update(user);
            await _db.SaveChangesAsync();

            // Enforce concurrent session limit
            if ((await _securityPolicy.GetAsync()).MaxConcurrentSessions > 0)
            {
                var activeTokens = await _db.RefreshTokens
                    .Where(t => t.UserId == user.Id && !t.IsRevoked && t.ExpiresAt > DateTime.UtcNow)
                    .OrderByDescending(t => t.CreatedAt)
                    .ToListAsync();

                if (activeTokens.Count > (await _securityPolicy.GetAsync()).MaxConcurrentSessions)
                {
                    var tokensToRevoke = activeTokens.Skip((await _securityPolicy.GetAsync()).MaxConcurrentSessions);
                    foreach (var old in tokensToRevoke)
                    {
                        old.IsRevoked = true;
                        old.RevokedAt = DateTime.UtcNow;
                    }
                    await _db.SaveChangesAsync();
                }
            }

            await _audit.LogAsync(AuditActionType.UserLogin, user.Id, user.Username, sourceIp: sourceIp,
                details: certificateFactorStopped ? new { reason = FactorSetupAfterStoppedCertificate, FactorSetup = true } : null);
            MetricsService.AuthLoginTotal.WithLabels(ldapAuthenticated ? "ldap" : "password", "true").Inc();

            return Ok(new LoginResponse
            {
                Token = Token,
                ExpiresAt = ExpiresAt,
                RefreshToken = refreshPlaintext,
                MfaSetupRequired = mfaSetupRequired ? true : null,
                MtlsOnlyWarning = mtlsOnlyWarning ? true : null,
                CertificateFactorStopped = certificateFactorStopped && mfaSetupRequired ? true : null,
                IdleTimeoutMinutes = SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes),
                DpopBound = LoginResponse.BoundTo(refreshToken.CnfJkt)
            });
        }

        /// <summary>
        /// Waits until the configured <see cref="ModularCA.Shared.Entities.SecurityPolicyEntity.LoginResponseDelayMs"/>
        /// budget has elapsed so the endpoint always takes roughly the same wall-clock time
        /// regardless of which validation branch fired. Called on every failure path.
        /// </summary>
        private async Task DelayToBudgetAsync(Stopwatch sw)
        {
            var budgetMs = (await _securityPolicy.GetAsync()).LoginResponseDelayMs;
            if (budgetMs <= 0) return;
            var elapsed = (int)sw.ElapsedMilliseconds;
            if (elapsed >= budgetMs) return;
            try
            {
                await Task.Delay(budgetMs - elapsed, HttpContext.RequestAborted);
            }
            catch (TaskCanceledException)
            {
                // Client disconnected — no-op.
            }
        }

        /// <summary>
        /// Ends every session of <paramref name="userId"/> after a rotated refresh token was
        /// presented again: the stamp rotates and every live refresh token is revoked, saved here,
        /// and the cached stamp is dropped so access tokens already issued are refused at once.
        /// </summary>
        private async Task EndSessionsAfterReuseAsync(Guid userId)
        {
            await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(_db, [userId], DateTime.UtcNow);
            await _db.SaveChangesAsync();
            await ModularCA.Core.Helpers.UserSessionTermination.InvalidateStampCacheAsync(_cache, [userId]);
        }

        /// <summary>The code of the 401 a refresh gets when its rotated token was presented again and every session of the account ended.</summary>
        internal const string RefreshTokenReuseCode = "REFRESH_TOKEN_REUSE";

        /// <summary>
        /// After a rotated refresh token was presented again and the account's sessions were ended
        /// (<see cref="EndSessionsAfterReuseAsync"/>): audits it as
        /// <c>RefreshTokenReuse</c> (a failure), raises the Warning security
        /// alert <c>RefreshTokenReuse</c> when the alert service is registered (it never throws),
        /// and returns the 401 with <see cref="RefreshTokenReuseCode"/>, which the console keeps to
        /// say on the sign-in page why the session ended.
        /// </summary>
        private async Task<IActionResult> RefusedForReuseAsync(Guid userId, string? username, string? sourceIp, string message)
        {
            await _audit.LogAsync(AuditActionType.RefreshTokenReuse, userId, username,
                sourceIp: sourceIp, success: false, errorMessage: message);
            if (HttpContext.RequestServices.GetService<ISecurityAlertService>() is { } alerts)
                await alerts.RaiseAlertAsync("RefreshTokenReuse", AlertSeverity.Warning,
                    $"A rotated refresh token of {username ?? userId.ToString()} was presented again; every session of the account was ended",
                    new { UserId = userId, Username = username, SourceIp = sourceIp });
            return Unauthorized(new { error = "Token family compromised. Please log in again.", code = RefreshTokenReuseCode });
        }

        /// <summary>The code of the 401 a refresh gets when its session was already ended (a sign-out, the idle timer, a credential change).</summary>
        internal const string SessionEndedCode = "SESSION_ENDED";

        /// <summary>The 401 for a refresh token whose session was already ended and that was never exchanged: not reuse, nothing more ends.</summary>
        private UnauthorizedObjectResult SessionEndedRefusal()
            => Unauthorized(new { error = "Session ended. Please sign in again.", code = SessionEndedCode });

        /// <summary>
        /// The audit reason of a password sign-in that opened a session confined to factor setup
        /// because the account's only second factor is a client certificate a CA above it has
        /// stopped (<see cref="ModularCA.Core.Helpers.MtlsCredentialStatus.HoldsIssuerStoppedAsync"/>).
        /// </summary>
        internal const string FactorSetupAfterStoppedCertificate = "factor_setup_after_stopped_certificate";

        /// <summary>
        /// Whether a session whose refresh token records no factors (issued by a build before they
        /// were recorded) may have been confined to factor setup: it began before the earliest of
        /// the factors the account now has that count for it (an authenticator app or a security
        /// key, and for an account outside the system groups a usable client certificate), or its
        /// start is unknown. Removing a factor ends every session of the account, so a session still
        /// live had, when it began, no factor that is not among these; one that began before all of
        /// them began without any, and was confined. The access token is not sent with a refresh,
        /// and nothing on the refresh token row records confinement, so this is the evidence there is.
        /// </summary>
        /// <param name="userId">The account.</param>
        /// <param name="systemMember">Whether it is in a system group, so only an authenticator app or security key counts.</param>
        /// <param name="webAuthnCounts">Whether security keys count (WebAuthn is on).</param>
        /// <param name="sessionStartedAt">The session's sign-in time, its family's creation.</param>
        private async Task<bool> LegacySessionMayHaveBeenConfinedAsync(Guid userId, bool systemMember, bool webAuthnCounts, DateTime? sessionStartedAt)
        {
            if (sessionStartedAt is not DateTime started)
                return true;
            var earliest = new List<DateTime?>
            {
                await _db.TotpSecrets.Where(t => t.UserId == userId && t.IsVerified).Select(t => (DateTime?)t.RegisteredAt).MinAsync(),
            };
            if (webAuthnCounts)
                earliest.Add(await _db.Fido2Credentials.Where(c => c.UserId == userId).Select(c => (DateTime?)c.RegisteredAt).MinAsync());
            if (!systemMember)
                earliest.Add(await _db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow))
                    .Where(c => c.UserId == userId).Select(c => (DateTime?)c.IssuedAt).MinAsync());
            var firstFactorAt = earliest.Where(t => t.HasValue).Select(t => t!.Value).DefaultIfEmpty(DateTime.MaxValue).Min();
            return started < firstFactorAt;
        }

        /// <summary>
        /// The audit reason of a refresh refused because its session was confined to factor setup
        /// and the account now has the factor it lacked: the session ends rather than widening.
        /// </summary>
        internal const string FactorSetupSessionNotWidened = "factor_setup_session_not_widened";

        /// <summary>
        /// Exchanges a refresh token for a new access token and a new refresh token.
        /// </summary>
        /// <remarks>
        /// <para>
        /// No access token is needed. Send <c>refreshToken</c> from the sign-in or the last refresh
        /// and, for a client acting for a person, <c>idleMs</c>: the milliseconds since that
        /// person's last input, on the client's own clock. When the session was bound to a key at
        /// sign-in (any sign-in that carried a <c>DPoP</c> proof), the request must carry a
        /// <c>DPoP</c> proof from that key, or it is refused with 401 <c>REFRESH_POP_INVALID</c>
        /// (unless the instance is configured only to record the mismatch).
        /// A refusal for the proof changes nothing: the presented token stays usable, so a client
        /// may try once more with a fresh proof.
        /// The answer is <c>token</c> (an access token that lasts 7 minutes), <c>expiresAt</c>,
        /// the new <c>refreshToken</c>, <c>idleTimeoutMinutes</c>, <c>dpopBound</c> (true when the
        /// new refresh token is bound to a key, so the next refresh must prove it too) and, when
        /// the account must set up a second factor first, <c>mfaSetupRequired</c>. The presented
        /// refresh token is spent; the session keeps its badge.
        /// </para>
        /// <para>
        /// A session lasts at most the security policy's maximum session lifetime, counted from
        /// the sign-in (12 hours unless changed): past it, 401 "Session lifetime exceeded" and the
        /// user signs in again. No token returned here outlives that limit.
        /// </para>
        /// <para>
        /// A refresh is not activity. The session's last activity moves only to now less
        /// <c>idleMs</c>, never back and never ahead; an absent or negative value changes nothing.
        /// When the last activity is older than the security policy's idle timeout (30 minutes
        /// unless changed, 0 for none), or the server has not seen the session in use for that
        /// long plus 7 minutes, the refresh is refused with 401 <c>SESSION_IDLE</c>, carrying the
        /// timeout as <c>idleMinutes</c>, and the token is revoked. A client that sends no
        /// <c>idleMs</c> is signed out an idle timeout after sign-in however often it refreshes.
        /// Access tokens last 7 minutes whatever the client: refresh by <c>expiresAt</c>.
        /// </para>
        /// <para>
        /// A refresh token that was already exchanged and is presented again is taken as a copied
        /// token: every session of the account ends at once, the refresh is refused with 401
        /// <c>REFRESH_TOKEN_REUSE</c>, and it is audited and raised as a security alert. One
        /// exception covers a lost answer: the same token presented again within 30 seconds, with
        /// a proof from the key the session is bound to, while its successor is unused, gets the
        /// same answer again. A token that was never exchanged and whose session has already ended
        /// (a sign-out, the idle timer, a credential change) gets 401 <c>SESSION_ENDED</c> and ends
        /// nothing more. So does a token of a session that began before every session of the
        /// account was last ended, even one issued by a refresh that raced that end, or by a sign-in
        /// that read the account before such an end committed: its session is revoked and the
        /// refusal audited. A rename or a group change does not end a session. A recorded end more than two minutes ahead of the
        /// server's clock (a clock that ran fast) is not applied. Outside the system groups, when
        /// an account's only second factor is a client certificate stopped by a CA above it
        /// (revoked, on hold, disabled, deleted, in a disabled space, or beneath one), a session
        /// that certificate opened has every session of the account ended and gets 401
        /// <c>SESSION_ENDED</c> rather than turning into factor setup; a session a password sign-in
        /// opened confined to setting up another factor refreshes, still confined. A session whose
        /// own factors never met the account's second-factor rule is never widened: once the account
        /// has the factor it lacked (enrolled, or its CA enabled again), the refresh gets 401
        /// <c>SESSION_ENDED</c>, that session is revoked and the refusal audited, and a sign-in with
        /// the factor is needed. A session from a build that did not record its factors gets the
        /// same answer when it began before every factor the account now has.
        /// </para>
        /// <para>
        /// Also 401 for an unknown or expired token, and 401 <c>REFRESH_FINGERPRINT_MISMATCH</c>
        /// when the client's <c>User-Agent</c> differs from the one at sign-in (unless the
        /// instance is configured to allow that; the token is revoked). 403 when the account is
        /// disabled or locked (the token is revoked). Limited to 300 requests in 5 minutes per
        /// address (429).
        /// </para>
        /// </remarks>
        [AllowAnonymous]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("refresh")]
        [ProducesResponseType(typeof(LoginResponse), 200)]
        public async Task<IActionResult> Refresh([FromBody] SessionRefreshRequest request)
        {
            if (string.IsNullOrWhiteSpace(request.RefreshToken))
                return Unauthorized(new { error = "Invalid or expired refresh token" });

            // Refresh tokens are stored SHA-256 hashed — hash before lookup.
            var hashedIncoming = JwtTokenService.HashRefreshToken(request.RefreshToken);

            // Look up regardless of revoked status so genuine reuse (a replayed, already-rotated
            // token) can be told apart from an unknown token, just below.
            var stored = await _db.RefreshTokens
                .Include(x => x.User)
                .FirstOrDefaultAsync(x => x.Token == hashedIncoming);

            if (stored == null || stored.ExpiresAt < DateTime.UtcNow)
                return Unauthorized(new { error = "Invalid or expired refresh token" });

            // Validated once: the proof's jti is single-use.
            var dpopSvc = HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Services.IDpopProofService>();
            var proof = await dpopSvc.ValidateAsync(HttpContext, HttpContext.RequestAborted);
            var proofJkt = proof.Jkt;

            // A revoked token being replayed is theft: the whole family is revoked.
            if (stored.IsRevoked)
            {
                if (await SecondChanceAsync(stored.Id, request.RefreshToken, proofJkt) is { } again)
                    return Ok(again);
                if (stored.FamilyId.HasValue)
                {
                    var familyTokens = await _db.RefreshTokens
                        .Where(t => t.FamilyId == stored.FamilyId && !t.IsRevoked)
                        .ToListAsync();
                    foreach (var t in familyTokens)
                    {
                        t.IsRevoked = true;
                        t.RevokedAt = DateTime.UtcNow;
                    }
                    await _db.SaveChangesAsync();
                    // ReplacedByToken is set only by rotation: this token was exchanged for a
                    // successor and is being presented again.
                    if (stored.ReplacedByToken != null)
                    {
                        await EndSessionsAfterReuseAsync(stored.UserId);
                        return await RefusedForReuseAsync(stored.UserId, stored.User?.Username,
                            HttpContext.Connection.RemoteIpAddress?.ToString(),
                            $"Refresh token reuse detected in family {stored.FamilyId} — every session of the account ended");
                    }
                    // Never rotated and nothing of its family left live: the session was ended
                    // (a sign-out, the idle timer, a credential change) and this is a late renewal.
                    if (familyTokens.Count == 0)
                    {
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, stored.UserId, stored.User?.Username,
                            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
                            errorMessage: $"Refresh refused: the session (family {stored.FamilyId}) had already ended");
                        return SessionEndedRefusal();
                    }
                    await _audit.LogAsync(AuditActionType.UserLoginFailed, stored.UserId, stored.User?.Username,
                        sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
                        errorMessage: $"Refresh token reuse detected in family {stored.FamilyId} — all tokens revoked");
                    return Unauthorized(new { error = "Token family compromised. Please log in again." });
                }
                return Unauthorized(new { error = "Invalid or expired refresh token" });
            }

            // The maximum session lifetime, counted from the sign-in that began the family (a row
            // from before families recorded it counts from its own creation). The setting as it
            // stands now decides, so a shortened maximum ends sessions already past it, and no
            // rotation carries a session beyond this horizon.
            var maxSessionHours = (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours;
            var sessionStartedAt = stored.FamilyCreatedAt ?? stored.CreatedAt;

            // Every session of the account was ended after this one began. A rotation that
            // committed while they were being ended leaves a live successor the revocation could
            // not see; it is refused here and its family revoked.
            if (ModularCA.Auth.Services.RefreshTokenRotation.SessionEndedSinceItBegan(stored, request.RefreshToken, stored.User?.SessionsNotValidBefore))
            {
                await ModularCA.Auth.Services.RefreshTokenRotation.RevokeEndedSessionAsync(_db, stored, DateTime.UtcNow, CancellationToken.None);
                await _audit.LogAsync(AuditActionType.UserLoginFailed, stored.UserId, stored.User?.Username,
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
                    errorMessage: $"Refresh refused: every session of the account was ended after this session (family {stored.FamilyId}) began");
                return SessionEndedRefusal();
            }

            var sessionHorizon = ModularCA.Shared.Utils.SessionLifetime.Horizon(sessionStartedAt, maxSessionHours);
            if (ModularCA.Shared.Utils.SessionLifetime.IsOver(DateTime.UtcNow, sessionStartedAt, maxSessionHours))
            {
                stored.IsRevoked = true;
                stored.RevokedAt = DateTime.UtcNow;
                await _db.SaveChangesAsync();
                return Unauthorized(new { error = "Session lifetime exceeded. Please log in again." });
            }

            var user = stored.User;
            if (user == null)
                return Unauthorized(new { error = "User associated with refresh token not found" });

            var idleMinutes = SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes);
            var lastActivity = SessionIdle.LastActivity(stored.LastActivityAt, request.IdleMs, DateTime.UtcNow);
            var lastSeen = stored.LastActivityAt > stored.CreatedAt ? stored.LastActivityAt : stored.CreatedAt;
            if (SessionIdle.IsOver(DateTime.UtcNow, lastActivity, lastSeen, idleMinutes))
            {
                stored.IsRevoked = true;
                stored.RevokedAt = DateTime.UtcNow;
                await _db.SaveChangesAsync();
                return Unauthorized(new { error = "Session expired due to inactivity", code = "SESSION_IDLE", idleMinutes });
            }

            // Enforce account status on refresh — locked/disabled users can't refresh
            if (!user.IsActive || user.IsServiceIdentity || user.IsLocked || (user.LockoutEndUtc.HasValue && user.LockoutEndUtc > DateTime.UtcNow))
            {
                stored.IsRevoked = true;
                stored.RevokedAt = DateTime.UtcNow;
                await _db.SaveChangesAsync();
                return StatusCode(403, new { error = "Account is locked or disabled" });
            }

            var groups = await _db.CaGroupMembers
                .Where(gm => gm.UserId == user.Id)
                .Include(gm => gm.Group)
                    .ThenInclude(g => g.Grants)
                .Select(gm => gm.Group)
                .ToListAsync();
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

            // Refresh token binding checks
            var currentIp = HttpContext.Connection.RemoteIpAddress;
            var currentIpStr = ModularCA.Shared.Utils.ClientAddress.Text(currentIp);

            // Compared as addresses: the stored address may be the IPv4-mapped form of this one.
            if (_config.Security.BindRefreshTokenToIp && stored.CreatedByIp != null
                && !ModularCA.Shared.Utils.ClientAddress.Same(stored.CreatedByIp, currentIp))
            {
                // IP is an audit signal only — refresh-token theft is defended by DPoP proof-of-
                // possession (CnfJkt below) plus rotation/family-reuse detection, NOT by IP pinning,
                // which breaks legitimate dual-stack (IPv4/IPv6) and roaming clients. Never revoke here.
                await _audit.LogAsync(AuditActionType.SessionRefreshNotice, stored.UserId, user.Username,
                    sourceIp: currentIpStr, success: true,
                    errorMessage: $"Refresh token IP changed (allowed): expected {ModularCA.Shared.Utils.ClientAddress.Text(stored.CreatedByIp)}, got {currentIpStr}");
            }

            if (_config.Security.BindRefreshTokenToFingerprint && stored.UserAgentHash != null)
            {
                var currentUaHash = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
                if (currentUaHash != stored.UserAgentHash)
                {
                    if (!_config.Security.AllowRefreshTokenMismatch)
                    {
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, stored.UserId, user.Username,
                            sourceIp: currentIpStr, success: false, errorMessage: "Refresh token fingerprint mismatch");
                        stored.IsRevoked = true;
                        stored.RevokedAt = DateTime.UtcNow;
                        await _db.SaveChangesAsync();
                        return Unauthorized(new { error = "Session invalid: client fingerprint changed", code = "REFRESH_FINGERPRINT_MISMATCH" });
                    }
                    await _audit.LogAsync(AuditActionType.SessionRefreshNotice, stored.UserId, user.Username,
                        sourceIp: currentIpStr, success: true, errorMessage: "Refresh token fingerprint mismatch (allowed)");
                }
            }

            // DPoP proof-of-possession enforcement (refresh-only). When this session was bound to a
            // client key at issuance (CnfJkt set), rotation requires a valid proof signed by that
            // non-extractable key — so a stolen refresh token alone cannot be used to keep the session
            // alive. Soft rollout: unbound (legacy/non-PoP) sessions skip the check until they expire.
            if (!string.IsNullOrEmpty(stored.CnfJkt))
            {
                var popOk = proofJkt != null && string.Equals(proofJkt, stored.CnfJkt, StringComparison.Ordinal);
                if (!popOk)
                {
                    // Short prefixes only — thumbprints aren't secret but keep the audit log terse.
                    var got = proofJkt == null ? "none" : proofJkt[..Math.Min(12, proofJkt.Length)];
                    var exp = stored.CnfJkt[..Math.Min(12, stored.CnfJkt.Length)];
                    // What was wrong goes to the audit row and the server log only, never to the client.
                    var kind = proofJkt == null
                        ? (proof.Failure == ModularCA.Auth.Services.DpopProofFailure.Absent ? "missing (header absent)" : $"refused ({proof.Describe()})")
                        : "mismatch (proof from another key)";
                    if (_config.Security.EnforceRefreshTokenPoP)
                    {
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, stored.UserId, user.Username,
                            sourceIp: currentIpStr, success: false,
                            errorMessage: $"Refresh PoP {kind} (enforced): expected {exp}, got {got}");
                        Serilog.Log.Warning("Refresh refused for user {UserId}, session {FamilyId}: proof of possession {Kind}",
                            stored.UserId, stored.FamilyId, kind);
                        return Unauthorized(new { error = "Proof of possession required for this session", code = "REFRESH_POP_INVALID" });
                    }
                    // Observe mode: log and allow; the binding follows the presented key below.
                    await _audit.LogAsync(AuditActionType.SessionRefreshNotice, stored.UserId, user.Username,
                        sourceIp: currentIpStr, success: true,
                        errorMessage: $"Refresh PoP {kind} (observe — allowed): expected {exp}, got {got}");
                }
            }

            var hasTotp = await _db.TotpSecrets.AnyAsync(t => t.UserId == user.Id && t.IsVerified);
            var hasWebAuthn = _config.WebAuthn.Enabled && _fido2 != null
                && await _db.Fido2Credentials.AnyAsync(c => c.UserId == user.Id);
            var hasMtlsCreds = await _db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow)).AnyAsync(c => c.UserId == user.Id);
            var mfaSetupNeeded = SignInFactors.SetupRequired(groups.Any(g => g.IsSystemGroup), hasTotp, hasWebAuthn, hasMtlsCreds);
            var sessionFactors = SignInFactors.FromRefreshToken(request.RefreshToken);
            // Outside the system groups, a session the certificate opened (or one that records no
            // factors) ends once a CA above the certificate stops it, the account's only factor; it
            // never turns into factor setup. A session the password opened confined to factor setup
            // carries on confined.
            if (mfaSetupNeeded && !hasTotp && !hasWebAuthn && !groups.Any(g => g.IsSystemGroup)
                && (sessionFactors is null || SignInFactors.Includes(sessionFactors, SignInFactors.Certificate))
                && await ModularCA.Core.Helpers.MtlsCredentialStatus.HoldsIssuerStoppedAsync(_db, user.Id, DateTime.UtcNow))
            {
                await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(_db, [user.Id], DateTime.UtcNow);
                await _db.SaveChangesAsync();
                await ModularCA.Core.Helpers.UserSessionTermination.InvalidateStampCacheAsync(_cache, [user.Id]);
                await _audit.LogAsync(AuditActionType.UserSessionsEnded, null, null,
                    targetEntityType: "User", targetEntityId: user.Id.ToString(), sourceIp: currentIpStr,
                    details: new { reason = "mtls_factor_unusable", username = user.Username });
                return SessionEndedRefusal();
            }

            // Confinement belongs to the session: one whose own factors never met the account's
            // second-factor rule is never widened by a refresh. Once the account has the factor it
            // lacked (one enrolled, or its CA restored), the session ends and a sign-in with that
            // factor is needed. A session from a build that recorded no factors is judged by when it
            // began (LegacySessionMayHaveBeenConfinedAsync).
            var systemMember = groups.Any(g => g.IsSystemGroup);
            var neverMetTheRule = sessionFactors is not null
                ? SignInFactors.SetupRequired(systemMember,
                    SignInFactors.Includes(sessionFactors, SignInFactors.Totp), SignInFactors.Includes(sessionFactors, SignInFactors.WebAuthn),
                    SignInFactors.Includes(sessionFactors, SignInFactors.Certificate))
                : !mfaSetupNeeded && await LegacySessionMayHaveBeenConfinedAsync(user.Id, systemMember, hasWebAuthn, stored.FamilyCreatedAt);
            if (!mfaSetupNeeded && neverMetTheRule)
            {
                await ModularCA.Auth.Services.RefreshTokenRotation.RevokeEndedSessionAsync(_db, stored, DateTime.UtcNow, CancellationToken.None);
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: currentIpStr, success: false,
                    details: new { reason = FactorSetupSessionNotWidened, factorsRecorded = sessionFactors is not null },
                    errorMessage: "Refresh refused: a session confined to factor setup is never widened; sign in again with the new factor");
                return SessionEndedRefusal();
            }

            // Keep the session's access badge across rotation; a deleted badge was already
            // cleared from the row, so the session comes back badgeless.
            ModularCA.Auth.Interfaces.AccessBadgeClaim? carriedBadge = null;
            if (stored.AccessBadgeId is Guid carriedBadgeId)
            {
                var carried = await _db.AccessBadges.AsNoTracking().FirstOrDefaultAsync(b => b.Id == carriedBadgeId && b.UserId == user.Id);
                carriedBadge = carried == null ? null : new ModularCA.Auth.Interfaces.AccessBadgeClaim(carried.Id, carried.Name);
            }
            // Neither token outlives the session: the access token stops at the horizon too.
            var newAccessToken = _jwt.GenerateToken(user, groups, sourceIp, mfaSetupRequired: mfaSetupNeeded, badge: carriedBadge, notAfter: sessionHorizon, factors: sessionFactors);
            var currentUaHashForNew = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
            // Bind the rotated token to the key the client just proved possession of (or keep the
            // existing binding when this refresh carried no proof). This also upgrades legacy unbound
            // sessions, and — in observe mode — lets the binding settle on the client's actual key.
            // The successor carries the ORIGINAL sign-in time, so the maximum session lifetime is
            // measured from the first login, not from each rotation, and it expires no later than
            // the session's horizon.
            // The successor carries the session's end tag (or, for a session from before tags were
            // carried, the one read now), so a later end of every session refuses it too.
            var newRefreshToken = _jwt.GenerateRefreshToken(stored.UserId, sourceIp, maxSessionHours, currentUaHashForNew, proofJkt ?? stored.CnfJkt, sessionStartedAt, sessionFactors,
                ModularCA.Auth.Utils.SessionEndTag.In(request.RefreshToken) ?? ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore));
            newRefreshToken.FamilyId = stored.FamilyId;
            newRefreshToken.AccessBadgeId = carriedBadge?.Id;
            newRefreshToken.LastActivityAt = lastActivity;

            // The returned plaintext goes to the client; the entity's Token column stores
            // the SHA-256 hash of the same plaintext.
            var newRefreshPlaintext = newRefreshToken.PlaintextTokenForClient ?? newRefreshToken.Token;

            // Not the request's token: a client that hangs up must not skip the rotation or the reuse path.
            if (!await ModularCA.Auth.Services.RefreshTokenRotation.RotateAsync(
                    _db, stored.Id, newRefreshToken, DateTime.UtcNow, CancellationToken.None))
            {
                // Lost to a revocation that was not a rotation (a logout, an idle sign-out): a revoked session, not reuse.
                var lostTo = await _db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(t => t.Id == stored.Id);
                if (lostTo == null)
                    return Unauthorized(new { error = "Invalid or expired refresh token" });
                if (lostTo.ReplacedByToken == null)
                    return SessionEndedRefusal();
                if (await SecondChanceAsync(stored.Id, request.RefreshToken, proofJkt) is { } again)
                    return Ok(again);
                await ModularCA.Auth.Services.RefreshTokenRotation.RevokeFamilyAsync(_db, stored.FamilyId, DateTime.UtcNow, CancellationToken.None);
                await EndSessionsAfterReuseAsync(stored.UserId);
                return await RefusedForReuseAsync(stored.UserId, user.Username, currentIpStr,
                    $"Refresh token reuse detected in family {stored.FamilyId} (concurrent rotation) — every session of the account ended");
            }

            var response = new LoginResponse
            {
                Token = newAccessToken.Token,
                ExpiresAt = newAccessToken.ExpiresAt,
                RefreshToken = newRefreshPlaintext,
                MfaSetupRequired = mfaSetupNeeded ? true : null,
                IdleTimeoutMinutes = idleMinutes,
                DpopBound = LoginResponse.BoundTo(newRefreshToken.CnfJkt)
            };
            // Kept even when the client has gone: a lost answer is what the second chance is for.
            // Only for a rotation proved with the presented token's own key (observe mode lets others rotate).
            if (RefreshGrace.MayRemember(stored.CnfJkt, proofJkt) && HttpContext.RequestServices.GetService<RefreshGrace>() is { } grace)
            {
                try
                {
                    await grace.RememberAsync(request.RefreshToken, newRefreshToken.Token, response, CancellationToken.None);
                }
                catch (Exception ex)
                {
                    Serilog.Log.Warning("The answer to a refresh could not be kept for its second chance ({Error})", ex.GetType().Name);
                }
            }
            return Ok(response);
        }

        /// <summary>
        /// The second chance on refresh (<see cref="RefreshGrace"/>): the answer the rotation of the
        /// presented token gave, when every condition holds, or null when any does not or the
        /// store is not registered. Reads only. Conditions (a) and (b) are checked first, so a
        /// request that cannot qualify does not wait; then the cached answer (d) is awaited for up
        /// to <see cref="RefreshGrace.WaitForWinner"/>, any failure to read it counting as no
        /// answer (logged at Warning, so the reuse path runs); then (a), (b) and the successor (c),
        /// live and bound to the proof's key, are checked again at that moment. A granted second
        /// chance writes one Information line to the server log (user, session family, seconds
        /// since the rotation) and counts it in <see cref="MetricsService.AuthRefreshSecondChancesTotal"/>.
        /// </summary>
        /// <param name="presentedId">The presented token's row.</param>
        /// <param name="presentedPlaintext">The presented refresh token, which opens the cached answer.</param>
        /// <param name="proofJkt">The thumbprint of the request's validated DPoP proof, or null.</param>
        private async Task<LoginResponse?> SecondChanceAsync(Guid presentedId, string presentedPlaintext, string? proofJkt)
        {
            var grace = HttpContext.RequestServices.GetService<RefreshGrace>();
            if (grace == null) return null;

            var presented = await _db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(t => t.Id == presentedId);
            if (presented?.ReplacedByToken is not { } successorHash || !RefreshGrace.Applies(presented, proofJkt, DateTime.UtcNow))
                return null;

            LoginResponse? answer;
            try
            {
                // Not the request's token: a client that hangs up must not skip the reuse path that follows a refusal.
                answer = await grace.AwaitAsync(presentedPlaintext, successorHash, RefreshGrace.WaitForWinner, CancellationToken.None);
            }
            catch (Exception ex)
            {
                Serilog.Log.Warning("The answer kept for a refresh second chance could not be read ({Error}); the refresh is treated as reuse", ex.GetType().Name);
                return null;
            }
            if (answer == null) return null;

            var successor = await _db.RefreshTokens.AsNoTracking().FirstOrDefaultAsync(t => t.Token == successorHash);
            var now = DateTime.UtcNow;
            if (!RefreshGrace.Applies(presented, proofJkt, now) || !RefreshGrace.SuccessorUnused(successor, now)
                || !RefreshGrace.SuccessorBoundTo(successor, proofJkt))
                return null;

            Serilog.Log.Information("Refresh second chance granted: user {UserId}, session {FamilyId}, {Seconds:F1} s after the rotation",
                presented.UserId, presented.FamilyId, (now - presented.RevokedAt!.Value).TotalSeconds);
            MetricsService.AuthRefreshSecondChancesTotal.Inc();
            return answer;
        }

        /// <summary>
        /// Replaces a password that must be changed before its owner can sign in.
        /// </summary>
        /// <remarks>
        /// <para>
        /// For an account that sign-in refuses with <c>requirePasswordChange</c> (a temporary
        /// password an administrator set) or <c>passwordExpired</c>. No access token is needed;
        /// send <c>username</c>, <c>oldPassword</c>, <c>newPassword</c> and
        /// <c>confirmNewPassword</c>, with the <c>X-CSRF-Token</c> header as for sign-in. This is
        /// not the everyday password change, which a signed-in user makes from their account with
        /// step-up. On success every session of the account ends and the user signs in again with
        /// the new password.
        /// </para>
        /// <para>
        /// 400 when a field is missing, the two new passwords differ, the new one equals the old
        /// one, or the password policy turns it down (its objections in <c>details</c>); 401
        /// "Invalid username or password" for an unknown user, a wrong old password or a Directory
        /// account, which has no local password (no failed attempt is counted for it); 403 when
        /// the account is disabled or locked, or its password does not need changing. A wrong old
        /// password counts as a failed sign-in and can lock the account, as at sign-in. When the
        /// replaced password is the one an installation set up without the setup wizard left in
        /// <c>config/initial-admin-password</c>, that file is deleted. Limited to 5 requests in 5
        /// minutes per address.
        /// </para>
        /// </remarks>
        [AllowAnonymous]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("change-password")]
        [ProducesResponseType(typeof(AuthMessage), 200)]
        public async Task<IActionResult> ChangePassword([FromBody] PreJwtChangePasswordRequest request)
        {
            // Same wall-clock budget as the login path.
            var sw = Stopwatch.StartNew();
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

            // Shape-validate username + field-presence in one pass.
            request.Username = UserFieldValidators.NormalizeIdentity(request.Username) ?? request.Username;
            var changePwdValidation = await _changePasswordValidator.ValidateAsync(request);
            if (!changePwdValidation.IsValid)
            {
                PasswordUtil.DummyVerify(request.OldPassword ?? string.Empty);
                await DelayToBudgetAsync(sw);
                return BadRequest(new { error = string.Join("; ", changePwdValidation.Errors.Select(e => e.ErrorMessage)) });
            }

            if (request.NewPassword != request.ConfirmNewPassword)
                return BadRequest(new { error = "New password and confirmation do not match" });

            if (request.NewPassword == request.OldPassword)
                return BadRequest(new { error = "New password must be different from the old password" });

            var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == request.Username);
            if (user == null)
            {
                // Dummy verify so timing is constant, plus generic 401.
                PasswordUtil.DummyVerify(request.OldPassword ?? string.Empty);
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            // A Directory account's password lives in the directory: its local hash is not its
            // password and a new one would never be used. Login never sends such an account here
            // (it skips the local-password gates when the directory answered), so only a caller
            // probing with a stale local password arrives. The local hash is not consulted, no
            // failed attempt is counted, and the answer is the generic one.
            if (user.PasswordSource == PasswordSource.Directory)
            {
                PasswordUtil.DummyVerify(request.OldPassword ?? string.Empty);
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "directory_account", source = "pre_jwt_change_password" },
                    errorMessage: "LoginFailed");
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            await ModularCA.Core.Helpers.AccountLockout.ClearElapsedAsync(_db, user, DateTime.UtcNow);

            // Defer account-state gates until AFTER password verification.
            bool isDisabled = !user.IsActive || user.IsServiceIdentity;
            bool isHardLocked = user.IsLocked;
            bool isTempLocked = user.LockoutEndUtc.HasValue && user.LockoutEndUtc > DateTime.UtcNow;

            // Verify old password
            if (!PasswordUtil.VerifyPassword(request.OldPassword, user.PasswordHash))
            {
                // Atomic increment via provider-agnostic ExecuteUpdateAsync
                // (replaces a PG-style double-quoted raw SQL that silently failed on MySQL).
                await _db.Users
                    .Where(u => u.Id == user.Id)
                    .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginAttempts, u => u.FailedLoginAttempts + 1));
                await _db.Entry(user).ReloadAsync();

                var maxAttempts = (await _securityPolicy.GetAsync()).MaxFailedLoginAttempts;
                var lockoutMinutes = (await _securityPolicy.GetAsync()).LockoutMinutes;
                var lockedOut = maxAttempts > 0 && user.FailedLoginAttempts >= maxAttempts;
                // Sets the lock on the entity when the threshold is reached, and says whether this
                // attempt caused it.
                var causedLock = await ModularCA.Core.Helpers.AccountLockout.LockAtThresholdAsync(_db, user, maxAttempts, lockoutMinutes, DateTime.UtcNow);
                if (lockedOut)
                {
                    if (lockoutMinutes > 0)
                    {
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                            sourceIp: sourceIp, success: false,
                            details: new { reason = "temp_lockout", source = "pre_jwt_change_password", attempts = user.FailedLoginAttempts, lockoutMinutes },
                            errorMessage: "LoginFailed");
                    }
                    else
                    {
                        await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                            sourceIp: sourceIp, success: false,
                            details: new { reason = "hard_lockout", source = "pre_jwt_change_password", attempts = user.FailedLoginAttempts },
                            errorMessage: "LoginFailed");
                    }
                }
                else
                {
                    await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                        sourceIp: sourceIp, success: false,
                        details: new { reason = "invalid_password", source = "pre_jwt_change_password" },
                        errorMessage: "LoginFailed");
                }
                _db.Users.Update(user);
                await _db.SaveChangesAsync();
                // The same account-locked notification a lockout at password sign-in sends, once
                // per lockout.
                if (causedLock)
                    await _notifications.NotifyAccountLockedAsync(user.Username,
                        ModularCA.Core.Helpers.AccountLockout.NotificationReason(lockoutMinutes, user.FailedLoginAttempts, "password change before sign-in", sourceIp));
                await DelayToBudgetAsync(sw);
                return Unauthorized(new { error = "Invalid username or password" });
            }

            // Password verified — NOW apply the deferred account-state gates.
            if (isDisabled)
            {
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new { error = "Account is disabled" });
            }
            if (isHardLocked)
            {
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new { error = "Account is locked. Contact an administrator." });
            }
            if (isTempLocked)
            {
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new { error = "Account is temporarily locked. Try again later." });
            }

            // Reset failed attempts on successful password verification
            user.FailedLoginAttempts = 0;
            user.LockoutEndUtc = null;

            // Validate new password against policy and reuse check.
            // This endpoint exists for one situation: the account cannot log in until its
            // password is replaced (an administrator's temporary password, or an expired one).
            // It is not a general password-change path; that one lives behind a session and
            // step-up MFA. Without this gate, a phished password alone rotated the password and
            // locked the real owner out of an MFA-protected account. Evaluated after the old
            // password verified, so it reveals nothing to a caller who has not proved it.
            var passwordExpired = ModularCA.Shared.Utils.PasswordExpiry.StampedDatePassed(user, DateTime.UtcNow)
                && ModularCA.Shared.Utils.PasswordExpiry.IsExpired(user, await _passwordPolicy.GetPolicyAsync(), DateTime.UtcNow);
            if (!user.PasswordChangeOnNextLogon && !passwordExpired)
            {
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "change_not_required", source = "pre_jwt_change_password" },
                    errorMessage: "LoginFailed");
                await DelayToBudgetAsync(sw);
                return StatusCode(403, new
                {
                    error = "This account's password does not need to be changed before signing in. "
                          + "Sign in and change it from your account settings."
                });
            }

            var (isValid, errors) = await _passwordPolicy.ValidateAsync(user.Id, request.NewPassword);
            if (!isValid)
            {
                return BadRequest(new { error = "Password does not meet policy requirements", details = errors });
            }

            // Update password — store with modern parameters.
            var newHash = PasswordUtil.HashPassword(request.NewPassword);
            user.PasswordHash = newHash;
            // SP 800-63B §5.1.1.2: record the rotation in PasswordHistory
            // (and prune oldest rows beyond HistoryCount) so subsequent changes can
            // reject reuse. No-op when HistoryCount <= 0.
            await _passwordPolicy.RecordPasswordHistoryAsync(user.Id, newHash);
            user.PasswordChangeOnNextLogon = false;

            // The expiry follows the policy: MaxAgeDays from now, or none when passwords never expire.
            ModularCA.Shared.Utils.PasswordExpiry.Stamp(user, await _passwordPolicy.GetPolicyAsync(), DateTime.UtcNow);

            _db.Users.Update(user);

            // The account's sessions end with the change: the stamp rotates, so outstanding JWTs
            // (if any) stop at once, and every refresh token is revoked, because refresh checks
            // account state, not credentials, and a token stolen before the change would otherwise
            // re-mint a session carrying the new stamp. One transaction with the new password.
            await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsSetBasedAsync(_db, user, DateTime.UtcNow);

            // Blow the per-user stamp cache so admin or user-forced
            // changes take effect on the next request, not 30 s later.
            // _cache is guaranteed non-null — registered unconditionally in StartModularCA.cs.
            await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, user.Id);

            await _audit.LogAsync(AuditActionType.UserPasswordChanged, user.Id, user.Username,
                sourceIp: sourceIp, details: new { reason = "Forced password change on login" });

            // The headless bootstrap left the first administrator's generated password in an
            // owner-only file. Once that password is replaced the file is only a stale secret, so
            // it goes; a file holding some other password is left alone.
            DeleteInitialPasswordFile(user.Username,
                held => System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(
                    System.Text.Encoding.UTF8.GetBytes(held), System.Text.Encoding.UTF8.GetBytes(request.OldPassword)));

            return Ok(new { message = "Password changed successfully. Please log in again." });
        }

        /// <summary>
        /// The one answer <see cref="Claim"/> gives for every refused claim, so a caller cannot tell a
        /// wrong token from an expired, used or unusable one, or learn whether any claim exists.
        /// </summary>
        internal const string ClaimRefusedMessage = "The claim token is not valid. It may be mistyped, expired or already used.";

        /// <summary>
        /// The config directory, where the headless bootstrap leaves <c>initial-admin-password</c>.
        /// The application directory's <c>config</c>; tests point it elsewhere.
        /// </summary>
        internal string ConfigDirectory { get; set; } = Path.Combine(AppContext.BaseDirectory, "config");

        /// <summary>
        /// Sets an account's password with a one-time claim token, without a session or an old password.
        /// </summary>
        /// <remarks>
        /// <para>
        /// How the first administrator of an installation set up without the browser wizard gets
        /// in, and how an account given a claim token on the host with
        /// <c>--issue-claim-token</c> does. Send <c>token</c>, <c>newPassword</c> and
        /// <c>confirmNewPassword</c>. On success the token is spent, every session of the account
        /// ends, any lockout and any forced password change are cleared, and the answer carries
        /// the <c>username</c> to sign in with.
        /// </para>
        /// <para>
        /// The new password is checked against the password policy before the token, so a weak
        /// one gets the policy's objections (400, in <c>details</c>) whatever the token. Every
        /// refusal of the token itself (unknown, expired, already used, or for an account that is
        /// disabled, a service identity or a Directory account) gets the same 400 "The claim token
        /// is not valid" after the same delay, and is audited. Also 400 when the token or password
        /// is missing or too long, or the two passwords differ. When the replaced password is the
        /// one the setup left in <c>config/initial-admin-password</c>, that file is deleted.
        /// Limited to 10 requests in 15 minutes per address.
        /// </para>
        /// </remarks>
        /// <param name="request">The token, the new password and its confirmation.</param>
        [AllowAnonymous]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("claim")]
        [ProducesResponseType(typeof(AuthClaimResult), 200)]
        public async Task<IActionResult> Claim([FromBody] ClaimAccountRequest request)
        {
            var sw = Stopwatch.StartNew();
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

            if (request == null || string.IsNullOrWhiteSpace(request.Token) || request.Token.Length > 256
                || string.IsNullOrEmpty(request.NewPassword) || request.NewPassword.Length > 1024)
            {
                await DelayToBudgetAsync(sw);
                return BadRequest(new { error = "A claim token and a new password are required." });
            }
            if (request.NewPassword != request.ConfirmNewPassword)
                return BadRequest(new { error = "New password and confirmation do not match" });

            var result = await AccountClaims.RedeemAsync(_db, request.Token, request.NewPassword, DateTime.UtcNow, HttpContext.RequestAborted);
            switch (result.Outcome)
            {
                case ClaimOutcome.WeakPassword:
                    return BadRequest(new { error = "Password does not meet policy requirements", details = result.PolicyErrors });

                case ClaimOutcome.Refused:
                    await _audit.LogAsync(AuditActionType.UserLoginFailed, result.User?.Id, result.User?.Username,
                        targetEntityType: result.Claim == null ? null : "User",
                        targetEntityId: result.Claim?.UserId.ToString(),
                        sourceIp: sourceIp, success: false,
                        details: new { reason = result.Reason, source = "claim" },
                        errorMessage: "ClaimRefused");
                    await DelayToBudgetAsync(sw);
                    return BadRequest(new { error = ClaimRefusedMessage });
            }

            var user = result.User!;
            await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, user.Id);
            await _audit.LogAsync(AuditActionType.UserAccountClaimed, user.Id, user.Username,
                targetEntityType: "User", targetEntityId: user.Id.ToString(), sourceIp: sourceIp,
                details: new { issuedBy = result.Claim?.IssuedBy, claimCreatedAt = result.Claim?.CreatedAt });

            if (!string.IsNullOrEmpty(result.ReplacedPasswordHash))
                DeleteInitialPasswordFile(user.Username, held => PasswordUtil.VerifyPassword(held, result.ReplacedPasswordHash));

            return Ok(new { message = "Account claimed. Sign in with the new password.", username = user.Username });
        }

        /// <summary>
        /// Deletes the bootstrap's <c>initial-admin-password</c> file from <see cref="ConfigDirectory"/>
        /// when <paramref name="holdsReplacedPassword"/> says it holds the password just replaced.
        /// Best-effort: a failure is logged as a warning and the password change stands.
        /// </summary>
        /// <param name="username">The account whose password changed, for the log.</param>
        /// <param name="holdsReplacedPassword">Given the file's password, whether it is the one replaced.</param>
        private void DeleteInitialPasswordFile(string username, Func<string, bool> holdsReplacedPassword)
        {
            if (InitialAdminPasswordFile.TryDeleteIfHolds(ConfigDirectory, holdsReplacedPassword, out var error))
                Serilog.Log.Information("Deleted {File}: the password it held for {Username} has been replaced",
                    InitialAdminPasswordFile.PathIn(ConfigDirectory), username);
            else if (error != null)
                Serilog.Log.Warning("Could not delete {File} after {Username} replaced the password it holds ({Error}). Delete it by hand",
                    InitialAdminPasswordFile.PathIn(ConfigDirectory), username, error);
        }

        /// <summary>
        /// Signs the caller out of every session of the account, on this device and every other.
        /// </summary>
        /// <remarks>
        /// There is no per-device sign-out: every refresh token of the account is revoked, the
        /// access token presented stops at once, and access tokens held elsewhere are refused on
        /// their next request. The browser's documentation cookie is cleared too; one on another
        /// device runs out within an access token's lifetime. Audited with the number of refresh
        /// tokens revoked. For the console's idle sign-out of one browser, see <c>session/end</c>.
        /// </remarks>
        [Authorize]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("logout")]
        [ProducesResponseType(typeof(AuthMessage), 200)]
        public async Task<IActionResult> Logout()
        {
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
            var userIdClaim = User.FindFirst(ClaimTypes.NameIdentifier)?.Value
                              ?? User.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

            if (string.IsNullOrEmpty(userIdClaim) || !Guid.TryParse(userIdClaim, out var userId))
                return Unauthorized(new { error = "Invalid token" });

            // Revoke the JWT by caching its jti until its expiry plus the bearer clock skew
            var jti = User.FindFirst(JwtRegisteredClaimNames.Jti)?.Value
                      ?? User.FindFirst("jti")?.Value;

            // _cache is guaranteed non-null — registered unconditionally in StartModularCA.cs.
            if (!string.IsNullOrEmpty(jti))
            {
                var expClaim = User.FindFirst(JwtRegisteredClaimNames.Exp)?.Value
                               ?? User.FindFirst("exp")?.Value;

                TimeSpan ttl;
                if (expClaim != null && long.TryParse(expClaim, out var expUnix))
                {
                    ttl = ModularCA.Shared.Utils.SessionLifetime.RevocationLifetime(DateTimeOffset.FromUnixTimeSeconds(expUnix), DateTimeOffset.UtcNow)
                        ?? TimeSpan.FromSeconds(1);
                }
                else
                {
                    ttl = TimeSpan.FromMinutes(ModularCA.Shared.Utils.SessionLifetime.AccessTokenMinutes)
                        + ModularCA.Shared.Utils.SessionLifetime.AccessTokenClockSkew;
                }

                await _cache.SetStringAsync($"revoked-jwt:{jti}", "1", new DistributedCacheEntryOptions
                {
                    AbsoluteExpirationRelativeToNow = ttl
                });
            }

            // There is no per-device sign-out, so logging out ends every session of the account:
            // every refresh token is revoked and the stamp rotates, which stops the access tokens
            // other devices still hold instead of leaving them to run out.
            var ended = await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(_db, [userId], DateTime.UtcNow);
            await _db.SaveChangesAsync();
            await ModularCA.Core.Helpers.UserSessionTermination.InvalidateStampCacheAsync(_cache, [userId]);

            var username = User.FindFirst("username")?.Value ?? userIdClaim;
            await _audit.LogAsync(AuditActionType.UserLogout, userId, username, sourceIp: sourceIp,
                details: new { allSessions = true, refreshTokensRevoked = ended.Sum(e => e.RefreshTokensRevoked) });
            MetricsService.AuthTokenRevocationsTotal.Inc();

            // The documentation ticket goes with the session it was issued under.
            Response.Cookies.Delete(ModularCA.Auth.Docs.DocsTicketProtector.CookieName,
                ModularCA.Auth.Docs.DocsTicketProtector.CookieOptions());

            return Ok(new { message = "Logged out successfully" });
        }

        /// <summary>
        /// Ends one session, the one the refresh token in the body belongs to, for a sign-out of one browser.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The console calls this when its idle timer runs out and when the user signs out from the
        /// idle warning. No access token is needed, since it may already have expired. The refresh
        /// token is enough on its own: the session ends with or without a <c>DPoP</c> proof, also
        /// when it is bound to a key, so a browser that cannot make a proof can still sign out.
        /// Ending a session gives nothing to the caller; someone holding only a copied refresh
        /// token can end that session this way, which also stops the copied token. Every refresh
        /// token of the session is revoked, including one a renewal running at the same moment
        /// mints; the account's other sessions go on. A refresh token that was already exchanged
        /// at a renewal still ends the rest of its session. When an access token of the same
        /// account is sent, it stops at once too, and the browser's documentation cookie is
        /// cleared. An access token of the session that is not sent stays valid until it expires,
        /// at most 7 minutes later.
        /// </para>
        /// <para>
        /// Send <c>reason</c> as <c>user</c> (the user signed out) or <c>idle</c> (the idle timer
        /// ran out); it is recorded as the client gave it. The answer is 204 whether or not anything
        /// ended: an unknown or expired token, or one revoked by an earlier sign-out, changes
        /// nothing. A session that ends is audited as <c>UserLogout</c> with how it ended: the
        /// reason, whether the presented refresh token was live or already exchanged, whether the
        /// request carried a proof and whether it came from the session's key, whether the access
        /// token sent with the request was stopped, and how many refresh tokens were revoked. A
        /// session bound to a key that ends without a valid proof from that key is also written to
        /// the server log as a warning and raised as the Warning security alert
        /// <c>SessionEndedWithoutProof</c>. Limited to 120 requests in 5 minutes per address.
        /// To sign out everywhere, use <c>logout</c>.
        /// </para>
        /// </remarks>
        [AllowAnonymous]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("session/end")]
        [ProducesResponseType(204)]
        public async Task<IActionResult> EndSession([FromBody] SessionEndRequest? request)
        {
            if (string.IsNullOrWhiteSpace(request?.RefreshToken))
                return NoContent();

            var now = DateTime.UtcNow;
            var hashed = JwtTokenService.HashRefreshToken(request.RefreshToken);
            var row = await _db.RefreshTokens.AsNoTracking().Include(t => t.User)
                .FirstOrDefaultAsync(t => t.Token == hashed);
            if (row == null || row.ExpiresAt < now)
                return NoContent();
            // A rotated token (ReplacedByToken is set only by rotation) still names its session:
            // the live rest of its family ends. Any other revoked token has nothing left to end.
            if (row.IsRevoked && (row.ReplacedByToken == null || row.FamilyId == null))
                return NoContent();
            var presentedToken = row.IsRevoked ? "rotated" : "live";

            // The proof decides nothing here; it is validated (its jti claimed) only so the audit row can say what came.
            var proof = await HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Services.IDpopProofService>()
                .ValidateAsync(HttpContext, HttpContext.RequestAborted);

            var familyId = row.FamilyId;
            // Not the request's token: a client that hangs up must not leave the session half ended.
            var revoked = await ModularCA.Auth.Services.RefreshTokenRotation.EndSessionAsync(
                _db, row.Id, familyId, now, CancellationToken.None);
            if (revoked == 0)
                return NoContent();

            var sessionBound = !string.IsNullOrEmpty(row.CnfJkt);
            var recordedProof = SessionEndProof(row.CnfJkt, proof);
            var endedWithoutProof = sessionBound && recordedProof != "valid";
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

            var presentedAccessTokenRevoked = false;
            // Only the access token sent with this request can be stopped here; others of the
            // session run until they expire.
            if (User.Identity?.IsAuthenticated == true
                && Guid.TryParse(User.FindFirst(ClaimTypes.NameIdentifier)?.Value ?? User.FindFirst(JwtRegisteredClaimNames.Sub)?.Value, out var bearerUserId)
                && bearerUserId == row.UserId
                && (User.FindFirst(JwtRegisteredClaimNames.Jti)?.Value ?? User.FindFirst("jti")?.Value) is { Length: > 0 } jti
                && long.TryParse(User.FindFirst(JwtRegisteredClaimNames.Exp)?.Value ?? User.FindFirst("exp")?.Value, out var expUnix)
                && ModularCA.Shared.Utils.SessionLifetime.RevocationLifetime(DateTimeOffset.FromUnixTimeSeconds(expUnix), DateTimeOffset.UtcNow) is { } ttl)
            {
                await _cache.SetStringAsync($"revoked-jwt:{jti}", "1",
                    new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = ttl });
                presentedAccessTokenRevoked = true;
            }

            await _audit.LogAsync(AuditActionType.UserLogout, row.UserId, row.User?.Username,
                sourceIp: sourceIp,
                details: new
                {
                    allSessions = false,
                    endedBy = "session/end",
                    reason = SessionEndRequest.RecordedReason(request.Reason),
                    presentedToken,
                    sessionBound,
                    proof = recordedProof,
                    boundSessionEndedWithoutItsProof = endedWithoutProof,
                    presentedAccessTokenRevoked,
                    refreshTokensRevoked = revoked,
                    sessionFamily = familyId,
                });
            MetricsService.AuthTokenRevocationsTotal.Inc();

            // Still a successful end; a bound session's own browser normally proves its key, so
            // anything else may be someone holding a copied refresh token.
            if (endedWithoutProof)
            {
                Serilog.Log.Warning("A key-bound session of user {UserId} (family {FamilyId}) was ended without a proof from its key (proof {Proof})",
                    row.UserId, familyId, recordedProof);
                if (HttpContext.RequestServices.GetService<ISecurityAlertService>() is { } alerts)
                    await alerts.RaiseAlertAsync(SessionEndedWithoutProofAlert, AlertSeverity.Warning,
                        $"A key-bound session of {row.User?.Username ?? row.UserId.ToString()} was ended with its refresh token but without a proof from its key ({recordedProof}); the refresh token may have been copied",
                        new { UserId = row.UserId, Username = row.User?.Username, SourceIp = sourceIp, SessionFamily = familyId, Proof = recordedProof });
            }

            Response.Cookies.Delete(ModularCA.Auth.Docs.DocsTicketProtector.CookieName,
                ModularCA.Auth.Docs.DocsTicketProtector.CookieOptions());
            return NoContent();
        }

        /// <summary>The security alert raised when a key-bound session is ended through <c>session/end</c> without a valid proof from its key.</summary>
        internal const string SessionEndedWithoutProofAlert = "SessionEndedWithoutProof";

        /// <summary>
        /// What the proof on a <c>session/end</c> request was, for its audit row: <c>valid</c> (from
        /// the session's key, or any valid proof for a session bound to none), <c>other key</c> (valid
        /// but from a key the session is not bound to), <c>absent</c>, or <c>invalid: ...</c> with
        /// the reason the validator gave.
        /// </summary>
        /// <param name="cnfJkt">The thumbprint the session is bound to, or null when it is bound to none.</param>
        /// <param name="proof">The outcome of validating the request's proof.</param>
        internal static string SessionEndProof(string? cnfJkt, ModularCA.Auth.Services.DpopProofResult proof)
        {
            if (proof.Jkt != null)
                return string.IsNullOrEmpty(cnfJkt) || string.Equals(proof.Jkt, cnfJkt, StringComparison.Ordinal) ? "valid" : "other key";
            return proof.Failure == ModularCA.Auth.Services.DpopProofFailure.Absent ? "absent" : proof.Describe();
        }

        /// <summary>
        /// Starts a sign-in with the client certificate on the connection and asks for a second factor.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The connection must present a client certificate enrolled as a sign-in credential, and
        /// the request must carry the <c>X-CSRF-Token</c> header as for password sign-in. A client
        /// certificate is one factor and never opens a session on its own: with an authenticator
        /// app or a security key set up, the answer is <c>requiresMfa</c>, an <c>mfaToken</c> and
        /// <c>availableMethods</c> (<c>totp</c>, <c>webauthn</c>; <c>method</c> when there is
        /// one), completed as after a password. Without either, 403 with
        /// <c>requiresPasswordSignIn</c>: sign in with the password instead.
        /// </para>
        /// <para>
        /// 401 when no certificate is presented, none of the account's credentials matches it,
        /// its certificate is revoked, on hold or no longer on record, or it does not chain to the
        /// CA it was enrolled under (this last counts as a failed sign-in and can lock the
        /// account); 403 when the account is disabled or locked. Refusals are audited. Limited to
        /// 10 requests in 5 minutes per address.
        /// </para>
        /// </remarks>
        [AllowAnonymous]
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPost("cert-login")]
        [ProducesResponseType(typeof(AuthCertLoginChallenge), 200)]
        public async Task<IActionResult> CertLogin()
        {
            var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
            // Read before the certificate is checked, so an end of every session made meanwhile refuses the second factor.
            var firstFactorAt = DateTime.UtcNow;
            var clientCert = await HttpContext.Connection.GetClientCertificateAsync();
            if (clientCert == null)
            {
                await _audit.LogAsync(AuditActionType.UserLoginFailed, null, null,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "no_client_certificate" },
                    errorMessage: "LoginFailed");
                return Unauthorized(new { error = "Client certificate required" });
            }

            var thumbprint = clientCert.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);
            var match = await ModularCA.Core.Helpers.MtlsCredentialStatus.FindForAuthenticationAsync(_db, thumbprint, null, DateTime.UtcNow);
            var credential = match.Credential;
            var user = credential?.User;
            if (user == null)
            {
                await _audit.LogAsync(AuditActionType.UserLoginFailed, null, null,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "cert_thumbprint_unknown", thumbprint },
                    errorMessage: "LoginFailed");
                return Unauthorized(new { error = "No user associated with this certificate" });
            }
            if (!match.Authenticates)
            {
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = match.AuditReason, thumbprint, credentialId = credential!.Id, certificateId = credential.CertificateId },
                    errorMessage: "LoginFailed");
                MetricsService.AuthLoginFailures.WithLabels("cert_revoked").Inc();
                return Unauthorized(new { error = match.HolderMessage });
            }

            await ModularCA.Core.Helpers.AccountLockout.ClearElapsedAsync(_db, user, DateTime.UtcNow);

            // Full chain validation against the credential's enrolled
            // signing CA. Thumbprint equality alone is not proof of issuer binding —
            // require the cert to chain to the exact CA it was enrolled under.
            var chainOk = await MtlsChainValidator.ValidateAgainstCredentialCaAsync(
                _db, credential!.SigningCaId, clientCert,
                requireRevocationCheck: (await _securityPolicy.GetAsync()).RequireMtlsOcspCheck);

            if (!chainOk)
            {
                await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "client certificate", sourceIp);
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "cert_chain_validation_failed", thumbprint, signingCaId = credential.SigningCaId },
                    errorMessage: "LoginFailed");
                MetricsService.AuthLoginFailures.WithLabels("cert_chain_invalid").Inc();
                return Unauthorized(new { error = "Client certificate failed chain validation" });
            }

            // Account status checks (same as password login)
            if (!user.IsActive)
                return StatusCode(403, new { error = "Account is disabled" });
            if (user.IsLocked)
                return StatusCode(403, new { error = "Account is locked" });
            if (user.LockoutEndUtc.HasValue && user.LockoutEndUtc > DateTime.UtcNow)
                return StatusCode(403, new { error = "Account is temporarily locked" });

            var certMfaMethods = new List<string>();
            if (await _db.TotpSecrets.AnyAsync(t => t.UserId == user.Id && t.IsVerified))
                certMfaMethods.Add("totp");
            if (_config.WebAuthn.Enabled && _fido2 != null
                && await _db.Fido2Credentials.AnyAsync(c => c.UserId == user.Id))
                certMfaMethods.Add("webauthn");

            if (certMfaMethods.Count == 0)
            {
                await _audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username,
                    sourceIp: sourceIp, success: false,
                    details: new { reason = "certificate_without_second_factor", thumbprint },
                    errorMessage: "LoginFailed");
                MetricsService.AuthLoginFailures.WithLabels("cert_without_second_factor").Inc();
                return StatusCode(403, new
                {
                    error = CertificateAloneMessage,
                    requiresPasswordSignIn = true
                });
            }

            var certMfaToken = ModularCA.Auth.Utils.PendingMfaToken.NewToken();
            var certMfaTtl = Math.Clamp((await _securityPolicy.GetAsync()).MfaSessionTtlSeconds, 60, 900);
            await ModularCA.Auth.Utils.PendingMfaToken.StoreAsync(_cache, certMfaToken, user.Id,
                ModularCA.Auth.Utils.PendingMfaToken.Certificate, TimeSpan.FromSeconds(certMfaTtl), ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore), credential!.Id, firstFactorAt);

            return Ok(new
            {
                requiresMfa = true,
                mfaToken = certMfaToken,
                method = certMfaMethods.Count == 1 ? certMfaMethods[0] : null,
                availableMethods = certMfaMethods,
                message = "Client certificate accepted. Complete multi-factor authentication to continue."
            });
        }

        /// <summary>
        /// The answer to a client certificate presented for an account with no authenticator app or
        /// security key to follow it. The same words as the redirect path's
        /// <c>certificate_needs_second_factor</c> message in the console.
        /// </summary>
        internal const string CertificateAloneMessage =
            "A client certificate cannot sign in on its own. Sign in with your password, then set up an authenticator app or security key.";
    }

    /// <summary>The system use notification sign-in pages show before a user signs in.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Banner">The notice text; null when the security policy sets none.</param>
    /// <param name="Title">The notice title; null when the security policy sets none.</param>
    public sealed record AuthLoginBanner(string? Banner, string? Title);

    /// <summary>A confirmation that the call succeeded, as a short sentence for the user.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message">What happened, in words to show the user.</param>
    public sealed record AuthMessage(string Message);

    /// <summary>The answer to a successful account claim.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message">A confirmation to show the user.</param>
    /// <param name="Username">The username to sign in with, using the new password.</param>
    public sealed record AuthClaimResult(string Message, string Username);

    /// <summary>The pending sign-in a client certificate starts: a second factor must follow.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="RequiresMfa">Always true: a client certificate never opens a session on its own.</param>
    /// <param name="MfaToken">The pending sign-in, to send with the second factor.</param>
    /// <param name="Method">The one second factor available (<c>totp</c> or <c>webauthn</c>); null when there are two.</param>
    /// <param name="AvailableMethods">The second factors that can complete the sign-in: <c>totp</c>, <c>webauthn</c>.</param>
    /// <param name="Message">What to do next, in words to show the user.</param>
    public sealed record AuthCertLoginChallenge(bool RequiresMfa, string MfaToken, string? Method, IReadOnlyList<string> AvailableMethods, string Message);
}
