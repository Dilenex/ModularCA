using System.Diagnostics;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Filters;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Utils;
using ModularCA.Auth.Models;
using ModularCA.Core.Services;
using ModularCA.Database;
using Serilog;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// TOTP (Time-based One-Time Password, RFC 6238) endpoints for enrolling authenticator apps
/// and verifying one-time codes during multi-factor authentication.
/// </summary>
[ApiController]
[Route("api/v1/auth/totp")]
[Route("auth/totp")]
[NodeRole(ProcessRole.Control)]
public class TotpController : ControllerBase
{
    private readonly ModularCADbContext _db;
    private readonly IDistributedCache _cache;
    private readonly IJwtTokenService _jwt;
    private readonly ICurrentUserService _currentUser;
    private readonly IAuditService _audit;
    private readonly SystemConfig _config;
    private readonly ISecurityPolicyService _securityPolicy;
    private readonly IDataProtector _protector;
    private readonly INotificationService _notifications;
    private readonly ModularCA.Auth.Services.IReplayGuard _replayGuard;

    /// <summary>
    /// What the caller is told when an authenticator code is wrong or already used: at sign-in, at
    /// enrollment and at step-up. The audit record keeps its own wording.
    /// </summary>
    internal const string CodeRefusedMessage = "That code was not accepted. Enter the current code.";

    /// <summary>
    /// Initializes a new instance of the <see cref="TotpController"/> class.
    /// <paramref name="notifications"/> tells administrators when wrong recovery codes lock an account.
    /// <paramref name="replayGuard"/> makes a TOTP time step and a pending-MFA token single-use
    /// under concurrency (<see cref="MfaSingleUse"/>, <see cref="PendingMfaToken.ConsumeAsync"/>).
    /// </summary>
    public TotpController(
        ModularCADbContext db,
        IDistributedCache cache,
        IJwtTokenService jwt,
        ICurrentUserService currentUser,
        IAuditService audit,
        SystemConfig config,
        ISecurityPolicyService securityPolicy,
        IDataProtectionProvider dataProtection,
        INotificationService notifications,
        ModularCA.Auth.Services.IReplayGuard replayGuard)
    {
        _db = db;
        _cache = cache;
        _jwt = jwt;
        _currentUser = currentUser;
        _audit = audit;
        _config = config;
        _securityPolicy = securityPolicy;
        _protector = dataProtection.CreateProtector("TotpSecret");
        _notifications = notifications;
        _replayGuard = replayGuard;
    }

    // ── Setup ────────────────────────────────────────────────────────

    /// <summary>
    /// Starts setting up an authenticator app: generates a secret and returns it with the address for a QR code.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Optionally send <c>deviceName</c>, a name for the app. The answer is <c>secret</c> (the
    /// secret in base32, for typing in by hand), <c>provisioningUri</c> (an
    /// <c>otpauth://totp/</c> address with issuer ModularCA, SHA-1, 6 digits and 30-second
    /// steps, to show as a QR code) and a <c>message</c>. The app is not active until a code from
    /// it is confirmed at <c>verify-setup</c>; an earlier setup that was never confirmed is
    /// replaced.
    /// </para>
    /// <para>
    /// With a security key on the account, this needs step-up with it for <c>totp-setup</c> in the
    /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp</c> without it). Without one this is
    /// the account's first such factor, allowed only in a session opened with a password: 403
    /// with <c>requiresPasswordSignIn</c> for a session that began with a client certificate. 409
    /// when an authenticator app is already set up: remove it first.
    /// </para>
    /// </remarks>
    /// <param name="request">Optional: the device name.</param>
    /// <param name="mfaToken">The step-up token for <c>totp-setup</c>, when the account has a security key.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("setup")]
    [ProducesResponseType(typeof(TotpSetupStarted), 200)]
    public async Task<IActionResult> Setup([FromBody] TotpSetupRequest? request = null, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var user = await _db.Users.FindAsync(userId.Value);
        if (user == null)
            return NotFound(new { error = "User not found" });

        // Check if the user already has a verified TOTP secret
        var existingVerified = await _db.TotpSecrets.AnyAsync(t => t.UserId == userId.Value && t.IsVerified);
        if (existingVerified)
            return Conflict(new { error = "TOTP is already configured. Remove the existing TOTP secret before setting up a new one." });

        var hasWebAuthn = await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId.Value);
        if (await EnrollmentGate.RefusalAsync(_cache, HttpContext, hasWebAuthn, mfaToken, StepUpOps.TotpSetup) is { } refused)
            return refused;

        // Remove any unverified secrets (abandoned setup attempts)
        var unverified = await _db.TotpSecrets.Where(t => t.UserId == userId.Value && !t.IsVerified).ToListAsync();
        if (unverified.Count > 0)
        {
            _db.TotpSecrets.RemoveRange(unverified);
        }

        // Generate a new 160-bit (20-byte) secret
        var secretBytes = RandomNumberGenerator.GetBytes(20);
        var base32Secret = Base32Encode(secretBytes);

        var totpSecret = new TotpSecretEntity
        {
            UserId = userId.Value,
            EncryptedSecretKey = _protector.Protect(base32Secret),
            DeviceName = request?.DeviceName,
            IsVerified = false,
            RegisteredAt = DateTime.UtcNow
        };

        _db.TotpSecrets.Add(totpSecret);
        await _db.SaveChangesAsync();

        // Build provisioning URI per RFC 6238. algorithm=SHA1 is required for broad authenticator
        // app compatibility (Google Authenticator, Authy, etc.).
        var provisioningUri = $"otpauth://totp/ModularCA:{Uri.EscapeDataString(user.Username)}?secret={base32Secret}&issuer=ModularCA&algorithm=SHA1&digits=6&period=30";

        return Ok(new
        {
            secret = base32Secret,
            provisioningUri,
            message = "Scan the QR code with your authenticator app, then verify with a code from the app."
        });
    }

    /// <summary>
    /// Confirms a new authenticator app with a code from it, turns the app on and returns ten recovery codes.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send <c>code</c>, the current 6-digit code from the app set up at <c>setup</c>. The answer
    /// is a <c>message</c>, <c>recoveryCodes</c> (ten one-time codes such as
    /// <c>ABCDE-FGHIJ</c>, each able to remove the app once through <c>recovery</c>) and a
    /// <c>recoveryNotice</c>. The codes are shown only here: the server keeps salted hashes of
    /// them, and any codes from an earlier setup stop working. Each code of the app is accepted
    /// once, so one code cannot confirm two setups at the same time. The setup is audited.
    /// </para>
    /// <para>
    /// From a session confined to factor setup (<c>mfaSetupRequired</c>), the setup also ends
    /// every session of the account, this one included, and the answer adds <c>signInAgain</c>:
    /// show the recovery codes, then sign in again with the new app. The end is audited.
    /// </para>
    /// <para>
    /// 409 <c>MFA_SETUP_INTERRUPTED</c> when the account was written while the setup was being
    /// saved (its sessions ended, it was locked): nothing was saved and the app is not active.
    /// Start the setup again.
    /// </para>
    /// <para>
    /// The same rule as <c>setup</c> applies, with step-up for <c>totp-verify-setup</c> when the
    /// account has a security key (403 with <c>requiresStepUp</c>), or a session opened with a
    /// password when it has none (403 with <c>requiresPasswordSignIn</c>). 400 when the code is
    /// missing, when no setup is waiting, and for a wrong or already used code ("That code was
    /// not accepted"; the session is not affected). Limited to 5 requests in 5 minutes per address
    /// (429).
    /// </para>
    /// </remarks>
    /// <param name="request">The code from the app.</param>
    /// <param name="mfaToken">The step-up token for <c>totp-verify-setup</c>, when the account has a security key.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify-setup")]
    [ProducesResponseType(typeof(TotpSetupConfirmed), 200)]
    public async Task<IActionResult> VerifySetup([FromBody] TotpCodeRequest request, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        if (string.IsNullOrWhiteSpace(request.Code))
            return BadRequest(new { error = "TOTP code is required" });

        var hasWebAuthnPrecheck = await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId.Value);
        if (await EnrollmentGate.RefusalAsync(_cache, HttpContext, hasWebAuthnPrecheck, mfaToken, StepUpOps.TotpVerifySetup) is { } refused)
            return refused;

        var totpSecret = await _db.TotpSecrets
            .FirstOrDefaultAsync(t => t.UserId == userId.Value && !t.IsVerified);

        if (totpSecret == null)
            return BadRequest(new { error = "No pending TOTP setup found. Call /setup first." });

        var secret = GetDecryptedSecret(totpSecret);
        var (valid, timeStep) = VerifyTotpCode(secret, request.Code, 0);
        // 400, not 401: the session is fine, the code the user typed is wrong. The console's API
        // client treats every 401 as the end of the session, so a typo here used to sign the user
        // out in the middle of enrollment (and, on the security page, throw away the step-up).
        if (!valid || !await MfaSingleUse.TryClaimTotpStepAsync(_replayGuard, userId.Value, timeStep))
            return BadRequest(new { error = CodeRefusedMessage });

        totpSecret.IsVerified = true;
        totpSecret.LastUsedTimeStep = timeStep;
        totpSecret.LastUsedAt = DateTime.UtcNow;

        // Mark MFA enrollment timestamp if this is the user's first MFA method
        var userEntity = await _db.Users.FindAsync(userId.Value);
        if (userEntity != null && userEntity.MfaEnrolledAt == null)
        {
            userEntity.MfaEnrolledAt = DateTime.UtcNow;
        }

        // Generate 10 one-time recovery codes, hash them at rest,
        // and return the plaintext to the user exactly once so they can print/save them.
        // Losing the authenticator without saving these codes is a support ticket, by design.
        var plaintextCodes = new List<string>(capacity: 10);
        // Drop any stale codes from a previous enrollment attempt
        var staleCodes = await _db.TotpRecoveryCodes.Where(r => r.UserId == userId.Value).ToListAsync();
        if (staleCodes.Count > 0) _db.TotpRecoveryCodes.RemoveRange(staleCodes);
        for (int i = 0; i < 10; i++)
        {
            var raw = RandomNumberGenerator.GetBytes(10);
            // Base32-style 5-char groups separated by a dash for human legibility: "XXXXX-XXXXX".
            var code = Base32Encode(raw).Substring(0, 10);
            code = code.Substring(0, 5) + "-" + code.Substring(5, 5);
            plaintextCodes.Add(code);

            _db.TotpRecoveryCodes.Add(new TotpRecoveryCodeEntity
            {
                UserId = userId.Value,
                CodeHash = RecoveryCodeHash.Compute(userId.Value, code),
                CreatedAt = DateTime.UtcNow
            });
        }

        var sessionsEnded = await EnrollmentGate.EndSessionsBeforeSaveAsync(_db, HttpContext, userId.Value);
        await _currentUser.EnsureLoadedAsync();
        if (await EnrollmentGate.SaveEnrollmentAsync(_db, _audit, HttpContext, userId.Value, _currentUser.User?.Username, SignInFactors.Totp) is { } interrupted)
            return interrupted;

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserUpdated,
            userId.Value,
            _currentUser.User?.Username,
            details: new { Action = "TotpEnrolled", DeviceName = totpSecret.DeviceName, RecoveryCodeCount = plaintextCodes.Count },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        if (sessionsEnded)
            await EnrollmentGate.AfterSessionsEndedAsync(_cache, _audit, HttpContext, userId.Value, _currentUser.User?.Username, SignInFactors.Totp);

        return Ok(new
        {
            message = sessionsEnded
                ? "TOTP setup verified successfully. " + EnrollmentGate.SignInAgainMessage
                : "TOTP setup verified successfully. Authenticator app is now active.",
            recoveryCodes = plaintextCodes,
            recoveryNotice = "Store these recovery codes in a safe place. Each code can be used only once and they will not be shown again.",
            signInAgain = sessionsEnded ? true : (bool?)null,
        });
    }

    /// <summary>
    /// Trades a one-time recovery code for removing the account's authenticator app.
    /// </summary>
    /// <remarks>
    /// <para>
    /// For a user who has lost the device with the authenticator app. Send the username and one
    /// of the recovery codes given when the app was set up; no sign-in is needed. On success the
    /// code is spent, the authenticator app is removed from the account, and every session of the
    /// account ends: access tokens already issued stop at once and every refresh token is revoked.
    /// The answer says <c>requiresReenrollment</c>: sign in again and set up the app again.
    /// </para>
    /// <para>
    /// 400 when the username or code is missing. Every refusal is the same 401 "Invalid recovery
    /// code", whether the account does not exist, is disabled or locked, or the code is wrong or
    /// already used, and takes about the same time. A wrong code counts as a failed sign-in and
    /// locks the account at the security policy's threshold, as a wrong password does, with the
    /// same notice to administrators.
    /// </para>
    /// </remarks>
    [AllowAnonymous]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("recovery")]
    [ProducesResponseType(typeof(TotpRecoveryResult), 200)]
    public async Task<IActionResult> TotpRecovery([FromBody] TotpRecoveryRequest request)
    {
        var sw = Stopwatch.StartNew();
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrWhiteSpace(request.RecoveryCode))
            return BadRequest(new { error = "Username and recovery code are required" });

        var user = await _db.Users.FirstOrDefaultAsync(u => u.Username == request.Username);
        if (user == null)
        {
            _ = RecoveryCodeHash.Candidates(Guid.Empty, request.RecoveryCode);
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTotpFailed,
                null, request.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "totp_recovery_user_not_found" },
                errorMessage: "RecoveryFailed");
            await DelayToBudgetAsync(sw);
            return Unauthorized(new { error = "Invalid recovery code" });
        }

        // Recovery is a credential exchange, so the account-state checks that gate every other
        // login path apply here too. Without them a disabled or locked account could still
        // trade a recovery code for a cleared MFA enrollment and a rotated security stamp.
        await ModularCA.Core.Helpers.AccountLockout.ClearElapsedAsync(_db, user, DateTime.UtcNow);
        if (!user.IsActive || user.IsLocked || (user.LockoutEndUtc.HasValue && user.LockoutEndUtc > DateTime.UtcNow))
        {
            _ = RecoveryCodeHash.Candidates(user.Id, request.RecoveryCode);
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTotpFailed,
                user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "totp_recovery_account_not_eligible" },
                errorMessage: "RecoveryFailed");
            await DelayToBudgetAsync(sw);
            return Unauthorized(new { error = "Invalid recovery code" });
        }

        var (currentHash, legacyHash) = RecoveryCodeHash.Candidates(user.Id, request.RecoveryCode);
        var code = await _db.TotpRecoveryCodes
            .FirstOrDefaultAsync(r => r.UserId == user.Id && (r.CodeHash == currentHash || r.CodeHash == legacyHash) && r.UsedAt == null);

        if (code == null)
        {
            // Count the failure against the account and lock it at the shared threshold, as the
            // password and certificate paths do, so guessing here runs into the same lockout.
            // Incremented in the database, so concurrent guesses cannot overwrite each other's count.
            await _db.Users
                .Where(u => u.Id == user.Id)
                .ExecuteUpdateAsync(s => s.SetProperty(u => u.FailedLoginAttempts, u => u.FailedLoginAttempts + 1));
            await _db.Entry(user).ReloadAsync();

            var policy = await _securityPolicy.GetAsync();
            var lockedOut = policy.MaxFailedLoginAttempts > 0 && user.FailedLoginAttempts >= policy.MaxFailedLoginAttempts;
            // Sets the lock on the entity when the threshold is reached, and says whether this
            // attempt caused it. A locked account is refused above before its code is looked at,
            // so only guesses arriving together can find the account already locked here.
            var causedLock = await ModularCA.Core.Helpers.AccountLockout.LockAtThresholdAsync(
                _db, user, policy.MaxFailedLoginAttempts, policy.LockoutMinutes, DateTime.UtcNow);
            if (lockedOut)
            {
                _db.Users.Update(user);
                await _db.SaveChangesAsync();
            }

            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTotpFailed,
                user.Id, user.Username,
                sourceIp: sourceIp, success: false,
                details: new { reason = "totp_recovery_code_invalid", user.FailedLoginAttempts, lockedOut },
                errorMessage: "RecoveryFailed");
            if (causedLock)
            {
                await _notifications.NotifyAccountLockedAsync(user.Username, policy.LockoutMinutes > 0
                    ? $"Temporarily locked for {policy.LockoutMinutes} minutes after {user.FailedLoginAttempts} failed attempts (TOTP recovery code) from {sourceIp}"
                    : $"Permanently locked after {user.FailedLoginAttempts} failed attempts (TOTP recovery code) from {sourceIp}");
            }
            await DelayToBudgetAsync(sw);
            return Unauthorized(new { error = "Invalid recovery code" });
        }

        // Consume the code
        code.UsedAt = DateTime.UtcNow;

        // Clear the existing TOTP secret so the user must re-enroll.
        var secrets = await _db.TotpSecrets.Where(t => t.UserId == user.Id).ToListAsync();
        if (secrets.Count > 0) _db.TotpSecrets.RemoveRange(secrets);

        user.MfaEnrolledAt = null;
        _db.Users.Update(user);

        // The stamp invalidates JWTs; it does not touch refresh tokens, and refresh does not
        // check the stamp. A recovery code is used on a bad day, possibly because a device is
        // gone; the sessions on that device must go with it. This saves the consumed code and the
        // removed secret with the rotated stamp, and revokes the refresh tokens, in one transaction.
        await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsSetBasedAsync(_db, user, DateTime.UtcNow);
        await ModularCA.API.Middleware.TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, user.Id);

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserUpdated,
            user.Id, user.Username,
            sourceIp: sourceIp,
            details: new { Action = "TotpRecoveryCodeUsed" });

        return Ok(new
        {
            message = "Recovery code accepted. TOTP has been reset. Please log in and call /auth/totp/setup to re-enroll your authenticator.",
            requiresReenrollment = true
        });
    }

    /// <summary>
    /// Waits until the security policy's <see cref="SecurityPolicyEntity.LoginResponseDelayMs"/>
    /// budget has elapsed since <paramref name="sw"/> started, so every refusal of a recovery takes
    /// about the same wall-clock time. As <c>AuthController</c> does for password sign-in.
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
            // Client disconnected.
        }
    }

    // ── Login verification ──────────────────────────────────────────

    /// <summary>
    /// Completes a sign-in with an authenticator app code and returns the session's tokens.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The second step of a sign-in that answered <c>requiresMfa</c>: send the <c>mfaToken</c>
    /// that sign-in returned (by password or by client certificate) with the current code. No
    /// access token is needed. The answer is the same as a sign-in without a second factor:
    /// <c>token</c> (the access token), <c>expiresAt</c>, <c>refreshToken</c>,
    /// <c>idleTimeoutMinutes</c> and <c>dpopBound</c>. A <c>DPoP</c> proof header binds the
    /// session to its key, as at sign-in. A session starts with the account's default badge when
    /// it has one.
    /// </para>
    /// <para>
    /// A mistyped code can be retried with the same <c>mfaToken</c> until it runs out (the
    /// security policy's MFA session lifetime, 5 minutes unless changed). Each code works once:
    /// one already used, here or for step-up, is refused. An account may try 5 codes in 5 minutes,
    /// however many times it signs in again; after that, 429. A wrong or reused code also counts
    /// as a failed sign-in, which locks the account at the security policy's threshold, as a
    /// wrong password does; the count clears when the second factor succeeds.
    /// </para>
    /// <para>
    /// 400 when the token or code is missing or the account has no authenticator app; 401 when
    /// the <c>mfaToken</c> is unknown, expired or already used, or the code is wrong or reused,
    /// and when the account's sessions were ended after the sign-in began or while it completes
    /// (the user signs in again); 403 when the account is disabled or locked, checked before the code and again before the
    /// session is issued, and 403 when the first factor was a client certificate that no longer
    /// counts (revoked, expired, or stopped by a CA above it).
    /// </para>
    /// </remarks>
    /// <param name="request">The <c>mfaToken</c> from sign-in and the authenticator app code.</param>
    [AllowAnonymous]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify")]
    [ProducesResponseType(typeof(LoginResponse), 200)]
    public async Task<IActionResult> Verify([FromBody] TotpMfaVerifyRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.MfaToken))
            return BadRequest(new { error = "MFA token is required" });

        if (string.IsNullOrWhiteSpace(request.Code))
            return BadRequest(new { error = "TOTP code is required" });

        // Read the MFA token but do NOT remove it yet — removal happens on success or
        // when the failure threshold is reached. This allows the user to retry with a
        // correct code after a typo without being kicked back to login.
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();
        var pending = await ModularCA.Auth.Utils.PendingMfaToken.PeekAsync(_cache, request.MfaToken);
        var userId = pending?.UserId ?? Guid.Empty;
        if (pending == null)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTokenInvalid,
                actorUserId: null,
                actorUsername: null,
                targetEntityType: "User",
                sourceIp: sourceIp,
                success: false,
                errorMessage: "MFA token not found in cache or expired");
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

        var user = await _db.Users.FindAsync(userId);
        if (user == null)
            return Unauthorized(new { error = "User not found" });

        // A locked account is refused before the code is looked at, so guesses made while it is
        // locked cannot tell a right code from a wrong one.
        if (AccountStateGate.IsBlocked(user, out var blockedBefore))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedBefore, Flow = "totp-verify" },
                success: false);
            return StatusCode(403, new { error = AccountStateGate.ClientMessage });
        }

        if (!await SecondFactorAttempts.TryTakeAsync(_cache, _replayGuard, SignInFactors.Totp, userId, LoginAttemptLimit, LoginAttemptWindow, HttpContext.RequestAborted))
        {
            // The pending token is left alone: a request over the limit must not cancel one in
            // flight that took a slot, and wrong codes also count toward the account lockout.
            MetricsService.AuthMfaVerificationFailuresTotal.WithLabels("totp", "lockout").Inc();
            return StatusCode(429, new { error = "Too many failed MFA attempts. Please log in again." });
        }

        // Find the user's verified TOTP secret
        var totpSecret = await _db.TotpSecrets
            .FirstOrDefaultAsync(t => t.UserId == userId && t.IsVerified);

        if (totpSecret == null)
            return BadRequest(new { error = "No TOTP secret configured for this user" });

        var secret = GetDecryptedSecret(totpSecret);
        var (valid, timeStep) = VerifyTotpCode(secret, request.Code, totpSecret.LastUsedTimeStep);
        // A code that matched is accepted once: the claim, not the LastUsedTimeStep read above,
        // decides between concurrent requests carrying it. A replay counts as a failure.
        var replayed = valid && !await MfaSingleUse.TryClaimTotpStepAsync(_replayGuard, userId, timeStep);
        if (!valid || replayed)
        {
            var lockedOut = await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "authenticator app code", sourceIp);

            Log.Warning("TOTP verification failed for {Username} (failed sign-ins {FailCount}, serverUtc={ServerUtc})",
                user.Username, user.FailedLoginAttempts, DateTimeOffset.UtcNow.ToString("O"));

            // Increment the Prometheus failure counter so
            // operators can alert on brute-force in progress without SIEM.
            MetricsService.AuthMfaVerificationFailuresTotal.WithLabels("totp", replayed ? "replayed_code" : "invalid_code").Inc();

            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTotpFailed,
                actorUserId: userId,
                actorUsername: user.Username,
                targetEntityType: "User",
                targetEntityId: userId.ToString(),
                details: new { Flow = "totp-verify", Reason = replayed ? "replayed_code" : "invalid_code", user.FailedLoginAttempts, LockedOut = lockedOut },
                sourceIp: sourceIp,
                success: false,
                errorMessage: replayed ? "TOTP code already used" : "Invalid TOTP code");
            return Unauthorized(new { error = CodeRefusedMessage });
        }

        // Consume the MFA token. Every concurrent request for it has read it above; the atomic
        // claim inside ConsumeAsync lets exactly one of them go on to issue a session.
        if (await ModularCA.Auth.Utils.PendingMfaToken.ConsumeAsync(_cache, _replayGuard, request.MfaToken) == null)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTokenInvalid,
                actorUserId: userId,
                actorUsername: user.Username,
                targetEntityType: "User",
                targetEntityId: userId.ToString(),
                sourceIp: sourceIp,
                success: false,
                errorMessage: "MFA token already consumed or expired");
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

        // TOTP verified — update last used timestamp and time step for replay prevention
        totpSecret.LastUsedTimeStep = timeStep;
        totpSecret.LastUsedAt = DateTime.UtcNow;
        MetricsService.AuthMfaVerificationsTotal.WithLabels("totp").Inc();

        await SecondFactorAttempts.ResetAsync(_cache, SignInFactors.Totp, userId, LoginAttemptWindow);

        // MFA is complete; issue the JWT.
        await _db.Entry(user).ReloadAsync();
        // Re-check account state at issuance. The gate ran when AuthController.Login minted the
        // MFA token, but that was up to MfaSessionTtlSeconds ago (clamped to 900s) — long enough
        // for an administrator to disable or lock the account while its owner is part-way through
        // MFA. Completing the second factor must not resurrect a session the operator just took
        // away.
        if (AccountStateGate.IsBlocked(user, out var blockedAtIssue))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedAtIssue, Flow = "totp-verify" },
                success: false);
            return StatusCode(403, new { error = AccountStateGate.ClientMessage });
        }

        // A first factor passed before the account's sessions were ended (its stamp has rotated
        // since) does not open a session after it: the user starts again.
        if (ModularCA.Auth.Utils.PendingMfaToken.EndedSinceIssued(pending.Value, ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore), user.SessionsNotValidBefore, DateTime.UtcNow))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = "sessions_ended_since_first_factor", Flow = "totp-verify" },
                success: false);
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

        // A client certificate that was the first factor must still count: it may have been
        // revoked, or a CA above it stopped, while its owner was part-way through.
        if (pending.Value.IsCertificateFirst
            && !await ModularCA.Core.Helpers.MtlsCredentialStatus.FirstFactorStillUsableAsync(_db, user.Id, pending.Value.CredentialId, DateTime.UtcNow))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = "mtls_first_factor_unusable", Flow = "totp-verify", pending.Value.CredentialId },
                success: false);
            return StatusCode(403, new { error = ModularCA.Core.Helpers.MtlsCredentialMatch.UnusableMessage });
        }

        var groups = await _db.CaGroupMembers
            .Where(gm => gm.UserId == user.Id)
            .Include(gm => gm.Group)
            .Select(gm => gm.Group)
            .ToListAsync();
        // A default access badge starts the session narrowed, as on every sign-in path.
        var defaultBadge = await HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Authorization.AccessBadgeService>().GetDefaultClaimAsync(user.Id);
        var factors = SignInFactors.Of(pending.Value.FirstFactor, SignInFactors.Totp);
        var (Token, ExpiresAt) = _jwt.GenerateToken(user, groups, sourceIp, badge: defaultBadge, factors: factors);
        var userAgentHash = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
        var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash,
            await HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Services.IDpopProofService>().GetValidatedJktAsync(HttpContext),
            factors: factors, sessionEndTag: ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore));
        refreshToken.AccessBadgeId = defaultBadge?.Id;
        // Hand the plaintext back to the client; the DB stores the hash.
        var refreshPlaintext = refreshToken.PlaintextTokenForClient ?? refreshToken.Token;

        user.LastLoginAt = DateTime.UtcNow;
        user.FailedLoginAttempts = 0;
        user.LockoutEndUtc = null;

        _db.RefreshTokens.Add(refreshToken);
        _db.Users.Update(user);
        try
        {
            await _db.SaveChangesAsync();
        }
        catch (DbUpdateConcurrencyException)
        {
            // The account was written while the sign-in completed (its sessions ended, it was
            // locked): nothing was saved, so no session exists, and the user starts again.
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = "account_changed_during_sign_in", Flow = "totp-verify" },
                success: false);
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

        // Enforce concurrent session limit
        var secPolicy = await _securityPolicy.GetAsync();
        if (secPolicy.MaxConcurrentSessions > 0)
        {
            var activeTokens = await _db.RefreshTokens
                .Where(t => t.UserId == user.Id && !t.IsRevoked && t.ExpiresAt > DateTime.UtcNow)
                .OrderByDescending(t => t.CreatedAt)
                .ToListAsync();

            if (activeTokens.Count > secPolicy.MaxConcurrentSessions)
            {
                var tokensToRevoke = activeTokens.Skip(secPolicy.MaxConcurrentSessions);
                foreach (var old in tokensToRevoke)
                {
                    old.IsRevoked = true;
                    old.RevokedAt = DateTime.UtcNow;
                }
                await _db.SaveChangesAsync();
            }
        }

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserLogin,
            user.Id,
            user.Username,
            sourceIp: sourceIp,
            details: new { TwoFactor = "TOTP" });

        return Ok(new LoginResponse
        {
            Token = Token,
            ExpiresAt = ExpiresAt,
            RefreshToken = refreshPlaintext,
            IdleTimeoutMinutes = ModularCA.Shared.Utils.SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes),
            DpopBound = LoginResponse.BoundTo(refreshToken.CnfJkt)
        });
    }

    /// <summary>How many authenticator app codes one account may try at sign-in within <see cref="LoginAttemptWindow"/>.</summary>
    internal const int LoginAttemptLimit = 5;

    /// <summary>How long a sign-in code attempt counts against <see cref="LoginAttemptLimit"/>.</summary>
    internal static readonly TimeSpan LoginAttemptWindow = TimeSpan.FromMinutes(5);

    // ── Removal ─────────────────────────────────────────────────────

    /// <summary>
    /// Removes the TOTP secret from the authenticated user's account, disabling
    /// authenticator-app-based MFA. Requires a valid step-up MFA token via X-MFA-Token header.
    /// Blocks removal if TOTP is the user's only remaining MFA method. Removes the secret and ends
    /// every session of the account (the current one included) in one save, as removing a WebAuthn
    /// or mTLS credential does, since a session does not record which factor opened it; the ending
    /// is audited as <c>UserSessionsEnded</c>.
    /// </summary>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpDelete]
    [RequireStepUp(StepUpOps.TotpRemove)]
    [ProducesResponseType(typeof(AuthMessage), 200)]
    public async Task<IActionResult> Remove()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var secrets = await _db.TotpSecrets.Where(t => t.UserId == userId.Value).ToListAsync();
        if (secrets.Count == 0)
            return NotFound(new { error = "No TOTP secret found for this user" });

        // Prevent removal of last MFA method
        var hasWebAuthn = await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId.Value);
        var hasActiveMtls = await _db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow)).AnyAsync(c => c.UserId == userId.Value);
        if (!hasWebAuthn && !hasActiveMtls)
            return StatusCode(409, new { error = "Cannot remove your only MFA method. Register a security key or enroll an mTLS certificate before removing TOTP." });

        _db.TotpSecrets.RemoveRange(secrets);

        // Refresh tokens do not record the factor that opened them, so every session ends, as it
        // does when a WebAuthn or mTLS credential is removed.
        var ended = await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(_db, [userId.Value], DateTime.UtcNow);
        await _db.SaveChangesAsync();
        await ModularCA.Core.Helpers.UserSessionTermination.InvalidateStampCacheAsync(_cache, [userId.Value]);

        // Emit the dedicated MfaTotpRemoved action type (not the
        // generic UserUpdated) and capture the source IP so detection rules like
        // "alert on >N MFA removals from same IP" can actually fire.
        await _currentUser.EnsureLoadedAsync();
        await _audit.LogAsync(
            Shared.Enums.AuditActionType.MfaTotpRemoved,
            userId.Value,
            _currentUser.User?.Username,
            targetEntityType: "User",
            targetEntityId: userId.Value.ToString(),
            details: new { Action = "TotpRemoved" },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        foreach (var e in ended)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserSessionsEnded,
                userId.Value,
                _currentUser.User?.Username,
                targetEntityType: "User",
                targetEntityId: e.UserId.ToString(),
                details: new { reason = "totp_removed", refreshTokensRevoked = e.RefreshTokensRevoked },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        return Ok(new { message = "TOTP has been removed from your account. Every session of this account has been signed out; sign in again." });
    }

    // ── Decryption / lazy migration ──────────────────────────────────

    /// <summary>
    /// Returns the plaintext TOTP secret by decrypting <see cref="TotpSecretEntity.EncryptedSecretKey"/>.
    /// </summary>
    private string GetDecryptedSecret(TotpSecretEntity entity)
    {
        if (string.IsNullOrEmpty(entity.EncryptedSecretKey))
            throw new InvalidOperationException("No TOTP secret found");
        return _protector.Unprotect(entity.EncryptedSecretKey);
    }

    // ── TOTP RFC 6238 implementation ────────────────────────────────

    /// <summary>
    /// Generates a 6-digit TOTP code for the given key and time step per RFC 6238.
    /// </summary>
    private static string GenerateTotp(byte[] key, long timeStep)
    {
        // TOTP uses HMAC-SHA1 per RFC 6238 default. While SHA-1 has known collision weaknesses,
        // HMAC-SHA1 remains secure for TOTP (no collision attacks apply to HMAC construction).
        // Changing to SHA-256 would break compatibility with most authenticator apps.
        using var hmac = new HMACSHA1(key);
        var timeBytes = BitConverter.GetBytes(timeStep);
        if (BitConverter.IsLittleEndian) Array.Reverse(timeBytes);
        var hash = hmac.ComputeHash(timeBytes);
        var offset = hash[^1] & 0x0F;
        var code = ((hash[offset] & 0x7F) << 24
                  | hash[offset + 1] << 16
                  | hash[offset + 2] << 8
                  | hash[offset + 3]) % 1_000_000;
        return code.ToString("D6");
    }

    /// <summary>
    /// Verifies a TOTP code against the given base32-encoded secret, allowing
    /// a configurable time-step window to account for clock drift.
    /// Rejects any time step at or before <paramref name="lastUsedTimeStep"/> to prevent replay attacks.
    /// Exposed as internal static so <see cref="MfaStepUpController"/> can reuse it.
    /// </summary>
    /// <param name="secret">Base32-encoded shared secret.</param>
    /// <param name="code">The 6-digit TOTP code to verify.</param>
    /// <param name="lastUsedTimeStep">The last successfully verified time step. Codes at or before this step are rejected.</param>
    /// <param name="windowSize">Number of time steps to check before and after the current step (default 1).</param>
    /// <returns>A tuple indicating whether the code is valid and, if so, the matched time step.</returns>
    internal static (bool valid, long timeStep) VerifyTotpCode(string secret, string code, long lastUsedTimeStep = 0, int windowSize = 1)
    {
        var key = Base32Decode(secret);
        var currentTimeStep = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        for (int i = -windowSize; i <= windowSize; i++)
        {
            var step = currentTimeStep + i;
            if (step <= lastUsedTimeStep) continue; // Reject replayed time steps
            if (GenerateTotp(key, step) == code)
                return (true, step);
        }
        return (false, 0);
    }

    /// <summary>
    /// Verifies a TOTP code against the given base32-encoded secret, accepting the code of every
    /// 30-second step that overlaps the span from <paramref name="tolerance"/> before
    /// <paramref name="now"/> to <paramref name="tolerance"/> after it. With a tolerance under one
    /// step that is the current code, plus the previous one early in a step or the next one late
    /// in it: never more than two codes at once, where <see cref="VerifyTotpCode"/> with a window
    /// of one accepts three. Rejects any time step at or before
    /// <paramref name="lastUsedTimeStep"/> to prevent replay attacks.
    /// </summary>
    /// <param name="secret">Base32-encoded shared secret.</param>
    /// <param name="code">The 6-digit TOTP code to verify.</param>
    /// <param name="lastUsedTimeStep">The last successfully verified time step. Codes at or before this step are rejected.</param>
    /// <param name="tolerance">How far the caller's clock may differ from this host's, in either direction.</param>
    /// <param name="now">The time to verify at.</param>
    /// <returns>A tuple indicating whether the code is valid and, if so, the matched time step.</returns>
    internal static (bool valid, long timeStep) VerifyTotpCodeWithin(string secret, string code, long lastUsedTimeStep, TimeSpan tolerance, DateTimeOffset now)
    {
        var key = Base32Decode(secret);
        var seconds = now.ToUnixTimeSeconds();
        var slack = (long)tolerance.TotalSeconds;
        var current = seconds / 30;
        var first = (seconds - slack) / 30;
        var last = (seconds + slack) / 30;

        // The current step first, so a code that is right by this host's clock is matched to it.
        if (current > lastUsedTimeStep && GenerateTotp(key, current) == code)
            return (true, current);
        for (var step = first; step <= last; step++)
        {
            if (step == current || step <= lastUsedTimeStep) continue; // Reject replayed time steps
            if (GenerateTotp(key, step) == code)
                return (true, step);
        }
        return (false, 0);
    }

    // ── Base32 helpers ──────────────────────────────────────────────

    private static readonly char[] Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".ToCharArray();

    /// <summary>
    /// Encodes a byte array to a base32 string (RFC 4648) without padding.
    /// </summary>
    internal static string Base32Encode(byte[] data)
    {
        var result = new System.Text.StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bitsLeft = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bitsLeft += 8;
            while (bitsLeft >= 5)
            {
                bitsLeft -= 5;
                result.Append(Base32Alphabet[(buffer >> bitsLeft) & 0x1F]);
            }
        }
        if (bitsLeft > 0)
        {
            result.Append(Base32Alphabet[(buffer << (5 - bitsLeft)) & 0x1F]);
        }
        return result.ToString();
    }

    /// <summary>
    /// Decodes a base32-encoded string (RFC 4648) to a byte array. Ignores padding characters.
    /// </summary>
    internal static byte[] Base32Decode(string base32)
    {
        base32 = base32.TrimEnd('=').ToUpperInvariant();
        var output = new byte[base32.Length * 5 / 8];
        int buffer = 0, bitsLeft = 0, index = 0;
        foreach (var c in base32)
        {
            int value;
            if (c >= 'A' && c <= 'Z')
                value = c - 'A';
            else if (c >= '2' && c <= '7')
                value = c - '2' + 26;
            else
                throw new FormatException($"Invalid base32 character: {c}");

            buffer = (buffer << 5) | value;
            bitsLeft += 5;
            if (bitsLeft >= 8)
            {
                bitsLeft -= 8;
                output[index++] = (byte)(buffer >> bitsLeft);
            }
        }
        return output;
    }
}

// ── Request models ──────────────────────────────────────────────────

/// <summary>
/// Request body for starting to set up an authenticator app.
/// </summary>
public class TotpSetupRequest
{
    /// <summary>Optional friendly name for the authenticator device.</summary>
    public string? DeviceName { get; set; }
}

/// <summary>
/// Request body for confirming a new authenticator app with a code from it.
/// </summary>
public class TotpCodeRequest
{
    /// <summary>The 6-digit TOTP code from the authenticator app.</summary>
    public string Code { get; set; } = string.Empty;
}

/// <summary>
/// Request body for completing a sign-in with an authenticator app code.
/// </summary>
public class TotpMfaVerifyRequest
{
    /// <summary>The <c>mfaToken</c> the first step of the sign-in returned.</summary>
    public string MfaToken { get; set; } = string.Empty;

    /// <summary>The current 6-digit code from the authenticator app.</summary>
    public string Code { get; set; } = string.Empty;
}

/// <summary>
/// Request body for trading a recovery code for removing the authenticator app.
/// </summary>
public class TotpRecoveryRequest
{
    /// <summary>The username of the account.</summary>
    public string Username { get; set; } = string.Empty;

    /// <summary>One of the recovery codes given when the authenticator app was set up. Case and dashes do not matter.</summary>
    public string RecoveryCode { get; set; } = string.Empty;
}

/// <summary>A new authenticator app secret, waiting for a code from the app to confirm it.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Secret">The secret in base32, for typing into the app by hand.</param>
/// <param name="ProvisioningUri">An <c>otpauth://totp/</c> address (issuer ModularCA, SHA-1, 6 digits, 30-second steps) to show as a QR code.</param>
/// <param name="Message">What to do next, in words to show the user.</param>
public sealed record TotpSetupStarted(string Secret, string ProvisioningUri, string Message);

/// <summary>A confirmed authenticator app and the account's new recovery codes.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">A confirmation to show the user.</param>
/// <param name="RecoveryCodes">Ten one-time recovery codes such as <c>ABCDE-FGHIJ</c>; shown only here.</param>
/// <param name="RecoveryNotice">A reminder to store the codes safely, to show with them.</param>
/// <param name="SignInAgain">True when the setup came from a session confined to factor setup and ended every session of the account: sign in again with the new app.</param>
public sealed record TotpSetupConfirmed(string Message, IReadOnlyList<string> RecoveryCodes, string RecoveryNotice, bool? SignInAgain);

/// <summary>The answer to an accepted recovery code: the authenticator app is removed.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Message">What happened and what to do next, in words to show the user.</param>
/// <param name="RequiresReenrollment">Always true: sign in again and set up the authenticator app again.</param>
public sealed record TotpRecoveryResult(string Message, bool RequiresReenrollment);
