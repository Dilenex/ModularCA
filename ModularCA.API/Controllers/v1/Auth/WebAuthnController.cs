using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Fido2NetLib;
using Fido2NetLib.Objects;
using ModularCA.API.Services;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Utils;
using ModularCA.Auth.Models;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using Serilog;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// FIDO2/WebAuthn endpoints for registering security keys and performing
/// second-factor authentication during admin login.
/// </summary>
[ApiController]
[Route("api/v1/auth/webauthn")]
[Route("auth/webauthn")]
[NodeRole(ProcessRole.Control)]
public class WebAuthnController : ControllerBase
{
    private readonly ModularCADbContext _db;
    private readonly IFido2? _fido2;
    private readonly IDistributedCache _cache;
    private readonly SystemConfig _config;
    private readonly ISecurityPolicyService _securityPolicy;
    private readonly IJwtTokenService _jwt;
    private readonly ICurrentUserService _currentUser;
    private readonly IAuditService _audit;

    // FIDO2 client responses (attestation/assertion) must be deserialized with plain web JSON
    // defaults, NOT the app's MVC options. The global JsonStringEnumConverter registered in
    // StartModularCA sits in the serializer's Converters collection, which outranks the FIDO2
    // types' own [JsonConverter] attributes, so model binding can't turn "public-key" back into
    // PublicKeyCredentialType. These options honour the library's attributes instead.
    private static readonly System.Text.Json.JsonSerializerOptions Fido2JsonOptions =
        new(System.Text.Json.JsonSerializerDefaults.Web);

    private readonly ModularCA.Auth.Services.IReplayGuard _replayGuard;
    private readonly ModularCA.Core.Services.INotificationService _notifications;

    /// <summary>How long a security key attempt at sign-in counts against the per-account limit.</summary>
    internal static readonly TimeSpan LoginAttemptWindow = TimeSpan.FromMinutes(15);

    /// <summary>
    /// Initializes a new instance of the <see cref="WebAuthnController"/> class.
    /// <paramref name="replayGuard"/> makes an assertion challenge and a pending-MFA token
    /// single-use under concurrency (<see cref="MfaSingleUse"/>, <see cref="PendingMfaToken.ConsumeAsync"/>).
    /// <paramref name="notifications"/> tells administrators when failed security key sign-ins lock an account.
    /// </summary>
    public WebAuthnController(
        ModularCADbContext db,
        IDistributedCache cache,
        SystemConfig config,
        ISecurityPolicyService securityPolicy,
        IJwtTokenService jwt,
        ICurrentUserService currentUser,
        IAuditService audit,
        ModularCA.Auth.Services.IReplayGuard replayGuard,
        ModularCA.Core.Services.INotificationService notifications,
        IFido2? fido2 = null)
    {
        _replayGuard = replayGuard;
        _notifications = notifications;
        _db = db;
        _fido2 = fido2!;
        _cache = cache;
        _config = config;
        _securityPolicy = securityPolicy;
        _jwt = jwt;
        _currentUser = currentUser;
        _audit = audit;
    }

    // ── Registration ─────────────────────────────────────────────────

    /// <summary>
    /// Returns credential creation options (challenge) for the browser to begin
    /// registering a new FIDO2 security key. Requires an authenticated session.
    /// </summary>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("register-options")]
    public async Task<IActionResult> RegisterOptions()
    {
        if (_fido2 == null)
            return BadRequest(new { error = "WebAuthn is not enabled on this server" });
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var user = await _db.Users.FindAsync(userId.Value);
        if (user == null)
            return NotFound(new { error = "User not found" });

        var existingKeys = await _db.Fido2Credentials
            .Where(c => c.UserId == userId.Value)
            .Select(c => new PublicKeyCredentialDescriptor(c.CredentialId))
            .ToListAsync();

        var fido2User = new Fido2User
        {
            Id = userId.Value.ToByteArray(),
            Name = user.Username,
            DisplayName = user.DisplayName ?? user.Username
        };

        // Require user verification on enrollment so only
        // UV-capable authenticators can be registered. Controlled by
        // SecurityPolicyEntity.RequireWebAuthnUserVerification.
        var secPolicy = await _securityPolicy.GetAsync();
        var uv = secPolicy.RequireWebAuthnUserVerification
            ? UserVerificationRequirement.Required
            : UserVerificationRequirement.Preferred;

        var options = _fido2.RequestNewCredential(new RequestNewCredentialParams
        {
            User = fido2User,
            ExcludeCredentials = existingKeys,
            AuthenticatorSelection = new AuthenticatorSelection
            {
                UserVerification = uv,
                ResidentKey = ResidentKeyRequirement.Preferred,
            },
        });

        // Store options in cache for verification during the register call
        var cacheKey = $"webauthn:reg:{userId.Value}";
        var optionsJson = options.ToJson();
        var webAuthnTtl = Math.Clamp(secPolicy.WebAuthnChallengeTtlSeconds, 30, 600);
        await _cache.SetStringAsync(cacheKey, optionsJson, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(webAuthnTtl)
        });

        // Return the FIDO2 library's own JSON, NOT Ok(options). The global
        // JsonStringEnumConverter (see StartModularCA) would otherwise stringify the WebAuthn
        // enums — alg -7 becomes "ES256", type becomes "PublicKey" — and the browser rejects
        // those options with NotSupportedError. optionsJson is the spec-correct serialization.
        return Content(optionsJson, "application/json");
    }

    /// <summary>
    /// Completes registering a security key or passkey with the browser's answer to the creation options.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The second of two steps, after <c>register-options</c>. Send as the body the credential
    /// the browser's <c>navigator.credentials.create()</c> returned, as JSON with its binary fields
    /// in base64url, within the security policy's WebAuthn challenge lifetime (30 to 600
    /// seconds); optionally name the key with the <c>deviceName</c> query parameter. The answer is
    /// <c>credentialId</c>, the id of the new key on the account, and a <c>message</c>; the
    /// registration is audited. From a session confined to factor setup
    /// (<c>mfaSetupRequired</c>), the registration also ends every session of the account, this
    /// one included, and the answer adds <c>signInAgain</c>: sign in again with the new key. The
    /// end is audited. 409 <c>MFA_SETUP_INTERRUPTED</c> when the account was written while the
    /// registration was being saved: nothing was saved; ask for new options and register again.
    /// </para>
    /// <para>
    /// With an authenticator app or another security key on the account, this needs step-up with
    /// one of them for <c>webauthn-register</c> in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp</c> without it). Without one this is the account's first such factor,
    /// allowed only in a session opened with a password: 403 with <c>requiresPasswordSignIn</c>
    /// for a session that began with a client certificate, which counts for neither.
    /// </para>
    /// <para>
    /// 400 when WebAuthn is not enabled, when the body is missing or malformed, when the options
    /// expired or were never asked for, and when the key's answer does not verify against them
    /// (a key already registered to any account included).
    /// </para>
    /// </remarks>
    /// <param name="deviceName">Optional: a name to tell the key apart.</param>
    /// <param name="mfaToken">The step-up token for <c>webauthn-register</c>, when the account has another factor.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("register")]
    [ProducesResponseType(typeof(WebAuthnRegistered), 200)]
    public async Task<IActionResult> Register([FromQuery] string? deviceName = null, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        if (_fido2 == null)
            return BadRequest(new { error = "WebAuthn is not enabled on this server" });
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        // Parse the attestation response manually (see Fido2JsonOptions) instead of via
        // [FromBody], so the FIDO2 enum/base64url converters apply and a malformed body yields a
        // clean 400 rather than the raw model-binding validation error ("$.type could not be
        // converted to PublicKeyCredentialType").
        AuthenticatorAttestationRawResponse? attestationResponse;
        try
        {
            using var reader = new System.IO.StreamReader(Request.Body, System.Text.Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            attestationResponse = System.Text.Json.JsonSerializer.Deserialize<AuthenticatorAttestationRawResponse>(body, Fido2JsonOptions);
        }
        catch (System.Text.Json.JsonException)
        {
            return BadRequest(new { error = "Malformed attestation response." });
        }
        if (attestationResponse is null)
            return BadRequest(new { error = "Attestation response is required." });

        var hasTotpPrecheck = await _db.TotpSecrets.AnyAsync(t => t.UserId == userId.Value && t.IsVerified);
        var hasWebAuthnPrecheck = await _db.Fido2Credentials.AnyAsync(c => c.UserId == userId.Value);
        if (await EnrollmentGate.RefusalAsync(_cache, HttpContext, hasTotpPrecheck || hasWebAuthnPrecheck, mfaToken, StepUpOps.WebAuthnRegister) is { } refused)
            return refused;

        var cacheKey = $"webauthn:reg:{userId.Value}";
        var optionsJson = await _cache.GetStringAsync(cacheKey);
        if (string.IsNullOrEmpty(optionsJson))
            return BadRequest(new { error = "Registration session expired or not found. Request new options first." });

        var options = CredentialCreateOptions.FromJson(optionsJson);

        // Callback to check whether this credential ID is already registered
        IsCredentialIdUniqueToUserAsyncDelegate credentialIdUniqueCallback = async (args, ct) =>
        {
            var exists = await _db.Fido2Credentials.AnyAsync(
                c => c.CredentialId == args.CredentialId, ct);
            return !exists;
        };

        RegisteredPublicKeyCredential result;
        try
        {
            result = await _fido2.MakeNewCredentialAsync(new MakeNewCredentialParams
            {
                AttestationResponse = attestationResponse,
                OriginalOptions = options,
                IsCredentialIdUniqueToUserCallback = credentialIdUniqueCallback
            }, HttpContext.RequestAborted);
        }
        catch (Fido2VerificationException ex)
        {
            return BadRequest(new { error = $"Security key could not be verified: {ex.Message}" });
        }

        var credential = new Fido2CredentialEntity
        {
            UserId = userId.Value,
            CredentialId = result.Id,
            PublicKey = result.PublicKey,
            SignCount = result.SignCount,
            DeviceName = deviceName,
            RegisteredAt = DateTime.UtcNow
        };

        _db.Fido2Credentials.Add(credential);

        // Mark MFA enrollment timestamp if this is the user's first MFA method
        var userEntity = await _db.Users.FindAsync(userId.Value);
        if (userEntity != null && userEntity.MfaEnrolledAt == null)
        {
            userEntity.MfaEnrolledAt = DateTime.UtcNow;
        }

        var sessionsEnded = await EnrollmentGate.EndSessionsBeforeSaveAsync(_db, HttpContext, userId.Value);
        await _currentUser.EnsureLoadedAsync();
        var interrupted = await EnrollmentGate.SaveEnrollmentAsync(_db, _audit, HttpContext, userId.Value, _currentUser.User?.Username, SignInFactors.WebAuthn);

        // Clean up the registration session: its challenge is spent either way.
        await _cache.RemoveAsync(cacheKey);
        if (interrupted != null)
            return interrupted;

        await _audit.LogAsync(
            Shared.Enums.AuditActionType.UserUpdated,
            userId.Value,
            _currentUser.User?.Username,
            details: new { Action = "WebAuthnCredentialRegistered", DeviceName = deviceName, CredentialId = credential.Id },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        if (sessionsEnded)
            await EnrollmentGate.AfterSessionsEndedAsync(_cache, _audit, HttpContext, userId.Value, _currentUser.User?.Username, SignInFactors.WebAuthn);

        return Ok(new
        {
            credentialId = credential.Id,
            message = sessionsEnded ? "Security key registered successfully. " + EnrollmentGate.SignInAgainMessage : "Security key registered successfully",
            signInAgain = sessionsEnded ? true : (bool?)null,
        });
    }

    // ── Assertion (login 2FA) ────────────────────────────────────────

    /// <summary>
    /// Starts the security key step of a sign-in and returns the options for the browser's WebAuthn call.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send the <c>mfaToken</c> the first step of the sign-in returned (by password or by client
    /// certificate); no access token is needed. The answer is the WebAuthn request options (a
    /// challenge and the account's registered keys), as the browser's
    /// <c>navigator.credentials.get</c> takes them. Sign the challenge with one of the keys and
    /// send the result to <c>webauthn/assertion</c> before the security policy's challenge
    /// lifetime runs out (120 seconds unless changed, held between 30 and 600). The options ask
    /// for user verification (the key's PIN or biometric) unless the security policy turns that
    /// requirement off. When a security key is the only second factor sign-in offers, sign-in
    /// already returns these options as <c>assertionOptions</c>.
    /// </para>
    /// <para>
    /// 400 when WebAuthn is not enabled, the token is missing, or the account has no security
    /// key; 401 when the <c>mfaToken</c> is unknown or expired.
    /// </para>
    /// </remarks>
    [AllowAnonymous]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("assertion-options")]
    public async Task<IActionResult> GetAssertionOptionsForUser([FromBody] WebAuthnAssertionOptionsRequest request)
    {
        if (_fido2 == null)
            return BadRequest(new { error = "WebAuthn is not enabled on this server" });
        if (string.IsNullOrWhiteSpace(request.MfaToken))
            return BadRequest(new { error = "MFA token is required" });

        var pending = await ModularCA.Auth.Utils.PendingMfaToken.PeekAsync(_cache, request.MfaToken);
        if (pending == null)
            return Unauthorized(new { error = "MFA token expired or invalid" });
        var userId = pending.Value.UserId;

        var user = await _db.Users.FindAsync(userId);
        if (user == null)
            return BadRequest(new { error = "Authentication failed" });

        var existingKeys = await _db.Fido2Credentials
            .Where(c => c.UserId == user.Id)
            .Select(c => new PublicKeyCredentialDescriptor(c.CredentialId))
            .ToListAsync();

        if (!existingKeys.Any())
            return BadRequest(new { error = "No security keys registered for this user" });

        // Login-flow assertion also honors the require-UV
        // posture; falls back to Preferred when the operator opts out.
        var loginSecPolicy = await _securityPolicy.GetAsync();
        var loginUv = loginSecPolicy.RequireWebAuthnUserVerification
            ? UserVerificationRequirement.Required
            : UserVerificationRequirement.Preferred;

        var options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = existingKeys,
            UserVerification = loginUv
        });

        // Store options in cache keyed by the user for verification during the assertion call
        var cacheKey = $"webauthn:assert:{user.Id}";
        var optionsJson = options.ToJson();
        var loginWebAuthnTtl = Math.Clamp(loginSecPolicy.WebAuthnChallengeTtlSeconds, 30, 600);
        await _cache.SetStringAsync(cacheKey, optionsJson, new DistributedCacheEntryOptions
        {
            AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(loginWebAuthnTtl)
        });

        // Return the library's spec-correct JSON, not Ok(options) — the global
        // JsonStringEnumConverter mangles the WebAuthn enums into strings the browser rejects.
        return Content(optionsJson, "application/json");
    }

    /// <summary>
    /// Completes a sign-in with a security key and returns the session's tokens.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send the <c>mfaToken</c> from the first step of the sign-in with the browser's answer to
    /// the challenge from <c>webauthn/assertion-options</c> (or from sign-in's
    /// <c>assertionOptions</c>) as <c>assertionResponse</c>. No access token is needed. The answer
    /// is the same as a sign-in without a second factor: <c>token</c>, <c>expiresAt</c>,
    /// <c>refreshToken</c>, <c>idleTimeoutMinutes</c> and <c>dpopBound</c>. A <c>DPoP</c> proof
    /// header binds the session to its key, as at sign-in. A session starts with the account's
    /// default badge when it has one.
    /// </para>
    /// <para>
    /// A failed attempt can be retried against the same options; one signed challenge completes
    /// one sign-in. An account may make as many attempts in 15 minutes as the security policy's
    /// step-up failure count allows (5 unless changed), however many times it signs in again;
    /// after that, 429. A key not registered to the account or a signature that does not verify
    /// also counts as a failed sign-in, which locks the account at the security policy's
    /// threshold, as a wrong password does; the count clears when the second factor succeeds.
    /// </para>
    /// <para>
    /// 400 when WebAuthn is not enabled, the body or token is missing or malformed, the options
    /// have run out (ask for new ones), or the sign-in was started without the user verification
    /// the security policy requires (sign in again); 401 when the <c>mfaToken</c> is unknown,
    /// expired or already used, the key is not the account's, the signature does not verify, or
    /// the challenge was already used, and when the account's sessions were ended after the
    /// sign-in began or while it completes (the user signs in again); 403 when the account is disabled or locked, checked before
    /// the signature and again before the session is issued, and 403 when the first factor was a
    /// client certificate that no longer counts (revoked, expired, or stopped by a CA above it).
    /// </para>
    /// </remarks>
    [AllowAnonymous]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("assertion")]
    [ProducesResponseType(typeof(LoginResponse), 200)]
    public async Task<IActionResult> VerifyAssertion()
    {
        if (_fido2 == null)
            return BadRequest(new { error = "WebAuthn is not enabled on this server" });

        // Parse manually (see Fido2JsonOptions) rather than via [FromBody]: the global
        // JsonStringEnumConverter would otherwise fail to read the nested assertion response's
        // "type":"public-key", producing a raw model-binding 400.
        WebAuthnAssertionRequest? request;
        try
        {
            using var reader = new System.IO.StreamReader(Request.Body, System.Text.Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            request = System.Text.Json.JsonSerializer.Deserialize<WebAuthnAssertionRequest>(body, Fido2JsonOptions);
        }
        catch (System.Text.Json.JsonException)
        {
            return BadRequest(new { error = "Malformed assertion response." });
        }
        if (request is null)
            return BadRequest(new { error = "Assertion response is required." });

        // MFA token is required — username-only fallback removed to ensure
        // the caller has completed password authentication before WebAuthn assertion.
        string? mfaToken = request.MfaToken;
        if (string.IsNullOrWhiteSpace(mfaToken))
            return BadRequest(new { error = "MFA token is required" });

        // Read MFA token but don't consume yet — consumed on success to allow retry on failure
        var pending = await ModularCA.Auth.Utils.PendingMfaToken.PeekAsync(_cache, mfaToken);
        if (pending == null)
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        var parsedId = pending.Value.UserId;

        var verifySecPolicy = await _securityPolicy.GetAsync();
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        Shared.Entities.UserEntity? user = await _db.Users.FindAsync(parsedId);

        if (user == null)
            return Unauthorized(new { error = "Invalid credentials" });

        // A locked account is refused before the assertion is looked at.
        if (AccountStateGate.IsBlocked(user, out var blockedBefore))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedBefore, Flow = "webauthn-verify" },
                success: false);
            return StatusCode(403, new { error = AccountStateGate.ClientMessage });
        }

        if (!await SecondFactorAttempts.TryTakeAsync(_cache, _replayGuard, SignInFactors.WebAuthn, user.Id,
                Math.Max(1, verifySecPolicy.StepUpFailureThreshold), LoginAttemptWindow, HttpContext.RequestAborted))
        {
            // The pending token is left alone: a request over the limit must not cancel one in
            // flight that took a slot, and wrong codes also count toward the account lockout.
            MetricsService.AuthMfaVerificationFailuresTotal.WithLabels("webauthn", "lockout").Inc();
            return StatusCode(429, new { error = "Too many failed WebAuthn attempts. Please log in again." });
        }

        var cacheKey = $"webauthn:assert:{user.Id}";
        var optionsJson = await _cache.GetStringAsync(cacheKey);
        if (string.IsNullOrEmpty(optionsJson))
            return BadRequest(new { error = "Assertion session expired or not found. Request new options first." });

        var assertionOpts = Fido2NetLib.AssertionOptions.FromJson(optionsJson);

        // Fido2 enforces user verification only when the ORIGINAL options asked for Required, so
        // the posture is checked against the options, wherever they were issued: the login
        // endpoint used to issue its own with Preferred, and options cached before the policy was
        // tightened would otherwise still verify without UV.
        if (!WebAuthnPosture.OptionsMeetPolicy(assertionOpts, (await _securityPolicy.GetAsync()).RequireWebAuthnUserVerification))
        {
            await _cache.RemoveAsync(cacheKey);
            return BadRequest(new { error = "This sign-in was started without user verification, which the security policy requires. Sign in again." });
        }

        // Find the credential in our database by matching the raw credential ID bytes
        var assertionCredIdBytes = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlDecode(request.AssertionResponse.Id);
        var allUserCreds = await _db.Fido2Credentials
            .Where(c => c.UserId == user.Id)
            .ToListAsync();

        var storedCredential = allUserCreds
            .FirstOrDefault(c => c.CredentialId.AsSpan().SequenceEqual(assertionCredIdBytes));

        if (storedCredential == null)
        {
            await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "security key", sourceIp);
            MetricsService.AuthMfaVerificationFailuresTotal.WithLabels("webauthn", "unknown_credential").Inc();
            return Unauthorized(new { error = "Unknown credential" });
        }

        // Callback to check that the credential belongs to the expected user
        IsUserHandleOwnerOfCredentialIdAsync userHandleCallback = async (args, ct) =>
        {
            var matchingCreds = await _db.Fido2Credentials
                .Where(c => c.UserId == user.Id)
                .ToListAsync(ct);
            var match = matchingCreds.FirstOrDefault(c => c.CredentialId.SequenceEqual(args.CredentialId));
            if (match == null) return false;
            return match.UserId.ToByteArray().SequenceEqual(args.UserHandle);
        };

        VerifyAssertionResult result;
        try
        {
            result = await _fido2.MakeAssertionAsync(new MakeAssertionParams
            {
                AssertionResponse = request.AssertionResponse,
                OriginalOptions = assertionOpts,
                StoredPublicKey = storedCredential.PublicKey,
                StoredSignatureCounter = storedCredential.SignCount,
                IsUserHandleOwnerOfCredentialIdCallback = userHandleCallback
            }, HttpContext.RequestAborted);
        }
        catch (Fido2VerificationException ex)
        {
            await SignInFailures.CountAsync(_db, user, _securityPolicy, _notifications, "security key", sourceIp);

            Log.Warning(ex, "WebAuthn assertion verification failed for user {UserId} (failed sign-ins {FailCount})",
                user.Id, user.FailedLoginAttempts);
            MetricsService.AuthMfaVerificationFailuresTotal.WithLabels("webauthn", "verification_failed").Inc();
            return Unauthorized(new { error = "WebAuthn verification failed. Contact administrator if the problem persists." });
        }

        // When RequireWebAuthnUserVerification is true, the options were checked above
        // to carry UserVerification=Required, so
        // MakeAssertionAsync's internal validator already throws when UV was not
        // satisfied. The catch block above handles that case — no extra branch
        // needed here.

        // The verification above is not single-use: every concurrent request carrying the same
        // signed assertion passes it, and a sign counter does not tell them apart (many
        // authenticators report zero). The two atomic claims decide: one per challenge, then one
        // per pending-MFA token, so exactly one request goes on to issue a session.
        if (!await MfaSingleUse.TryClaimWebAuthnChallengeAsync(_replayGuard, assertionOpts.Challenge))
        {
            MetricsService.AuthMfaVerificationFailuresTotal.WithLabels("webauthn", "challenge_replayed").Inc();
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = "webauthn_challenge_already_used", Flow = "webauthn-verify" },
                success: false);
            return Unauthorized(new { error = "This security key challenge has already been used. Sign in again." });
        }
        if (await ModularCA.Auth.Utils.PendingMfaToken.ConsumeAsync(_cache, _replayGuard, mfaToken) == null)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.MfaTokenInvalid,
                user.Id, user.Username,
                targetEntityType: "User",
                targetEntityId: user.Id.ToString(),
                sourceIp: sourceIp,
                success: false,
                errorMessage: "MFA token already consumed or expired");
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

        // Update the sign count to detect cloned authenticators
        storedCredential.SignCount = result.SignCount;
        storedCredential.LastUsedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        // Clean up the assertion session
        await _cache.RemoveAsync(cacheKey);

        await SecondFactorAttempts.ResetAsync(_cache, SignInFactors.WebAuthn, user.Id, LoginAttemptWindow);

        MetricsService.AuthMfaVerificationsTotal.WithLabels("webauthn").Inc();

        // 2FA is complete; issue the JWT.
        // Re-check account state at issuance. The gate ran when AuthController.Login minted the
        // MFA token, but that was up to MfaSessionTtlSeconds ago (clamped to 900s) — long enough
        // for an administrator to disable or lock the account while its owner is part-way through
        // MFA. Completing the second factor must not resurrect a session the operator just took
        // away.
        await _db.Entry(user).ReloadAsync();
        if (AccountStateGate.IsBlocked(user, out var blockedAtIssue))
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserLoginFailed,
                user.Id, user.Username,
                sourceIp: sourceIp,
                details: new { Reason = blockedAtIssue, Flow = "webauthn-verify" },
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
                details: new { Reason = "sessions_ended_since_first_factor", Flow = "webauthn-verify" },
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
                details: new { Reason = "mtls_first_factor_unusable", Flow = "webauthn-verify", pending.Value.CredentialId },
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
        var factors = SignInFactors.Of(pending.Value.FirstFactor, SignInFactors.WebAuthn);
        var (Token, ExpiresAt) = _jwt.GenerateToken(user, groups, sourceIp, badge: defaultBadge, factors: factors);
        var userAgentHash = ModularCA.Auth.Utils.FingerprintUtil.ComputeUserAgentHash(Request.Headers.UserAgent.ToString());
        var refreshToken = _jwt.GenerateRefreshToken(user.Id, sourceIp, (await _securityPolicy.GetAsync()).MaxSessionLifetimeHours, userAgentHash,
            await HttpContext.RequestServices.GetRequiredService<ModularCA.Auth.Services.IDpopProofService>().GetValidatedJktAsync(HttpContext),
            factors: factors, sessionEndTag: ModularCA.Auth.Utils.SessionEndTag.Of(user.SessionsNotValidBefore));
        refreshToken.AccessBadgeId = defaultBadge?.Id;
        // Plaintext goes to the client; DB stores the hash.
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
                details: new { Reason = "account_changed_during_sign_in", Flow = "webauthn-verify" },
                success: false);
            return Unauthorized(new { error = "MFA token is invalid or expired" });
        }

        // Enforce concurrent session limit
        if (verifySecPolicy.MaxConcurrentSessions > 0)
        {
            var activeTokens = await _db.RefreshTokens
                .Where(t => t.UserId == user.Id && !t.IsRevoked && t.ExpiresAt > DateTime.UtcNow)
                .OrderByDescending(t => t.CreatedAt)
                .ToListAsync();

            if (activeTokens.Count > verifySecPolicy.MaxConcurrentSessions)
            {
                var tokensToRevoke = activeTokens.Skip(verifySecPolicy.MaxConcurrentSessions);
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
            details: new { TwoFactor = "WebAuthn" });

        return Ok(new LoginResponse
        {
            Token = Token,
            ExpiresAt = ExpiresAt,
            RefreshToken = refreshPlaintext,
            IdleTimeoutMinutes = ModularCA.Shared.Utils.SessionIdle.Effective((await _securityPolicy.GetAsync()).SessionIdleTimeoutMinutes),
            DpopBound = LoginResponse.BoundTo(refreshToken.CnfJkt)
        });
    }

    // ── Credential management ────────────────────────────────────────

    /// <summary>
    /// Lists all registered FIDO2 credentials for the authenticated user.
    /// </summary>
    [Authorize]
    [HttpGet("credentials")]
    [ProducesResponseType(typeof(List<WebAuthnOwnCredential>), 200)]
    public async Task<IActionResult> ListCredentials()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        var credentials = await _db.Fido2Credentials
            .Where(c => c.UserId == userId.Value)
            .Select(c => new
            {
                c.Id,
                c.DeviceName,
                c.RegisteredAt,
                c.LastUsedAt
            })
            .OrderByDescending(c => c.RegisteredAt)
            .ToListAsync();

        return Ok(credentials);
    }

    /// <summary>
    /// Removes a registered FIDO2 credential by its identifier.
    /// Requires a valid step-up MFA token via X-MFA-Token header.
    /// Blocks removal if this is the user's only remaining MFA method. Removes the credential and
    /// ends every session of the account (the current one included) in one save, as revoking an
    /// mTLS credential does, since a session does not record which credential opened it; the
    /// ending is audited as <c>UserSessionsEnded</c>.
    /// </summary>
    /// <param name="id">The credential to remove; it must belong to the caller.</param>
    /// <param name="mfaToken">The step-up token for <c>webauthn-delete</c> on this credential.</param>
    [Authorize]
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpDelete("credentials/{id:guid}")]
    [ProducesResponseType(typeof(AuthMessage), 200)]
    public async Task<IActionResult> DeleteCredential(Guid id, [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        // Require step-up MFA verification
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.WebAuthnDelete, id.ToString()))
            return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

        var credential = await _db.Fido2Credentials
            .FirstOrDefaultAsync(c => c.Id == id && c.UserId == userId.Value);

        if (credential == null)
            return NotFound(new { error = "Credential not found" });

        // Prevent removal of last MFA method
        var webAuthnCount = await _db.Fido2Credentials.CountAsync(c => c.UserId == userId.Value);
        var hasTotp = await _db.TotpSecrets.AnyAsync(t => t.UserId == userId.Value && t.IsVerified);
        var hasActiveMtls = await _db.MtlsCredentials.Where(await ModularCA.Core.Helpers.MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow)).AnyAsync(c => c.UserId == userId.Value);
        if (webAuthnCount <= 1 && !hasTotp && !hasActiveMtls)
            return StatusCode(409, new { error = "Cannot remove your only MFA method. Set up TOTP, register another security key, or enroll an mTLS certificate first." });

        _db.Fido2Credentials.Remove(credential);

        // Refresh tokens do not record the credential that opened them, so every session ends,
        // as it does when an mTLS credential is revoked.
        var now = DateTime.UtcNow;
        var ended = await ModularCA.Core.Helpers.UserSessionTermination.EndAllSessionsAsync(_db, [userId.Value], now);
        await _db.SaveChangesAsync();
        await ModularCA.Core.Helpers.UserSessionTermination.InvalidateStampCacheAsync(_cache, [userId.Value]);

        // Emit the dedicated MfaWebAuthnRemoved action type
        // with the source IP so MFA removal detection rules can key off the action
        // enum instead of parsing DetailsJson.
        await _currentUser.EnsureLoadedAsync();
        await _audit.LogAsync(
            Shared.Enums.AuditActionType.MfaWebAuthnRemoved,
            userId.Value,
            _currentUser.User?.Username,
            targetEntityType: "User",
            targetEntityId: userId.Value.ToString(),
            details: new { Action = "WebAuthnCredentialRemoved", CredentialId = id, DeviceName = credential.DeviceName },
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        foreach (var e in ended)
        {
            await _audit.LogAsync(
                Shared.Enums.AuditActionType.UserSessionsEnded,
                userId.Value,
                _currentUser.User?.Username,
                targetEntityType: "User",
                targetEntityId: e.UserId.ToString(),
                details: new { reason = "webauthn_credential_removed", credentialId = id, refreshTokensRevoked = e.RefreshTokensRevoked },
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
        }

        return Ok(new { message = "Credential removed. Every session of this account has been signed out; sign in again." });
    }
}

/// <summary>
/// Request body for starting the security key step of a sign-in.
/// </summary>
public class WebAuthnAssertionOptionsRequest
{
    /// <summary>The <c>mfaToken</c> the first step of the sign-in returned.</summary>
    public string MfaToken { get; set; } = string.Empty;
}

/// <summary>
/// Request body for completing a sign-in with a security key.
/// </summary>
public class WebAuthnAssertionRequest
{
    /// <summary>The <c>mfaToken</c> the first step of the sign-in returned.</summary>
    public string? MfaToken { get; set; }

    /// <summary>What the browser's WebAuthn call returned for the sign-in's challenge.</summary>
    public AuthenticatorAssertionRawResponse AssertionResponse { get; set; } = default!;
}

/// <summary>The answer to a security key or passkey registered on the caller's account.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CredentialId">The id of the new key on the account, as the credential list and removal use it.</param>
/// <param name="Message">A confirmation to show the user.</param>
/// <param name="SignInAgain">True when the registration came from a session confined to factor setup and ended every session of the account: sign in again with the new key.</param>
public sealed record WebAuthnRegistered(Guid CredentialId, string Message, bool? SignInAgain);

/// <summary>One security key or passkey registered on the caller's account.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="Id">The key's id on the account.</param>
/// <param name="DeviceName">The name given at registration; null when none was given.</param>
/// <param name="RegisteredAt">When the key was registered (UTC).</param>
/// <param name="LastUsedAt">When the key last signed a challenge (UTC); null when never.</param>
public sealed record WebAuthnOwnCredential(Guid Id, string? DeviceName, DateTime RegisteredAt, DateTime? LastUsedAt);
