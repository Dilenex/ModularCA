using System.Security.Claims;
using ModularCA.API.Services;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Fido2NetLib;
using Fido2NetLib.Objects;
using ModularCA.Auth.Interfaces;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using Serilog;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// Step-up MFA verification for sensitive operations.
/// Authenticated users must re-verify their identity via TOTP or WebAuthn before
/// performing high-risk actions such as changing passwords or modifying MFA methods.
/// Tokens are scoped to a specific operation and target — a token issued for
/// <c>delete-user:abc</c> cannot be used for <c>revoke-ca:xyz</c>.
/// <para>
/// Tokens are also bound to the issuing JWT's <c>jti</c>
/// claim, so a leaked step-up token cannot be replayed from a different session
/// even if the attacker has a valid JWT for the same user.
/// </para>
/// A client certificate never satisfies step-up, for any operation: <c>verify-stepup/mtls</c>
/// refuses every request (<see cref="VerifyStepUpMtls"/>), and every token records the method that
/// verified it, so a token a certificate authorized before this rule cannot be spent
/// (<see cref="ValidateStepUpTokenAsync(IDistributedCache, ModularCA.Auth.Services.IReplayGuard, Guid, string?, string?, string, string?)"/>).
/// </summary>
[ApiController]
[Route("api/v1/auth/mfa")]
[Route("auth/mfa")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class MfaStepUpController : ControllerBase
{
    private readonly ModularCADbContext _db;
    private readonly IDistributedCache _cache;
    private readonly ICurrentUserService _currentUser;
    private readonly IAuditService _audit;
    private readonly IFido2? _fido2;

    /// <summary>
    /// How far the clock of the device showing a TOTP code may differ from this host's, in either
    /// direction, for a step-up verification. Half a step: at any instant at most two codes are
    /// accepted, the current one and the neighbour nearer in time.
    /// </summary>
    internal static readonly TimeSpan StepUpTotpTolerance = TimeSpan.FromSeconds(15);

    // FIDO2 assertion responses must be deserialized with plain web JSON defaults, not the app's
    // MVC options: the global JsonStringEnumConverter (StartModularCA) outranks the FIDO2 types'
    // own [JsonConverter] attributes and fails to read "type":"public-key". See WebAuthnController.
    private static readonly System.Text.Json.JsonSerializerOptions Fido2JsonOptions =
        new(System.Text.Json.JsonSerializerDefaults.Web);
    private readonly IDataProtector _protector;
    private readonly SystemConfig _config;
    private readonly ISecurityPolicyService _securityPolicy;
    private readonly ModularCA.Auth.Services.IReplayGuard _replayGuard;

    /// <summary>
    /// Initializes a new instance of the <see cref="MfaStepUpController"/> class.
    /// IFido2 is only injected when WebAuthn is enabled. <paramref name="replayGuard"/> makes a TOTP
    /// time step and a WebAuthn challenge single-use under concurrency (<see cref="ModularCA.Auth.Utils.MfaSingleUse"/>).
    /// </summary>
    public MfaStepUpController(
        ModularCADbContext db,
        IDistributedCache cache,
        ICurrentUserService currentUser,
        IAuditService audit,
        IDataProtectionProvider dataProtection,
        SystemConfig config,
        ISecurityPolicyService securityPolicy,
        ModularCA.Auth.Services.IReplayGuard replayGuard,
        IFido2? fido2 = null)
    {
        _replayGuard = replayGuard;
        _db = db;
        _cache = cache;
        _currentUser = currentUser;
        _audit = audit;
        _fido2 = fido2;
        _protector = dataProtection.CreateProtector("TotpSecret");
        _config = config;
        _securityPolicy = securityPolicy;
    }

    /// <summary>
    /// The effective WebAuthn user-verification requirement
    /// for this deployment. Driven by <c>SecurityPolicyEntity.RequireWebAuthnUserVerification</c>.
    /// </summary>
    private async Task<UserVerificationRequirement> GetEffectiveUserVerificationAsync()
    {
        var policy = await _securityPolicy.GetAsync();
        return policy.RequireWebAuthnUserVerification
            ? UserVerificationRequirement.Required
            : UserVerificationRequirement.Preferred;
    }

    /// <summary>
    /// Effective WebAuthn challenge TTL (seconds) from policy,
    /// clamped to a sane range so a misconfiguration cannot trivially disable the
    /// ceremony.
    /// </summary>
    private async Task<int> GetWebAuthnChallengeTtlSecondsAsync()
    {
        var policy = await _securityPolicy.GetAsync();
        return Math.Clamp(policy.WebAuthnChallengeTtlSeconds, 30, 600);
    }

    /// <summary>
    /// Verifies an authenticator app code and returns a step-up token for one operation.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Send the code with the operation the token is for (a step-up operation name such as
    /// <c>revoke-cert</c> or <c>delete-user</c>) and, when the operation acts on one thing, its id
    /// as <c>targetId</c>. To cover a batch with one verification, send <c>targetIds</c> instead:
    /// at most 100 ids, none blank, never together with <c>targetId</c>; the token is then good
    /// once for each.
    /// </para>
    /// <para>
    /// The answer carries <c>mfaToken</c>, <c>expiresInSeconds</c>, <c>operation</c>,
    /// <c>targetId</c> and <c>targetCount</c>. Send the token in the <c>X-MFA-Token</c> header of
    /// the guarded call. It works only for that operation and target, only from the session that
    /// asked for it, and only once, and it lasts as long as the security policy's step-up token
    /// lifetime (90 seconds unless changed, held between 30 and 300).
    /// </para>
    /// <para>
    /// One code gives one token: a code already used, for step-up or to sign in, is refused. The
    /// device's clock may differ from the server's by up to 15 seconds either way. 400 when the
    /// code or operation is missing, the operation is not a step-up operation
    /// (<c>invalid_step_up_operation</c>), the target list breaks the rules above, or the account
    /// has no authenticator app; 401 for a wrong or reused code; 429 once the security policy's
    /// count of failed step-up verifications is reached (5 unless changed), until its window
    /// (5 minutes unless changed) passes without another failure. Success and failure are
    /// audited with the caller's address.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify-stepup/totp")]
    [ProducesResponseType(typeof(StepUpTokenIssued), 200)]
    public async Task<IActionResult> VerifyStepUpTotp([FromBody] StepUpTotpRequest request)
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        if (string.IsNullOrWhiteSpace(request.Code))
            return BadRequest(new { error = "TOTP code is required" });

        if (string.IsNullOrWhiteSpace(request.Operation))
            return BadRequest(new { error = "Operation is required (e.g., 'delete-user', 'revoke-ca')" });

        // Enforce the canonical allow-list at issuance time.
        if (!StepUpOps.All.Contains(request.Operation))
            return BadRequest(new { error = "invalid_step_up_operation", operation = request.Operation });

        if (TargetListError(request.TargetId, request.TargetIds) is { } targetListError)
            return BadRequest(new { error = targetListError });

        // Per-user step-up failure counter. Before any verification
        // attempt, check the sliding-window bucket — if the user is locked out, refuse
        // fast and emit an audit event so SIEM can alert.
        if (await IsStepUpLockedOutAsync(userId.Value))
        {
            await LogStepUpFailureAsync(userId.Value, "TOTP", request.Operation, request.TargetId, "locked_out");
            return StatusCode(429, new { error = "Too many step-up verification failures. Try again in a few minutes." });
        }

        var totpSecret = await _db.TotpSecrets
            .FirstOrDefaultAsync(t => t.UserId == userId.Value && t.IsVerified);

        if (totpSecret == null)
            return BadRequest(new { error = "No TOTP secret configured" });

        var secret = GetDecryptedSecret(totpSecret);
        // Step-up allows the clocks to differ by StepUpTotpTolerance in either direction, where
        // sign-in allows a whole step each way. Accepting the current step alone refused a
        // correct code whenever the two clocks sat on opposite sides of a step boundary: a host
        // five seconds fast refused one code in six.
        var (valid, timeStep) = TotpController.VerifyTotpCodeWithin(secret, request.Code, totpSecret.LastUsedTimeStep, StepUpTotpTolerance, DateTimeOffset.UtcNow);
        var replayed = valid && !await ModularCA.Auth.Utils.MfaSingleUse.TryClaimTotpStepAsync(_replayGuard, userId.Value, timeStep);
        if (!valid || replayed)
        {
            await RecordStepUpFailureAsync(userId.Value);
            await LogStepUpFailureAsync(userId.Value, "TOTP", request.Operation, request.TargetId, replayed ? "replayed_code" : "invalid_code");
            return Unauthorized(new { error = TotpController.CodeRefusedMessage });
        }

        totpSecret.LastUsedTimeStep = timeStep;
        totpSecret.LastUsedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        // Success — clear any outstanding failure bucket.
        await _cache.RemoveAsync(StepUpFailKey(userId.Value));

        var jti = ExtractJti(User);
        var stepUpToken = await IssueStepUpTokenAsync(StepUpMethodTotp, userId.Value, jti, request.Operation, request.TargetId, request.TargetIds);
        var ttl = await GetEffectiveStepUpTtlSecondsAsync();

        await _audit.LogAsync(
            AuditActionType.MfaStepUpVerified,
            userId.Value,
            ActorUsername,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            details: new { Method = "TOTP", request.Operation, request.TargetId, request.TargetIds });

        return Ok(new { mfaToken = stepUpToken, expiresInSeconds = ttl, operation = request.Operation, targetId = request.TargetId, targetCount = request.TargetIds?.Count });
    }

    /// <summary>
    /// Starts a security key step-up and returns the options for the browser's WebAuthn call.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer is the WebAuthn request options (a challenge and the caller's registered keys),
    /// as the browser's <c>navigator.credentials.get</c> takes them. Sign the challenge with one
    /// of the keys and send the result to <c>verify-stepup/webauthn</c> before the security
    /// policy's challenge lifetime runs out (120 seconds unless changed, held between 30 and 600).
    /// The options ask for user verification (the key's PIN or biometric) unless the security
    /// policy turns that requirement off.
    /// </para>
    /// <para>400 when WebAuthn is not enabled or the account has no security key.</para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify-stepup/webauthn-options")]
    public async Task<IActionResult> StepUpWebAuthnOptions()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        if (_fido2 == null)
            return BadRequest(new { error = "WebAuthn is not enabled" });

        var existingKeys = await _db.Fido2Credentials
            .Where(c => c.UserId == userId.Value)
            .Select(c => new PublicKeyCredentialDescriptor(c.CredentialId))
            .ToListAsync();

        if (!existingKeys.Any())
            return BadRequest(new { error = "No security keys registered" });

        var options = _fido2.GetAssertionOptions(new GetAssertionOptionsParams
        {
            AllowedCredentials = existingKeys,
            // Require user-verification (PIN/biometric) for step-up
            // unless the operator explicitly opted out via policy.
            UserVerification = await GetEffectiveUserVerificationAsync()
        });

        await _cache.SetStringAsync($"mfa-stepup:assert:{userId.Value}", options.ToJson(),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(await GetWebAuthnChallengeTtlSecondsAsync()) });

        // Return the FIDO2 library's own JSON rather than Ok(options): the global
        // JsonStringEnumConverter would stringify the WebAuthn enums (alg/type) into values
        // the browser rejects with NotSupportedError. See WebAuthnController for detail.
        return Content(options.ToJson(), "application/json");
    }

    /// <summary>
    /// Verifies a security key's signature and returns a step-up token for one operation.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Ask <c>verify-stepup/webauthn-options</c> first and send the browser's answer to that
    /// challenge as <c>assertionResponse</c>, with the operation and target exactly as for an
    /// authenticator app code (<c>operation</c>, then <c>targetId</c> or up to 100
    /// <c>targetIds</c>). The answer, and how the token is used, are the same as there.
    /// </para>
    /// <para>
    /// One signed challenge gives one token. 400 for a malformed body, a missing or unknown
    /// operation (<c>invalid_step_up_operation</c>), a target list that breaks the rules, WebAuthn
    /// not enabled, or options that have run out (ask for new ones); 401 for a key not registered
    /// to the caller, a signature that does not verify, or a challenge already used; 429 once the
    /// security policy's count of failed step-up verifications is reached. Success and failure are
    /// audited with the caller's address.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify-stepup/webauthn")]
    [ProducesResponseType(typeof(StepUpTokenIssued), 200)]
    public async Task<IActionResult> VerifyStepUpWebAuthn()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        if (_fido2 == null)
            return BadRequest(new { error = "WebAuthn is not enabled" });

        // Parse manually (see Fido2JsonOptions) rather than via [FromBody] so the nested
        // assertion response's "type":"public-key" deserializes instead of failing model binding.
        StepUpWebAuthnRequest? request;
        try
        {
            using var reader = new System.IO.StreamReader(Request.Body, System.Text.Encoding.UTF8);
            var body = await reader.ReadToEndAsync();
            request = System.Text.Json.JsonSerializer.Deserialize<StepUpWebAuthnRequest>(body, Fido2JsonOptions);
        }
        catch (System.Text.Json.JsonException)
        {
            return BadRequest(new { error = "Malformed assertion response." });
        }
        if (request is null)
            return BadRequest(new { error = "Assertion response is required." });

        if (string.IsNullOrWhiteSpace(request.Operation))
            return BadRequest(new { error = "Operation is required" });

        // Enforce the canonical allow-list at issuance time.
        if (!StepUpOps.All.Contains(request.Operation))
            return BadRequest(new { error = "invalid_step_up_operation", operation = request.Operation });

        if (TargetListError(request.TargetId, request.TargetIds) is { } targetListError)
            return BadRequest(new { error = targetListError });

        // Per-user failure counter applies to WebAuthn step-up too.
        if (await IsStepUpLockedOutAsync(userId.Value))
        {
            await LogStepUpFailureAsync(userId.Value, "WebAuthn", request.Operation, request.TargetId, "locked_out");
            return StatusCode(429, new { error = "Too many step-up verification failures. Try again in a few minutes." });
        }

        var cacheKey = $"mfa-stepup:assert:{userId.Value}";
        var optionsJson = await _cache.GetStringAsync(cacheKey);
        if (string.IsNullOrEmpty(optionsJson))
            return BadRequest(new { error = "Step-up assertion session expired. Request new options first." });

        var assertionOpts = AssertionOptions.FromJson(optionsJson);

        // Find the credential
        var assertionCredIdBytes = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlDecode(request.AssertionResponse.Id);
        var allUserCreds = await _db.Fido2Credentials
            .Where(c => c.UserId == userId.Value)
            .ToListAsync();

        var storedCredential = allUserCreds
            .FirstOrDefault(c => c.CredentialId.AsSpan().SequenceEqual(assertionCredIdBytes));

        if (storedCredential == null)
        {
            await RecordStepUpFailureAsync(userId.Value);
            await LogStepUpFailureAsync(userId.Value, "WebAuthn", request.Operation, request.TargetId, "unknown_credential");
            return Unauthorized(new { error = "Unknown credential" });
        }

        IsUserHandleOwnerOfCredentialIdAsync userHandleCallback = async (args, ct) =>
        {
            var matchingCreds = await _db.Fido2Credentials
                .Where(c => c.UserId == userId.Value)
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
            // Do NOT surface ex.Message to the client — FIDO2 driver messages can
            // disclose internal verifier details. Log full exception server-side.
            Serilog.Log.Warning(ex, "WebAuthn assertion failed for user {UserId}, operation {Operation}", userId.Value, request.Operation);
            await RecordStepUpFailureAsync(userId.Value);
            await LogStepUpFailureAsync(userId.Value, "WebAuthn", request.Operation, request.TargetId, "verification_failed");
            return Unauthorized(new { error = "WebAuthn assertion failed" });
        }

        // When RequireWebAuthnUserVerification is true, the
        // assertion options above were issued with UserVerification=Required, so
        // fido2-net-lib's MakeAssertionAsync already throws Fido2VerificationException
        // if the authenticator did not satisfy UV. The catch above maps that to the
        // failure branch — no extra check needed here.

        // One challenge, one step-up token: concurrent requests replaying the same signed
        // assertion all verify above, and the atomic claim lets exactly one through.
        if (!await ModularCA.Auth.Utils.MfaSingleUse.TryClaimWebAuthnChallengeAsync(_replayGuard, assertionOpts.Challenge))
        {
            await LogStepUpFailureAsync(userId.Value, "WebAuthn", request.Operation, request.TargetId, "challenge_already_used");
            return Unauthorized(new { error = "This security key challenge has already been used. Request new options." });
        }

        storedCredential.SignCount = result.SignCount;
        storedCredential.LastUsedAt = DateTime.UtcNow;
        await _db.SaveChangesAsync();

        await _cache.RemoveAsync(cacheKey);
        await _cache.RemoveAsync(StepUpFailKey(userId.Value));

        var jti = ExtractJti(User);
        var stepUpToken = await IssueStepUpTokenAsync(StepUpMethodWebAuthn, userId.Value, jti, request.Operation, request.TargetId, request.TargetIds);
        var ttl = await GetEffectiveStepUpTtlSecondsAsync();

        await _audit.LogAsync(
            AuditActionType.MfaStepUpVerified,
            userId.Value,
            ActorUsername,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
            details: new { Method = "WebAuthn", request.Operation, request.TargetId, request.TargetIds });

        return Ok(new { mfaToken = stepUpToken, expiresInSeconds = ttl, operation = request.Operation, targetId = request.TargetId, targetCount = request.TargetIds?.Count });
    }

    /// <summary>
    /// Refuses step-up by client certificate, which never satisfies step-up for any operation.
    /// </summary>
    /// <remarks>
    /// Every request gets 403 with the code <c>MTLS_STEP_UP_NOT_ACCEPTED</c>; use an
    /// authenticator app or a security key instead. A client certificate is at most one factor
    /// of a sign-in. The certificate on the connection is not looked at, and the attempt is
    /// audited.
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost("verify-stepup/mtls")]
    public async Task<IActionResult> VerifyStepUpMtls()
    {
        var userId = _currentUser.UserId;
        if (userId == null)
            return Unauthorized(new { error = "Authentication required" });

        await _audit.LogAsync(
            AuditActionType.MfaStepUpFailed,
            userId.Value, ActorUsername,
            sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(), success: false,
            details: new { reason = "mtls_step_up_not_accepted" },
            errorMessage: "StepUpFailed");
        return StatusCode(403, new
        {
            error = "A client certificate cannot be used for step-up verification. Use your authenticator app or security key.",
            code = "MTLS_STEP_UP_NOT_ACCEPTED",
        });
    }

    /// <summary>
    /// Returns the plaintext TOTP secret by decrypting <see cref="Shared.Entities.TotpSecretEntity.EncryptedSecretKey"/>.
    /// </summary>
    private string GetDecryptedSecret(Shared.Entities.TotpSecretEntity entity)
    {
        if (string.IsNullOrEmpty(entity.EncryptedSecretKey))
            throw new InvalidOperationException("No TOTP secret found");
        return _protector.Unprotect(entity.EncryptedSecretKey);
    }

    /// <summary>The method tag of a token an authenticator app code verified.</summary>
    internal const string StepUpMethodTotp = "totp";

    /// <summary>The method tag of a token a security key verified.</summary>
    internal const string StepUpMethodWebAuthn = "webauthn";

    /// <summary>
    /// The operations a client certificate could once authorize. A cached token written before
    /// tokens recorded their method may have been verified by a certificate only for one of these,
    /// so for them an untagged token is refused.
    /// </summary>
    private static readonly HashSet<string> OnceCertificateAuthorizable = new(StringComparer.OrdinalIgnoreCase)
    {
        StepUpOps.TotpSetup, StepUpOps.TotpVerifySetup, StepUpOps.TotpRemove,
        StepUpOps.WebAuthnRegister, StepUpOps.WebAuthnDelete,
        StepUpOps.MtlsEnroll, StepUpOps.MtlsDelete,
    };

    /// <summary>The cached value for a token <paramref name="method"/> verified: the method, a colon, the token.</summary>
    internal static string StepUpCacheValue(string method, string token) => $"{method}:{token}";

    /// <summary>
    /// Issues an operation-scoped step-up token cached for the configured TTL, recording the
    /// <paramref name="method"/> that verified it (<see cref="StepUpCacheValue"/>).
    /// The cache key includes the JWT <c>jti</c> claim (when available), the
    /// operation, and the target so the token can only be used from the same
    /// session for the specific action it was authorized for.
    /// </summary>
    /// <remarks>
    /// With <paramref name="targetIds"/> the one token is stored once per named target. Each entry
    /// is still bound to this operation and that target and is spent by its first use, so one
    /// verification covers a listed batch and nothing outside it.
    /// </remarks>
    private async Task<string> IssueStepUpTokenAsync(string method, Guid userId, string? jti, string operation, string? targetId, IReadOnlyCollection<string>? targetIds = null)
    {
        var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        await StoreStepUpTokenAsync(_cache, userId, jti, operation, targetId, targetIds, StepUpCacheValue(method, token), await GetEffectiveStepUpTtlSecondsAsync());
        return token;
    }

    /// <summary>Writes a verified token's cached value to the cache: once, or once per listed target.</summary>
    internal static async Task StoreStepUpTokenAsync(IDistributedCache cache, Guid userId, string? jti, string operation,
        string? targetId, IReadOnlyCollection<string>? targetIds, string value, int ttlSeconds)
    {
        var expiry = new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(ttlSeconds) };
        if (targetIds == null)
        {
            await cache.SetStringAsync(BuildStepUpCacheKey(userId, jti, operation, targetId), value, expiry);
            return;
        }

        foreach (var target in targetIds.Distinct(StringComparer.Ordinal))
            await cache.SetStringAsync(BuildStepUpCacheKey(userId, jti, operation, target), value, expiry);
    }

    /// <summary>The most targets one verification may cover.</summary>
    internal const int MaxStepUpTargets = 100;

    /// <summary>
    /// Why a request's target list cannot be honoured, or null when it can. A list replaces the
    /// single target; it never widens a token to "any target", so an empty list and a blank
    /// entry are refused.
    /// </summary>
    internal static string? TargetListError(string? targetId, IReadOnlyCollection<string>? targetIds)
    {
        if (targetIds == null)
            return null;
        if (!string.IsNullOrWhiteSpace(targetId))
            return "Send targetId or targetIds, not both.";
        if (targetIds.Count == 0)
            return "targetIds must name at least one target.";
        if (targetIds.Count > MaxStepUpTargets)
            return $"targetIds may name at most {MaxStepUpTargets} targets.";
        if (targetIds.Any(string.IsNullOrWhiteSpace))
            return "targetIds must not contain an empty target.";
        return null;
    }

    /// <summary>
    /// The signed-in user's name for an audit row: from the loaded user when a request has loaded it,
    /// otherwise from the access token's <c>username</c> claim. The step-up actions never load the
    /// user, so without the claim their audit rows carried the actor's id and no name.
    /// </summary>
    private string? ActorUsername => _currentUser.User?.Username ?? User.FindFirst("username")?.Value;

    /// <summary>
    /// Effective step-up token TTL in seconds, clamped to a
    /// sane operator-tunable range.
    /// </summary>
    private async Task<int> GetEffectiveStepUpTtlSecondsAsync()
    {
        var policy = await _securityPolicy.GetAsync();
        return Math.Clamp(policy.StepUpTokenTtlSeconds, 30, 300);
    }

    /// <summary>
    /// Builds the cache key for a step-up token. When a
    /// JWT <c>jti</c> is available we bind the token to the session. When it is
    /// missing (e.g. legacy callers without the claim) we fall back to the
    /// userId-only scope so the system remains functional during upgrade.
    /// </summary>
    internal static string BuildStepUpCacheKey(Guid userId, string? jti, string operation, string? targetId)
    {
        var scope = string.IsNullOrWhiteSpace(targetId) ? operation : $"{operation}:{targetId}";
        if (string.IsNullOrWhiteSpace(jti))
            return $"mfa-stepup:{userId}:{scope}";
        return $"mfa-stepup:{userId}:{jti}:{scope}";
    }

    /// <summary>
    /// Reads the <c>jti</c> claim from a <see cref="ClaimsPrincipal"/>, returning
    /// null if the principal has no claim or is anonymous.
    /// </summary>
    internal static string? ExtractJti(ClaimsPrincipal? principal)
        => principal?.FindFirst("jti")?.Value;

    /// <summary>
    /// Cache key for the per-user step-up failure counter.
    /// </summary>
    private static string StepUpFailKey(Guid userId) => $"mfa-stepup-fail:{userId}";

    private async Task<bool> IsStepUpLockedOutAsync(Guid userId)
    {
        var raw = await _cache.GetStringAsync(StepUpFailKey(userId));
        if (!int.TryParse(raw, out var count)) return false;
        var policy = await _securityPolicy.GetAsync();
        return count >= policy.StepUpFailureThreshold;
    }

    /// <summary>
    /// Increments the per-user sliding-window failure counter. On reaching the
    /// configured threshold the JWT session itself is nominally untouched, but
    /// callers that saw this failure will now return 429 until the window expires.
    /// </summary>
    private async Task RecordStepUpFailureAsync(Guid userId)
    {
        var key = StepUpFailKey(userId);
        var raw = await _cache.GetStringAsync(key);
        var count = int.TryParse(raw, out var c) ? c + 1 : 1;
        var policy = await _securityPolicy.GetAsync();
        var window = Math.Clamp(policy.StepUpFailureWindowSeconds, 30, 3600);
        await _cache.SetStringAsync(key, count.ToString(),
            new DistributedCacheEntryOptions { AbsoluteExpirationRelativeToNow = TimeSpan.FromSeconds(window) });
    }

    private async Task LogStepUpFailureAsync(Guid userId, string method, string operation, string? targetId, string reason)
    {
        try
        {
            await _audit.LogAsync(
                AuditActionType.MfaStepUpFailed,
                userId,
                ActorUsername,
                targetEntityType: "User",
                targetEntityId: userId.ToString(),
                sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                success: false,
                details: new { Method = method, Operation = operation, TargetId = targetId, Reason = reason },
                errorMessage: reason);
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "Failed to write MfaStepUpFailed audit entry for {UserId}", userId);
        }
    }

    /// <summary>
    /// How long a spent step-up token's claim is remembered. It must outlive the token itself,
    /// whose lifetime is clamped to at most 300 seconds by <see cref="GetEffectiveStepUpTtlSecondsAsync"/>.
    /// </summary>
    internal static readonly TimeSpan StepUpClaimLifetime = TimeSpan.FromMinutes(6);

    /// <summary>
    /// Guards used when the request's services provide none (a controller built directly in a
    /// test), one per token cache. Every running node registers an
    /// <see cref="ModularCA.Auth.Services.IReplayGuard"/>, so production never reaches this. The
    /// guard lives exactly as long as the cache holding the tokens it spends: requests that share a
    /// cache still spend each token once, and a new cache starts with nothing spent. A single
    /// process-wide fallback outlived its cache, so a token value seeded again into a fresh cache
    /// was refused as already spent.
    /// </summary>
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<IDistributedCache, ModularCA.Auth.Services.IReplayGuard>
        FallbackReplayGuards = new();

    /// <summary>
    /// The replay-guard key that spends <paramref name="token"/> for one cache key: a hash of
    /// both, so a batch token stored under several targets is spent once per target, and neither
    /// the token nor the user's session id is written to the guard's store.
    /// </summary>
    /// <param name="cacheKey">The step-up cache key (<see cref="BuildStepUpCacheKey"/>).</param>
    /// <param name="token">The presented token.</param>
    internal static string StepUpClaimKey(string cacheKey, string token)
        => "mfa-stepup-used:" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(cacheKey + "\n" + token)));

    /// <summary>
    /// Validates an operation-scoped step-up MFA token from the X-MFA-Token header, and spends it.
    /// The token must match the specific operation and target being performed, and, when the
    /// caller supplies the current JWT <c>jti</c>, must have been issued from the same session.
    /// <para>
    /// Single-use holds under concurrency: after the token matches, it is claimed through
    /// <paramref name="replayGuard"/> (Redis <c>SET NX</c> when Redis is configured), and only the
    /// request that makes the claim succeeds. The cache entry is removed afterwards. Reading and
    /// then removing the entry, as this used to, let two simultaneous requests with one token both
    /// pass, each performing the guarded operation.
    /// </para>
    /// <para>
    /// The cached value records the method that verified the token (<see cref="StepUpCacheValue"/>);
    /// only an authenticator app or a security key is accepted. A value without a method was
    /// written before methods were recorded, and is accepted only for an operation a client
    /// certificate could never authorize, so a token a certificate authorized before this release
    /// is refused.
    /// </para>
    /// </summary>
    /// <param name="cache">The distributed cache holding issued step-up tokens.</param>
    /// <param name="replayGuard">The atomic single-use guard that spends the token.</param>
    /// <param name="userId">The authenticated user's ID.</param>
    /// <param name="jti">The current JWT session identifier (<c>jti</c> claim), or null.</param>
    /// <param name="token">The step-up token from the X-MFA-Token header.</param>
    /// <param name="operation">The operation being performed (e.g. <c>delete-user</c>).</param>
    /// <param name="targetId">The target entity ID, or null for operations without a target.</param>
    public static async Task<bool> ValidateStepUpTokenAsync(
        IDistributedCache cache, ModularCA.Auth.Services.IReplayGuard replayGuard,
        Guid userId, string? jti, string? token, string operation, string? targetId = null)
    {
        if (string.IsNullOrWhiteSpace(token))
            return false;

        // Session-bound key. There is no fallback to the userId-only key when jti is present:
        // session binding is load-bearing. The userId-only key is used only when jti is null.
        var key = BuildStepUpCacheKey(userId, jti, operation, targetId);
        var cached = await cache.GetStringAsync(key);
        if (cached == null)
            return false;

        string cachedToken;
        var sep = cached.IndexOf(':');
        if (sep < 0)
        {
            if (OnceCertificateAuthorizable.Contains(operation))
                return false;
            cachedToken = cached;
        }
        else
        {
            var method = cached[..sep];
            if (method != StepUpMethodTotp && method != StepUpMethodWebAuthn)
                return false;
            cachedToken = cached[(sep + 1)..];
        }

        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(cachedToken),
                Encoding.UTF8.GetBytes(token)))
            return false;

        // Spend the token atomically; a concurrent request that matched the same entry loses here.
        if (!await replayGuard.TryClaimAsync(StepUpClaimKey(key, token), StepUpClaimLifetime))
            return false;

        await cache.RemoveAsync(key);
        return true;
    }

    /// <summary>
    /// Validates and spends a step-up token for the request in <paramref name="http"/>: the user id
    /// and <c>jti</c> come from its principal, and the replay guard from its services. Returns
    /// <c>false</c> if the principal carries no resolvable sub/nameid claim.
    /// </summary>
    /// <param name="cache">The distributed cache holding issued step-up tokens.</param>
    /// <param name="http">The current request.</param>
    /// <param name="token">The step-up token from the X-MFA-Token header.</param>
    /// <param name="operation">The operation being performed.</param>
    /// <param name="targetId">The target entity ID, or null for operations without a target.</param>
    public static Task<bool> ValidateStepUpTokenAsync(
        IDistributedCache cache, HttpContext http, string? token, string operation, string? targetId = null)
    {
        var principal = http.User;
        if (principal == null) return Task.FromResult(false);
        var sub = principal.FindFirst(System.IdentityModel.Tokens.Jwt.JwtRegisteredClaimNames.Sub)?.Value
                  ?? principal.FindFirst(ClaimTypes.NameIdentifier)?.Value;
        if (!Guid.TryParse(sub, out var userId))
            return Task.FromResult(false);
        var jti = principal.FindFirst("jti")?.Value;
        var guard = http.RequestServices?.GetService(typeof(ModularCA.Auth.Services.IReplayGuard))
            as ModularCA.Auth.Services.IReplayGuard
            ?? FallbackReplayGuards.GetValue(cache, static _ => new ModularCA.Auth.Services.InProcessReplayGuard());
        return ValidateStepUpTokenAsync(cache, guard, userId, jti, token, operation, targetId);
    }
}

/// <summary>
/// Request body for step-up verification with an authenticator app code.
/// </summary>
public class StepUpTotpRequest
{
    /// <summary>The current 6-digit code from the authenticator app.</summary>
    public string Code { get; set; } = string.Empty;

    /// <summary>The step-up operation the token is for, such as <c>revoke-cert</c>, <c>delete-user</c> or <c>change-password</c>.</summary>
    public string Operation { get; set; } = string.Empty;

    /// <summary>The id of the one thing the operation acts on, such as a user or a CA; leave it out for an operation without one.</summary>
    public string? TargetId { get; set; }

    /// <summary>Several targets for this one verification, in place of <c>targetId</c>: at most 100, none blank. The token is then good once for each.</summary>
    public List<string>? TargetIds { get; set; }
}

/// <summary>
/// Request body for step-up verification with a security key.
/// </summary>
public class StepUpWebAuthnRequest
{
    /// <summary>What the browser's WebAuthn call returned for the challenge from <c>verify-stepup/webauthn-options</c>.</summary>
    public AuthenticatorAssertionRawResponse AssertionResponse { get; set; } = default!;

    /// <summary>The step-up operation the token is for, such as <c>revoke-cert</c>.</summary>
    public string Operation { get; set; } = string.Empty;

    /// <summary>The id of the one thing the operation acts on; leave it out for an operation without one.</summary>
    public string? TargetId { get; set; }

    /// <summary>Several targets for this one verification, in place of <c>targetId</c>: at most 100, none blank. The token is then good once for each.</summary>
    public List<string>? TargetIds { get; set; }
}

/// <summary>A step-up token for one operation, to send in the <c>X-MFA-Token</c> header of the guarded call.</summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="MfaToken">The step-up token; good once, from this session, for this operation and target only.</param>
/// <param name="ExpiresInSeconds">How long the token lasts: the security policy's step-up token lifetime (30 to 300 seconds).</param>
/// <param name="Operation">The operation the token is for, as sent.</param>
/// <param name="TargetId">The one target the token is for, as sent; null when none was sent.</param>
/// <param name="TargetCount">How many targets <c>targetIds</c> named; null when it was not sent.</param>
public sealed record StepUpTokenIssued(string MfaToken, int ExpiresInSeconds, string Operation, string? TargetId, int? TargetCount);

