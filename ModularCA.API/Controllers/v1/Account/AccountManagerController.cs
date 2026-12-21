using System.Net.Mail;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Management;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Account
{
    /// <summary>
    /// User account self-service endpoints for profile updates and password changes.
    /// </summary>
    [ApiController]
    [Route("api/v1/account")]
    [Authorize]
    [NodeRole(ProcessRole.Control)]
    public class AccountManagerController(
        IUserManagementService userManager,
        ICurrentUserService currentUser,
        IAuditService auditService,
        IDistributedCache cache,
        ModularCADbContext db) : ControllerBase
    {
        private readonly IUserManagementService _userManager = userManager;
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly IAuditService _audit = auditService;
        private readonly IDistributedCache _cache = cache;
        private readonly ModularCADbContext _db = db;

        /// <summary>
        /// Returns the caller's own account: profile, password state and group memberships.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The read side of <c>PUT /api/v1/account</c>, and what the account pages of both consoles
        /// show. The answer has <c>id</c>, <c>username</c>, <c>email</c>, <c>displayName</c>,
        /// <c>firstName</c>, <c>lastName</c>, <c>isActive</c>, <c>isLocked</c>,
        /// <c>lockoutEndUtc</c> (the end of a lockout after failed sign-ins),
        /// <c>failedLoginAttempts</c>, <c>mfaEnrolledAt</c>, <c>passwordSource</c>
        /// (<c>Inherit</c>, <c>Local</c> or <c>Directory</c>), <c>passwordNeverExpires</c>,
        /// <c>passwordChangeOnNextLogon</c>, <c>passwordExpiration</c>, <c>createdAt</c>,
        /// <c>lastLoginAt</c> and <c>groups</c>, each with <c>groupId</c>, <c>groupName</c>,
        /// <c>displayName</c> and <c>templateName</c>.
        /// </para>
        /// <para>
        /// 404 when the account was deleted while the session was open.
        /// </para>
        /// </remarks>
        [HttpGet]
        [ProducesResponseType(typeof(UserEntityDto), 200)]
        public async Task<IActionResult> GetUserInfo()
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var self = await _userManager.GetUserById(_currentUser.User.Id);
            return self == null ? NotFound() : Ok(self);
        }

        /// <summary>
        /// Updates the authenticated user's OWN profile. Display name, first name and last name are
        /// updated freely. Changing the email address additionally requires a step-up MFA token
        /// (<c>change-email</c>) because email is an identity/recovery field. Username
        /// is immutable here — it is the login identity and is managed by administrators only. A null
        /// field is left unchanged; only fields that actually differ are written. A field holding a
        /// control character is refused with 400.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPut]
        public async Task<IActionResult> UpdateProfile([FromBody] UpdateAccountProfileRequest request,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            var user = await _db.Users.FirstOrDefaultAsync(u => u.Id == _currentUser.User.Id);
            if (user == null)
                return NotFound();

            if (new[] { request.Email, request.DisplayName, request.FirstName, request.LastName }
                .Any(ModularCA.Shared.Utils.DnComponentSanitizer.HasControlCharacter))
                return BadRequest(new { error = "Profile fields must not contain control characters." });

            var changes = new List<string>();
            var emailChanged = false;

            // Email change — sensitive: require step-up MFA, then validate format + uniqueness.
            var newEmail = request.Email?.Trim();
            if (!string.IsNullOrEmpty(newEmail) && !string.Equals(newEmail, user.Email, StringComparison.OrdinalIgnoreCase))
            {
                if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ChangeEmail, user.Id.ToString()))
                    return StatusCode(403, new { error = "MFA re-verification required to change your email address. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

                if (!MailAddress.TryCreate(newEmail, out _))
                    return BadRequest(new { error = "That email address is not valid." });

                var inUse = await _db.Users.AnyAsync(u => u.Id != user.Id && u.Email == newEmail);
                if (inUse)
                    return BadRequest(new { error = "That email address is already in use." });

                user.Email = newEmail;
                changes.Add("Email");
                emailChanged = true;
            }

            // Low-risk profile fields — applied freely. Only a provided, actually-different value counts.
            var newDisplay = request.DisplayName?.Trim();
            if (request.DisplayName != null && newDisplay != user.DisplayName)
            {
                user.DisplayName = string.IsNullOrEmpty(newDisplay) ? null : newDisplay;
                changes.Add("DisplayName");
            }
            var newFirst = request.FirstName?.Trim();
            if (request.FirstName != null && newFirst != user.FirstName)
            {
                user.FirstName = newFirst ?? string.Empty;
                changes.Add("FirstName");
            }
            var newLast = request.LastName?.Trim();
            if (request.LastName != null && newLast != user.LastName)
            {
                user.LastName = newLast ?? string.Empty;
                changes.Add("LastName");
            }

            if (changes.Count == 0)
                return Ok(new { message = "No changes.", changes });

            await _db.SaveChangesAsync();

            await _audit.LogAsync(AuditActionType.UserUpdated, user.Id, user.Username,
                "User", user.Id.ToString(),
                new { Self = true, Changes = changes, EmailChanged = emailChanged },
                HttpContext.Connection.RemoteIpAddress?.ToString());

            return Ok(new
            {
                message = "Account updated.",
                changes,
                // Echo saved values so the SPA can refresh without a second round-trip.
                user.Username,
                user.Email,
                user.DisplayName,
                user.FirstName,
                user.LastName,
            });
        }

        /// <summary>
        /// Changes the authenticated user's password. Requires a valid step-up MFA token
        /// via the X-MFA-Token header to prevent unauthorized password changes from hijacked sessions.
        /// A successful change rotates the security stamp and drops its cached copy, so every JWT
        /// issued before it stops working at once rather than when the cache entry expires.
        /// A failed change is audited as a failed password change, as a successful one is audited
        /// as a change. A Directory
        /// account, whose password lives in the directory, is answered 409 with an explanation
        /// before any step-up, and the refusal is audited the same way.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
        [HttpPut("password")]
        [ProducesResponseType(typeof(AuthMessage), 200)]
        public async Task<IActionResult> ChangePassword([FromBody] UpdatePasswordRequest request,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (!_currentUser.IsAuthenticated || _currentUser.User == null)
                return Unauthorized();

            // A Directory account's password lives in the directory; a local one would never be
            // used. Answered before the step-up so the user is not asked for a second factor for a
            // change that cannot happen. The caller already sees their source on their profile.
            var ownSource = await _db.Users.AsNoTracking()
                .Where(u => u.Id == _currentUser.User.Id).Select(u => u.PasswordSource).FirstOrDefaultAsync();
            if (ownSource == PasswordSource.Directory)
            {
                await _audit.LogAsync(AuditActionType.UserPasswordChanged, _currentUser.User.Id, _currentUser.User.Username,
                    "User", _currentUser.User.Id.ToString(),
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: "Password change refused: the account's password is checked by the directory.");
                return Conflict(new
                {
                    error = "Your password is managed by your organization's directory (LDAP). Change it there; "
                            + "ModularCA does not keep a password for this account.",
                    passwordSource = nameof(PasswordSource.Directory),
                });
            }

            // Require step-up MFA verification
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ChangePassword))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            bool result;
            try
            {
                result = await _userManager.UpdateUserPassword(_currentUser.User.Id, request,
                    HttpContext.Connection.RemoteIpAddress?.ToString());
            }
            catch (Exception ex)
            {
                // Audit findings #32: capture exception-path failures so brute-force / credential
                // stuffing attempts produce a SIEM-visible signal even when the underlying service
                // throws (e.g. user lookup failure, DB write timeout). Wrapped so audit-store
                // failure cannot shadow the original error rethrow.
                try
                {
                    await _audit.LogAsync(AuditActionType.UserPasswordChanged, _currentUser.User.Id, _currentUser.User.Username,
                        "User", _currentUser.User.Id.ToString(),
                        sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                        success: false,
                        errorMessage: ex.Message);
                }
                catch
                {
                    // Swallow — surface the original exception.
                }
                throw;
            }

            if (result)
            {
                await ModularCA.API.Middleware.TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, _currentUser.User.Id);
                await _audit.LogAsync(AuditActionType.UserPasswordChanged, _currentUser.User.Id, _currentUser.User.Username,
                    "User", _currentUser.User.Id.ToString(),
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new { message = "Password changed successfully" });
            }

            // Audit findings #32: also emit failure record on the false-returning path so SIEM
            // sees both wrong-current-password and policy-rejection failures.
            try
            {
                await _audit.LogAsync(AuditActionType.UserPasswordChanged, _currentUser.User.Id, _currentUser.User.Username,
                    "User", _currentUser.User.Id.ToString(),
                    sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString(),
                    success: false,
                    errorMessage: "Password change rejected (wrong current password or policy violation).");
            }
            catch
            {
                // Swallow — keep the original 400 to the user.
            }
            return BadRequest(new { error = "Failed to change password" });
        }

        /// <summary>
        /// Returns the second factors the caller has set up: authenticator app, security keys and client certificates.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The answer has <c>totp</c> (<c>enrolled</c>, <c>deviceName</c>, <c>registeredAt</c>,
        /// <c>lastUsedAt</c>), <c>webauthn</c> (<c>enrolled</c> and <c>credentials</c>, each with
        /// <c>id</c>, <c>deviceName</c>, <c>registeredAt</c> and <c>lastUsedAt</c>, newest first),
        /// <c>mtls</c> (<c>enrolled</c> and <c>credentials</c>, each with <c>id</c>,
        /// <c>deviceName</c>, <c>serialNumber</c>, <c>issuedAt</c>, <c>expiresAt</c> and
        /// <c>signingCaId</c>, newest first) and <c>hasStepUpCapability</c>, true when the account
        /// has an authenticator app or a security key, the factors step-up accepts.
        /// </para>
        /// <para>
        /// Only client certificates that would sign in are listed: one that has expired, whose
        /// certificate is revoked, on hold or no longer on record, or whose issuing CA or a CA above
        /// it is revoked, on hold, disabled or deleted, is left out.
        /// </para>
        /// </remarks>
        [HttpGet("mfa")]
        [ProducesResponseType(typeof(AccountMfaStatus), 200)]
        public async Task<IActionResult> GetMfaStatus()
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            var userId = _currentUser.User.Id;

            var totp = await _db.TotpSecrets
                .Where(t => t.UserId == userId && t.IsVerified)
                .Select(t => new { t.DeviceName, t.RegisteredAt, t.LastUsedAt })
                .FirstOrDefaultAsync();

            var webauthnCreds = await _db.Fido2Credentials
                .Where(c => c.UserId == userId)
                .Select(c => new { c.Id, c.DeviceName, c.RegisteredAt, c.LastUsedAt })
                .OrderByDescending(c => c.RegisteredAt)
                .ToListAsync();

            var mtlsCreds = await _db.MtlsCredentials
                .Where(await MtlsCredentialStatus.UsableAsync(_db, DateTime.UtcNow))
                .Where(c => c.UserId == userId)
                .Select(c => new { c.Id, c.DeviceName, c.SerialNumber, c.IssuedAt, c.ExpiresAt, c.SigningCaId })
                .OrderByDescending(c => c.IssuedAt)
                .ToListAsync();

            return Ok(new
            {
                totp = new { enrolled = totp != null, deviceName = totp?.DeviceName, registeredAt = (DateTime?)totp?.RegisteredAt, lastUsedAt = totp?.LastUsedAt },
                webauthn = new { enrolled = webauthnCreds.Count > 0, credentials = webauthnCreds },
                mtls = new { enrolled = mtlsCreds.Count > 0, credentials = mtlsCreds },
                hasStepUpCapability = totp != null || webauthnCreds.Count > 0
            });
        }

    }

    /// <summary>
    /// Request body for self-service account profile updates (<c>PUT /api/v1/account</c>). Every field
    /// is optional; a null field is left unchanged. Changing <c>email</c> requires a step-up MFA
    /// token. There is no username field: a user cannot change their own.
    /// </summary>
    public class UpdateAccountProfileRequest
    {
        /// <summary>Name shown in the console, trimmed; empty clears it.</summary>
        public string? DisplayName { get; set; }
        /// <summary>Given name, trimmed.</summary>
        public string? FirstName { get; set; }
        /// <summary>Family name, trimmed.</summary>
        public string? LastName { get; set; }
        /// <summary>New email address; must be valid and not used by another account, and needs step-up MFA. Empty leaves it unchanged.</summary>
        public string? Email { get; set; }
    }

    /// <summary>The second factors the caller has set up.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Totp">The authenticator app.</param>
    /// <param name="Webauthn">The security keys and passkeys.</param>
    /// <param name="Mtls">The client certificates that would sign in.</param>
    /// <param name="HasStepUpCapability">True when the account has an authenticator app or a security key, the factors step-up accepts.</param>
    public sealed record AccountMfaStatus(AccountMfaTotp Totp, AccountMfaWebauthn Webauthn, AccountMfaMtls Mtls, bool HasStepUpCapability);

    /// <summary>The caller's authenticator app, when one is set up.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Enrolled">Whether a confirmed authenticator app is set up; the other fields are null when not.</param>
    /// <param name="DeviceName">The name given at setup; null when none was given.</param>
    /// <param name="RegisteredAt">When the app was set up (UTC).</param>
    /// <param name="LastUsedAt">When a code from the app was last accepted (UTC); null when never.</param>
    public sealed record AccountMfaTotp(bool Enrolled, string? DeviceName, DateTime? RegisteredAt, DateTime? LastUsedAt);

    /// <summary>The caller's security keys and passkeys.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Enrolled">Whether at least one is registered.</param>
    /// <param name="Credentials">The registered keys, newest first.</param>
    public sealed record AccountMfaWebauthn(bool Enrolled, IReadOnlyList<WebAuthnOwnCredential> Credentials);

    /// <summary>The caller's client certificates that would sign in.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Enrolled">Whether at least one usable client certificate is listed.</param>
    /// <param name="Credentials">The usable client certificates, newest first.</param>
    public sealed record AccountMfaMtls(bool Enrolled, IReadOnlyList<AccountOwnMtlsCredential> Credentials);

    /// <summary>One client certificate of the caller's that would sign in.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Id">The credential's id.</param>
    /// <param name="DeviceName">The name given at enrollment; null when none was given.</param>
    /// <param name="SerialNumber">The certificate's serial number.</param>
    /// <param name="IssuedAt">When the certificate was issued (UTC).</param>
    /// <param name="ExpiresAt">When the certificate expires (UTC).</param>
    /// <param name="SigningCaId">The id of the CA that signed the certificate.</param>
    public sealed record AccountOwnMtlsCredential(Guid Id, string? DeviceName, string SerialNumber, DateTime IssuedAt, DateTime ExpiresAt, Guid SigningCaId);
}
