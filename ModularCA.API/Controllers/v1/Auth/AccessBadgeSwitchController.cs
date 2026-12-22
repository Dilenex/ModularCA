using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.AccessBadges;
using ModularCA.API.Startup;

namespace ModularCA.API.Controllers.v1.Auth;

/// <summary>
/// Puts an access badge on, takes it off, or switches to another. Mints a fresh access token
/// carrying the badge and records it on the session's refresh token so later refreshes keep it.
/// The fresh access token stops at the session's horizon (the security policy's maximum session
/// lifetime, <see cref="ModularCA.Shared.Utils.SessionLifetime"/>), like one issued by a refresh,
/// and records the factors that opened the session, read from its refresh token
/// (<see cref="ModularCA.Auth.Utils.SignInFactors"/>).
/// </summary>
/// <remarks>
/// Narrowing is free; broadening (taking a badge off, or switching to one that keeps a source
/// the current one does not) requires step-up MFA, presented as <c>X-MFA-Token</c> for
/// <c>switch-badge</c>. Every switch is audited as
/// <c>BadgeSwitched</c> with both sides named.
/// </remarks>
[ApiController]
[Route("api/v1/auth/badge")]
[Authorize]
[NodeRole(ProcessRole.Control)]
public class AccessBadgeSwitchController(
    ICurrentUserService currentUser,
    ModularCADbContext db,
    IJwtTokenService jwt,
    IAccessBadgeContext badgeContext,
    IDistributedCache cache,
    IAuditService audit,
    ISecurityPolicyService securityPolicy) : ControllerBase
{
    /// <summary>Puts a badge on the session, switches to another, or takes the worn one off, and returns a new access token.</summary>
    /// <remarks>
    /// <para>
    /// Send the session's own <c>refreshToken</c> and the <c>badgeId</c> to wear, or a null
    /// <c>badgeId</c> to take the worn badge off. The answer is a new <c>token</c>, its
    /// <c>expiresAt</c> and the <c>badge</c> now worn; later refreshes keep the badge. Narrowing
    /// what the session may do needs nothing more. Widening it (taking the badge off, or
    /// switching to one that keeps something the current one does not) needs a step-up token
    /// for <c>switch-badge</c> in the <c>X-MFA-Token</c> header, or the answer is 403 with
    /// <c>requiresStepUp</c>.
    /// </para>
    /// <para>
    /// 401 when the refresh token is not a live session of the caller's account, and 401
    /// <c>SESSION_ENDED</c>, its session revoked, when every session of the account was ended after
    /// that session began (a refresh that raced the end left it live, or a sign-in read the account
    /// before the end committed); 404 when the
    /// badge is not the caller's. The new access token ends no later than the session does.
    /// Every switch is audited, naming both badges.
    /// </para>
    /// </remarks>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Manage)]
    [HttpPost]
    [ProducesResponseType(typeof(AccessBadgeSwitchResponse), 200)]
    public async Task<IActionResult> Switch([FromBody] AccessBadgeSwitchRequest request)
    {
        await currentUser.EnsureLoadedAsync();
        if (!currentUser.IsAuthenticated || currentUser.User == null)
            return Unauthorized();
        var user = currentUser.User;
        var sourceIp = HttpContext.Connection.RemoteIpAddress?.ToString();

        // The session: the caller's own live refresh token.
        var hashed = JwtTokenService.HashRefreshToken(request.RefreshToken);
        var session = await db.RefreshTokens
            .FirstOrDefaultAsync(t => t.Token == hashed && t.UserId == user.Id && !t.IsRevoked && t.ExpiresAt > DateTime.UtcNow);
        if (session == null)
            return Unauthorized(new { error = "The refresh token does not belong to a live session of this account." });

        var sessionsNotValidBefore = await db.Users.AsNoTracking().Where(u => u.Id == user.Id).Select(u => u.SessionsNotValidBefore).FirstOrDefaultAsync();
        if (RefreshTokenRotation.SessionEndedSinceItBegan(session, request.RefreshToken, sessionsNotValidBefore))
        {
            await RefreshTokenRotation.RevokeEndedSessionAsync(db, session, DateTime.UtcNow, CancellationToken.None);
            await audit.LogAsync(AuditActionType.UserLoginFailed, user.Id, user.Username, sourceIp: sourceIp, success: false,
                errorMessage: $"Badge switch refused: every session of the account was ended after this session (family {session.FamilyId}) began");
            return Unauthorized(new { error = "Session ended. Please sign in again.", code = "SESSION_ENDED" });
        }

        // What is worn now, from the token; what is asked for, from the body.
        var worn = await badgeContext.GetWornAsync(user.Id);
        IReadOnlySet<AccessBadgePolicy.SourceKey>? currentKeys = null;
        if (worn != null)
        {
            var current = await db.AccessBadges.AsNoTracking().Include(b => b.Sources).FirstOrDefaultAsync(b => b.Id == worn.BadgeId);
            currentKeys = current == null ? new HashSet<AccessBadgePolicy.SourceKey>() : AccessBadgePolicy.KeysOf(current.Sources);
        }

        Shared.Entities.AccessBadgeEntity? target = null;
        IReadOnlySet<AccessBadgePolicy.SourceKey>? targetKeys = null;
        if (request.BadgeId is Guid badgeId)
        {
            target = await db.AccessBadges.AsNoTracking().Include(b => b.Sources).FirstOrDefaultAsync(b => b.Id == badgeId && b.UserId == user.Id);
            if (target == null)
                return NotFound(new { error = "No such badge on this account." });
            targetKeys = AccessBadgePolicy.KeysOf(target.Sources);
        }

        if (AccessBadgePolicy.IsBroadening(currentKeys, targetKeys))
        {
            var mfaToken = Request.Headers.TryGetValue("X-MFA-Token", out var h) ? h.ToString() : null;
            var ok = await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, StepUpOps.SwitchBadge);
            if (!ok)
            {
                return StatusCode(403, new
                {
                    error = "Widening what this session may do needs MFA re-verification. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                    requiresStepUp = true,
                    operation = StepUpOps.SwitchBadge,
                });
            }
        }

        var groups = await db.CaGroupMembers
            .Where(gm => gm.UserId == user.Id)
            .Include(gm => gm.Group).ThenInclude(g => g.Grants)
            .Select(gm => gm.Group)
            .ToListAsync();
        var mfaSetupRequired = User.FindFirst("mfa_setup_required")?.Value == "true";
        var claim = target == null ? null : new AccessBadgeClaim(target.Id, target.Name);
        var horizon = ModularCA.Shared.Utils.SessionLifetime.Horizon(
            session.FamilyCreatedAt ?? session.CreatedAt, (await securityPolicy.GetAsync()).MaxSessionLifetimeHours);
        var (token, expiresAt) = jwt.GenerateToken(user, groups, sourceIp, mfaSetupRequired, claim, notAfter: horizon,
            factors: ModularCA.Auth.Utils.SignInFactors.FromRefreshToken(request.RefreshToken));

        session.AccessBadgeId = target?.Id;
        session.LastActivityAt = DateTime.UtcNow;
        await db.SaveChangesAsync();

        await audit.LogAsync(AuditActionType.BadgeSwitched, user.Id, user.Username,
            targetEntityType: "AccessBadge", targetEntityId: target?.Id.ToString(),
            details: new
            {
                From = worn == null ? null : new { worn.BadgeId, worn.Name },
                To = target == null ? null : new { target.Id, target.Name },
                Broadening = AccessBadgePolicy.IsBroadening(currentKeys, targetKeys),
            },
            sourceIp: sourceIp);

        return Ok(new AccessBadgeSwitchResponse
        {
            Token = token,
            ExpiresAt = expiresAt,
            Badge = target == null ? null : new AccessBadgeSummary { Id = target.Id, Name = target.Name },
        });
    }
}
