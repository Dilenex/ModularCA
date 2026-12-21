using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.API.Startup;
using Microsoft.Extensions.DependencyInjection;

namespace ModularCA.API.Controllers.v1.Admin;

/// <summary>
/// Admin endpoints for managing the runtime-tunable security policy — session
/// lockout, MFA TTLs, OCSP responder posture, and login banner. Mutations require
/// step-up MFA via the <c>X-MFA-Token</c> header. Changes take effect on the
/// next request scope (cache invalidated on PUT). Reading and writing both need a system
/// administrator: these settings govern authentication for every account, and the lockout
/// thresholds would help an operator tune a password-spraying run.
/// </summary>
[ApiController]
[Route("api/v1/admin/security-policy")]
[Authorize(Policy = "SystemAdmin")]
[NodeRole(ProcessRole.Control)]
public class AdminSecurityPolicyController(
    ModularCADbContext db,
    ISecurityPolicyService policyService,
    IAuditService audit,
    ICurrentUserService currentUser,
    IControlledUserCeremonyService controlledUserSvc,
    ICaGroupAuthorizationService groupAuth,
    ModularCA.Core.Services.ISpacePolicyChangeService policyChanges,
    IDistributedCache cache) : ControllerBase
{
    /// <summary>Returns the current security policy row. Needs a system administrator.</summary>
    [HttpGet]
    [ProducesResponseType(typeof(SecurityPolicyEntity), 200)]
    public async Task<IActionResult> Get()
    {
        var policy = await db.SecurityPolicies.AsNoTracking().FirstOrDefaultAsync();
        if (policy == null)
            return NotFound(new { error = "No security policy configured." });
        return Ok(policy);
    }

    /// <summary>
    /// Says whether the instance is still set up for a single administrator while it has more
    /// than one.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The answer: <c>systemSuperCount</c>, the active system super-administrators;
    /// <c>selfApprovalAllowed</c>; <c>keyCeremonyRequired</c>, the instance's own key ceremony
    /// switch; <c>instanceCeremoniesOff</c>, that switch off; and
    /// <c>spacesWithCeremoniesOff</c>, each space (not deleted, enabled or not) whose switch is
    /// off, with its <c>id</c>, <c>name</c> and <c>caCount</c> (possibly 0). Every scope with its
    /// switch off counts, with or without CAs, since creating a CA reads only the switch of the
    /// scope it is created in.
    /// </para>
    /// <para>
    /// <c>caManagerCount</c> is the distinct active accounts that are system super-administrators
    /// or system administrators, or hold <c>ca.manage</c> reaching a scope whose switch is off, a
    /// space's administrator included. <c>selfApprovalOutgrown</c> is true when there are several
    /// system super-administrators and self-approval is allowed; <c>ceremoniesOutgrown</c> when
    /// <c>caManagerCount</c> is two or more and some scope has ceremonies off; <c>outgrown</c> is
    /// either.
    /// </para>
    /// <para>
    /// <c>privilegedAdministrators</c> counts the active, unlocked accounts other than service
    /// accounts that hold the system administrator or system super-administrator tier: an upper
    /// bound on who could approve a change to an instance-wide privileged account, since the real
    /// check also leaves out the account changed and, on a promotion, whoever recently reset its
    /// credentials. <c>userQuorum</c> is the approvals such a change needs, and
    /// <c>moreThanOneAdministrator</c> is true when the count is two or more. Whether a given
    /// change by an administrator who is not a system super-administrator opens a ceremony or is
    /// refused depends on whom it is about; a system super-administrator's change opens none.
    /// </para>
    /// <para>
    /// With no security policy stored, the defaults answer. Changes nothing.
    /// </para>
    /// </remarks>
    /// <returns>The counts and the judgment.</returns>
    [HttpGet("administrators")]
    [ProducesResponseType(typeof(SecurityPolicyAdministrators), 200)]
    public async Task<IActionResult> Administrators()
    {
        var policy = await db.SecurityPolicies.AsNoTracking().OrderBy(p => p.Id).FirstOrDefaultAsync() ?? new SecurityPolicyEntity();
        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(db);
        var judgment = SingleAdministratorSetupCheck.Judge(facts);
        var privileged = facts.PrivilegedAdministrators;
        var quorum = Math.Max(1, policy.UserQuorum);
        return Ok(new
        {
            systemSuperCount = facts.SystemSuperCount,
            selfApprovalAllowed = facts.SelfApprovalAllowed,
            keyCeremonyRequired = facts.InstanceRequiresCeremony,
            outgrown = judgment.Outgrown,
            selfApprovalOutgrown = judgment.SelfApprovalOutgrown,
            ceremoniesOutgrown = judgment.CeremoniesOutgrown,
            caManagerCount = facts.CaManagers,
            instanceCeremoniesOff = judgment.InstanceCeremoniesOff,
            spacesWithCeremoniesOff = judgment.SpacesWithCeremoniesOff.Select(s => new { id = s.Id, name = s.Name, caCount = s.CaCount }),
            privilegedAdministrators = privileged,
            userQuorum = quorum,
            moreThanOneAdministrator = privileged >= 2,
        });
    }

    /// <summary>
    /// Updates the security policy: lockout, sessions, sign-in banner, step-up and MFA, OCSP,
    /// approvals, the keystore's scrypt cost and the instance's CA policy.
    /// </summary>
    /// <remarks>
    /// <para>
    /// A field left out or null keeps its stored value, so a client may send only what it
    /// changes, as each card of the console's Settings page does. Values out of range are ignored
    /// (a lockout threshold under 1, a negative duration) or, for the step-up, MFA and WebAuthn
    /// lifetimes, clamped to their ranges. <c>maxSessionLifetimeHours</c> (0 for none) wins over
    /// the refresh-token lifetime, and lowering it ends sessions already older than the new value
    /// at their next refresh; <c>maxSessionLifetimeDays</c> is also taken, as that many days in
    /// hours, when no hours are sent.
    /// </para>
    /// <para>
    /// Refused with 400, before anything is saved: a changed <c>sessionIdleTimeoutMinutes</c>
    /// other than 0 below 5 (the answer names <c>sessionIdleTimeoutMinutes</c> in
    /// <c>parameter</c>; a smaller value stored earlier runs as 5), a changed keystore scrypt cost
    /// (<c>keystoreScryptN</c>, <c>keystoreScryptR</c>, <c>keystoreScryptP</c>) that is out of
    /// bounds, a negative <c>maxValidityDays</c>, and a changed <c>userQuorum</c> above the number of
    /// accounts that could approve a change to a system administrator today (the system's
    /// <c>limit</c> in <c>GET /api/v1/admin/user-quorum</c>; the answer names <c>userQuorum</c> in
    /// <c>parameter</c>). Values sent back unchanged are not checked.
    /// </para>
    /// <para>
    /// A change to <c>userQuorum</c> or <c>allowSystemSuperSelfApproval</c> needs a system
    /// super-administrator, and a change to the instance's CA policy (<c>requireKeyCeremony</c>,
    /// <c>ceremonyRequiredApprovals</c>, <c>maxValidityDays</c>,
    /// <c>validityCeilingBehavior</c>) a system administrator: 403 otherwise, nothing saved. A
    /// change to <c>requireKeyCeremony</c> or <c>ceremonyRequiredApprovals</c> by anyone but a
    /// system super-administrator opens an instance policy-change ceremony instead and answers 202
    /// with <c>ceremonyId</c>, <c>requiresCeremony: true</c> and the policy; the other fields are
    /// saved, and the audit record lists the gated ones as proposed. 409, with nothing changed,
    /// while such a ceremony is already pending.
    /// </para>
    /// <para>
    /// Needs one step-up token in the <c>X-MFA-Token</c> header (403 with
    /// <c>requiresStepUp: true</c> and the <c>operation</c> without one): <c>update-config</c>,
    /// or <c>disable-ceremony-requirement</c> when a system super-administrator turns the
    /// instance's key ceremony requirement off directly. 503 unless the instance is in full mode.
    /// Changes apply from the next request. Writes a <c>SecurityPolicyUpdated</c> audit record,
    /// marked when it turns the ceremony requirement off. Answers the policy now stored.
    /// </para>
    /// </remarks>
    /// <param name="request">The settings to change.</param>
    /// <param name="mfaToken">The step-up token, sent as the <c>X-MFA-Token</c> header.</param>
    [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
    [HttpPut]
    [ProducesResponseType(typeof(SecurityPolicyEntity), 200)]
    [ProducesResponseType(typeof(SecurityPolicyCeremonyPending), 202)]
    public async Task<IActionResult> Update(
        [FromBody] SecurityPolicyUpdateRequest request,
        [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
    {
        var policy = await db.SecurityPolicies.FirstOrDefaultAsync();
        if (policy == null)
        {
            policy = new SecurityPolicyEntity();
            db.SecurityPolicies.Add(policy);
        }

        await currentUser.EnsureLoadedAsync();
        var disablesCeremonyDirectly = request.RequireKeyCeremony == false && policy.RequireKeyCeremony
            && currentUser.User != null && await controlledUserSvc.IsSuperAsync(currentUser.User.Id);
        var stepUpOp = disablesCeremonyDirectly ? StepUpOps.DisableCeremonyRequirement : StepUpOps.UpdateConfig;
        if (!await MfaStepUpController.ValidateStepUpTokenAsync(cache, HttpContext, mfaToken, stepUpOp))
            return StatusCode(403, new
            {
                error = disablesCeremonyDirectly
                    ? "MFA re-verification required to disable the instance's key ceremony requirement. " + ModularCA.API.Filters.StepUpRefusal.Instruction
                    : "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction,
                requiresStepUp = true,
                operation = stepUpOp,
            });
        var ceremonyWasRequired = policy.RequireKeyCeremony;

        if (request.UserQuorum is int requestedQuorum && requestedQuorum >= 1 && requestedQuorum != policy.UserQuorum
            && (currentUser.User == null || !await controlledUserSvc.IsSuperAsync(currentUser.User.Id)))
            return StatusCode(403, new { error = "Only a system super-administrator can change the System controlled-user approval quorum." });
        if (request.AllowSystemSuperSelfApproval is bool selfApproval && selfApproval != policy.AllowSystemSuperSelfApproval
            && (currentUser.User == null || !await controlledUserSvc.IsSuperAsync(currentUser.User.Id)))
            return StatusCode(403, new { error = "Only a system super-administrator can change whether system-supers may approve their own requests." });

        bool? proposedRequire = request.RequireKeyCeremony is bool rkc && rkc != policy.RequireKeyCeremony ? rkc : null;
        int? proposedApprovals = request.CeremonyRequiredApprovals is int cra && Math.Max(1, cra) != policy.CeremonyRequiredApprovals
            ? Math.Max(1, cra) : null;
        var validityChanged = (request.MaxValidityDays is int mvd && mvd != policy.MaxValidityDays)
            || (request.ValidityCeilingBehavior is { } vcb && vcb != policy.ValidityCeilingBehavior);
        var instanceCeremonyGate = false;
        if (proposedRequire.HasValue || proposedApprovals.HasValue || validityChanged)
        {
            if (currentUser.User == null || !await groupAuth.IsSystemAdminAsync(currentUser.User.Id))
                return StatusCode(403, new { error = "Only a system administrator can change the instance's CA policy." });
            if (request.MaxValidityDays is int days && days < 0)
                return BadRequest(new { error = "MaxValidityDays must be 0 (unlimited) or a positive number of days." });
            instanceCeremonyGate = (proposedRequire.HasValue || proposedApprovals.HasValue)
                && !await controlledUserSvc.IsSuperAsync(currentUser.User.Id);
        }

        // The keystore scrypt cost is checked as a whole, and only when one of its values
        // changes. A value not sent counts as the stored one, and a value stored before these
        // checks, sent back unchanged, must not block the fields that did change.
        var scryptN = request.KeystoreScryptN ?? policy.KeystoreScryptN;
        var scryptR = request.KeystoreScryptR ?? policy.KeystoreScryptR;
        var scryptP = request.KeystoreScryptP ?? policy.KeystoreScryptP;
        var scryptChanged = scryptN != policy.KeystoreScryptN || scryptR != policy.KeystoreScryptR || scryptP != policy.KeystoreScryptP;
        if (scryptChanged && KeystoreScryptPolicy.CheckNewSetting(scryptN, scryptR, scryptP) is { } scryptError)
            return BadRequest(new { error = scryptError });

        // Checked only when it changes, like the scrypt cost: a value stored earlier is left alone.
        if (request.SessionIdleTimeoutMinutes is int idleNew && idleNew >= 0 && idleNew != policy.SessionIdleTimeoutMinutes
            && SessionIdle.CheckMinimum(idleNew) is { } idleError)
            return BadRequest(new { error = idleError, parameter = "sessionIdleTimeoutMinutes" });

        if (request.UserQuorum is int quorumNew && quorumNew >= 1
            && await QuorumBound.UserQuorumRefusalAsync(db,
                HttpContext.RequestServices?.GetService<ICeremonyQuorumGuard>() ?? new CeremonyQuorumGuard(db),
                UserQuorumScope.System, null, quorumNew, policy.UserQuorum) is string quorumTooHigh)
            return BadRequest(new { error = quorumTooHigh, parameter = "userQuorum" });

        Guid? ceremonyId = null;
        if (instanceCeremonyGate)
        {
            if (db.Entry(policy).State == EntityState.Added)
                await db.SaveChangesAsync();
            try
            {
                ceremonyId = await policyChanges.InitiateChangeAsync(
                    null, proposedRequire, proposedApprovals,
                    currentUser.User!.Id, currentUser.User.Username);
            }
            catch (InvalidOperationException ex) when (ex.Message.Contains("already pending", StringComparison.OrdinalIgnoreCase))
            {
                return Conflict(new { error = "An instance policy-change ceremony is already pending. Resolve or cancel it before opening a new one." });
            }
        }

        // Session / lockout
        if (request.MaxFailedLoginAttempts is int mfa && mfa >= 1)
            policy.MaxFailedLoginAttempts = mfa;
        if (request.LockoutMinutes is int lm && lm >= 0)
            policy.LockoutMinutes = lm;
        if (request.SessionIdleTimeoutMinutes is int sit && sit >= 0)
            policy.SessionIdleTimeoutMinutes = sit;
        if (request.MaxConcurrentSessions is int mcs && mcs >= 0)
            policy.MaxConcurrentSessions = mcs;
        // Hours are the stored unit. Days, the unit before 0.4.5, are still accepted from a client
        // that has not caught up, and mean the same length; hours win when both are sent.
        if (request.MaxSessionLifetimeHours is int mslh && mslh >= 0)
            policy.MaxSessionLifetimeHours = mslh;
        else if (request.MaxSessionLifetimeDays is int msld && msld >= 0)
            policy.MaxSessionLifetimeHours = (int)Math.Min((long)msld * 24, int.MaxValue);

        // Login posture
        if (request.LoginResponseDelayMs is int lrd && lrd >= 0)
            policy.LoginResponseDelayMs = lrd;
        if (request.LoginBanner != null)
            policy.LoginBanner = request.LoginBanner.Length == 0 ? null : request.LoginBanner;
        if (request.LoginBannerTitle != null)
            policy.LoginBannerTitle = request.LoginBannerTitle.Length == 0 ? null : request.LoginBannerTitle;

        // Approval / mTLS policy
        if (request.AllowSystemSuperSelfApproval.HasValue)
            policy.AllowSystemSuperSelfApproval = request.AllowSystemSuperSelfApproval.Value;
        if (request.RequireMtlsOcspCheck.HasValue)
            policy.RequireMtlsOcspCheck = request.RequireMtlsOcspCheck.Value;

        // MFA — clamp on write
        if (request.StepUpTokenTtlSeconds is int stt)
            policy.StepUpTokenTtlSeconds = Math.Clamp(stt, 30, 300);
        if (request.MfaSessionTtlSeconds is int mst)
            policy.MfaSessionTtlSeconds = Math.Clamp(mst, 60, 900);
        if (request.WebAuthnChallengeTtlSeconds is int wct)
            policy.WebAuthnChallengeTtlSeconds = Math.Clamp(wct, 30, 600);
        if (request.RequireWebAuthnUserVerification.HasValue)
            policy.RequireWebAuthnUserVerification = request.RequireWebAuthnUserVerification.Value;
        if (request.StepUpFailureThreshold is int sft && sft >= 1)
            policy.StepUpFailureThreshold = sft;
        if (request.StepUpFailureWindowSeconds is int sfw && sfw >= 30)
            policy.StepUpFailureWindowSeconds = sfw;

        // OCSP
        if (request.AllowCaDirectSigning.HasValue)
            policy.AllowCaDirectSigning = request.AllowCaDirectSigning.Value;
        if (request.RequireNoCheckExtension.HasValue)
            policy.RequireNoCheckExtension = request.RequireNoCheckExtension.Value;
        if (request.RequireSignedRequests.HasValue)
            policy.RequireSignedRequests = request.RequireSignedRequests.Value;
        if (request.DefaultGoodResponseTtlMinutes is int dgt && dgt >= 1)
            policy.DefaultGoodResponseTtlMinutes = dgt;
        if (request.DefaultRevokedResponseTtlMinutes is int drt && drt >= 1)
            policy.DefaultRevokedResponseTtlMinutes = drt;
        if (request.MaxSingleRequestsPerRequest is int mspr && mspr >= 1)
            policy.MaxSingleRequestsPerRequest = mspr;

        if (request.UserQuorum is int uq && uq >= 1)
            policy.UserQuorum = uq;

        if (validityChanged)
        {
            if (request.MaxValidityDays is int newDays)
                policy.MaxValidityDays = newDays;
            if (request.ValidityCeilingBehavior is { } behavior)
                policy.ValidityCeilingBehavior = behavior;
        }
        if (!instanceCeremonyGate)
        {
            if (proposedRequire.HasValue) policy.RequireKeyCeremony = proposedRequire.Value;
            if (proposedApprovals.HasValue) policy.CeremonyRequiredApprovals = proposedApprovals.Value;
        }

        // Keystore scrypt cost: checked with the other refusals above, before anything was saved.
        if (scryptChanged)
        {
            policy.KeystoreScryptN = scryptN;
            policy.KeystoreScryptR = scryptR;
            policy.KeystoreScryptP = scryptP;
        }

        policy.UpdatedAt = DateTime.UtcNow;
        await db.SaveChangesAsync();

        policyService.InvalidateCache();

        object details = instanceCeremonyGate
            ? new
            {
                Changes = request.WithoutCeremonyGatedFields(),
                ProposedByCeremony = new { RequireKeyCeremony = proposedRequire, CeremonyRequiredApprovals = proposedApprovals },
                CeremonyId = ceremonyId,
            }
            : ceremonyWasRequired && !policy.RequireKeyCeremony
                ? new { Changes = request, CeremonyRequirementDisabled = true, DisabledBy = currentUser.User?.Username }
                : request;
        await audit.LogAsync(
            AuditActionType.SecurityPolicyUpdated,
            currentUser.User?.Id,
            currentUser.User?.Username,
            "SecurityPolicy", policy.Id.ToString(),
            details,
            HttpContext.Connection.RemoteIpAddress?.ToString());

        if (instanceCeremonyGate)
        {
            return Accepted(new
            {
                ceremonyId,
                requiresCeremony = true,
                message = "Changing the instance's key-ceremony policy requires ceremony approval. Approve via /api/v1/admin/ceremonies/{id}/approve.",
                policy,
            });
        }

        return Ok(policy);
    }
}

/// <summary>
/// Partial-update DTO. Null fields are left untouched on the stored policy row.
/// </summary>
public class SecurityPolicyUpdateRequest
{
    /// <summary>Failed logins, across every login method, before the account is locked; values under 1 are ignored.</summary>
    public int? MaxFailedLoginAttempts { get; set; }
    /// <summary>Lockout duration in minutes; 0 locks until an admin unlocks. Negative values are ignored.</summary>
    public int? LockoutMinutes { get; set; }
    /// <summary>Minutes of inactivity before a session counts as idle; 0 disables the idle timeout. Negative values are ignored.</summary>
    public int? SessionIdleTimeoutMinutes { get; set; }
    /// <summary>Most active refresh tokens one user may hold; 0 means unlimited. Negative values are ignored.</summary>
    public int? MaxConcurrentSessions { get; set; }
    /// <summary>
    /// Maximum session lifetime in hours from the sign-in; 0 disables the maximum. Negative values
    /// are ignored. No refresh token outlives it, whatever the refresh-token lifetime.
    /// </summary>
    public int? MaxSessionLifetimeHours { get; set; }
    /// <summary>
    /// Deprecated: the maximum session lifetime in days. Stored as that many days in hours;
    /// ignored when <c>maxSessionLifetimeHours</c> is sent.
    /// </summary>
    public int? MaxSessionLifetimeDays { get; set; }
    /// <summary>Constant wall-clock budget in milliseconds for the pre-authentication login path, against timing side channels; 0 disables it. Negative values are ignored.</summary>
    public int? LoginResponseDelayMs { get; set; }
    /// <summary>System-use notice users must acknowledge on the login pages before signing in; empty removes it.</summary>
    public string? LoginBanner { get; set; }
    /// <summary>Heading above <c>loginBanner</c>; empty restores the default "System Use Notification".</summary>
    public string? LoginBannerTitle { get; set; }
    /// <summary>Whether system super-administrators may approve their own requests. Changing it needs a system-super.</summary>
    public bool? AllowSystemSuperSelfApproval { get; set; }
    /// <summary>Whether mTLS client certificates must pass a revocation check; false fails open.</summary>
    public bool? RequireMtlsOcspCheck { get; set; }
    /// <summary>Lifetime of a step-up MFA token in seconds, clamped to 30–300.</summary>
    public int? StepUpTokenTtlSeconds { get; set; }
    /// <summary>Lifetime in seconds of the MFA token issued after password verification during login, clamped to 60–900.</summary>
    public int? MfaSessionTtlSeconds { get; set; }
    /// <summary>How long a WebAuthn challenge stays valid, in seconds, clamped to 30–600.</summary>
    public int? WebAuthnChallengeTtlSeconds { get; set; }
    /// <summary>Whether WebAuthn ceremonies require user verification (PIN or biometric) on the authenticator.</summary>
    public bool? RequireWebAuthnUserVerification { get; set; }
    /// <summary>Step-up failures by one user within the window before step-up is locked; values under 1 are ignored.</summary>
    public int? StepUpFailureThreshold { get; set; }
    /// <summary>Sliding window in seconds for <c>stepUpFailureThreshold</c>; values under 30 are ignored.</summary>
    public int? StepUpFailureWindowSeconds { get; set; }
    /// <summary>Whether a CA without a delegated OCSP responder certificate may sign responses with its own key; when false the responder answers <c>unauthorized</c>.</summary>
    public bool? AllowCaDirectSigning { get; set; }
    /// <summary>Whether the OCSP responder refuses a delegated responder certificate lacking <c>id-pkix-ocsp-nocheck</c>; when false it only warns.</summary>
    public bool? RequireNoCheckExtension { get; set; }
    /// <summary>Whether unsigned OCSP requests are refused with <c>sigRequired</c>.</summary>
    public bool? RequireSignedRequests { get; set; }
    /// <summary>Default <c>nextUpdate</c> distance in minutes on <c>good</c> OCSP responses; values under 1 are ignored.</summary>
    public int? DefaultGoodResponseTtlMinutes { get; set; }
    /// <summary>Default <c>nextUpdate</c> distance in minutes on <c>revoked</c> OCSP responses; values under 1 are ignored.</summary>
    public int? DefaultRevokedResponseTtlMinutes { get; set; }
    /// <summary>Most certificate status requests one OCSP request may carry; values under 1 are ignored.</summary>
    public int? MaxSingleRequestsPerRequest { get; set; }
    /// <summary>User quorum for controlled-user ceremonies (promote/demote/delete). Min 1.</summary>
    public int? UserQuorum { get; set; }
    // Keystore KDF cost — raise as hardware improves; existing files re-stamp on append.
    /// <summary>scrypt cost parameter N used when a keystore file is written: a power of two from 2^14 to 2^20, with 128 · N · r at most 1 GiB, or 400.</summary>
    public int? KeystoreScryptN { get; set; }
    /// <summary>scrypt block size r used when a keystore file is written: 1 to 32, with 128 · N · r at most 1 GiB, or 400.</summary>
    public int? KeystoreScryptR { get; set; }
    /// <summary>scrypt parallelism p used when a keystore file is written: 1 to 16, or 400.</summary>
    public int? KeystoreScryptP { get; set; }
    /// <summary>Whether instance CAs need a key ceremony. Ceremony-gated unless the caller is a system-super.</summary>
    public bool? RequireKeyCeremony { get; set; }
    /// <summary>Approvals for key ceremonies on instance CAs (minimum 1). Ceremony-gated unless the caller is a system-super.</summary>
    public int? CeremonyRequiredApprovals { get; set; }
    /// <summary>Longest leaf validity in days for instance CAs; 0 is unlimited.</summary>
    public int? MaxValidityDays { get; set; }
    /// <summary>What happens above <c>maxValidityDays</c> for instance CAs.</summary>
    public ValidityCeilingBehavior? ValidityCeilingBehavior { get; set; }

    /// <summary>A copy without the ceremony-gated fields, for auditing what was applied directly.</summary>
    internal SecurityPolicyUpdateRequest WithoutCeremonyGatedFields()
    {
        var copy = (SecurityPolicyUpdateRequest)MemberwiseClone();
        copy.RequireKeyCeremony = null;
        copy.CeremonyRequiredApprovals = null;
        return copy;
    }
}

/// <summary>
/// Whether the instance is still set up for a single administrator while it has more than one:
/// the counts and the judgment of <c>GET /api/v1/admin/security-policy/administrators</c>.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="SystemSuperCount">The active system super-administrators.</param>
/// <param name="SelfApprovalAllowed">Whether system super-administrators may approve their own requests.</param>
/// <param name="KeyCeremonyRequired">The instance's own key ceremony switch.</param>
/// <param name="Outgrown">True when either <c>selfApprovalOutgrown</c> or <c>ceremoniesOutgrown</c> is.</param>
/// <param name="SelfApprovalOutgrown">True when there are several system super-administrators and self-approval is allowed.</param>
/// <param name="CeremoniesOutgrown">True when <c>caManagerCount</c> is two or more and some scope has ceremonies off.</param>
/// <param name="CaManagerCount">The distinct active accounts that could manage a CA in a scope whose ceremony switch is off.</param>
/// <param name="InstanceCeremoniesOff">True when the instance's key ceremony switch is off.</param>
/// <param name="SpacesWithCeremoniesOff">Each space (not deleted) whose key ceremony switch is off, with its CA count.</param>
/// <param name="PrivilegedAdministrators">The active, unlocked accounts other than service accounts that hold the system administrator or system super-administrator tier.</param>
/// <param name="UserQuorum">The approvals a change to an instance-wide privileged account needs.</param>
/// <param name="MoreThanOneAdministrator">True when <c>privilegedAdministrators</c> is two or more.</param>
public sealed record SecurityPolicyAdministrators(
    int SystemSuperCount,
    bool SelfApprovalAllowed,
    bool KeyCeremonyRequired,
    bool Outgrown,
    bool SelfApprovalOutgrown,
    bool CeremoniesOutgrown,
    int CaManagerCount,
    bool InstanceCeremoniesOff,
    IReadOnlyList<SpaceWithCeremoniesOff> SpacesWithCeremoniesOff,
    int PrivilegedAdministrators,
    int UserQuorum,
    bool MoreThanOneAdministrator);

/// <summary>
/// The 202 answer to a security policy change that opened an instance policy-change ceremony:
/// the ceremony-gated fields wait for approval, the other fields are saved.
/// </summary>
/// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
/// <param name="CeremonyId">The ceremony to approve.</param>
/// <param name="RequiresCeremony">Always true.</param>
/// <param name="Message">How to approve the change.</param>
/// <param name="Policy">The security policy now stored; the ceremony-gated fields keep their earlier values until the ceremony is approved.</param>
public sealed record SecurityPolicyCeremonyPending(Guid? CeremonyId, bool RequiresCeremony, string Message, SecurityPolicyEntity Policy);
