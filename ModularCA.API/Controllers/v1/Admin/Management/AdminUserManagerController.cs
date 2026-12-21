using ModularCA.Shared.Authorization;
using ModularCA.API.Filters;
using FluentValidation;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.API.Controllers.v1.Auth;
using ModularCA.API.Middleware;
using ModularCA.API.Validation.Users;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Management;
using ModularCA.API.Startup;


namespace ModularCA.API.Controllers.v1.Admin.Management
{
    /// <summary>
    /// Admin endpoints for managing user accounts including creation, role assignment, and deletion.
    /// </summary>
    /// <remarks>
    /// A user account belongs to no CA, so none of these routes can name the CA a CA-scoped policy
    /// would check, and such a policy refuses every write here below system scope. The write
    /// routes therefore carry a gate that only asks "does the caller hold the administering
    /// capability at some scope" (<c>UserAdministrator</c>: <c>user.manage</c>;
    /// <c>GroupMembershipAdministrator</c>: <c>group.manage</c>), and each action decides against
    /// its target:
    /// <list type="bullet">
    /// <item>The account must be one the caller can see, by the rule the reads use
    /// (<see cref="ScopeToCallerAsync(UserEntityDto)"/>); otherwise 404, as for a missing id.</item>
    /// <item>An account change needs <c>user.manage</c> on every scope the account holds anything
    /// in (<see cref="UserAdministrationAccess"/>), then the controlled-tier rules
    /// (<see cref="AuthorizeAccountAdministrationAsync"/>, <see cref="OpenAccountCeremonyAsync"/>).</item>
    /// <item>A membership change needs <c>group.manage</c> on the group's own scope
    /// (<see cref="AuthorizeGroupAssignmentAsync"/>), then the controlled-tier rules.</item>
    /// </list>
    /// The gate is safe only because of those checks; an action added here must make them too.
    /// </remarks>
    [ApiController]
    [Route("api/v1/admin/users")]
    [Authorize]
    [NodeRole(ProcessRole.Control)]
    public class AdminUserManagerController(
        ModularCADbContext dbContext,
        IUserManagementService userService,
        ICurrentUserService currentUser,
        IAuditService auditService,
        IDistributedCache cache,
        ISecurityAlertService alertService,
        IValidator<CreateUserRequest> createValidator,
        IValidator<UpdateUserRequest> updateValidator,
        IControlledUserCeremonyService controlledUserSvc,
        ICaGroupAuthorizationService groupAuth) : ControllerBase
    {
        private readonly ModularCADbContext _dbContext = dbContext;
        private readonly IUserManagementService _userService = userService;
        private readonly IControlledUserCeremonyService _controlledUserSvc = controlledUserSvc;
        private readonly ICaGroupAuthorizationService _groupAuth = groupAuth;
        private readonly ICurrentUserService _currentUser = currentUser;
        private readonly IAuditService _audit = auditService;
        private readonly IDistributedCache _cache = cache;
        private readonly ISecurityAlertService _alertService = alertService;
        private readonly IValidator<CreateUserRequest> _createValidator = createValidator;
        private readonly IValidator<UpdateUserRequest> _updateValidator = updateValidator;

        /// <summary>
        /// Retrieves all user accounts. Read-only; accessible to auditors.
        /// </summary>
        [HttpGet]
        [Authorize(Policy = "CaDirectoryViewer")]
        [ProducesResponseType(typeof(List<UserEntityDto>), 200)]
        public async Task<IActionResult> GetUsers()
        {
            // Needs group.view (CaDirectoryViewer), which auditors, operators and administrators
            // hold and a requester does not: cert.view alone used to be enough, so any requester
            // could read this list.
            // Scoped to the caller's spaces. The policy carries no CA in the route, which
            // the handler satisfies for a GET when the capability is held on ANY CA; and the service
            // has no space predicate. A single-CA auditor in one space could list every account
            // in every space, with group memberships (system groups included) and password expiry
            // dates: a ready-made target list for password spraying.
            var users = await ScopeToCallerAsync(await _userService.GetAllUsers());
            await WithholdSignInFactsAsync(users);
            return Ok(users);
        }

        /// <summary>
        /// Lists the deleted accounts whose rows were retained because requests or approvals still
        /// name them, with those counts. A deleted account holds nothing in any scope, so there is
        /// no scope to show it to: the list is for holders of user.manage at system scope.
        /// </summary>
        [HttpGet("deleted")]
        [Authorize(Policy = "SystemUserAdministrator")]
        [ProducesResponseType(typeof(List<RetainedAccountDto>), 200)]
        public async Task<IActionResult> GetDeletedUsers() => Ok(await _userService.GetRetainedAccounts());

        /// <summary>
        /// Returns one user account, with what the caller may do to it.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The account has the fields of the user list, and its <c>groups</c> narrowed to those the
        /// caller may view. Besides them it carries <c>signIn</c>: <c>authenticatorApps</c>,
        /// <c>securityKeys</c>, <c>clientCertificates</c> (those that can still sign in),
        /// <c>activeSessions</c> and <c>passwordChangedAt</c>. <c>signIn</c>,
        /// <c>lockoutEndUtc</c>, <c>failedLoginAttempts</c> and <c>mfaEnrolledAt</c> are given only
        /// to a caller who may administer the account, or to the account itself, which
        /// <c>signInFactsShown</c> says; otherwise they are null.
        /// </para>
        /// <para>
        /// <c>actions</c> says what the caller may do to the account, by the rules the account routes
        /// apply, so the console offers only what the server would take: <c>edit</c>,
        /// <c>disable</c>, <c>enable</c>, <c>unlock</c>, <c>resetPassword</c>, <c>resetMfa</c> and
        /// <c>delete</c>, each with <c>allowed</c>, <c>reason</c> (why not) and
        /// <c>opensCeremony</c> (whether it opens a controlled-user ceremony instead of applying).
        /// </para>
        /// <para>
        /// 404 for an account that does not exist and for one the caller may not see in the user
        /// directory, with the same answer.
        /// </para>
        /// </remarks>
        /// <param name="id">The account's id.</param>
        [HttpGet("{id:guid}")]
        [Authorize(Policy = "CaDirectoryViewer")]
        [ProducesResponseType(typeof(UserEntityDto), 200)]
        public async Task<IActionResult> GetUserById(Guid id)
        {
            var user = await ScopeToCallerAsync(await _userService.GetUserById(id));
            if (user == null)
                return NotFound(new { message = $"User with ID {id} not found" });
            await WithholdSignInFactsAsync([user]);
            if (user.SignInFactsShown)
                user.SignIn = await SignInFactsAsync(id);
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User != null)
                user.Actions = await AccountActionsAsync(_currentUser.User.Id, id, user.PasswordSource);
            return Ok(user);
        }

        /// <summary>
        /// What the account can do and why: per group it is in, the group's base role, other
        /// roles and every capability with its source and where it applies; then the roles and
        /// capabilities assigned to the account directly. Groups, roles and grants outside the
        /// caller's <c>group.view</c> fence are left out without a trace, and an account the
        /// caller cannot see is 404, as one that does not exist.
        /// </summary>
        [HttpGet("{id:guid}/access")]
        [Authorize(Policy = "CaDirectoryViewer")]
        [ProducesResponseType(typeof(UserAccessDto), 200)]
        public async Task<IActionResult> GetUserAccess(Guid id)
        {
            if (await ScopeToCallerAsync(await _userService.GetUserById(id)) == null)
                return NotFound(new { message = $"User with ID {id} not found" });
            return Ok(await AccessExplainer.ExplainUserAsync(_dbContext, id, SpaceFence.From(HttpContext, Capabilities.GroupView)));
        }

        /// <summary>The account's second factors, refreshable sessions and when its password was last set.</summary>
        private async Task<UserSignInFactsDto> SignInFactsAsync(Guid id)
        {
            var now = DateTime.UtcNow;
            return new UserSignInFactsDto
            {
                AuthenticatorApps = await _dbContext.TotpSecrets.AsNoTracking().CountAsync(t => t.UserId == id && t.IsVerified),
                SecurityKeys = await _dbContext.Fido2Credentials.AsNoTracking().CountAsync(c => c.UserId == id),
                ClientCertificates = await _dbContext.MtlsCredentials.AsNoTracking().CountAsync(c => c.UserId == id && !c.IsRevoked),
                ActiveSessions = await _dbContext.RefreshTokens.AsNoTracking().CountAsync(t => t.UserId == id && !t.IsRevoked && t.ExpiresAt > now),
                PasswordChangedAt = await _dbContext.PasswordHistory.AsNoTracking().Where(h => h.UserId == id)
                    .OrderByDescending(h => h.ChangedAt).Select(h => (DateTime?)h.ChangedAt).FirstOrDefaultAsync(),
            };
        }

        /// <summary>
        /// What <paramref name="callerId"/> may do to the account <paramref name="id"/>, by the
        /// checks <see cref="UpdateUser"/>, <see cref="ResetUserPassword"/>,
        /// <see cref="ResetUserMfa"/> and <see cref="DeleteUser"/> make, in their order: the scope
        /// gate, the tier gate, the last-controlled-user guard, the ceremony a non-super opens for
        /// a controlled account and the pending-promotion refusal. A ceremony whose quorum nobody
        /// could reach is found only when it is opened. Resets of one's own account are not
        /// offered: the routes take them, but one's own password and second factors are changed
        /// under My Account. A caller below system scope gets "You cannot administer this account"
        /// for any refusal that could tell of a scope outside their view; the routes keep their
        /// own answers.
        /// </summary>
        private async Task<UserAccountActionsDto> AccountActionsAsync(Guid callerId, Guid id, PasswordSource passwordSource)
        {
            var isSelf = callerId == id;
            var isSuper = await _controlledUserSvc.IsSuperAsync(callerId);
            var scope = await UserAdministrationAccess.RefusalAsync(_dbContext, _groupAuth, _controlledUserSvc, callerId, id);
            var systemScope = await UserAdministrationAccess.RefusalAsync(_dbContext, _groupAuth, _controlledUserSvc, callerId, id, systemScopeOnly: true);
            const string NotDominated = "This account holds a privileged tier you do not dominate.";
            var tierOk = isSelf || await _controlledUserSvc.CanAdministerAccountAsync(callerId, id);
            var tier = await _controlledUserSvc.GetDeletionTierAsync(id);
            var ceremony = !isSelf && tier != null && !isSuper;
            string? initiate = ceremony && !await _controlledUserSvc.CanInitiateAsync(callerId, tier!.Value)
                ? "You cannot change the account of a user above your own tier." : null;
            string? pending = !isSelf && !isSuper && !ceremony && await _controlledUserSvc.HasOpenPromotionAsync(id)
                ? "A promotion of this user is pending; it must be executed or rejected first." : null;
            string? last = tier != null && await _controlledUserSvc.CountDominatingControlledUsersAsync(tier.Value, id, actorUserId: callerId) == 0
                ? "This is the last user who can administer its scope." : null;

            // A caller who does not see every scope is not told why beyond that: a refusal could
            // name a holding, a tier or a pending ceremony in a scope outside their view.
            var seesAll = isSuper || await UserAdministrationAccess.HoldsAtSystemScopeAsync(_groupAuth, callerId, Capabilities.UserManage);
            const string Neutral = "You cannot administer this account.";
            if (!seesAll)
            {
                if (scope != null) scope = Neutral;
                if (pending != null) pending = Neutral;
                if (initiate != null) initiate = Neutral;
                if (last != null) last = Neutral;
            }
            var blocker = await _userService.DeletionBlockerAsync(id) is { } b ? (seesAll ? b : Neutral) : null;

            AccountActionDto Decide(params string?[] reasons)
            {
                var reason = reasons.FirstOrDefault(r => r != null);
                return new AccountActionDto { Allowed = reason == null, Reason = reason, OpensCeremony = reason == null && ceremony };
            }
            string? Tier() => tierOk ? null : seesAll ? NotDominated : Neutral;
            string? Self(string what) => isSelf ? what : null;

            return new UserAccountActionsDto
            {
                Edit = Decide(scope, Tier(), initiate, pending),
                Enable = Decide(scope, Tier(), initiate, pending),
                Unlock = Decide(scope, Tier(), initiate, pending),
                Disable = Decide(Self("You cannot disable your own account."), scope, Tier(), last, initiate, pending),
                ResetPassword = Decide(Self("Change your own password under My Account."), scope, Tier(),
                    passwordSource == PasswordSource.Directory
                        ? "This account's password is checked by the directory only. Reset it there, or set the password source to Local first."
                        : null,
                    initiate, pending),
                ResetMfa = Decide(Self("Manage your own second factors under My Account."), systemScope, Tier(), initiate, pending),
                Delete = Decide(Self("You cannot delete your own account."), scope, Tier(), blocker, last, initiate),
            };
        }

        /// <summary>
        /// Retrieves a single user account by username. Read-only; accessible to auditors.
        /// </summary>
        [HttpGet("by-username/{username}")]
        [Authorize(Policy = "CaDirectoryViewer")]
        [ProducesResponseType(typeof(UserEntityDto), 200)]
        public async Task<IActionResult> GetUserByUsername(string username)
        {
            var user = await ScopeToCallerAsync(await _userService.GetUserByUsername(username));
            if (user == null)
                return NotFound(new { message = $"User with username {username} not found" });
            await WithholdSignInFactsAsync([user]);
            return Ok(user);
        }

        /// <summary>
        /// Retrieves a single user account by email address. Read-only; accessible to auditors.
        /// </summary>
        [HttpGet("by-email")]
        [Authorize(Policy = "CaDirectoryViewer")]
        [ProducesResponseType(typeof(UserEntityDto), 200)]
        public async Task<IActionResult> GetUserByEmail([FromQuery] string email)
        {
            var user = await ScopeToCallerAsync(await _userService.GetUserByEmail(email));
            if (user == null)
                return NotFound(new { message = $"User with email {email} not found" });
            await WithholdSignInFactsAsync([user]);
            return Ok(user);
        }

        /// <summary>
        /// Restricts a user list to accounts that share a space with the caller, and each account's
        /// group memberships to the groups inside the caller's fence, by
        /// <see cref="UserDirectoryVisibility"/>. A caller whose <c>group.view</c> fence is
        /// instance-wide sees everyone.
        /// </summary>
        private async Task<List<UserEntityDto>> ScopeToCallerAsync(List<UserEntityDto> users)
        {
            var fence = SpaceFence.From(HttpContext, Capabilities.GroupView);
            var visibleGroupIds = await UserDirectoryVisibility.VisibleGroupIdsAsync(_dbContext, fence);
            if (visibleGroupIds == null)
                return users;
            if (fence.IsEmpty)
                return [];

            var grantVisible = await UserDirectoryVisibility.VisibleThroughGrantsAsync(_dbContext, fence, users.Select(u => u.Id).ToList());
            var visible = new List<UserEntityDto>();
            foreach (var u in users)
            {
                var groups = u.Groups?.Where(g => visibleGroupIds.Contains(g.GroupId)).ToList() ?? [];
                if (groups.Count == 0 && !grantVisible.Contains(u.Id))
                    continue;
                u.Groups = groups;
                visible.Add(u);
            }
            return visible;
        }

        /// <summary>
        /// Clears the sign-in facts (temporary lockout end, failed sign-ins, second-factor
        /// enrollment) of every account the caller may not administer
        /// (<see cref="UserAdministrationAccess.AdministrableAsync"/>), their own excepted, and says
        /// so in <see cref="UserEntityDto.SignInFactsShown"/>. A directory viewer sees who exists
        /// and whether they are locked or disabled, not how close a guessed password is to a lockout
        /// or which accounts have no second factor.
        /// </summary>
        private async Task WithholdSignInFactsAsync(List<UserEntityDto> users)
        {
            await _currentUser.EnsureLoadedAsync();
            var shown = _currentUser.User == null
                ? []
                : await UserAdministrationAccess.AdministrableAsync(_dbContext, _groupAuth, _controlledUserSvc, _currentUser.User.Id, users.Select(u => u.Id).ToList());
            foreach (var u in users)
            {
                u.SignInFactsShown = shown.Contains(u.Id);
                if (u.SignInFactsShown) continue;
                u.LockoutEndUtc = null;
                u.FailedLoginAttempts = null;
                u.MfaEnrolledAt = null;
            }
        }

        /// <summary>
        /// Single-user form of <see cref="ScopeToCallerAsync(List{UserEntityDto})"/>. An account
        /// outside the caller's scope comes back as null, which the endpoints report as not found
        /// rather than forbidden, so a lookup by username or email cannot confirm that an account
        /// exists in another space.
        /// </summary>
        private async Task<UserEntityDto?> ScopeToCallerAsync(UserEntityDto? user)
        {
            if (user == null)
                return null;
            var visible = await ScopeToCallerAsync(new List<UserEntityDto> { user });
            return visible.Count == 1 ? user : null;
        }

        /// <summary>
        /// The one 404 every write answers for an account the caller may not act on, whether the
        /// id names nothing or names an account outside the caller's view, so the two cannot be
        /// told apart.
        /// </summary>
        private NotFoundObjectResult UserNotFound(Guid id) => NotFound(new { message = $"User with ID {id} not found" });

        /// <summary>
        /// Whether the account exists and the caller may see it: their own account always, any
        /// other by the rule the reads apply (<see cref="ScopeToCallerAsync(UserEntityDto)"/>, the
        /// <c>group.view</c> fence). A write on an account that fails this answers
        /// <see cref="UserNotFound"/>.
        /// </summary>
        private async Task<bool> IsVisibleToCallerAsync(Guid userId)
        {
            var user = await _userService.GetUserById(userId);
            if (user == null) return false;
            if (_currentUser.User?.Id == userId) return true;
            return await ScopeToCallerAsync(user) != null;
        }

        /// <summary>
        /// Creates a user account with a password, optionally in some groups.
        /// </summary>
        /// <remarks>
        /// <para>
        /// The body has <c>username</c> (required, at most 64 characters: letters, digits,
        /// <c>.</c>, <c>_</c> and <c>-</c>), <c>email</c> (required, at most 254 characters),
        /// <c>password</c> (held to the password policy), <c>firstName</c> and <c>lastName</c> (at
        /// most 100 characters each), <c>displayName</c> (made from the names when left out),
        /// <c>groupIds</c>, and the flags <c>isActive</c> (default true), <c>isLocked</c>,
        /// <c>passwordNeverExpires</c> and <c>passwordChangeOnNextLogon</c> (default false). A
        /// field that breaks these rules, a username or email another account has, a username a
        /// deleted account kept, and a password the policy refuses are 400.
        /// </para>
        /// <para>
        /// The caller needs <c>user.manage</c> at some scope and a step-up for <c>create-user</c> in
        /// the <c>X-MFA-Token</c> header (403 otherwise). For each of <c>groupIds</c>: a group that
        /// does not exist or lies outside the spaces where the caller holds <c>group.view</c> is
        /// 404, the caller needs <c>group.manage</c> on the group's own scope (403), and a privileged
        /// group is refused (403) unless the caller is a system super-administrator: add that
        /// membership afterwards, through a controlled-user ceremony. An administrator below system
        /// scope must name at least one group (400): an account in no group belongs to no scope, and
        /// nobody below system scope could administer it afterwards.
        /// </para>
        /// <para>
        /// The answer is <c>message</c> and the new account's <c>id</c>; audited as
        /// <c>UserCreated</c>. 401 when the caller's account cannot be loaded.
        /// </para>
        /// </remarks>
        /// <param name="request">The new account.</param>
        /// <param name="mfaToken">The step-up token for <c>create-user</c>.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost]
        [Authorize(Policy = "UserAdministrator")]
        [ProducesResponseType(typeof(UserManagerCreated), 200)]
        public async Task<IActionResult> CreateUser([FromBody] CreateUserRequest request,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            // The gate again, for a caller that reached the action by another path: creating an
            // account is user administration, which ca.manage (an operator) does not confer.
            if (!await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id)
                && !await UserAdministrationAccess.HoldsAtSomeScopeAsync(_groupAuth, _currentUser.User.Id, Capabilities.UserManage))
                return StatusCode(403, new { error = "You need user.manage to create a user." });
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.CreateUser))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            // Shape-validate username/email/name before touching the service.
            // Normalize identity fields to NFC so the DB row matches the form the login path will see.
            request.Username = UserFieldValidators.NormalizeIdentity(request.Username) ?? request.Username;
            request.Email = UserFieldValidators.NormalizeIdentity(request.Email) ?? request.Email;
            var createValidation = await _createValidator.ValidateAsync(request);
            if (!createValidation.IsValid)
                return BadRequest(new { error = string.Join("; ", createValidation.Errors.Select(e => e.ErrorMessage)) });

            // Membership assigned at creation goes through the same tier gate as every other
            // membership write. Checked BEFORE the account is created so a refusal cannot leave a
            // half-provisioned user behind.
            var callerIsSuper = await _controlledUserSvc.IsSuperAsync(_currentUser.User.Id);
            foreach (var groupId in request.GroupIds ?? new List<Guid>())
            {
                if (await AuthorizeGroupAssignmentAsync(groupId) is { } denied)
                    return denied;

                // A controlled membership needs a ceremony, which has no path for an account that
                // does not exist yet; otherwise the creator would choose the password of a new admin.
                var group = await _dbContext.CaGroups.FindAsync(groupId);
                if (!callerIsSuper && group != null && await _controlledUserSvc.ClassifyGroupAsync(group) != null)
                    return StatusCode(403, new
                    {
                        error = $"Group '{group.DisplayName ?? group.Name}' confers a privileged tier. Create the user without it, "
                                + "then add the membership, which goes through a controlled-user ceremony."
                    });
            }

            if ((request.GroupIds?.Count ?? 0) == 0
                && !await UserAdministrationAccess.MayHandleUnscopedAccountsAsync(_groupAuth, _controlledUserSvc, _currentUser.User.Id))
                return BadRequest(new
                {
                    error = "Name at least one group you manage. An account in no group belongs to no scope, "
                            + "and only a system administrator can create or administer one."
                });

            var (success, error) = await _userService.CreateUser(request, _currentUser.User.Id);
            if (success)
            {
                // Look up the created user to return their ID
                var created = await _userService.GetUserByUsername(request.Username);
                await _audit.LogAsync(AuditActionType.UserCreated, _currentUser.User?.Id, _currentUser.User?.Username,
                    "User", created?.Id.ToString(), new { request.Username, request.Email, request.GroupIds },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new { message = $"User {request.Username} created", id = created?.Id });
            }
            return BadRequest(new { error = error ?? $"Failed to create user {request.Username}" });
        }

        /// <summary>
        /// Updates a user account (e.g. activate/deactivate). Requires user.manage at some scope
        /// (the <c>UserAdministrator</c> gate) and step-up MFA verification. The account must be
        /// visible to the caller (404 otherwise, as for a missing id) and the caller must hold
        /// user.manage on every scope the account holds anything in (403 otherwise); that holds for
        /// a name change too, and for the caller's own account.
        /// Only identity fields whose value differs from the account's are applied. Changing one
        /// (username, email, enabled, locked, password expiry, forced change, password source) on another account
        /// needs a caller who dominates every tier it holds (403 otherwise); when that account holds
        /// a controlled tier and the caller is not system-super, the whole update opens a
        /// controlled-user ceremony instead (202 with the ceremony id). Disabling or locking the
        /// last other active dominator of the account's scope is refused (400), as deletion is.
        /// A password is never set here (400): use reset-password. An empty or whitespace username
        /// or email is refused (400). Unlocking also clears a temporary lockout and the failed-login
        /// count. An identity-altering change to another account with a pending promotion is
        /// refused (409) unless the caller is system-super. Nobody changes their own password
        /// source (400). A password source change that applies is audited as
        /// <c>UserPasswordSourceChanged</c> with the old and new value.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Restriction)]
        [HttpPut("{id:guid}")]
        [Authorize(Policy = "UserAdministrator")]
        [ProducesResponseType(typeof(UserManagerMessage), 200)]
        [ProducesResponseType(typeof(UserManagerCeremonyOpened), 202)]
        public async Task<IActionResult> UpdateUser(Guid id, [FromBody] UpdateUserRequest request,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateUser, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            // Shape-validate any username/email that the caller is changing.
            request.Username = UserFieldValidators.NormalizeIdentity(request.Username);
            request.Email = UserFieldValidators.NormalizeIdentity(request.Email);
            if ((request.Username != null && string.IsNullOrWhiteSpace(request.Username))
                || (request.Email != null && string.IsNullOrWhiteSpace(request.Email)))
                return BadRequest(new { error = "Username and email cannot be empty. Omit a field to leave it unchanged." });
            var updateValidation = await _updateValidator.ValidateAsync(request);
            if (!updateValidation.IsValid)
                return BadRequest(new { error = string.Join("; ", updateValidation.Errors.Select(e => e.ErrorMessage)) });
            if (request.Password != null)
                return BadRequest(new { error = "A password cannot be set here. Use reset-password." });

            if (_currentUser.User?.Id == id && request.IsActive == false)
                return BadRequest(new { error = "You cannot deactivate your own account" });

            if (await AuthorizeAccountScopeAsync(id) is { } outOfScope)
                return outOfScope;
            var target = await _dbContext.Users.AsNoTracking().FirstOrDefaultAsync(u => u.Id == id);
            if (target == null)
                return UserNotFound(id);

            // A Directory account switching itself to Local would bring back a local password the
            // directory no longer vouches for; the same request from another administrator goes
            // through the tier gate and, for a controlled account, a ceremony.
            if (_currentUser.User?.Id == id && request.PasswordSource != null && request.PasswordSource != target.PasswordSource)
                return BadRequest(new { error = "You cannot change your own password source. Ask another administrator." });
            var change = new ModularCA.Shared.Models.ControlledIdentityChange
            {
                Username = request.Username != null && request.Username != target.Username ? request.Username : null,
                Email = request.Email != null && request.Email != target.Email ? request.Email : null,
                IsActive = request.IsActive != null && request.IsActive != target.IsActive ? request.IsActive : null,
                IsLocked = request.IsLocked != null
                           && (request.IsLocked != target.IsLocked || (request.IsLocked == false && target.LockoutEndUtc > DateTime.UtcNow))
                    ? request.IsLocked : null,
                PasswordNeverExpires = request.PasswordNeverExpires != null && request.PasswordNeverExpires != target.PasswordNeverExpires ? request.PasswordNeverExpires : null,
                PasswordChangeOnNextLogon = request.PasswordChangeOnNextLogon != null && request.PasswordChangeOnNextLogon != target.PasswordChangeOnNextLogon ? request.PasswordChangeOnNextLogon : null,
                PasswordSource = request.PasswordSource != null && request.PasswordSource != target.PasswordSource ? request.PasswordSource : null,
            };
            var altersIdentity = change.Username != null || change.Email != null || change.IsActive != null || change.IsLocked != null
                || change.PasswordNeverExpires != null || change.PasswordChangeOnNextLogon != null || change.PasswordSource != null;
            change.FirstName = request.FirstName;
            change.LastName = request.LastName;
            change.DisplayName = request.DisplayName;

            // The instance's mode: locking or deactivating an account is a restriction, which a
            // restricted instance still accepts. Any other change to a user waits for full mode.
            // (DR mode has already refused the request at the filter.)
            var onlyRestricts = change.Username == null && change.Email == null && change.PasswordNeverExpires == null
                && change.PasswordChangeOnNextLogon == null && change.PasswordSource == null
                && change.IsActive != true && change.IsLocked != false
                && request.FirstName == null && request.LastName == null && request.DisplayName == null;
            if (!onlyRestricts && await ModularCA.Auth.Authorization.ModeGateFilter.RequireAsync(
                    HttpContext, ModularCA.Shared.Modes.ModeOperation.Frozen, "Changing a user, other than locking or deactivating the account,") is { } modeRefusal)
                return modeRefusal;

            if (altersIdentity)
            {
                if (await AuthorizeAccountTierAsync(id) is { } denied)
                    return denied;
                if (change.RemovesAccess
                    && await _controlledUserSvc.GetDeletionTierAsync(id) is { } tier
                    && await _controlledUserSvc.CountDominatingControlledUsersAsync(tier, id, actorUserId: _currentUser.User!.Id) == 0)
                    return BadRequest(new { error = "Refusing to disable or lock the last controlled user of this scope." });
                if (await OpenAccountCeremonyAsync(id, target.Username,
                        new ModularCA.Shared.Models.ControlledUserChangeParameters { ChangeType = "UpdateIdentity", Identity = change },
                        "Changing this controlled user's account") is { } accepted)
                    return accepted;
                if (await RefuseWhilePromotionPendingAsync(id) is { } pending)
                    return pending;
            }

            var effective = new UpdateUserRequest
            {
                Username = change.Username, Email = change.Email, FirstName = change.FirstName, LastName = change.LastName,
                DisplayName = change.DisplayName, IsActive = change.IsActive, IsLocked = change.IsLocked,
                PasswordNeverExpires = change.PasswordNeverExpires, PasswordChangeOnNextLogon = change.PasswordChangeOnNextLogon,
                PasswordSource = change.PasswordSource,
            };
            if (!(await _userService.UpdateUser(id, effective)))
                return UserNotFound(id);
            // Drop any cached stamp so the disable/lock change propagates
            // to the next authenticated request instead of waiting 30 s for the cache TTL.
            await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, id);
            await _audit.LogAsync(AuditActionType.UserUpdated, _currentUser.User?.Id, _currentUser.User?.Username,
                "User", id.ToString(), sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
            if (change.PasswordSource is { } newSource)
                await _audit.LogAsync(AuditActionType.UserPasswordSourceChanged, _currentUser.User?.Id, _currentUser.User?.Username,
                    "User", id.ToString(),
                    new { Old = target.PasswordSource.ToString(), New = newSource.ToString() },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
            return Ok(new { message = $"User {id} updated" });
        }

        /// <summary>
        /// Deletes a user account. Self-deletion is blocked. Requires user.manage at some scope (the
        /// <c>UserAdministrator</c> gate) and step-up MFA verification. The account must be visible
        /// to the caller (404 otherwise, as for a missing id), the caller must hold user.manage on
        /// every scope the account holds anything in, and must dominate every tier it holds (403).
        /// Deleting a controlled user is refused for every caller when no one other than the caller would
        /// still dominate its tier; otherwise non-super opens a ceremony, which for a caller below
        /// system scope records the scopes the account is in and expires if it leaves them.
        /// An account that made a certificate request or gave an approval is retained, not removed:
        /// the answer is still 200, with <c>retained: true</c>, the row stays hidden with its id and
        /// username so that history keeps naming it, and its memberships, grants, sessions and
        /// credentials are removed. The enrollment account of a Kerberos realm is refused (409).
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpDelete("{id:guid}")]
        [Authorize(Policy = "UserAdministrator")]
        [ProducesResponseType(typeof(UserManagerDeleted), 200)]
        [ProducesResponseType(typeof(UserManagerCeremonyOpened), 202)]
        public async Task<IActionResult> DeleteUser(Guid id,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.DeleteUser, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            if (_currentUser.User?.Id == id)
                return BadRequest(new { error = "You cannot delete your own account" });

            // Scope and tier before anything else: an account with no controlled tier (a requester,
            // an auditor, a system auditor) is deleted directly below, so this is its only check.
            if (await AuthorizeAccountAdministrationAsync(id) is { } denied)
                return denied;

            // A realm's enrollment account cannot be deleted at all. Said here, before a ceremony
            // is opened for a deletion that could never be carried out.
            if (await _userService.DeletionBlockerAsync(id) is { } blocker)
                return Conflict(new { error = blocker });

            // Controlled-user gate: deleting a user who holds a controlled tier (admin/CA-admin)
            // requires a ceremony for non-super, with the last-controlled-user guard.
            var delTier = await _controlledUserSvc.GetDeletionTierAsync(id);
            if (delTier != null
                && await _controlledUserSvc.CountDominatingControlledUsersAsync(delTier.Value, id, actorUserId: _currentUser.User!.Id) == 0)
                return BadRequest(new { error = "Refusing to delete the last controlled user of this scope." });
            if (delTier != null && !await _controlledUserSvc.IsSuperAsync(_currentUser.User!.Id))
            {
                if (!await _controlledUserSvc.CanInitiateAsync(_currentUser.User.Id, delTier.Value))
                    return StatusCode(403, new { error = "You cannot delete a user above your own tier." });

                var targetUsername = (await _userService.GetUserById(id))?.Username;
                var ceremonyId = await _controlledUserSvc.InitiateChangeAsync(
                    new ModularCA.Shared.Models.ControlledUserChangeParameters
                    {
                        ChangeType = "DeleteUser",
                        TargetUserId = id,
                        TargetUsername = targetUsername,
                        TargetScopes = await UserAdministrationAccess.ScopesToPinAsync(_dbContext, _groupAuth, _controlledUserSvc, _currentUser.User.Id, id),
                    },
                    delTier.Value,
                    _currentUser.User!.Id,
                    _currentUser.User!.Username ?? string.Empty);

                return Accepted(new
                {
                    ceremonyId,
                    requiresCeremony = true,
                    message = "Deleting this controlled user requires a controlled-user ceremony. "
                              + "Approve via /api/v1/admin/ceremonies/" + ceremonyId + "/approve."
                });
            }

            var history = await _userService.RetainedHistoryAsync(id);
            if (await _userService.DeleteUser(id))
            {
                // Access tokens already issued stop at the next request, not after the cache TTL.
                await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, id);
                await _audit.LogAsync(AuditActionType.UserDeleted, _currentUser.User?.Id, _currentUser.User?.Username,
                    "User", id.ToString(), new { Retained = history != null, History = history },
                    HttpContext.Connection.RemoteIpAddress?.ToString());
                return Ok(new
                {
                    message = history == null
                        ? $"User {id} deleted"
                        : $"User {id} deleted. The record keeps {history}, so the account's name stays attached to them and cannot be used again.",
                    retained = history != null,
                });
            }
            return UserNotFound(id);
        }

        /// <summary>
        /// Resets another user's password. Requires user.manage at some scope (the <c>UserAdministrator</c>
        /// gate) and step-up MFA verification via X-MFA-Token header. The account must be visible to
        /// the caller (404 otherwise, as for a missing id), and the caller must hold user.manage on
        /// every scope the account holds anything in (403 otherwise).
        /// Refused (403) when the target holds a controlled tier the caller does not dominate. When it
        /// holds any controlled tier and the caller is not system-super, opens a controlled-user
        /// ceremony instead (202 with the ceremony id, no password); the temporary password is then
        /// generated at execute and returned only to whoever executes it. Refused (409) for another
        /// account with a pending promotion unless the caller is system-super, and (409) for a
        /// Directory account, which would never use a local password.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{id:guid}/reset-password")]
        [Authorize(Policy = "UserAdministrator")]
        [ProducesResponseType(typeof(UserManagerPasswordReset), 200)]
        [ProducesResponseType(typeof(UserManagerCeremonyOpened), 202)]
        public async Task<IActionResult> ResetUserPassword(Guid id,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();

            // Require step-up MFA verification for resetting another user's password
            if (_currentUser.User == null)
                return Unauthorized();
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ResetPassword, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            if (await AuthorizeAccountAdministrationAsync(id) is { } denied)
                return denied;
            var resetTarget = await _dbContext.Users.AsNoTracking().Where(u => u.Id == id)
                .Select(u => new { u.Username, u.PasswordSource }).FirstOrDefaultAsync();
            if (resetTarget == null)
                return UserNotFound(id);
            var targetUsername = resetTarget.Username;
            // A temporary local password for a Directory account would never be used.
            if (resetTarget.PasswordSource == PasswordSource.Directory)
                return Conflict(new
                {
                    error = "This account's password is checked by the directory only, so a local password would never be used. "
                            + "Reset it in the directory, or set the account's password source to Local first."
                });
            if (await OpenAccountCeremonyAsync(id, targetUsername,
                    new ModularCA.Shared.Models.ControlledUserChangeParameters { ChangeType = "ResetPassword" },
                    "Resetting this controlled user's password") is { } accepted)
                return accepted;
            if (await RefuseWhilePromotionPendingAsync(id) is { } pending)
                return pending;

            var newPassword = await _userService.ResetUserPassword(id);
            if (newPassword != null)
            {
                // Rotate the stamp cache so outstanding JWTs are rejected
                // on the next request rather than waiting out the TTL.
                await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, id);
                await _audit.LogAsync(AuditActionType.UserPasswordReset, _currentUser.User?.Id, _currentUser.User?.Username,
                    "User", id.ToString(), sourceIp: HttpContext.Connection.RemoteIpAddress?.ToString());
                _ = _alertService.RaiseAlertAsync("AdminPasswordReset", AlertSeverity.Warning, $"Password reset for user {id} by {_currentUser.User?.Username}", new { TargetUserId = id });
                return Ok(new { message = $"User {id} password reset", newPassword });
            }
            return UserNotFound(id);
        }

        /// <summary>
        /// Removes a user's authenticator apps and security keys (TOTP secrets and WebAuthn
        /// credentials), forcing them to re-enroll on next login. Client certificates are kept and
        /// counted in <c>mtlsCredentialsKept</c>; a certificate never signs in on its own, and is
        /// revoked separately when it is not to be trusted. Requires step-up MFA verification
        /// via X-MFA-Token header. Requires user.manage at system scope (the
        /// <c>SystemUserAdministrator</c> policy, checked again in the action): with a password reset
        /// this is a complete takeover of the account, so an administrator of a CA or a space does
        /// not get it, and neither does an operator. An account the caller cannot see answers 404.
        /// Refused (403) when the target holds a controlled tier the caller does not dominate. When it holds any
        /// controlled tier and the caller is not system-super, opens a controlled-user ceremony
        /// instead (202 with the ceremony id). Refused (409) for another account with a pending
        /// promotion unless the caller is system-super. A reset ends the account's sessions.
        /// </summary>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{id:guid}/reset-mfa")]
        [Authorize(Policy = "SystemUserAdministrator")]
        [ProducesResponseType(typeof(UserManagerMfaReset), 200)]
        [ProducesResponseType(typeof(UserManagerCeremonyOpened), 202)]
        public async Task<IActionResult> ResetUserMfa(Guid id,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();

            if (_currentUser.User == null)
                return Unauthorized();
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.ResetMfa, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            if (await AuthorizeAccountAdministrationAsync(id, systemScopeOnly: true) is { } denied)
                return denied;
            var targetUsername = await _dbContext.Users.AsNoTracking().Where(u => u.Id == id).Select(u => u.Username).FirstOrDefaultAsync();
            if (targetUsername == null)
                return UserNotFound(id);
            if (await OpenAccountCeremonyAsync(id, targetUsername,
                    new ModularCA.Shared.Models.ControlledUserChangeParameters { ChangeType = "ResetMfa" },
                    "Resetting this controlled user's MFA") is { } accepted)
                return accepted;
            if (await RefuseWhilePromotionPendingAsync(id) is { } pending)
                return pending;

            if (await _userService.ResetUserMfa(id) is not { } removed)
                return UserNotFound(id);
            await TokenRevocationMiddleware.InvalidateUserStampCacheAsync(_cache, id);

            await _audit.LogAsync(AuditActionType.UserUpdated, _currentUser.User.Id, _currentUser.User.Username,
                "User", id.ToString(),
                new { Action = "MfaReset", removed.TotpSecretsRemoved, removed.WebAuthnCredentialsRemoved, removed.MtlsCredentialsKept },
                HttpContext.Connection.RemoteIpAddress?.ToString());

            _ = _alertService.RaiseAlertAsync("UserMfaReset", AlertSeverity.Critical, $"MFA reset for user {id} by {_currentUser.User?.Username}", new { TargetUserId = id, removed.TotpSecretsRemoved, removed.WebAuthnCredentialsRemoved });
            return Ok(new
            {
                message = $"MFA reset for user {id}",
                totpSecretsRemoved = removed.TotpSecretsRemoved,
                webAuthnCredentialsRemoved = removed.WebAuthnCredentialsRemoved,
                mtlsCredentialsKept = removed.MtlsCredentialsKept
            });
        }

        /// <summary>
        /// The scope gate for any change to an account, the caller's own included. 404
        /// (<see cref="UserNotFound"/>) when the account does not exist or the caller cannot see it;
        /// 403 when the caller does not hold <c>user.manage</c> on every scope the account holds
        /// anything in (<see cref="UserAdministrationAccess.RefusalAsync"/>): an account with a
        /// membership, grant or role in another CA or space, at instance scope, or with none at
        /// all, is not a scoped administrator's to change. With <paramref name="systemScopeOnly"/>
        /// only a system-super or a holder of <c>user.manage</c> at system scope passes.
        /// </summary>
        /// <remarks>
        /// The route gates admit anyone holding <c>user.manage</c> somewhere, so this is the check
        /// that ties the caller's scope to the target. It runs before any other answer about the
        /// account, so nothing about an account outside the caller's view is disclosed.
        /// </remarks>
        private async Task<IActionResult?> AuthorizeAccountScopeAsync(Guid targetUserId, bool systemScopeOnly = false)
        {
            if (_currentUser.User == null) return Unauthorized();
            if (!await IsVisibleToCallerAsync(targetUserId))
                return UserNotFound(targetUserId);
            var refusal = await UserAdministrationAccess.RefusalAsync(
                _dbContext, _groupAuth, _controlledUserSvc, _currentUser.User.Id, targetUserId, systemScopeOnly);
            return refusal == null ? null : StatusCode(403, new { error = refusal });
        }

        /// <summary>
        /// Gate for identity-altering administration of an account (password reset, MFA reset,
        /// deletion, activation/lock/username/email changes): the scope gate
        /// (<see cref="AuthorizeAccountScopeAsync"/>), then the tier gate
        /// (<see cref="AuthorizeAccountTierAsync"/>). Passing it does not mean the change applies
        /// directly; see <see cref="OpenAccountCeremonyAsync"/>.
        /// </summary>
        private async Task<IActionResult?> AuthorizeAccountAdministrationAsync(Guid targetUserId, bool systemScopeOnly = false)
            => await AuthorizeAccountScopeAsync(targetUserId, systemScopeOnly) ?? await AuthorizeAccountTierAsync(targetUserId);

        /// <summary>
        /// Tier gate for identity-altering administration of another account. Self-targeting is
        /// left to the endpoint's existing rules. Returns a 403 when the target holds a controlled
        /// tier the caller does not dominate, or is system-super and the caller is not. Call it
        /// after <see cref="AuthorizeAccountScopeAsync"/>.
        /// </summary>
        private async Task<IActionResult?> AuthorizeAccountTierAsync(Guid targetUserId)
        {
            if (_currentUser.User == null) return Unauthorized();
            if (targetUserId == _currentUser.User.Id) return null;
            if (await _controlledUserSvc.CanAdministerAccountAsync(_currentUser.User.Id, targetUserId))
                return null;
            return StatusCode(403, new
            {
                error = "This account holds a privileged tier you do not dominate. Only a system-super, "
                        + "or an administrator whose tier dominates every tier the account holds, can request a change to its credentials or account state."
            });
        }

        /// <summary>
        /// Opens a controlled-user ceremony for an identity-altering change to another account and
        /// returns 202 with its id, when the caller is not system-super and the account holds a
        /// controlled tier: a peer could otherwise take over an approver and satisfy a quorum alone.
        /// The ceremony is minted at the covering tier of the account's holdings; 403 when the caller
        /// does not dominate it. Null when the change applies directly: the caller's own account, a
        /// system-super caller, or an account holding no controlled tier. A ceremony opened by a
        /// caller below system scope records the scopes the account holds anything in, and expires
        /// at execute when the account has come to hold something outside them. Call it after
        /// <see cref="AuthorizeAccountAdministrationAsync"/>.
        /// </summary>
        private async Task<IActionResult?> OpenAccountCeremonyAsync(Guid targetUserId, string? targetUsername,
            ModularCA.Shared.Models.ControlledUserChangeParameters parameters, string what)
        {
            var actor = _currentUser.User!;
            if (targetUserId == actor.Id) return null;
            var tier = await _controlledUserSvc.GetDeletionTierAsync(targetUserId);
            if (tier == null || await _controlledUserSvc.IsSuperAsync(actor.Id)) return null;
            if (!await _controlledUserSvc.CanInitiateAsync(actor.Id, tier.Value))
                return StatusCode(403, new { error = "You cannot change the account of a user above your own tier." });

            parameters.TargetUserId = targetUserId;
            parameters.TargetUsername = targetUsername;
            // An initiator below system scope was checked against the scopes the account is in
            // now; the ceremony records them so that execute refuses if the account has moved.
            parameters.TargetScopes = await UserAdministrationAccess.ScopesToPinAsync(_dbContext, _groupAuth, _controlledUserSvc, actor.Id, targetUserId);
            var ceremonyId = await _controlledUserSvc.InitiateChangeAsync(parameters, tier.Value, actor.Id, actor.Username ?? string.Empty);
            return Accepted(new
            {
                ceremonyId,
                requiresCeremony = true,
                message = what + " requires a controlled-user ceremony. "
                          + "Approve via /api/v1/admin/ceremonies/" + ceremonyId + "/approve."
            });
        }

        /// <summary>
        /// 409 when a promotion of <paramref name="targetUserId"/> is pending or approved and the caller
        /// is neither that user nor system-super: resetting the credentials of an account about to
        /// become an approver would let the caller sign in as it once the promotion executes. Null
        /// otherwise.
        /// </summary>
        private async Task<IActionResult?> RefuseWhilePromotionPendingAsync(Guid targetUserId)
        {
            var actor = _currentUser.User!;
            if (targetUserId == actor.Id || await _controlledUserSvc.IsSuperAsync(actor.Id)) return null;
            if (!await _controlledUserSvc.HasOpenPromotionAsync(targetUserId)) return null;
            return Conflict(new
            {
                error = "A promotion of this user is pending. Their password, MFA and account cannot be changed until it is "
                        + "executed or rejected, or a system-super makes the change."
            });
        }

        /// <summary>
        /// The group-scope check for the groups named at account creation, where the account does
        /// not exist yet: a group outside the caller's <c>group.view</c> fence, or none, is 404 as on
        /// the membership routes; then the caller needs the right on the group's own scope, read
        /// badge-aware from every grant source (<see cref="GroupAssignmentAccess"/>), or it is 403.
        /// <para>
        /// Membership of an unrelated group never counts. Before this, any system group (a system
        /// auditor's included) read as system admin, so an auditor who operated one CA could create
        /// an account with a password of their choosing in another space's groups, then sign in as it.
        /// </para>
        /// </summary>
        private async Task<IActionResult?> AuthorizeGroupAssignmentAsync(Guid groupId)
        {
            if (_currentUser.User == null) return Unauthorized();

            var group = await Door().FindGroupAsync(groupId);
            if (group == null) return NotFound(new { error = "Group not found" });

            var refusal = await GroupAssignmentAccess.RefusalAsync(_groupAuth, _controlledUserSvc, _currentUser.User.Id, group);
            return refusal == null ? null : StatusCode(403, new { error = refusal });
        }

        /// <summary>
        /// The membership rule both doors apply (<see cref="ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor"/>),
        /// for the caller. The SSH login name service is taken from the request's services, which this
        /// controller does not otherwise need.
        /// </summary>
        private ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor Door()
            => new(_dbContext, _groupAuth, _controlledUserSvc, _cache, _audit,
                HttpContext.RequestServices?.GetService(typeof(ISshLoginNameService)) as ISshLoginNameService,
                HttpContext, _currentUser.User!);

        /// <summary>
        /// Adds a user to a group, from the user's side.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Needs a step-up for <c>add-group-member</c>, bound to the user's id, in the
        /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp</c> otherwise). Then the same rule as
        /// <c>POST /api/v1/admin/groups/{id}/members</c>, with the same answers: nobody changes their
        /// own membership (400); an account the caller may not see, or a group that does not exist
        /// or lies outside the spaces where the caller holds <c>group.view</c>, is 404; the caller
        /// needs <c>group.manage</c> on the group's own scope (403); a service identity never joins a
        /// system group (400); an existing member is 409.
        /// </para>
        /// <para>
        /// Adding to a privileged group, by anyone but a system super-administrator, opens a
        /// controlled-user ceremony instead: 202 with <c>ceremonyId</c>, <c>requiresCeremony</c> and
        /// <c>message</c>. It is refused with 409 when the caller reset this user's password or MFA in
        /// the last 30 days, and when it could never reach its quorum (<c>MCA-CFG-020</c> or
        /// <c>MCA-CFG-021</c>). Otherwise the user is added at once (200, <c>message</c>), audited as
        /// <c>GroupMemberAdded</c>. 401 when the caller's account cannot be loaded.
        /// </para>
        /// </remarks>
        /// <param name="id">The user's id.</param>
        /// <param name="groupId">The group.</param>
        /// <param name="mfaToken">The step-up token for <c>add-group-member</c>.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{id:guid}/groups/{groupId:guid}")]
        [Authorize(Policy = "GroupMembershipAdministrator")]
        [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.Admin.GroupMessage), 200)]
        [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.Admin.GroupCeremonyOpened), 202)]
        public async Task<IActionResult> AddUserToGroup(Guid id, Guid groupId,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.AddGroupMember, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            return ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor.Respond(await Door().AddAsync(groupId, id, bulk: false), adding: true);
        }

        /// <summary>
        /// Removes a user from a group, from the user's side.
        /// </summary>
        /// <remarks>
        /// <para>
        /// Needs a step-up for <c>remove-group-member</c>, bound to the user's id, in the
        /// <c>X-MFA-Token</c> header (403 with <c>requiresStepUp</c> otherwise). Then the same rule as
        /// <c>DELETE /api/v1/admin/groups/{id}/members/{userId}</c>, with the same answers: nobody
        /// changes their own membership (400); an account the caller may not see, a group that does
        /// not exist or lies outside the spaces where the caller holds <c>group.view</c>, and a user
        /// who is not a member are 404; the caller needs <c>group.manage</c> on the group's own scope
        /// (403); an administrator below system scope may not remove the last thing an account holds
        /// (409); removing the last controlled user of the group's scope is refused (400).
        /// </para>
        /// <para>
        /// Removing from a privileged group, by anyone but a system super-administrator, opens a
        /// controlled-user ceremony instead: 202 with <c>ceremonyId</c>, <c>requiresCeremony</c> and
        /// <c>message</c>; 409 when it could never reach its quorum. Otherwise the user is removed at
        /// once (200, <c>message</c>), audited as <c>GroupMemberRemoved</c>, and the user's SSH
        /// certificates that depended on the group are revoked. 401 when the caller's account cannot
        /// be loaded.
        /// </para>
        /// </remarks>
        /// <param name="id">The user's id.</param>
        /// <param name="groupId">The group.</param>
        /// <param name="mfaToken">The step-up token for <c>remove-group-member</c>.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpDelete("{id:guid}/groups/{groupId:guid}")]
        [Authorize(Policy = "GroupMembershipAdministrator")]
        [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.Admin.GroupMessage), 200)]
        [ProducesResponseType(typeof(ModularCA.API.Controllers.v1.Admin.GroupCeremonyOpened), 202)]
        public async Task<IActionResult> RemoveUserFromGroup(Guid id, Guid groupId,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.RemoveGroupMember, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            return ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor.Respond(await Door().RemoveAsync(groupId, id, bulk: false), adding: false);
        }

        /// <summary>
        /// Adds a user to several groups and removes them from others, in one request with one
        /// step-up.
        /// </summary>
        /// <remarks>
        /// <para>
        /// One <c>update-user-groups</c> step-up, bound to the user's id, in the <c>X-MFA-Token</c>
        /// header covers the whole change (403 with <c>requiresStepUp</c> otherwise). The body has
        /// <c>addGroupIds</c> and <c>removeGroupIds</c>, at most 200 each (400 otherwise); duplicate
        /// ids count once. An account that does not exist, or that the caller may not see, is 404.
        /// </para>
        /// <para>
        /// Each group is decided on its own by the rule of the single routes, adds first, and each
        /// change to a privileged group opens its own controlled-user ceremony; one group's refusal
        /// never stops the others. The answer has the counts <c>added</c>, <c>removed</c>,
        /// <c>ceremonies</c> and <c>skipped</c>, and <c>results</c>, one line per group with
        /// <c>groupId</c>, <c>action</c> (<c>add</c> or <c>remove</c>), <c>status</c>,
        /// <c>ceremonyId</c> and <c>error</c>. <c>status</c> is <c>added</c> or <c>removed</c>,
        /// <c>ceremony</c>, <c>already_member</c>, <c>not_found</c> (no such group, one outside the
        /// caller's view, or not a member), <c>denied</c> (the caller's own account, or no
        /// <c>group.manage</c> on the group's scope), <c>last_user</c> (the last controlled user of
        /// the scope), or <c>refused</c> with <c>error</c>. 401 when the caller's account cannot be
        /// loaded.
        /// </para>
        /// </remarks>
        /// <param name="id">The user's id.</param>
        /// <param name="request">The groups to add and to remove.</param>
        /// <param name="mfaToken">The step-up token for <c>update-user-groups</c>.</param>
        [ModularCA.Shared.Modes.ModeGate(ModularCA.Shared.Modes.ModeOperation.Frozen)]
        [HttpPost("{id:guid}/groups/bulk")]
        [Authorize(Policy = "GroupMembershipAdministrator")]
        [ProducesResponseType(typeof(UserManagerBulkGroupsResult), 200)]
        public async Task<IActionResult> BulkUpdateUserGroups(Guid id, [FromBody] BulkUserGroupsRequest request,
            [FromHeader(Name = "X-MFA-Token")] string? mfaToken = null)
        {
            await _currentUser.EnsureLoadedAsync();
            if (_currentUser.User == null) return Unauthorized();

            // ONE token authorizes the whole add+remove batch.
            if (!await MfaStepUpController.ValidateStepUpTokenAsync(_cache, HttpContext, mfaToken, StepUpOps.UpdateUserGroups, id.ToString()))
                return StatusCode(403, new { error = "MFA re-verification required. " + ModularCA.API.Filters.StepUpRefusal.Instruction, requiresStepUp = true });

            var user = await _dbContext.Users.FindAsync(id);
            if (user == null || (id != _currentUser.User.Id && !await IsVisibleToCallerAsync(id)))
                return NotFound(new { error = "User not found." });

            var adds = (request.AddGroupIds ?? []).Distinct().ToList();
            var removes = (request.RemoveGroupIds ?? []).Distinct().ToList();
            var limit = ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor.BatchLimit;
            if (adds.Count > limit || removes.Count > limit)
                return BadRequest(new { error = $"At most {limit} groups can be added and {limit} removed in one request." });

            var door = Door();
            var results = new List<object>();
            int added = 0, removed = 0, ceremonies = 0, skipped = 0;
            foreach (var (groupId, adding) in adds.Select(g => (g, true)).Concat(removes.Select(g => (g, false))))
            {
                var r = adding ? await door.AddAsync(groupId, id, bulk: true) : await door.RemoveAsync(groupId, id, bulk: true);
                var status = ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor.BatchStatus(r);
                if (status == "applied") { status = adding ? "added" : "removed"; if (adding) added++; else removed++; }
                else if (status == "ceremony") ceremonies++;
                else skipped++;
                results.Add(new
                {
                    groupId, action = adding ? "add" : "remove", status, ceremonyId = r.CeremonyId,
                    error = ModularCA.API.Controllers.v1.Admin.GroupMembershipDoor.BatchError(r),
                });
            }

            return Ok(new { added, removed, ceremonies, skipped, results });
        }

    }

    /// <summary>A user account just created.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="Id">The new account's id.</param>
    public sealed record UserManagerCreated(string Message, Guid? Id);

    /// <summary>A confirmation message.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    public sealed record UserManagerMessage(string Message);

    /// <summary>The change was not applied: a controlled-user ceremony was opened for it.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="CeremonyId">The ceremony to approve.</param>
    /// <param name="RequiresCeremony">Always true.</param>
    /// <param name="Message"/>
    public sealed record UserManagerCeremonyOpened(Guid CeremonyId, bool RequiresCeremony, string Message);

    /// <summary>A user account deleted, or retained because history still names it.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="Retained">True when the account made a certificate request or gave an approval: its row stays hidden with its id and username, so history keeps naming it.</param>
    public sealed record UserManagerDeleted(string Message, bool Retained);

    /// <summary>A user's password, reset to a new temporary one.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="NewPassword">The temporary password, shown this once.</param>
    public sealed record UserManagerPasswordReset(string Message, string NewPassword);

    /// <summary>A user's authenticator apps and security keys, removed.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Message"/>
    /// <param name="TotpSecretsRemoved">Authenticator apps removed.</param>
    /// <param name="WebAuthnCredentialsRemoved">Security keys removed.</param>
    /// <param name="MtlsCredentialsKept">Client certificates kept.</param>
    public sealed record UserManagerMfaReset(
        string Message,
        int TotpSecretsRemoved,
        int WebAuthnCredentialsRemoved,
        int MtlsCredentialsKept);

    /// <summary>The outcome of adding a user to several groups and removing them from others.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="Added">Groups the user was added to at once.</param>
    /// <param name="Removed">Groups the user was removed from at once.</param>
    /// <param name="Ceremonies">Controlled-user ceremonies opened.</param>
    /// <param name="Skipped">Groups refused or left unchanged.</param>
    /// <param name="Results">One line per group, adds first.</param>
    public sealed record UserManagerBulkGroupsResult(
        int Added,
        int Removed,
        int Ceremonies,
        int Skipped,
        IReadOnlyList<UserManagerBulkGroupLine> Results);

    /// <summary>One group's line of a batch membership change.</summary>
    /// <remarks>Documents the object the action writes; the action does not use this type.</remarks>
    /// <param name="GroupId"/>
    /// <param name="Action"><c>add</c> or <c>remove</c>.</param>
    /// <param name="Status"><c>added</c> or <c>removed</c>, <c>ceremony</c>, <c>already_member</c>, <c>not_found</c>, <c>denied</c>, <c>last_user</c> or <c>refused</c>.</param>
    /// <param name="CeremonyId">The controlled-user ceremony opened; null otherwise.</param>
    /// <param name="Error">Why, when the status is <c>refused</c>; null otherwise.</param>
    public sealed record UserManagerBulkGroupLine(
        Guid GroupId,
        string Action,
        string Status,
        Guid? CeremonyId,
        string? Error);
}
