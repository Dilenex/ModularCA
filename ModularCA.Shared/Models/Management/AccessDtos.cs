namespace ModularCA.Shared.Models.Management
{
    /// <summary>
    /// Where a group, a grant or a role assignment applies, with the names the console shows.
    /// <see cref="Kind"/> is <c>instance</c> (every CA), <c>space</c> (every CA of one space),
    /// <c>ca</c> (one CA) or <c>none</c> (a group with no space and no CA that is not a system
    /// group, which confers nothing).
    /// </summary>
    public class AccessScopeDto
    {
        /// <summary><c>instance</c>, <c>space</c>, <c>ca</c> or <c>none</c>.</summary>
        public string Kind { get; set; } = "none";
        /// <summary>The space, for <c>space</c>, and the CA's space for <c>ca</c> when it has one.</summary>
        public Guid? SpaceId { get; set; }
        /// <summary>The space's name, when there is a space.</summary>
        public string? SpaceName { get; set; }
        /// <summary>The CA, for <c>ca</c>.</summary>
        public Guid? CertificateAuthorityId { get; set; }
        /// <summary>The CA's name, for <c>ca</c>.</summary>
        public string? CertificateAuthorityName { get; set; }
    }

    /// <summary>A role a group holds: its base role (the group's template) or an extra one.</summary>
    public class GroupRoleDto
    {
        /// <summary>The role assignment, for removing an extra role.</summary>
        public Guid AssignmentId { get; set; }
        /// <summary>The role.</summary>
        public Guid RoleId { get; set; }
        /// <summary>The role's name.</summary>
        public string Name { get; set; } = string.Empty;
        /// <summary>Whether the role is one of the four built-in roles.</summary>
        public bool IsBuiltIn { get; set; }
        /// <summary>Whether this is the group's base role: the built-in role of its template.</summary>
        public bool IsBase { get; set; }
    }

    /// <summary>Where one capability a member holds comes from.</summary>
    public class CapabilitySourceDto
    {
        /// <summary>
        /// <c>base-role</c> (the group's template), <c>role</c> (an extra role of the group),
        /// <c>group-grant</c> (granted to the group itself), <c>user-role</c> (a role assigned to
        /// the user directly) or <c>user-grant</c> (granted to the user directly).
        /// </summary>
        public string Kind { get; set; } = string.Empty;
        /// <summary>The role, for the role kinds.</summary>
        public Guid? RoleId { get; set; }
        /// <summary>The role's name, for the role kinds.</summary>
        public string? RoleName { get; set; }
        /// <summary>The profile kind the capability is limited to, when it is limited to one profile.</summary>
        public string? ResourceType { get; set; }
        /// <summary>The profile it is limited to.</summary>
        public Guid? ResourceId { get; set; }
        /// <summary>The profile's name, when it still exists.</summary>
        public string? ResourceName { get; set; }
    }

    /// <summary>One capability a member holds, in plain words, with every source that gives it.</summary>
    public class CapabilityHoldingDto
    {
        /// <summary>The capability value.</summary>
        public string Capability { get; set; } = string.Empty;
        /// <summary>The area the console groups it under.</summary>
        public string Area { get; set; } = string.Empty;
        /// <summary>What it lets a holder do at this scope.</summary>
        public string Label { get; set; } = string.Empty;
        /// <summary>True when no endpoint asks for it yet.</summary>
        public bool Unchecked { get; set; }
        /// <summary>
        /// True when every source limits it to named profiles, so it does not apply across the
        /// scope; the sources name the profiles.
        /// </summary>
        public bool LimitedToProfiles { get; set; }
        /// <summary>Where it comes from.</summary>
        public List<CapabilitySourceDto> Sources { get; set; } = new();
    }

    /// <summary>
    /// What membership of one group lets a member do, as the authorization reads it: the group's
    /// own grants and the roles assigned to it, at the group's scope.
    /// </summary>
    public class GroupAccessDto
    {
        /// <summary>The group.</summary>
        public Guid GroupId { get; set; }
        /// <summary>The group's internal name.</summary>
        public string Name { get; set; } = string.Empty;
        /// <summary>The group's display name.</summary>
        public string DisplayName { get; set; } = string.Empty;
        /// <summary>Whether the instance made the group (a system group, or one of a CA's or space's).</summary>
        public bool IsBuiltIn { get; set; }
        /// <summary>Where membership applies.</summary>
        public AccessScopeDto AppliesTo { get; set; } = new();
        /// <summary>The built-in role of the group's template, when it holds it.</summary>
        public GroupRoleDto? BaseRole { get; set; }
        /// <summary>The other roles assigned to the group.</summary>
        public List<GroupRoleDto> ExtraRoles { get; set; } = new();
        /// <summary>
        /// True when the group is a system group that holds <c>system.manage</c>: its members pass
        /// every check on every CA, whatever else is listed.
        /// </summary>
        public bool Everything { get; set; }
        /// <summary>The capabilities, in area order.</summary>
        public List<CapabilityHoldingDto> Capabilities { get; set; } = new();
    }

    /// <summary>A role assigned to a user directly rather than through a group.</summary>
    public class DirectRoleDto
    {
        /// <summary>The role assignment, for removing it.</summary>
        public Guid AssignmentId { get; set; }
        /// <summary>The role.</summary>
        public Guid RoleId { get; set; }
        /// <summary>The role's name.</summary>
        public string Name { get; set; } = string.Empty;
        /// <summary>Where the assignment applies.</summary>
        public AccessScopeDto AppliesTo { get; set; } = new();
        /// <summary>What it gives, at that scope.</summary>
        public List<CapabilityHoldingDto> Capabilities { get; set; } = new();
    }

    /// <summary>A capability granted to a user directly.</summary>
    public class DirectGrantDto
    {
        /// <summary>The grant.</summary>
        public Guid GrantId { get; set; }
        /// <summary>Where the grant applies.</summary>
        public AccessScopeDto AppliesTo { get; set; } = new();
        /// <summary>The capability, in plain words.</summary>
        public CapabilityHoldingDto Capability { get; set; } = new();
    }

    /// <summary>
    /// What a user can do and why, as the caller may see it: per group the user is in, the roles
    /// assigned to the user directly and the capabilities granted to the user directly. Groups,
    /// roles and grants outside the caller's view are left out, and nothing counts them.
    /// </summary>
    public class UserAccessDto
    {
        /// <summary>The user.</summary>
        public Guid UserId { get; set; }
        /// <summary>The groups the user is in, as the caller may see them.</summary>
        public List<GroupAccessDto> Groups { get; set; } = new();
        /// <summary>Roles assigned to the user directly.</summary>
        public List<DirectRoleDto> DirectRoles { get; set; } = new();
        /// <summary>Capabilities granted to the user directly.</summary>
        public List<DirectGrantDto> DirectGrants { get; set; } = new();
    }

    /// <summary>
    /// The sign-in facts of one account, for its page: second factors, sessions and when the
    /// password was last set.
    /// </summary>
    public class UserSignInFactsDto
    {
        /// <summary>Authenticator apps enrolled.</summary>
        public int AuthenticatorApps { get; set; }
        /// <summary>Security keys and passkeys enrolled.</summary>
        public int SecurityKeys { get; set; }
        /// <summary>Client certificates that can still sign in with the password.</summary>
        public int ClientCertificates { get; set; }
        /// <summary>Sessions that can still be refreshed.</summary>
        public int ActiveSessions { get; set; }
        /// <summary>When the password was last changed or reset; null when it never was after the account was made.</summary>
        public DateTime? PasswordChangedAt { get; set; }
    }

    /// <summary>
    /// One account action as the console offers it to the caller: whether the server would take
    /// it, why not, and whether it would open a controlled-user ceremony instead of applying.
    /// </summary>
    public class AccountActionDto
    {
        /// <summary>Whether the caller may ask for it.</summary>
        public bool Allowed { get; set; }
        /// <summary>Why not, when it is not allowed.</summary>
        public string? Reason { get; set; }
        /// <summary>Whether it opens a controlled-user ceremony instead of applying.</summary>
        public bool OpensCeremony { get; set; }
    }

    /// <summary>The account actions the caller may take on one account, as the server decides them.</summary>
    public class UserAccountActionsDto
    {
        /// <summary>Changing the username, email, name or password expiry.</summary>
        public AccountActionDto Edit { get; set; } = new();
        /// <summary>Disabling the account.</summary>
        public AccountActionDto Disable { get; set; } = new();
        /// <summary>Enabling a disabled account.</summary>
        public AccountActionDto Enable { get; set; } = new();
        /// <summary>Unlocking a locked or locked-out account.</summary>
        public AccountActionDto Unlock { get; set; } = new();
        /// <summary>Resetting the password.</summary>
        public AccountActionDto ResetPassword { get; set; } = new();
        /// <summary>Resetting the second factors.</summary>
        public AccountActionDto ResetMfa { get; set; } = new();
        /// <summary>Deleting the account.</summary>
        public AccountActionDto Delete { get; set; } = new();
    }
}
