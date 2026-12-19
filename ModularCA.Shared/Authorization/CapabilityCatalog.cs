namespace ModularCA.Shared.Authorization;

/// <summary>
/// One capability as the console describes it: the area it belongs to and what it lets a holder
/// do, in plain words.
/// </summary>
/// <param name="Capability">The capability value (one of <see cref="Capabilities.All"/>).</param>
/// <param name="Area">The area the console groups it under.</param>
/// <param name="Label">What it lets a holder do, held at instance scope.</param>
/// <param name="BelowInstance">
/// What it lets a holder do when held on one CA or across one space, where that differs from
/// <paramref name="Label"/>; null when it is the same thing, narrowed to that scope.
/// </param>
/// <param name="Unchecked">
/// True when no endpoint asks for this capability yet: the console lists it, and holding it opens
/// nothing that the other capabilities of the same role do not.
/// </param>
/// <param name="Limitable">
/// True when a role may hold it for one profile only (a certificate, signing or request profile),
/// which the authorization reads on that profile.
/// </param>
public sealed record CapabilityDescription(
    string Capability, string Area, string Label, string? BelowInstance, bool Unchecked, bool Limitable);

/// <summary>
/// The capabilities in plain words, by area, for the console's role and group pages. The server
/// sends it, so the pages hold no list of their own.
/// </summary>
/// <remarks>
/// <see cref="CapabilityDescription.Unchecked"/> records which capabilities no policy, handler or
/// action reads today: reissue and enrollment tokens are gated by <c>cert.revoke</c>, CA reads by
/// <c>cert.view</c>, and backups by <c>system.manage</c>. The other profile capabilities are read
/// only where profiles are listed: profile changes are gated by <c>ca.manage</c>.
/// </remarks>
public static class CapabilityCatalog
{
    /// <summary>The areas, in the order the console shows them.</summary>
    public static readonly string[] Areas =
    [
        "Certificates", "Profiles", "Enrollment", "Authorities", "Users and groups", "Audit", "System",
    ];

    /// <summary>Every capability of <see cref="Capabilities.All"/>, once, in area order.</summary>
    public static readonly IReadOnlyList<CapabilityDescription> Entries =
    [
        new(Capabilities.CertRequest, "Certificates", "Request certificates", null, false, false),
        new(Capabilities.CertView, "Certificates", "See certificates, requests and CAs", null, false, false),
        new(Capabilities.CertRevoke, "Certificates", "Issue and revoke certificates, and sign SSH keys", null, false, false),
        new(Capabilities.CertReissue, "Certificates", "Reissue certificates", null, true, false),
        new(Capabilities.CertApprove, "Certificates", "Approve and reject certificate requests", null, false, false),
        new(Capabilities.ProfileView, "Profiles", "See profiles", null, false, true),
        new(Capabilities.ProfileUse, "Profiles", "Request and issue under profiles", null, false, true),
        new(Capabilities.ProfileManage, "Profiles", "Change profiles. For now it only shows them: a change needs the certificate or CA capability", null, false, true),
        new(Capabilities.ProfileAssign, "Profiles", "Assign profiles to CAs. For now it only shows them: assigning one needs the CA capability", null, false, true),
        new(Capabilities.TokenCreate, "Enrollment", "Create enrollment tokens", null, true, false),
        new(Capabilities.TokenManage, "Enrollment", "Manage enrollment tokens", null, true, false),
        new(Capabilities.CaView, "Authorities", "See CAs", null, true, false),
        new(Capabilities.CaManage, "Authorities", "Run CAs: change their settings, profiles, protocols and keys, and start their ceremonies", null, false, false),
        new(Capabilities.CaApprove, "Authorities", "Approve ceremonies about CA keys", null, false, false),
        new(Capabilities.GroupView, "Users and groups", "See users and groups", null, false, false),
        new(Capabilities.GroupManage, "Users and groups", "Change the members of groups", null, false, false),
        new(Capabilities.UserManage, "Users and groups", "Create and administer user accounts",
            "Administer the accounts whose groups and grants all lie in this scope", false, false),
        new(Capabilities.AuditView, "Audit", "Read the audit log", null, false, false),
        new(Capabilities.BackupManage, "System", "Back up and restore", null, true, false),
        new(Capabilities.SystemManage, "System", "Administer the instance: settings, spaces, roles and backups, with every capability everywhere",
            "Administer this scope: approve its account changes and policy ceremonies", false, false),
    ];

    /// <summary>The entry for <paramref name="capability"/>, or null for a value that is not a capability.</summary>
    public static CapabilityDescription? Describe(string capability)
        => Entries.FirstOrDefault(e => string.Equals(e.Capability, capability, StringComparison.Ordinal));

    /// <summary>The resource types a limited role capability may name: the three profile kinds.</summary>
    public static readonly string[] LimitResourceTypes = ["CertProfile", "SigningProfile", "RequestProfile"];
}
