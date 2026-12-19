using ModularCA.Auth.Authorization;
using ModularCA.Shared.Authorization;

namespace ModularCA.Auth.Docs;

/// <summary>
/// The four audiences the documentation is scoped by, and the one rule that works out which of
/// them an account belongs to. The audiences are named after the built-in role templates
/// (Administrator, Operator, Auditor, Requester), but an account is placed by the capabilities it
/// holds, never by a group or role name, because a customer can rename a group and build a role
/// of their own.
/// </summary>
public static class DocsAudiences
{
    /// <summary>Reads everything, including the pages on running the instance itself.</summary>
    public const string Administrator = "administrator";

    /// <summary>Approves, issues and revokes, and approves the ceremonies about CA keys.</summary>
    public const string Operator = "operator";

    /// <summary>Reads the audit trail and how the instance is built.</summary>
    public const string Auditor = "auditor";

    /// <summary>Every signed-in account: requesting and using one's own certificates.</summary>
    public const string Requester = "requester";

    /// <summary>All four audiences, from the widest reader to the narrowest.</summary>
    public static readonly IReadOnlyList<string> All = [Administrator, Operator, Auditor, Requester];

    /// <summary>
    /// The capabilities only the Administrator template carries. Holding any of them, at any
    /// scope, makes an account an administrator reader.
    /// </summary>
    public static readonly IReadOnlyList<string> AdministratorMarkers =
    [
        Capabilities.SystemManage, Capabilities.UserManage, Capabilities.GroupManage,
        Capabilities.ProfileManage, Capabilities.BackupManage, Capabilities.CaManage,
    ];

    /// <summary>
    /// The capabilities that mark day-to-day operation: the Operator template carries them and
    /// neither the Auditor nor the Requester template does. Holding any of them, at any scope,
    /// makes an account an operator reader.
    /// </summary>
    public static readonly IReadOnlyList<string> OperatorMarkers =
    [
        Capabilities.CertApprove, Capabilities.CertRevoke, Capabilities.CertReissue,
        Capabilities.CaApprove, Capabilities.TokenManage, Capabilities.TokenCreate,
        Capabilities.ProfileAssign,
    ];

    /// <summary>
    /// The capability that marks an auditor reader: <see cref="Capabilities.AuditView"/>, which
    /// the Auditor template carries and the Operator and Requester templates do not.
    /// </summary>
    public static readonly IReadOnlyList<string> AuditorMarkers = [Capabilities.AuditView];

    /// <summary>
    /// The audiences of an account, in the order of <see cref="All"/>. Every signed-in account
    /// is a <see cref="Requester"/>; a system administrator is all four; otherwise an audience is
    /// added when the account holds one of its marker capabilities anywhere: at system scope, on
    /// a space or on a single CA. The result is the union over every role assignment and grant
    /// the account has, because <paramref name="effective"/> already is.
    /// </summary>
    /// <param name="effective">The account's effective capabilities, as <c>GET /api/v1/me</c> reports them.</param>
    /// <param name="isSystemAdmin">Whether the account is a system administrator.</param>
    public static IReadOnlyList<string> Derive(EffectiveCapabilities effective, bool isSystemAdmin)
    {
        if (isSystemAdmin)
            return All;

        var held = new HashSet<string>(effective.System, StringComparer.Ordinal);
        foreach (var ca in effective.Cas) held.UnionWith(ca.Capabilities);
        foreach (var space in effective.Spaces) held.UnionWith(space.Capabilities);

        var audiences = new List<string>(4);
        if (AdministratorMarkers.Any(held.Contains)) audiences.Add(Administrator);
        if (OperatorMarkers.Any(held.Contains)) audiences.Add(Operator);
        if (AuditorMarkers.Any(held.Contains)) audiences.Add(Auditor);
        audiences.Add(Requester);
        return audiences;
    }

    /// <summary>Whether <paramref name="value"/> names one of the four audiences.</summary>
    /// <param name="value">The name to check, compared exactly.</param>
    public static bool IsKnown(string? value) => value != null && All.Contains(value, StringComparer.Ordinal);
}
