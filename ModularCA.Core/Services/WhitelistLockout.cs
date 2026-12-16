using System.Net;
using System.Net.Sockets;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;

namespace ModularCA.Core.Services;

/// <summary>
/// A proposed change to the IP access rules or to the master switch, as the lock-out check
/// applies it. Each member left null changes nothing; several may be set at once.
/// </summary>
public sealed class WhitelistChange
{
    /// <summary>A rule to add.</summary>
    public WhitelistEntity? Create { get; init; }

    /// <summary>The rule an update applies to; the four fields below apply only with it.</summary>
    public Guid? UpdateId { get; init; }

    /// <summary>The updated rule's new name, or null to keep it.</summary>
    public string? Name { get; init; }

    /// <summary>The updated rule's new description, or null to keep it.</summary>
    public string? Description { get; init; }

    /// <summary>The updated rule's new address list, or null to keep it.</summary>
    public List<string>? Cidrs { get; init; }

    /// <summary>The updated rule's new enabled flag, or null to keep it.</summary>
    public bool? IsEnabled { get; init; }

    /// <summary>Rules to delete. System-default rules are skipped, as the service skips them.</summary>
    public IReadOnlyCollection<Guid>? DeleteIds { get; init; }

    /// <summary>Rules whose enabled flag becomes <see cref="SetEnabled"/>.</summary>
    public IReadOnlyCollection<Guid>? SetEnabledIds { get; init; }

    /// <summary>The enabled flag applied to <see cref="SetEnabledIds"/>.</summary>
    public bool SetEnabled { get; init; }

    /// <summary>The master switch after the change, or null to keep it.</summary>
    public bool? Enforce { get; init; }

    /// <summary>The exempt path prefixes after the change, or null to keep them.</summary>
    public List<string>? ExemptPaths { get; init; }
}

/// <summary>
/// How one probe path of the admin or sign-in surface treats the caller before and after a change.
/// </summary>
/// <param name="Surface"><c>admin</c> or <c>auth</c>.</param>
/// <param name="Path">The path probed.</param>
/// <param name="DeniedBefore">Whether the caller is refused there now.</param>
/// <param name="DeniedAfter">Whether the caller would be refused there after the change.</param>
/// <param name="RuleId">The rule that decides after the change, or null.</param>
/// <param name="RuleName">That rule's name, or null.</param>
public sealed record WhitelistSurfaceCheck(
    string Surface,
    string Path,
    bool DeniedBefore,
    bool DeniedAfter,
    Guid? RuleId,
    string? RuleName);

/// <summary>
/// The outcome of the lock-out check for one caller and one proposed change.
/// </summary>
/// <param name="Address">The caller's address as the enforcement middleware sees it.</param>
/// <param name="EnforcingAfter">Whether the master switch is on after the change.</param>
/// <param name="Surfaces">Each probe path, before and after.</param>
public sealed record WhitelistLockoutResult(
    IPAddress? Address,
    bool EnforcingAfter,
    IReadOnlyList<WhitelistSurfaceCheck> Surfaces)
{
    /// <summary>True when the change refuses the caller on a probe path that lets them in now.</summary>
    public bool LocksOut => Surfaces.Any(s => s.DeniedAfter && !s.DeniedBefore);
}

/// <summary>
/// The self-lock-out check for IP access changes. Applies a proposed change to the current rows
/// and configuration, and asks the real matcher (<see cref="IWhitelistService.ExplainAgainst"/>)
/// whether the caller's own address would be refused on the admin console or sign-in where it is
/// let in today. Also holds the exempt-path test the enforcement middleware uses, and the strict
/// address parser of the test endpoint.
/// </summary>
public static class WhitelistLockout
{
    /// <summary>The problem code of a change refused because it would lock the caller out.</summary>
    public const string ProblemCode = "IP_ACCESS_SELF_LOCKOUT";

    /// <summary>
    /// The admin and sign-in paths probed: the console, the admin API, sign-in and token refresh.
    /// Exempt prefixes can differ between them, so each is checked.
    /// </summary>
    public static readonly IReadOnlyList<(string Surface, string Path)> Probes =
    [
        ("admin", "/admin/"),
        ("admin", "/api/v1/admin/whitelists"),
        ("auth", "/api/v1/auth/login"),
        ("auth", "/api/v1/auth/refresh"),
    ];

    /// <summary>
    /// Whether <paramref name="path"/> starts with one of <paramref name="exemptPaths"/>, compared
    /// without case. An exempt path bypasses every rule. The enforcement middleware calls this.
    /// </summary>
    public static bool IsExempt(IReadOnlyList<string>? exemptPaths, string path)
    {
        if (exemptPaths == null) return false;
        foreach (var exempt in exemptPaths)
        {
            if (exempt != null && path.StartsWith(exempt, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Parses an address typed by an operator. Stricter than <see cref="IPAddress.TryParse(string?, out IPAddress?)"/>,
    /// which reads <c>1</c> as 0.0.0.1: an IPv4 address needs four decimal parts, and a scope id,
    /// a prefix or white space is refused. An IPv4-mapped IPv6 address is unwrapped, as the
    /// middleware unwraps it.
    /// </summary>
    public static bool TryParseAddress(string? input, out IPAddress address)
    {
        address = IPAddress.None;
        var text = input?.Trim();
        if (string.IsNullOrEmpty(text) || text.Length > 64) return false;
        if (text.Any(c => char.IsWhiteSpace(c) || c == '%' || c == '/')) return false;
        if (!IPAddress.TryParse(text, out var parsed)) return false;
        if (parsed.AddressFamily == AddressFamily.InterNetwork)
        {
            var parts = text.Split('.');
            if (parts.Length != 4 || parts.Any(p => p.Length == 0 || p.Length > 3 || !p.All(char.IsAsciiDigit)))
                return false;
        }
        else if (parsed.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return false;
        }
        address = parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
        return true;
    }

    /// <summary>
    /// The rows as they would be after <paramref name="change"/>, mirroring what the service
    /// stores: copies, so <paramref name="current"/> is left alone.
    /// </summary>
    public static List<WhitelistEntity> Apply(IReadOnlyList<WhitelistEntity> current, WhitelistChange change)
    {
        var rows = current.Select(Copy).ToList();

        if (change.UpdateId is Guid updateId && rows.FirstOrDefault(r => r.Id == updateId) is { } updated)
        {
            if (change.Name != null) updated.Name = change.Name;
            if (change.Description != null) updated.Description = change.Description;
            if (change.Cidrs != null) updated.CidrList = change.Cidrs;
            if (change.IsEnabled is bool enabled) updated.IsEnabled = enabled;
        }

        if (change.SetEnabledIds != null)
        {
            foreach (var row in rows.Where(r => change.SetEnabledIds.Contains(r.Id)))
                row.IsEnabled = change.SetEnabled;
        }

        if (change.DeleteIds != null)
            rows.RemoveAll(r => !r.IsSystemDefault && change.DeleteIds.Contains(r.Id));

        if (change.Create != null)
        {
            var created = Copy(change.Create);
            created.IsSystemDefault = false;
            rows.Add(created);
        }

        return rows;
    }

    /// <summary>
    /// Evaluates each probe path for <paramref name="caller"/> against the current rows and
    /// configuration and against the state after <paramref name="change"/>. A path counts as
    /// refused only while the master switch is on and the path is not exempt, as in the middleware.
    /// </summary>
    public static WhitelistLockoutResult Check(
        IWhitelistService whitelist,
        IReadOnlyList<WhitelistEntity> current,
        IpWhitelistConfig config,
        WhitelistChange change,
        IPAddress? caller)
    {
        var after = Apply(current, change);
        var enforcingAfter = change.Enforce ?? config.Enabled;
        var exemptAfter = change.ExemptPaths ?? config.ExemptPaths;

        var surfaces = new List<WhitelistSurfaceCheck>(Probes.Count);
        foreach (var (surface, path) in Probes)
        {
            var deniedBefore = config.Enabled
                && !IsExempt(config.ExemptPaths, path)
                && whitelist.ExplainAgainst(current, path, caller).Decision == WhitelistDecision.Deny;

            var evaluation = whitelist.ExplainAgainst(after, path, caller);
            var deniedAfter = enforcingAfter
                && !IsExempt(exemptAfter, path)
                && evaluation.Decision == WhitelistDecision.Deny;

            surfaces.Add(new WhitelistSurfaceCheck(surface, path, deniedBefore, deniedAfter, evaluation.Rule?.RuleId, evaluation.Rule?.RuleName));
        }

        return new WhitelistLockoutResult(caller, enforcingAfter, surfaces);
    }

    private static WhitelistEntity Copy(WhitelistEntity e) => new()
    {
        Id = e.Id,
        Name = e.Name,
        Description = e.Description,
        Scope = e.Scope,
        CertificateAuthorityId = e.CertificateAuthorityId,
        Protocol = e.Protocol,
        Cidrs = e.Cidrs,
        IsEnabled = e.IsEnabled,
        IsSystemDefault = e.IsSystemDefault,
        CreatedAt = e.CreatedAt,
        UpdatedAt = e.UpdatedAt,
    };
}
