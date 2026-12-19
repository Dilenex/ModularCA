using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Authorization;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Models;
using ModularCA.Tests.Core.Services;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// The 0.4.7 operator change over an in-memory database: <see cref="Rewind"/> puts the template
/// rows back as 0.4.6 wrote them, and <see cref="Apply"/> does what the migration
/// <c>OperatorApprovesWithoutManaging</c> does to them, so a test can compare an install before
/// and after. The PostgreSQL upgrade harness runs the migration's own SQL against the same rules.
/// </summary>
internal static class OperatorUpgrade
{
    /// <summary>The Operator template as 0.4.6 had it: with ca.manage, without ca.approve.</summary>
    public static readonly string[] PreviousOperatorTemplate =
        [.. Capabilities.OperatorTemplate.Where(c => c != Capabilities.CaApprove), Capabilities.CaManage];

    /// <summary>
    /// Makes the rows what 0.4.6 wrote: no ca.approve anywhere, and ca.manage on the built-in
    /// Operator role and in the grants of every group made from the Operator template.
    /// </summary>
    public static void Rewind(ModularCADbContext db)
    {
        db.RoleCapabilities.RemoveRange(db.RoleCapabilities.Where(c => c.Capability == Capabilities.CaApprove));
        db.CapabilityGrants.RemoveRange(db.CapabilityGrants.Where(c => c.Capability == Capabilities.CaApprove));
        db.UserCapabilityGrants.RemoveRange(db.UserCapabilityGrants.Where(c => c.Capability == Capabilities.CaApprove));
        foreach (var role in db.Roles.Where(r => r.IsBuiltIn && r.Name == "Operator").ToList())
            if (!db.RoleCapabilities.Any(c => c.RoleId == role.Id && c.Capability == Capabilities.CaManage))
                db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = role.Id, Capability = Capabilities.CaManage });
        foreach (var group in db.CaGroups.Where(g => g.TemplateName == "Operator").ToList())
            if (!db.CapabilityGrants.Any(c => c.GroupId == group.Id && c.Capability == Capabilities.CaManage))
                db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = Capabilities.CaManage });
        db.SaveChanges();
    }

    /// <summary>
    /// The migration's Up, in the same order: drop a cert.approve no cert.revoke stands beside,
    /// grant where held, then take ca.manage from the Operator rows.
    /// </summary>
    public static void Apply(ModularCADbContext db)
    {
        DeleteUnheld(db, Capabilities.CertApprove, Capabilities.CertRevoke);
        GrantWhereHeld(db, Capabilities.CertRevoke, Capabilities.CertApprove);
        GrantWhereHeld(db, Capabilities.CaManage, Capabilities.CaApprove);
        var operatorRoles = db.Roles.Where(r => r.IsBuiltIn && r.Name == "Operator").Select(r => r.Id).ToList();
        db.RoleCapabilities.RemoveRange(db.RoleCapabilities.Where(c => c.Capability == Capabilities.CaManage && operatorRoles.Contains(c.RoleId)));
        var operatorGroups = db.CaGroups.Where(g => g.TemplateName == "Operator").Select(g => g.Id).ToList();
        db.CapabilityGrants.RemoveRange(db.CapabilityGrants.Where(c => c.Capability == Capabilities.CaManage && operatorGroups.Contains(c.GroupId)));
        db.SaveChanges();
    }

    private static void DeleteUnheld(ModularCADbContext db, string orphan, string required)
    {
        db.RoleCapabilities.RemoveRange(db.RoleCapabilities.Where(a => a.Capability == orphan && a.ResourceType == null).ToList()
            .Where(a => !db.RoleCapabilities.Any(c => c.RoleId == a.RoleId && c.Capability == required && c.ResourceType == null)));
        db.CapabilityGrants.RemoveRange(db.CapabilityGrants.Where(a => a.Capability == orphan && a.ResourceType == null).ToList()
            .Where(a => !db.CapabilityGrants.Any(c => c.GroupId == a.GroupId && c.Capability == required && c.ResourceType == null)));
        var userOrphans = db.UserCapabilityGrants.Where(a => a.Capability == orphan && a.ResourceType == null).ToList()
            .Where(a => !db.UserCapabilityGrants.Any(c => c.UserId == a.UserId && c.Capability == required && c.ResourceType == null
                && c.SpaceId == a.SpaceId && c.CertificateAuthorityId == a.CertificateAuthorityId)).ToList();
        var orphanIds = userOrphans.Select(g => g.Id).ToList();
        db.AccessBadgeSources.RemoveRange(db.AccessBadgeSources.Where(s => s.Kind == AccessBadgeSourceKind.CapabilityGrant && orphanIds.Contains(s.SourceId)));
        db.UserCapabilityGrants.RemoveRange(userOrphans);
        db.SaveChanges();
    }

    private static void GrantWhereHeld(ModularCADbContext db, string held, string added)
    {
        foreach (var roleId in db.RoleCapabilities.Where(c => c.Capability == held && c.ResourceType == null).Select(c => c.RoleId).Distinct().ToList())
            if (!db.RoleCapabilities.Any(c => c.RoleId == roleId && c.Capability == added && c.ResourceType == null))
                db.RoleCapabilities.Add(new RoleCapabilityEntity { RoleId = roleId, Capability = added });
        foreach (var groupId in db.CapabilityGrants.Where(c => c.Capability == held && c.ResourceType == null).Select(c => c.GroupId).Distinct().ToList())
            if (!db.CapabilityGrants.Any(c => c.GroupId == groupId && c.Capability == added && c.ResourceType == null))
                db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = groupId, Capability = added });
        foreach (var g in db.UserCapabilityGrants.Where(c => c.Capability == held && c.ResourceType == null)
                     .Select(c => new { c.UserId, c.SpaceId, c.CertificateAuthorityId }).Distinct().ToList())
            if (!db.UserCapabilityGrants.Any(c => c.UserId == g.UserId && c.Capability == added && c.ResourceType == null
                    && c.SpaceId == g.SpaceId && c.CertificateAuthorityId == g.CertificateAuthorityId))
                db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = g.UserId, Capability = added, SpaceId = g.SpaceId, CertificateAuthorityId = g.CertificateAuthorityId });
        db.SaveChanges();
    }

    /// <summary>
    /// A tier as 0.4.6 read it: ca.manage then conferred the operator tier of its scope, which
    /// 0.4.7 calls a manager tier.
    /// </summary>
    public static ControlledTier AsBefore(ControlledTier tier) => tier.Level switch
    {
        ControlledTierLevel.SystemManager => tier with { Level = ControlledTierLevel.SystemOperator },
        ControlledTierLevel.SpaceManager => tier with { Level = ControlledTierLevel.SpaceOperator },
        ControlledTierLevel.CaManager => tier with { Level = ControlledTierLevel.CaOperator },
        _ => tier,
    };

    /// <summary>An account's tiers as 0.4.6 read them, over rows as 0.4.6 wrote them.</summary>
    public static async Task<List<ControlledTier>> PreviousTiersAsync(ModularCADbContext db, Guid userId)
        => (await ControlledTierResolver.GetUserTiersAsync(db, userId)).Select(AsBefore).Distinct().ToList();

    /// <summary>
    /// Who could approve a ceremony of <paramref name="operationType"/> in <paramref name="spaceId"/>
    /// before 0.4.7, when ca.manage was the approving capability: the same rules over the tiers
    /// system.manage and ca.manage conferred then.
    /// </summary>
    public static async Task<HashSet<Guid>> PreviousApproversAsync(ModularCADbContext db, string operationType, Guid? spaceId, Guid initiator)
    {
        var holdings = await ControlledTierResolver.LoadHoldingsAsync(db, null, null, capabilities: [Capabilities.SystemManage, Capabilities.CaManage]);
        var policy = operationType is nameof(CeremonyType.SpacePolicyChange) or nameof(CeremonyType.InstancePolicyChange);
        return holdings.GroupBy(h => h.UserId)
            .Where(g => g.Key != initiator)
            .Where(g => policy
                ? CeremonyQuorumGuard.MayApprovePolicyChange(g.Select(h => AsBefore(h.Tier)).ToList(), spaceId)
                : CeremonyQuorumGuard.MayApproveInScope(g.Select(h => AsBefore(h.Tier)).ToList(), spaceId))
            .Select(g => g.Key)
            .ToHashSet();
    }
}

/// <summary>
/// The safety of the 0.4.7 operator change: every account keeps its controlled tiers, the
/// ceremonies it could approve and the requests it could approve, and no ceremony becomes one
/// that nobody can approve.
/// </summary>
public class OperatorUpgradeTests
{
    /// <summary>The CA ceremonies an operator approves, all nine.</summary>
    public static readonly string[] CaCeremonyTypes =
    [
        "CreateRootCA", "CreateIntermediateCA", "RevokeCa", "CreateSshCa", "DeleteSshCa",
        RenewCaCertificateCeremonyParameters.OperationType, RekeyCaCeremonyParameters.OperationType,
        RetireCaKeyCeremonyParameters.OperationType, CrossCertifyCeremonyParameters.OperationType,
    ];

    /// <summary>
    /// Every tier that existed before 0.4.7 at the world's scopes: the targets of a controlled-user
    /// change an account could approve then. A manager tier is new and has no "before".
    /// </summary>
    private static List<ControlledTier> PreviousTargets(ControlledUserWorld w) =>
    [
        new(ControlledTierLevel.SystemSuper, null), new(ControlledTierLevel.SystemAdmin, null), new(ControlledTierLevel.SystemOperator, null),
        .. new[] { w.SpaceA, w.SpaceB }.SelectMany(s => new ControlledTier[]
        {
            new(ControlledTierLevel.SpaceAdmin, null) { SpaceId = s }, new(ControlledTierLevel.SpaceOperator, null) { SpaceId = s },
        }),
        .. new[] { (w.CaA1, w.SpaceA), (w.CaA2, w.SpaceA), (w.CaB1, w.SpaceB) }.SelectMany(c => new ControlledTier[]
        {
            new(ControlledTierLevel.CaAdmin, c.Item1) { SpaceId = c.Item2 }, new(ControlledTierLevel.CaOperator, c.Item1) { SpaceId = c.Item2 },
        }),
    ];

    /// <summary>Everything an account can do that the change could touch, one line each, sorted.</summary>
    private static async Task<List<string>> ReachAsync(ControlledUserWorld w, IReadOnlyList<Guid> users, bool upgraded)
    {
        var lines = new List<string>();
        var targets = PreviousTargets(w);
        foreach (var user in users)
        {
            var tiers = upgraded ? (await ControlledTierResolver.GetUserTiersAsync(w.Db, user)).ToList() : await OperatorUpgrade.PreviousTiersAsync(w.Db, user);
            // The upgrade is measured under one rule, the tier comparison as it stood then
            // (Covers: an operator tier at its own tier); that since 2026-12-18 no operator tier
            // dominates any is a later, separate change (ControlledTierDominanceTests).
            foreach (var target in targets.Where(t => tiers.Any(held => held.Covers(t))))
                lines.Add($"approves changes at {user} {target}");
            if (tiers.Count > 0) lines.Add($"controlled {user}");
        }

        var auth = CaGroupAuthorizationService.ForAnotherAccount(w.Db);
        var guard = new CeremonyQuorumGuard(w.Db);
        foreach (var scope in new Guid?[] { null, w.SpaceA, w.SpaceB })
        {
            var policyType = scope == null ? nameof(CeremonyType.InstancePolicyChange) : nameof(CeremonyType.SpacePolicyChange);
            var caApprovers = upgraded
                ? await guard.EligibleApproversAsync("CreateIntermediateCA", scope, null, Guid.Empty)
                : await OperatorUpgrade.PreviousApproversAsync(w.Db, "CreateIntermediateCA", scope, Guid.Empty);
            var policyApprovers = upgraded
                ? await guard.EligibleApproversAsync(policyType, scope, null, Guid.Empty)
                : await OperatorUpgrade.PreviousApproversAsync(w.Db, policyType, scope, Guid.Empty);
            foreach (var user in users)
            {
                if (caApprovers.Contains(user)) lines.Add($"approves CA ceremonies {user} {scope}");
                if (policyApprovers.Contains(user)) lines.Add($"approves policy ceremonies {user} {scope}");
                // CanAccessCeremonyAsync for a ceremony the account did not start.
                var reaches = await auth.IsSystemAdminAsync(user)
                    || await auth.HasScopeCapabilityAsync(user, scope, upgraded ? Capabilities.CaApprove : Capabilities.CaManage);
                if (reaches) lines.Add($"reaches CA ceremonies {user} {scope}");
            }
        }
        lines.Sort(StringComparer.Ordinal);
        return lines;
    }

    /// <summary>The accounts that could approve a request on <paramref name="caId"/>, as the Approve endpoint asked then and asks now.</summary>
    private static async Task<HashSet<Guid>> RequestApproversAsync(ControlledUserWorld w, IReadOnlyList<Guid> users, Guid caId, bool upgraded)
    {
        var auth = CaGroupAuthorizationService.ForAnotherAccount(w.Db);
        var result = new HashSet<Guid>();
        foreach (var user in users)
            if (await auth.HasCaCapabilityAsync(user, caId, upgraded ? Capabilities.CertApprove : Capabilities.CertRevoke))
                result.Add(user);
        return result;
    }

    [Fact]
    public async Task Every_account_keeps_its_tiers_its_ceremony_reach_and_its_request_approvals_across_the_upgrade()
    {
        var w = new ControlledUserWorld();
        var users = new List<Guid> { w.Super, w.SystemAdmin, w.Operator, w.Auditor, w.A1AdminUser, w.Plain };
        users.Add(w.User("space-a-admin", w.SpaceAdminA));
        users.Add(w.User("space-a-operator", w.Group("space-a-operators", w.SpaceA, null, "Operator")));
        users.Add(w.User("space-a-auditor", w.Group("space-a-auditors", w.SpaceA, null, "Auditor")));
        users.Add(w.User("a1-operator", w.Group("org_a1_operator", w.SpaceA, w.CaA1, "Operator")));
        users.Add(w.User("a1-auditor", w.Group("org_a1_auditor", w.SpaceA, w.CaA1, "Auditor")));
        users.Add(w.User("b1-operator", w.Group("org_b1_operator", w.SpaceB, w.CaB1, "Operator")));
        users.Add(w.User("b1-requester", w.B1Requester));
        // A custom group made from the Operator template, and one made from none that a custom role with ca.manage reaches.
        users.Add(w.User("custom-operator", w.Group("space-b-night-shift", w.SpaceB, null, "Operator")));
        var runners = w.Group("space-a-ca-runners", w.SpaceA, null, null);
        var customRole = w.Role(Capabilities.CaManage, Capabilities.CertRevoke, Capabilities.CertView);
        w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = customRole.Id, GroupId = runners.Id, SpaceId = w.SpaceA });
        users.Add(w.User("ca-runner", runners));
        // Direct grants and a role on the account itself, at CA, space and system scope.
        var direct = w.User("direct-holder");
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = direct, Capability = Capabilities.CaManage, CertificateAuthorityId = w.CaA2 });
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = direct, Capability = Capabilities.CertRevoke, SpaceId = w.SpaceB });
        users.Add(direct);
        var roleHolder = w.User("system-role-holder");
        w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = customRole.Id, UserId = roleHolder });
        users.Add(roleHolder);
        w.Db.SaveChanges();

        OperatorUpgrade.Rewind(w.Db);
        Assert.Empty(w.Db.CapabilityGrants.Where(g => g.Capability == Capabilities.CaApprove));
        var before = await ReachAsync(w, users, upgraded: false);
        var requestsBefore = new Dictionary<Guid, HashSet<Guid>>();
        foreach (var ca in new[] { w.CaA1, w.CaA2, w.CaB1 })
            requestsBefore[ca] = await RequestApproversAsync(w, users, ca, upgraded: false);

        OperatorUpgrade.Apply(w.Db);
        Assert.Empty(w.Db.CapabilityGrants.Where(g => g.Capability == Capabilities.CaManage
            && w.Db.CaGroups.Any(x => x.Id == g.GroupId && x.TemplateName == "Operator")));
        var after = await ReachAsync(w, users, upgraded: true);

        Assert.Equal(before, after);
        Assert.Contains(before, l => l.StartsWith($"approves CA ceremonies {w.Operator}", StringComparison.Ordinal));
        Assert.Contains(before, l => l.StartsWith("approves changes at ", StringComparison.Ordinal) && l.Contains("CaOperator", StringComparison.Ordinal));

        // A former holder of ca.manage holds both tiers now; an operator only the lower one.
        var manager = new ControlledTier(ControlledTierLevel.SpaceManager, null) { SpaceId = w.SpaceA };
        var runnerTiers = await ControlledTierResolver.GetUserTiersAsync(w.Db, users[users.Count - 3]);
        Assert.Contains(manager, runnerTiers);
        Assert.Contains(manager with { Level = ControlledTierLevel.SpaceOperator }, runnerTiers);
        var spaceOperatorTiers = await ControlledTierResolver.GetUserTiersAsync(w.Db, users[7]);
        Assert.DoesNotContain(spaceOperatorTiers, t => t.Dominates(manager));
        // Since 2026-12-18 an operator does not dominate its own tier either; the manager does.
        Assert.DoesNotContain(spaceOperatorTiers, t => t.Dominates(manager with { Level = ControlledTierLevel.SpaceOperator }));
        Assert.Contains(runnerTiers, t => t.Dominates(manager with { Level = ControlledTierLevel.SpaceOperator }));
        foreach (var ca in new[] { w.CaA1, w.CaA2, w.CaB1 })
        {
            var after1 = await RequestApproversAsync(w, users, ca, upgraded: true);
            Assert.Subset(after1, requestsBefore[ca]);
            Assert.NotEmpty(requestsBefore[ca]);
        }

        // A second run of the migration changes nothing.
        var rows = (w.Db.RoleCapabilities.Count(), w.Db.CapabilityGrants.Count(), w.Db.UserCapabilityGrants.Count());
        OperatorUpgrade.Apply(w.Db);
        Assert.Equal(rows, (w.Db.RoleCapabilities.Count(), w.Db.CapabilityGrants.Count(), w.Db.UserCapabilityGrants.Count()));
    }

    /// <summary>
    /// On an install with one administrator and operators, every ceremony keeps the approvers it
    /// had: the operators approve each of the nine CA ceremonies the administrator starts, before
    /// and after, and the policy ceremonies, which no operator ever approved, keep theirs.
    /// </summary>
    [Fact]
    public async Task No_ceremony_becomes_one_nobody_can_approve_with_one_administrator_and_operators()
    {
        var w = new SingleAdminWorld();
        var systemOperators = w.Group("system-operators-0-4-6", null, null, OperatorUpgrade.PreviousOperatorTemplate, system: true);
        var spaceOperators = w.Group("space-operators-0-4-6", w.Space, null, OperatorUpgrade.PreviousOperatorTemplate);
        systemOperators.TemplateName = "Operator";
        spaceOperators.TemplateName = "Operator";
        foreach (var g in new[] { w.SuperGroup, w.SystemAdminGroup, w.SpaceAdminGroup, w.CaAdminGroup }) g.TemplateName = "Administrator";
        foreach (var g in new[] { w.SystemOperatorGroup, w.SpaceOperatorGroup, w.OtherSpaceOperatorGroup }) g.TemplateName = "Operator";
        w.Db.SaveChanges();
        var systemOperator = w.User("system-operator-1", systemOperators);
        var spaceOperator = w.User("space-operator-1", spaceOperators);
        var db = w.Db;
        var guard = new CeremonyQuorumGuard(db);

        OperatorUpgrade.Rewind(db);
        var before = new Dictionary<string, HashSet<Guid>>();
        foreach (var scope in new Guid?[] { null, w.Space })
        {
            foreach (var type in CaCeremonyTypes.Append(scope == null ? nameof(CeremonyType.InstancePolicyChange) : nameof(CeremonyType.SpacePolicyChange)))
                before[$"{type} {scope}"] = await OperatorUpgrade.PreviousApproversAsync(db, type, scope, w.Admin);
        }

        OperatorUpgrade.Apply(db);
        foreach (var (key, approvers) in before)
        {
            var parts = key.Split(' ');
            Guid? scope = parts[1].Length == 0 ? null : Guid.Parse(parts[1]);
            var now = await guard.EligibleApproversAsync(parts[0], scope, null, w.Admin);
            Assert.True(approvers.SetEquals(now), key);
            if (CaCeremonyTypes.Contains(parts[0]))
            {
                Assert.Contains(systemOperator, now);
                Assert.Equal(scope != null, now.Contains(spaceOperator));
            }
        }
    }


    /// <summary>
    /// A ceremony about CA keys is approved with ca.approve and started with ca.manage: the
    /// Operator role approves every kind and starts none, ca.manage alone starts but approves none.
    /// ca.approve confers the operator tier and ca.manage the manager tier above it, which an
    /// operator never dominates.
    /// </summary>
    [Fact]
    public async Task Ca_manage_confers_a_manager_tier_above_the_operator_tier_and_only_ca_approve_approves()
    {
        var w = new SingleAdminWorld();
        var approver = w.User("approver", w.Group("system-approvers", null, null, [Capabilities.CaApprove], system: true));
        var manager = w.User("manager", w.Group("system-managers", null, null, [Capabilities.CaManage], system: true));
        var systemOperator = new ControlledTier(ControlledTierLevel.SystemOperator, null);
        var systemManager = new ControlledTier(ControlledTierLevel.SystemManager, null);
        Assert.Equal(new[] { systemOperator }, await ControlledTierResolver.GetUserTiersAsync(w.Db, approver));
        Assert.Equal(new[] { systemManager }, await ControlledTierResolver.GetUserTiersAsync(w.Db, manager));
        Assert.True(systemManager.Dominates(systemOperator));
        Assert.False(systemOperator.Dominates(systemManager));
        Assert.True(new ControlledTier(ControlledTierLevel.SystemAdmin, null).Dominates(systemManager));
        Assert.True(ControlledTierResolver.IsControlledCapability(Capabilities.CaApprove));
        Assert.True(ControlledTierResolver.IsControlledCapability(Capabilities.CaManage));
        Assert.False(ControlledTierResolver.IsControlledCapability(Capabilities.CertApprove));

        var guard = new CeremonyQuorumGuard(w.Db);
        foreach (var type in CaCeremonyTypes)
        {
            var eligible = await guard.EligibleApproversAsync(type, w.Space, null, w.Admin);
            Assert.Contains(approver, eligible);
            Assert.DoesNotContain(manager, eligible);
        }
        Assert.Contains(Capabilities.CaApprove, Capabilities.AdministratorTemplate);
        Assert.Contains(Capabilities.CaApprove, Capabilities.OperatorTemplate);
        Assert.DoesNotContain(Capabilities.CaManage, Capabilities.OperatorTemplate);
        Assert.Contains(Capabilities.CaManage, Capabilities.AdministratorTemplate);
    }

    /// <summary>
    /// The startup check. With an active administrator at instance scope it names only a space
    /// whose operators can no longer change its CAs and that has no manager of its own; a space
    /// run by the instance's administrator alone, as on a single-administrator install, is not
    /// named. With nobody able to manage at instance scope it names every scope with live CAs that
    /// has no manager.
    /// </summary>
    [Fact]
    public async Task The_startup_check_names_a_space_its_operators_can_no_longer_manage_and_a_scope_nobody_can()
    {
        var w = new SingleAdminWorld();
        Assert.Null(await CaManagerPresenceCheck.WarningAsync(w.Db));

        w.User("operator", w.SpaceOperatorGroup);
        var warning = await CaManagerPresenceCheck.WarningAsync(w.Db);
        Assert.NotNull(warning);
        Assert.Contains("'First'", warning);
        Assert.DoesNotContain("'Other'", warning);

        var spaceAdmin = w.User("space-admin", w.SpaceAdminGroup);
        Assert.Null(await CaManagerPresenceCheck.WarningAsync(w.Db));

        // A locked account does not count: with nobody at instance scope, an instance CA is named.
        w.Db.Users.Single(u => u.Id == w.Admin).IsLocked = true;
        w.Db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "ops", Label = "ops", SpaceId = null, IsEnabled = true });
        w.Db.SaveChanges();
        warning = await CaManagerPresenceCheck.WarningAsync(w.Db);
        Assert.NotNull(warning);
        Assert.Contains("the instance", warning);
        Assert.DoesNotContain("'First'", warning);
        w.Db.Users.Single(u => u.Id == spaceAdmin).IsActive = false;
        w.Db.SaveChanges();
        Assert.Contains("space 'First'", await CaManagerPresenceCheck.WarningAsync(w.Db));
    }
}
