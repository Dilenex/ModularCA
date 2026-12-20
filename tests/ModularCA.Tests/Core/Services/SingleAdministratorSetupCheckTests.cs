using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The single-administrator check behind the Dashboard's "outgrown" notice: every scope is judged
/// on its own key-ceremony switch, with or without CAs, since scopes are independent and creating a
/// CA reads only the target scope's switch.
/// </summary>
public class SingleAdministratorSetupCheckTests
{
    private static SpaceWithCeremoniesOff Space(string name, int cas) => new(Guid.NewGuid(), name, cas);

    private static SingleAdministratorJudgment Judge(int supers, int caManagers, bool selfApproval, bool instanceOn,
        params SpaceWithCeremoniesOff[] spaces)
        => SingleAdministratorSetupCheck.Judge(new SingleAdministratorFacts(supers, Math.Max(supers, caManagers), selfApproval, instanceOn, spaces, caManagers));

    /// <summary>One administrator is the setup's own state: never outgrown, though the scopes concerned are still reported.</summary>
    [Fact]
    public void One_administrator_is_not_outgrown_whatever_is_off()
    {
        var j = Judge(1, 1, true, false, Space("First", 2));
        Assert.False(j.Outgrown);
        Assert.False(j.SelfApprovalOutgrown);
        Assert.False(j.CeremoniesOutgrown);
        Assert.True(j.InstanceCeremoniesOff);
        Assert.Single(j.SpacesWithCeremoniesOff);
    }

    /// <summary>Two supers with ceremonies on everywhere and self-approval off: nothing to say.</summary>
    [Fact]
    public void Two_supers_with_everything_on_are_not_outgrown()
    {
        var j = Judge(2, 2, false, true);
        Assert.False(j.Outgrown);
        Assert.False(j.InstanceCeremoniesOff);
        Assert.Empty(j.SpacesWithCeremoniesOff);
    }

    /// <summary>The instance's switch off counts whether or not the instance holds a CA: one can be created there.</summary>
    [Fact]
    public void The_instance_off_counts()
    {
        var j = Judge(2, 2, false, false);
        Assert.True(j.Outgrown);
        Assert.True(j.CeremoniesOutgrown);
        Assert.True(j.InstanceCeremoniesOff);
    }

    /// <summary>
    /// The case the old check missed: the instance's switch on, the first space's off while it
    /// holds the CAs. Outgrown, and the space is named.
    /// </summary>
    [Fact]
    public void The_first_space_off_with_CAs_is_outgrown_though_the_instance_is_on()
    {
        var first = Space("First", 2);
        var j = Judge(2, 2, false, true, first);
        Assert.True(j.Outgrown);
        Assert.False(j.InstanceCeremoniesOff);
        Assert.Equal([first], j.SpacesWithCeremoniesOff);
    }

    /// <summary>A space with its switch off and no CA yet counts: a CA can be created there without a ceremony.</summary>
    [Fact]
    public void A_space_off_without_CAs_counts()
    {
        var empty = Space("Empty", 0);
        var j = Judge(2, 2, false, true, empty);
        Assert.True(j.Outgrown);
        Assert.Equal([empty], j.SpacesWithCeremoniesOff);
    }

    /// <summary>Self-approval alone is enough while there are several supers.</summary>
    [Fact]
    public void Self_approval_alone_is_outgrown()
    {
        var j = Judge(2, 2, true, true);
        Assert.True(j.Outgrown);
        Assert.True(j.SelfApprovalOutgrown);
        Assert.False(j.CeremoniesOutgrown);
    }

    /// <summary>
    /// One super and another account that can manage CAs: ceremonies off is outgrown (the other can
    /// create a CA alone), self-approval is not (it is the supers' own, and there is one).
    /// </summary>
    [Fact]
    public void Other_CA_managers_count_for_ceremonies_and_not_for_self_approval()
    {
        var off = Judge(1, 2, true, false);
        Assert.True(off.Outgrown);
        Assert.True(off.CeremoniesOutgrown);
        Assert.False(off.SelfApprovalOutgrown);

        var on = Judge(1, 2, true, true);
        Assert.False(on.Outgrown);
    }

    /// <summary>Several spaces off are each reported; outgrown stays until every one is on.</summary>
    [Fact]
    public void Several_spaces_are_each_named()
    {
        var a = Space("Alpha", 1);
        var b = Space("Beta", 3);
        var c = Space("Gamma", 0);
        var j = Judge(3, 3, false, false, a, b, c);
        Assert.True(j.Outgrown);
        Assert.True(j.InstanceCeremoniesOff);
        Assert.Equal([a, b, c], j.SpacesWithCeremoniesOff);

        Assert.True(Judge(3, 3, false, true, b).Outgrown);
        Assert.False(Judge(3, 3, false, true).Outgrown);
    }

    /// <summary>
    /// The facts as read from the database: setup's single-administrator state (instance and both
    /// spaces off), with the rules for deleted and disabled spaces and deleted, disabled CAs.
    /// </summary>
    [Fact]
    public async Task The_facts_cover_every_space_with_its_switch_off()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        var disabled = new SpaceEntity { Name = "Archive", Slug = "archive", IsEnabled = false, RequireKeyCeremony = false };
        var deleted = new SpaceEntity { Name = "Gone", Slug = "gone", IsDeleted = true, RequireKeyCeremony = false };
        var emptied = new SpaceEntity { Name = "Emptied", Slug = "emptied", RequireKeyCeremony = false };
        var on = new SpaceEntity { Name = "Guarded", Slug = "guarded", RequireKeyCeremony = true };
        w.Db.Spaces.AddRange(disabled, deleted, emptied, on);
        w.Db.CertificateAuthorities.AddRange(
            new CertificateAuthorityEntity { Name = "Old", Label = "old", SpaceId = disabled.Id, IsEnabled = false },
            new CertificateAuthorityEntity { Name = "Gone CA", Label = "gone", SpaceId = deleted.Id },
            new CertificateAuthorityEntity { Name = "Deleted CA", Label = "deleted", SpaceId = emptied.Id, IsDeleted = true },
            new CertificateAuthorityEntity { Name = "Guarded CA", Label = "guarded", SpaceId = on.Id });
        w.Db.SecurityPolicies.Single().AllowSystemSuperSelfApproval = true;
        w.Db.SaveChanges();

        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(1, facts.SystemSuperCount);
        Assert.Equal(1, facts.PrivilegedAdministrators);
        Assert.Equal(1, facts.CaManagers);
        Assert.True(facts.SelfApprovalAllowed);
        Assert.False(facts.InstanceRequiresCeremony);
        Assert.Equal(
            [("Archive", 1), ("Emptied", 0), ("First", 1), ("Other", 0)],
            facts.SpacesWithCeremoniesOff.Select(s => (s.Name, s.CaCount)));
        Assert.Equal(w.Space, facts.SpacesWithCeremoniesOff.Single(s => s.Name == "First").Id);
        Assert.False(SingleAdministratorSetupCheck.Judge(facts).Outgrown);

        w.User("second-admin", w.SystemAdminGroup);
        var withAdmin = SingleAdministratorSetupCheck.Judge(await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db));
        Assert.True(withAdmin.CeremoniesOutgrown);
        Assert.False(withAdmin.SelfApprovalOutgrown);
    }

    /// <summary>A service identity, an inactive and a deleted account in system-super are not counted as supers.</summary>
    [Theory]
    [InlineData("service")]
    [InlineData("inactive")]
    [InlineData("deleted")]
    public async Task Supers_that_cannot_act_are_not_counted(string kind)
    {
        var w = new SingleAdminWorld();
        w.User($"super-{kind}", u =>
        {
            switch (kind)
            {
                case "service": u.IsServiceIdentity = true; break;
                case "inactive": u.IsActive = false; break;
                default: u.IsDeleted = true; break;
            }
        }, w.SuperGroup);

        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(1, facts.SystemSuperCount);
        w.Db.SecurityPolicies.Single().AllowSystemSuperSelfApproval = true;
        w.Db.SaveChanges();
        Assert.False(SingleAdministratorSetupCheck.Judge(await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db)).SelfApprovalOutgrown);
    }

    /// <summary>Without a security policy row the entity defaults answer: ceremonies on, self-approval off.</summary>
    [Fact]
    public async Task A_missing_policy_row_reads_as_the_defaults()
    {
        var w = new SingleAdminWorld();
        w.Db.SecurityPolicies.RemoveRange(w.Db.SecurityPolicies);
        w.Db.SaveChanges();

        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.True(facts.InstanceRequiresCeremony);
        Assert.False(facts.SelfApprovalAllowed);
    }

    /// <summary>A lone super with every switch off: one account can manage CAs, nothing outgrown.</summary>
    [Fact]
    public async Task One_super_alone_is_one_CA_manager()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(1, facts.CaManagers);
        Assert.False(SingleAdministratorSetupCheck.Judge(facts).Outgrown);
    }

    /// <summary>
    /// One super and one administrator of the first space: with that space's switch off both can
    /// act alone there, outgrown; with it on, the space administrator reaches no off scope (the
    /// instance and the other space stay off) and is not counted.
    /// </summary>
    [Fact]
    public async Task A_first_space_administrator_counts_while_that_space_is_off()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        w.User("first-admin", w.SpaceAdminGroup);

        var off = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(1, off.SystemSuperCount);
        Assert.Equal(1, off.PrivilegedAdministrators);
        Assert.Equal(2, off.CaManagers);
        var judged = SingleAdministratorSetupCheck.Judge(off);
        Assert.True(judged.Outgrown);
        Assert.True(judged.CeremoniesOutgrown);

        w.Db.Spaces.Single(s => s.Id == w.Space).RequireKeyCeremony = true;
        w.Db.SaveChanges();
        var on = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(1, on.CaManagers);
        Assert.False(SingleAdministratorSetupCheck.Judge(on).Outgrown);
    }

    /// <summary>A holder of <c>ca.manage</c> on one CA of an off space counts; on a CA of a space that is on, not.</summary>
    [Fact]
    public async Task A_CA_manager_of_a_CA_in_an_off_space_counts()
    {
        var w = new SingleAdminWorld(requireCeremony: true);
        w.Db.Spaces.Single(s => s.Id == w.Space).RequireKeyCeremony = false;
        w.Db.SaveChanges();
        var managers = w.Group("first_root_managers", w.Space, w.Ca, [Capabilities.CaManage]);
        w.User("root-manager", managers);

        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(2, facts.CaManagers);
        Assert.True(SingleAdministratorSetupCheck.Judge(facts).CeremoniesOutgrown);

        w.Db.Spaces.Single(s => s.Id == w.Space).RequireKeyCeremony = true;
        w.Db.SaveChanges();
        Assert.Equal(1, (await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db)).CaManagers);
    }

    /// <summary>One person holding two roles that each reach the off space is counted once.</summary>
    [Fact]
    public async Task The_same_person_in_two_roles_is_counted_once()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        w.User("both", w.SpaceAdminGroup, w.CaAdminGroup);
        Assert.Equal(2, (await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db)).CaManagers);
    }

    /// <summary>A service identity and an inactive account holding <c>ca.manage</c> in the off space are not counted.</summary>
    [Fact]
    public async Task Accounts_that_cannot_act_are_not_CA_managers()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        w.User("service", u => u.IsServiceIdentity = true, w.SpaceAdminGroup);
        w.User("inactive", u => u.IsActive = false, w.SpaceAdminGroup);
        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(1, facts.CaManagers);
        Assert.False(SingleAdministratorSetupCheck.Judge(facts).Outgrown);
    }

    /// <summary>A locked account counts: anyone who knows its username could lock it with failed sign-ins and silence the warning.</summary>
    [Fact]
    public async Task A_locked_CA_manager_is_counted()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        w.User("locked", u => u.IsLocked = true, w.CaAdminGroup);
        var facts = await SingleAdministratorSetupCheck.ReadFactsAsync(w.Db);
        Assert.Equal(2, facts.CaManagers);
        Assert.True(SingleAdministratorSetupCheck.Judge(facts).CeremoniesOutgrown);
    }

    /// <summary>
    /// Parity with the enforcement: over accounts holding <c>ca.manage</c> or <c>system.manage</c>
    /// through each grant source the resolver knows (a grant on a group, a role on a group, a direct
    /// grant on the user, a role on the user), at instance scope, space-wide on the off space and on
    /// the space that is on, and on one CA (in the off space, an instance CA with the instance off,
    /// and in the space that is on), an account is counted exactly when the real
    /// <see cref="CaGroupAuthorizationService"/> lets it act alone in an off scope: create in it
    /// (<see cref="ScopeCapabilityExtensions.HasScopeCapabilityAsync"/>, as
    /// <see cref="CaCreationAccess.MayCreateIntermediateAsync"/> asks) or manage one of its CAs
    /// (<see cref="CaGroupAuthorizationService.HasCaCapabilityAsync"/>).
    /// </summary>
    [Fact]
    public async Task The_count_agrees_with_the_enforcement_for_every_grant_source_and_scope()
    {
        var w = new SingleAdminWorld(requireCeremony: false);
        w.Db.Spaces.Single(s => s.Id == w.OtherSpace).RequireKeyCeremony = true;
        var instanceCa = new CertificateAuthorityEntity { Name = "Instance", Label = "instance-ca", SpaceId = null };
        var otherCa = new CertificateAuthorityEntity { Name = "Other", Label = "other-ca", SpaceId = w.OtherSpace };
        w.Db.CertificateAuthorities.AddRange(instanceCa, otherCa);
        w.Db.SaveChanges();

        // (space, CA) of each scope; a null pair is the instance.
        var scopes = new (string Name, Guid? Space, Guid? Ca)[]
        {
            ("instance", null, null), ("space-off", w.Space, null), ("space-on", w.OtherSpace, null),
            ("ca-off-space", w.Space, w.Ca), ("ca-instance", null, instanceCa.Id), ("ca-on-space", w.OtherSpace, otherCa.Id),
        };
        var accounts = new List<(Guid Id, string What)> { (w.Admin, "super") };
        foreach (var cap in new[] { Capabilities.CaManage, Capabilities.SystemManage })
            foreach (var (scope, space, ca) in scopes)
            {
                var tag = $"{cap}@{scope}";
                // A grant on a group, and a role on a group: the group carries the scope.
                var direct = w.Group($"g-{tag}", space, ca, [cap], system: space == null && ca == null);
                accounts.Add((w.User($"group-grant-{tag}", direct), $"group grant {tag}"));
                var roleGroup = w.Group($"r-{tag}", space, ca, [], system: space == null && ca == null);
                w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = w.Role(cap).Id, GroupId = roleGroup.Id });
                w.Db.SaveChanges();
                accounts.Add((w.User($"group-role-{tag}", roleGroup), $"group role {tag}"));
                // A direct grant on the user, and a role on the user: the grant carries the scope.
                var granted = w.User($"user-grant-{tag}");
                w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = granted, Capability = cap, SpaceId = ca == null ? space : null, CertificateAuthorityId = ca });
                var assigned = w.User($"user-role-{tag}");
                w.Db.RoleAssignments.Add(new RoleAssignmentEntity { RoleId = w.Role(cap).Id, UserId = assigned, SpaceId = ca == null ? space : null, CertificateAuthorityId = ca });
                w.Db.SaveChanges();
                accounts.Add((granted, $"user grant {tag}"));
                accounts.Add((assigned, $"user role {tag}"));
            }

        var counted = await SingleAdministratorSetupCheck.CaManagerIdsAsync(w.Db, instanceOff: true, spacesOff: new HashSet<Guid> { w.Space });
        var auth = new CaGroupAuthorizationService(w.Db, Microsoft.Extensions.Logging.Abstractions.NullLogger<CaGroupAuthorizationService>.Instance);
        Guid?[] offScopes = [null, w.Space];
        Guid[] offCas = [w.Ca, instanceCa.Id];
        var mismatches = new List<string>();
        foreach (var (id, what) in accounts)
        {
            var acts = false;
            foreach (var scope in offScopes)
                acts |= await auth.HasScopeCapabilityAsync(id, scope, Capabilities.CaManage);
            foreach (var ca in offCas)
                acts |= await auth.HasCaCapabilityAsync(id, ca, Capabilities.CaManage);
            if (acts != counted.Contains(id))
                mismatches.Add($"{what}: enforcement {acts}, counted {counted.Contains(id)}");
        }
        Assert.Empty(mismatches);
        // The matrix is not vacuous: some are counted, some are not.
        Assert.Contains(accounts, a => counted.Contains(a.Id) && a.What.StartsWith("user role"));
        Assert.Contains(accounts, a => !counted.Contains(a.Id) && a.What.Contains("space-on"));
    }

    /// <summary>
    /// The endpoint is read by system administrators only: the controller's one policy is
    /// SystemAdmin (system.manage at system scope), the action adds nothing that loosens it, and it
    /// is the same policy as the space list, so the space names it returns are ones its caller can
    /// already list.
    /// </summary>
    [Fact]
    public void The_administrators_read_needs_a_system_administrator_like_the_space_list()
    {
        var controller = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminSecurityPolicyController");
        var action = controller.GetMethod("Administrators", BindingFlags.Instance | BindingFlags.Public)!;
        Assert.Equal(["SystemAdmin"], controller.GetCustomAttributes<AuthorizeAttribute>(true).Select(a => a.Policy));
        Assert.Empty(action.GetCustomAttributes<AuthorizeAttribute>(true));
        Assert.Empty(action.GetCustomAttributes<AllowAnonymousAttribute>(true));
        Assert.Empty(controller.GetCustomAttributes<AllowAnonymousAttribute>(true));

        var spaces = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminSpaceController");
        Assert.Equal(["SystemAdmin"], spaces.GetCustomAttributes<AuthorizeAttribute>(true).Select(a => a.Policy));
        Assert.Empty(spaces.GetMethod("GetAll")!.GetCustomAttributes<AuthorizeAttribute>(true));

        Assert.Equal((Capabilities.SystemManage, true), PolicyDefinitions.All["SystemAdmin"]);
    }

    /// <summary>
    /// The controller's policy evaluated through the real handler for this route: the super and a
    /// system administrator pass; a system operator, a system auditor, a space or CA administrator
    /// and an account with no group are refused, which the pipeline answers with 403.
    /// </summary>
    [Fact]
    public async Task A_signed_in_non_administrator_is_refused()
    {
        var w = new SingleAdminWorld();
        var controller = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminSecurityPolicyController");
        var (capability, systemOnly) = PolicyDefinitions.All[Assert.Single(controller.GetCustomAttributes<AuthorizeAttribute>()).Policy!];

        async Task<bool> Admits(Guid userId)
        {
            var http = new DefaultHttpContext();
            http.Request.Method = HttpMethods.Get;
            http.Request.Path = "/api/v1/admin/security-policy/administrators";
            var handler = new CaGroupAuthorizationHandler(new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance),
                new HttpContextAccessor { HttpContext = http }, w.Db, NullLogger<CaGroupAuthorizationHandler>.Instance);
            var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, userId.ToString())], "test"));
            var context = new AuthorizationHandlerContext([new CaGroupRequirement(capability, isSystemOnly: systemOnly)], user, null);
            await handler.HandleAsync(context);
            return context.HasSucceeded;
        }

        Assert.True(await Admits(w.Admin));
        Assert.True(await Admits(w.User("sysadmin", w.SystemAdminGroup)));
        Assert.False(await Admits(w.User("sysop", w.SystemOperatorGroup)));
        Assert.False(await Admits(w.User("sysaud", w.SystemAuditorGroup)));
        Assert.False(await Admits(w.User("spaceadmin", w.SpaceAdminGroup)));
        Assert.False(await Admits(w.User("caadmin", w.CaAdminGroup)));
        Assert.False(await Admits(w.User("nobody")));
    }
}
