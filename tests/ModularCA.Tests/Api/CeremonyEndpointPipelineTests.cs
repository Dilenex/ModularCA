using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Drives the key-ceremony endpoints the way a request reaches them. There is no
/// WebApplicationFactory for this host, so each call first evaluates the endpoint's authorization
/// metadata through the real policy set, <see cref="CaGroupAuthorizationHandler"/> and the
/// fallback policy, pins that the endpoints carry no action filter a direct call would skip, and
/// then invokes the action with an HttpContext whose token carries the worn badge. The badge flows
/// through <see cref="AccessBadgeContext"/> into both the authorization resolver and the
/// controlled-user service, as in production. Step-up tokens are seeded in the cache the actions read.
/// </summary>
public sealed class CeremonyEndpointPipelineTests
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminKeyCeremonyController";

    private sealed class CurrentUserStub(Guid id) : ModularCA.Auth.Interfaces.ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>A ceremony world: the controlled-user fixtures plus the services the controller takes.</summary>
    private sealed class World
    {
        public ControlledUserWorld W { get; } = new();
        public ModularCADbContext Db => W.Db;
        public RecordingAuditService Audit { get; } = new();
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public KeyCeremonyService Ceremonies { get; }
        public Func<IControlledUserCeremonyService, IControlledUserCeremonyService> Decorate { get; set; } = s => s;

        /// <summary>The CA-creation service, over this world's database; its signer is a no-op.</summary>
        public CaCreationService CaCreation { get; }

        public World()
        {
            Ceremonies = new KeyCeremonyService(Db, Audit);
            CaCreation = (CaCreationService)new SpaceIsolationMatrixTests.Resolver(Db).GetService(typeof(CaCreationService))!;
        }

        /// <summary>A badge for <paramref name="userId"/> that keeps only <paramref name="groups"/>.</summary>
        public Guid Badge(Guid userId, params CaGroupEntity[] groups)
        {
            var badge = new AccessBadgeEntity { UserId = userId, Name = $"badge-{Guid.NewGuid():N}" };
            foreach (var g in groups)
                badge.Sources.Add(new AccessBadgeSourceEntity { BadgeId = badge.Id, Kind = AccessBadgeSourceKind.Group, SourceId = g.Id });
            Db.AccessBadges.Add(badge);
            Db.SaveChanges();
            return badge.Id;
        }

        /// <summary>Opens a controlled-user ceremony granting system.manage on CA A1 to <paramref name="target"/>.</summary>
        public Guid GrantOnA1(Guid target, Guid initiator)
        {
            var svc = new ControlledUserCeremonyService(Db, Ceremonies, null!, NullLogger<ControlledUserCeremonyService>.Instance);
            var minted = svc.ClassifyCapabilityGrant(Capabilities.SystemManage, W.CaA1)!.Value;
            return svc.InitiateCapabilityGrantAsync(target, "target", Capabilities.SystemManage, null, W.CaA1, null, null,
                minted, initiator, "initiator").GetAwaiter().GetResult();
        }

        public void Approve(Guid ceremonyId, Guid approver)
            => Ceremonies.ApproveAsync(ceremonyId, approver, "approver").GetAwaiter().GetResult();

        public string StepUp(Guid actor, string op, Guid? target = null)
        {
            var token = Guid.NewGuid().ToString("N");
            Cache.SetString(target == null ? $"mfa-stepup:{actor}:{op}" : $"mfa-stepup:{actor}:{op}:{target}", token);
            return token;
        }

        /// <summary>
        /// Sends <paramref name="action"/> as <paramref name="actor"/>, optionally wearing
        /// <paramref name="badge"/>: 403 when the endpoint's authorization policy refuses, otherwise
        /// the action's own result.
        /// </summary>
        public async Task<IActionResult> Send(Guid actor, Guid? badge, string action, params object?[] args)
        {
            var claims = new List<Claim> { new("sub", actor.ToString()), new(ClaimTypes.NameIdentifier, actor.ToString()) };
            if (badge != null) claims.Add(new Claim(AccessBadgeContext.BadgeClaim, badge.Value.ToString()));
            var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
            http.Request.Method = HttpMethods.Post;
            var accessor = new HttpContextAccessor { HttpContext = http };

            var badges = new AccessBadgeContext(Db, accessor);
            var groupAuth = new CaGroupAuthorizationService(Db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor, badges);
            var controlled = Decorate(new ControlledUserCeremonyService(Db, Ceremonies, null!, NullLogger<ControlledUserCeremonyService>.Instance, badges));

            var type = ApiAssembly.TypeNamed(ControllerName);
            var method = type.GetMethod(action)!;
            if (!await PolicyAllows(type, method, http, groupAuth, accessor))
                return new StatusCodeResult(403);

            var controller = Activator.CreateInstance(type,
                Ceremonies, new CurrentUserStub(actor), Audit, Cache, new RecordingAlertService(), CaCreation, Db, groupAuth, null, null, null, controlled)!;
            type.GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
            return await (Task<IActionResult>)method.Invoke(controller, args)!;
        }

        /// <summary>
        /// Sends <c>GET /api/v1/admin/security-policy/administrators</c> as <paramref name="actor"/>:
        /// 403 when the controller's authorization policy refuses, otherwise the action's own result.
        /// </summary>
        public async Task<IActionResult> SendAdministratorsRead(Guid actor)
        {
            var claims = new List<Claim> { new("sub", actor.ToString()), new(ClaimTypes.NameIdentifier, actor.ToString()) };
            var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
            http.Request.Method = HttpMethods.Get;
            http.Request.Path = "/api/v1/admin/security-policy/administrators";
            var accessor = new HttpContextAccessor { HttpContext = http };
            var badges = new AccessBadgeContext(Db, accessor);
            var groupAuth = new CaGroupAuthorizationService(Db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor, badges);
            var controlled = new ControlledUserCeremonyService(Db, Ceremonies, null!, NullLogger<ControlledUserCeremonyService>.Instance, badges);

            var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminSecurityPolicyController");
            var method = type.GetMethod("Administrators")!;
            if (!await PolicyAllows(type, method, http, groupAuth, accessor))
                return new StatusCodeResult(403);

            var controller = Activator.CreateInstance(type,
                Db, InstanceCeremonyEndpointTests.Fake<ISecurityPolicyService>.Create(), Audit, new CurrentUserStub(actor), controlled, groupAuth,
                new SpacePolicyChangeService(Db, Ceremonies, NullLogger<SpacePolicyChangeService>.Instance), Cache)!;
            type.GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
            return await (Task<IActionResult>)method.Invoke(controller, [])!;
        }

        private async Task<bool> PolicyAllows(Type controller, MethodInfo action, HttpContext http, CaGroupAuthorizationService groupAuth, IHttpContextAccessor accessor)
        {
            var attributes = controller.GetCustomAttributes(true).Concat(action.GetCustomAttributes(true)).ToList();
            if (attributes.OfType<IAllowAnonymous>().Any()) return true;

            var services = new ServiceCollection().AddLogging().AddAuthorizationCore(options =>
            {
                PolicyDefinitions.AddTo(options);
                options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
            });
            services.AddSingleton<IAuthorizationHandler>(new CaGroupAuthorizationHandler(groupAuth, accessor, Db, NullLogger<CaGroupAuthorizationHandler>.Instance));
            services.AddSingleton<IAuthorizationHandler>(new AnyScopeCapabilityAuthorizationHandler(groupAuth));
            var sp = services.BuildServiceProvider();

            var provider = sp.GetRequiredService<IAuthorizationPolicyProvider>();
            var policy = await AuthorizationPolicy.CombineAsync(provider, attributes.OfType<IAuthorizeData>())
                         ?? await provider.GetFallbackPolicyAsync();
            var result = await sp.GetRequiredService<IAuthorizationService>().AuthorizeAsync(http.User, http, policy!);
            return result.Succeeded;
        }
    }

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    /// <summary>The ids of one page of the list, the <c>items</c> of its answer.</summary>
    private static List<Guid> Ids(IActionResult result)
    {
        var page = ((ObjectResult)result).Value!;
        return ((System.Collections.IEnumerable)page.GetType().GetProperty("items")!.GetValue(page)!).Cast<object>()
            .Select(o => (Guid)o.GetType().GetProperty("Id")!.GetValue(o)!).ToList();
    }

    /// <summary>
    /// The single-administrator read as routed: a signed-in plain user, a system operator, a system
    /// auditor and a CA administrator are refused with 403 by the controller's policy; the super
    /// and a system administrator get 200. The action carries no filter a direct call would skip
    /// (its [ProducesResponseType] only documents the answer).
    /// </summary>
    [Fact]
    public async Task The_administrators_read_answers_administrators_only()
    {
        var w = new World();
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminSecurityPolicyController");
        Assert.DoesNotContain(type.GetMethod("Administrators")!.GetCustomAttributes(true).OfType<IFilterMetadata>(),
            f => f is not Microsoft.AspNetCore.Mvc.ApiExplorer.IApiResponseMetadataProvider);

        foreach (var user in new[] { w.W.Plain, w.W.Operator, w.W.Auditor, w.W.A1AdminUser })
            Assert.Equal(403, Status(await w.SendAdministratorsRead(user)));
        foreach (var user in new[] { w.W.Super, w.W.SystemAdmin })
            Assert.Equal(200, Status(await w.SendAdministratorsRead(user)));
    }

    [Fact]
    public void Ceremony_endpoints_carry_no_action_filter_a_direct_call_would_skip()
    {
        // [ApiController] contributes only automatic model-state validation, which grants nothing;
        // [ProducesResponseType] only documents the answer.
        static IEnumerable<string> Filters(MemberInfo m) => m.GetCustomAttributes(true).OfType<IFilterMetadata>()
            .Where(f => f is not Microsoft.AspNetCore.Mvc.Infrastructure.IApiBehaviorMetadata and not Microsoft.AspNetCore.Mvc.ApiExplorer.IApiResponseMetadataProvider)
            .Select(f => f.GetType().Name);
        var type = ApiAssembly.TypeNamed(ControllerName);
        Assert.Empty(Filters(type));
        foreach (var name in new[] { "Initiate", "List", "GetById", "Approve", "Reject", "Cancel", "Execute" })
            Assert.Empty(Filters(type.GetMethod(name)!));
    }

    [Fact]
    public async Task A_plain_user_and_a_ca_auditor_see_nothing_and_can_act_on_nothing()
    {
        var w = new World();
        var auditorGroup = w.W.Group("org_a1_auditor", w.W.SpaceA, w.W.CaA1, "Auditor");
        var caAuditor = w.W.User("a1-auditor", auditorGroup);
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(w.W.Plain, initiator);
        w.Approve(id, w.W.A1AdminUser);

        foreach (var user in new[] { w.W.Plain, caAuditor })
        {
            Assert.Empty(Ids(await w.Send(user, null, "List", (string?)null, (string?)null, (string?)null, 1, 100)));
            Assert.Equal(403, Status(await w.Send(user, null, "GetById", id)));
            Assert.Equal(403, Status(await w.Send(user, null, "Approve", id, w.StepUp(user, StepUpOps.ApproveCeremony, id))));
            Assert.Equal(403, Status(await w.Send(user, null, "Reject", id, w.StepUp(user, StepUpOps.RejectCeremony, id))));
            Assert.Equal(403, Status(await w.Send(user, null, "Execute", id, w.StepUp(user, StepUpOps.ExecuteCeremony, id))));
        }
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);
    }

    [Fact]
    public async Task A_badge_that_leaves_out_the_admin_group_closes_the_ceremony()
    {
        var w = new World();
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var pending = w.GrantOnA1(w.W.Plain, initiator);
        var approved = w.GrantOnA1(w.W.Plain, initiator);
        w.Approve(approved, w.W.A1AdminUser);

        // The CA's admin and a system admin, each also a requester, wear a requester-only badge.
        var a1Admin = w.W.User("a1-admin-2", w.W.A1Admin, w.W.A1Requester);
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = w.W.A1Requester.Id, UserId = w.W.SystemAdmin });
        w.Db.SaveChanges();

        foreach (var user in new[] { a1Admin, w.W.SystemAdmin })
        {
            var badge = w.Badge(user, w.W.A1Requester);
            Assert.DoesNotContain(pending, Ids(await w.Send(user, badge, "List", (string?)null, (string?)null, (string?)null, 1, 100)));
            Assert.Equal(403, Status(await w.Send(user, badge, "GetById", pending)));
            Assert.Equal(403, Status(await w.Send(user, badge, "Approve", pending, w.StepUp(user, StepUpOps.ApproveCeremony, pending))));
            Assert.Equal(403, Status(await w.Send(user, badge, "Reject", pending, w.StepUp(user, StepUpOps.RejectCeremony, pending))));
            Assert.Equal(403, Status(await w.Send(user, badge, "Execute", approved, w.StepUp(user, StepUpOps.ExecuteCeremony, approved))));

            // Badgeless, the same user reaches it.
            Assert.Equal(200, Status(await w.Send(user, null, "GetById", pending)));
        }

        // A badge that keeps the admin group keeps the tier path.
        var keeps = w.Badge(a1Admin, w.W.A1Admin);
        Assert.Equal(200, Status(await w.Send(a1Admin, keeps, "GetById", pending)));

        // The initiator may not execute under a badge that drops their dominating tier.
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = w.W.A1Requester.Id, UserId = initiator });
        w.Db.SaveChanges();
        var narrowed = w.Badge(initiator, w.W.A1Requester);
        Assert.Equal(403, Status(await w.Send(initiator, narrowed, "Execute", approved, w.StepUp(initiator, StepUpOps.ExecuteCeremony, approved))));
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == approved).Status);
        Assert.Equal("Pending", w.Db.KeyCeremonies.Single(c => c.Id == pending).Status);
    }

    [Fact]
    public async Task The_target_cannot_reject_even_as_a_system_admin()
    {
        var w = new World();
        var targetAdmin = w.W.User("sysadmin-2", w.W.SystemAdminGroup);
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(targetAdmin, initiator);

        Assert.Equal(403, Status(await w.Send(targetAdmin, null, "Reject", id, w.StepUp(targetAdmin, StepUpOps.RejectCeremony, id))));
        Assert.Equal("Pending", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);

        // An eligible approver may reject it.
        Assert.Equal(200, Status(await w.Send(w.W.A1AdminUser, null, "Reject", id, w.StepUp(w.W.A1AdminUser, StepUpOps.RejectCeremony, id))));
        Assert.Equal("Rejected", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);
    }

    /// <summary>
    /// Every refusal the ceremony service makes of an approval (the initiator approving, a second
    /// approval by the same account, a ceremony no longer pending) is 400; the service raises no
    /// other refusal on approval, so the action maps no other.
    /// </summary>
    [Fact]
    public async Task An_approval_the_ceremony_refuses_is_400()
    {
        var w = new World();
        var ceremony = await w.Ceremonies.InitiateAsync("CreateRootCA", "root", string.Empty, w.W.Super, "super",
            $"{{\"SpaceId\":\"{w.W.SpaceA}\"}}", quorumOverride: 2);
        var id = ceremony.Id;
        Task<IActionResult> Approve(Guid user) => w.Send(user, null, "Approve", id, w.StepUp(user, StepUpOps.ApproveCeremony, id));

        Assert.Equal(400, Status(await Approve(w.W.Super)));
        Assert.Equal(200, Status(await Approve(w.W.SystemAdmin)));
        Assert.Equal(400, Status(await Approve(w.W.SystemAdmin)));
        w.Db.KeyCeremonies.Single(c => c.Id == id).Status = "Rejected";
        w.Db.SaveChanges();
        Assert.Equal(400, Status(await Approve(w.W.SystemAdmin)));
    }

    [Fact]
    public async Task A_space_wide_ca_approve_holder_who_does_not_dominate_neither_sees_nor_rejects_it()
    {
        var w = new World();
        var operatorGroup = w.W.Group("space-a-ca-operator", w.W.SpaceA, null, null);
        w.Db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = operatorGroup.Id, Capability = Capabilities.CaApprove });
        var managerGroup = w.W.Group("space-a-ca-manager", w.W.SpaceA, null, null);
        w.Db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = managerGroup.Id, Capability = Capabilities.CaManage });
        w.Db.SaveChanges();
        var spaceOperator = w.W.User("space-a-operator", operatorGroup);
        var spaceManager = w.W.User("space-a-manager", managerGroup);

        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(w.W.Plain, initiator);
        var other = await w.Ceremonies.InitiateAsync("CreateRootCA", "root", string.Empty, initiator, "initiator",
            $"{{\"SpaceId\":\"{w.W.SpaceA}\"}}");

        var listed = Ids(await w.Send(spaceOperator, null, "List", (string?)null, (string?)null, (string?)null, 1, 100));
        Assert.DoesNotContain(id, listed);
        Assert.Contains(other.Id, listed);
        Assert.Equal(403, Status(await w.Send(spaceOperator, null, "GetById", id)));
        Assert.Equal(403, Status(await w.Send(spaceOperator, null, "Reject", id, w.StepUp(spaceOperator, StepUpOps.RejectCeremony, id))));
        Assert.Equal(200, Status(await w.Send(spaceOperator, null, "GetById", other.Id)));
        Assert.Equal("Pending", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);

        // Since 0.4.7 ca.manage across the space starts CA ceremonies but neither sees nor decides another's.
        Assert.DoesNotContain(other.Id, Ids(await w.Send(spaceManager, null, "List", (string?)null, (string?)null, (string?)null, 1, 100)));
        Assert.Equal(403, Status(await w.Send(spaceManager, null, "GetById", other.Id)));
        Assert.Equal(403, Status(await w.Send(spaceManager, null, "Approve", other.Id, w.StepUp(spaceManager, StepUpOps.ApproveCeremony, other.Id))));

        // A system operator (system-wide ca.manage) does not dominate a CA admin tier either, so it
        // likewise loses the controlled-user row only.
        var sysListed = Ids(await w.Send(w.W.Operator, null, "List", (string?)null, (string?)null, (string?)null, 1, 100));
        Assert.DoesNotContain(id, sysListed);
        Assert.Contains(other.Id, sysListed);
    }

    /// <summary>
    /// The 0.4.7 upgrade moved the operator from ca.manage to ca.approve, and ca.manage to a
    /// manager tier no operator dominates. A grant of ca.manage that a system operator approved
    /// before, whose stored tier is the operator tier 0.4.6 gave it, does not execute after: it
    /// expires, naming the higher tier. A change between operators that an operator approved before
    /// fails safe: since the owner's decision of 2026-12-18 no operator tier dominates any, so the
    /// operator who approved it may no longer execute it (403), and when its initiator executes it
    /// the recorded approval no longer counts, so it expires (409) and changes nothing. A pending
    /// CA ceremony keeps the approval it recorded, is still seen and decided by operators, and
    /// reaches its quorum with a second operator's approval. An operator still starts no CA ceremony.
    /// </summary>
    [Fact]
    public async Task Approvals_an_operator_gave_before_the_upgrade_stand_after_it_unless_they_now_mint_a_manager()
    {
        var w = new World();
        var secondOperator = w.W.User("sysoperator-2", w.W.SystemOperatorGroup);
        var a1Operators = w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true);
        var a1Operator = w.W.User("a1-operator", a1Operators);
        var newcomer = w.W.User("newcomer", w.W.A1Requester);
        OperatorUpgrade.Rewind(w.Db);

        // Before: a system operator approves a grant of ca.manage at instance scope (then the
        // system-operator tier), an A1 operator a newcomer's place among A1's operators, and a
        // system operator one of the two approvals of a CA ceremony.
        var svc = new ControlledUserCeremonyService(w.Db, w.Ceremonies, null!, NullLogger<ControlledUserCeremonyService>.Instance);
        var change = await svc.InitiateCapabilityGrantAsync(w.W.Plain, "plain", Capabilities.CaManage, null, null, null, null,
            new ControlledTier(ControlledTierLevel.SystemOperator, null), w.W.SystemAdmin, "sysadmin");
        w.Approve(change, w.W.Operator);
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == change).Status);
        var membership = await svc.InitiateChangeAsync(
            new ControlledUserChangeParameters { ChangeType = "AddGroupMember", TargetUserId = newcomer, TargetUsername = "newcomer", GroupId = a1Operators.Id },
            new ControlledTier(ControlledTierLevel.CaOperator, w.W.CaA1) { SpaceId = w.W.SpaceA }, w.W.A1AdminUser, "a1admin");
        w.Approve(membership, a1Operator);
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == membership).Status);
        var caCeremony = new KeyCeremonyEntity
        {
            Id = Guid.NewGuid(), OperationType = "CreateRootCA", CeremonyType = CeremonyType.CaCreation, Description = "root",
            TargetEntityId = string.Empty, InitiatedByUserId = w.W.SystemAdmin, InitiatedByUsername = "sysadmin", RequiredApprovals = 2,
            Status = "Pending", CreatedAt = DateTime.UtcNow, ExpiresAt = DateTime.UtcNow.AddDays(1), SpaceId = w.W.SpaceA,
            ParametersJson = $"{{\"SpaceId\":\"{w.W.SpaceA}\"}}", ApprovalsJson = "[]",
        };
        w.Db.KeyCeremonies.Add(caCeremony);
        w.Db.SaveChanges();
        w.Approve(caCeremony.Id, w.W.Operator);

        OperatorUpgrade.Apply(w.Db);
        Assert.False(w.Db.CapabilityGrants.Any(g => g.GroupId == w.W.SystemOperatorGroup.Id && g.Capability == Capabilities.CaManage));

        // After: the grant of ca.manage now mints a system manager, which the operator's approval
        // does not cover. The operator no longer reaches it (no operator tier dominates any); when
        // its initiator executes it, it expires instead of executing and grants nothing.
        Assert.Equal(403, Status(await w.Send(w.W.Operator, null, "Execute", change, w.StepUp(w.W.Operator, StepUpOps.ExecuteCeremony, change))));
        var refused = await w.Send(w.W.SystemAdmin, null, "Execute", change, w.StepUp(w.W.SystemAdmin, StepUpOps.ExecuteCeremony, change));
        Assert.Equal(409, Status(refused));
        Assert.Contains("higher privilege tier", System.Text.Json.JsonSerializer.Serialize(((ObjectResult)refused).Value));
        Assert.Equal("Expired", w.Db.KeyCeremonies.Single(c => c.Id == change).Status);
        Assert.False(w.Db.UserCapabilityGrants.Any(g => g.UserId == w.W.Plain && g.Capability == Capabilities.CaManage));

        // The change between operators fails safe: its operator approver may no longer execute it,
        // and its initiator, who may, sees it expire because the operator's approval no longer counts.
        Assert.Equal(403, Status(await w.Send(a1Operator, null, "Execute", membership, w.StepUp(a1Operator, StepUpOps.ExecuteCeremony, membership))));
        var expired = await w.Send(w.W.A1AdminUser, null, "Execute", membership, w.StepUp(w.W.A1AdminUser, StepUpOps.ExecuteCeremony, membership));
        Assert.Equal(409, Status(expired));
        Assert.Contains("no longer include enough active approvers who dominate it", System.Text.Json.JsonSerializer.Serialize(((ObjectResult)expired).Value));
        Assert.Equal("Expired", w.Db.KeyCeremonies.Single(c => c.Id == membership).Status);
        Assert.False(w.Db.CaGroupMembers.Any(m => m.GroupId == a1Operators.Id && m.UserId == newcomer));

        // The CA ceremony kept its approval; operators still see it, and a second one completes it.
        Assert.Equal(1, w.Db.KeyCeremonies.Single(c => c.Id == caCeremony.Id).CurrentApprovals);
        Assert.Equal(200, Status(await w.Send(w.W.Operator, null, "GetById", caCeremony.Id)));
        Assert.Equal(200, Status(await w.Send(secondOperator, null, "Approve", caCeremony.Id, w.StepUp(secondOperator, StepUpOps.ApproveCeremony, caCeremony.Id))));
        var approved = w.Db.KeyCeremonies.Single(c => c.Id == caCeremony.Id);
        Assert.Equal("Approved", approved.Status);
        Assert.Equal(2, approved.CurrentApprovals);

        // An operator starts no CA ceremony.
        foreach (var parameters in new[]
        {
            new KeyCeremonyParameters { SpaceId = w.W.SpaceA, SubjectCN = "Root X", Label = "root-x" },
            new KeyCeremonyParameters { SubjectCN = "Root Y", Label = "root-y", Scope = KeyCeremonyParameters.InstanceScope },
            new KeyCeremonyParameters { SpaceId = w.W.SpaceA, SubjectCN = "Sub Z", Label = "sub-z", ParentCaId = w.W.CaA1 },
        })
        {
            var type = parameters.ParentCaId == null ? "CreateRootCA" : "CreateIntermediateCA";
            Assert.Equal(403, Status(await w.Send(w.W.Operator, null, "Initiate", InitiateBody(type, parameters), w.StepUp(w.W.Operator, StepUpOps.InitiateCeremony))));
        }
    }

    [Fact]
    public async Task A_second_execute_is_a_conflict_and_the_change_applies_once()
    {
        var w = new World();
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(w.W.Plain, initiator);
        w.Approve(id, w.W.A1AdminUser);

        Assert.Equal(200, Status(await w.Send(initiator, null, "Execute", id, w.StepUp(initiator, StepUpOps.ExecuteCeremony, id))));
        Assert.Equal(409, Status(await w.Send(w.W.A1AdminUser, null, "Execute", id, w.StepUp(w.W.A1AdminUser, StepUpOps.ExecuteCeremony, id))));

        Assert.Equal("Executed", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);
        Assert.Single(w.Db.UserCapabilityGrants.Where(g => g.UserId == w.W.Plain && g.Capability == Capabilities.SystemManage));
        Assert.Single(w.Audit.Entries, e => e.Action == AuditActionType.ControlledUserChangeApplied);
    }

    /// <summary>
    /// Reaching the quorum moves the ceremony's expiry to an execution deadline; an execute after it
    /// is refused with 409, expires the ceremony, audits the expiry and applies nothing.
    /// </summary>
    [Fact]
    public async Task An_approved_ceremony_executed_after_its_deadline_is_refused_and_expires()
    {
        var w = new World();
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(w.W.Plain, initiator);
        var approvedAt = DateTime.UtcNow;
        w.Approve(id, w.W.A1AdminUser);

        var ceremony = w.Db.KeyCeremonies.Single(c => c.Id == id);
        Assert.Equal("Approved", ceremony.Status);
        Assert.InRange(ceremony.ExpiresAt,
            approvedAt.Add(KeyCeremonyService.ApprovedExecutionWindow).AddMinutes(-1),
            DateTime.UtcNow.Add(KeyCeremonyService.ApprovedExecutionWindow).AddMinutes(1));

        ceremony.ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
        w.Db.SaveChanges();

        var result = await w.Send(initiator, null, "Execute", id, w.StepUp(initiator, StepUpOps.ExecuteCeremony, id));

        Assert.Equal(409, Status(result));
        Assert.Contains("deadline", System.Text.Json.JsonSerializer.Serialize(((ObjectResult)result).Value));
        Assert.Equal("Expired", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);
        Assert.Contains(w.Audit.Entries, e => e.Action == AuditActionType.KeyCeremonyExpired && e.TargetId == id.ToString());
        Assert.Empty(w.Db.UserCapabilityGrants.Where(g => g.UserId == w.W.Plain && g.Capability == Capabilities.SystemManage));
    }

    [Fact]
    public async Task The_sweep_expires_an_approved_ceremony_past_its_deadline_and_keeps_one_within_it()
    {
        var w = new World();
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var stale = w.GrantOnA1(w.W.Plain, initiator);
        var fresh = w.GrantOnA1(w.W.Plain, initiator);
        w.Approve(stale, w.W.A1AdminUser);
        w.Approve(fresh, w.W.A1AdminUser);
        w.Db.KeyCeremonies.Single(c => c.Id == stale).ExpiresAt = DateTime.UtcNow.AddMinutes(-1);
        w.Db.SaveChanges();

        Assert.Equal(1, await w.Ceremonies.ExpireStaleCeremoniesAsync());

        Assert.Equal("Expired", w.Db.KeyCeremonies.Single(c => c.Id == stale).Status);
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == fresh).Status);
    }

    [Fact]
    public async Task An_apply_that_read_the_ceremony_before_a_concurrent_execute_committed_is_refused()
    {
        var name = $"race-{Guid.NewGuid():N}";
        var w = new ControlledUserWorld(InMemoryDbContextFactory.Create(name));
        var first = new KeyCeremonyService(w.Db, new RecordingAuditService());
        var svc1 = new ControlledUserCeremonyService(w.Db, first, null!, NullLogger<ControlledUserCeremonyService>.Instance);
        var initiator = w.User("a1-initiator", w.A1Admin);
        var minted = svc1.ClassifyCapabilityGrant(Capabilities.SystemManage, w.CaA1)!.Value;
        var id = await svc1.InitiateCapabilityGrantAsync(w.Plain, "plain", Capabilities.SystemManage, null, w.CaA1, null, null, minted, initiator, "i");
        await first.ApproveAsync(id, w.A1AdminUser, "a1admin");

        // The second request has already loaded the ceremony as Approved when the first one applies.
        using var db2 = InMemoryDbContextFactory.Create(name);
        Assert.Equal("Approved", (await db2.KeyCeremonies.FindAsync(id))!.Status);
        var svc2 = new ControlledUserCeremonyService(db2, new KeyCeremonyService(db2, new RecordingAuditService()), null!,
            NullLogger<ControlledUserCeremonyService>.Instance);

        await svc1.ApplyApprovedAsync(id);
        var refused = await Assert.ThrowsAsync<CeremonyNotExecutableException>(() => svc2.ApplyApprovedAsync(id));
        Assert.Equal("Executed", refused.Status);
        Assert.Single(db2.UserCapabilityGrants.Where(g => g.UserId == w.Plain && g.Capability == Capabilities.SystemManage));
    }

    [Fact]
    public async Task An_effectively_identical_grant_is_not_inserted_again()
    {
        var w = new World();
        // Already held on CA A1, recorded with the CA's space; the ceremony names the CA only.
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity
        {
            UserId = w.W.Plain, Capability = Capabilities.SystemManage, SpaceId = w.W.SpaceA, CertificateAuthorityId = w.W.CaA1,
        });
        w.Db.SaveChanges();
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(w.W.Plain, initiator);
        w.Approve(id, w.W.A1AdminUser);

        Assert.Equal(200, Status(await w.Send(initiator, null, "Execute", id, w.StepUp(initiator, StepUpOps.ExecuteCeremony, id))));
        Assert.Single(w.Db.UserCapabilityGrants.Where(g => g.UserId == w.W.Plain && g.Capability == Capabilities.SystemManage));
    }

    [Theory]
    [InlineData("ControlledUserChange")]
    [InlineData("SpacePolicyChange")]
    [InlineData("TenantPolicyChange")]
    [InlineData("RevokeCa")]
    [InlineData("CreateSshCa")]
    [InlineData("DeleteSshCa")]
    [InlineData("createrootca")]
    [InlineData("Unknown")]
    public async Task Generic_initiate_refuses_types_with_a_dedicated_path(string operationType)
    {
        var w = new World();
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.InitiateCeremonyRequest"))!;
        body.GetType().GetProperty("OperationType")!.SetValue(body, operationType);
        body.GetType().GetProperty("Parameters")!.SetValue(body, new KeyCeremonyParameters { SpaceId = w.W.SpaceA });

        var result = await w.Send(w.W.SystemAdmin, null, "Initiate", body, w.StepUp(w.W.SystemAdmin, StepUpOps.InitiateCeremony));
        Assert.Equal(400, Status(result));
        Assert.Empty(w.Db.KeyCeremonies);
    }

    private static object InitiateBody(string operationType, KeyCeremonyParameters parameters)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.InitiateCeremonyRequest"))!;
        body.GetType().GetProperty("OperationType")!.SetValue(body, operationType);
        body.GetType().GetProperty("Parameters")!.SetValue(body, parameters);
        return body;
    }

    /// <summary>
    /// A CA-creation ceremony that could never execute is refused at initiation, before anyone
    /// approves: an invalid or reserved label is 400, a label or name another CA has 409, and an
    /// intermediate's CA certificate profile outside the new CA's scope 404. Nothing is opened.
    /// </summary>
    [Fact]
    public async Task A_ca_creation_ceremony_that_could_never_execute_is_refused_at_initiation()
    {
        var w = new World();
        var foreignProfile = new CertProfileEntity { Id = Guid.NewGuid(), Name = "b-ca", IsCaProfile = true, SpaceId = w.W.SpaceB, KeyUsages = "[]", ExtendedKeyUsages = "[]" };
        w.Db.CertProfiles.Add(foreignProfile);
        w.Db.SaveChanges();

        async Task<int?> Initiate(string operationType, KeyCeremonyParameters parameters)
            => Status(await w.Send(w.W.SystemAdmin, null, "Initiate", InitiateBody(operationType, parameters),
                w.StepUp(w.W.SystemAdmin, StepUpOps.InitiateCeremony)));

        Assert.Equal(400, await Initiate("CreateRootCA", new KeyCeremonyParameters { SubjectCN = "Fresh Root", Label = "system-fresh", Scope = KeyCeremonyParameters.InstanceScope }));
        Assert.Equal(400, await Initiate("CreateRootCA", new KeyCeremonyParameters { SubjectCN = "Fresh Root", Label = "Fresh", Scope = KeyCeremonyParameters.InstanceScope }));
        Assert.Equal(409, await Initiate("CreateRootCA", new KeyCeremonyParameters { SubjectCN = "Fresh Root", Label = "a1", Scope = KeyCeremonyParameters.InstanceScope }));
        Assert.Equal(409, await Initiate("CreateRootCA", new KeyCeremonyParameters { SubjectCN = "b1", Label = "fresh", Scope = KeyCeremonyParameters.InstanceScope }));
        Assert.Equal(404, await Initiate("CreateIntermediateCA", new KeyCeremonyParameters
        {
            SubjectCN = "Fresh Sub", Label = "fresh-sub", SpaceId = w.W.SpaceA, ParentCaId = w.W.CaA1, CertProfileId = foreignProfile.Id,
        }));
        Assert.Empty(w.Db.KeyCeremonies);

        Assert.Equal(200, await Initiate("CreateRootCA", new KeyCeremonyParameters { SubjectCN = "Fresh Root", Label = "fresh-root", Scope = KeyCeremonyParameters.InstanceScope }));
        Assert.Single(w.Db.KeyCeremonies);
    }

    /// <summary>
    /// A control character in the description or any CA-creation text field is refused at
    /// initiation with 400, and nothing is opened.
    /// </summary>
    [Theory]
    [InlineData("Description", 0x00)]
    [InlineData("SubjectCN", 0x00)]
    [InlineData("SubjectO", 0x0A)]
    [InlineData("SubjectOU", 0x1F)]
    [InlineData("Label", 0x7F)]
    [InlineData("PublicBaseUrl", 0x09)]
    [InlineData("NameConstraintsPermitted", 0x00)]
    public async Task A_control_character_in_ceremony_text_is_refused_at_initiation(string field, int code)
    {
        var w = new World();
        var bad = "fresh" + (char)code;
        var parameters = new KeyCeremonyParameters { SubjectCN = "Fresh Root", Label = "fresh-root", Scope = KeyCeremonyParameters.InstanceScope };
        if (field == "NameConstraintsPermitted")
            parameters.NameConstraintsPermitted = ["ok.example", bad];
        else if (field != "Description")
            typeof(KeyCeremonyParameters).GetProperty(field)!.SetValue(parameters, bad);
        Assert.Equal(field == "Description" ? null : $"{field} must not contain control characters.", parameters.ControlCharacterError());
        var body = InitiateBody("CreateRootCA", parameters);
        if (field == "Description")
            body.GetType().GetProperty("Description")!.SetValue(body, bad);

        var result = await w.Send(w.W.SystemAdmin, null, "Initiate", body, w.StepUp(w.W.SystemAdmin, StepUpOps.InitiateCeremony));

        Assert.Equal(400, Status(result));
        Assert.Empty(w.Db.KeyCeremonies);
    }

    /// <summary>
    /// A label or name another CA took after initiation is refused at execution as 409 and an
    /// invalid label as 400, with the ceremony still approved, never a 500.
    /// </summary>
    [Theory]
    [InlineData("a1", 409)]
    [InlineData("system-late", 400)]
    public async Task An_approved_ca_ceremony_whose_label_is_refused_at_execute_keeps_its_status(string label, int expected)
    {
        var w = new World();
        var parameters = new KeyCeremonyParameters { SubjectCN = "Late Root", Label = label, Scope = KeyCeremonyParameters.InstanceScope };
        var ceremony = new KeyCeremonyEntity
        {
            Id = Guid.NewGuid(), OperationType = "CreateRootCA", Description = "late", TargetEntityId = string.Empty,
            InitiatedByUserId = w.W.SystemAdmin, InitiatedByUsername = "sysadmin", RequiredApprovals = 1, CurrentApprovals = 1, Status = "Approved",
            CreatedAt = DateTime.UtcNow, ExpiresAt = DateTime.UtcNow.AddDays(1),
            ParametersJson = System.Text.Json.JsonSerializer.Serialize(parameters), ApprovalsJson = "[]",
        };
        w.Db.KeyCeremonies.Add(ceremony);
        w.Db.SaveChanges();

        var result = await w.Send(w.W.SystemAdmin, null, "Execute", ceremony.Id, w.StepUp(w.W.SystemAdmin, StepUpOps.ExecuteCeremony, ceremony.Id));

        Assert.Equal(expected, Status(result));
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == ceremony.Id).Status);
    }

    [Fact]
    public async Task A_last_dominator_refusal_is_audited_as_a_refusal_and_leaves_the_ceremony_approved()
    {
        var w = new World();
        w.Decorate = inner => RefusingProxy.Wrap(inner);
        var initiator = w.W.User("a1-initiator", w.W.A1Admin);
        var id = w.GrantOnA1(w.W.Plain, initiator);
        w.Approve(id, w.W.A1AdminUser);

        Assert.Equal(409, Status(await w.Send(initiator, null, "Execute", id, w.StepUp(initiator, StepUpOps.ExecuteCeremony, id))));
        Assert.Equal("Approved", w.Db.KeyCeremonies.Single(c => c.Id == id).Status);
        Assert.Contains(w.Audit.Entries, e => e.Action == AuditActionType.ControlledUserChangeRefused && e.TargetId == id.ToString());
        Assert.DoesNotContain(w.Audit.Entries, e => e.Action == AuditActionType.KeyCeremonyRejected);
    }

    /// <summary>Forwards to the real service but refuses every apply as a last-dominator refusal would.</summary>
    public class RefusingProxy : DispatchProxy
    {
        private IControlledUserCeremonyService _inner = null!;

        public static IControlledUserCeremonyService Wrap(IControlledUserCeremonyService inner)
        {
            var proxy = Create<IControlledUserCeremonyService, RefusingProxy>();
            ((RefusingProxy)(object)proxy)._inner = inner;
            return proxy;
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(IControlledUserCeremonyService.ApplyApprovedAsync))
                return Task.FromException<ControlledUserChangeResult>(new ControlledUserChangeRefusedException(
                    "Refusing this change: it would remove the last controlled user of this scope.", ceremonyExpired: false));
            try
            {
                return targetMethod.Invoke(_inner, args);
            }
            catch (TargetInvocationException ex) when (ex.InnerException != null)
            {
                throw ex.InnerException;
            }
        }
    }

    // ---- 2026-12-18: an operator approves no privileged-account change; a CA's operator approves that CA's ceremonies ----

    private static KeyCeremonyEntity PendingCeremony(World w, string operationType, Guid? spaceId, string parametersJson, Guid initiator,
        string targetEntityId = "", CeremonyType type = CeremonyType.CaCreation, int required = 2)
    {
        var ceremony = new KeyCeremonyEntity
        {
            Id = Guid.NewGuid(), OperationType = operationType, CeremonyType = type, Description = operationType,
            TargetEntityId = targetEntityId, InitiatedByUserId = initiator, InitiatedByUsername = "initiator", RequiredApprovals = required,
            Status = "Pending", CreatedAt = DateTime.UtcNow, ExpiresAt = DateTime.UtcNow.AddDays(1), SpaceId = spaceId,
            ParametersJson = parametersJson, ApprovalsJson = "[]",
        };
        w.Db.KeyCeremonies.Add(ceremony);
        w.Db.SaveChanges();
        return ceremony;
    }

    private static string ChangeParams(Guid target, string changeType, ControlledTier minted) => System.Text.Json.JsonSerializer.Serialize(new ControlledUserChangeParameters
    {
        ChangeType = changeType, TargetUserId = target, TargetUsername = "target", Capability = Capabilities.CaApprove, CertificateAuthorityId = minted.CaId,
        MintedTierLevel = (int)minted.Level, MintedTierCaId = minted.CaId, MintedTierSpaceId = minted.SpaceId,
    });

    /// <summary>
    /// A change to a CA operator (a grant of it, its removal, a reset of an operator's password)
    /// is approved by an administrator or manager of the CA, never by another operator of it,
    /// whether asked of the service or through the approve endpoint, where the operator does not
    /// even reach it.
    /// </summary>
    [Fact]
    public async Task An_operator_approves_no_change_to_another_operator_and_a_manager_or_administrator_does()
    {
        var w = new World();
        var a1Operators = w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true);
        var peer = w.W.User("a1-operator", a1Operators);
        var target = w.W.User("a1-operator-2", a1Operators);
        var manager = w.W.User("a1-manager");
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = manager, Capability = Capabilities.CaManage, CertificateAuthorityId = w.W.CaA1 });
        w.Db.SaveChanges();
        var operatorTier = new ControlledTier(ControlledTierLevel.CaOperator, w.W.CaA1) { SpaceId = w.W.SpaceA };
        var svc = w.W.Controlled;

        foreach (var change in new[] { "GrantCapability", "RevokeCapability", "ResetPassword" })
        {
            var ceremony = PendingCeremony(w, "ControlledUserChange", w.W.SpaceA, ChangeParams(target, change, operatorTier), w.W.SystemAdmin,
                type: CeremonyType.ControlledUserChange, required: 1);
            Assert.False(await svc.CanApproveAsync(peer, ceremony), change);
            Assert.True(await svc.CanApproveAsync(manager, ceremony), change);
            Assert.True(await svc.CanApproveAsync(w.W.A1AdminUser, ceremony), change);
            Assert.Equal(403, Status(await w.Send(peer, null, "Approve", ceremony.Id, w.StepUp(peer, StepUpOps.ApproveCeremony, ceremony.Id))));
            Assert.Equal(403, Status(await w.Send(peer, null, "GetById", ceremony.Id)));
            Assert.Equal("Pending", w.Db.KeyCeremonies.Single(c => c.Id == ceremony.Id).Status);
        }
    }

    /// <summary>Only operators besides the initiator could approve a change to an operator of A1: it is refused before anything opens.</summary>
    [Fact]
    public async Task A_change_to_an_operator_with_only_operators_to_approve_it_is_refused_up_front()
    {
        var w = new World();
        var a1Operators = w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true);
        w.W.User("a1-operator", a1Operators);
        w.W.User("a1-operator-2", a1Operators);
        foreach (var account in new[] { w.W.Super, w.W.SystemAdmin })
            w.Db.Users.Single(u => u.Id == account).IsActive = false;
        w.Db.SaveChanges();
        var svc = new ControlledUserCeremonyService(w.Db, w.Ceremonies, null!, NullLogger<ControlledUserCeremonyService>.Instance);
        var operatorTier = new ControlledTier(ControlledTierLevel.CaOperator, w.W.CaA1) { SpaceId = w.W.SpaceA };

        // The A1 administrator starts it; only operators are left to approve, and they do not count.
        await Assert.ThrowsAsync<ModularCA.Shared.Errors.CeremonyQuorumUnreachableException>(() => svc.InitiateCapabilityGrantAsync(
            w.W.Plain, "plain", Capabilities.CaApprove, null, w.W.CaA1, null, null, operatorTier, w.W.A1AdminUser, "a1admin"));
        Assert.Empty(w.Db.KeyCeremonies);

        // A manager of A1 can approve it, so it opens.
        var manager = w.W.User("a1-manager");
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = manager, Capability = Capabilities.CaManage, CertificateAuthorityId = w.W.CaA1 });
        w.Db.SaveChanges();
        await svc.InitiateCapabilityGrantAsync(w.W.Plain, "plain", Capabilities.CaApprove, null, w.W.CaA1, null, null, operatorTier, w.W.A1AdminUser, "a1admin");
        Assert.Single(w.Db.KeyCeremonies);
    }

    /// <summary>The CA ceremonies of space A in one place, with CA A1 as X and CA A2 as Y, and an instance CA.</summary>
    private sealed record CaCeremonies(KeyCeremonyEntity RekeyX, KeyCeremonyEntity RekeyY, KeyCeremonyEntity UnderX, KeyCeremonyEntity UnderY,
        KeyCeremonyEntity RevokeX, KeyCeremonyEntity CrossXY, KeyCeremonyEntity Root, KeyCeremonyEntity Policy, KeyCeremonyEntity Account,
        KeyCeremonyEntity RekeyInstance, Guid InstanceCa, KeyCeremonyEntity UnderXForB, KeyCeremonyEntity UnderXForInstance);

    private static CaCeremonies SeedCaCeremonies(World w, Guid initiator)
    {
        var a = w.W.SpaceA;
        var certX = Guid.NewGuid();
        w.Db.CertificateAuthorities.Single(c => c.Id == w.W.CaA1).CertificateId = certX;
        var instanceCa = Guid.NewGuid();
        w.Db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = instanceCa, Name = "instance root", Label = "instance-root" });
        w.Db.SaveChanges();
        string Ca(Guid ca, Guid? space) => $"{{\"CaId\":\"{ca}\",\"SpaceId\":{(space is Guid s ? $"\"{s}\"" : "null")}}}";
        string Under(Guid parent, Guid? space = null) => space is Guid s
            ? $"{{\"SpaceId\":\"{s}\",\"ParentCaId\":\"{parent}\",\"SubjectCN\":\"Sub\",\"Label\":\"sub\"}}"
            : $"{{\"ParentCaId\":\"{parent}\",\"SubjectCN\":\"Sub\",\"Label\":\"sub\"}}";
        return new CaCeremonies(
            PendingCeremony(w, RekeyCaCeremonyParameters.OperationType, a, Ca(w.W.CaA1, a), initiator, w.W.CaA1.ToString()),
            PendingCeremony(w, RekeyCaCeremonyParameters.OperationType, a, Ca(w.W.CaA2, a), initiator, w.W.CaA2.ToString()),
            PendingCeremony(w, "CreateIntermediateCA", a, Under(w.W.CaA1, a), initiator),
            PendingCeremony(w, "CreateIntermediateCA", a, Under(w.W.CaA2, a), initiator),
            PendingCeremony(w, "RevokeCa", a, $"{{\"CertificateId\":\"{certX}\",\"SerialNumber\":\"01\",\"Reason\":\"KeyCompromise\",\"SpaceId\":\"{a}\"}}", initiator, w.W.CaA1.ToString()),
            // As a cross-certification is stored today: an instance ceremony naming both roots.
            PendingCeremony(w, CrossCertifyCeremonyParameters.OperationType, null,
                $"{{\"SubjectCaId\":\"{w.W.CaA1}\",\"SubjectSpaceId\":\"{a}\",\"IssuerCaId\":\"{w.W.CaA2}\"}}", initiator, w.W.CaA1.ToString()),
            PendingCeremony(w, "CreateRootCA", a, $"{{\"SpaceId\":\"{a}\"}}", initiator),
            PendingCeremony(w, nameof(CeremonyType.SpacePolicyChange), a, $"{{\"SpaceId\":\"{a}\"}}", initiator, type: CeremonyType.SpacePolicyChange),
            PendingCeremony(w, "ControlledUserChange", a, ChangeParams(w.W.Plain, "GrantCapability",
                new ControlledTier(ControlledTierLevel.CaOperator, w.W.CaA1) { SpaceId = a }), initiator, type: CeremonyType.ControlledUserChange, required: 1),
            PendingCeremony(w, RekeyCaCeremonyParameters.OperationType, null, Ca(instanceCa, null), initiator, instanceCa.ToString()),
            instanceCa,
            // A subordinate for space B, and one for the instance, under X of space A.
            PendingCeremony(w, "CreateIntermediateCA", w.W.SpaceB, Under(w.W.CaA1, w.W.SpaceB), initiator),
            PendingCeremony(w, "CreateIntermediateCA", null, Under(w.W.CaA1), initiator));
    }

    /// <summary>
    /// An operator of CA X alone (ca.approve on X, not across its space) sees and approves the
    /// ceremonies acting on X: a re-key of X, a subordinate CA under X, the revocation of X's
    /// certificate. Not those on Y in the same space, a cross-certification that also names Y, a
    /// new root, a space policy change, a privileged-account change, or one on an instance CA it
    /// also operates. The list, its counts and its viewer say only that much. Its own ceremony on X
    /// it never approves.
    /// </summary>
    [Fact]
    public async Task An_operator_of_one_ca_sees_and_approves_the_ceremonies_on_that_ca_and_no_others()
    {
        var w = new World();
        var xOperator = w.W.User("a1-operator", w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true));
        var c = SeedCaCeremonies(w, w.W.SystemAdmin);
        var instanceOperators = w.W.Group("org_instance_operator", null, c.InstanceCa, "Operator", autoGenerated: true);
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = instanceOperators.Id, UserId = xOperator });
        w.Db.SaveChanges();

        var onX = new[] { c.RekeyX, c.UnderX, c.RevokeX };
        var notOnX = new[] { c.RekeyY, c.UnderY, c.CrossXY, c.Root, c.Policy, c.Account, c.RekeyInstance, c.UnderXForB, c.UnderXForInstance };
        foreach (var ceremony in onX)
            Assert.True(Status(await w.Send(xOperator, null, "GetById", ceremony.Id)) == 200, ceremony.OperationType);
        foreach (var ceremony in notOnX)
        {
            Assert.True(Status(await w.Send(xOperator, null, "GetById", ceremony.Id)) == 403, $"{ceremony.OperationType} {ceremony.ParametersJson}");
            Assert.Equal(403, Status(await w.Send(xOperator, null, "Approve", ceremony.Id, w.StepUp(xOperator, StepUpOps.ApproveCeremony, ceremony.Id))));
        }
        foreach (var ceremony in onX)
            Assert.True(Status(await w.Send(xOperator, null, "Approve", ceremony.Id, w.StepUp(xOperator, StepUpOps.ApproveCeremony, ceremony.Id))) == 200, ceremony.OperationType);
        Assert.All(onX, x => Assert.Equal(1, w.Db.KeyCeremonies.Single(k => k.Id == x.Id).CurrentApprovals));
        Assert.All(notOnX, x => Assert.Equal(0, w.Db.KeyCeremonies.Single(k => k.Id == x.Id).CurrentApprovals));

        var list = await w.Send(xOperator, null, "List", (string?)null, (string?)null, (string?)null, 1, 100);
        Assert.Equal(onX.Select(x => x.Id).Order(), Ids(list).Order());
        var page = ((ObjectResult)list).Value!;
        var counts = page.GetType().GetProperty("counts")!.GetValue(page)!;
        Assert.Equal(3, (int)counts.GetType().GetProperty("all")!.GetValue(counts)!);
        var viewer = System.Text.Json.JsonSerializer.Serialize(page.GetType().GetProperty("viewer")!.GetValue(page));
        Assert.Equal("""{"families":["CaCreation"],"approves":["CaCreation"],"cas":["a1"],"reach":null}""", viewer);

        // Its own ceremony on X it may see but never approve.
        var own = PendingCeremony(w, RekeyCaCeremonyParameters.OperationType, w.W.SpaceA, $"{{\"CaId\":\"{w.W.CaA1}\",\"SpaceId\":\"{w.W.SpaceA}\"}}", xOperator, w.W.CaA1.ToString());
        Assert.Equal(200, Status(await w.Send(xOperator, null, "GetById", own.Id)));
        Assert.Equal(400, Status(await w.Send(xOperator, null, "Approve", own.Id, w.StepUp(xOperator, StepUpOps.ApproveCeremony, own.Id))));
        Assert.Equal(0, w.Db.KeyCeremonies.Single(k => k.Id == own.Id).CurrentApprovals);
    }

    /// <summary>
    /// An operator of CA X reads whether key ceremonies are on for X's space, and nothing about
    /// another space or the instance.
    /// </summary>
    [Fact]
    public async Task An_operator_of_one_ca_reads_the_requirement_of_that_ca_s_space_only()
    {
        var w = new World();
        var xOperator = w.W.User("a1-operator", w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true));

        Assert.Equal(200, Status(await w.Send(xOperator, null, "Requirement", (Guid?)w.W.SpaceA)));
        Assert.Equal(403, Status(await w.Send(xOperator, null, "Requirement", (Guid?)w.W.SpaceB)));
        Assert.Equal(403, Status(await w.Send(xOperator, null, "Requirement", (Guid?)null)));

        // ca.approve on an SSH CA of the space approves no key ceremony, so it reads nothing.
        var sshCa = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "ssh", Label = "ssh", SpaceId = w.W.SpaceA, IsSshCa = true };
        w.Db.CertificateAuthorities.Add(sshCa);
        w.Db.SaveChanges();
        var sshOperator = w.W.User("ssh-operator", w.W.Group("org_ssh_operator", w.W.SpaceA, sshCa.Id, "Operator", autoGenerated: true));
        Assert.Equal(403, Status(await w.Send(sshOperator, null, "Requirement", (Guid?)w.W.SpaceA)));
    }

    /// <summary>
    /// The quorum guard counts an operator of X as a possible approver of a ceremony on X and not
    /// of one on Y; a space-wide operator counts for both, as before; a CA-scoped operator counts
    /// for no new root.
    /// </summary>
    [Fact]
    public async Task The_quorum_guard_counts_a_ca_s_operators_for_that_ca_s_ceremonies_only()
    {
        var w = new World();
        var xOperator = w.W.User("a1-operator", w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true));
        var spaceOperator = w.W.User("space-a-operator", w.W.Group("space-a-operators", w.W.SpaceA, null, "Operator"));
        var c = SeedCaCeremonies(w, w.W.SystemAdmin);
        var guard = new CeremonyQuorumGuard(w.Db);

        async Task<IReadOnlySet<Guid>> Eligible(KeyCeremonyEntity k) => await guard.EligibleApproversAsync(k.OperationType, k.SpaceId, k.ParametersJson, w.W.SystemAdmin, k.TargetEntityId);
        Assert.Contains(xOperator, await Eligible(c.RekeyX));
        Assert.Contains(xOperator, await Eligible(c.UnderX));
        Assert.Contains(xOperator, await Eligible(c.RevokeX));
        Assert.DoesNotContain(xOperator, await Eligible(c.RekeyY));
        Assert.DoesNotContain(xOperator, await Eligible(c.UnderY));
        Assert.DoesNotContain(xOperator, await Eligible(c.CrossXY));
        Assert.DoesNotContain(xOperator, await Eligible(c.Root));
        Assert.DoesNotContain(xOperator, await Eligible(c.RekeyInstance));
        Assert.DoesNotContain(xOperator, await Eligible(c.UnderXForB));
        Assert.DoesNotContain(xOperator, await Eligible(c.UnderXForInstance));
        foreach (var k in new[] { c.RekeyX, c.RekeyY, c.UnderY, c.Root })
            Assert.Contains(spaceOperator, await Eligible(k));
        // Space A's operators reach neither another space's subordinate nor a cross-certification.
        foreach (var k in new[] { c.UnderXForB, c.UnderXForInstance, c.CrossXY })
            Assert.DoesNotContain(spaceOperator, await Eligible(k));
        Assert.Equal(2, (await guard.AssessPendingAsync(c.RekeyX)).RequiredApprovals);
        Assert.True((await guard.AssessPendingAsync(c.RekeyX)).EligibleApprovers > (await guard.AssessPendingAsync(c.RekeyY)).EligibleApprovers);
    }

    /// <summary>A space-wide operator keeps everything: every CA ceremony of its space, no privileged-account change.</summary>
    [Fact]
    public async Task A_space_wide_operator_is_unchanged()
    {
        var w = new World();
        var spaceOperator = w.W.User("space-a-operator", w.W.Group("space-a-operators", w.W.SpaceA, null, "Operator"));
        var c = SeedCaCeremonies(w, w.W.SystemAdmin);
        foreach (var ceremony in new[] { c.RekeyX, c.RekeyY, c.UnderX, c.UnderY, c.RevokeX, c.Root })
            Assert.True(Status(await w.Send(spaceOperator, null, "Approve", ceremony.Id, w.StepUp(spaceOperator, StepUpOps.ApproveCeremony, ceremony.Id))) == 200, ceremony.OperationType);
        // A cross-certification is an instance ceremony: system approvers only, as before.
        foreach (var ceremony in new[] { c.CrossXY, c.UnderXForB, c.UnderXForInstance })
            Assert.True(Status(await w.Send(spaceOperator, null, "Approve", ceremony.Id, w.StepUp(spaceOperator, StepUpOps.ApproveCeremony, ceremony.Id))) == 403, ceremony.Id.ToString());
        Assert.Equal(200, Status(await w.Send(spaceOperator, null, "GetById", c.Policy.Id)));
        Assert.Equal(403, Status(await w.Send(spaceOperator, null, "Approve", c.Policy.Id, w.StepUp(spaceOperator, StepUpOps.ApproveCeremony, c.Policy.Id))));
        Assert.Equal(403, Status(await w.Send(spaceOperator, null, "GetById", c.Account.Id)));
    }

    /// <summary>
    /// The guard and the approve endpoint resolve a ceremony's subject CA alike, from the same
    /// stored target: a re-key of X whose target names another CA counts X's CA-scoped operator
    /// nowhere, and X's operator cannot approve it; a subordinate under X ignores whatever target
    /// it was given, so X's operator counts and approves alike.
    /// </summary>
    [Fact]
    public async Task The_guard_and_the_approve_endpoint_agree_on_a_mismatched_target()
    {
        var w = new World();
        var xOperator = w.W.User("a1-operator", w.W.Group("org_a1_operator", w.W.SpaceA, w.W.CaA1, "Operator", autoGenerated: true));
        var guard = new CeremonyQuorumGuard(w.Db);
        var a = w.W.SpaceA;
        var stray = Guid.NewGuid().ToString();
        var rekey = PendingCeremony(w, RekeyCaCeremonyParameters.OperationType, a, $"{{\"CaId\":\"{w.W.CaA1}\",\"SpaceId\":\"{a}\"}}", w.W.SystemAdmin, stray);
        var under = PendingCeremony(w, "CreateIntermediateCA", a, $"{{\"SpaceId\":\"{a}\",\"ParentCaId\":\"{w.W.CaA1}\"}}", w.W.SystemAdmin, stray);

        Assert.DoesNotContain(xOperator, await guard.EligibleApproversAsync(rekey.OperationType, a, rekey.ParametersJson, w.W.SystemAdmin, stray));
        Assert.Equal(403, Status(await w.Send(xOperator, null, "Approve", rekey.Id, w.StepUp(xOperator, StepUpOps.ApproveCeremony, rekey.Id))));
        Assert.Contains(xOperator, await guard.EligibleApproversAsync(under.OperationType, a, under.ParametersJson, w.W.SystemAdmin, stray));
        Assert.Equal(200, Status(await w.Send(xOperator, null, "Approve", under.Id, w.StepUp(xOperator, StepUpOps.ApproveCeremony, under.Id))));

        // At opening, the guard counts with the target the ceremony is stored with: with only X's
        // operator left to approve, a stray target leaves nobody, and the right one leaves them.
        var service = new KeyCeremonyService(w.Db, w.Audit);
        foreach (var account in new[] { w.W.Super, w.W.Operator })
            w.Db.Users.Single(u => u.Id == account).IsActive = false;
        w.Db.SaveChanges();
        await Assert.ThrowsAsync<ModularCA.Shared.Errors.CeremonyQuorumUnreachableException>(() =>
            service.InitiateAsync(RekeyCaCeremonyParameters.OperationType, "rekey", stray, w.W.SystemAdmin, "sysadmin", rekey.ParametersJson, quorumOverride: 1));
        var opened = await service.InitiateAsync(RekeyCaCeremonyParameters.OperationType, "rekey", w.W.CaA1.ToString(), w.W.SystemAdmin, "sysadmin", rekey.ParametersJson, quorumOverride: 1);
        Assert.Equal(200, Status(await w.Send(xOperator, null, "Approve", opened.Id, w.StepUp(xOperator, StepUpOps.ApproveCeremony, opened.Id))));
    }

    /// <summary>
    /// A holder of ca.approve on X through a grant on the account itself, not a group, finds in the
    /// list every ceremony of X's space acting on X, and nothing else.
    /// </summary>
    [Fact]
    public async Task A_ca_scoped_grant_on_the_account_lists_every_ceremony_it_may_approve()
    {
        var w = new World();
        var holder = w.W.User("x-approver");
        w.Db.UserCapabilityGrants.Add(new UserCapabilityGrantEntity { UserId = holder, Capability = Capabilities.CaApprove, CertificateAuthorityId = w.W.CaA1 });
        w.Db.SaveChanges();
        var c = SeedCaCeremonies(w, w.W.SystemAdmin);

        var list = await w.Send(holder, null, "List", (string?)null, (string?)null, (string?)null, 1, 100);
        Assert.Equal(new[] { c.RekeyX.Id, c.UnderX.Id, c.RevokeX.Id }.Order(), Ids(list).Order());
    }
}
