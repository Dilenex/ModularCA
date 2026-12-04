using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services.BulkReissue;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Shared.Modes;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.PostQuantum;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The bulk reissue endpoints through the real controller, over the real service and the real
/// capability resolver: who may plan, who may run, what a run needs beyond the right, and that a
/// plan is reached only under the CA it belongs to.
/// </summary>
public sealed class BulkReissueEndpointTests
{
    private const string Controller = "ModularCA.API.Controllers.v1.Admin.AdminBulkReissueController";

    private sealed class CurrentUserStub(Guid id, string name) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = name };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>The bulk reissue lane with a second CA of the same space and accounts that administer one, the other, or both.</summary>
    private sealed class Bench
    {
        public BulkReissueTests.Lane Lane { get; private init; } = null!;
        public CertificateAuthorityEntity Target { get; private init; } = null!;
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public CaGroupAuthorizationService Auth { get; private init; } = null!;
        public Guid SourceAdmin { get; private set; }
        public Guid BothAdmin { get; private set; }
        public Guid ManageOnly { get; private set; }
        public Guid Nobody { get; private set; }

        public static async Task<Bench> CreateAsync()
        {
            var lane = await BulkReissueTests.Lane.CreateAsync();
            var bench = new Bench
            {
                Lane = lane,
                Target = await lane.CreateHierarchyAsync("Target", Pq.MlDsa65),
                Auth = new CaGroupAuthorizationService(lane.W.Db, NullLogger<CaGroupAuthorizationService>.Instance),
            };
            bench.SourceAdmin = bench.User("source-admin", (lane.Source, Capabilities.AdministratorTemplate));
            bench.BothAdmin = bench.User("both-admin", (lane.Source, Capabilities.AdministratorTemplate), (bench.Target, Capabilities.AdministratorTemplate));
            bench.ManageOnly = bench.User("manage-only", (lane.Source, [Capabilities.CaManage]), (bench.Target, [Capabilities.CaManage]));
            bench.Nobody = bench.User("nobody");
            return bench;
        }

        /// <summary>An account in one group for each CA named, each group holding the capabilities given on that CA.</summary>
        private Guid User(string name, params (CertificateAuthorityEntity Ca, string[] Capabilities)[] memberships)
        {
            var db = Lane.W.Db;
            var user = new UserEntity { Id = Guid.NewGuid(), Username = name, Email = $"{name}@example.test" };
            db.Users.Add(user);
            foreach (var (ca, capabilities) in memberships)
            {
                var group = new CaGroupEntity { Id = Guid.NewGuid(), Name = $"{name}-{ca.Id:N}", DisplayName = name, CertificateAuthorityId = ca.Id, SpaceId = ca.SpaceId };
                db.CaGroups.Add(group);
                foreach (var capability in capabilities)
                    db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = capability });
                db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = group.Id, UserId = user.Id });
            }
            db.SaveChanges();
            return user.Id;
        }

        public string NameOf(Guid actor) => Lane.W.Db.Users.Single(u => u.Id == actor).Username;

        public HttpContext Http(Guid actor)
        {
            var http = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
                RequestServices = new ServiceCollection()
                    .AddSingleton<ICaGroupAuthorizationService>(Auth)
                    .AddSingleton(Lane.W.Db)
                    .BuildServiceProvider(),
            };
            http.Response.Body = new MemoryStream();
            return http;
        }

        public object ControllerFor(Guid actor, string? mfaToken = null)
        {
            var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Controller),
                Lane.Service, new BulkReissueSignal(), Lane.W.Db, new CurrentUserStub(actor, NameOf(actor)), Auth, Cache)!;
            controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = Http(actor) });
            return controller;
        }

        public string StepUp(Guid actor, Guid planId)
        {
            var token = Guid.NewGuid().ToString("N");
            Cache.SetString($"mfa-stepup:{actor}:{StepUpOps.BulkReissue}:{planId}", token);
            return token;
        }

        public async Task<IActionResult> Call(Guid actor, string method, params object?[] args)
        {
            Lane.W.Db.ChangeTracker.Clear();
            var controller = ControllerFor(actor);
            return await (Task<IActionResult>)controller.GetType().GetMethod(method, BindingFlags.Instance | BindingFlags.Public)!.Invoke(controller, args)!;
        }

        /// <summary>Runs the capability filter the action declares, as the pipeline does before the action, and says whether it let the call through.</summary>
        public async Task<bool> PassesFilterAsync(Guid actor, string method, Guid caId)
        {
            var action = ApiAssembly.TypeNamed(Controller).GetMethod(method)!;
            var filter = (IAsyncActionFilter)Assert.Single(action.GetCustomAttributes(), a => a.GetType().Name == "RequireCaCapabilityAttribute");
            var context = new ActionExecutingContext(
                new ActionContext(Http(actor), new RouteData(), new ActionDescriptor()), [], new Dictionary<string, object?> { ["caId"] = caId }, new object());
            var passed = false;
            await filter.OnActionExecutionAsync(context, () =>
            {
                passed = true;
                return Task.FromResult(new ActionExecutedContext(context, [], new object()));
            });
            if (!passed)
                Assert.Equal(403, Assert.IsType<ObjectResult>(context.Result).StatusCode);
            return passed;
        }

        public async Task StepAsync(Guid planId)
        {
            while (await Lane.Service.StepAsync(planId) == BulkReissueStep.More) { }
        }
    }

    private static JsonElement Body(IActionResult result) => JsonSerializer.SerializeToElement(Assert.IsAssignableFrom<ObjectResult>(result).Value);

    private static int? Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    [Fact]
    public void Every_route_asks_ca_manage_on_the_ca_in_its_path_and_every_change_declares_its_mode()
    {
        var type = ApiAssembly.TypeNamed(Controller);
        Assert.Equal("api/v1/admin/authorities/{caId:guid}/reissue-plans", type.GetCustomAttribute<RouteAttribute>()!.Template);
        Assert.Equal("Control", type.GetCustomAttributes().Single(a => a.GetType().Name == "NodeRoleAttribute").GetType().GetProperty("Role")!.GetValue(
            type.GetCustomAttributes().Single(a => a.GetType().Name == "NodeRoleAttribute"))!.ToString());

        var actions = type.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)
            .Where(m => m.GetCustomAttributes().OfType<HttpMethodAttribute>().Any())
            .ToDictionary(m => m.Name);
        Assert.Equal(["Cancel", "Certificates", "CreatePlan", "Get", "List", "Report", "Run"], actions.Keys.Order(StringComparer.Ordinal));

        foreach (var action in actions.Values)
        {
            var filter = Assert.Single(action.GetCustomAttributes(), a => a.GetType().Name == "RequireCaCapabilityAttribute");
            string Field(string name) => filter.GetType().GetField(name, BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(filter)!.ToString()!;
            Assert.Equal((Capabilities.CaManage, nameof(CaTarget.Ca), "caId"), (Field("_capability"), Field("_target"), Field("_argumentPath")));
            // A plain [Authorize] on the class and no CA-scoped policy on the action: the filter decides.
            Assert.DoesNotContain(action.GetCustomAttributes(), a => a is Microsoft.AspNetCore.Authorization.IAuthorizeData);
        }

        ModeOperation? Mode(string action) => actions[action].GetCustomAttribute<ModeGateAttribute>()?.Operation;
        Assert.Equal((ModeOperation.Issue, ModeOperation.Issue, ModeOperation.Restriction), (Mode("CreatePlan"), Mode("Run"), Mode("Cancel")));
        Assert.All(new[] { "List", "Get", "Certificates", "Report" }, read => Assert.Null(Mode(read)));
        Assert.Contains(StepUpOps.BulkReissue, StepUpOps.All);
    }

    [Fact]
    public async Task Only_an_administrator_of_the_ca_in_the_path_gets_past_the_filter()
    {
        var bench = await Bench.CreateAsync();
        foreach (var action in new[] { "List", "CreatePlan", "Get", "Certificates", "Report", "Run", "Cancel" })
        {
            Assert.True(await bench.PassesFilterAsync(bench.SourceAdmin, action, bench.Lane.Source.Id), action);
            Assert.False(await bench.PassesFilterAsync(bench.SourceAdmin, action, bench.Target.Id), action);
            Assert.False(await bench.PassesFilterAsync(bench.Nobody, action, bench.Lane.Source.Id), action);
            Assert.False(await bench.PassesFilterAsync(bench.BothAdmin, action, Guid.NewGuid()), action);
        }
    }

    [Fact]
    public async Task A_plan_to_a_ca_the_caller_does_not_administer_is_refused_and_nothing_is_stored()
    {
        var bench = await Bench.CreateAsync();
        await bench.Lane.IssueAsync(bench.Lane.Source, "one.example.test");

        var refused = await bench.Call(bench.SourceAdmin, "CreatePlan", bench.Lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = bench.Target.Id });
        Assert.Equal(403, Status(refused));
        Assert.Contains("ca.manage", Body(refused).GetProperty("error").GetString());
        // A target that does not exist is refused the same way: the answer does not say which.
        Assert.Equal(403, Status(await bench.Call(bench.SourceAdmin, "CreatePlan", bench.Lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = Guid.NewGuid() })));
        Assert.Empty(bench.Lane.W.Db.BulkReissueRuns);

        // To the same CA, and for an administrator of both to the other, the plan is accepted.
        var same = await bench.Call(bench.SourceAdmin, "CreatePlan", bench.Lane.Source.Id, new BulkReissuePlanRequest());
        Assert.Equal(202, Status(same));
        Assert.Equal(BulkReissueStates.Planning, Body(same).GetProperty("State").GetString());
        await bench.StepAsync(Body(same).GetProperty("Id").GetGuid());
        var other = await bench.Call(bench.BothAdmin, "CreatePlan", bench.Lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = bench.Target.Id });
        Assert.Equal(202, Status(other));
        Assert.Equal(bench.Target.Id, Body(other).GetProperty("TargetCaId").GetGuid());
    }

    [Fact]
    public async Task A_target_in_another_space_is_refused_even_for_an_administrator_of_both()
    {
        var bench = await Bench.CreateAsync();
        var lane = bench.Lane;
        var elsewhere = await lane.W.Creation.CreateRootAsync("Other Space Root", "Example Lab", null, null, null, "US", "ECDSA", 256, 5, null, lane.W.World.SpaceB);
        var group = new CaGroupEntity { Id = Guid.NewGuid(), Name = "elsewhere-admins", DisplayName = "elsewhere", CertificateAuthorityId = elsewhere.Id, SpaceId = elsewhere.SpaceId };
        lane.W.Db.CaGroups.Add(group);
        foreach (var capability in Capabilities.AdministratorTemplate)
            lane.W.Db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = capability });
        lane.W.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = group.Id, UserId = bench.BothAdmin });
        lane.W.Db.SaveChanges();

        var ex = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => bench.Call(bench.BothAdmin, "CreatePlan", lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = elsewhere.Id }));
        Assert.Equal(ErrorCodes.ReissueTargetOutsideSpace, ex.Code);
        Assert.Empty(lane.W.Db.BulkReissueRuns);
    }

    [Fact]
    public async Task A_run_needs_the_target_ca_the_profiles_and_a_step_up_bound_to_the_plan()
    {
        var bench = await Bench.CreateAsync();
        var lane = bench.Lane;
        await lane.IssueAsync(lane.Source, "one.example.test");
        var created = await bench.Call(bench.BothAdmin, "CreatePlan", lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = bench.Target.Id });
        var planId = Body(created).GetProperty("Id").GetGuid();
        await bench.StepAsync(planId);
        Assert.Equal(1, lane.Run(planId).WouldReissue);

        // An administrator of the source alone cannot run a plan that issues at the target.
        Assert.Equal(403, Status(await bench.Call(bench.SourceAdmin, "Run", lane.Source.Id, planId, bench.StepUp(bench.SourceAdmin, planId))));
        // ca.manage on both without profile.use on what the plan issues under is not enough either.
        var noProfiles = await bench.Call(bench.ManageOnly, "Run", lane.Source.Id, planId, bench.StepUp(bench.ManageOnly, planId));
        Assert.Equal(403, Status(noProfiles));
        Assert.Contains("profile.use", Body(noProfiles).GetProperty("error").GetString());

        // With every right: no token, a token for another plan and a token for another operation are refused.
        var noToken = await bench.Call(bench.BothAdmin, "Run", lane.Source.Id, planId, null);
        Assert.Equal(403, Status(noToken));
        Assert.True(Body(noToken).GetProperty("requiresStepUp").GetBoolean());
        Assert.Equal(403, Status(await bench.Call(bench.BothAdmin, "Run", lane.Source.Id, planId, bench.StepUp(bench.BothAdmin, Guid.NewGuid()))));
        var reissueOne = Guid.NewGuid().ToString("N");
        bench.Cache.SetString($"mfa-stepup:{bench.BothAdmin}:{StepUpOps.ReissueCert}:{planId}", reissueOne);
        Assert.Equal(403, Status(await bench.Call(bench.BothAdmin, "Run", lane.Source.Id, planId, reissueOne)));
        Assert.Equal(BulkReissueStates.Planned, lane.Run(planId).State);

        var started = await bench.Call(bench.BothAdmin, "Run", lane.Source.Id, planId, bench.StepUp(bench.BothAdmin, planId));
        Assert.Equal(202, Status(started));
        Assert.Equal((BulkReissueStates.Running, "both-admin"), (lane.Run(planId).State, lane.Run(planId).StartedBy));

        await bench.StepAsync(planId);
        var done = Body(await bench.Call(bench.BothAdmin, "Get", lane.Source.Id, planId));
        Assert.Equal((BulkReissueStates.Completed, 1, 0), (done.GetProperty("State").GetString(), done.GetProperty("Reissued").GetInt32(), done.GetProperty("Remaining").GetInt32()));
        Assert.Equal(1, done.GetProperty("RunTotals").GetProperty("ByOutcome").GetProperty(BulkReissueRunOutcomes.Reissued).GetInt32());
    }

    [Fact]
    public async Task A_plan_made_without_profile_use_refuses_those_certificates_for_that_reason()
    {
        var bench = await Bench.CreateAsync();
        var lane = bench.Lane;
        var leaf = await lane.IssueAsync(lane.Source, "one.example.test");

        var created = await bench.Call(bench.ManageOnly, "CreatePlan", lane.Source.Id, new BulkReissuePlanRequest());
        var planId = Body(created).GetProperty("Id").GetGuid();
        await bench.StepAsync(planId);

        Assert.Equal((BulkReissuePlanOutcomes.Refused, BulkReissueReasons.ProfileUseDenied), (lane.Rows(planId)[leaf.CertificateId].Plan, lane.Rows(planId)[leaf.CertificateId].PlanReason));
        Assert.Equal(0, lane.Run(planId).WouldReissue);
    }

    [Fact]
    public async Task A_plan_is_reached_only_under_the_ca_it_belongs_to()
    {
        var bench = await Bench.CreateAsync();
        var lane = bench.Lane;
        await lane.IssueAsync(lane.Source, "one.example.test");
        var planId = Body(await bench.Call(bench.BothAdmin, "CreatePlan", lane.Source.Id, new BulkReissuePlanRequest())).GetProperty("Id").GetGuid();
        await bench.StepAsync(planId);

        // The caller administers the other CA too, so the filter would pass: the plan is simply not that CA's.
        Assert.Equal(404, Status(await bench.Call(bench.BothAdmin, "Get", bench.Target.Id, planId)));
        Assert.Equal(404, Status(await bench.Call(bench.BothAdmin, "Certificates", bench.Target.Id, planId, null, 100, null, null, null, null)));
        Assert.Equal(404, Status(await bench.Call(bench.BothAdmin, "Report", bench.Target.Id, planId)));
        Assert.Equal(404, Status(await bench.Call(bench.BothAdmin, "Run", bench.Target.Id, planId, bench.StepUp(bench.BothAdmin, planId))));
        Assert.Equal(404, Status(await bench.Call(bench.BothAdmin, "Cancel", bench.Target.Id, planId)));
        Assert.Equal(BulkReissueStates.Planned, lane.Run(planId).State);

        // Under its own CA: the list, the page of certificates and the cancel.
        var list = Body(await bench.Call(bench.BothAdmin, "List", lane.Source.Id, 50)).GetProperty("items");
        Assert.Equal(planId, Assert.Single(list.EnumerateArray()).GetProperty("Id").GetGuid());
        Assert.Empty(Body(await bench.Call(bench.BothAdmin, "List", bench.Target.Id, 50)).GetProperty("items").EnumerateArray());
        var page = Body(await bench.Call(bench.BothAdmin, "Certificates", lane.Source.Id, planId, null, 1, null, null, null, null));
        Assert.Single(page.GetProperty("items").EnumerateArray());
        Assert.NotEqual(JsonValueKind.Null, page.GetProperty("next").ValueKind);
        var canceled = await bench.Call(bench.BothAdmin, "Cancel", lane.Source.Id, planId);
        Assert.Equal(BulkReissueStates.Canceled, Body(canceled).GetProperty("State").GetString());
        var again = await Assert.ThrowsAsync<ResourceConflictException>(() => bench.Call(bench.BothAdmin, "Cancel", lane.Source.Id, planId));
        Assert.Equal(ErrorCodes.BulkReissuePlanState, again.Code);
    }
}
