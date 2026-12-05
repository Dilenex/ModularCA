using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.PqcOnly;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The PQC Only switch, <c>AdminPqcOnlyController</c> (design sections 2 and 4): turning on asks
/// for the preview's acknowledgment (409 <c>MCA-CFG-029</c>, the step-up token unspent) and a
/// step-up bound to the scope; turning off is direct for a system-super and a policy-change
/// ceremony (202) for any other system administrator, applied at execution with a drift guard; and
/// a space cannot leave the mode while the instance is in it (409 <c>MCA-CFG-028</c>).
/// </summary>
public sealed class PqcOnlySwitchEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"admin-{id:N}"[..14] };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>A controlled-user service that answers <see cref="IControlledUserCeremonyService.IsSuperAsync"/> as told; every other answer is the type's default.</summary>
    public class SuperAnswer : DispatchProxy
    {
        public bool Super { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            var type = targetMethod!.ReturnType;
            if (targetMethod.Name == nameof(IControlledUserCeremonyService.IsSuperAsync)) return Task.FromResult(Super);
            if (type == typeof(void)) return null;
            if (type == typeof(Task)) return Task.CompletedTask;
            if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
            {
                var inner = type.GetGenericArguments()[0];
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(inner).Invoke(null, [inner.IsValueType ? Activator.CreateInstance(inner) : null]);
            }
            return type.IsValueType ? Activator.CreateInstance(type) : null;
        }

        public static IControlledUserCeremonyService Create(bool super)
        {
            var proxy = Create<IControlledUserCeremonyService, SuperAnswer>();
            ((SuperAnswer)(object)proxy).Super = super;
            return proxy;
        }
    }

    private sealed class Desk
    {
        public PqcOnlyWorld World { get; private init; } = null!;
        public ModularCA.Database.ModularCADbContext Db => World.W.Db;
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public RecordingAuditService Audit { get; } = new();
        public Guid Admin { get; } = Guid.NewGuid();
        public Guid Approver { get; } = Guid.NewGuid();

        public static async Task<Desk> CreateAsync()
        {
            var desk = new Desk { World = await PqcOnlyWorld.CreateAsync() };
            desk.World.SetMode(PqcScope.Off);
            desk.Db.SecurityPolicies.Single().CeremonyRequiredApprovals = 1;
            desk.Db.Spaces.Single(s => s.Id == desk.World.ThisSpace).CeremonyRequiredApprovals = 1;
            await desk.Db.SaveChangesAsync();
            return desk;
        }

        private static object New(string typeName, Guid actor, params object?[] args)
        {
            var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
            var http = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.ToString())], "test")),
            };
            http.Items["IsSystemAdmin"] = true;
            controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = http });
            return controller;
        }

        public object Switch(Guid actor, bool super)
            => New(Ns + "AdminPqcOnlyController", actor,
                Db, new CurrentUserStub(actor), Audit, Cache,
                ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ICaGroupAuthorizationService>.Create(),
                SuperAnswer.Create(super), Policies(), new PqcOnlyImpactService(Db));

        public object Ceremonies(Guid actor)
            => New(Ns + "AdminKeyCeremonyController", actor,
                new KeyCeremonyService(Db, Audit, quorumGuard: new OpenQuorumGuard()), new CurrentUserStub(actor), Audit, Cache,
                new RecordingAlertService(), null, Db,
                ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ICaGroupAuthorizationService>.Create(), null, null,
                Policies(), SuperAnswer.Create(false));

        private SpacePolicyChangeService Policies()
            => new(Db, new KeyCeremonyService(Db, new RecordingAuditService(), quorumGuard: new OpenQuorumGuard()),
                NullLogger<SpacePolicyChangeService>.Instance, new OpenQuorumGuard());

        /// <summary>A step-up token for <paramref name="op"/>, bound to <paramref name="target"/> or to no target.</summary>
        public string StepUp(Guid actor, string op, Guid? target)
        {
            var token = Guid.NewGuid().ToString("N");
            Cache.SetString(target is Guid t ? $"mfa-stepup:{actor}:{op}:{t}" : $"mfa-stepup:{actor}:{op}", token);
            return token;
        }

        public async Task<IActionResult> PutAsync(Guid actor, bool super, Guid? spaceId, bool on, IEnumerable<string>? acknowledge, string? token)
        {
            var controller = Switch(actor, super);
            var body = new PqcOnlyChangeRequest { On = on, Acknowledge = acknowledge?.ToList() ?? [] };
            var result = spaceId is Guid id
                ? controller.GetType().GetMethod("ChangeSpace")!.Invoke(controller, [id, body, token])
                : controller.GetType().GetMethod("ChangeInstance")!.Invoke(controller, [body, token]);
            return await (Task<IActionResult>)result!;
        }

        public async Task<PqcOnlyImpact> PreviewAsync(Guid? spaceId)
            => await new PqcOnlyImpactService(Db).PreviewAsync(spaceId);

        public async Task<DateTime?> SpaceSinceAsync()
            => await Db.Spaces.AsNoTracking().Where(s => s.Id == World.ThisSpace).Select(s => s.PqcOnlySince).SingleAsync();

        public async Task<DateTime?> InstanceSinceAsync()
            => await Db.SecurityPolicies.AsNoTracking().Select(p => p.PqcOnlySince).SingleAsync();
    }

    private static int Status(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => 0,
    };

    private static string Body(IActionResult result) => JsonSerializer.Serialize((result as ObjectResult)?.Value);

    [Fact]
    public async Task Turning_a_space_on_answers_409_with_the_impact_until_every_reason_is_acknowledged_and_spends_no_token()
    {
        var desk = await Desk.CreateAsync();
        var preview = await desk.PreviewAsync(desk.World.ThisSpace);
        Assert.Contains(PqcOnlyImpactReasons.ClassicalCas, preview.Reasons);
        Assert.Contains(PqcOnlyImpactReasons.ClassicalChainCas, preview.Reasons);
        var token = desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace);

        foreach (var partial in new[] { Array.Empty<string>(), preview.Reasons.Skip(1).ToArray() })
        {
            var refused = await desk.PutAsync(desk.Admin, super: false, desk.World.ThisSpace, on: true, partial, token);
            Assert.Equal(409, Status(refused));
            var body = Body(refused);
            Assert.Contains(ErrorCodes.PqcOnlyImpactNotAcknowledged, body);
            Assert.Contains("\"missing\"", body);
            Assert.Contains(desk.World.ClassicalRoot.Name, body);
            Assert.Null(await desk.SpaceSinceAsync());
        }

        // The same token still works: a 409 spent nothing.
        var before = DateTime.UtcNow;
        var accepted = await desk.PutAsync(desk.Admin, super: false, desk.World.ThisSpace, on: true,
            preview.Reasons.Select(r => r.ToLowerInvariant()), token);
        Assert.Equal(200, Status(accepted));
        Assert.True(await desk.SpaceSinceAsync() >= before.AddSeconds(-1));
        var on = Assert.Single(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnedOn);
        Assert.Equal(desk.World.ThisSpace.ToString(), on.TargetId);
        Assert.Null(await desk.InstanceSinceAsync());
    }

    [Fact]
    public async Task Turning_on_needs_a_step_up_bound_to_the_scope()
    {
        var desk = await Desk.CreateAsync();
        var space = (await desk.PreviewAsync(desk.World.ThisSpace)).Reasons;
        var instance = (await desk.PreviewAsync(null)).Reasons;

        Assert.Equal(403, Status(await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, true, space, null)));
        Assert.Equal(403, Status(await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, true, space,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, null))));
        Assert.Equal(403, Status(await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, true, space,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.OtherSpace))));
        Assert.Equal(403, Status(await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, true, space,
            desk.StepUp(desk.Admin, StepUpOps.UpdateSpaceSettings, desk.World.ThisSpace))));
        Assert.Null(await desk.SpaceSinceAsync());

        Assert.Equal(403, Status(await desk.PutAsync(desk.Admin, false, null, true, instance,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace))));
        Assert.Null(await desk.InstanceSinceAsync());
        Assert.Equal(200, Status(await desk.PutAsync(desk.Admin, false, null, true, instance,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, null))));
        Assert.NotNull(await desk.InstanceSinceAsync());
    }

    [Fact]
    public async Task A_non_super_turning_a_space_off_opens_a_ceremony_that_ends_the_mode_when_executed()
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.ThisSpace);
        var since = await desk.SpaceSinceAsync();

        var result = await desk.PutAsync(desk.Admin, super: false, desk.World.ThisSpace, on: false, null,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace));

        Assert.Equal(202, Status(result));
        Assert.Equal(since, await desk.SpaceSinceAsync());
        var ceremony = await desk.Db.KeyCeremonies.AsNoTracking().SingleAsync();
        Assert.Equal(CeremonyType.SpacePolicyChange, ceremony.CeremonyType);
        Assert.Equal(desk.World.ThisSpace, ceremony.SpaceId);
        Assert.Equal("Pending", ceremony.Status);
        var parameters = CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(ceremony.ParametersJson)!;
        Assert.Equal(since, parameters.PqcOnlyOff!.CurrentSince);
        Assert.Null(parameters.ProposedRequireKeyCeremony);
        Assert.Null(parameters.ProposedCeremonyRequiredApprovals);
        Assert.Contains(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnOffRequested);
        Assert.DoesNotContain(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnedOff);

        var tracked = await desk.Db.KeyCeremonies.SingleAsync();
        tracked.Status = "Approved";
        await desk.Db.SaveChangesAsync();
        var controller = desk.Ceremonies(desk.Admin);
        var executed = await (Task<IActionResult>)controller.GetType().GetMethod("Execute")!
            .Invoke(controller, [ceremony.Id, desk.StepUp(desk.Admin, StepUpOps.ExecuteCeremony, ceremony.Id)])!;

        Assert.Equal(200, Status(executed));
        Assert.Null(await desk.SpaceSinceAsync());
        var off = Assert.Single(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnedOff);
        Assert.Equal(desk.World.ThisSpace.ToString(), off.TargetId);
    }

    [Fact]
    public async Task The_ceremony_is_refused_at_execution_when_the_mode_was_turned_off_and_on_again_since_it_was_opened()
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.ThisSpace);
        Assert.Equal(202, Status(await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, false, null,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace))));
        var ceremony = await desk.Db.KeyCeremonies.SingleAsync();
        ceremony.Status = "Approved";
        var space = await desk.Db.Spaces.SingleAsync(s => s.Id == desk.World.ThisSpace);
        space.PqcOnlySince = PqcOnlyWorld.Since.AddDays(1);
        await desk.Db.SaveChangesAsync();

        var controller = desk.Ceremonies(desk.Admin);
        var executed = await (Task<IActionResult>)controller.GetType().GetMethod("Execute")!
            .Invoke(controller, [ceremony.Id, desk.StepUp(desk.Admin, StepUpOps.ExecuteCeremony, ceremony.Id)])!;

        Assert.Equal(409, Status(executed));
        Assert.Equal(PqcOnlyWorld.Since.AddDays(1), await desk.SpaceSinceAsync());
        Assert.DoesNotContain(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnedOff);
        Assert.Equal("Approved", (await desk.Db.KeyCeremonies.AsNoTracking().SingleAsync()).Status);
    }

    [Fact]
    public async Task A_super_turns_the_mode_off_directly_with_step_up()
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.Instance);

        Assert.Equal(403, Status(await desk.PutAsync(desk.Admin, true, null, false, null, null)));
        Assert.NotNull(await desk.InstanceSinceAsync());
        var result = await desk.PutAsync(desk.Admin, true, null, false, null, desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, null));

        Assert.Equal(200, Status(result));
        Assert.Null(await desk.InstanceSinceAsync());
        Assert.Empty(desk.Db.KeyCeremonies);
        Assert.Single(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnedOff);
    }

    [Fact]
    public async Task A_non_super_turning_the_instance_off_opens_an_instance_policy_change()
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.Instance);

        var result = await desk.PutAsync(desk.Admin, false, null, false, null, desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, null));

        Assert.Equal(202, Status(result));
        var ceremony = await desk.Db.KeyCeremonies.AsNoTracking().SingleAsync();
        Assert.Equal(CeremonyType.InstancePolicyChange, ceremony.CeremonyType);
        Assert.Null(ceremony.SpaceId);
        Assert.Equal(PqcOnlyWorld.Since, CeremonyParametersJson.Read<SpacePolicyChangeCeremonyParameters>(ceremony.ParametersJson)!.PqcOnlyOff!.CurrentSince);
        Assert.Equal(PqcOnlyWorld.Since, await desk.InstanceSinceAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_space_cannot_leave_the_mode_while_the_instance_is_in_it(bool super)
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.Instance);
        (await desk.Db.Spaces.SingleAsync(s => s.Id == desk.World.ThisSpace)).PqcOnlySince = PqcOnlyWorld.Since;
        await desk.Db.SaveChangesAsync();

        var result = await desk.PutAsync(desk.Admin, super, desk.World.ThisSpace, false, null,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace));

        Assert.Equal(409, Status(result));
        Assert.Contains(ErrorCodes.PqcOnlyInheritedFromInstance, Body(result));
        Assert.Equal(PqcOnlyWorld.Since, await desk.SpaceSinceAsync());
        Assert.Empty(desk.Db.KeyCeremonies);
    }

    [Fact]
    public async Task A_space_flag_can_be_set_while_the_instance_is_in_the_mode_with_no_acknowledgment()
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.Instance);
        var preview = await desk.PreviewAsync(desk.World.ThisSpace);
        Assert.True(preview.AlreadyInMode);
        Assert.Empty(preview.Reasons);

        var result = await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, true, null,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace));

        Assert.Equal(200, Status(result));
        Assert.NotNull(await desk.SpaceSinceAsync());
        var state = Assert.IsType<PqcOnlyState>(((ObjectResult)result).Value);
        var mine = Assert.Single(state.Spaces, s => s.SpaceId == desk.World.ThisSpace);
        Assert.Equal(PqcOnlyWorld.Since, mine.Since);
        Assert.Equal(ModularCA.Database.EffectivePolicy.PqcOnlyBoth, mine.Source);
    }

    [Fact]
    public async Task The_state_names_a_pending_turn_off_and_whether_the_caller_may_change_the_mode()
    {
        var desk = await Desk.CreateAsync();
        desk.World.SetMode(PqcScope.ThisSpace);
        Assert.Equal(202, Status(await desk.PutAsync(desk.Admin, false, desk.World.ThisSpace, false, null,
            desk.StepUp(desk.Admin, StepUpOps.ChangePqcOnly, desk.World.ThisSpace))));
        var ceremony = await desk.Db.KeyCeremonies.AsNoTracking().SingleAsync();

        var controller = desk.Switch(desk.Admin, super: false);
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("Get")!.Invoke(controller, [])!;

        var state = Assert.IsType<PqcOnlyState>(((ObjectResult)result).Value);
        Assert.True(state.CanChange);
        Assert.False(state.CanTurnOffDirectly);
        Assert.Null(state.InstanceSince);
        var mine = Assert.Single(state.Spaces, s => s.SpaceId == desk.World.ThisSpace);
        Assert.Equal(PqcOnlyWorld.Since, mine.OwnSince);
        Assert.Equal(ModularCA.Database.EffectivePolicy.PqcOnlySpace, mine.Source);
        Assert.Equal(ceremony.Id, mine.TurnOffCeremonyId);
        Assert.Contains(state.Spaces, s => s.SpaceId == desk.World.OtherSpace && s.Since == null);
    }

    [Fact]
    public async Task A_space_created_in_the_mode_starts_it_at_creation_and_audits_the_turn_on()
    {
        var desk = await Desk.CreateAsync();
        var actor = desk.Admin;
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminSpaceController"),
            desk.Db, new CurrentUserStub(actor), desk.Audit, desk.Cache,
            ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<ICaGroupAuthorizationService>.Create(),
            null, SuperAnswer.Create(false))!;
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.ToString())], "test")) };
        controller.GetType().GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
        var requestType = ApiAssembly.TypeNamed(Ns + "CreateSpaceRequest");
        var request = Activator.CreateInstance(requestType)!;
        requestType.GetProperty("Name")!.SetValue(request, "Quantum Lab");
        requestType.GetProperty("PqcOnly")!.SetValue(request, true);

        var before = DateTime.UtcNow;
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("Create")!.Invoke(controller, [request])!;

        Assert.Equal(201, Status(result));
        var space = await desk.Db.Spaces.AsNoTracking().SingleAsync(s => s.Name == "Quantum Lab");
        Assert.True(space.PqcOnlySince >= before.AddSeconds(-1));
        Assert.Contains(desk.Audit.Entries, e => e.Action == AuditActionType.PqcOnlyTurnedOn && e.TargetId == space.Id.ToString());
        Assert.True((await new ModularCA.Database.EffectivePolicyResolver(desk.Db).ResolveAsync(space.Id)).IsPqcOnly);
    }
}
