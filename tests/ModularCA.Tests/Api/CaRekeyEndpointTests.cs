using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Auth.Services;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Models;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Modes;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// CA re-key through the real controllers, over the real creation, re-key and ceremony services
/// and the in-process signer: staged and activated directly where the scope waives ceremonies,
/// through an approved <c>RekeyCa</c> ceremony where it requires them (at the stricter quorum),
/// aborted, refused for a caller without the right, refused for a root, and refused outside full
/// mode; and the endpoints' own declarations.
/// </summary>
public sealed class CaRekeyEndpointTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id, string name) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = name };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>The re-key world with accounts: two system administrators and one account with no right.</summary>
    private sealed class Bench : IAsyncDisposable
    {
        private Bench(RekeyWorld world)
        {
            World = world;
            var db = World.W.Db;
            var super = new CaGroupEntity { Id = Guid.NewGuid(), Name = "system-super", DisplayName = "system-super", IsSystemGroup = true, IsSystemTierSuper = true };
            db.CaGroups.Add(super);
            foreach (var capability in Capabilities.AdministratorTemplate)
                db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = super.Id, Capability = capability });
            db.SaveChanges();
            Admin = User("first-admin", super);
            SecondAdmin = User("second-admin", super);
            Nobody = User("nobody", null);
        }

        public static async Task<Bench> CreateAsync() => new(await RekeyWorld.CreateAsync());

        public RekeyWorld World { get; }
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public RecordingAuditService Audit { get; } = new();
        public Guid Admin { get; }
        public Guid SecondAdmin { get; }
        public Guid Nobody { get; }

        private Guid User(string name, CaGroupEntity? group)
        {
            var db = World.W.Db;
            var user = new UserEntity { Id = Guid.NewGuid(), Username = name, Email = $"{name}@example.test" };
            db.Users.Add(user);
            if (group != null)
                db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = group.Id, UserId = user.Id });
            db.SaveChanges();
            return user.Id;
        }

        public string NameOf(Guid actor) => World.W.Db.Users.Single(u => u.Id == actor).Username;

        /// <summary>Whether the controllers' re-key service signs real CRLs (<see cref="RekeyWorld.SignedCrls"/>), as a retirement needs, instead of recording them.</summary>
        public bool SignedCrls { get; set; }

        private object New(string typeName, Guid actor, IInstanceModeGate? gate, params object?[] args)
        {
            var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(typeName), args)!;
            var services = new ServiceCollection()
                .AddSingleton<ICurrentUserService>(new CurrentUserStub(actor, NameOf(actor)))
                .AddSingleton(World.Rekey(gate: gate, crls: SignedCrls ? World.SignedCrls() : null))
                .AddSingleton(World.Cross(gate: gate, crls: SignedCrls ? World.SignedCrls() : null));
            var http = new DefaultHttpContext
            {
                User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
                RequestServices = services.BuildServiceProvider(),
            };
            SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
            controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = http });
            return controller;
        }

        public object CaController(Guid actor, IInstanceModeGate? gate = null)
            => New(Ns + "AdminCaController", actor, gate,
                null, new CurrentUserStub(actor, NameOf(actor)), World.W.Db, Audit, World.W.Creation, Cache, new RecordingAlertService(),
                new CaGroupAuthorizationService(World.W.Db, NullLogger<CaGroupAuthorizationService>.Instance),
                new KeyCeremonyService(World.W.Db, Audit), null, null);

        public object CeremonyController(Guid actor)
            => New(Ns + "AdminKeyCeremonyController", actor, null,
                new KeyCeremonyService(World.W.Db, Audit), new CurrentUserStub(actor, NameOf(actor)), Audit, Cache, new RecordingAlertService(), World.W.Creation, World.W.Db,
                new CaGroupAuthorizationService(World.W.Db, NullLogger<CaGroupAuthorizationService>.Instance), null, null,
                new SpacePolicyChangeService(World.W.Db, new KeyCeremonyService(World.W.Db, new RecordingAuditService()), NullLogger<SpacePolicyChangeService>.Instance),
                new ControlledUserCeremonyService(World.W.Db, new KeyCeremonyService(World.W.Db, new RecordingAuditService()), null!, NullLogger<ControlledUserCeremonyService>.Instance));

        public string StepUp(Guid actor, string op, string target)
        {
            var token = Guid.NewGuid().ToString("N");
            Cache.SetString($"mfa-stepup:{actor}:{op}:{target}", token);
            return token;
        }

        public Task<IActionResult> RekeyAsync(Guid actor, Guid caId, string algorithm = "ECDSA", int size = 384, bool activate = false,
            IInstanceModeGate? gate = null, List<string>? acknowledge = null)
        {
            var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminCaController+RekeyCaRequest"))!;
            body.GetType().GetProperty("KeyAlgorithm")!.SetValue(body, algorithm);
            body.GetType().GetProperty("KeySize")!.SetValue(body, size);
            body.GetType().GetProperty("ValidityYears")!.SetValue(body, 3);
            body.GetType().GetProperty("ActivateOnExecute")!.SetValue(body, activate);
            body.GetType().GetProperty("Acknowledge")!.SetValue(body, acknowledge);
            return Call(CaController(actor, gate), "Rekey", caId, body);
        }

        public static async Task<IActionResult> Call(object controller, string method, params object?[] args)
            => await (Task<IActionResult>)controller.GetType().GetMethod(method, BindingFlags.Instance | BindingFlags.Public)!.Invoke(controller, args)!;

        public ValueTask DisposeAsync() => World.DisposeAsync();
    }

    private static JsonElement Json(IActionResult result) => JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(result).Value);

    [Fact]
    public async Task An_intermediate_is_staged_then_activated_directly_where_its_scope_waives_ceremonies()
    {
        await using var bench = await Bench.CreateAsync();
        var issuing = bench.World.Issuing;

        var staged = Json(await bench.RekeyAsync(bench.Admin, issuing.Id));

        Assert.False(staged.GetProperty("requiresCeremony").GetBoolean());
        Assert.Equal(2, staged.GetProperty("generation").GetInt32());
        Assert.Equal(CaKeyGenerationEntity.StateStaged, staged.GetProperty("state").GetString());
        Assert.Equal(issuing.CertificateId, bench.World.Ca(issuing.Id).CertificateId);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaRekeyStaged);

        var keys = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(await Bench.Call(bench.CaController(bench.Admin), "GetKeyGenerations", issuing.Id)).Value);
        Assert.Equal(2, keys.GetArrayLength());
        Assert.Equal(CaKeyGenerationEntity.StateStaged, keys[1].GetProperty("State").GetString());

        var activated = Json(await Bench.Call(bench.CaController(bench.Admin), "ActivateRekey", issuing.Id));
        Assert.Equal(2, activated.GetProperty("generation").GetInt32());
        Assert.Equal(staged.GetProperty("certificateId").GetGuid(), bench.World.Ca(issuing.Id).CertificateId);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaRekeyActivated);

        // Nothing is left to activate, abort or reconcile.
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => Bench.Call(bench.CaController(bench.Admin), "ActivateRekey", issuing.Id))).Code);
        Assert.False(Json(await Bench.Call(bench.CaController(bench.Admin), "ReconcileRekey", issuing.Id)).GetProperty("changed").GetBoolean());
    }

    [Fact]
    public async Task A_rekey_with_activate_on_execute_is_active_at_once_and_one_staged_can_be_aborted()
    {
        await using var bench = await Bench.CreateAsync();
        var issuing = bench.World.Issuing;

        // A post-quantum key for a CA that serves EST client certificates is a warning to acknowledge.
        var warned = Assert.IsType<ConflictObjectResult>(await bench.RekeyAsync(bench.Admin, issuing.Id, "ML-DSA-65", 0, activate: true));
        Assert.Contains(CaRekeyService.PostQuantumTlsClientsAdvisory, JsonSerializer.Serialize(warned.Value));
        Assert.DoesNotContain(bench.World.Generations(issuing.Id), g => g.Generation > 1);
        var active = Json(await bench.RekeyAsync(bench.Admin, issuing.Id, "ML-DSA-65", 0, activate: true,
            acknowledge: [CaRekeyService.PostQuantumTlsClientsAdvisory]));
        Assert.Equal(CaKeyGenerationEntity.StateActive, active.GetProperty("state").GetString());
        Assert.Equal(active.GetProperty("certificateId").GetGuid(), bench.World.Ca(issuing.Id).CertificateId);

        Json(await bench.RekeyAsync(bench.Admin, issuing.Id));
        var aborted = Json(await Bench.Call(bench.CaController(bench.Admin), "AbortRekey", issuing.Id));
        Assert.Equal(CaKeyGenerationEntity.StateAbandoned, aborted.GetProperty("state").GetString());
        Assert.NotNull(aborted.GetProperty("revokedSerialNumber").GetString());
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaRekeyAborted);
        Assert.Equal(active.GetProperty("certificateId").GetGuid(), bench.World.Ca(issuing.Id).CertificateId);
    }

    /// <summary>
    /// Where the scope requires a ceremony, the call opens a <c>RekeyCa</c> ceremony at the
    /// stricter of the scope's quorum and the CA administrators', with the plan in its
    /// parameters; executing the approved ceremony stages (and here activates) the new key.
    /// </summary>
    [Fact]
    public async Task Where_the_scope_requires_a_ceremony_the_call_opens_one_at_the_stricter_quorum_and_executing_it_rekeys()
    {
        await using var bench = await Bench.CreateAsync();
        var w = bench.World.W;
        var strict = Guid.NewGuid();
        w.Db.Spaces.Add(new SpaceEntity { Id = strict, Name = "strict", Slug = "strict", RequireKeyCeremony = true, CeremonyRequiredApprovals = 1 });
        Guid Seed(string operation)
        {
            var ceremony = new KeyCeremonyEntity
            {
                Id = Guid.NewGuid(), OperationType = operation, Description = "seed", Status = "Approved", SpaceId = strict,
                RequiredApprovals = 1, CurrentApprovals = 1, ExpiresAt = DateTime.UtcNow.AddHours(1),
            };
            w.Db.KeyCeremonies.Add(ceremony);
            w.Db.SaveChanges();
            return ceremony.Id;
        }
        var root = await w.Creation.CreateRootAsync("Ceremony Root", "Acme", null, null, null, "US", "ECDSA", 256, 10, null, strict, ceremonyId: Seed("CreateRootCA"));
        w.Db.ChangeTracker.Clear();
        var issuing = await w.Creation.CreateIntermediateAsync(root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Ceremony Issuing", "Acme", null, null, null, "US", "ECDSA", 256, 5, null, strict, ceremonyId: Seed("CreateIntermediateCA"));
        bench.World.SetBaseUrl(issuing);
        // The CA's administrators ask for two approvals; the scope for one.
        var admins = w.Db.CaGroups.Single(g => g.CertificateAuthorityId == issuing.Id && g.TemplateName == "Administrator");
        admins.RequiredQuorum = 2;
        var third = new UserEntity { Id = Guid.NewGuid(), Username = "third-admin", Email = "third@example.test" };
        w.Db.Users.Add(third);
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = w.Db.CaGroups.Single(g => g.Name == "system-super").Id, UserId = third.Id });
        w.Db.SaveChanges();

        var opened = Json(await bench.RekeyAsync(bench.Admin, issuing.Id, activate: true));

        Assert.True(opened.GetProperty("requiresCeremony").GetBoolean());
        var ceremonyId = opened.GetProperty("ceremonyId").GetGuid();
        Assert.Equal(2, opened.GetProperty("RequiredApprovals").GetInt32());
        w.Db.ChangeTracker.Clear();
        var ceremony = w.Db.KeyCeremonies.Single(c => c.Id == ceremonyId);
        Assert.Equal(RekeyCaCeremonyParameters.OperationType, ceremony.OperationType);
        Assert.Equal(issuing.Id.ToString(), ceremony.TargetEntityId);
        Assert.Equal(strict, ceremony.SpaceId);
        var parameters = CeremonyParametersJson.Read<RekeyCaCeremonyParameters>(ceremony.ParametersJson)!;
        Assert.Equal((issuing.Id, issuing.CertificateId!.Value, "ECDSA", 384, true), (parameters.CaId, parameters.CurrentCertificateId, parameters.KeyAlgorithm, parameters.KeySize, parameters.ActivateOnExecute));
        Assert.Equal(issuing.CertificateId, bench.World.Ca(issuing.Id).CertificateId);
        Assert.DoesNotContain(bench.World.Generations(issuing.Id), g => g.Generation > 1);

        foreach (var approver in new[] { bench.SecondAdmin, third.Id })
            Assert.IsType<OkObjectResult>(await Bench.Call(bench.CeremonyController(approver), "Approve", ceremonyId,
                bench.StepUp(approver, StepUpOps.ApproveCeremony, ceremonyId.ToString())));
        var executed = Json(await Bench.Call(bench.CeremonyController(bench.Admin), "Execute", ceremonyId,
            bench.StepUp(bench.Admin, StepUpOps.ExecuteCeremony, ceremonyId.ToString())));

        Assert.Equal("Executed", executed.GetProperty("Status").GetString());
        Assert.Equal(CaKeyGenerationEntity.StateActive, executed.GetProperty("state").GetString());
        Assert.Equal(executed.GetProperty("certificateId").GetGuid(), bench.World.Ca(issuing.Id).CertificateId);
        w.Db.ChangeTracker.Clear();
        Assert.Equal("Executed", w.Db.KeyCeremonies.Single(c => c.Id == ceremonyId).Status);
        Assert.Equal(ceremonyId, bench.World.Generations(issuing.Id)[1].RekeyCeremonyId);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.KeyCeremonyExecuted);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaRekeyActivated);
    }

    [Fact]
    public async Task A_caller_without_the_right_is_refused_a_composite_system_key_is_refused_and_an_unknown_ca_is_not_found()
    {
        await using var bench = await Bench.CreateAsync();
        var issuing = bench.World.Issuing;
        using (var db = bench.World.W.World.OpenDb())
        {
            db.CertificateAuthorities.Single(c => c.Id == bench.World.Root.Id).Label = "system-signing-ca";
            db.SaveChanges();
        }

        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await bench.RekeyAsync(bench.Nobody, issuing.Id)).StatusCode);
        foreach (var action in new[] { "ActivateRekey", "AbortRekey", "ReconcileRekey" })
            Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await Bench.Call(bench.CaController(bench.Nobody), action, issuing.Id)).StatusCode);
        Assert.Equal(404, Assert.IsAssignableFrom<ObjectResult>(await bench.RekeyAsync(bench.Admin, Guid.NewGuid())).StatusCode);
        var root = await Assert.ThrowsAsync<ConfigurationValidationException>(() => bench.RekeyAsync(bench.Admin, bench.World.Root.Id, "MLDSA65-ECDSA-P384-SHA512", 0));
        Assert.Equal(ErrorCodes.CaRekeyNotBuiltForCa, root.Code);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaRekeyRequested);
        Assert.DoesNotContain(bench.World.Generations(issuing.Id), g => g.Generation > 1);
        Assert.Empty(bench.World.W.Db.KeyCeremonies);
    }

    [Theory]
    [InlineData(InstanceMode.Restricted)]
    [InlineData(InstanceMode.DisasterRecovery)]
    [InlineData(InstanceMode.Maintenance)]
    public async Task A_rekey_is_refused_outside_full_mode_below_the_request_filter_too(InstanceMode mode)
    {
        await using var bench = await Bench.CreateAsync();
        var issuing = bench.World.Issuing;

        await Assert.ThrowsAnyAsync<Exception>(() => bench.RekeyAsync(bench.Admin, issuing.Id, gate: new FixedModeGate(mode)));

        Assert.DoesNotContain(bench.World.Generations(issuing.Id), g => g.Generation > 1);
        Assert.IsType<OkObjectResult>(await bench.RekeyAsync(bench.Admin, issuing.Id, gate: new FixedModeGate(InstanceMode.Full)));
    }

    // ── Retirement of a replaced key ───────────────────────────────────────────────────────

    /// <summary>
    /// Where the scope waives ceremonies: the dry run lists what the retirement revokes, the call
    /// retires the key (audited), the keys list shows it retired with its last CRL, and a second
    /// call is refused; a caller without the right is refused both.
    /// </summary>
    [Fact]
    public async Task A_replaced_key_is_planned_then_retired_directly_where_its_scope_waives_ceremonies()
    {
        await using var bench = await Bench.CreateAsync();
        bench.SignedCrls = true;
        var issuing = bench.World.Issuing;
        var (leaf, _) = await bench.World.LeafAsync(issuing, "retire-endpoint");
        Json(await bench.RekeyAsync(bench.Admin, issuing.Id, activate: true));

        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await Bench.Call(bench.CaController(bench.Nobody), "PlanKeyRetirement", issuing.Id, 1)).StatusCode);
        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await Bench.Call(bench.CaController(bench.Nobody), "RetireKey", issuing.Id, 1, null)).StatusCode);
        var plan = Json(await Bench.Call(bench.CaController(bench.Admin), "PlanKeyRetirement", issuing.Id, 1));
        Assert.False(plan.GetProperty("requiresCeremony").GetBoolean());
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, plan.GetProperty("state").GetString());
        Assert.Contains(plan.GetProperty("stillValid").EnumerateArray(), c => c.GetProperty("CertificateId").GetGuid() == leaf.CertificateId);
        Assert.Equal(0, plan.GetProperty("blocking").GetArrayLength());

        var retired = Json(await Bench.Call(bench.CaController(bench.Admin), "RetireKey", issuing.Id, 1, null));

        Assert.False(retired.GetProperty("requiresCeremony").GetBoolean());
        Assert.Equal(CaKeyGenerationEntity.StateRetired, retired.GetProperty("state").GetString());
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaKeyRetired);
        var keys = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(await Bench.Call(bench.CaController(bench.Admin), "GetKeyGenerations", issuing.Id)).Value);
        Assert.Equal(CaKeyGenerationEntity.StateRetired, keys[0].GetProperty("State").GetString());
        Assert.NotEqual(JsonValueKind.Null, keys[0].GetProperty("FinalCrlNumber").ValueKind);
        Assert.NotEqual(JsonValueKind.Null, keys[0].GetProperty("RetiredAt").ValueKind);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => Bench.Call(bench.CaController(bench.Admin), "RetireKey", issuing.Id, 1, null))).Code);
        // The refused call is audited (where the scope waives ceremonies, only a refusal writes this action).
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaKeyRetirementRequested);
        Assert.Equal(ErrorCodes.CaRekeyState, (await Assert.ThrowsAsync<ResourceConflictException>(() => Bench.Call(bench.CaController(bench.Admin), "RetireKey", issuing.Id, 2, null))).Code);
    }

    /// <summary>
    /// Where the scope requires a ceremony, the call opens a <c>RetireCaKey</c> ceremony bound to
    /// the generation and its key, and changes nothing; executing it once approved retires the key
    /// under it.
    /// </summary>
    [Fact]
    public async Task Where_the_scope_requires_a_ceremony_the_retirement_opens_one_and_executing_it_retires_the_key()
    {
        await using var bench = await Bench.CreateAsync();
        bench.SignedCrls = true;
        var issuing = bench.World.Issuing;
        var w = bench.World.W;
        Json(await bench.RekeyAsync(bench.Admin, issuing.Id, activate: true));
        var space = w.Db.Spaces.Single(s => s.Id == w.SpaceId);
        space.RequireKeyCeremony = true;
        space.CeremonyRequiredApprovals = 1;
        var third = new UserEntity { Id = Guid.NewGuid(), Username = "third-admin", Email = "third@example.test" };
        w.Db.Users.Add(third);
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = w.Db.CaGroups.Single(g => g.Name == "system-super").Id, UserId = third.Id });
        w.Db.SaveChanges();
        w.Db.ChangeTracker.Clear();

        var opened = Json(await Bench.Call(bench.CaController(bench.Admin), "RetireKey", issuing.Id, 1, null));

        Assert.True(opened.GetProperty("requiresCeremony").GetBoolean());
        var ceremonyId = opened.GetProperty("ceremonyId").GetGuid();
        w.Db.ChangeTracker.Clear();
        var ceremony = w.Db.KeyCeremonies.Single(c => c.Id == ceremonyId);
        Assert.Equal(RetireCaKeyCeremonyParameters.OperationType, ceremony.OperationType);
        Assert.Equal(issuing.Id.ToString(), ceremony.TargetEntityId);
        var parameters = CeremonyParametersJson.Read<RetireCaKeyCeremonyParameters>(ceremony.ParametersJson)!;
        var first = bench.World.Generations(issuing.Id)[0];
        Assert.Equal((issuing.Id, 1, first.KeyId, first.HeadCertificateId), (parameters.CaId, parameters.Generation, parameters.KeyId, parameters.HeadCertificateId));
        Assert.Equal((0, false), (parameters.ValidBelow, parameters.AcknowledgeOldChains));
        Assert.Equal(CaKeyGenerationEntity.StateRevocationOnly, first.State);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaKeyRetirementRequested);

        foreach (var approver in new[] { bench.SecondAdmin, third.Id }.Take(ceremony.RequiredApprovals))
            Assert.IsType<OkObjectResult>(await Bench.Call(bench.CeremonyController(approver), "Approve", ceremonyId,
                bench.StepUp(approver, StepUpOps.ApproveCeremony, ceremonyId.ToString())));
        var executed = Json(await Bench.Call(bench.CeremonyController(bench.Admin), "Execute", ceremonyId,
            bench.StepUp(bench.Admin, StepUpOps.ExecuteCeremony, ceremonyId.ToString())));

        Assert.Equal("Executed", executed.GetProperty("Status").GetString());
        var retired = bench.World.Generations(issuing.Id)[0];
        Assert.Equal(CaKeyGenerationEntity.StateRetired, retired.State);
        Assert.Equal(ceremonyId, retired.RetireCeremonyId);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaKeyRetired);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.KeyCeremonyExecuted);
    }

    /// <summary>The optional body of the retire call, with or without the acknowledgment of old chains.</summary>
    private static object RetireBody(bool acknowledgeOldChains)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminCaController+RetireCaKeyRequest"))!;
        body.GetType().GetProperty("AcknowledgeOldChains")!.SetValue(body, acknowledgeOldChains);
        return body;
    }

    /// <summary>A property of an audit entry's anonymous details.</summary>
    private static object? Detail(object? details, string name) => details?.GetType().GetProperty(name)?.GetValue(details);

    /// <summary>
    /// A root's earlier key, once its subordinate is re-certified, still has the subordinate's
    /// earlier certificate with certificates below it. The dry run counts them (validBelow, per
    /// certificate and in total). Without the acknowledgment the call is refused (MCA-CFG-035,
    /// audited, no ceremony opened); with it, where the scope requires a ceremony, the ceremony
    /// carries the count and the acknowledgment, and executing it retires the key and audits the
    /// count taken again.
    /// </summary>
    [Fact]
    public async Task A_root_retirement_over_old_chains_needs_the_acknowledgment_and_its_ceremony_carries_it()
    {
        await using var bench = await Bench.CreateAsync();
        bench.SignedCrls = true;
        var world = bench.World;
        var w = world.W;
        var root = world.Root;
        var issuingBefore = world.Issuing.CertificateId!.Value;
        world.SetBaseUrl(root);
        await world.StageAsync(root, "ECDSA", 384, 10);
        await world.Rekey().ActivateAsync(root.Id, "tester");
        await world.Renewal().RecertifyAsync(world.Issuing.Id, null, null, "tester");
        var space = w.Db.Spaces.Single(s => s.Id == w.SpaceId);
        space.RequireKeyCeremony = true;
        space.CeremonyRequiredApprovals = 1;
        var third = new UserEntity { Id = Guid.NewGuid(), Username = "third-admin", Email = "third@example.test" };
        w.Db.Users.Add(third);
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = w.Db.CaGroups.Single(g => g.Name == "system-super").Id, UserId = third.Id });
        w.Db.SaveChanges();
        w.Db.ChangeTracker.Clear();

        var plan = Json(await Bench.Call(bench.CaController(bench.Admin), "PlanKeyRetirement", root.Id, 1));
        Assert.Equal(0, plan.GetProperty("blocking").GetArrayLength());
        var validBelow = plan.GetProperty("validBelow").GetInt32();
        Assert.True(validBelow > 0);
        var child = plan.GetProperty("stillValid").EnumerateArray().Single(c => c.GetProperty("CertificateId").GetGuid() == issuingBefore);
        Assert.Equal(validBelow, child.GetProperty("ValidBelow").GetInt32());

        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => Bench.Call(bench.CaController(bench.Admin), "RetireKey", root.Id, 1, RetireBody(false)));
        Assert.Equal(ErrorCodes.CaKeyRetirementBlocked, refused.Code);
        Assert.Contains($"{validBelow} certificate(s)", refused.Message);
        Assert.Contains("acknowledgeOldChains", refused.Message);
        Assert.Empty(w.Db.KeyCeremonies.AsNoTracking().Where(c => c.OperationType == RetireCaKeyCeremonyParameters.OperationType));
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaKeyRetirementRequested && Equals(Detail(e.Details, "AcknowledgeOldChains"), false));
        await Assert.ThrowsAsync<ConfigurationValidationException>(() => Bench.Call(bench.CaController(bench.Admin), "RetireKey", root.Id, 1, null));

        var opened = Json(await Bench.Call(bench.CaController(bench.Admin), "RetireKey", root.Id, 1, RetireBody(true)));
        Assert.True(opened.GetProperty("requiresCeremony").GetBoolean());
        var ceremonyId = opened.GetProperty("ceremonyId").GetGuid();
        w.Db.ChangeTracker.Clear();
        var ceremony = w.Db.KeyCeremonies.Single(c => c.Id == ceremonyId);
        var parameters = CeremonyParametersJson.Read<RetireCaKeyCeremonyParameters>(ceremony.ParametersJson)!;
        Assert.Equal((validBelow, true), (parameters.ValidBelow, parameters.AcknowledgeOldChains));
        Assert.Contains("old chains", ceremony.Description);

        foreach (var approver in new[] { bench.SecondAdmin, third.Id }.Take(ceremony.RequiredApprovals))
            Assert.IsType<OkObjectResult>(await Bench.Call(bench.CeremonyController(approver), "Approve", ceremonyId,
                bench.StepUp(approver, StepUpOps.ApproveCeremony, ceremonyId.ToString())));
        var executed = Json(await Bench.Call(bench.CeremonyController(bench.Admin), "Execute", ceremonyId,
            bench.StepUp(bench.Admin, StepUpOps.ExecuteCeremony, ceremonyId.ToString())));

        Assert.Equal("Executed", executed.GetProperty("Status").GetString());
        Assert.Equal(validBelow, executed.GetProperty("validBelow").GetInt32());
        Assert.Contains(executed.GetProperty("incomplete").EnumerateArray(), i => i.GetString()!.Contains($"{validBelow} certificate(s)"));
        Assert.Equal(CaKeyGenerationEntity.StateRetired, world.Generations(root.Id)[0].State);
        var audited = bench.Audit.Entries.Last(e => e.Action == AuditActionType.CaKeyRetired);
        Assert.Equal((validBelow, validBelow, true),
            ((int)Detail(audited.Details, "ApprovedValidBelow")!, (int)Detail(audited.Details, "ValidBelow")!, (bool)Detail(audited.Details, "AcknowledgeOldChains")!));
    }

    /// <summary>The dry run reads only: no mode gate and no step-up.</summary>
    [Fact]
    public void The_retirement_dry_run_changes_nothing_and_needs_no_step_up()
    {
        var action = ApiAssembly.TypeNamed(Ns + "AdminCaController").GetMethod("PlanKeyRetirement")!;
        Assert.Null(action.GetCustomAttribute<ModeGateAttribute>());
        Assert.DoesNotContain(action.GetCustomAttributesData(), a => a.AttributeType.Name == "RequireStepUpAttribute");
        Assert.Contains(action.GetCustomAttributesData(), a => a.AttributeType.Name == "AuthorizeAttribute");
    }

    /// <summary>The endpoints' own declarations: frozen outside full mode, step-up bound to the CA, at least as strictly as a renewal.</summary>
    [Theory]
    [InlineData("Rekey")]
    [InlineData("ActivateRekey")]
    [InlineData("AbortRekey")]
    [InlineData("ReconcileRekey")]
    [InlineData("RetireKey")]
    public void Each_endpoint_is_frozen_outside_full_mode_and_needs_step_up_bound_to_the_ca(string method)
    {
        var action = ApiAssembly.TypeNamed(Ns + "AdminCaController").GetMethod(method)!;

        Assert.Equal(ModeOperation.Frozen, action.GetCustomAttribute<ModeGateAttribute>()!.Operation);
        var stepUp = Assert.Single(action.GetCustomAttributesData(), a => a.AttributeType.Name == "RequireStepUpAttribute");
        Assert.Equal(new object?[] { StepUpOps.RekeyCa, "caId" }, stepUp.ConstructorArguments.Select(a => a.Value).ToArray());
        Assert.Contains(StepUpOps.RekeyCa, StepUpOps.All);
    }

    // ── Cross-certification ────────────────────────────────────────────────────────────────

    /// <summary>A second root, "Cross Root", of <paramref name="algorithm"/> in <paramref name="space"/> (the world's when null).</summary>
    private static async Task<CertificateAuthorityEntity> SecondRootAsync(Bench bench, string algorithm = "ECDSA", int size = 384, Guid? space = null)
    {
        var w = bench.World.W;
        w.Db.ChangeTracker.Clear();
        var root = await w.Creation.CreateRootAsync("Cross Root", "Example", null, null, null, "US", algorithm, size, 10, null, space ?? w.SpaceId);
        w.Db.ChangeTracker.Clear();
        bench.World.SetBaseUrl(bench.World.Root);
        bench.World.SetBaseUrl(root);
        return bench.World.Ca(root.Id);
    }

    private static Task<IActionResult> CrossCertifyAsync(Bench bench, Guid actor, Guid caId, Guid issuerCaId, bool reverse = true, List<string>? acknowledge = null, IInstanceModeGate? gate = null)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminCaController+CrossCertifyRequest"))!;
        body.GetType().GetProperty("IssuerCaId")!.SetValue(body, issuerCaId);
        body.GetType().GetProperty("Reverse")!.SetValue(body, reverse);
        body.GetType().GetProperty("Acknowledge")!.SetValue(body, acknowledge);
        return Bench.Call(bench.CaController(actor, gate), "CrossCertify", caId, body);
    }

    private static object InChains(bool on)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminCaController+CrossInChainsRequest"))!;
        body.GetType().GetProperty("InChains")!.SetValue(body, on);
        return body;
    }

    /// <summary>
    /// Where both scopes waive ceremonies a system administrator cross-certifies two roots at
    /// once (audited per certificate); the candidates list names the other root; a classical key
    /// joined to a post-quantum root is a warning answered 409 until acknowledged; each root lists
    /// the cross-certificates it takes part in; the certified root turns one on for chains; either
    /// root withdraws one (audited), and a second withdrawal is a conflict. A caller who is not a
    /// system administrator is refused every mutation and the candidates.
    /// </summary>
    [Fact]
    public async Task A_system_administrator_cross_certifies_two_roots_and_withdraws_one_where_both_scopes_waive_ceremonies()
    {
        await using var bench = await Bench.CreateAsync();
        var a = bench.World.Root;
        var b = await SecondRootAsync(bench, "ML-DSA-65", 0, bench.World.W.World.SpaceB);

        var candidates = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(await Bench.Call(bench.CaController(bench.Admin), "GetCrossCertifyCandidates", a.Id)).Value);
        var candidate = Assert.Single(candidates.EnumerateArray(), c => c.GetProperty("caId").GetGuid() == b.Id);
        Assert.True(candidate.GetProperty("postQuantum").GetBoolean());
        Assert.DoesNotContain(candidates.EnumerateArray(), c => c.GetProperty("caId").GetGuid() == bench.World.Issuing.Id);
        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await Bench.Call(bench.CaController(bench.Nobody), "GetCrossCertifyCandidates", a.Id)).StatusCode);
        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await CrossCertifyAsync(bench, bench.Nobody, b.Id, a.Id)).StatusCode);

        var warned = Assert.IsType<ConflictObjectResult>(await CrossCertifyAsync(bench, bench.Admin, b.Id, a.Id));
        Assert.Contains(CaCrossCertificationService.MixedFamiliesAdvisory, JsonSerializer.Serialize(warned.Value));
        Assert.Empty(await bench.World.Cross().ListAsync(a.Id));
        var issued = Json(await CrossCertifyAsync(bench, bench.Admin, b.Id, a.Id, acknowledge: [CaCrossCertificationService.MixedFamiliesAdvisory]));

        Assert.False(issued.GetProperty("requiresCeremony").GetBoolean());
        var crosses = issued.GetProperty("crossCertificates").EnumerateArray().ToList();
        Assert.Equal(2, crosses.Count);
        Assert.Equal((b.Id, a.Id), (crosses[0].GetProperty("subjectCaId").GetGuid(), crosses[0].GetProperty("issuerCaId").GetGuid()));
        Assert.Equal(2, bench.Audit.Entries.Count(e => e.Action == AuditActionType.CaCrossCertificateIssued));
        var bByA = crosses[0].GetProperty("certificateId").GetGuid();
        var aByB = crosses[1].GetProperty("certificateId").GetGuid();

        var listed = JsonSerializer.SerializeToElement(Assert.IsType<OkObjectResult>(await Bench.Call(bench.CaController(bench.Admin), "GetCrossCertificates", a.Id)).Value);
        Assert.Equal(2, listed.GetArrayLength());
        Assert.Contains(listed.EnumerateArray(), c => c.GetProperty("certificateId").GetGuid() == bByA && c.GetProperty("role").GetString() == "Issuer");
        Assert.Contains(listed.EnumerateArray(), c => c.GetProperty("certificateId").GetGuid() == aByB && c.GetProperty("role").GetString() == "Subject");

        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await Bench.Call(bench.CaController(bench.Nobody), "SetCrossInChains", b.Id, bByA, InChains(true))).StatusCode);
        Assert.True(Json(await Bench.Call(bench.CaController(bench.Admin), "SetCrossInChains", b.Id, bByA, InChains(true))).GetProperty("inChains").GetBoolean());
        await Assert.ThrowsAsync<ResourceNotFoundException>(() => Bench.Call(bench.CaController(bench.Admin), "SetCrossInChains", a.Id, bByA, InChains(true)));
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaCrossCertificateInChainsChanged);

        Assert.Equal(403, Assert.IsAssignableFrom<ObjectResult>(await Bench.Call(bench.CaController(bench.Nobody), "WithdrawCrossCertificate", a.Id, bByA)).StatusCode);
        var withdrawn = Json(await Bench.Call(bench.CaController(bench.Admin), "WithdrawCrossCertificate", a.Id, bByA));
        Assert.True(withdrawn.GetProperty("crossCertificate").GetProperty("revoked").GetBoolean());
        Assert.False(withdrawn.GetProperty("crossCertificate").GetProperty("inChains").GetBoolean());
        Assert.Single(bench.Audit.Entries, e => e.Action == AuditActionType.CaCrossCertificateWithdrawn);
        Assert.Equal(ErrorCodes.CaCrossCertificateState,
            (await Assert.ThrowsAsync<ResourceConflictException>(() => Bench.Call(bench.CaController(bench.Admin), "WithdrawCrossCertificate", b.Id, bByA))).Code);
        // The refusal is audited too.
        Assert.Equal(2, bench.Audit.Entries.Count(e => e.Action == AuditActionType.CaCrossCertificateWithdrawn));

        // An intermediate is refused with the reason, and the refusal is audited.
        var refused = await Assert.ThrowsAsync<ConfigurationValidationException>(() => CrossCertifyAsync(bench, bench.Admin, bench.World.Issuing.Id, b.Id, reverse: false));
        Assert.Equal(ErrorCodes.CaCrossCertificationIneligible, refused.Code);
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaCrossCertificationRequested);
    }

    /// <summary>
    /// Where either root's scope requires a key ceremony, the call opens one <c>CrossCertifyCa</c>
    /// ceremony of the instance at the strictest quorum of both scopes and both roots'
    /// administrators, with the plan in its parameters, and signs nothing; executing it once
    /// approved issues both cross-certificates under it.
    /// </summary>
    [Fact]
    public async Task Where_one_scope_requires_a_ceremony_the_call_opens_an_instance_ceremony_at_the_strictest_quorum()
    {
        await using var bench = await Bench.CreateAsync();
        var w = bench.World.W;
        var a = bench.World.Root;
        var b = await SecondRootAsync(bench, space: w.World.SpaceB);
        var spaceB = w.Db.Spaces.Single(s => s.Id == w.World.SpaceB);
        spaceB.RequireKeyCeremony = true;
        spaceB.CeremonyRequiredApprovals = 1;
        // Root A's administrators ask for two approvals; the scope for one.
        w.Db.CaGroups.Single(g => g.CertificateAuthorityId == a.Id && g.TemplateName == "Administrator").RequiredQuorum = 2;
        var third = new UserEntity { Id = Guid.NewGuid(), Username = "third-admin", Email = "third@example.test" };
        w.Db.Users.Add(third);
        w.Db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = w.Db.CaGroups.Single(g => g.Name == "system-super").Id, UserId = third.Id });
        w.Db.SaveChanges();
        w.Db.ChangeTracker.Clear();

        var opened = Json(await CrossCertifyAsync(bench, bench.Admin, b.Id, a.Id));

        Assert.True(opened.GetProperty("requiresCeremony").GetBoolean());
        Assert.Equal(2, opened.GetProperty("RequiredApprovals").GetInt32());
        var ceremonyId = opened.GetProperty("ceremonyId").GetGuid();
        w.Db.ChangeTracker.Clear();
        var ceremony = w.Db.KeyCeremonies.Single(c => c.Id == ceremonyId);
        Assert.Equal(CrossCertifyCeremonyParameters.OperationType, ceremony.OperationType);
        Assert.Null(ceremony.SpaceId);
        Assert.Equal(b.Id.ToString(), ceremony.TargetEntityId);
        var parameters = CeremonyParametersJson.Read<CrossCertifyCeremonyParameters>(ceremony.ParametersJson)!;
        Assert.Equal((b.Id, a.Id, b.CertificateId!.Value, a.CertificateId!.Value, true), (parameters.SubjectCaId, parameters.IssuerCaId, parameters.SubjectCertificateId, parameters.IssuerCertificateId, parameters.Reverse));
        Assert.Empty(await bench.World.Cross().ListAsync(a.Id));
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.CaCrossCertificationRequested);

        foreach (var approver in new[] { bench.SecondAdmin, third.Id })
            Assert.IsType<OkObjectResult>(await Bench.Call(bench.CeremonyController(approver), "Approve", ceremonyId,
                bench.StepUp(approver, StepUpOps.ApproveCeremony, ceremonyId.ToString())));
        var executed = Json(await Bench.Call(bench.CeremonyController(bench.Admin), "Execute", ceremonyId,
            bench.StepUp(bench.Admin, StepUpOps.ExecuteCeremony, ceremonyId.ToString())));

        Assert.Equal("Executed", executed.GetProperty("Status").GetString());
        Assert.Equal(2, executed.GetProperty("crossCertificates").GetArrayLength());
        var crosses = await bench.World.Cross().ListAsync(a.Id);
        Assert.Equal(2, crosses.Count);
        Assert.All(crosses, c => Assert.Equal(ceremonyId, c.History.CeremonyId));
        Assert.Contains(bench.Audit.Entries, e => e.Action == AuditActionType.KeyCeremonyExecuted);
    }

    /// <summary>The mutating endpoints are frozen outside full mode and need step-up bound to the CA.</summary>
    [Theory]
    [InlineData("CrossCertify")]
    [InlineData("WithdrawCrossCertificate")]
    [InlineData("SetCrossInChains")]
    public void Each_cross_certification_endpoint_is_frozen_outside_full_mode_and_needs_step_up_bound_to_the_ca(string method)
    {
        var action = ApiAssembly.TypeNamed(Ns + "AdminCaController").GetMethod(method)!;

        Assert.Equal(ModeOperation.Frozen, action.GetCustomAttribute<ModeGateAttribute>()!.Operation);
        Assert.Contains(action.GetCustomAttributesData(), a => a.AttributeType.Name == "AuthorizeAttribute");
        var stepUp = Assert.Single(action.GetCustomAttributesData(), a => a.AttributeType.Name == "RequireStepUpAttribute");
        Assert.Equal(new object?[] { StepUpOps.RekeyCa, "caId" }, stepUp.ConstructorArguments.Select(a => a.Value).ToArray());
    }

    /// <summary>The cross-certificate list and the candidates read only: no mode gate and no step-up.</summary>
    [Theory]
    [InlineData("GetCrossCertificates")]
    [InlineData("GetCrossCertifyCandidates")]
    public void The_cross_certification_reads_change_nothing_and_need_no_step_up(string method)
    {
        var action = ApiAssembly.TypeNamed(Ns + "AdminCaController").GetMethod(method)!;
        Assert.Null(action.GetCustomAttribute<ModeGateAttribute>());
        Assert.DoesNotContain(action.GetCustomAttributesData(), a => a.AttributeType.Name == "RequireStepUpAttribute");
        Assert.Contains(action.GetCustomAttributesData(), a => a.AttributeType.Name == "AuthorizeAttribute");
    }

    /// <summary>Outside full mode a cross-certification is refused below the request filter too, and nothing is signed.</summary>
    [Fact]
    public async Task A_cross_certification_is_refused_outside_full_mode_below_the_request_filter_too()
    {
        await using var bench = await Bench.CreateAsync();
        var b = await SecondRootAsync(bench);

        await Assert.ThrowsAnyAsync<Exception>(() => CrossCertifyAsync(bench, bench.Admin, b.Id, bench.World.Root.Id, gate: new FixedModeGate(InstanceMode.Restricted)));

        Assert.Empty(await bench.World.Cross().ListAsync(b.Id));
    }
}
