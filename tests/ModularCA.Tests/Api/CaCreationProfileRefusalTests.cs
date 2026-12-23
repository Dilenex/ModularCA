using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using System.Threading.Channels;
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
using ModularCA.Core.Authorization;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// A new CA issues its timestamp signer and OCSP responder certificates under two built-in
/// profiles the operator did not choose. When one does not allow the new CA's algorithm, both
/// create endpoints and the execution of a ceremony answer 400, name the certificate and the
/// profile, and say what to change; the request log and the network audit record that 400.
/// </summary>
public sealed class CaCreationProfileRefusalTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";
    private const string Tsa = "TSA Certificate Profile";
    private const string Ocsp = "OCSP Responder Certificate Profile";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "operator" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private static IDistributedCache NewCache() => new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));

    private static DefaultHttpContext Http(Guid actor)
    {
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity([new Claim("sub", actor.ToString())], "test")),
            RequestServices = new ServiceCollection().AddSingleton<ICurrentUserService>(new CurrentUserStub(actor)).BuildServiceProvider(),
        };
        http.Items["IsSystemAdmin"] = true;
        http.Response.Body = new MemoryStream();
        SpaceFence.Store(http, SpaceFence.Of([], instanceScope: true, isSystemAdmin: true));
        return http;
    }

    private static object Controller(string name, HttpContext http, params object?[] args)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + name), args)!;
        controller.GetType().GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
        return controller;
    }

    private static object CaController(NameConstraintIssuanceTests.IssuanceWorld w, HttpContext http, Guid actor, RecordingAuditService audit)
        => Controller("AdminCaController", http,
            null, new CurrentUserStub(actor), w.Db, audit, w.Creation, NewCache(), new RecordingAlertService(),
            AllowAll(), new KeyCeremonyService(w.Db, audit), null, null);

    private static ICaGroupAuthorizationService AllowAll() => AllowingAuthorization.Create();

    /// <summary>Answers true to every capability question.</summary>
    public class AllowingAuthorization : DispatchProxy
    {
        public static ICaGroupAuthorizationService Create() => Create<ICaGroupAuthorizationService, AllowingAuthorization>();

        protected override object? Invoke(MethodInfo? method, object?[]? args)
            => method!.ReturnType == typeof(Task<bool>) ? Task.FromResult(true)
             : method.ReturnType == typeof(Task) ? Task.CompletedTask
             : throw new NotSupportedException(method.Name);
    }

    private static object Body(string typeName, params (string Name, object? Value)[] props)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + typeName))!;
        foreach (var (name, value) in props)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    /// <summary>
    /// Runs <paramref name="action"/> beneath the refusal middleware, the network audit and the
    /// refusal middleware again, as the startup orders them, and returns the answer.
    /// </summary>
    private static async Task<(int Status, JsonElement Body)> AnswerAsync(HttpContext http, Func<Task<IActionResult>> action)
    {
        RequestDelegate endpoint = async _ =>
        {
            var result = Assert.IsAssignableFrom<ObjectResult>(await action());
            http.Response.StatusCode = result.StatusCode ?? 200;
            await http.Response.WriteAsync(JsonSerializer.Serialize(result.Value));
        };
        var pipeline = Refusals(NetworkAudit(Refusals(endpoint)));
        await pipeline(http);
        http.Response.Body.Position = 0;
        using var body = await JsonDocument.ParseAsync(http.Response.Body);
        return (http.Response.StatusCode, body.RootElement.Clone());
    }

    private static RequestDelegate Refusals(RequestDelegate next)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.RequestValidationMiddleware");
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null);
        return Middleware(type, next, logger);
    }

    private static RequestDelegate NetworkAudit(RequestDelegate next)
        => Middleware(ApiAssembly.TypeNamed("ModularCA.API.Middleware.RequestAuditMiddleware"), next,
            new SystemConfig { NetworkAudit = { Enabled = true, LogAllRequests = true, ExcludePaths = [] } });

    private static RequestDelegate Middleware(Type type, RequestDelegate next, object? second)
    {
        var middleware = Activator.CreateInstance(type, next, second)!;
        return http => (Task)type.GetMethod("InvokeAsync")!.Invoke(middleware, [http])!;
    }

    /// <summary>The status the network audit queued for <paramref name="path"/>.</summary>
    private static int AuditedStatus(string path)
    {
        var channel = (Channel<AuditNetworkEntity>)typeof(AuditNetworkDrainService)
            .GetField("_channel", BindingFlags.NonPublic | BindingFlags.Static)!.GetValue(null)!;
        var found = new List<AuditNetworkEntity>();
        while (channel.Reader.TryRead(out var row))
            if (row.RequestPath == path) found.Add(row);
        return Assert.Single(found).StatusCode;
    }

    private static void PostQuantumOnly(NameConstraintIssuanceTests.IssuanceWorld w, string profileName)
    {
        w.Db.CertProfiles.Single(p => p.Name == profileName).AllowedSignatureAlgorithms = "[\"ML-DSA-65\",\"ML-DSA-87\"]";
        w.Db.SaveChanges();
    }

    private static void AssertNamesTheProfile(string message, string remediation, string caName, string profileName)
    {
        var certificate = profileName == Tsa ? "timestamp signer" : "OCSP responder";
        Assert.Equal($"The {certificate} certificate of the CA \"{caName}\" is issued under the certificate profile \"{profileName}\", "
            + "which does not allow the signature algorithm \"SHA256withECDSA\". Allowed: ML-DSA-65, ML-DSA-87.", message);
        Assert.Equal($"Add SHA256withECDSA to the signature algorithms of the certificate profile \"{profileName}\" (Profiles, Certificate), then try again.", remediation);
    }

    [Theory]
    [InlineData("root", Tsa)]
    [InlineData("root", Ocsp)]
    [InlineData("intermediate", Tsa)]
    [InlineData("intermediate", Ocsp)]
    public async Task A_creation_refused_by_a_service_certificate_profile_is_a_400_that_names_it(string kind, string profileName)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var parent = kind == "root" ? null : await w.CreateRootAsync("Refusal Parent", null, null);
        PostQuantumOnly(w, profileName);
        var actor = Guid.NewGuid();
        var http = Http(actor);
        http.Request.Path = $"/api/v1/admin/authorities/create-{kind}-{Guid.NewGuid():N}";
        var audit = new RecordingAuditService();
        var controller = CaController(w, http, actor, audit);
        const string name = "Refused CA";
        var (method, body) = kind == "root"
            ? ("CreateRoot", Body("CreateRootCaRequest", ("SubjectCN", name), ("SpaceId", (Guid?)w.SpaceId), ("KeyAlgorithm", "ECDSA"), ("KeySize", 384)))
            : ("CreateIntermediate", Body("CreateIntermediateCaRequest", ("SubjectCN", name), ("SpaceId", (Guid?)w.SpaceId), ("ParentCaId", parent!.Id), ("KeyAlgorithm", "ECDSA"), ("KeySize", 384)));

        var (status, answer) = await AnswerAsync(http, () => (Task<IActionResult>)controller.GetType().GetMethod(method)!.Invoke(controller, [body])!);

        Assert.Equal(400, status);
        Assert.Equal(400, answer.GetProperty("status").GetInt32());
        Assert.Equal(ErrorCodes.KeyParametersNotPermitted, answer.GetProperty("code").GetString());
        AssertNamesTheProfile(answer.GetProperty("detail").GetString()!, answer.GetProperty("remediation").GetString()!, name, profileName);
        Assert.Equal(["ML-DSA-65", "ML-DSA-87"], answer.GetProperty("allowed").EnumerateArray().Select(a => a.GetString()));
        Assert.Equal(400, AuditedStatus(http.Request.Path));
    }

    [Theory]
    [InlineData("root", Tsa)]
    [InlineData("intermediate", Ocsp)]
    public async Task Executing_a_ceremony_refused_the_same_way_is_a_400_and_the_ceremony_stays_approved(string kind, string profileName)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var parent = kind == "root" ? null : await w.CreateRootAsync("Refusal Parent", null, null);
        PostQuantumOnly(w, profileName);
        var actor = Guid.NewGuid();
        var ceremony = new KeyCeremonyEntity
        {
            Id = Guid.NewGuid(), OperationType = kind == "root" ? "CreateRootCA" : "CreateIntermediateCA", Description = "refused", TargetEntityId = "",
            InitiatedByUserId = actor, InitiatedByUsername = "operator", RequiredApprovals = 0, Status = "Approved",
            CreatedAt = DateTime.UtcNow, ExpiresAt = DateTime.UtcNow.AddHours(12), ApprovalsJson = "[]", SpaceId = w.SpaceId,
            ParametersJson = JsonSerializer.Serialize(new KeyCeremonyParameters
            {
                SubjectCN = "Refused CA", KeyAlgorithm = "ECDSA", KeySize = 384, ValidityYears = 3, SpaceId = w.SpaceId, ParentCaId = parent?.Id,
            }),
        };
        w.Db.KeyCeremonies.Add(ceremony);
        w.Db.SaveChanges();
        var audit = new RecordingAuditService();
        var cache = NewCache();
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{actor}:{StepUpOps.ExecuteCeremony}:{ceremony.Id}", token);
        var controller = Controller("AdminKeyCeremonyController", Http(actor),
            new KeyCeremonyService(w.Db, audit), new CurrentUserStub(actor), audit, cache, new RecordingAlertService(), w.Creation, w.Db,
            AllowAll(), null, null, null, null);

        var result = await (Task<IActionResult>)controller.GetType().GetMethod("Execute")!.Invoke(controller, [ceremony.Id, token])!;

        var refused = Assert.IsType<BadRequestObjectResult>(result);
        var answer = JsonSerializer.SerializeToElement(refused.Value);
        Assert.Equal(ErrorCodes.KeyParametersNotPermitted, answer.GetProperty("code").GetString());
        AssertNamesTheProfile(answer.GetProperty("error").GetString()!, answer.GetProperty("remediation").GetString()!, "Refused CA", profileName);
        Assert.Equal("Approved", w.Db.KeyCeremonies.AsNoTracking().Single(c => c.Id == ceremony.Id).Status);
    }

    [Theory]
    [InlineData("Key algorithm", "RSA", "key algorithms")]
    [InlineData("Key size", "3072", "key sizes")]
    [InlineData("Signature algorithm", "SHA256withRSAandMGF1", "signature algorithms")]
    public void The_restated_refusal_names_the_list_and_an_inherited_profile_too(string parameter, string value, string list)
    {
        var refusal = new ProfileValidationException(parameter, value, [], ProfileValidationException.CertificateProfileKind)
            .ForServiceCertificate("CMP signer", "Example CA", "Own Profile", inherits: true);

        Assert.Equal(400, refusal.Status);
        Assert.Equal(parameter, refusal.Parameter);
        Assert.Contains($"\"{value}\". Allowed: (none configured).", refusal.Message);
        Assert.Equal($"Add {value} to the {list} of the certificate profile \"Own Profile\" (Profiles, Certificate), and of the profile it inherits from, then try again.", refusal.Remediation);
    }

    [Fact]
    public void The_refusal_middleware_also_runs_inside_the_request_log_and_the_network_audit()
    {
        var repo = AppContext.BaseDirectory;
        while (!File.Exists(Path.Combine(repo, "ModularCA.sln"))) repo = Path.GetDirectoryName(repo)!;
        var startup = File.ReadAllText(Path.Combine(repo, "ModularCA.API", "StartModularCA.cs"));
        const string refusals = "app.UseMiddleware<ModularCA.API.Middleware.RequestValidationMiddleware>();";
        var audit = startup.IndexOf("app.UseMiddleware<ModularCA.API.Middleware.RequestAuditMiddleware>();", StringComparison.Ordinal);

        Assert.InRange(startup.IndexOf(refusals, StringComparison.Ordinal), 1, audit);
        Assert.InRange(startup.LastIndexOf(refusals, StringComparison.Ordinal),
            startup.IndexOf("app.UseSerilogRequestLogging(", StringComparison.Ordinal), startup.IndexOf("app.UseRouting();", StringComparison.Ordinal));
    }
}
