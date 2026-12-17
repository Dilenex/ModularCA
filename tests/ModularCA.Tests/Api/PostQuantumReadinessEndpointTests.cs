using System.Reflection;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Routing;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Who <c>GET /api/v1/admin/post-quantum/readiness</c> answers, and with what. The route's policy
/// is evaluated through the real handler; the action is then driven directly over the in-memory
/// database and the real authorization service. A holder of <c>cert.view</c> on one CA passes
/// the policy and is shown that CA and no instance row; a holder at system scope, or of
/// <c>system.manage</c>, is shown the whole instance; anyone else is refused.
/// </summary>
public sealed class PostQuantumReadinessEndpointTests : IDisposable
{
    private const string ControllerName = "ModularCA.API.Controllers.v1.Admin.AdminPostQuantumReadinessController";
    private const string RoutePath = "/api/v1/admin/post-quantum/readiness";

    private sealed class Caller(Guid? id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User => null;
        public bool IsAuthenticated => id != null;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    private readonly ModularCADbContext _db = InMemoryDbContextFactory.Create();
    private readonly PostQuantumReadinessWorld _world;
    private readonly Guid _caViewer = Guid.NewGuid();
    private readonly Guid _caAuditOnly = Guid.NewGuid();
    private readonly Guid _instanceViewer = Guid.NewGuid();
    private readonly Guid _systemAdmin = Guid.NewGuid();
    private readonly Guid _nobody = Guid.NewGuid();

    public PostQuantumReadinessEndpointTests()
    {
        _world = PostQuantumReadinessWorld.Seed(_db);
        Member(_caViewer, Group("issuing-viewers", Capabilities.CertView, _world.ClassicIssuing, _world.SpaceOne));
        Member(_caAuditOnly, Group("issuing-audit", Capabilities.AuditView, _world.ClassicIssuing, _world.SpaceOne));
        Member(_instanceViewer, Group("instance-viewers", Capabilities.CertView));
        Member(_systemAdmin, Group("instance-admins", Capabilities.SystemManage));
        _db.SaveChanges();
    }

    public void Dispose() => _db.Dispose();

    /// <summary>A group of one CA holding <paramref name="capability"/>, or a system group when no CA is given.</summary>
    private Guid Group(string name, string capability, Guid? caId = null, Guid? spaceId = null)
    {
        var group = new CaGroupEntity
        {
            Id = Guid.NewGuid(), Name = name, DisplayName = name, CertificateAuthorityId = caId, SpaceId = spaceId, IsSystemGroup = caId == null,
        };
        _db.CaGroups.Add(group);
        _db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = group.Id, Capability = capability });
        return group.Id;
    }

    private void Member(Guid userId, Guid groupId)
    {
        _db.Users.Add(new UserEntity { Id = userId, Username = $"user-{userId:N}", Email = $"{userId:N}@example.test" });
        _db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = groupId, UserId = userId });
    }

    private CaGroupAuthorizationService Authorization() => new(_db, NullLogger<CaGroupAuthorizationService>.Instance);

    // ---- the route and its policy ------------------------------------------------------------

    private static (Type Controller, MethodInfo Action) Endpoint()
    {
        var controller = ApiAssembly.TypeNamed(ControllerName);
        return (controller, Assert.Single(controller.GetMethods(BindingFlags.Public | BindingFlags.Instance | BindingFlags.DeclaredOnly)));
    }

    [Fact]
    public void The_report_is_one_get_under_the_ca_auditor_policy_with_no_policy_of_its_own()
    {
        var (controller, action) = Endpoint();

        Assert.Equal("api/v1/admin/post-quantum", Assert.Single(controller.GetCustomAttributes<RouteAttribute>()).Template);
        Assert.Equal("readiness", Assert.Single(action.GetCustomAttributes<HttpMethodAttribute>().OfType<HttpGetAttribute>()).Template);
        Assert.Equal("CaAuditor", Assert.Single(controller.GetCustomAttributes<AuthorizeAttribute>()).Policy);
        Assert.Empty(action.GetCustomAttributes<AuthorizeAttribute>());
        Assert.Empty(action.GetCustomAttributes<AllowAnonymousAttribute>());
        Assert.Equal((Capabilities.CertView, false), PolicyDefinitions.All["CaAuditor"]);
    }

    /// <summary>Evaluates the controller's policy for the route as the handler resolves it: a read that names no CA.</summary>
    private async Task<bool> PolicyAdmits(Guid userId)
    {
        var (capability, systemOnly) = PolicyDefinitions.All[Assert.Single(Endpoint().Controller.GetCustomAttributes<AuthorizeAttribute>()).Policy!];
        var http = new DefaultHttpContext();
        http.Request.Method = HttpMethods.Get;
        http.Request.Path = RoutePath;
        var handler = new CaGroupAuthorizationHandler(Authorization(), new HttpContextAccessor { HttpContext = http }, _db,
            NullLogger<CaGroupAuthorizationHandler>.Instance);
        var user = new ClaimsPrincipal(new ClaimsIdentity([new Claim(ClaimTypes.NameIdentifier, userId.ToString())], "test"));
        var context = new AuthorizationHandlerContext([new CaGroupRequirement(capability, isSystemOnly: systemOnly)], user, null);
        await handler.HandleAsync(context);
        return context.HasSucceeded;
    }

    [Fact]
    public async Task The_policy_admits_a_holder_of_cert_view_on_any_ca_or_the_instance_and_nobody_else()
    {
        Assert.True(await PolicyAdmits(_caViewer));
        Assert.True(await PolicyAdmits(_instanceViewer));
        Assert.True(await PolicyAdmits(_systemAdmin));
        Assert.False(await PolicyAdmits(_caAuditOnly));
        Assert.False(await PolicyAdmits(_nobody));
    }

    // ---- the action --------------------------------------------------------------------------

    private async Task<IActionResult> CallAsync(Guid? caller, Guid? caId = null, Guid? spaceId = null, DateTime? outlives = null)
    {
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(ControllerName), _world.Service(), new Caller(caller), Authorization())!;
        return await (Task<IActionResult>)Endpoint().Action.Invoke(controller, [caId, spaceId, outlives, CancellationToken.None])!;
    }

    private async Task<PostQuantumReadinessReport> ReportAsync(Guid caller, Guid? caId = null, Guid? spaceId = null, DateTime? outlives = null)
        => Assert.IsType<PostQuantumReadinessReport>(Assert.IsType<OkObjectResult>(await CallAsync(caller, caId, spaceId, outlives)).Value);

    [Fact]
    public async Task With_no_caller_the_report_answers_401()
    {
        Assert.IsType<UnauthorizedResult>(await CallAsync(null));
    }

    [Fact]
    public async Task A_holder_of_cert_view_on_one_ca_is_shown_that_ca_and_no_instance_row()
    {
        var report = await ReportAsync(_caViewer);

        Assert.Equal(ReadinessScope.Scoped, report.Scope.Visibility);
        Assert.Equal(_world.ClassicIssuing, Assert.Single(report.Cas.Items).Id);
        Assert.Equal(7, report.Certificates.All.Total);
        Assert.Null(report.InstanceKeys);
        Assert.Null(report.StoredKeys);
        Assert.Null(report.Summary.StoredKeysRsaWrapped);
        Assert.Empty(report.SshCas.Items);

        // Nothing of any other CA is in the document, by id or by name.
        var json = JsonSerializer.Serialize(report, new JsonSerializerOptions(JsonSerializerDefaults.Web));
        foreach (var other in new[] { _world.ClassicRoot, _world.PqRoot, _world.CompositeRoot, _world.SystemSigning, _world.Unreadable, _world.RetiredRoot, _world.SshCa })
            Assert.DoesNotContain(other.ToString(), json, StringComparison.OrdinalIgnoreCase);
        foreach (var name in new[] { "Classic Root CA", "PQ Root CA", "Composite Root CA", "System Signing", "Ops SSH" })
            Assert.DoesNotContain(name, json);

        // Naming another CA or another space narrows the view to nothing; it never widens it.
        var named = await ReportAsync(_caViewer, caId: _world.PqRoot);
        Assert.Empty(named.Cas.Items);
        Assert.Equal(0, named.Certificates.All.Total);
        Assert.Null(named.InstanceKeys);
        var space = await ReportAsync(_caViewer, spaceId: _world.SpaceTwo);
        Assert.Empty(space.Cas.Items);
        Assert.Equal(0, space.Certificates.All.Total);
    }

    [Fact]
    public async Task A_holder_at_system_scope_and_a_system_administrator_are_shown_the_whole_instance()
    {
        foreach (var caller in new[] { _instanceViewer, _systemAdmin })
        {
            var report = await ReportAsync(caller);

            Assert.Equal(ReadinessScope.Instance, report.Scope.Visibility);
            Assert.Equal(6, report.Cas.Total);
            Assert.Equal(14, report.Certificates.All.Total);
            Assert.NotNull(report.InstanceKeys);
            Assert.Equal(1, report.StoredKeys!.RsaWrapped);
            Assert.Equal(3, report.SshCas.Total);
        }

        var narrowed = await ReportAsync(_instanceViewer, spaceId: _world.SpaceTwo, outlives: new DateTime(2030, 6, 1));
        Assert.Equal(["Composite Root CA", "PQ Root CA"], narrowed.Cas.Items.Select(ca => ca.Name));
        // Of the four certificates of that space, P2 and C1 are still valid after 1 June 2030.
        Assert.Equal((4, 2), (narrowed.Certificates.All.Total, narrowed.Certificates.All.AfterReferenceDate));
        Assert.Equal("request", narrowed.Certificates.ReferenceSource);
    }

    /// <summary>A caller the policy would refuse gets nothing from the action either, if it were ever reached.</summary>
    [Fact]
    public async Task A_caller_with_no_grant_is_shown_nothing()
    {
        foreach (var caller in new[] { _nobody, _caAuditOnly })
        {
            var report = await ReportAsync(caller);

            Assert.Equal(ReadinessScope.Scoped, report.Scope.Visibility);
            Assert.Empty(report.Cas.Items);
            Assert.Equal(0, report.Certificates.All.Total);
            Assert.Null(report.InstanceKeys);
            Assert.Null(report.StoredKeys);
        }
    }

    // ---- the contract ------------------------------------------------------------------------

    /// <summary>
    /// The field names of schema version 2, as the API writes them: those of version 1 and the
    /// PQC Only group. A name may be added; a test that fails here because one was renamed or
    /// removed means the version has to change.
    /// </summary>
    [Fact]
    public async Task The_document_carries_the_field_names_of_schema_version_3()
    {
        var json = JsonSerializer.Serialize(await ReportAsync(_instanceViewer), new JsonSerializerOptions(JsonSerializerDefaults.Web));
        using var document = JsonDocument.Parse(json);
        var root = document.RootElement;
        static string[] Names(JsonElement element) => element.EnumerateObject().Select(p => p.Name).ToArray();
        string[] counts = ["total", "within1Year", "oneToThreeYears", "beyond3Years", "afterReferenceDate"];

        Assert.Equal(3, root.GetProperty("schemaVersion").GetInt32());
        Assert.Equal(
            ["schemaVersion", "generatedAt", "scope", "summary", "cas", "certificates", "storedKeys", "instanceKeys", "sshCas", "protocols", "algorithmPolicy", "pqcOnly"],
            Names(root));
        Assert.Equal(["basis", "anyOn", "scopes", "consoleCertificate", "breachScan"], Names(root.GetProperty("pqcOnly")));
        Assert.Equal(
            ["spaceId", "name", "on", "since", "source", "stoppedCaCount", "stoppedCas", "classicalBeforeMode", "classicalBeforeModeLastExpiry",
             "breaches", "breachItems"],
            Names(root.GetProperty("pqcOnly").GetProperty("scopes")[0]));
        Assert.Equal(["basis", "enabled", "lastRunAt"], Names(root.GetProperty("pqcOnly").GetProperty("breachScan")));
        Assert.Equal(["visibility", "caId", "spaceId"], Names(root.GetProperty("scope")));
        Assert.Equal(
            ["casClassical", "casPostQuantum", "casComposite", "casUnknown", "liveCertificatesClassical", "liveCertificatesPostQuantum",
             "liveCertificatesUnknown", "classicalCertificatesBeyond3Years", "storedKeysRsaWrapped"],
            Names(root.GetProperty("summary")));
        Assert.Equal(["basis", "total", "classical", "postQuantum", "composite", "unknown", "items"], Names(root.GetProperty("cas")));
        Assert.Equal(
            ["id", "name", "label", "spaceId", "kind", "isSystemSigning", "enabled", "keyAlgorithm", "family", "postQuantumHalf", "classicalHalf",
             "signedByAlgorithm", "signedByFamily", "notAfter", "liveCertificates", "keyStorage"],
            Names(root.GetProperty("cas").GetProperty("items")[0]));
        Assert.Equal(
            ["basis", "oneYearFrom", "threeYearsFrom", "referenceDate", "referenceSource", "all", "classical", "postQuantum", "unknown",
             "bySubjectKey", "bySigningAlgorithm", "byFamily", "byKeyAndSigner"],
            Names(root.GetProperty("certificates")));
        Assert.Equal(counts, Names(root.GetProperty("certificates").GetProperty("all")));
        Assert.Equal(["algorithm", "family", "postQuantumHalf", "classicalHalf", .. counts],
            Names(root.GetProperty("certificates").GetProperty("bySubjectKey")[0]));
        Assert.Equal(["subjectKeyFamily", "signedByFamily", "exposure", .. counts], Names(root.GetProperty("certificates").GetProperty("byFamily")[0]));
        Assert.Equal(
            ["algorithm", "family", "postQuantumHalf", "classicalHalf", "signedByAlgorithm", "signedByFamily", "signedByPostQuantumHalf", "signedByClassicalHalf",
             "exposure", .. counts],
            Names(root.GetProperty("certificates").GetProperty("byKeyAndSigner")[0]));
        Assert.Equal(["basis", "awaitingRewrap", "onCertificates", "onRequests", "rsaWrapped", "wrapNotKnown"], Names(root.GetProperty("storedKeys")));
        Assert.Equal(["basis", "items", "sealedSecrets"], Names(root.GetProperty("instanceKeys")));
        Assert.Equal(["key", "algorithm", "family", "signedByAlgorithm", "signedByFamily", "notAfter", "inUse", "source", "restsOnIt"],
            Names(root.GetProperty("instanceKeys").GetProperty("items")[0]));
        Assert.Equal(["basis", "onRecord", "underSignerKeyAlone"], Names(root.GetProperty("instanceKeys").GetProperty("sealedSecrets")));
        Assert.Equal(["basis", "total", "classical", "items"], Names(root.GetProperty("sshCas")));
        Assert.Equal(["keyType", "algorithm", "family", "count", "enabled"], Names(root.GetProperty("sshCas").GetProperty("items")[0]));
        Assert.Equal(["basis", "items"], Names(root.GetProperty("protocols")));
        Assert.Equal(["key", "name", "classicalBecause", "waitsOn", "state", "count", "countOf", "tlsSessions"],
            Names(root.GetProperty("protocols").GetProperty("items")[0]));
        Assert.Equal(["basis", "enforced", "rules", "earliestClassicalSunset", "certificatesOutlivingClassicalSunset"], Names(root.GetProperty("algorithmPolicy")));
        // "scope" was added with the rule scopes (0.4.7): a field added within the schema version.
        Assert.Equal(["kind", "algorithm", "family", "date", "scope", "inEffect", "liveCertificatesAfter"],
            Names(root.GetProperty("algorithmPolicy").GetProperty("rules")[0]));

        // Counts are numbers, and a family is one of five words.
        Assert.Equal(JsonValueKind.Number, root.GetProperty("certificates").GetProperty("all").GetProperty("total").ValueKind);
        Assert.Equal(JsonValueKind.Number, root.GetProperty("summary").GetProperty("casClassical").ValueKind);
        string[] families = ["classical", "postQuantum", "composite", "symmetric", "unknown"];
        Assert.All(root.GetProperty("cas").GetProperty("items").EnumerateArray(), ca => Assert.Contains(ca.GetProperty("family").GetString(), families));
        Assert.All(root.GetProperty("instanceKeys").GetProperty("items").EnumerateArray(), key => Assert.Contains(key.GetProperty("family").GetString(), families));
    }
}
