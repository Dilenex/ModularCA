using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// "A disabled CA stops issuing, but continues responding and revoking through the protocols it has
/// enabled." At a CA that is disabled, or in a disabled space, the ACME filter lets revocation, account
/// upkeep and reads of existing orders, authorizations and certificates through, on the labelled and
/// label-less routes alike, and refuses new accounts, new orders, finalization and challenge responses
/// saying the CA is not issuing. ACME switched off for the CA refuses everything.
/// </summary>
public class AcmeOutOfServiceTests
{
    public enum State { Enabled, Disabled, SpaceDisabled }

    private sealed class FixedJws(Guid? accountId) : IAcmeJwsService
    {
        public Task<AcmeJwsPayload> ParseAndVerifyAsync(string rawBody, string requestUrl)
            => Task.FromResult(new AcmeJwsPayload { AccountId = accountId, Kid = accountId == null ? null : $"https://ca.example/acme/account/{accountId}" });
        public string ComputeThumbprint(string jwkJson) => "thumb";
        public void VerifySignature(string protectedB64, string payloadB64, string signatureB64, string jwkJson) { }
    }

    private sealed class Nonces : IAcmeNonceService
    {
        public Task<string> GenerateAsync() => Task.FromResult("nonce");
        public Task<bool> ConsumeAsync(string nonce) => Task.FromResult(true);
        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> HasExpiredNoncesAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    /// <summary>A default CA with ACME on, in a space, in <paramref name="state"/>; and an account bound to it.</summary>
    private static (ModularCADbContext Db, CertificateAuthorityEntity Ca, Guid Account) Seed(State state, bool acmeOn = true)
    {
        var db = InMemoryDbContextFactory.Create();
        var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Branch", Slug = "branch", IsEnabled = state != State.SpaceDisabled };
        var ca = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "Branch CA", Label = "branch", IsDefault = true, SpaceId = space.Id, IsEnabled = state != State.Disabled,
        };
        db.Spaces.Add(space);
        db.CertificateAuthorities.Add(ca);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "ACME", IsEnabled = acmeOn });
        var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = Guid.NewGuid().ToString("N"), CertificateAuthorityId = ca.Id };
        db.AcmeAccounts.Add(account);
        db.SaveChanges();
        return (db, ca, account.Id);
    }

    /// <summary>
    /// Runs the real filter for a request signed by <paramref name="accountId"/> (an inline jwk when
    /// null) on the route with <paramref name="routeLabel"/>, for an action that a CA out of service
    /// still answers when <paramref name="servedOutOfService"/>. Returns the refusal, or null.
    /// </summary>
    private static async Task<ObjectResult?> RunAsync(ModularCADbContext db, Guid? accountId, string? routeLabel,
        bool servedOutOfService, bool newAccount = false)
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = "ca.example";
        var type = ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeJwsActionFilter");
        var filter = (IAsyncActionFilter)Activator.CreateInstance(type,
            new FixedJws(accountId), new Nonces(), new AcmeAccountService(db), new CaResolverService(db), db, config, newAccount, accountId == null)!;

        var http = new DefaultHttpContext { RequestServices = new ServiceCollection().AddSingleton(db).BuildServiceProvider() };
        http.Request.ContentType = "application/jose+json";
        if (routeLabel != null)
            http.Request.RouteValues["caLabel"] = routeLabel;
        var descriptor = new ActionDescriptor
        {
            EndpointMetadata = servedOutOfService
                ? [Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeServedOutOfServiceAttribute"))!]
                : [],
        };
        var action = new ActionContext(http, new RouteData(), descriptor);
        var executing = new ActionExecutingContext(action, new List<IFilterMetadata>(), new Dictionary<string, object?>(), controller: new object());
        var ran = false;
        await filter.OnActionExecutionAsync(executing, () =>
        {
            ran = true;
            return Task.FromResult(new ActionExecutedContext(action, new List<IFilterMetadata>(), new object()));
        });
        return ran ? null : Assert.IsType<ObjectResult>(executing.Result);
    }

    private static void AssertNotIssuing(ObjectResult? refusal)
    {
        Assert.NotNull(refusal);
        Assert.Equal(403, refusal!.StatusCode);
        var problem = Assert.IsType<AcmeErrorResponse>(refusal.Value);
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", problem.Type);
        Assert.Equal(CaServiceRule.NotIssuing, problem.Detail);
    }

    [Theory]
    [InlineData(State.Disabled, "branch")]
    [InlineData(State.Disabled, null)]
    [InlineData(State.SpaceDisabled, "branch")]
    [InlineData(State.SpaceDisabled, null)]
    public async Task Revocation_and_reads_pass_and_issuance_is_refused_saying_the_ca_is_not_issuing(State state, string? routeLabel)
    {
        var (db, _, account) = Seed(state);

        // revoke-cert by the account, and by the certificate's own key (an inline jwk, labelled route).
        Assert.Null(await RunAsync(db, account, routeLabel, servedOutOfService: true));
        if (routeLabel != null)
            Assert.Null(await RunAsync(db, null, routeLabel, servedOutOfService: true));

        // new-order, finalize, a challenge response.
        AssertNotIssuing(await RunAsync(db, account, routeLabel, servedOutOfService: false));
        // new-account.
        if (routeLabel != null)
            AssertNotIssuing(await RunAsync(db, null, routeLabel, servedOutOfService: false, newAccount: true));
    }

    [Theory]
    [InlineData(State.Disabled)]
    [InlineData(State.SpaceDisabled)]
    public async Task Once_back_in_service_the_ca_issues_again(State state)
    {
        var (db, ca, account) = Seed(state);
        var row = db.CertificateAuthorities.Single(c => c.Id == ca.Id);
        row.IsEnabled = true;
        db.Spaces.Single(s => s.Id == ca.SpaceId).IsEnabled = true;
        db.SaveChanges();

        Assert.Null(await RunAsync(db, account, "branch", servedOutOfService: false));
    }

    [Theory]
    [InlineData(State.Enabled)]
    [InlineData(State.Disabled)]
    [InlineData(State.SpaceDisabled)]
    public async Task Acme_switched_off_for_the_ca_refuses_revocation_too(State state)
    {
        var (db, _, account) = Seed(state, acmeOn: false);

        var refusal = await RunAsync(db, account, "branch", servedOutOfService: true);

        Assert.NotNull(refusal);
        Assert.Equal(403, refusal!.StatusCode);
        Assert.Contains("ACME is not enabled", Assert.IsType<AcmeErrorResponse>(refusal.Value).Detail);
    }

    /// <summary>Posts new-account with the given payload to the real action, as the filter hands it over.</summary>
    private static async Task<ObjectResult> NewAccountAsync(ModularCADbContext db, CertificateAuthorityEntity ca, string thumbprint, object payload)
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = "ca.example";
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeAccountController");
        var controller = Activator.CreateInstance(type, new AcmeAccountService(db), new AcmeJwsService(null!, null!), db, config,
            new RecordingAuditService(), ModularCA.Tests.Api.InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create())!;
        var http = new DefaultHttpContext();
        http.Request.RouteValues["caLabel"] = ca.Label;
        http.Items["AcmeJws"] = new AcmeJwsPayload
        {
            Jwk = System.Text.Json.JsonDocument.Parse("{\"kty\":\"EC\"}").RootElement.Clone(),
            JwkThumbprint = thumbprint,
            Payload = System.Text.Json.JsonSerializer.Serialize(payload),
        };
        http.Items[(string)ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeJwsActionFilter").GetField("AddressedCaItem")!.GetValue(null)!] = ca;
        type.GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
        return Assert.IsAssignableFrom<ObjectResult>(await (Task<IActionResult>)type.GetMethod("NewAccount")!.Invoke(controller, null)!);
    }

    /// <summary>
    /// onlyReturnExisting is a lookup: at a CA out of service the filter lets it through, the action
    /// returns an account already registered there, and creates or binds nothing. A registration is refused.
    /// </summary>
    [Theory]
    [InlineData(State.Disabled)]
    [InlineData(State.SpaceDisabled)]
    public async Task Only_return_existing_is_answered_and_creates_nothing(State state)
    {
        var (db, ca, account) = Seed(state);
        var registered = db.AcmeAccounts.Single(a => a.Id == account);
        var unbound = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = Guid.NewGuid().ToString("N"), CertificateAuthorityId = null };
        db.AcmeAccounts.Add(unbound);
        db.SaveChanges();
        var before = db.AcmeAccounts.Count();

        // The filter: onlyReturnExisting passes, a registration is refused.
        Assert.Null(await RunNewAccountFilterAsync(db, new { onlyReturnExisting = true }));
        AssertNotIssuing(await RunNewAccountFilterAsync(db, new { termsOfServiceAgreed = true }));

        // The action: the registered account is returned; an unknown key is not created; an
        // unbound account is not bound.
        Assert.Equal(200, (await NewAccountAsync(db, ca, registered.JwkThumbprint, new { onlyReturnExisting = true })).StatusCode);
        Assert.Equal(400, (await NewAccountAsync(db, ca, Guid.NewGuid().ToString("N"), new { onlyReturnExisting = true })).StatusCode);
        AssertNotIssuing(await NewAccountAsync(db, ca, unbound.JwkThumbprint, new { onlyReturnExisting = true }));
        AssertNotIssuing(await NewAccountAsync(db, ca, Guid.NewGuid().ToString("N"), new { termsOfServiceAgreed = true }));

        db.ChangeTracker.Clear();
        Assert.Equal(before, db.AcmeAccounts.Count());
        Assert.Null(db.AcmeAccounts.Single(a => a.Id == unbound.Id).CertificateAuthorityId);
    }

    /// <summary>Runs the filter for an inline-jwk new-account with <paramref name="payload"/>, with new-account's own attributes.</summary>
    private static async Task<ObjectResult?> RunNewAccountFilterAsync(ModularCADbContext db, object payload)
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = "ca.example";
        var filterType = ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeJwsActionFilter");
        var json = System.Text.Json.JsonSerializer.Serialize(payload);
        var filter = (IAsyncActionFilter)Activator.CreateInstance(filterType,
            new PayloadJws(json), new Nonces(), new AcmeAccountService(db), new CaResolverService(db), db, config, true, true)!;
        var action = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeAccountController").GetMethod("NewAccount")!;
        var http = new DefaultHttpContext();
        http.Request.ContentType = "application/jose+json";
        http.Request.RouteValues["caLabel"] = "branch";
        var context = new ActionContext(http, new RouteData(), new ActionDescriptor { EndpointMetadata = [.. action.GetCustomAttributes(true)] });
        var executing = new ActionExecutingContext(context, new List<IFilterMetadata>(), new Dictionary<string, object?>(), controller: new object());
        var ran = false;
        await filter.OnActionExecutionAsync(executing, () =>
        {
            ran = true;
            return Task.FromResult(new ActionExecutedContext(context, new List<IFilterMetadata>(), new object()));
        });
        return ran ? null : Assert.IsType<ObjectResult>(executing.Result);
    }

    /// <summary>An inline-jwk JWS carrying <paramref name="payload"/>.</summary>
    private sealed class PayloadJws(string payload) : IAcmeJwsService
    {
        public Task<AcmeJwsPayload> ParseAndVerifyAsync(string rawBody, string requestUrl)
            => Task.FromResult(new AcmeJwsPayload { Payload = payload, JwkThumbprint = "new-key" });
        public string ComputeThumbprint(string jwkJson) => "thumb";
        public void VerifySignature(string protectedB64, string payloadB64, string signatureB64, string jwkJson) { }
    }

    /// <summary>The actions a CA out of service answers, and only those, carry the marker.</summary>
    [Fact]
    public void Exactly_revocation_account_upkeep_and_reads_are_marked()
    {
        var marker = ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeServedOutOfServiceAttribute");
        var marked = ApiAssembly.ControllerTypes()
            .Where(t => t.Namespace == "ModularCA.API.Controllers.v1.Acme")
            .SelectMany(t => t.GetMethods().Where(m => m.GetCustomAttributes(marker, false).Length > 0).Select(m => $"{t.Name}.{m.Name}"))
            .Order(StringComparer.Ordinal)
            .ToArray();

        Assert.Equal(
        [
            "AcmeAccountController.KeyChange",
            "AcmeAccountController.NewAccount",
            "AcmeAccountController.UpdateAccount",
            "AcmeChallengeController.GetAuthorization",
            "AcmeOrderController.DownloadCertificate",
            "AcmeOrderController.GetOrder",
            "AcmeOrderController.RevokeCert",
        ], marked);
    }
}
