using System.Reflection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// The EST controller refuses an enrollment, before reading it, at a CA whose EST has neither
/// client-certificate nor HTTP authentication on. On the label-less routes it read the first
/// enabled EST row of any CA instead of the default CA's, so another CA's settings decided for the
/// CA that issues: a default CA with no authentication could be passed, and a default CA with
/// authentication refused. It resolves the CA as issuance does now and reads that CA's row.
/// </summary>
public class EstAuthPreconditionTests
{
    /// <summary>
    /// Two CAs with EST enabled: <c>other</c>, written first so an unordered read finds it first,
    /// and <c>main</c>, the default. Only <paramref name="mainHasAuth"/> or its negation has
    /// authentication switched on.
    /// </summary>
    private static ModularCADbContext Seed(bool mainHasAuth)
    {
        var db = InMemoryDbContextFactory.Create();
        var other = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Other", Label = "other", IsEnabled = true, SpaceId = Guid.NewGuid() };
        db.CertificateAuthorities.Add(other);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = other.Id, Protocol = "EST", IsEnabled = true, EstRequireClientCert = !mainHasAuth });
        db.SaveChanges();
        var main = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = "Main", Label = "main", IsDefault = true, IsEnabled = true, SpaceId = Guid.NewGuid() };
        db.CertificateAuthorities.Add(main);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = main.Id, Protocol = "EST", IsEnabled = true, EstHttpAuthEnabled = mainHasAuth });
        db.SaveChanges();
        return db;
    }

    /// <summary>Runs the controller's precondition for <paramref name="caLabel"/>; null means it lets the request through.</summary>
    private static async Task<IActionResult?> PreconditionAsync(ModularCADbContext db, string? caLabel)
        => (await RunAsync(db, caLabel, "EnsureEstAuthConfiguredAsync", signedIn: false)).Result;

    /// <summary>Runs one of the controller's two checks ahead of enrollment and returns its answer with the response it wrote to.</summary>
    private static async Task<(IActionResult? Result, HttpResponse Response)> RunAsync(
        ModularCADbContext db, string? caLabel, string check, bool signedIn)
    {
        var services = new SpaceIsolationMatrixTests.Resolver(db);
        services.Add(typeof(IEstService), InstanceCeremonyEndpointTests.Fake<IEstService>.Create());
        services.Add(typeof(IProtocolAuditService), InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create());
        services.Add(typeof(ICaResolverService), new CaResolverService(db));
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Est.EstController");
        var controller = ActivatorUtilities.CreateInstance(services, type);
        var http = new DefaultHttpContext { RequestServices = services };
        if (signedIn)
            http.User = new System.Security.Claims.ClaimsPrincipal(new System.Security.Claims.ClaimsIdentity(
                [new System.Security.Claims.Claim(System.Security.Claims.ClaimTypes.Name, "device1")], "EstBasic"));
        type.GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
        var method = type.GetMethod(check, BindingFlags.NonPublic | BindingFlags.Instance)!;
        return (await (Task<IActionResult?>)method.Invoke(controller, [caLabel])!, http.Response);
    }

    /// <summary>
    /// A CA whose EST takes a password answers a request with no verified credential 401 and a
    /// Basic challenge, which a client that waits for one needs before it sends its password.
    /// </summary>
    [Fact]
    public async Task A_request_without_a_verified_password_is_challenged_where_est_takes_one()
    {
        using var db = Seed(mainHasAuth: true);

        var (result, response) = await RunAsync(db, "main", "PasswordChallengeAsync", signedIn: false);

        Assert.Equal(401, Assert.IsAssignableFrom<Microsoft.AspNetCore.Mvc.Infrastructure.IStatusCodeActionResult>(result).StatusCode);
        Assert.Equal("Basic realm=\"EST\", charset=\"UTF-8\"", response.Headers.WWWAuthenticate.ToString());
    }

    /// <summary>A verified caller is not challenged, and neither is anyone at a CA whose EST takes client certificates only.</summary>
    [Fact]
    public async Task No_challenge_for_a_verified_caller_or_a_certificate_only_ca()
    {
        using var db = Seed(mainHasAuth: true);
        var verified = await RunAsync(db, "main", "PasswordChallengeAsync", signedIn: true);
        Assert.Null(verified.Result);
        Assert.Equal(0, verified.Response.Headers.WWWAuthenticate.Count);

        using var certificateOnly = Seed(mainHasAuth: false);
        var other = await RunAsync(certificateOnly, "other", "PasswordChallengeAsync", signedIn: false);
        Assert.Null(other.Result);
        Assert.Equal(0, other.Response.Headers.WWWAuthenticate.Count);
    }

    [Fact]
    public async Task Label_less_enrollment_is_refused_when_the_default_ca_has_no_authentication()
    {
        using var db = Seed(mainHasAuth: false);

        var refusal = await PreconditionAsync(db, null);

        Assert.Equal(403, Assert.IsType<ObjectResult>(refusal).StatusCode);
    }

    [Fact]
    public async Task Label_less_enrollment_proceeds_when_the_default_ca_has_authentication()
    {
        using var db = Seed(mainHasAuth: true);

        Assert.Null(await PreconditionAsync(db, null));
    }

    /// <summary>A labelled request is held to the labelled CA's row, as it was.</summary>
    [Fact]
    public async Task A_labelled_enrollment_reads_the_labelled_cas_row()
    {
        using var db = Seed(mainHasAuth: true);

        Assert.Equal(403, Assert.IsType<ObjectResult>(await PreconditionAsync(db, "other")).StatusCode);
        Assert.Null(await PreconditionAsync(db, "main"));
    }
}
