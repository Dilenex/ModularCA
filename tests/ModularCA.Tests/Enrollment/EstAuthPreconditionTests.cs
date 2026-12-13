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
    {
        var services = new SpaceIsolationMatrixTests.Resolver(db);
        services.Add(typeof(IEstService), InstanceCeremonyEndpointTests.Fake<IEstService>.Create());
        services.Add(typeof(IProtocolAuditService), InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create());
        services.Add(typeof(ICaResolverService), new CaResolverService(db));
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Est.EstController");
        var controller = ActivatorUtilities.CreateInstance(services, type);
        type.GetProperty("ControllerContext")!.SetValue(controller,
            new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = services } });
        var method = type.GetMethod("EnsureEstAuthConfiguredAsync", BindingFlags.NonPublic | BindingFlags.Instance)!;
        return await (Task<IActionResult?>)method.Invoke(controller, [caLabel])!;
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
