using Microsoft.AspNetCore.Mvc;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The ACME directory asked for without a CA label: it is the default CA's, as new-account
/// resolves it, rather than that of a CA labeled "default".
/// </summary>
public sealed class AcmeDirectoryDefaultCaTests
{
    private static void AddCa(ModularCADbContext db, string label, bool isDefault, bool acme)
    {
        var ca = new CertificateAuthorityEntity { Id = Guid.NewGuid(), Name = label, Label = label, Type = "Root", IsEnabled = true, IsDefault = isDefault };
        db.CertificateAuthorities.Add(ca);
        db.CaProtocolConfigs.Add(new CaProtocolConfigEntity { CaId = ca.Id, Protocol = "ACME", IsEnabled = acme });
        db.SaveChanges();
    }

    private static async Task<IActionResult> DirectoryAsync(ModularCADbContext db, string? label)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeDirectoryController");
        var config = new SystemConfig();
        config.Https.PublicDomain = "pki.example.test";
        var controller = type.GetConstructors().Single().Invoke([null, config, db]);
        return await (Task<IActionResult>)type.GetMethod("GetDirectory")!.Invoke(controller, [label])!;
    }

    /// <summary>No label gives the default CA, and the addresses name it.</summary>
    [Fact]
    public async Task Without_a_label_the_directory_is_the_default_cas()
    {
        using var db = InMemoryDbContextFactory.Create();
        AddCa(db, "a-root", isDefault: false, acme: true);
        AddCa(db, "issuing", isDefault: true, acme: true);

        var directory = Assert.IsType<AcmeDirectoryResponse>(Assert.IsType<OkObjectResult>(await DirectoryAsync(db, null)).Value);

        Assert.EndsWith("/acme/issuing/new-order", directory.NewOrder);
        Assert.EndsWith("/acme/issuing/new-nonce", directory.NewNonce);
    }

    /// <summary>A default CA that does not serve ACME is refused; another CA does not stand in.</summary>
    [Fact]
    public async Task A_default_ca_without_acme_is_refused()
    {
        using var db = InMemoryDbContextFactory.Create();
        AddCa(db, "other", isDefault: false, acme: true);
        AddCa(db, "issuing", isDefault: true, acme: false);

        Assert.IsType<NotFoundObjectResult>(await DirectoryAsync(db, null));
        Assert.IsType<OkObjectResult>(await DirectoryAsync(db, "other"));
        Assert.IsType<NotFoundObjectResult>(await DirectoryAsync(db, "default"));
    }
}
