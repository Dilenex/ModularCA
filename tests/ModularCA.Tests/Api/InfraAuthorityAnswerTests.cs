using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// <c>GET /api/v1/integration/infra/authorities</c> and <c>.../authorities/{label}</c>, serialized
/// with the host's own MVC JSON options. Their object carried both <c>id</c> (the label) and the
/// CA's GUID as <c>Id</c>; camelCase makes both <c>id</c>, and System.Text.Json refuses the
/// collision, so both actions answered 500. <c>id</c> stays the label, the lookup key the
/// integration's data sources use, and the GUID is <c>caId</c>.
/// </summary>
public sealed class InfraAuthorityAnswerTests
{
    private static JsonSerializerOptions MvcJson()
    {
        var services = new ServiceCollection().AddLogging();
        services.AddControllers().AddJsonOptions(o =>
            ApiAssembly.TypeNamed("ModularCA.API.Json.ApiJsonOptions").GetMethod("Apply")!.Invoke(null, [o.JsonSerializerOptions]));
        return services.BuildServiceProvider().GetRequiredService<IOptions<JsonOptions>>().Value.JsonSerializerOptions;
    }

    private static async Task<(JsonElement Answer, CertificateAuthorityEntity Labeled, CertificateAuthorityEntity Unlabeled)> CallAsync(string action, params object?[] args)
    {
        var db = InMemoryDbContextFactory.Create();
        var labeled = new CertificateAuthorityEntity { Name = "Issuing CA", Label = "issuing", Type = "Intermediate", IsEnabled = true };
        var unlabeled = new CertificateAuthorityEntity { Name = "Old CA", Label = null, Type = "Root", IsEnabled = true };
        db.CertificateAuthorities.AddRange(labeled, unlabeled);
        await db.SaveChangesAsync();
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.InfraController");
        var controller = Activator.CreateInstance(type, null, null, null, null, null, null, null, db, new SystemConfig())!;

        var result = await (Task<IActionResult>)type.GetMethod(action)!.Invoke(controller, args)!;

        var value = Assert.IsType<OkObjectResult>(result).Value!;
        var json = JsonSerializer.Serialize(value, value.GetType(), MvcJson());
        return (JsonDocument.Parse(json).RootElement.Clone(), labeled, unlabeled);
    }

    [Fact]
    public async Task The_list_names_each_CA_by_its_label_as_id_and_by_its_guid_as_caId()
    {
        var (answer, labeled, unlabeled) = await CallAsync("ListAuthorities");

        var byCaId = answer.EnumerateArray().ToDictionary(e => e.GetProperty("caId").GetGuid());
        Assert.Equal("issuing", byCaId[labeled.Id].GetProperty("id").GetString());
        Assert.Equal("issuing", byCaId[labeled.Id].GetProperty("label").GetString());
        Assert.Equal(unlabeled.Id.ToString(), byCaId[unlabeled.Id].GetProperty("id").GetString());
        Assert.Equal(JsonValueKind.Null, byCaId[unlabeled.Id].GetProperty("label").ValueKind);
        Assert.False(byCaId[labeled.Id].GetProperty("isRoot").GetBoolean());
    }

    [Fact]
    public async Task The_lookup_by_label_answers_the_same_object()
    {
        var (answer, labeled, _) = await CallAsync("GetAuthorityByLabel", "issuing");

        Assert.Equal("issuing", answer.GetProperty("id").GetString());
        Assert.Equal(labeled.Id, answer.GetProperty("caId").GetGuid());
        Assert.Equal("Issuing CA", answer.GetProperty("name").GetString());
    }
}
