using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Database;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Signer;

/// <summary>
/// The signer's refusal to issue for a CA out of service crosses the wire as an existing reason
/// with a marked message, so a node of any version reads it, and the node answers it as its own
/// refusal of a disabled issuing CA. The walk the signer judges with is the one the node's
/// <c>CaServiceMap</c> runs.
/// </summary>
public sealed class CaNotIssuingRefusalTests
{
    [Fact]
    public void Only_the_marked_operation_unsupported_refusal_counts()
    {
        var refusal = CaNotIssuingRefusal.Create("CA x is not issuing.");

        Assert.Equal(SigningRefusalReason.OperationUnsupported, refusal.Reason);
        Assert.True(CaNotIssuingRefusal.Is(refusal));
        Assert.Equal("CA x is not issuing.", CaNotIssuingRefusal.Detail(refusal));
        Assert.False(CaNotIssuingRefusal.Is(new SigningRefusedException(SigningRefusalReason.OperationUnsupported, "An SSH CA key's row is disabled.")));
        Assert.False(CaNotIssuingRefusal.Is(new SigningRefusedException(SigningRefusalReason.PurposeNotPermitted, CaNotIssuingRefusal.Prefix + "x")));
        Assert.False(CaNotIssuingRefusal.Is(new InvalidOperationException(CaNotIssuingRefusal.Prefix + "x")));
    }

    [Fact]
    public async Task The_api_answers_it_as_a_disabled_issuing_ca_in_one_fixed_sentence()
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Middleware.RequestValidationMiddleware");
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null);
        RequestDelegate next = _ => throw CaNotIssuingRefusal.Create("The signer refused: CA x is not issuing (it is disabled), so it signs no certificate.");
        var middleware = Activator.CreateInstance(type, next, logger)!;
        var http = new DefaultHttpContext();
        http.Response.Body = new MemoryStream();

        await (Task)type.GetMethod("InvokeAsync")!.Invoke(middleware, [http])!;

        http.Response.Body.Position = 0;
        using var body = await JsonDocument.ParseAsync(http.Response.Body);
        Assert.Equal(StatusCodes.Status400BadRequest, http.Response.StatusCode);
        Assert.Equal(ErrorCodes.IssuingCaDisabled, body.RootElement.GetProperty("code").GetString());
        // One fixed sentence: the signer's own words may name a CA the caller cannot see.
        Assert.Equal(CaNotIssuingRefusal.ClientMessage, body.RootElement.GetProperty("detail").GetString());
        Assert.DoesNotContain("CA x", body.RootElement.GetRawText(), StringComparison.Ordinal);
    }

    [Fact]
    public void The_walk_finds_the_nearest_cause_and_reads_an_assumed_disable()
    {
        var space = Guid.NewGuid();
        var root = new CaServiceHierarchy.Node(Guid.NewGuid(), null, "Root", true, false, null);
        var middle = new CaServiceHierarchy.Node(Guid.NewGuid(), root.Id, "Middle", true, false, space);
        var leaf = new CaServiceHierarchy.Node(Guid.NewGuid(), middle.Id, "Leaf", true, false, null);
        var hierarchy = new CaServiceHierarchy([root, middle, leaf], new Dictionary<Guid, CaServiceHierarchy.OffSpace>());

        Assert.False(hierarchy.StopOf(leaf.Id).OutOfService);
        var bySpace = hierarchy.Assuming(disabledSpaceId: space);
        Assert.Equal(CaServiceHierarchy.StopKind.OwnSpace, bySpace.StopOf(middle.Id).Kind);
        Assert.Equal(CaServiceHierarchy.StopKind.ParentSpace, bySpace.StopOf(leaf.Id).Kind);
        Assert.True(bySpace.StopOf(leaf.Id).Direct);
        var byRoot = hierarchy.Assuming(disabledCaId: root.Id);
        Assert.Equal(CaServiceHierarchy.StopKind.Self, byRoot.StopOf(root.Id).Kind);
        Assert.Equal(CaServiceHierarchy.StopKind.ParentDisabled, byRoot.StopOf(leaf.Id).Kind);
        Assert.False(byRoot.StopOf(leaf.Id).Direct);
        Assert.False(hierarchy.StopOf(root.Id).OutOfService);
    }
}
