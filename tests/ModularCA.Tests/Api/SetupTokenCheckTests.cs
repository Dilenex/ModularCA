using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// The setup wizard's token check answers truthfully. On an instance that minted no setup token
/// at startup it used to answer 200 with <c>valid</c> true ("No setup token required"), though
/// every other setup call refuses there; it now refuses too. With a token, the right one is valid
/// and anything else is not.
/// </summary>
public sealed class SetupTokenCheckTests
{
    private static readonly Type Holder = ApiAssembly.TypeNamed("ModularCA.API.Startup.SetupTokenHolder");

    private static FieldInfo Field(string name) => Holder.GetField(name, BindingFlags.NonPublic | BindingFlags.Static)!;

    /// <summary>Runs <paramref name="body"/> with the process's setup token set to <paramref name="token"/>, then puts the old one back.</summary>
    private static async Task WithTokenAsync(string? token, Func<Task> body)
    {
        var oldToken = Field("_token").GetValue(null);
        var oldIssued = Field("_issuedAtUtc").GetValue(null);
        Field("_token").SetValue(null, token);
        Field("_issuedAtUtc").SetValue(null, DateTime.UtcNow);
        try
        {
            await body();
        }
        finally
        {
            Field("_token").SetValue(null, oldToken);
            Field("_issuedAtUtc").SetValue(null, oldIssued);
        }
    }

    /// <summary>Calls the token check from the server itself, sending <paramref name="header"/> as the token when given.</summary>
    private static (int Status, JsonElement Body) Check(string? header)
    {
        // The check never reaches the database here: with no config.yaml beside the tests the instance is not configured.
        Assert.False(File.Exists(Path.Combine(AppContext.BaseDirectory, "config", "config.yaml")));
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.SetupController"), null, null, null)!;
        var http = new DefaultHttpContext();
        http.Connection.RemoteIpAddress = IPAddress.Loopback;
        if (header != null)
            http.Request.Headers["X-Setup-Token"] = header;
        controller.GetType().GetProperty("ControllerContext")!.SetValue(controller, new ControllerContext { HttpContext = http });
        var result = (ObjectResult)controller.GetType().GetMethod("ValidateToken")!.Invoke(controller, null)!;
        return (result.StatusCode ?? 200, JsonSerializer.SerializeToElement(result.Value));
    }

    [Fact]
    public Task No_token_minted_is_not_valid() => WithTokenAsync(null, () =>
    {
        foreach (var header in new string?[] { null, "", "anything" })
        {
            var (status, body) = Check(header);
            Assert.Equal(403, status);
            Assert.False(body.GetProperty("valid").GetBoolean());
            Assert.Contains("restart the service", body.GetProperty("error").GetString());
        }
        return Task.CompletedTask;
    });

    [Fact]
    public Task With_a_token_only_that_token_is_valid() => WithTokenAsync("the-one-time-token", () =>
    {
        var (ok, okBody) = Check("the-one-time-token");
        Assert.Equal(200, ok);
        Assert.True(okBody.GetProperty("valid").GetBoolean());

        foreach (var header in new string?[] { null, "the-wrong-token" })
        {
            var (status, body) = Check(header);
            Assert.Equal(403, status);
            Assert.False(body.GetProperty("valid").GetBoolean());
        }
        return Task.CompletedTask;
    });
}
