using System.Net;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The console's test of one webhook endpoint: one attempt, whatever events the endpoint
/// subscribes to, signed as a delivery is, and refused before anything is sent where a delivery
/// would refuse the destination.
/// </summary>
public class WebhookServiceTests
{
    /// <summary>Answers every request with one status and remembers what it was sent.</summary>
    private sealed class RecordingHandler(HttpStatusCode status) : HttpMessageHandler
    {
        public List<(Uri Uri, string? Signature, string Body)> Sent { get; } = [];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var signature = request.Headers.TryGetValues("X-Webhook-Signature", out var values) ? values.Single() : null;
            Sent.Add((request.RequestUri!, signature, await request.Content!.ReadAsStringAsync(cancellationToken)));
            return new HttpResponseMessage(status);
        }
    }

    private sealed class Factory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private static (WebhookService Service, RecordingHandler Handler) Service(HttpStatusCode status = HttpStatusCode.OK)
    {
        var handler = new RecordingHandler(status);
        return (new WebhookService(new SystemConfig(), new Factory(handler), NullLogger<WebhookService>.Instance), handler);
    }

    // An address literal outside every refused range resolves to itself, so no lookup leaves the host.
    private const string PublicUrl = "https://203.0.113.10/hook";

    [Fact]
    public async Task A_test_reaches_an_endpoint_that_subscribes_to_other_events_and_is_signed()
    {
        var (service, handler) = Service();
        var endpoint = new WebhookEndpoint { Url = PublicUrl, Secret = "whsec-test", Events = ["CertRevoked"] };

        var result = await service.TestEndpointAsync(endpoint, "TestWebhook", new { test = true });

        Assert.True(result.Delivered);
        Assert.Equal(200, result.StatusCode);
        var sent = Assert.Single(handler.Sent);
        Assert.StartsWith("sha256=", sent.Signature);
        Assert.Contains("\"event\":\"TestWebhook\"", sent.Body);
        Assert.DoesNotContain("whsec-test", sent.Body);
    }

    [Fact]
    public async Task A_refusing_endpoint_is_reported_with_its_status_after_one_attempt()
    {
        var (service, handler) = Service(HttpStatusCode.InternalServerError);

        var result = await service.TestEndpointAsync(new WebhookEndpoint { Url = PublicUrl }, "TestWebhook", new { });

        Assert.False(result.Delivered);
        Assert.Equal(500, result.StatusCode);
        Assert.Contains("500", result.Problem);
        Assert.Single(handler.Sent);
        Assert.Null(handler.Sent[0].Signature);
    }

    [Theory]
    [InlineData("https://127.0.0.1/hook")]
    [InlineData("https://192.168.1.10/hook")]
    [InlineData("https://localhost/hook")]
    [InlineData("http://203.0.113.10/hook")]
    public async Task A_destination_a_delivery_refuses_is_not_sent_to(string url)
    {
        var (service, handler) = Service();

        var result = await service.TestEndpointAsync(new WebhookEndpoint { Url = url }, "TestWebhook", new { });

        Assert.False(result.Delivered);
        Assert.Null(result.StatusCode);
        Assert.StartsWith("Not sent:", result.Problem);
        Assert.Empty(handler.Sent);
    }

    [Fact]
    public void Only_the_host_of_a_url_is_shown()
    {
        Assert.Equal("hooks.example.com", WebhookService.SafeHost("https://hooks.example.com/services/T000/B000/XXXX?token=1"));
        Assert.Equal("(not a URL)", WebhookService.SafeHost("not a url"));
    }

    [Fact]
    public void The_webhook_client_follows_no_redirect()
    {
        var dir = AppContext.BaseDirectory;
        while (dir != null && !File.Exists(Path.Combine(dir, "ModularCA.sln")) && !Directory.Exists(Path.Combine(dir, "ModularCA.API")))
            dir = Path.GetDirectoryName(dir);
        Assert.NotNull(dir);
        var program = File.ReadAllText(Path.Combine(dir!, "ModularCA.API", "StartModularCA.cs"));
        var registration = program[program.IndexOf("AddHttpClient(\"Webhook\")", StringComparison.Ordinal)..];
        registration = registration[..registration.IndexOf("ConfigureHttpClient", StringComparison.Ordinal)];

        Assert.Contains("AllowAutoRedirect = false", registration);
    }
}
