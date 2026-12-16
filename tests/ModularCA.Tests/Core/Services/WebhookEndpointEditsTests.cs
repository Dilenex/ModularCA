using System.Text.Json;
using ModularCA.Core.Services;
using ModularCA.Shared.Models.Config;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The webhook endpoint list as the console edits it: a signing secret the browser never saw is
/// kept only for the destination it was set for, the URL rules a delivery applies are applied at
/// save, and nothing shown or audited holds a secret.
/// </summary>
public class WebhookEndpointEditsTests
{
    private const string StoredSecret = "whsec-stored-0123456789";

    private static List<WebhookEndpoint> Stored() =>
    [
        new() { Url = "https://hooks.example.com/ca?token=abc", Secret = StoredSecret, Events = ["CertRevoked"] },
        new() { Url = "https://other.example.net/in", Secret = null, Events = [] },
    ];

    private static WebhookEndpointEdits.Result Apply(params WebhookEndpointUpdate[] edits) => WebhookEndpointEdits.Apply(Stored(), edits);

    [Fact]
    public void An_endpoint_kept_at_its_url_keeps_its_secret_and_the_list_takes_the_new_order()
    {
        var result = Apply(
            new WebhookEndpointUpdate { Index = 1, Url = "https://other.example.net/in" },
            new WebhookEndpointUpdate { Index = 0, Url = "https://hooks.example.com/ca?token=abc", Secret = "***", Events = ["CertRevoked", "certrevoked", "CertIssued"] });

        Assert.Null(result.Error);
        Assert.Equal(["https://other.example.net/in", "https://hooks.example.com/ca?token=abc"], result.Endpoints!.Select(e => e.Url));
        Assert.Equal(StoredSecret, result.Endpoints![1].Secret);
        Assert.Equal(["CertRevoked", "CertIssued"], result.Endpoints![1].Events);
    }

    [Fact]
    public void A_removed_endpoint_is_gone_and_an_empty_list_removes_every_one()
    {
        Assert.Single(Apply(new WebhookEndpointUpdate { Index = 1, Url = "https://other.example.net/in" }).Endpoints!);
        Assert.Empty(Apply().Endpoints!);
    }

    [Fact]
    public void A_stored_secret_is_never_sent_to_a_url_the_caller_just_chose()
    {
        var moved = Apply(new WebhookEndpointUpdate { Index = 0, Url = "https://attacker.example.org/collect" });
        Assert.Null(moved.Endpoints);
        Assert.Contains("re-enter its signing secret", moved.Error);

        var reentered = Apply(new WebhookEndpointUpdate { Index = 0, Url = "https://new.example.org/hook", Secret = "a-new-secret" });
        Assert.Equal("a-new-secret", Assert.Single(reentered.Endpoints!).Secret);

        var cleared = Apply(new WebhookEndpointUpdate { Index = 0, Url = "https://new.example.org/hook", ClearSecret = true });
        Assert.Null(Assert.Single(cleared.Endpoints!).Secret);

        // An endpoint that never had a secret may move freely.
        Assert.Null(Apply(new WebhookEndpointUpdate { Index = 1, Url = "https://elsewhere.example.org/" }).Error);
    }

    /// <summary>A client that sends the list back as GET /config returned it loses no secret.</summary>
    [Fact]
    public void The_list_sent_back_as_it_was_read_keeps_every_secret()
    {
        var asRead = JsonSerializer.Deserialize<List<WebhookEndpointUpdate>>(JsonSerializer.Serialize(WebhookEndpointEdits.View(Stored())))!;

        var result = WebhookEndpointEdits.Apply(Stored(), asRead);

        Assert.Null(result.Error);
        Assert.Equal(StoredSecret, result.Endpoints![0].Secret);
        Assert.Null(result.Endpoints![1].Secret);
        Assert.Equal(["CertRevoked"], result.Endpoints![0].Events);
    }

    [Fact]
    public void A_new_endpoint_has_only_the_secret_it_is_given()
    {
        var result = Apply(new WebhookEndpointUpdate { Url = "https://hooks.example.com/ca?token=abc" });
        Assert.Null(Assert.Single(result.Endpoints!).Secret);
    }

    [Theory]
    [InlineData("http://hooks.example.com/ca", "Only https")]
    [InlineData("https://localhost/hook", "localhost")]
    [InlineData("https://127.0.0.1/hook", "private, loopback or link-local")]
    [InlineData("https://10.1.2.3/hook", "private, loopback or link-local")]
    [InlineData("https://169.254.169.254/latest", "private, loopback or link-local")]
    [InlineData("https://[::1]/hook", "private, loopback or link-local")]
    [InlineData("https://[fd00::1]/hook", "private, loopback or link-local")]
    [InlineData("https://user:pass@hooks.example.com/", "credentials")]
    [InlineData("hooks.example.com/ca", "absolute")]
    [InlineData("", "required")]
    public void A_url_a_delivery_would_refuse_is_refused_at_save(string url, string reason)
    {
        var result = Apply(new WebhookEndpointUpdate { Url = url });
        Assert.Null(result.Endpoints);
        Assert.StartsWith("Endpoint 1:", result.Error);
        Assert.Contains(reason, result.Error);
    }

    [Fact]
    public void A_url_appears_once_and_a_stored_endpoint_is_named_once()
    {
        Assert.Contains("already in the list", Apply(
            new WebhookEndpointUpdate { Url = "https://a.example.com/" },
            new WebhookEndpointUpdate { Url = "https://A.example.com/" }).Error);
        Assert.Contains("same stored endpoint", Apply(
            new WebhookEndpointUpdate { Index = 1, Url = "https://other.example.net/in" },
            new WebhookEndpointUpdate { Index = 1, Url = "https://third.example.net/in" }).Error);
        Assert.Contains("changed since it was read", Apply(new WebhookEndpointUpdate { Index = 5, Url = "https://a.example.com/" }).Error);
    }

    [Fact]
    public void Event_names_are_single_words_and_the_list_has_a_ceiling()
    {
        Assert.Contains("is not an event name", Apply(new WebhookEndpointUpdate { Url = "https://a.example.com/", Events = ["Cert Revoked"] }).Error);
        Assert.Contains("is not an event name", Apply(new WebhookEndpointUpdate { Url = "https://a.example.com/", Events = ["CertRevoked,CertIssued"] }).Error);
        Assert.Null(Apply(new WebhookEndpointUpdate { Url = "https://a.example.com/", Events = ["SecurityAlert:AutoRenewalFailure"] }).Error);

        var many = Enumerable.Range(0, WebhookEndpointEdits.MaxEndpoints + 1)
            .Select(n => new WebhookEndpointUpdate { Url = $"https://h{n}.example.com/" }).ToArray();
        Assert.Contains($"At most {WebhookEndpointEdits.MaxEndpoints}", Apply(many).Error);
    }

    [Fact]
    public void Neither_the_view_nor_the_audit_holds_a_secret_or_a_url_path()
    {
        var view = JsonSerializer.Serialize(WebhookEndpointEdits.View(Stored()));
        Assert.DoesNotContain(StoredSecret, view);
        Assert.Contains("\"Secret\":\"***\"", view);
        Assert.Contains("\"Secret\":\"\"", view);

        var result = Apply(
            new WebhookEndpointUpdate { Index = 0, Url = "https://hooks.example.com/ca?token=abc" },
            new WebhookEndpointUpdate { Url = "https://new.example.org/path/token-in-path", Secret = "brand-new-secret-value" });
        var audit = JsonSerializer.Serialize(result.Audit);
        Assert.DoesNotContain(StoredSecret, audit);
        Assert.DoesNotContain("brand-new-secret-value", audit);
        Assert.DoesNotContain("token", audit);
        Assert.Contains("\"Host\":\"hooks.example.com\"", audit);
        Assert.Contains("\"Signing\":\"kept\"", audit);
        Assert.Contains("\"Signing\":\"set\"", audit);
    }
}
