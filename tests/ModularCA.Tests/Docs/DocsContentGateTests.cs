using System.Reflection;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Docs;
using ModularCA.Auth.Interfaces;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Modes;
using ModularCA.Tests.Auth;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Docs;

/// <summary>
/// The documentation is a shell anyone may load plus content files only a documentation ticket
/// opens. These tests pin the server half: who belongs to which audience, what a ticket is and
/// when it stops reading, what the gate serves and refuses, and that the ticket opens nothing but
/// documentation files. There is no WebApplicationFactory for this host, so the middleware and
/// the endpoint are driven the way the other endpoint tests drive theirs.
/// </summary>
public sealed class DocsContentGateTests : IDisposable
{
    private const string GateName = "ModularCA.API.Middleware.DocsContentGateMiddleware";
    private const string MeControllerName = "ModularCA.API.Controllers.v1.Account.MeController";

    private static readonly DateTimeOffset Start = new(2026, 11, 17, 9, 0, 0, TimeSpan.Zero);

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "mca-docsgate-" + Guid.NewGuid().ToString("N"));
    private readonly FixedTimeProvider _clock = new(Start);
    private readonly DocsTicketProtector _tickets;
    private readonly string _manifestPath;

    public DocsContentGateTests()
    {
        Directory.CreateDirectory(_dir);
        _tickets = new DocsTicketProtector(new EphemeralDataProtectionProvider(), _clock);
        _manifestPath = Path.Combine(_dir, DocsContentManifest.FileName);
        File.WriteAllText(_manifestPath, """
            {
              "version": 1,
              "files": {
                "overview-AAAA1111.js": { "id": "overview", "audiences": ["administrator", "operator", "auditor", "requester"] },
                "quick-start-BBBB2222.js": { "id": "quick-start", "audiences": ["administrator", "operator"] },
                "api-system-CCCC3333.js": { "id": "api-system", "audiences": ["administrator"] },
                "no-audience-DDDD4444.js": { "id": "no-audience", "audiences": [] },
                "odd-audience-EEEE5555.js": { "id": "odd-audience", "audiences": ["everyone"] }
              }
            }
            """);
    }

    public void Dispose()
    {
        try { Directory.Delete(_dir, recursive: true); } catch (IOException) { }
    }

    // ---- audiences -------------------------------------------------------------------------

    private static async Task<IReadOnlyList<string>> AudiencesOf(ControlledUserWorld w, Guid user)
    {
        var groupAuth = new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance);
        return DocsAudiences.Derive(await groupAuth.GetEffectiveCapabilitiesAsync(user), await groupAuth.IsSystemAdminAsync(user));
    }

    [Fact]
    public async Task A_requester_reads_as_a_requester_alone()
    {
        var w = new ControlledUserWorld();
        Assert.Equal([DocsAudiences.Requester], await AudiencesOf(w, w.Plain));
    }

    [Fact]
    public async Task An_account_with_no_role_at_all_is_still_a_requester()
    {
        var w = new ControlledUserWorld();
        Assert.Equal([DocsAudiences.Requester], await AudiencesOf(w, w.User("nobody")));
    }

    [Fact]
    public async Task An_auditor_reads_as_auditor_and_requester()
    {
        var w = new ControlledUserWorld();
        Assert.Equal([DocsAudiences.Auditor, DocsAudiences.Requester], await AudiencesOf(w, w.Auditor));

        var onOneCa = w.User("a1auditor", w.Group("org_a1_auditor", w.SpaceA, w.CaA1, "Auditor"));
        Assert.Equal([DocsAudiences.Auditor, DocsAudiences.Requester], await AudiencesOf(w, onOneCa));
    }

    [Fact]
    public async Task An_operator_reads_as_operator_and_requester_and_not_as_auditor()
    {
        var w = new ControlledUserWorld();
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Requester], await AudiencesOf(w, w.Operator));

        var onOneCa = w.User("a1operator", w.Group("org_a1_operator", w.SpaceA, w.CaA1, "Operator"));
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Requester], await AudiencesOf(w, onOneCa));
    }

    [Fact]
    public async Task An_administrator_of_one_ca_or_one_space_reads_as_all_four()
    {
        var w = new ControlledUserWorld();
        Assert.Equal(DocsAudiences.All, await AudiencesOf(w, w.A1AdminUser));
        Assert.Equal(DocsAudiences.All, await AudiencesOf(w, w.User("spaceadmin", w.SpaceAdminA)));
    }

    [Fact]
    public async Task A_system_super_administrator_reads_as_all_four()
    {
        var w = new ControlledUserWorld();
        Assert.Equal(DocsAudiences.All, await AudiencesOf(w, w.Super));
        Assert.Equal(DocsAudiences.All, await AudiencesOf(w, w.SystemAdmin));
        // And by the rule itself, whatever the capability lists say.
        Assert.Equal(DocsAudiences.All, DocsAudiences.Derive(EffectiveCapabilities.None, isSystemAdmin: true));
    }

    [Fact]
    public async Task Audiences_are_the_union_over_an_account_s_roles()
    {
        var w = new ControlledUserWorld();
        var both = w.User("both",
            w.Group("org_a1_operator", w.SpaceA, w.CaA1, "Operator"),
            w.Group("org_b1_auditor", w.SpaceB, w.CaB1, "Auditor"));
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Auditor, DocsAudiences.Requester], await AudiencesOf(w, both));
    }

    [Fact]
    public async Task A_renamed_group_and_a_custom_role_are_placed_by_capability_not_by_name()
    {
        var w = new ControlledUserWorld();
        // A customer's own group, with no template name, holding one operating capability.
        var custom = w.Group("night-shift", w.SpaceA, w.CaA1, template: null);
        w.Db.CapabilityGrants.Add(new CapabilityGrantEntity { GroupId = custom.Id, Capability = Capabilities.CertRevoke });
        var revoker = w.User("revoker", custom);
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Requester], await AudiencesOf(w, revoker));
    }

    [Fact]
    public void The_marker_capabilities_tell_the_four_templates_apart()
    {
        static IReadOnlyList<string> Of(string[] template)
            => DocsAudiences.Derive(new EffectiveCapabilities(template, [], []), isSystemAdmin: false);

        Assert.Equal([DocsAudiences.Requester], Of(Capabilities.RequesterTemplate));
        Assert.Equal([DocsAudiences.Auditor, DocsAudiences.Requester], Of(Capabilities.AuditorTemplate));
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Requester], Of(Capabilities.OperatorTemplate));
        Assert.Equal(DocsAudiences.All, Of(Capabilities.AdministratorTemplate));

        // Every marker is a real capability, so a rename cannot silently empty an audience.
        Assert.All(DocsAudiences.AdministratorMarkers.Concat(DocsAudiences.OperatorMarkers).Concat(DocsAudiences.AuditorMarkers),
            marker => Assert.Contains(marker, Capabilities.All));
    }

    // ---- the ticket ------------------------------------------------------------------------

    private string Ticket(params string[] audiences)
        => _tickets.Issue(Guid.NewGuid(), audiences, TimeSpan.FromMinutes(15)).Value;

    [Fact]
    public void A_ticket_reads_back_as_issued()
    {
        var user = Guid.NewGuid();
        var (issued, value) = _tickets.Issue(user, [DocsAudiences.Operator, DocsAudiences.Requester], TimeSpan.FromMinutes(15));

        var read = _tickets.Read(value);
        Assert.NotNull(read);
        Assert.Equal(user, read.UserId);
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Requester], read.Audiences);
        Assert.Equal(Start.AddMinutes(15), read.ExpiresUtc);
        Assert.Equal(issued.ExpiresUtc, read.ExpiresUtc);
    }

    [Fact]
    public void A_ticket_is_refused_from_the_moment_it_expires()
    {
        var value = Ticket(DocsAudiences.Requester);

        _clock.Now = Start.AddMinutes(15).AddSeconds(-1);
        Assert.NotNull(_tickets.Read(value));
        _clock.Now = Start.AddMinutes(15);
        Assert.Null(_tickets.Read(value));
    }

    [Fact]
    public void A_tampered_or_foreign_value_is_not_a_ticket()
    {
        var value = Ticket(DocsAudiences.Requester);
        var middle = value.Length / 2;
        var tampered = value[..middle] + (value[middle] == 'A' ? 'B' : 'A') + value[(middle + 1)..];

        Assert.Null(_tickets.Read(tampered));
        Assert.Null(_tickets.Read(value[..^4]));
        Assert.Null(_tickets.Read(""));
        Assert.Null(_tickets.Read(null));
        Assert.Null(_tickets.Read("not-a-ticket"));
        Assert.Null(_tickets.Read(new string('A', 5000)));
        // Issued by another instance's key ring.
        Assert.Null(_tickets.Read(new DocsTicketProtector(new EphemeralDataProtectionProvider(), _clock)
            .Issue(Guid.NewGuid(), DocsAudiences.All, TimeSpan.FromMinutes(15)).Value));
    }

    [Fact]
    public void Something_else_the_key_ring_protects_cannot_be_passed_off_as_a_ticket()
    {
        var ring = new EphemeralDataProtectionProvider();
        var tickets = new DocsTicketProtector(ring, _clock);
        var payload = $$"""{"v":1,"sub":"{{Guid.NewGuid()}}","aud":["administrator"],"exp":{{Start.AddHours(1).ToUnixTimeSeconds()}}}""";

        // The same bytes under the ticket's own purpose would read; under any other they do not.
        Assert.NotNull(tickets.Read(ring.CreateProtector(DocsTicketProtector.Purpose).Protect(payload)));
        Assert.Null(tickets.Read(ring.CreateProtector("TotpSecret").Protect(payload)));
    }

    [Fact]
    public void An_unknown_audience_is_dropped_when_a_ticket_is_issued()
    {
        var read = _tickets.Read(Ticket(DocsAudiences.Requester, "root", "Administrator"));
        Assert.Equal([DocsAudiences.Requester], read!.Audiences);
    }

    [Fact]
    public void The_cookie_is_http_only_secure_strict_and_sent_on_docs_alone()
    {
        var options = DocsTicketProtector.CookieOptions(Start.AddMinutes(15));

        Assert.True(options.HttpOnly);
        Assert.True(options.Secure);
        Assert.Equal(SameSiteMode.Strict, options.SameSite);
        Assert.Equal("/docs", options.Path);
        Assert.Null(options.Domain);
        Assert.Equal(Start.AddMinutes(15), options.Expires);
        Assert.StartsWith("__Secure-", DocsTicketProtector.CookieName);
    }

    // ---- the gate --------------------------------------------------------------------------

    private async Task<(int Status, bool Passed, HttpContext Http)> Send(string path, string? ticket, string method = "GET")
    {
        var passed = false;
        RequestDelegate next = _ => { passed = true; return Task.CompletedTask; };
        var type = ApiAssembly.TypeNamed(GateName);
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null)!;
        var middleware = Activator.CreateInstance(type, next, _tickets, logger, _manifestPath)!;

        var http = new DefaultHttpContext();
        http.Request.Scheme = "https";
        http.Request.Method = method;
        http.Request.Path = path;
        http.Response.Body = new MemoryStream();
        if (ticket != null) http.Request.Headers.Cookie = $"{DocsTicketProtector.CookieName}={ticket}";
        await (Task)type.GetMethod("InvokeAsync")!.Invoke(middleware, [http])!;
        return (http.Response.StatusCode, passed, http);
    }

    [Fact]
    public async Task A_content_file_is_refused_without_a_ticket()
    {
        var (status, passed, http) = await Send("/docs/content/overview-AAAA1111.js", ticket: null);

        Assert.False(passed);
        Assert.Equal(StatusCodes.Status401Unauthorized, status);
        // A bare refusal: no redirect for a script loader to follow, and nothing to cache.
        Assert.False(http.Response.Headers.ContainsKey("Location"));
        Assert.Equal("no-store", http.Response.Headers.CacheControl.ToString());
        Assert.Equal(0, http.Response.Body.Length);
    }

    [Theory]
    [InlineData("/docs/")]
    [InlineData("/docs/index.html")]
    [InlineData("/docs/quick-start")]
    [InlineData("/docs/api/certificates")]
    [InlineData("/docs/assets/index-abc123.js")]
    [InlineData("/docs/assets/index-abc123.css")]
    [InlineData("/docs/favicon.svg")]
    public async Task The_shell_is_served_without_a_ticket(string path)
    {
        var (status, passed, _) = await Send(path, ticket: null);

        Assert.True(passed);
        Assert.Equal(StatusCodes.Status200OK, status);
    }

    [Fact]
    public async Task A_valid_ticket_with_the_right_audience_is_served()
    {
        Assert.True((await Send("/docs/content/overview-AAAA1111.js", Ticket(DocsAudiences.Requester))).Passed);
        Assert.True((await Send("/docs/content/quick-start-BBBB2222.js", Ticket(DocsAudiences.Operator, DocsAudiences.Requester))).Passed);
        Assert.True((await Send("/docs/content/api-system-CCCC3333.js", Ticket([.. DocsAudiences.All]))).Passed);
        Assert.True((await Send("/docs/content/overview-AAAA1111.js", Ticket(DocsAudiences.Requester), "HEAD")).Passed);
    }

    [Fact]
    public async Task A_valid_ticket_with_the_wrong_audience_is_refused()
    {
        var (status, passed, _) = await Send("/docs/content/quick-start-BBBB2222.js", Ticket(DocsAudiences.Auditor, DocsAudiences.Requester));
        Assert.False(passed);
        Assert.Equal(StatusCodes.Status403Forbidden, status);

        var system = await Send("/docs/content/api-system-CCCC3333.js", Ticket(DocsAudiences.Operator, DocsAudiences.Auditor, DocsAudiences.Requester));
        Assert.False(system.Passed);
        Assert.Equal(StatusCodes.Status403Forbidden, system.Status);
    }

    /// <summary>The API reference parts only an administrator reads about, from the catalog.</summary>
    public static TheoryData<string> AdministratorApiParts()
    {
        var data = new TheoryData<string>();
        foreach (var unit in ApiReferenceTests.UnitAudiences().Keys.Where(u => u.EndsWith("-administrators", StringComparison.Ordinal)).Order(StringComparer.Ordinal))
            data.Add(unit);
        return data;
    }

    /// <summary>
    /// The administrator's part of an API reference page, with the audiences the catalog gives it
    /// (and the build writes into the manifest): only an administrator's ticket opens its file; a
    /// requester's, an operator's and an auditor's are refused, so the operations it holds cannot
    /// be fetched by an account that may read only the page's other parts.
    /// </summary>
    [Theory]
    [MemberData(nameof(AdministratorApiParts))]
    public async Task An_administrators_api_reference_part_opens_to_an_administrator_alone(string unit)
    {
        var audiences = ApiReferenceTests.UnitAudiences()[unit];
        Assert.Equal([DocsAudiences.Administrator], audiences);
        var file = $"{unit}-ABCD1234.js";
        File.WriteAllText(_manifestPath, System.Text.Json.JsonSerializer.Serialize(new
        {
            version = 1,
            files = new Dictionary<string, object> { [file] = new { id = unit, audiences } },
        }));

        foreach (var reader in new[]
                 {
                     new[] { DocsAudiences.Requester },
                     new[] { DocsAudiences.Operator, DocsAudiences.Requester },
                     new[] { DocsAudiences.Auditor, DocsAudiences.Requester },
                     new[] { DocsAudiences.Operator, DocsAudiences.Auditor, DocsAudiences.Requester },
                 })
        {
            var refused = await Send($"/docs/content/{file}", Ticket(reader));
            Assert.False(refused.Passed, string.Join(",", reader));
            Assert.Equal(StatusCodes.Status403Forbidden, refused.Status);
        }
        Assert.True((await Send($"/docs/content/{file}", Ticket([.. DocsAudiences.All]))).Passed);
        Assert.True((await Send($"/docs/content/{file}", Ticket(DocsAudiences.Administrator, DocsAudiences.Requester))).Passed);
    }

    /// <summary>Every content unit of the catalog, the guide parts and the Quick Starts included.</summary>
    public static TheoryData<string> CatalogUnits()
    {
        var data = new TheoryData<string>();
        foreach (var unit in ApiReferenceTests.ContentUnitAudiences().Keys.Order(StringComparer.Ordinal))
            data.Add(unit);
        return data;
    }

    /// <summary>
    /// Each content unit, with the audiences the catalog gives it (and the build writes into the
    /// manifest): a ticket holding one of them opens its file, and a ticket holding only the other
    /// audiences is refused. This covers a unit the day it is added to the catalog, such as the parts
    /// of the Management Console guide, which keep an auditor from the operators' and administrators'
    /// sections and an operator from the auditors' and administrators'.
    /// </summary>
    [Theory]
    [MemberData(nameof(CatalogUnits))]
    public async Task A_content_unit_opens_to_its_audiences_and_to_no_other(string unit)
    {
        var audiences = ApiReferenceTests.ContentUnitAudiences()[unit];
        Assert.NotEmpty(audiences);
        Assert.All(audiences, a => Assert.True(DocsAudiences.IsKnown(a), $"{unit}: {a}"));
        var file = $"{unit}-ABCD1234.js";
        File.WriteAllText(_manifestPath, System.Text.Json.JsonSerializer.Serialize(new
        {
            version = 1,
            files = new Dictionary<string, object> { [file] = new { id = unit, audiences } },
        }));

        foreach (var audience in audiences)
            Assert.True((await Send($"/docs/content/{file}", Ticket(audience))).Passed, $"{unit} for {audience}");

        var others = DocsAudiences.All.Except(audiences, StringComparer.Ordinal).ToArray();
        if (others.Length > 0)
        {
            var refused = await Send($"/docs/content/{file}", Ticket(others));
            Assert.False(refused.Passed, $"{unit} for {string.Join(",", others)}");
            Assert.Equal(StatusCodes.Status403Forbidden, refused.Status);
        }
    }

    /// <summary>
    /// The Management Console guide's parts have the audiences of the console pages they describe:
    /// the general part every console reader, the operators', auditors' and administrators' parts
    /// those readers (and administrators), and none a requester alone; likewise the Quick Starts of
    /// the operator and the auditor.
    /// </summary>
    [Fact]
    public void The_console_guide_parts_have_the_audiences_of_their_pages()
    {
        var units = ApiReferenceTests.ContentUnitAudiences();
        string[] Of(string unit) => [.. units[unit].Order(StringComparer.Ordinal)];
        Assert.Equal([DocsAudiences.Administrator, DocsAudiences.Auditor, DocsAudiences.Operator], Of("ui-console"));
        Assert.Equal([DocsAudiences.Administrator, DocsAudiences.Operator], Of("ui-console-operators"));
        Assert.Equal([DocsAudiences.Administrator, DocsAudiences.Auditor], Of("ui-console-auditors"));
        Assert.Equal([DocsAudiences.Administrator], Of("ui-console-administrators"));
        Assert.Equal([DocsAudiences.Administrator], Of("quick-start"));
        Assert.Equal([DocsAudiences.Administrator, DocsAudiences.Operator], Of("quick-start-operator"));
        Assert.Equal([DocsAudiences.Administrator, DocsAudiences.Auditor], Of("quick-start-auditor"));
        Assert.Equal([DocsAudiences.Administrator], Of("whats-new"));
    }

    [Fact]
    public async Task An_expired_ticket_is_refused()
    {
        var ticket = Ticket([.. DocsAudiences.All]);
        Assert.True((await Send("/docs/content/overview-AAAA1111.js", ticket)).Passed);

        _clock.Now = Start.AddMinutes(16);
        var (status, passed, _) = await Send("/docs/content/overview-AAAA1111.js", ticket);
        Assert.False(passed);
        Assert.Equal(StatusCodes.Status401Unauthorized, status);
    }

    [Fact]
    public async Task A_tampered_ticket_is_refused()
    {
        var ticket = Ticket([.. DocsAudiences.All]);
        var tampered = ticket[..10] + (ticket[10] == 'x' ? 'y' : 'x') + ticket[11..];

        var (status, passed, _) = await Send("/docs/content/overview-AAAA1111.js", tampered);
        Assert.False(passed);
        Assert.Equal(StatusCodes.Status401Unauthorized, status);
    }

    [Theory]
    [InlineData("/docs/content/not-listed-99999999.js")]
    [InlineData("/docs/content/manifest.json")]
    [InlineData("/docs/content/")]
    [InlineData("/docs/content")]
    [InlineData("/docs/content/no-audience-DDDD4444.js")]
    [InlineData("/docs/content/odd-audience-EEEE5555.js")]
    [InlineData("/docs/content/sub/overview-AAAA1111.js")]
    public async Task A_content_path_the_manifest_does_not_list_is_refused_even_to_an_administrator(string path)
    {
        var (status, passed, _) = await Send(path, Ticket([.. DocsAudiences.All]));

        Assert.False(passed);
        Assert.Equal(StatusCodes.Status403Forbidden, status);
    }

    [Theory]
    [InlineData("/docs/CONTENT/overview-AAAA1111.js")]
    [InlineData("/Docs/Content/overview-AAAA1111.js")]
    [InlineData("/docs//content/overview-AAAA1111.js")]
    [InlineData("/docs\\content\\overview-AAAA1111.js")]
    [InlineData("/docs/content./overview-AAAA1111.js")]
    [InlineData("/docs/content /overview-AAAA1111.js")]
    [InlineData("/docs/content::$INDEX_ALLOCATION/overview-AAAA1111.js")]
    [InlineData("/docs/assets/../content/overview-AAAA1111.js")]
    [InlineData("/docs/./content/overview-AAAA1111.js")]
    // The first segment is folded like every other one.
    [InlineData("/docs./content/manifest.json")]
    [InlineData("/docs./content/overview-AAAA1111.js")]
    [InlineData("/docs../content/overview-AAAA1111.js")]
    [InlineData("/docs /content/overview-AAAA1111.js")]
    [InlineData("/docs. ./content/overview-AAAA1111.js")]
    [InlineData("/ docs/content/overview-AAAA1111.js")]
    [InlineData("/docs\t/content/overview-AAAA1111.js")]
    [InlineData("/docs::$DATA/content/overview-AAAA1111.js")]
    [InlineData("/docs:x/content/overview-AAAA1111.js")]
    [InlineData("/DOCS./CONTENT./overview-AAAA1111.js")]
    [InlineData("/docs.\\content\\overview-AAAA1111.js")]
    // The documentation directory need not be the first segment.
    [InlineData("/x\\..\\docs\\content\\overview-AAAA1111.js")]
    [InlineData("/.\\docs/content/overview-AAAA1111.js")]
    [InlineData("/./docs/content/overview-AAAA1111.js")]
    [InlineData("/x/../docs/content/overview-AAAA1111.js")]
    [InlineData("/x/../docs./content/overview-AAAA1111.js")]
    [InlineData("/admin/../docs/content/overview-AAAA1111.js")]
    [InlineData("/docs/content/../../docs/content/overview-AAAA1111.js")]
    [InlineData("/content/../docs/content/overview-AAAA1111.js")]
    [InlineData("/\\docs\\content\\overview-AAAA1111.js")]
    [InlineData("/\\\\docs\\content\\overview-AAAA1111.js")]
    [InlineData("/.../docs/content/overview-AAAA1111.js")]
    // Dot segments and other names between the two directories.
    [InlineData("/docs/x/../content/overview-AAAA1111.js")]
    [InlineData("/docs/.\\content/overview-AAAA1111.js")]
    [InlineData("/docs/assets\\..\\content\\overview-AAAA1111.js")]
    [InlineData("/docs/assets/..\\content::$DATA/overview-AAAA1111.js")]
    [InlineData("/docs/. /content/overview-AAAA1111.js")]
    [InlineData("/docs/content. ./overview-AAAA1111.js")]
    [InlineData("/docs/content:$I30:$INDEX_ALLOCATION/overview-AAAA1111.js")]
    [InlineData("/docs/..")]
    [InlineData("/docs/../docs/content")]
    public async Task Another_spelling_of_the_content_directory_is_no_way_around_the_gate(string path)
    {
        // With no ticket it is refused like any content file...
        var anonymous = await Send(path, ticket: null);
        Assert.False(anonymous.Passed);
        Assert.Equal(StatusCodes.Status401Unauthorized, anonymous.Status);

        // ...and with every audience it is still not the exact name the manifest lists.
        var administrator = await Send(path, Ticket([.. DocsAudiences.All]));
        Assert.False(administrator.Passed);
        Assert.Equal(StatusCodes.Status403Forbidden, administrator.Status);
    }

    [Theory]
    [InlineData("/docs")]
    [InlineData("/docs/")]
    [InlineData("/Docs")]
    [InlineData("/docs/index.html")]
    [InlineData("/docs/assets/index-abc123.js")]
    [InlineData("/docs/assets/content-abc123.js")]
    [InlineData("/docs/content-types")]
    [InlineData("/docs/contents")]
    [InlineData("/docs/quick-start")]
    [InlineData("/")]
    [InlineData("/content/overview-AAAA1111.js")]
    [InlineData("/content/docs")]
    [InlineData("/api/v1/me/docs-session")]
    [InlineData("/api/v1/me")]
    [InlineData("/api/v1/admin/certificates")]
    [InlineData("/admin/")]
    [InlineData("/admin/assets/index-abc123.js")]
    [InlineData("/admin/settings/content")]
    [InlineData("/user/certificates")]
    [InlineData("/documents/content/x.js")]
    [InlineData("/docs-old/content/x.js")]
    [InlineData("/.well-known/est/cacerts")]
    public async Task A_path_that_cannot_reach_the_content_directory_still_passes_the_gate(string path)
    {
        Assert.False(DocsContentGate.IsContentPath(path));

        var (status, passed, _) = await Send(path, ticket: null);
        Assert.True(passed);
        Assert.Equal(StatusCodes.Status200OK, status);
    }

    [Fact]
    public void Every_spelling_the_file_system_resolves_to_a_content_file_is_a_content_path()
    {
        // The static files are read through a PhysicalFileProvider over wwwroot. Whatever spelling
        // that provider resolves to the gated file on this machine's file system (on Windows:
        // other letter case, trailing dots and spaces, stream suffixes, backslashes, dot segments)
        // must be one the gate answers for. On a case-sensitive file system fewer spellings
        // resolve, and the rule must still cover each one that does.
        var root = Path.Combine(_dir, "wwwroot");
        Directory.CreateDirectory(Path.Combine(root, "docs", "content"));
        Directory.CreateDirectory(Path.Combine(root, "docs", "assets"));
        Directory.CreateDirectory(Path.Combine(root, "x"));
        File.WriteAllText(Path.Combine(root, "docs", "content", "page.js"), "gated");
        using var files = new Microsoft.Extensions.FileProviders.PhysicalFileProvider(root);

        string[] prefixes = ["/", "\\", "//", "/./", "/.\\", "/x/../", "/x\\..\\", "/x/..\\", "/docs/../", "/docs/content/../../", "/x/./../"];
        string[] docs = ["docs", "Docs", "DOCS", "docs.", "docs..", "docs ", "docs. ", "docs::$DATA", "docs::$INDEX_ALLOCATION", "docs:$I30:$INDEX_ALLOCATION", " docs"];
        string[] between = ["/", "\\", "//", "/./", "\\.\\", "/assets/../", "/assets\\..\\", "/x/../", "/content/../"];
        string[] content = ["content", "Content", "CONTENT", "content.", "content ", "content. .", "content::$DATA", "content::$INDEX_ALLOCATION", "content:$I30:$INDEX_ALLOCATION"];
        string[] tails = ["/page.js", "\\page.js", "/./page.js", "/page.js.", "/page.js ", "/page.js::$DATA", "/PAGE.JS", "/x/../page.js"];

        var resolved = 0;
        var missed = new List<string>();
        foreach (var p in prefixes)
            foreach (var d in docs)
                foreach (var b in between)
                    foreach (var c in content)
                        foreach (var t in tails)
                        {
                            var path = p + d + b + c + t;
                            bool exists;
                            try { exists = files.GetFileInfo(path).Exists; }
                            catch (Exception e) when (e is ArgumentException or IOException or NotSupportedException or UnauthorizedAccessException) { exists = false; }
                            if (!exists) continue;
                            resolved++;
                            if (!DocsContentGate.IsContentPath(path)) missed.Add(path);
                        }

        // The plain spelling resolves everywhere, so the loop above did look at the file system.
        Assert.True(files.GetFileInfo("/docs/content/page.js").Exists);
        Assert.True(resolved > 0);
        Assert.True(missed.Count == 0, "Resolved to the gated file but not judged content: " + string.Join(" | ", missed.Take(20)));
        // Whether or not this file system resolves them, none of these is ever "not content".
        foreach (var p in prefixes)
            foreach (var d in docs)
                foreach (var b in between)
                    foreach (var c in content)
                        Assert.True(DocsContentGate.IsContentPath(p + d + b + c + "/page.js"), p + d + b + c + "/page.js");
    }

    [Theory]
    [InlineData("POST")]
    [InlineData("PUT")]
    [InlineData("DELETE")]
    public async Task A_content_path_answers_only_reads(string method)
    {
        var (status, passed, _) = await Send("/docs/content/overview-AAAA1111.js", Ticket([.. DocsAudiences.All]), method);

        Assert.False(passed);
        Assert.Equal(StatusCodes.Status405MethodNotAllowed, status);
    }

    [Fact]
    public async Task A_missing_or_unreadable_manifest_refuses_every_content_file()
    {
        File.WriteAllText(_manifestPath, "{ not json");
        Assert.Equal(StatusCodes.Status403Forbidden, (await Send("/docs/content/overview-AAAA1111.js", Ticket([.. DocsAudiences.All]))).Status);

        File.Delete(_manifestPath);
        Assert.Equal(StatusCodes.Status403Forbidden, (await Send("/docs/content/overview-AAAA1111.js", Ticket([.. DocsAudiences.All]))).Status);
        // The shell does not need it.
        Assert.True((await Send("/docs/", ticket: null)).Passed);
    }

    // ---- the ticket opens nothing else -----------------------------------------------------

    [Theory]
    [InlineData("GET", "/api/v1/me")]
    [InlineData("POST", "/api/v1/me/docs-session")]
    [InlineData("GET", "/api/v1/admin/users")]
    [InlineData("GET", "/admin/")]
    public async Task The_ticket_does_not_authenticate_a_request_to_anything_else(string method, string path)
    {
        var (_, passed, http) = await Send(path, Ticket([.. DocsAudiences.All]), method);

        // The gate passes the request on exactly as it came: nobody is signed in by the cookie,
        // so the API's own Bearer authentication is what answers, and it answers 401.
        Assert.True(passed);
        Assert.NotEqual(true, http.User.Identity?.IsAuthenticated);
        Assert.Empty(http.User.Claims);
    }

    [Fact]
    public void Only_the_gate_reads_the_ticket_and_no_authentication_scheme_knows_the_cookie()
    {
        var root = RepoRoot();
        var readers = new List<string>();
        var mentions = new List<string>();
        foreach (var project in Directory.EnumerateDirectories(root, "ModularCA.*"))
        {
            foreach (var file in Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories))
            {
                var relative = Path.GetRelativePath(root, file).Replace('\\', '/');
                if (relative.Contains("/bin/") || relative.Contains("/obj/"))
                    continue;
                var source = File.ReadAllText(file);
                if (Regex.IsMatch(source, @"_tickets\.Read\(|DocsTicketProtector\b[^;]*\.Read\(|tickets\.Read\("))
                    readers.Add(relative);
                if (source.Contains("DocsTicketProtector", StringComparison.Ordinal) || source.Contains("__Secure-ModularCA-Docs", StringComparison.Ordinal))
                    mentions.Add(relative);
            }
        }

        Assert.Equal(["ModularCA.API/Middleware/DocsContentGateMiddleware.cs"], readers);
        // Everything that knows the ticket exists: the type itself, the gate that reads it, the
        // endpoint that issues it, sign-out that clears it, and the registration.
        Assert.Equal(
            [
                "ModularCA.API/Controllers/v1/Account/MeController.cs",
                "ModularCA.API/Controllers/v1/Auth/AuthController.cs",
                "ModularCA.API/Middleware/DocsContentGateMiddleware.cs",
                "ModularCA.API/StartModularCA.cs",
                "ModularCA.Auth/Docs/DocsContentGate.cs",
                "ModularCA.Auth/Docs/DocsTicket.cs",
            ],
            mentions.Order(StringComparer.Ordinal).ToList());
    }

    // ---- the endpoint ----------------------------------------------------------------------

    [Fact]
    public void The_ticket_endpoints_need_a_signed_in_caller_and_work_in_every_instance_mode()
    {
        var controller = ApiAssembly.TypeNamed(MeControllerName);
        Assert.NotEmpty(controller.GetCustomAttributes<AuthorizeAttribute>());

        foreach (var name in new[] { "PostDocsSession", "DeleteDocsSession" })
        {
            var action = controller.GetMethod(name)!;
            Assert.Empty(action.GetCustomAttributes(true).OfType<IAllowAnonymous>());
            // Manage: a mutating verb that changes nothing on the instance. Reading the
            // documentation has to work in restricted, maintenance and DR mode too.
            Assert.Equal(ModeOperation.Manage, action.GetCustomAttribute<ModeGateAttribute>()!.Operation);
        }
    }

    [Fact]
    public async Task Asking_for_a_ticket_sets_the_cookie_with_the_caller_s_audiences()
    {
        var w = new ControlledUserWorld();
        var groupAuth = new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance);
        var type = ApiAssembly.TypeNamed(MeControllerName);
        var controller = (ControllerBase)Activator.CreateInstance(type, new CurrentUserStub(w.Operator), w.Db, groupAuth, null, null)!;
        var http = new DefaultHttpContext();
        controller.ControllerContext = new ControllerContext { HttpContext = http };

        var result = await (Task<IActionResult>)type.GetMethod("PostDocsSession")!.Invoke(controller, [_tickets])!;

        Assert.IsType<OkObjectResult>(result);
        var cookie = Assert.Single(http.Response.Headers.SetCookie.ToArray())!;
        Assert.StartsWith(DocsTicketProtector.CookieName + "=", cookie);
        Assert.Contains("path=/docs", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("domain=", cookie, StringComparison.OrdinalIgnoreCase);

        var value = Uri.UnescapeDataString(cookie[(DocsTicketProtector.CookieName.Length + 1)..cookie.IndexOf(';')]);
        var ticket = _tickets.Read(value)!;
        Assert.Equal(w.Operator, ticket.UserId);
        Assert.Equal([DocsAudiences.Operator, DocsAudiences.Requester], ticket.Audiences);
        // As long as an access token lives.
        Assert.Equal(Start.AddMinutes(ModularCA.Shared.Utils.SessionLifetime.AccessTokenMinutes), ticket.ExpiresUtc);
    }

    [Fact]
    public void Clearing_the_ticket_expires_the_cookie_on_its_own_path()
    {
        var type = ApiAssembly.TypeNamed(MeControllerName);
        var controller = (ControllerBase)Activator.CreateInstance(type, new CurrentUserStub(Guid.NewGuid()), null, null, null, null)!;
        var http = new DefaultHttpContext();
        controller.ControllerContext = new ControllerContext { HttpContext = http };

        Assert.IsType<NoContentResult>(type.GetMethod("DeleteDocsSession")!.Invoke(controller, []));

        var cookie = Assert.Single(http.Response.Headers.SetCookie.ToArray())!;
        Assert.StartsWith(DocsTicketProtector.CookieName + "=;", cookie);
        Assert.Contains("path=/docs", cookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("expires=Thu, 01 Jan 1970", cookie, StringComparison.OrdinalIgnoreCase);
    }

    // ---- the manifest ----------------------------------------------------------------------

    [Fact]
    public void A_manifest_of_another_shape_is_refused_rather_than_read_loosely()
    {
        Assert.Throws<System.Text.Json.JsonException>(() => DocsContentManifest.Parse("""{ "version": 2, "files": {} }"""));
        Assert.Throws<System.Text.Json.JsonException>(() => DocsContentManifest.Parse("""{ "files": {} }"""));
        Assert.Throws<System.Text.Json.JsonException>(() => DocsContentManifest.Parse("""[]"""));
        Assert.ThrowsAny<System.Text.Json.JsonException>(() => DocsContentManifest.Parse("nonsense"));
        Assert.Equal(0, DocsContentManifest.Parse("""{ "version": 1, "files": {} }""").Count);
    }

    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir != null && !dir.EnumerateFiles("*.sln").Any())
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>A signed-in caller with the given id.</summary>
    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }
}
