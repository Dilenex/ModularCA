using System.Text.Json;
using System.Text.RegularExpressions;
using ModularCA.Core.Services;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// A new enrollment token may be restricted only to a protocol something redeems a token under.
/// The console offered EST and <c>POST /api/v1/admin/enrollment-tokens</c> stored any string,
/// while a token is read in two places only: the public enrollment page (QR) and the SCEP
/// challenge password. A token for anything else could never be used. The accepted names are
/// <see cref="EnrollmentTokenService.ConsumedProtocols"/>, which the two readers name themselves
/// by; tokens stored before the check stay listed, as recorded, and revocable.
/// </summary>
public sealed class EnrollmentTokenProtocolTests
{
    private const string Controller = "Admin.AdminEnrollmentTokenController";
    private const string Path = "/api/v1/admin/enrollment-tokens";

    private static Guid SystemAdmin(World w)
        => w.User("sys-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));

    /// <summary>A world in which SCEP is switched on instance-wide, so a SCEP token can be made.</summary>
    private static World NewWorld()
    {
        var w = new World();
        w.Db.FeatureFlags.Add(new FeatureFlagEntity { Name = "SCEP.Enabled", Enabled = true });
        w.Db.SaveChanges();
        return w;
    }

    /// <summary>
    /// POST for a token accepted at space A's CA, restricted to <paramref name="protocol"/>. A token
    /// the public enrollment page accepts names A's certificate and request profiles; a SCEP token
    /// names none.
    /// </summary>
    private static Call Generate(World w, string? protocol)
    {
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.GenerateEnrollmentTokenRequest");
        var request = Activator.CreateInstance(type)!;
        type.GetProperty("Protocol")!.SetValue(request, protocol);
        type.GetProperty("Scope")!.SetValue(request, EnrollmentTokenScope.Ca);
        type.GetProperty("ScopeId")!.SetValue(request, (Guid?)w.A.CaId);
        if (!string.Equals(protocol?.Trim(), "SCEP", StringComparison.OrdinalIgnoreCase))
        {
            type.GetProperty("CertProfileId")!.SetValue(request, (Guid?)w.A.SpaceProfile);
            type.GetProperty("RequestProfileId")!.SetValue(request, (Guid?)w.A.RequestProfile);
        }
        return Send("POST", Controller, "GenerateToken", Path, ("request", request));
    }

    private static List<EnrollmentTokenEntity> Tokens(World w)
    {
        w.Db.ChangeTracker.Clear();
        return w.Db.EnrollmentTokens.ToList();
    }

    [Theory]
    [InlineData("EST")]
    [InlineData("est")]
    [InlineData("ACME")]
    [InlineData("CMP")]
    [InlineData("MSAE")]
    [InlineData("QR-code")]
    public async Task A_protocol_nothing_reads_a_token_under_is_a_400_and_no_token_is_made(string protocol)
    {
        var w = NewWorld();
        var before = Tokens(w).Count;

        var (status, body) = await SendAsync(w, SystemAdmin(w), Generate(w, protocol));

        Assert.Equal(400, status);
        var error = JsonDocument.Parse(body).RootElement.GetProperty("error").GetString()!;
        Assert.Contains($"'{protocol}'", error);
        Assert.Contains("one of QR, SCEP", error);
        Assert.Equal(before, Tokens(w).Count);
    }

    [Theory]
    [InlineData("QR", "QR")]
    [InlineData("qr", "QR")]
    [InlineData("SCEP", "SCEP")]
    [InlineData(" Scep ", "SCEP")]
    [InlineData(null, null)]
    [InlineData("", null)]
    [InlineData("   ", null)]
    public async Task A_protocol_a_token_is_read_under_is_stored_in_its_one_spelling_and_none_is_no_restriction(string? protocol, string? stored)
    {
        var w = NewWorld();
        var before = Tokens(w).Select(t => t.Id).ToHashSet();

        var (status, body) = await SendAsync(w, SystemAdmin(w), Generate(w, protocol));

        Assert.True(status == 200, body);
        var made = Assert.Single(Tokens(w), t => !before.Contains(t.Id));
        Assert.Equal(stored, made.Protocol);
        Assert.Equal(w.A.CaId, made.CertificateAuthorityId);
    }

    [Fact]
    public async Task A_token_stored_for_EST_is_still_listed_as_recorded_and_can_be_revoked()
    {
        var w = new World();
        var old = new EnrollmentTokenEntity
        {
            Id = Guid.NewGuid(), Token = "hash-of-an-old-est-token", ExpiresAt = DateTime.UtcNow.AddDays(1), MaxUses = 1, UsesRemaining = 1,
            Protocol = "EST", SpaceId = w.A.SpaceId, CertificateAuthorityId = w.A.CaId,
        };
        w.Db.EnrollmentTokens.Add(old);
        w.Db.SaveChanges();
        var admin = SystemAdmin(w);

        var (listStatus, list) = await SendAsync(w, admin, Get(Controller, "ListTokens", Path));
        Assert.Equal(200, listStatus);
        var row = JsonDocument.Parse(list).RootElement.GetProperty("items").EnumerateArray()
            .Single(e => string.Equals(e.GetProperty("Id").GetString(), old.Id.ToString(), StringComparison.OrdinalIgnoreCase));
        Assert.Equal("EST", row.GetProperty("Protocol").GetString());

        var (revokeStatus, _) = await SendAsync(w, admin, Send("DELETE", Controller, "RevokeToken", $"{Path}/{old.Id}", ("id", old.Id)));
        Assert.Equal(200, revokeStatus);
        Assert.True(Tokens(w).Single(t => t.Id == old.Id).IsRevoked);
    }

    [Fact]
    public void The_accepted_protocols_are_the_two_a_token_is_presented_under_matched_without_case()
    {
        Assert.Equal(["QR", "SCEP"], EnrollmentTokenService.ConsumedProtocols);
        Assert.Equal(EnrollmentTokenService.QrProtocol, EnrollmentTokenService.ConsumedProtocols[0]);
        Assert.Equal(EnrollmentTokenService.ScepProtocol, EnrollmentTokenService.ConsumedProtocols[1]);

        // Every name the POST stores is one a reader accepts, and an unrestricted token is
        // accepted by every reader.
        foreach (var consumer in EnrollmentTokenService.ConsumedProtocols)
        {
            Assert.True(EnrollmentTokenService.TryNormalizeProtocol(consumer.ToLowerInvariant(), out var stored));
            Assert.Equal(consumer, stored);
            Assert.True(EnrollmentTokenService.ProtocolAccepts(stored, consumer));
            Assert.True(EnrollmentTokenService.ProtocolAccepts(null, consumer));
            Assert.True(EnrollmentTokenService.ProtocolAccepts(" ", consumer));
            // What an earlier build stored is refused by both readers, as it always was.
            Assert.False(EnrollmentTokenService.ProtocolAccepts("EST", consumer));
        }
        Assert.False(EnrollmentTokenService.ProtocolAccepts("QR", "SCEP"));
        Assert.False(EnrollmentTokenService.TryNormalizeProtocol("EST", out var refused));
        Assert.Null(refused);
    }

    [Fact]
    public void A_bearer_token_is_redeemed_in_two_places_and_each_names_its_protocol_by_the_constant()
    {
        var dir = AppContext.BaseDirectory;
        while (!File.Exists(System.IO.Path.Combine(dir, "ModularCA.sln"))) dir = System.IO.Path.GetDirectoryName(dir)!;

        // Every call of ValidateAndConsumeAsync in the product, with the protocol argument it passes.
        var call = new Regex(@"\.ValidateAndConsumeAsync\(\s*[^,]+,\s*[^,]+,\s*([^,]+),", RegexOptions.Compiled);
        var calls = Directory.EnumerateDirectories(dir, "ModularCA.*")
            .SelectMany(project => Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories))
            .Where(file => !file.Contains($"{System.IO.Path.DirectorySeparatorChar}obj{System.IO.Path.DirectorySeparatorChar}")
                && !file.Contains($"{System.IO.Path.DirectorySeparatorChar}bin{System.IO.Path.DirectorySeparatorChar}"))
            .SelectMany(file => call.Matches(File.ReadAllText(file)).Select(m => (File: System.IO.Path.GetFileName(file), Protocol: m.Groups[1].Value.Trim())))
            .OrderBy(c => c.File, StringComparer.Ordinal)
            .ToList();

        // A third reader means a third name in EnrollmentTokenService.ConsumedProtocols, and one
        // fewer means one fewer there: the POST accepts exactly what is read.
        Assert.Equal(
            [("EnrollmentAuthorizationService.cs", "EnrollmentTokenService.ScepProtocol"), ("PublicEnrollmentController.cs", "EnrollmentTokenService.QrProtocol")],
            calls);
        Assert.Equal(EnrollmentTokenService.ConsumedProtocols.Count, calls.Count);
    }
}
