using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Interfaces;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Api;

/// <summary>
/// Each card of the console's Settings page saves only its own fields of the security policy
/// through <c>PUT /api/v1/admin/security-policy</c>. A field the body leaves out keeps its stored
/// value, and no check on the fields sent needs a field another card holds: the keystore scrypt
/// cost, the one check across fields, uses the stored values for what is not sent.
/// </summary>
public sealed class SecurityPolicyCardSaveTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.Admin.";

    private sealed class CurrentUserStub(Guid id) : ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = $"user-{id:N}" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>
    /// The fields each card sends, with new values. Mirrors SECURITY_POLICY_CARDS in
    /// modularca.adminui/src/pages/settingsCardSaves.ts.
    /// </summary>
    private static readonly Dictionary<string, (string Name, object? Value)[]> Cards = new()
    {
        ["lockout"] = [("MaxFailedLoginAttempts", (int?)9), ("LockoutMinutes", (int?)45), ("LoginResponseDelayMs", (int?)250)],
        ["loginBanner"] = [("LoginBannerTitle", "New title"), ("LoginBanner", "New banner")],
        ["revocationCheck"] = [("RequireMtlsOcspCheck", (bool?)true)],
        ["sessionLimits"] = [("SessionIdleTimeoutMinutes", (int?)25), ("MaxConcurrentSessions", (int?)6), ("MaxSessionLifetimeHours", (int?)10)],
        ["stepUp"] =
        [
            ("StepUpTokenTtlSeconds", (int?)200), ("MfaSessionTtlSeconds", (int?)600), ("WebAuthnChallengeTtlSeconds", (int?)300),
            ("RequireWebAuthnUserVerification", (bool?)false), ("StepUpFailureThreshold", (int?)8), ("StepUpFailureWindowSeconds", (int?)900),
        ],
        ["selfApproval"] = [("AllowSystemSuperSelfApproval", (bool?)false)],
        ["ocspResponder"] =
        [
            ("AllowCaDirectSigning", (bool?)true), ("RequireNoCheckExtension", (bool?)true), ("RequireSignedRequests", (bool?)true),
            ("DefaultGoodResponseTtlMinutes", (int?)90), ("DefaultRevokedResponseTtlMinutes", (int?)20), ("MaxSingleRequestsPerRequest", (int?)8),
        ],
    };

    /// <summary>A row with a value other than the default in every field, the scrypt cost one stored before its checks existed.</summary>
    private static SecurityPolicyEntity StoredRow() => new()
    {
        MaxFailedLoginAttempts = 7, LockoutMinutes = 30, SessionIdleTimeoutMinutes = 20, MaxConcurrentSessions = 4, MaxSessionLifetimeHours = 24,
        LoginResponseDelayMs = 400, LoginBanner = "Stored banner", LoginBannerTitle = "Stored title", AllowSystemSuperSelfApproval = true,
        RequireMtlsOcspCheck = false, StepUpTokenTtlSeconds = 120, MfaSessionTtlSeconds = 400, WebAuthnChallengeTtlSeconds = 200,
        RequireWebAuthnUserVerification = true, StepUpFailureThreshold = 6, StepUpFailureWindowSeconds = 600, AllowCaDirectSigning = false,
        RequireNoCheckExtension = false, RequireSignedRequests = false, DefaultGoodResponseTtlMinutes = 70, DefaultRevokedResponseTtlMinutes = 10,
        MaxSingleRequestsPerRequest = 5, KeystoreScryptN = 30000, KeystoreScryptR = 9, KeystoreScryptP = 2, UserQuorum = 2,
        RequireKeyCeremony = false, CeremonyRequiredApprovals = 3, MaxValidityDays = 400, ValidityCeilingBehavior = ValidityCeilingBehavior.Refuse,
        UserCeremonyRequiredApprovals = 2, PqcOnlySince = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc),
    };

    /// <summary>Saves <paramref name="props"/> over <paramref name="stored"/> and returns the answer and the row then stored.</summary>
    private static async Task<(IActionResult Result, SecurityPolicyEntity Stored)> SaveAsync(SecurityPolicyEntity stored, (string Name, object? Value)[] props)
    {
        var db = InMemoryDbContextFactory.Create();
        db.SecurityPolicies.Add(stored);
        db.SaveChanges();
        var actor = Guid.NewGuid();
        IDistributedCache cache = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        var controller = Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "AdminSecurityPolicyController"),
            db, InstanceCeremonyEndpointTests.Fake<ModularCA.Shared.Interfaces.ISecurityPolicyService>.Create(),
            new RecordingAuditService(), new CurrentUserStub(actor),
            InstanceCeremonyEndpointTests.Fake<ModularCA.Auth.Authorization.IControlledUserCeremonyService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ModularCA.Auth.Authorization.ICaGroupAuthorizationService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ISpacePolicyChangeService>.Create(), cache)!;
        var http = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", actor.ToString()) }, "test")),
        };
        http.Items["IsSystemAdmin"] = true;
        controller.GetType().GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
            .SetValue(controller, new ControllerContext { HttpContext = http });

        var requestType = ApiAssembly.TypeNamed(Ns + "SecurityPolicyUpdateRequest");
        var request = Activator.CreateInstance(requestType)!;
        foreach (var (name, value) in props)
            requestType.GetProperty(name)!.SetValue(request, value);
        var token = Guid.NewGuid().ToString("N");
        cache.SetString($"mfa-stepup:{actor}:{StepUpOps.UpdateConfig}", token);
        var result = await (Task<IActionResult>)controller.GetType().GetMethod("Update")!.Invoke(controller, [request, token])!;

        db.ChangeTracker.Clear();
        return (result, await db.SecurityPolicies.AsNoTracking().SingleAsync());
    }

    [Theory]
    [InlineData("lockout")]
    [InlineData("loginBanner")]
    [InlineData("revocationCheck")]
    [InlineData("sessionLimits")]
    [InlineData("stepUp")]
    [InlineData("selfApproval")]
    [InlineData("ocspResponder")]
    public async Task A_card_save_changes_its_own_fields_and_leaves_every_other_field_as_stored(string card)
    {
        var before = StoredRow();
        var sent = Cards[card];

        var (result, stored) = await SaveAsync(StoredRow(), sent);

        Assert.IsType<OkObjectResult>(result);
        var sentNames = sent.Select(p => p.Name).ToHashSet();
        foreach (var (name, value) in sent)
            Assert.Equal(value, typeof(SecurityPolicyEntity).GetProperty(name)!.GetValue(stored));
        foreach (var property in typeof(SecurityPolicyEntity).GetProperties(BindingFlags.Instance | BindingFlags.Public))
        {
            if (sentNames.Contains(property.Name) || property.Name is nameof(SecurityPolicyEntity.Id) or nameof(SecurityPolicyEntity.UpdatedAt))
                continue;
            Assert.True(Equals(property.GetValue(before), property.GetValue(stored)), $"{property.Name} changed on a save of {card}");
        }
    }

    [Fact]
    public void Every_card_field_is_on_one_card_and_is_a_field_of_the_request()
    {
        var names = Cards.Values.SelectMany(fields => fields.Select(f => f.Name)).ToList();
        Assert.Equal(names.Count, names.Distinct().Count());
        var requestType = ApiAssembly.TypeNamed(Ns + "SecurityPolicyUpdateRequest");
        foreach (var name in names)
        {
            Assert.NotNull(requestType.GetProperty(name));
            Assert.NotNull(typeof(SecurityPolicyEntity).GetProperty(name));
        }
    }
}
