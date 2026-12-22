using System.IdentityModel.Tokens.Jwt;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Authorization;
using ModularCA.Auth.Services;
using ModularCA.Auth.Utils;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// A user's default access badge narrows every new session, not only a password-only one: a
/// password sign-in completed with TOTP starts wearing it too. The certificate paths are covered in
/// <see cref="MtlsRevokedCertificateTests"/>.
/// </summary>
public sealed class DefaultBadgeSignInTests
{
    private const string TotpControllerName = "ModularCA.API.Controllers.v1.Auth.TotpController";
    private const string Secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";

    private sealed class NoDpop : IDpopProofService
    {
        public Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default) => Task.FromResult<string?>(null);
    }

    private sealed class FixedPolicy : ISecurityPolicyService
    {
        private readonly SecurityPolicyEntity _policy = new() { SessionIdleTimeoutMinutes = 0, MaxSessionLifetimeHours = 0, LoginResponseDelayMs = 0, MaxConcurrentSessions = 0 };
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(_policy);
        public void InvalidateCache() { }
    }

    private sealed class World : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new("DataSource=:memory:");
        public Guid UserId { get; } = Guid.NewGuid();
        public Guid BadgeId { get; } = Guid.NewGuid();
        public SystemConfig Config { get; } = new()
        {
            JWT = new JwtConfig { Secret = new string('k', 64) },
            Security = new SecurityConfig { BindRefreshTokenToIp = false, BindRefreshTokenToFingerprint = false },
        };
        public RecordingAuditService Audit { get; } = new();
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public IDataProtectionProvider DataProtection { get; } = new EphemeralDataProtectionProvider();

        public World()
        {
            _connection.Open();
            using var db = Db();
            db.Database.EnsureCreated();
            db.Users.Add(new UserEntity { Id = UserId, Username = "tara", Email = "tara@example.test", IsActive = true, SecurityStamp = "s" });
            db.TotpSecrets.Add(new TotpSecretEntity
            {
                UserId = UserId, IsVerified = true,
                EncryptedSecretKey = DataProtection.CreateProtector("TotpSecret").Protect(Secret),
            });
            db.AccessBadges.Add(new AccessBadgeEntity { Id = BadgeId, UserId = UserId, Name = "Narrow", IsDefault = true });
            db.SaveChanges();
        }

        public ModularCADbContext Db() =>
            new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

        public void Dispose() => _connection.Dispose();

        /// <summary>
        /// Completes a password-first sign-in with the current TOTP code, running
        /// <paramref name="betweenFactors"/> after the first factor and before the second.
        /// </summary>
        public async Task<IActionResult> TotpVerifyAsync(Action<ModularCADbContext>? betweenFactors = null)
        {
            var mfaToken = PendingMfaToken.NewToken();
            DateTime? readAtFirstFactor;
            using (var first = Db())
                readAtFirstFactor = first.Users.AsNoTracking().Single(u => u.Id == UserId).SessionsNotValidBefore;
            await PendingMfaToken.StoreAsync(Cache, mfaToken, UserId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), ModularCA.Auth.Utils.SessionEndTag.Of(readAtFirstFactor));
            if (betweenFactors != null)
            {
                using var between = Db();
                betweenFactors(between);
                between.SaveChanges();
            }

            using var db = Db();
            var type = ApiAssembly.TypeNamed(TotpControllerName);
            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var available = new object[] { db, Cache, new JwtTokenService(Config), Audit, Config, new FixedPolicy(), DataProtection, new InProcessReplayGuard() };
            var controller = ctor.Invoke(ctor.GetParameters()
                .Select(p => available.FirstOrDefault(a => p.ParameterType.IsInstanceOfType(a)))
                .ToArray());
            var services = new ServiceCollection()
                .AddSingleton<IDpopProofService>(new NoDpop())
                .AddSingleton(new AccessBadgeService(db))
                .BuildServiceProvider();
            type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = new DefaultHttpContext { RequestServices = services } });

            var method = type.GetMethods().Single(m => m.Name == "Verify" && m.GetParameters().Length == 1);
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("MfaToken")!.SetValue(request, mfaToken);
            request.GetType().GetProperty("Code")!.SetValue(request, CurrentCode());
            return await (Task<IActionResult>)method.Invoke(controller, new[] { request })!;
        }

        public List<RefreshTokenEntity> RefreshTokens()
        {
            using var db = Db();
            return db.RefreshTokens.AsNoTracking().Where(t => t.UserId == UserId).ToList();
        }
    }

    /// <summary>The RFC 6238 code for <see cref="Secret"/> at the current time step.</summary>
    private static string CurrentCode()
    {
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        var key = new byte[Secret.Length * 5 / 8];
        int buffer = 0, bits = 0, index = 0;
        foreach (var c in Secret)
        {
            buffer = (buffer << 5) | alphabet.IndexOf(c);
            bits += 5;
            if (bits >= 8) { bits -= 8; key[index++] = (byte)(buffer >> bits); }
        }
        var step = BitConverter.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
        if (BitConverter.IsLittleEndian) Array.Reverse(step);
        // RFC 6238 TOTP is defined over HMAC-SHA1, as in the controller.
        var hash = HMACSHA1.HashData(key, step);
        var offset = hash[^1] & 0x0F;
        var code = ((hash[offset] & 0x7F) << 24 | hash[offset + 1] << 16 | hash[offset + 2] << 8 | hash[offset + 3]) % 1_000_000;
        return code.ToString("D6");
    }

    [Fact]
    public async Task A_sign_in_completed_with_totp_starts_wearing_the_default_badge()
    {
        using var w = new World();

        var ok = Assert.IsType<OkObjectResult>(await w.TotpVerifyAsync());

        var token = (string)ok.Value!.GetType().GetProperty("Token")!.GetValue(ok.Value)!;
        Assert.Equal(w.BadgeId.ToString(), new JwtSecurityTokenHandler().ReadJwtToken(token)
            .Claims.SingleOrDefault(c => c.Type == AccessBadgeContext.BadgeClaim)?.Value);
        Assert.Equal(w.BadgeId, Assert.Single(w.RefreshTokens()).AccessBadgeId);
    }

    /// <summary>
    /// A password step passed before every session of the account was ended does not complete
    /// into a session after it: the second factor is answered as an expired pending sign-in, no
    /// refresh token is issued, and the refusal is audited.
    /// </summary>
    [Fact]
    public async Task A_sign_in_begun_before_every_session_was_ended_does_not_complete()
    {
        using var w = new World();

        var result = await w.TotpVerifyAsync(db =>
            db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow.AddSeconds(1));

        var refused = Assert.IsType<UnauthorizedObjectResult>(result);
        Assert.Contains("invalid or expired", System.Text.Json.JsonSerializer.Serialize(refused.Value));
        Assert.Empty(w.RefreshTokens());
        Assert.Contains(w.Audit.Failed, e => e.Action == ModularCA.Shared.Enums.AuditActionType.UserLoginFailed);
    }

    /// <summary>
    /// The account's sessions ended after the password step with an instant older than the first
    /// factor (as a commit racing the first factor or a clock behind would leave it): the change
    /// of the session-end tag refuses the second factor all the same, exactly.
    /// </summary>
    [Fact]
    public async Task A_sign_in_whose_sessions_ended_after_the_first_factor_does_not_complete_whatever_the_instant()
    {
        using var w = new World();

        var result = await w.TotpVerifyAsync(db => db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow.AddHours(-1));

        Assert.Contains("invalid or expired", System.Text.Json.JsonSerializer.Serialize(Assert.IsType<UnauthorizedObjectResult>(result).Value));
        Assert.Empty(w.RefreshTokens());
    }

    /// <summary>
    /// A stamp rotated between the factors by a rename or a group change ends no session, so the
    /// sign-in completes.
    /// </summary>
    [Fact]
    public async Task A_stamp_rotated_by_a_group_change_between_the_factors_does_not_refuse_the_sign_in()
    {
        using var w = new World();

        var result = await w.TotpVerifyAsync(db => db.Users.Single(u => u.Id == w.UserId).SecurityStamp = "rotated by a group change");

        Assert.IsType<OkObjectResult>(result);
        Assert.Single(w.RefreshTokens());
    }

    /// <summary>
    /// An instant far in the future recorded before the sign-in began (an end recorded while a
    /// clock ran fast) does not refuse every sign-in: the tag is unchanged, and an instant beyond
    /// the margin is not applied.
    /// </summary>
    [Fact]
    public async Task An_instant_far_in_the_future_does_not_refuse_a_sign_in()
    {
        using var w = new World();
        using (var db = w.Db())
        {
            db.Users.Single(u => u.Id == w.UserId).SessionsNotValidBefore = DateTime.UtcNow.AddHours(1);
            db.SaveChanges();
        }

        var result = await w.TotpVerifyAsync();

        Assert.IsType<OkObjectResult>(result);
        Assert.Single(w.RefreshTokens());
    }
}
