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
/// A sign-in that began with a client certificate is completed by a second factor up to fifteen
/// minutes later; the certificate must still count then. A certificate revoked, or stopped by a
/// CA above it (revoked, on hold, disabled or in a disabled space), between the two factors fails
/// the completion with 403 and no session. The pending token names the credential; one minted
/// before it did needs some usable credential of the account. A password first factor is not
/// affected.
/// </summary>
public sealed class CertificateFirstCompletionTests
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
        public Guid SpaceId { get; } = Guid.NewGuid();
        public Guid CaId { get; } = Guid.NewGuid();
        public Guid CaCertificateId { get; } = Guid.NewGuid();
        public Guid LeafCertificateId { get; } = Guid.NewGuid();
        public Guid CredentialId { get; } = Guid.NewGuid();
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
            db.Users.Add(new UserEntity { Id = UserId, Username = "cleo", Email = "cleo@example.test", IsActive = true, SecurityStamp = "s" });
            db.TotpSecrets.Add(new TotpSecretEntity
            {
                UserId = UserId, IsVerified = true,
                EncryptedSecretKey = DataProtection.CreateProtector("TotpSecret").Protect(Secret),
            });
            db.Spaces.Add(new SpaceEntity { Id = SpaceId, Name = "completion", Slug = "completion" });
            db.Certificates.Add(Row(CaCertificateId, isCa: true, issuer: null, "CN=Completion CA"));
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = CaId, Name = "Completion CA", Label = "completion-ca", SpaceId = SpaceId, CertificateId = CaCertificateId, IsEnabled = true,
            });
            db.Certificates.Add(Row(LeafCertificateId, isCa: false, issuer: CaCertificateId, "CN=cleo"));
            db.MtlsCredentials.Add(new MtlsCredentialEntity
            {
                Id = CredentialId, UserId = UserId, CertificateId = LeafCertificateId, SigningCaId = CaId,
                Thumbprint = "cleo-thumbprint", SerialNumber = "02", ExpiresAt = DateTime.UtcNow.AddDays(30),
            });
            db.SaveChanges();
        }

        private static CertificateEntity Row(Guid id, bool isCa, Guid? issuer, string subject) => new()
        {
            CertificateId = id, SerialNumber = isCa ? "01" : "02", SubjectDN = subject, Issuer = "CN=Completion CA",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", IsCA = isCa, IssuerCertificateId = issuer,
            NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddYears(1),
        };

        public ModularCADbContext Db() =>
            new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

        public void Dispose() => _connection.Dispose();

        public void Change(Action<ModularCADbContext> change)
        {
            using var db = Db();
            change(db);
            db.SaveChanges();
        }

        /// <summary>Completes a sign-in whose pending token holds <paramref name="value"/> with the current TOTP code.</summary>
        public async Task<IActionResult> TotpVerifyAsync(string value)
        {
            var mfaToken = PendingMfaToken.NewToken();
            await Cache.SetStringAsync(PendingMfaToken.IssuedKey(mfaToken), DateTime.UtcNow.ToString("O") + "|" + PendingMfaToken.HashEndTag(ModularCA.Auth.Utils.SessionEndTag.Of(null)));
            await Cache.SetStringAsync(PendingMfaToken.Key(mfaToken), value);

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

        public int Sessions()
        {
            using var db = Db();
            return db.RefreshTokens.AsNoTracking().Count(t => t.UserId == UserId);
        }

        public bool AuditedRefusal()
            => Audit.Entries.Any(e => e.Action == ModularCA.Shared.Enums.AuditActionType.UserLoginFailed
                && System.Text.Json.JsonSerializer.Serialize(e.Details).Contains("mtls_first_factor_unusable"));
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
        var hash = HMACSHA1.HashData(key, step);
        var offset = hash[^1] & 0x0F;
        var code = ((hash[offset] & 0x7F) << 24 | hash[offset + 1] << 16 | hash[offset + 2] << 8 | hash[offset + 3]) % 1_000_000;
        return code.ToString("D6");
    }

    private static string CertificateFirst(World w) => PendingMfaToken.Encode(w.UserId, PendingMfaToken.Certificate, w.CredentialId);

    private static void AssertRefused(World w, IActionResult result)
    {
        var refused = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, refused.StatusCode);
        Assert.Equal(0, w.Sessions());
        Assert.True(w.AuditedRefusal());
    }

    [Fact]
    public async Task A_certificate_that_still_counts_completes_the_sign_in()
    {
        using var w = new World();

        Assert.IsType<OkObjectResult>(await w.TotpVerifyAsync(CertificateFirst(w)));
        Assert.Equal(1, w.Sessions());
    }

    [Theory]
    [InlineData("ca disabled")]
    [InlineData("space disabled")]
    [InlineData("issuer revoked")]
    [InlineData("certificate revoked")]
    [InlineData("credential revoked")]
    public async Task A_certificate_stopped_between_the_factors_fails_the_completion(string how)
    {
        using var w = new World();
        w.Change(db =>
        {
            switch (how)
            {
                case "ca disabled": db.CertificateAuthorities.Single(c => c.Id == w.CaId).IsEnabled = false; break;
                case "space disabled": db.Spaces.Single(s => s.Id == w.SpaceId).IsEnabled = false; break;
                case "issuer revoked": db.Certificates.Single(c => c.CertificateId == w.CaCertificateId).Revoked = true; break;
                case "certificate revoked": db.Certificates.Single(c => c.CertificateId == w.LeafCertificateId).Revoked = true; break;
                default: db.MtlsCredentials.Single(c => c.Id == w.CredentialId).IsRevoked = true; break;
            }
        });

        AssertRefused(w, await w.TotpVerifyAsync(CertificateFirst(w)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_token_minted_before_the_credential_was_recorded_needs_some_usable_credential(bool stopped)
    {
        using var w = new World();
        var earlier = $"{PendingMfaToken.Certificate}:{w.UserId}";
        if (stopped)
            w.Change(db => db.CertificateAuthorities.Single(c => c.Id == w.CaId).IsEnabled = false);

        var result = await w.TotpVerifyAsync(earlier);

        if (stopped)
            AssertRefused(w, result);
        else
            Assert.IsType<OkObjectResult>(result);
    }

    [Fact]
    public async Task A_password_first_factor_is_not_affected()
    {
        using var w = new World();
        w.Change(db => db.CertificateAuthorities.Single(c => c.Id == w.CaId).IsEnabled = false);

        Assert.IsType<OkObjectResult>(await w.TotpVerifyAsync(PendingMfaToken.Encode(w.UserId, PendingMfaToken.Password)));
    }
}
