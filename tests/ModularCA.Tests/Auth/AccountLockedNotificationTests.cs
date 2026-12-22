using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using ModularCA.Auth.Services;
using ModularCA.Auth.Utils;
using ModularCA.Core.Helpers;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Management;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// A lockout sends the account-locked notification whichever path set it: a wrong password at
/// sign-in, a wrong old password at the password change before sign-in and at a signed-in
/// password change, a client certificate that fails chain validation at certificate sign-in and
/// at certificate verification as a second factor, and a wrong password over HTTP Basic on a
/// machine protocol. It is sent once per lockout, by the attempt that locked the account
/// (<see cref="AccountLockout.LockAtThresholdAsync"/>): further failed attempts against the locked
/// account send nothing, and a new lockout after the previous one ran out sends it again. An
/// attempt that does not lock sends nothing. SQLite, the real controllers and the real services.
/// The recovery-code path is covered in <see cref="TotpRecoveryCodeTests"/>.
/// </summary>
public sealed class AccountLockedNotificationTests
{
    private const string AuthControllerName = "ModularCA.API.Controllers.v1.Auth.AuthController";
    private const string MtlsControllerName = "ModularCA.API.Controllers.v1.Auth.MtlsController";
    private const string Password = "The-0riginal-Passw0rd!";

    private sealed class FixedPolicy(int lockoutMinutes) : ISecurityPolicyService
    {
        private readonly SecurityPolicyEntity _policy = new() { MaxFailedLoginAttempts = 2, LockoutMinutes = lockoutMinutes, LoginResponseDelayMs = 0 };
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(_policy);
        public void InvalidateCache() { }
    }

    private sealed class RecordingNotifications : NoopNotificationService
    {
        public List<(string Username, string Reason)> Locked { get; } = new();
        public override Task NotifyAccountLockedAsync(string username, string reason)
        {
            Locked.Add((username, reason));
            return Task.CompletedTask;
        }
    }

    private sealed class NoLdap : ILdapAuthService
    {
        public Task<LdapBindOutcome> AuthenticateAsync(string username, string password) => Task.FromResult(LdapBindOutcome.UserNotFound);
        public Task<List<string>?> GetUserGroupsAsync(string username) => Task.FromResult<List<string>?>(null);
    }

    private sealed class NoDpop : IDpopProofService
    {
        public Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default) => Task.FromResult<string?>(null);
    }

    /// <summary>
    /// One account with a local password and an mTLS credential whose certificate was not issued
    /// by the CA the credential is enrolled under, so it always fails chain validation.
    /// </summary>
    private sealed class World : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new("DataSource=:memory:");
        private readonly FixedPolicy _policy;
        public Guid UserId { get; } = Guid.NewGuid();
        public X509Certificate2 Leaf { get; }
        public SystemConfig Config { get; } = new()
        {
            JWT = new JwtConfig { Secret = new string('k', 64) },
            Https = new HttpsConfig { PublicDomain = "ca.example.test" },
        };
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public RecordingNotifications Notifications { get; } = new();

        public World(int lockoutMinutes)
        {
            _policy = new FixedPolicy(lockoutMinutes);
            _connection.Open();
            using var db = Db();
            db.Database.EnsureCreated();

            using var issuerKey = RSA.Create(2048);
            using var issuer = SelfSignedCa("CN=The Issuer", issuerKey);
            using var enrolledKey = RSA.Create(2048);
            using var enrolled = SelfSignedCa("CN=The Enrolled CA", enrolledKey);
            using var leafKey = RSA.Create(2048);
            var leafRequest = new CertificateRequest("CN=rita", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            using var leaf = leafRequest.Create(issuer, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1), RandomNumberGenerator.GetBytes(16));
            Leaf = X509CertificateLoader.LoadCertificate(leaf.RawData);

            var caId = Guid.NewGuid();
            var caCertificateId = Guid.NewGuid();
            var leafCertificateId = Guid.NewGuid();
            db.Users.Add(new UserEntity
            {
                Id = UserId, Username = "rita", Email = "rita@example.test", IsActive = true, SecurityStamp = "s",
                PasswordHash = PasswordUtil.HashPassword(Password),
            });
            db.Certificates.Add(Row(caCertificateId, enrolled, "01", isCa: true));
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = caId, Name = "The Enrolled CA", Label = "enrolled", Type = "Root", CertificateId = caCertificateId });
            db.Certificates.Add(Row(leafCertificateId, Leaf, "02", isCa: false, issuerId: caCertificateId));
            db.MtlsCredentials.Add(new MtlsCredentialEntity
            {
                UserId = UserId, CertificateId = leafCertificateId, SigningCaId = caId,
                Thumbprint = Leaf.GetCertHashString(HashAlgorithmName.SHA256), SerialNumber = "02",
                IssuedAt = DateTime.UtcNow, ExpiresAt = DateTime.UtcNow.AddYears(1),
            });
            db.SaveChanges();
        }

        private static X509Certificate2 SelfSignedCa(string subject, RSA key)
        {
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2));
        }

        private static CertificateEntity Row(Guid id, X509Certificate2 cert, string serial, bool isCa, Guid? issuerId = null) => new()
        {
            CertificateId = id,
            SerialNumber = serial,
            SubjectDN = cert.Subject,
            Issuer = cert.Issuer,
            Pem = cert.ExportCertificatePem(),
            RawCertificate = cert.RawData,
            NotBefore = cert.NotBefore.ToUniversalTime(),
            NotAfter = cert.NotAfter.ToUniversalTime(),
            Thumbprints = "{}",
            IsCA = isCa,
            IssuerCertificateId = issuerId,
            SubjectAlternativeNamesJson = "[]",
            KeyUsagesJson = "[]",
            ExtendedKeyUsagesJson = "[]",
        };

        public ModularCADbContext Db() =>
            new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

        public void Dispose()
        {
            Leaf.Dispose();
            _connection.Dispose();
        }

        public UserEntity User()
        {
            using var db = Db();
            return db.Users.AsNoTracking().Single(u => u.Id == UserId);
        }

        /// <summary>The <c>Cookie</c> header the next controller call carries, when set.</summary>
        public string? Cookies { get; set; }

        private async Task<IActionResult> InvokeAsync(string controllerName, string action, params object?[] args)
        {
            using var db = Db();
            var type = ApiAssembly.TypeNamed(controllerName);
            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var available = new object[]
            {
                db, new JwtTokenService(Config), new RecordingAuditService(), Config, _policy, Cache, Notifications,
                new InProcessReplayGuard(), new NoLdap(), new PasswordPolicyService(db),
                Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.LoginRequestValidator"))!,
                Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.PreJwtChangePasswordRequestValidator"))!,
            };
            var controller = ctor.Invoke(ctor.GetParameters()
                .Select(p => available.FirstOrDefault(a => p.ParameterType.IsInstanceOfType(a))).ToArray());
            var http = new DefaultHttpContext
            {
                RequestServices = new ServiceCollection().AddSingleton<IDpopProofService>(new NoDpop()).BuildServiceProvider(),
            };
            http.Connection.ClientCertificate = Leaf;
            http.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("192.0.2.7");
            if (Cookies != null) http.Request.Headers.Cookie = Cookies;
            type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = http });
            var method = type.GetMethods().Single(m => m.Name == action && m.GetParameters().Length == args.Length);
            return await (Task<IActionResult>)method.Invoke(controller, args)!;
        }

        public Task<IActionResult> ChangePasswordAsync(string oldPassword) =>
            InvokeAsync(AuthControllerName, "ChangePassword", new ModularCA.Auth.Models.PreJwtChangePasswordRequest
            {
                Username = "rita", OldPassword = oldPassword, NewPassword = "A-new-Passw0rd-entirely!", ConfirmNewPassword = "A-new-Passw0rd-entirely!",
            });

        public Task<IActionResult> CertLoginAsync() => InvokeAsync(AuthControllerName, "CertLogin");

        public Task<IActionResult> LoginRedirectAsync() => InvokeAsync(MtlsControllerName, "LoginRedirect");

        /// <summary>The certificate host's half of a password-then-certificate redirect, with the cookies the prepare step sets.</summary>
        public async Task<IActionResult> VerifyRedirectAsync()
        {
            var token = PendingMfaToken.NewToken();
            await PendingMfaToken.StoreAsync(Cache, token, UserId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), ModularCA.Auth.Utils.SessionEndTag.Of(null));
            Cookies = $"MfaMtlsHandoff={token}; MtlsFlowBinding={Guid.NewGuid():N}";
            try { return await InvokeAsync(MtlsControllerName, "VerifyRedirect"); }
            finally { Cookies = null; }
        }

        /// <summary>Gives the account a verified authenticator app, so a right password leads to the second factor.</summary>
        public void AddVerifiedTotp()
        {
            using var db = Db();
            db.TotpSecrets.Add(new TotpSecretEntity { UserId = UserId, EncryptedSecretKey = "x", IsVerified = true });
            db.SaveChanges();
        }

        public Task<IActionResult> LoginAsync(string password) =>
            InvokeAsync(AuthControllerName, "Login", new ModularCA.Auth.Models.LoginRequest { Username = "rita", Password = password });

        /// <summary>A password presented over HTTP Basic on a machine protocol; null when refused.</summary>
        public async Task<string?> BasicAsync(string password, string protocol = "EST")
        {
            using var db = Db();
            var service = new ProtocolCredentialService(db, new RecordingAuditService(), Config, new NoLdap(), _policy, Notifications);
            return await service.VerifyAsync("rita", password, protocol, "192.0.2.7");
        }

        /// <summary>A signed-in user's password change, through the service the account page calls.</summary>
        public async Task<bool> SignedInChangeAsync(string oldPassword, string? sourceIp = "192.0.2.7")
        {
            using var db = Db();
            var service = new UserManagementService(db, NullLogger<UserManagementService>.Instance, Config, _policy,
                new PasswordPolicyService(db), null, Notifications);
            return await service.UpdateUserPassword(UserId,
                new UpdatePasswordRequest { OldPassword = oldPassword, NewPassword = "A-new-Passw0rd-entirely!", ConfirmNewPassword = "A-new-Passw0rd-entirely!" },
                sourceIp);
        }

        /// <summary>One failed attempt on the named path.</summary>
        public async Task FailAsync(string path)
        {
            switch (path)
            {
                case "sign-in": Assert.IsType<UnauthorizedObjectResult>(await LoginAsync("not-the-password")); break;
                case "change-before-sign-in": Assert.IsType<UnauthorizedObjectResult>(await ChangePasswordAsync("not-the-password")); break;
                case "signed-in-change": Assert.False(await SignedInChangeAsync("not-the-password")); break;
                case "certificate-sign-in": Assert.IsType<UnauthorizedObjectResult>(await CertLoginAsync()); break;
                case "certificate-second-factor": Assert.IsType<UnauthorizedObjectResult>(await MtlsVerifyAsync()); break;
                case "certificate-login-redirect": Assert.Contains("error=cert_chain_invalid", Assert.IsType<RedirectResult>(await LoginRedirectAsync()).Url); break;
                case "certificate-verify-redirect": Assert.Contains("error=cert_chain_invalid", Assert.IsType<RedirectResult>(await VerifyRedirectAsync()).Url); break;
                case "basic": Assert.Null(await BasicAsync("not-the-password")); break;
                default: throw new ArgumentOutOfRangeException(nameof(path), path, null);
            }
        }

        /// <summary>Changes the account's row directly.</summary>
        public void Change(Action<UserEntity> change)
        {
            using var db = Db();
            change(db.Users.Single(u => u.Id == UserId));
            db.SaveChanges();
        }

        public async Task<IActionResult> MtlsVerifyAsync()
        {
            var token = PendingMfaToken.NewToken();
            await PendingMfaToken.StoreAsync(Cache, token, UserId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), ModularCA.Auth.Utils.SessionEndTag.Of(null));
            var method = ApiAssembly.TypeNamed(MtlsControllerName).GetMethods().Single(m => m.Name == "Verify" && m.GetParameters().Length == 1);
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("MfaToken")!.SetValue(request, token);
            return await InvokeAsync(MtlsControllerName, "Verify", request);
        }
    }

    [Fact]
    public async Task A_lockout_at_the_password_change_before_sign_in_notifies()
    {
        using var w = new World(lockoutMinutes: 15);

        Assert.IsType<UnauthorizedObjectResult>(await w.ChangePasswordAsync("not-the-password"));
        Assert.Empty(w.Notifications.Locked);

        Assert.IsType<UnauthorizedObjectResult>(await w.ChangePasswordAsync("not-the-password"));
        Assert.NotNull(w.User().LockoutEndUtc);
        var (username, reason) = Assert.Single(w.Notifications.Locked);
        Assert.Equal("rita", username);
        Assert.Equal("Temporarily locked for 15 minutes after 2 failed attempts (password change before sign-in) from 192.0.2.7", reason);
    }

    [Fact]
    public async Task A_permanent_lock_at_the_password_change_before_sign_in_notifies()
    {
        using var w = new World(lockoutMinutes: 0);

        await w.ChangePasswordAsync("not-the-password");
        await w.ChangePasswordAsync("not-the-password");

        Assert.True(w.User().IsLocked);
        Assert.Equal("Permanently locked after 2 failed attempts (password change before sign-in) from 192.0.2.7",
            Assert.Single(w.Notifications.Locked).Reason);
    }

    [Fact]
    public async Task A_lockout_at_certificate_sign_in_notifies()
    {
        using var w = new World(lockoutMinutes: 15);

        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.Equal(1, w.User().FailedLoginAttempts);
        Assert.Empty(w.Notifications.Locked);

        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.NotNull(w.User().LockoutEndUtc);
        var (username, reason) = Assert.Single(w.Notifications.Locked);
        Assert.Equal("rita", username);
        Assert.Equal("Temporarily locked for 15 minutes after 2 failed attempts (client certificate) from 192.0.2.7", reason);
    }

    [Fact]
    public async Task A_lockout_at_certificate_verification_as_a_second_factor_notifies()
    {
        using var w = new World(lockoutMinutes: 0);

        Assert.IsType<UnauthorizedObjectResult>(await w.MtlsVerifyAsync());
        Assert.Empty(w.Notifications.Locked);

        Assert.IsType<UnauthorizedObjectResult>(await w.MtlsVerifyAsync());
        Assert.True(w.User().IsLocked);
        Assert.Equal("Permanently locked after 2 failed attempts (client certificate) from 192.0.2.7",
            Assert.Single(w.Notifications.Locked).Reason);
    }

    [Theory]
    [InlineData("certificate-login-redirect")]
    [InlineData("certificate-verify-redirect")]
    public async Task A_lockout_at_a_certificate_redirect_notifies(string path)
    {
        using var w = new World(lockoutMinutes: 15);

        await w.FailAsync(path);
        Assert.Equal(1, w.User().FailedLoginAttempts);
        Assert.Empty(w.Notifications.Locked);

        await w.FailAsync(path);
        Assert.NotNull(w.User().LockoutEndUtc);
        Assert.Equal("Temporarily locked for 15 minutes after 2 failed attempts (client certificate) from 192.0.2.7",
            Assert.Single(w.Notifications.Locked).Reason);
    }

    /// <summary>
    /// A right password with a second factor to follow leaves the failed count as it is: clearing
    /// it there gave every right password a fresh run of second-factor guesses before the lock.
    /// </summary>
    [Fact]
    public async Task A_right_password_with_a_second_factor_to_follow_keeps_the_failed_count()
    {
        using var w = new World(lockoutMinutes: 15);
        w.AddVerifiedTotp();
        Assert.IsType<UnauthorizedObjectResult>(await w.LoginAsync("not-the-password"));

        var pending = Assert.IsType<OkObjectResult>(await w.LoginAsync(Password));

        Assert.Contains("requiresMfa", System.Text.Json.JsonSerializer.Serialize(pending.Value));
        Assert.Equal(1, w.User().FailedLoginAttempts);
    }

    [Fact]
    public async Task A_lockout_at_password_sign_in_notifies()
    {
        using var w = new World(lockoutMinutes: 15);

        Assert.IsType<UnauthorizedObjectResult>(await w.LoginAsync("not-the-password"));
        Assert.Empty(w.Notifications.Locked);

        Assert.IsType<UnauthorizedObjectResult>(await w.LoginAsync("not-the-password"));
        Assert.NotNull(w.User().LockoutEndUtc);
        Assert.Equal("Temporarily locked for 15 minutes after 2 failed attempts from 192.0.2.7",
            Assert.Single(w.Notifications.Locked).Reason);
    }

    [Theory]
    [InlineData("EST")]
    [InlineData("MSAE")]
    public async Task A_lockout_over_http_basic_notifies(string protocol)
    {
        using var w = new World(lockoutMinutes: 15);

        Assert.Null(await w.BasicAsync("not-the-password", protocol));
        Assert.Empty(w.Notifications.Locked);

        Assert.Null(await w.BasicAsync("not-the-password", protocol));
        Assert.NotNull(w.User().LockoutEndUtc);
        var (username, reason) = Assert.Single(w.Notifications.Locked);
        Assert.Equal("rita", username);
        Assert.Equal($"Temporarily locked for 15 minutes after 2 failed attempts ({protocol} password) from 192.0.2.7", reason);
    }

    [Fact]
    public async Task A_permanent_lock_over_http_basic_notifies()
    {
        using var w = new World(lockoutMinutes: 0);

        await w.BasicAsync("not-the-password");
        await w.BasicAsync("not-the-password");

        Assert.True(w.User().IsLocked);
        Assert.Equal("Permanently locked after 2 failed attempts (EST password) from 192.0.2.7",
            Assert.Single(w.Notifications.Locked).Reason);
    }

    [Fact]
    public async Task A_lockout_at_a_signed_in_password_change_notifies()
    {
        using var w = new World(lockoutMinutes: 15);

        Assert.False(await w.SignedInChangeAsync("not-the-password"));
        Assert.Empty(w.Notifications.Locked);

        Assert.False(await w.SignedInChangeAsync("not-the-password"));
        Assert.NotNull(w.User().LockoutEndUtc);
        var (username, reason) = Assert.Single(w.Notifications.Locked);
        Assert.Equal("rita", username);
        Assert.Equal("Temporarily locked for 15 minutes after 2 failed attempts (password change) from 192.0.2.7", reason);
    }

    [Fact]
    public async Task A_permanent_lock_at_a_signed_in_password_change_notifies_and_leaves_out_an_unknown_address()
    {
        using var w = new World(lockoutMinutes: 0);

        await w.SignedInChangeAsync("not-the-password", sourceIp: null);
        await w.SignedInChangeAsync("not-the-password", sourceIp: null);

        Assert.True(w.User().IsLocked);
        Assert.Equal("Permanently locked after 2 failed attempts (password change)",
            Assert.Single(w.Notifications.Locked).Reason);
    }

    public static TheoryData<string, int> PathsAndLockouts()
    {
        var data = new TheoryData<string, int>();
        foreach (var path in new[] { "sign-in", "change-before-sign-in", "signed-in-change", "certificate-sign-in", "certificate-second-factor",
                     "certificate-login-redirect", "certificate-verify-redirect", "basic" })
        {
            data.Add(path, 15);
            data.Add(path, 0);
        }
        return data;
    }

    /// <summary>
    /// The attempt that locks the account notifies; the ones that keep coming against the locked
    /// account, as from a device retrying a stale password, do not.
    /// </summary>
    [Theory]
    [MemberData(nameof(PathsAndLockouts))]
    public async Task Further_failed_attempts_against_a_locked_account_do_not_notify_again(string path, int lockoutMinutes)
    {
        using var w = new World(lockoutMinutes);

        await w.FailAsync(path);
        Assert.Empty(w.Notifications.Locked);
        await w.FailAsync(path);
        Assert.Single(w.Notifications.Locked);

        for (var i = 0; i < 4; i++)
            await w.FailAsync(path);

        Assert.Single(w.Notifications.Locked);
        var user = w.User();
        Assert.True(lockoutMinutes > 0 ? user.LockoutEndUtc > DateTime.UtcNow : user.IsLocked);
    }

    /// <summary>A lock set on one path is not announced again by failed attempts on another.</summary>
    [Fact]
    public async Task Failed_attempts_on_another_path_against_a_locked_account_do_not_notify_again()
    {
        using var w = new World(lockoutMinutes: 15);

        await w.FailAsync("sign-in");
        await w.FailAsync("sign-in");
        Assert.Single(w.Notifications.Locked);

        foreach (var path in new[] { "basic", "basic", "change-before-sign-in", "signed-in-change", "certificate-sign-in", "certificate-second-factor" })
            await w.FailAsync(path);

        Assert.Single(w.Notifications.Locked);
    }

    [Theory]
    [InlineData("sign-in")]
    [InlineData("change-before-sign-in")]
    [InlineData("signed-in-change")]
    [InlineData("certificate-sign-in")]
    [InlineData("certificate-second-factor")]
    [InlineData("basic")]
    public async Task A_new_lockout_after_the_previous_one_ran_out_notifies_again(string path)
    {
        using var w = new World(lockoutMinutes: 15);

        await w.FailAsync(path);
        await w.FailAsync(path);
        Assert.Single(w.Notifications.Locked);

        // The lockout runs out.
        w.Change(u => u.LockoutEndUtc = DateTime.UtcNow.AddMinutes(-1));

        await w.FailAsync(path);
        await w.FailAsync(path);

        Assert.Equal(2, w.Notifications.Locked.Count);
        Assert.True(w.User().LockoutEndUtc > DateTime.UtcNow);

        await w.FailAsync(path);
        Assert.Equal(2, w.Notifications.Locked.Count);
    }

    [Theory]
    [InlineData("sign-in")]
    [InlineData("basic")]
    [InlineData("signed-in-change")]
    public async Task Failed_attempts_against_an_account_an_administrator_locked_do_not_notify(string path)
    {
        using var w = new World(lockoutMinutes: 15);
        w.Change(u => u.IsLocked = true);

        for (var i = 0; i < 4; i++)
            await w.FailAsync(path);

        Assert.Empty(w.Notifications.Locked);
    }

    // ── AccountLockout.LockAtThresholdAsync, the one place that decides ─────────────────────

    private static async Task<(bool Caused, UserEntity Entity)> LockAsync(World w, int max, int minutes, DateTime now, Action<UserEntity>? stale = null)
    {
        using var db = w.Db();
        var user = db.Users.Single(u => u.Id == w.UserId);
        stale?.Invoke(user);
        var caused = await AccountLockout.LockAtThresholdAsync(db, user, max, minutes, now);
        db.SaveChanges();
        return (caused, user);
    }

    [Fact]
    public async Task Below_the_threshold_nothing_is_locked()
    {
        using var w = new World(lockoutMinutes: 15);
        w.Change(u => u.FailedLoginAttempts = 1);

        var (caused, _) = await LockAsync(w, max: 2, minutes: 15, DateTime.UtcNow);

        Assert.False(caused);
        Assert.Null(w.User().LockoutEndUtc);
        Assert.False(w.User().IsLocked);
    }

    [Fact]
    public async Task With_lockout_off_nothing_is_locked()
    {
        using var w = new World(lockoutMinutes: 15);
        w.Change(u => u.FailedLoginAttempts = 50);

        var (caused, _) = await LockAsync(w, max: 0, minutes: 15, DateTime.UtcNow);

        Assert.False(caused);
        Assert.Null(w.User().LockoutEndUtc);
        Assert.False(w.User().IsLocked);
    }

    [Fact]
    public async Task The_attempt_that_reaches_the_threshold_causes_the_lock_and_later_ones_only_extend_it()
    {
        using var w = new World(lockoutMinutes: 15);
        w.Change(u => u.FailedLoginAttempts = 2);
        var now = DateTime.UtcNow;

        Assert.True((await LockAsync(w, max: 2, minutes: 15, now)).Caused);
        Assert.Equal(now.AddMinutes(15), w.User().LockoutEndUtc!.Value, TimeSpan.FromSeconds(1));

        // A further failed attempt five minutes on: no new lockout, and the end moves out.
        w.Change(u => u.FailedLoginAttempts = 3);
        Assert.False((await LockAsync(w, max: 2, minutes: 15, now.AddMinutes(5))).Caused);
        Assert.Equal(now.AddMinutes(20), w.User().LockoutEndUtc!.Value, TimeSpan.FromSeconds(1));

        // After the lockout has run out, the next one is a new lockout.
        Assert.True((await LockAsync(w, max: 2, minutes: 15, now.AddMinutes(60))).Caused);
    }

    [Fact]
    public async Task A_hard_lock_is_caused_once()
    {
        using var w = new World(lockoutMinutes: 0);
        w.Change(u => u.FailedLoginAttempts = 2);

        Assert.True((await LockAsync(w, max: 2, minutes: 0, DateTime.UtcNow)).Caused);
        Assert.True(w.User().IsLocked);
        Assert.False((await LockAsync(w, max: 2, minutes: 0, DateTime.UtcNow)).Caused);
        Assert.True(w.User().IsLocked);
    }

    /// <summary>
    /// Two failed attempts arriving together both load the account before either locks it. The
    /// database decides: the second finds the row already locked, whatever its own copy says.
    /// </summary>
    [Fact]
    public async Task Of_two_attempts_that_both_saw_the_account_unlocked_only_one_causes_the_lock()
    {
        using var w = new World(lockoutMinutes: 15);
        w.Change(u => u.FailedLoginAttempts = 3);
        var now = DateTime.UtcNow;

        using var firstDb = w.Db();
        using var secondDb = w.Db();
        var first = firstDb.Users.Single(u => u.Id == w.UserId);
        var second = secondDb.Users.Single(u => u.Id == w.UserId);
        Assert.False(AccountLockout.IsLockedAt(first, now));
        Assert.False(AccountLockout.IsLockedAt(second, now));

        Assert.True(await AccountLockout.LockAtThresholdAsync(firstDb, first, 2, 15, now));
        Assert.False(await AccountLockout.LockAtThresholdAsync(secondDb, second, 2, 15, now));
        Assert.True(AccountLockout.IsLockedAt(second, now));
    }

    [Fact]
    public void An_account_is_locked_by_a_hard_lock_or_a_lockout_that_has_not_run_out()
    {
        var now = DateTime.UtcNow;
        Assert.False(AccountLockout.IsLockedAt(new UserEntity(), now));
        Assert.True(AccountLockout.IsLockedAt(new UserEntity { IsLocked = true }, now));
        Assert.True(AccountLockout.IsLockedAt(new UserEntity { LockoutEndUtc = now.AddMinutes(1) }, now));
        Assert.False(AccountLockout.IsLockedAt(new UserEntity { LockoutEndUtc = now.AddMinutes(-1) }, now));
    }

    [Fact]
    public void The_reason_names_the_lockout_the_credential_and_the_address()
    {
        Assert.Equal("Temporarily locked for 30 minutes after 5 failed attempts (client certificate) from 198.51.100.4",
            AccountLockout.NotificationReason(30, 5, "client certificate", "198.51.100.4"));
        Assert.Equal("Permanently locked after 3 failed attempts (client certificate) from 198.51.100.4",
            AccountLockout.NotificationReason(0, 3, "client certificate", "198.51.100.4"));
        Assert.Equal("Temporarily locked for 30 minutes after 5 failed attempts (password change)",
            AccountLockout.NotificationReason(30, 5, "password change", null));
    }
}
