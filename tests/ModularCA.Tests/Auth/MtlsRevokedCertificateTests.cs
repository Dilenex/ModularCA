using System.Reflection;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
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
using ModularCA.Core.Services;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Auth;

/// <summary>
/// A client certificate is one sign-in factor and never more: alone it opens no session, after a
/// password it finishes the sign-in only where the rule allows (<see cref="SignInFactors"/>), and
/// it never satisfies step-up. A redirect sign-in's one-time code is single-use and bound to the
/// browser that started the flow. A client certificate revoked through the ordinary revocation
/// service is refused on every mTLS path, a certificate on hold is refused until released, a credential
/// whose certificate record is gone is refused, a certificate whose issuing CA or a CA above it is
/// revoked, held, disabled or deleted is refused, and a redirect sign-in's session is bound to the
/// DPoP key that proves possession at the code exchange. Revoking or holding the certificate, or
/// revoking the credential from the account page, ends every session of its holder. An account
/// whose only second factor is a certificate a CA above it stopped (revoked, held, disabled,
/// deleted or in a disabled space) signs in with its password into a session confined to factor
/// setup, audited as such, in a system group or not; outside the system groups a session the
/// certificate opened ends at its refresh rather than turning into factor setup; revoking or
/// holding the issuing CA's certificate ends the holder's sessions too. Real
/// certificates and chain validation, SQLite, and the real controllers.
/// </summary>
public sealed class MtlsRevokedCertificateTests
{
    private const string AuthControllerName = "ModularCA.API.Controllers.v1.Auth.AuthController";
    private const string MtlsControllerName = "ModularCA.API.Controllers.v1.Auth.MtlsController";
    private const string StepUpControllerName = "ModularCA.API.Controllers.v1.Auth.MfaStepUpController";

    private sealed class FixedDpop : IDpopProofService
    {
        public string? Jkt { get; set; }
        public Task<string?> GetValidatedJktAsync(HttpContext context, CancellationToken ct = default) => Task.FromResult(Jkt);
    }

    private sealed class FixedPolicy : ISecurityPolicyService
    {
        private readonly SecurityPolicyEntity _policy = new() { SessionIdleTimeoutMinutes = 0, MaxSessionLifetimeHours = 0, LoginResponseDelayMs = 0, MaxConcurrentSessions = 0 };
        public Task<SecurityPolicyEntity> GetAsync() => Task.FromResult(_policy);
        public void InvalidateCache() { }
    }

    private sealed class NoLdap : ILdapAuthService
    {
        public Task<LdapBindOutcome> AuthenticateAsync(string username, string password) => Task.FromResult(LdapBindOutcome.UserNotFound);
        public Task<List<string>?> GetUserGroupsAsync(string username) => Task.FromResult<List<string>?>(null);
    }

    /// <summary>The holder's local password.</summary>
    private const string Password = "The-Holder's-Passw0rd!";

    private sealed class CurrentUserStub(Guid id) : ModularCA.Auth.Interfaces.ICurrentUserService
    {
        public Guid? UserId => id;
        public UserEntity? User { get; } = new UserEntity { Id = id, Username = "maya" };
        public bool IsAuthenticated => true;
        public Task EnsureLoadedAsync() => Task.CompletedTask;
    }

    /// <summary>
    /// IFido2 whose registration verification accepts any answer, standing in for an authenticator:
    /// what is under test is what the controller does once a key's answer verifies.
    /// </summary>
    private sealed class RegisteringFido2 : Fido2NetLib.IFido2
    {
        private readonly Fido2NetLib.Fido2 _real = new(new Fido2NetLib.Fido2Configuration
        {
            ServerDomain = "ca.example.test",
            ServerName = "ModularCA",
            Origins = new HashSet<string> { "https://ca.example.test" },
        });

        public Fido2NetLib.AssertionOptions GetAssertionOptions(Fido2NetLib.GetAssertionOptionsParams getAssertionOptionsParams) => _real.GetAssertionOptions(getAssertionOptionsParams);

        public Task<Fido2NetLib.Objects.VerifyAssertionResult> MakeAssertionAsync(Fido2NetLib.MakeAssertionParams makeAssertionParams, CancellationToken cancellationToken = default)
            => _real.MakeAssertionAsync(makeAssertionParams, cancellationToken);

        public Task<Fido2NetLib.Objects.RegisteredPublicKeyCredential> MakeNewCredentialAsync(Fido2NetLib.MakeNewCredentialParams makeNewCredentialParams, CancellationToken cancellationToken = default)
            => Task.FromResult(new Fido2NetLib.Objects.RegisteredPublicKeyCredential
            {
                Id = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlDecode(makeNewCredentialParams.AttestationResponse.Id),
                PublicKey = [1, 2, 3],
                SignCount = 0,
            });

        public Fido2NetLib.CredentialCreateOptions RequestNewCredential(Fido2NetLib.RequestNewCredentialParams requestNewCredentialParams) => _real.RequestNewCredential(requestNewCredentialParams);
    }

    /// <summary>Records the CA certificates a CRL is regenerated for.</summary>
    private sealed class RecordingCrls : ICrlService
    {
        public List<Guid> Generated { get; } = [];
        public Task<string> GenerateCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default)
        {
            Generated.Add(caCertificateId);
            return Task.FromResult("");
        }
        public Task<string> GenerateDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult("");
        public Task<string?> GetLatestCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<string?> GetLatestDeltaCrlAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<string?>(null);
        public Task<CrlBlob?> GetLatestCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
        public Task<CrlBlob?> GetLatestDeltaCrlRawAsync(Guid caCertificateId, CancellationToken cancellationToken = default) => Task.FromResult<CrlBlob?>(null);
    }

    /// <summary>Records the serial numbers revocation notifications were sent for.</summary>
    private sealed class RecordingNotifications : NoopNotificationService
    {
        public List<string> Revoked { get; } = [];
        public override Task NotifyCertRevokedAsync(string subjectDN, string serial, string reason)
        {
            Revoked.Add(serial);
            return Task.CompletedTask;
        }
    }

    /// <summary>Records when the first database read after <see cref="Reset"/> was made.</summary>
    private sealed class FirstQueryClock : Microsoft.EntityFrameworkCore.Diagnostics.DbCommandInterceptor
    {
        public DateTime? At { get; private set; }

        public void Reset() => At = null;

        public override Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader> ReaderExecuting(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader> result)
        {
            At ??= DateTime.UtcNow;
            return result;
        }

        public override ValueTask<Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader>> ReaderExecutingAsync(
            System.Data.Common.DbCommand command, Microsoft.EntityFrameworkCore.Diagnostics.CommandEventData eventData,
            Microsoft.EntityFrameworkCore.Diagnostics.InterceptionResult<System.Data.Common.DbDataReader> result, CancellationToken cancellationToken = default)
        {
            At ??= DateTime.UtcNow;
            return ValueTask.FromResult(result);
        }
    }

    private sealed class World : IDisposable
    {
        private readonly Microsoft.Data.Sqlite.SqliteConnection _connection = new("DataSource=:memory:");
        public Guid UserId { get; } = Guid.NewGuid();
        public Guid CaId { get; } = Guid.NewGuid();
        public Guid LeafCertificateId { get; } = Guid.NewGuid();
        public Guid CredentialId { get; } = Guid.NewGuid();
        public X509Certificate2 Leaf { get; }
        public SystemConfig Config { get; } = new()
        {
            JWT = new JwtConfig { Secret = new string('k', 64) },
            Security = new SecurityConfig { BindRefreshTokenToIp = false, BindRefreshTokenToFingerprint = false },
        };
        public FixedDpop Dpop { get; } = new();
        public RecordingAuditService Audit { get; } = new();
        public IDistributedCache Cache { get; } = new MemoryDistributedCache(Options.Create(new MemoryDistributedCacheOptions()));
        public Guid OtherUserId { get; } = Guid.NewGuid();

        /// <summary>The CRL regenerations the revocation service asked for.</summary>
        public RecordingCrls Crls { get; } = new();

        /// <summary>The revocation notifications the revocation service sent.</summary>
        public RecordingNotifications Notifications { get; } = new();

        /// <summary>
        /// The browser's cookies: sent with every controller call, and updated from the
        /// <c>Set-Cookie</c> headers of each response, as a browser would.
        /// </summary>
        public Dictionary<string, string> Cookies { get; } = new(StringComparer.Ordinal);

        /// <summary>The signing CA's certificate row.</summary>
        public Guid CaCertificateId { get; } = Guid.NewGuid();

        /// <summary>The root CA above the signing CA, when the world has one.</summary>
        public Guid RootCaId { get; } = Guid.NewGuid();

        /// <summary>The root CA's certificate row, when the world has one.</summary>
        public Guid RootCertificateId { get; } = Guid.NewGuid();

        /// <summary>
        /// A self-signed signing CA, or with <paramref name="withRoot"/> a signing CA issued by a
        /// root CA, each with its CA row and certificate row, and a client certificate it issued.
        /// </summary>
        public World(bool linkCertificate = true, bool withRoot = false)
        {
            Config.Https.PublicDomain = "ca.example.test";
            _connection.Open();
            using var db = Db();
            db.Database.EnsureCreated();

            using var caKey = RSA.Create(2048);
            var caRequest = new CertificateRequest("CN=Mtls Test CA", caKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            caRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            caRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            caRequest.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(caRequest.PublicKey, false));
            using var rootKey = RSA.Create(2048);
            using var root = withRoot ? SelfSignedRoot(rootKey) : null;
            using var ca = root == null
                ? caRequest.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2))
                : IssueWithKey(caRequest, root, caKey);
            if (root != null)
            {
                db.Certificates.Add(Row(RootCertificateId, root, "00", isCa: true));
                db.CertificateAuthorities.Add(new CertificateAuthorityEntity { Id = RootCaId, Name = "Mtls Test Root", Label = "mtls-root", Type = "Root", CertificateId = RootCertificateId });
            }

            using var leafKey = RSA.Create(2048);
            var leafRequest = new CertificateRequest("CN=maya, O=ModularCA mTLS", leafKey, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            leafRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
            leafRequest.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.2") }, false));
            using var leaf = leafRequest.Create(ca, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddYears(1), RandomNumberGenerator.GetBytes(16));
            Leaf = X509CertificateLoader.LoadCertificate(leaf.RawData);

            var caCertId = CaCertificateId;
            db.Users.Add(new UserEntity { Id = UserId, Username = "maya", Email = "maya@example.test", IsActive = true, SecurityStamp = "s", PasswordHash = PasswordUtil.HashPassword(Password) });
            db.Users.Add(new UserEntity { Id = OtherUserId, Username = "noor", Email = "noor@example.test", IsActive = true, SecurityStamp = "o" });
            db.Certificates.Add(Row(caCertId, ca, "01", isCa: true, issuerId: root == null ? null : RootCertificateId));
            db.CertificateAuthorities.Add(new CertificateAuthorityEntity
            {
                Id = CaId, Name = "Mtls Test CA", Label = "mtls-test", CertificateId = caCertId,
                Type = root == null ? "Root" : "Issuing", ParentCaId = root == null ? null : RootCaId,
            });
            db.Certificates.Add(Row(LeafCertificateId, Leaf, "02", isCa: false, issuerId: caCertId));
            db.MtlsCredentials.Add(new MtlsCredentialEntity
            {
                Id = CredentialId,
                UserId = UserId,
                CertificateId = linkCertificate ? LeafCertificateId : null,
                SigningCaId = CaId,
                Thumbprint = Leaf.GetCertHashString(HashAlgorithmName.SHA256),
                SerialNumber = "02",
                IssuedAt = DateTime.UtcNow,
                ExpiresAt = DateTime.UtcNow.AddYears(1),
            });
            db.SaveChanges();
        }

        private static X509Certificate2 SelfSignedRoot(RSA key)
        {
            var request = new CertificateRequest("CN=Mtls Test Root", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddYears(3));
        }

        /// <summary>Issues <paramref name="request"/> under <paramref name="issuer"/> and attaches <paramref name="key"/>, so the result can sign.</summary>
        private static X509Certificate2 IssueWithKey(CertificateRequest request, X509Certificate2 issuer, RSA key)
        {
            using var issued = request.Create(issuer, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(2), RandomNumberGenerator.GetBytes(16));
            return issued.CopyWithPrivateKey(key);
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
            new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).AddInterceptors(FirstQuery, Conflict).Options);

        /// <summary>Fails a completion's save when armed, as an account written meanwhile does.</summary>
        public SessionSaveConflict Conflict { get; } = new();

        /// <summary>When the first database read after its last reset was made.</summary>
        public FirstQueryClock FirstQuery { get; } = new();

        public void Dispose()
        {
            Leaf.Dispose();
            _connection.Dispose();
        }

        /// <summary>Revokes the client certificate through the ordinary revocation service.</summary>
        public async Task RevokeAsync(RevocationReason reason = RevocationReason.KeyCompromise)
        {
            using var db = Db();
            await NewRevocationService(db).RevokeCertificateAsync(LeafCertificateId, null, reason);
        }

        /// <summary>Places the client certificate on hold, or releases it, through the revocation service.</summary>
        public async Task HoldAsync(bool hold)
        {
            using var db = Db();
            var svc = NewRevocationService(db);
            if (hold) await svc.HoldCertificateAsync(LeafCertificateId, null);
            else await svc.UnholdCertificateAsync(LeafCertificateId, null);
        }

        /// <summary>Revokes a CA certificate through the ordinary revocation service.</summary>
        public async Task RevokeCaCertificateAsync(Guid caCertificateId)
        {
            using var db = Db();
            await NewRevocationService(db).RevokeCertificateAsync(caCertificateId, null, RevocationReason.CACompromise);
        }

        /// <summary>Places a CA certificate on hold, or releases it, through the revocation service.</summary>
        public async Task HoldCaCertificateAsync(Guid caCertificateId, bool hold)
        {
            using var db = Db();
            var svc = NewRevocationService(db);
            if (hold) await svc.HoldCertificateAsync(caCertificateId, null);
            else await svc.UnholdCertificateAsync(caCertificateId, null);
        }

        /// <summary>Disables or soft-deletes a CA row, as the CA pages do.</summary>
        /// <summary>Moves CA <paramref name="caId"/> into a new space that is disabled, or deleted.</summary>
        public void PutInOffSpace(Guid caId, bool deleted)
        {
            using var db = Db();
            var space = new SpaceEntity { Id = Guid.NewGuid(), Name = "Mtls Off Space", Slug = $"mtls-off-{Guid.NewGuid():N}"[..20], IsEnabled = deleted, IsDeleted = deleted };
            db.Spaces.Add(space);
            db.CertificateAuthorities.IgnoreQueryFilters().Single(c => c.Id == caId).SpaceId = space.Id;
            db.SaveChanges();
        }

        /// <summary>Enables every space again.</summary>
        public void EnableSpaces()
        {
            using var db = Db();
            foreach (var space in db.Spaces.IgnoreQueryFilters())
                (space.IsEnabled, space.IsDeleted) = (true, false);
            db.SaveChanges();
        }

        public void SetCaState(Guid caId, bool disabled, bool deleted)
        {
            using var db = Db();
            var ca = db.CertificateAuthorities.IgnoreQueryFilters().Single(c => c.Id == caId);
            ca.IsEnabled = !disabled;
            ca.IsDeleted = deleted;
            ca.DeletedAt = deleted ? DateTime.UtcNow : null;
            db.SaveChanges();
        }

        // The keystore and store are not reached on these paths; the notifier and CRL service
        // record what the service asked of them.
        private CertificateRevocationService NewRevocationService(ModularCADbContext db)
            => new(db, null!, null!, Notifications, Crls, NullLogger<CertificateRevocationService>.Instance, Cache, Audit);

        /// <summary>A certificate row as stored now.</summary>
        public CertificateEntity CertificateRow(Guid certificateId)
        {
            using var db = Db();
            return db.Certificates.AsNoTracking().Single(c => c.CertificateId == certificateId);
        }

        /// <summary>
        /// Two live sessions for the certificate's holder and one for another account, and the
        /// holder's stamp in the stamp cache, as the token check leaves it.
        /// </summary>
        public void SeedSessions()
        {
            using var db = Db();
            foreach (var (user, token) in new[] { (UserId, "a"), (UserId, "b"), (OtherUserId, "c") })
                db.RefreshTokens.Add(new RefreshTokenEntity { UserId = user, Token = token, ExpiresAt = DateTime.UtcNow.AddDays(1) });
            db.SaveChanges();
            Cache.SetString(UserSessionTermination.StampCacheKey(UserId), "s|g");
        }

        public string Stamp(Guid userId)
        {
            using var db = Db();
            return db.Users.AsNoTracking().Single(u => u.Id == userId).SecurityStamp;
        }

        /// <summary>The session-end tag of <paramref name="userId"/> as it stands, as a sign-in records it.</summary>
        public string EndTag(Guid userId)
        {
            using var db = Db();
            return SessionEndTag.Of(db.Users.AsNoTracking().Single(u => u.Id == userId).SessionsNotValidBefore);
        }

        public bool StampCached => Cache.GetString(UserSessionTermination.StampCacheKey(UserId)) != null;

        public List<RefreshTokenEntity> RefreshTokensOf(Guid userId)
        {
            using var db = Db();
            return db.RefreshTokens.AsNoTracking().Where(t => t.UserId == userId).ToList();
        }

        /// <summary>Whether a <c>UserSessionsEnded</c> record for the holder carries <paramref name="reason"/>.</summary>
        public bool AuditedSessionsEnded(string reason)
            => Audit.Entries.Any(e => e.Action == AuditActionType.UserSessionsEnded && e.TargetId == UserId.ToString()
                && JsonSerializer.Serialize(e.Details).Contains($"\"{reason}\""));

        /// <summary>Gives the holder a verified authenticator app, so the certificate is not their only factor.</summary>
        public void AddVerifiedTotp()
        {
            using var db = Db();
            db.TotpSecrets.Add(new TotpSecretEntity { UserId = UserId, EncryptedSecretKey = "x", IsVerified = true });
            db.SaveChanges();
        }

        /// <summary>The data protection every call shares, so what one call protects the next can read.</summary>
        public IDataProtectionProvider DataProtection { get; } = new EphemeralDataProtectionProvider();

        /// <summary>The FIDO2 service the controllers get; none unless a test sets it.</summary>
        public Fido2NetLib.IFido2? Fido2 { get; set; }

        /// <summary>The raw body the next calls carry; none unless a test sets it.</summary>
        public string? RequestBody { get; set; }

        /// <summary>
        /// A refresh token for the holder as a build that recorded no factors issued it, its
        /// session begun at <paramref name="startedAt"/>. Returns its plaintext.
        /// </summary>
        public string LegacySession(DateTime startedAt)
        {
            using var db = Db();
            var rt = new JwtTokenService(Config).GenerateRefreshToken(UserId, "127.0.0.1", 0);
            rt.CreatedAt = startedAt;
            rt.FamilyCreatedAt = startedAt;
            rt.LastActivityAt = DateTime.UtcNow;
            db.RefreshTokens.Add(rt);
            db.SaveChanges();
            Assert.Null(SignInFactors.FromRefreshToken(rt.PlaintextTokenForClient));
            return rt.PlaintextTokenForClient!;
        }

        /// <summary>Gives the holder a verified authenticator app registered at <paramref name="registeredAt"/>.</summary>
        public void AddVerifiedTotp(DateTime registeredAt)
        {
            using var db = Db();
            db.TotpSecrets.Add(new TotpSecretEntity { UserId = UserId, EncryptedSecretKey = "x", IsVerified = true, RegisteredAt = registeredAt });
            db.SaveChanges();
        }

        /// <summary>Registers a security key through the real controller (options, then the browser's answer) from the session in <see cref="SessionClaims"/>.</summary>
        public async Task<IActionResult> RegisterSecurityKeyAsync()
        {
            const string webAuthn = "ModularCA.API.Controllers.v1.Auth.WebAuthnController";
            Fido2 ??= new RegisteringFido2();
            Assert.IsType<ContentResult>(await InvokeAsync(webAuthn, "RegisterOptions"));
            var id = Microsoft.AspNetCore.WebUtilities.WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(16));
            RequestBody = JsonSerializer.Serialize(new
            {
                id, rawId = id, type = "public-key",
                response = new { attestationObject = "AA", clientDataJSON = "AA" },
                clientExtensionResults = new { },
            });
            try { return await InvokeAsync(webAuthn, "Register", null, null); }
            finally { RequestBody = null; }
        }

        /// <summary>Claims of the session the next calls come from, as its access token carries them; none unless a test sets them.</summary>
        public Claim[] SessionClaims { get; set; } = [];

        /// <summary>Invokes <paramref name="action"/> on a fresh controller with the client certificate on the connection.</summary>
        public async Task<IActionResult> InvokeAsync(string controllerName, string action, params object?[] args)
        {
            using var db = Db();
            var type = ApiAssembly.TypeNamed(controllerName);
            var ctor = type.GetConstructors().OrderByDescending(c => c.GetParameters().Length).First();
            var available = new object?[]
            {
                db, new JwtTokenService(Config), Audit, Config, new FixedPolicy(), Cache, NewRevocationService(db),
                new CurrentUserStub(UserId), DataProtection, new ModularCA.Auth.Services.InProcessReplayGuard(),
                new NoLdap(), new PasswordPolicyService(db), Notifications, Fido2,
                Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.LoginRequestValidator"))!,
                Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Validation.Users.PreJwtChangePasswordRequestValidator"))!,
            };
            var controller = ctor.Invoke(ctor.GetParameters()
                .Select(p => available.FirstOrDefault(a => a != null && p.ParameterType.IsInstanceOfType(a)))
                .ToArray());

            var services = new ServiceCollection()
                .AddSingleton<IDpopProofService>(Dpop)
                .AddSingleton(new ModularCA.Auth.Authorization.AccessBadgeService(db))
                .BuildServiceProvider();
            var http = new DefaultHttpContext
            {
                RequestServices = services,
                User = new ClaimsPrincipal(new ClaimsIdentity(new[] { new Claim("sub", UserId.ToString()) }.Concat(SessionClaims), "test")),
            };
            if (Cookies.Count > 0)
                http.Request.Headers.Cookie = string.Join("; ", Cookies.Select(c => $"{c.Key}={c.Value}"));
            http.Connection.ClientCertificate = Leaf;
            if (RequestBody != null) http.Request.Body = new MemoryStream(System.Text.Encoding.UTF8.GetBytes(RequestBody));
            http.Request.Host = new HostString("ca.example.test");
            type.GetProperty("ControllerContext", BindingFlags.Instance | BindingFlags.Public)!
                .SetValue(controller, new ControllerContext { HttpContext = http });

            var method = type.GetMethods().Single(m => m.Name == action && m.GetParameters().Length == args.Length);
            var result = await (Task<IActionResult>)method.Invoke(controller, args)!;
            foreach (var header in http.Response.Headers.SetCookie)
            {
                var pair = header!.Split(';')[0];
                var name = pair[..pair.IndexOf('=')];
                var value = pair[(pair.IndexOf('=') + 1)..];
                if (value.Length == 0 || header.Contains("expires=Thu, 01 Jan 1970", StringComparison.OrdinalIgnoreCase))
                    Cookies.Remove(name);
                else
                    Cookies[name] = value;
            }
            return result;
        }



        public async Task<IActionResult> CertLoginAsync() => await InvokeAsync(AuthControllerName, "CertLogin");

        /// <summary>Signs in with the holder's username and password.</summary>
        public async Task<IActionResult> PasswordLoginAsync()
            => await InvokeAsync(AuthControllerName, "Login", new ModularCA.Auth.Models.LoginRequest { Username = "maya", Password = Password });

        /// <summary>Calls <c>AuthController.Refresh</c> with a plaintext refresh token.</summary>
        public async Task<IActionResult> RefreshAsync(string plaintext)
        {
            var method = ApiAssembly.TypeNamed(AuthControllerName).GetMethod("Refresh")!;
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            request.GetType().GetProperty("RefreshToken")!.SetValue(request, plaintext);
            return await InvokeAsync(AuthControllerName, "Refresh", request);
        }

        public async Task<IActionResult> LoginRedirectAsync() => await InvokeAsync(MtlsControllerName, "LoginRedirect");

        public async Task<IActionResult> MtlsVerifyAsync()
        {
            var token = PendingMfaToken.NewToken();
            await PendingMfaToken.StoreAsync(Cache, token, UserId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), EndTag(UserId));
            return await InvokeAsync(MtlsControllerName, "Verify", Request(MtlsControllerName, "Verify", ("MfaToken", token)));
        }

        /// <summary>
        /// The password-then-certificate redirect: a password-first pending token, the prepare call
        /// on the main origin (which sets the handoff and flow-binding cookies), then the
        /// navigation to the certificate host.
        /// </summary>
        public async Task<IActionResult> VerifyRedirectAsync()
        {
            var token = PendingMfaToken.NewToken();
            await PendingMfaToken.StoreAsync(Cache, token, UserId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), EndTag(UserId));
            Assert.IsType<OkObjectResult>(await InvokeAsync(MtlsControllerName, "PrepareRedirect",
                Request(MtlsControllerName, "PrepareRedirect", ("MfaToken", token))));
            return await InvokeAsync(MtlsControllerName, "VerifyRedirect");
        }

        /// <summary>Revokes the credential from the account page, with a valid step-up token.</summary>
        public async Task<IActionResult> RevokeCredentialAsync()
        {
            var stepUp = Guid.NewGuid().ToString("N");
            Cache.SetString($"mfa-stepup:{UserId}:{StepUpOps.MtlsDelete}:{CredentialId}", "totp:" + stepUp);
            return await InvokeAsync(MtlsControllerName, "RevokeCredential", CredentialId, stepUp);
        }

        public async Task<IActionResult> StepUpAsync() => await InvokeAsync(StepUpControllerName, "VerifyStepUpMtls");

        /// <summary>Puts the holder in a group.</summary>
        public void JoinGroup(string name, bool systemGroup, string? templateName = null)
        {
            using var db = Db();
            var groupId = Guid.NewGuid();
            db.CaGroups.Add(new CaGroupEntity { Id = groupId, Name = name, DisplayName = name, IsSystemGroup = systemGroup, TemplateName = templateName });
            db.CaGroupMembers.Add(new CaGroupMemberEntity { GroupId = groupId, UserId = UserId });
            db.SaveChanges();
        }

        public async Task<IActionResult> ExchangeAsync(string code)
            => await InvokeAsync(MtlsControllerName, "ExchangeCode", Request(MtlsControllerName, "ExchangeCode", ("Code", code)));

        private static object Request(string controllerName, string action, params (string Name, object Value)[] values)
            => Request(controllerName, action, 1, values);

        /// <summary>The request body of the <paramref name="parameters"/>-parameter overload of <paramref name="action"/>, with <paramref name="values"/> set.</summary>
        public static object Request(string controllerName, string action, int parameters, params (string Name, object Value)[] values)
        {
            var method = ApiAssembly.TypeNamed(controllerName).GetMethods().Single(m => m.Name == action && m.GetParameters().Length == parameters);
            var request = Activator.CreateInstance(method.GetParameters()[0].ParameterType)!;
            foreach (var (name, value) in values)
                request.GetType().GetProperty(name)!.SetValue(request, value);
            return request;
        }

        public List<RefreshTokenEntity> RefreshTokens()
        {
            using var db = Db();
            return db.RefreshTokens.AsNoTracking().Where(t => t.UserId == UserId).ToList();
        }

        public MtlsCredentialEntity Credential()
        {
            using var db = Db();
            return db.MtlsCredentials.AsNoTracking().Single(c => c.Id == CredentialId);
        }

        /// <summary>
        /// Sets up an authenticator app through the real controller from the session in
        /// <see cref="SessionClaims"/>: <c>setup</c>, then <c>verify-setup</c> with the app's
        /// current code. Returns the confirmation.
        /// </summary>
        public async Task<IActionResult> SetUpTotpAsync()
        {
            const string totp = "ModularCA.API.Controllers.v1.Auth.TotpController";
            var started = Json(Assert.IsType<OkObjectResult>(await InvokeAsync(totp, "Setup", Request(totp, "Setup", 2), null)));
            var code = Request(totp, "VerifySetup", 2, ("Code", TotpCode(started.GetProperty("secret").GetString()!)));
            return await InvokeAsync(totp, "VerifySetup", code, null);
        }

        /// <summary>The RFC 6238 code for a base32 <paramref name="secret"/> at the current time step.</summary>
        private static string TotpCode(string secret)
        {
            const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
            var key = new byte[secret.Length * 5 / 8];
            int buffer = 0, bits = 0, index = 0;
            foreach (var c in secret)
            {
                buffer = (buffer << 5) | alphabet.IndexOf(c);
                bits += 5;
                if (bits >= 8) { bits -= 8; key[index++] = (byte)(buffer >> bits); }
            }
            var step = BitConverter.GetBytes(DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30);
            if (BitConverter.IsLittleEndian) Array.Reverse(step);
            var hash = HMACSHA1.HashData(key, step);
            var offset = hash[^1] & 0x0F;
            var value = ((hash[offset] & 0x7F) << 24 | hash[offset + 1] << 16 | hash[offset + 2] << 8 | hash[offset + 3]) % 1_000_000;
            return value.ToString("D6");
        }

        /// <summary>Every client-certificate credential of the holder.</summary>
        public List<MtlsCredentialEntity> Credentials()
        {
            using var db = Db();
            return db.MtlsCredentials.AsNoTracking().Where(c => c.UserId == UserId).ToList();
        }

        /// <summary>Whether a successful sign-in of the holder was audited as factor setup after a stopped certificate.</summary>
        public bool AuditedFactorSetupSignIn()
            => Audit.Scoped.Any(e => e.Action == AuditActionType.UserLogin && e.ActorUserId == UserId
                && JsonSerializer.Serialize(e.Details).Contains("\"factor_setup_after_stopped_certificate\""));

        /// <summary>The principal an access token makes, read without validation, as the authentication handler would leave it.</summary>
        public static ClaimsPrincipal ClaimsOf(string accessToken)
            => new(new ClaimsIdentity(new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(accessToken).Claims, "test"));

        /// <summary>
        /// The status a <paramref name="method"/> request to <paramref name="path"/> by
        /// <paramref name="user"/> leaves the MFA enrollment gate with: 200 when the gate passes it
        /// on, the gate's refusal otherwise.
        /// </summary>
        public static async Task<int> ThroughEnrollmentGateAsync(ClaimsPrincipal user, string path, string method = "POST")
        {
            var passed = false;
            RequestDelegate next = _ => { passed = true; return Task.CompletedTask; };
            var gate = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Middleware.MfaEnrollmentMiddleware"), next)!;
            var http = new DefaultHttpContext { User = user };
            http.Request.Method = method;
            http.Request.Path = path;
            http.Response.Body = new MemoryStream();
            await (Task)gate.GetType().GetMethod("InvokeAsync")!.Invoke(gate, [http])!;
            return passed ? 200 : http.Response.StatusCode;
        }

        /// <summary>Whether the holder's credential counts as an active MFA factor (<see cref="MtlsCredentialStatus.UsableAsync"/>).</summary>
        public async Task<bool> CountsAsActiveFactorAsync()
        {
            using var db = Db();
            return await db.MtlsCredentials.Where(await MtlsCredentialStatus.UsableAsync(db, DateTime.UtcNow)).AnyAsync(c => c.UserId == UserId);
        }

        /// <summary>
        /// Presents the client certificate on every sign-in path and on step-up, and asserts each
        /// is refused, with no session opened and the credential no longer an active factor. A
        /// refusal for the issuer (<paramref name="issuer"/>) is told in the neutral words and the
        /// <c>cert_unusable</c> code, never as a revoked certificate.
        /// </summary>
        public async Task AssertRefusedEverywhereAsync(bool issuer = true)
        {
            var code = issuer ? "error=cert_unusable" : "error=cert_revoked";
            var expected = issuer ? MtlsCredentialMatch.UnusableMessage : "This client certificate has been revoked and can no longer be used to sign in.";
            foreach (var refused in new[] { await CertLoginAsync(), await MtlsVerifyAsync() })
            {
                var body = Assert.IsType<UnauthorizedObjectResult>(refused).Value!;
                Assert.Equal(expected, body.GetType().GetProperty("error")!.GetValue(body));
            }
            Assert.Contains(code, Location(await LoginRedirectAsync()));
            Assert.Contains(code, Location(await VerifyRedirectAsync()));
            AssertStepUpRefused(await StepUpAsync());
            Assert.Empty(RefreshTokens());
            Assert.False(await CountsAsActiveFactorAsync());
        }

        /// <summary>Revokes the client certificate's row only, leaving the credential row unrevoked.</summary>
        public void RevokeCertificateRowOnly()
        {
            using var db = Db();
            var cert = db.Certificates.Single(c => c.CertificateId == LeafCertificateId);
            cert.Revoked = true;
            cert.RevocationReason = nameof(RevocationReason.KeyCompromise);
            cert.RevocationDate = DateTime.UtcNow;
            db.SaveChanges();
        }

        /// <summary>The account's MFA marker as a controlled-user ceremony pins it.</summary>
        public async Task<string> MfaMarkerAsync()
        {
            using var db = Db();
            return Assert.Single(await ModularCA.Auth.Authorization.ControlledCredentials.SnapshotAsync(db, [UserId])).MfaMarker;
        }

        /// <summary>The <c>mtls</c> part of <c>GET /api/v1/account/mfa</c>, as JSON.</summary>
        public async Task<JsonElement> MfaStatusMtlsAsync()
        {
            var ok = Assert.IsType<OkObjectResult>(await InvokeAsync("ModularCA.API.Controllers.v1.Account.AccountManagerController", "GetMfaStatus"));
            return JsonSerializer.SerializeToElement(ok.Value).GetProperty("mtls");
        }

        /// <summary>Whether a failed sign-in or step-up was audited with <paramref name="reason"/>.</summary>
        public bool AuditedRefusal(string reason) => AuditedRefusals(reason) > 0;

        /// <summary>How many failed sign-ins and step-ups were audited with <paramref name="reason"/>.</summary>
        public int AuditedRefusals(string reason)
            => Audit.Entries.Count(e => (e.Action == AuditActionType.UserLoginFailed || e.Action == AuditActionType.MfaStepUpFailed)
                && JsonSerializer.Serialize(e.Details).Contains($"\"{reason}\""));
    }

    private static string Location(IActionResult result) => Assert.IsType<RedirectResult>(result).Url;

    private static string CodeOf(IActionResult result)
    {
        var location = Location(result);
        Assert.Contains("/mfa-callback?code=", location);
        return location[(location.IndexOf("code=", StringComparison.Ordinal) + 5)..];
    }

    private static JsonElement Json(IActionResult result) => JsonSerializer.SerializeToElement(Assert.IsAssignableFrom<ObjectResult>(result).Value);

    /// <summary>A certificate is never step-up: 403 with <c>MTLS_STEP_UP_NOT_ACCEPTED</c>, whatever the certificate's state.</summary>
    private static void AssertStepUpRefused(IActionResult result)
    {
        var refused = Assert.IsType<ObjectResult>(result);
        Assert.Equal(403, refused.StatusCode);
        Assert.Equal("MTLS_STEP_UP_NOT_ACCEPTED", Json(result).GetProperty("code").GetString());
    }

    private static System.IdentityModel.Tokens.Jwt.JwtSecurityToken Jwt(string token)
        => new System.IdentityModel.Tokens.Jwt.JwtSecurityTokenHandler().ReadJwtToken(token);

    [Fact]
    public async Task An_unrevoked_certificate_is_one_factor_on_every_path_and_never_step_up()
    {
        using var w = new World();

        // Alone it opens nothing.
        var alone = Assert.IsType<ObjectResult>(await w.CertLoginAsync());
        Assert.Equal(403, alone.StatusCode);
        Assert.True(Json(alone).GetProperty("requiresPasswordSignIn").GetBoolean());
        Assert.Contains("error=certificate_needs_second_factor", Location(await w.LoginRedirectAsync()));
        Assert.Equal(2, w.AuditedRefusals("certificate_without_second_factor"));
        Assert.Empty(w.RefreshTokens());

        // After a password it finishes the sign-in.
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
        AssertStepUpRefused(await w.StepUpAsync());
        Assert.True(w.AuditedRefusal("mtls_step_up_not_accepted"));
        Assert.True(await w.CountsAsActiveFactorAsync());
    }

    [Fact]
    public async Task A_certificate_first_sign_in_needs_the_authenticator_app_and_opens_no_session()
    {
        using var w = new World();
        w.AddVerifiedTotp();

        var certLogin = Json(Assert.IsType<OkObjectResult>(await w.CertLoginAsync()));
        Assert.True(certLogin.GetProperty("requiresMfa").GetBoolean());
        var pending = await PendingMfaToken.PeekAsync(w.Cache, certLogin.GetProperty("mfaToken").GetString()!);
        Assert.True(pending!.Value.IsCertificateFirst);

        var exchanged = Json(Assert.IsType<OkObjectResult>(await w.ExchangeAsync(CodeOf(await w.LoginRedirectAsync()))));
        Assert.True(exchanged.GetProperty("requiresMfa").GetBoolean());
        Assert.Equal("totp", exchanged.GetProperty("method").GetString());

        Assert.Empty(w.RefreshTokens());
    }

    [Fact]
    public async Task A_password_and_certificate_session_records_both_factors_through_refresh()
    {
        using var w = new World();

        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);

        Assert.Equal("password+certificate", Jwt(login.Token).Claims.Single(c => c.Type == SignInFactors.ClaimType).Value);
        Assert.Equal("password+certificate", SignInFactors.FromRefreshToken(login.RefreshToken));
        Assert.Null(login.MfaSetupRequired);
    }

    [Fact]
    public async Task A_system_group_member_with_an_authenticator_app_cannot_finish_with_a_certificate()
    {
        using var w = new World();
        w.JoinGroup("administrators", systemGroup: true);
        w.AddVerifiedTotp();

        Assert.Equal(403, Assert.IsType<ObjectResult>(await w.MtlsVerifyAsync()).StatusCode);
        Assert.Contains("error=certificate_not_accepted", Location(await w.VerifyRedirectAsync()));
        Assert.Equal(2, w.AuditedRefusals("certificate_not_accepted_as_second_factor"));
        Assert.Empty(w.RefreshTokens());
    }

    [Fact]
    public async Task A_system_group_member_without_an_authenticator_app_gets_a_session_confined_to_enrollment()
    {
        using var w = new World();
        w.JoinGroup("administrators", systemGroup: true);

        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);
        Assert.True(login.MfaSetupRequired);
        Assert.Equal("true", Jwt(login.Token).Claims.Single(c => c.Type == "mfa_setup_required").Value);

        var exchanged = Json(Assert.IsType<OkObjectResult>(await w.ExchangeAsync(CodeOf(await w.VerifyRedirectAsync()))));
        Assert.True(exchanged.GetProperty("mfaSetupRequired").GetBoolean());
    }

    [Theory]
    [InlineData("Signers", null)]
    [InlineData("Team A", "Signers")]
    public async Task A_member_of_an_enforced_group_cannot_finish_with_a_certificate(string name, string? template)
    {
        using var w = new World();
        w.Config.WebAuthn.EnforceForGroups = ["signers"];
        w.JoinGroup(name, systemGroup: false, templateName: template);

        Assert.Equal(403, Assert.IsType<ObjectResult>(await w.MtlsVerifyAsync()).StatusCode);
        Assert.Empty(w.RefreshTokens());
    }

    [Fact]
    public async Task A_redirect_code_is_single_use_and_only_for_the_browser_that_started_the_flow()
    {
        using var w = new World();
        var code = CodeOf(await w.VerifyRedirectAsync());
        var binding = w.Cookies["MtlsFlowBinding"];

        // Another browser, without the binding cookie: refused, and the code is spent.
        w.Cookies.Remove("MtlsFlowBinding");
        Assert.IsType<UnauthorizedObjectResult>(await w.ExchangeAsync(code));
        Assert.True(w.AuditedRefusal("mtls_code_from_another_browser"));
        w.Cookies["MtlsFlowBinding"] = binding;
        Assert.IsType<UnauthorizedObjectResult>(await w.ExchangeAsync(code));

        // The right browser exchanges a fresh code once.
        var second = CodeOf(await w.VerifyRedirectAsync());
        var fresh = w.Cookies["MtlsFlowBinding"];
        Assert.IsType<OkObjectResult>(await w.ExchangeAsync(second));
        w.Cookies["MtlsFlowBinding"] = fresh;
        Assert.IsType<UnauthorizedObjectResult>(await w.ExchangeAsync(second));
    }

    /// <summary>
    /// Enrolling a client certificate always needs step-up with an authenticator app or security
    /// key: an account with neither is told to set one up first, and one with an authenticator app
    /// is asked for step-up. A certificate is never a first or only factor to enroll.
    /// </summary>
    [Fact]
    public async Task Enrolling_a_client_certificate_always_needs_authenticator_step_up()
    {
        using var w = new World();
        var request = World.Request(MtlsControllerName, "Enroll", 2, ("CaId", w.CaId));

        var noAuthenticator = Json(Assert.IsType<ObjectResult>(await w.InvokeAsync(MtlsControllerName, "Enroll", request, null)));
        Assert.False(noAuthenticator.TryGetProperty("requiresStepUp", out _));
        Assert.Contains("authenticator app or security key first", noAuthenticator.GetProperty("error").GetString());

        w.AddVerifiedTotp();
        Assert.True(Json(Assert.IsType<ObjectResult>(await w.InvokeAsync(MtlsControllerName, "Enroll", request, null)))
            .GetProperty("requiresStepUp").GetBoolean());
    }

    [Fact]
    public async Task The_certificate_host_sends_a_browser_without_the_binding_cookie_back()
    {
        using var w = new World();
        var token = PendingMfaToken.NewToken();
        await PendingMfaToken.StoreAsync(w.Cache, token, w.UserId, PendingMfaToken.Password, TimeSpan.FromMinutes(5), w.EndTag(w.UserId));
        w.Cookies["MfaMtlsHandoff"] = token;

        Assert.Contains("error=browser_mismatch", Location(await w.InvokeAsync(MtlsControllerName, "VerifyRedirect")));
        Assert.Empty(w.RefreshTokens());
    }

    [Fact]
    public async Task A_certificate_revoked_through_the_revocation_service_no_longer_signs_in_or_steps_up()
    {
        using var w = new World();
        await w.RevokeAsync();

        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.Contains("error=cert_revoked", Location(await w.LoginRedirectAsync()));
        Assert.Contains("error=cert_revoked", Location(await w.VerifyRedirectAsync()));
        Assert.IsType<UnauthorizedObjectResult>(await w.MtlsVerifyAsync());
        AssertStepUpRefused(await w.StepUpAsync());

        Assert.Empty(w.RefreshTokens());
        Assert.False(await w.CountsAsActiveFactorAsync());
        // Belt and braces: the permanent revocation also revoked the credential row.
        Assert.True(w.Credential().IsRevoked);
        // The revoked credential row is still recognised, so each sign-in refusal says why.
        Assert.Equal(4, w.AuditedRefusals("mtls_certificate_revoked"));
        Assert.Equal(0, w.AuditedRefusals("cert_thumbprint_unknown"));
    }

    [Fact]
    public async Task A_credential_revoked_on_its_own_is_refused_as_not_enrolled()
    {
        using var w = new World();
        using (var db = w.Db())
        {
            db.MtlsCredentials.Single(c => c.Id == w.CredentialId).IsRevoked = true;
            db.SaveChanges();
        }

        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.Contains("error=auth_failed", Location(await w.LoginRedirectAsync()));
        Assert.True(w.AuditedRefusal("cert_thumbprint_unknown"));
        Assert.False(w.AuditedRefusal("mtls_certificate_revoked"));
    }

    [Fact]
    public async Task Revoking_the_certificate_ends_every_session_of_its_holder()
    {
        using var w = new World();
        w.SeedSessions();

        await w.RevokeAsync();

        Assert.All(w.RefreshTokensOf(w.UserId), t => { Assert.True(t.IsRevoked); Assert.NotNull(t.RevokedAt); });
        Assert.NotEqual("s", w.Stamp(w.UserId));
        Assert.False(w.StampCached);
        Assert.True(w.AuditedSessionsEnded("mtls_certificate_revoked"));

        Assert.False(Assert.Single(w.RefreshTokensOf(w.OtherUserId)).IsRevoked);
        Assert.Equal("o", w.Stamp(w.OtherUserId));
    }

    [Fact]
    public async Task Holding_the_certificate_ends_every_session_and_a_release_restores_sign_in()
    {
        using var w = new World();
        w.SeedSessions();

        await w.HoldAsync(hold: true);

        Assert.All(w.RefreshTokensOf(w.UserId), t => Assert.True(t.IsRevoked));
        Assert.NotEqual("s", w.Stamp(w.UserId));
        Assert.False(w.StampCached);
        Assert.True(w.AuditedSessionsEnded("mtls_certificate_on_hold"));
        Assert.False(w.Credential().IsRevoked);
        Assert.False(Assert.Single(w.RefreshTokensOf(w.OtherUserId)).IsRevoked);

        await w.HoldAsync(hold: false);
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
    }

    [Fact]
    public async Task Revoking_the_credential_from_the_account_page_ends_every_session()
    {
        using var w = new World();
        w.AddVerifiedTotp();
        w.SeedSessions();

        Assert.IsType<OkObjectResult>(await w.RevokeCredentialAsync());

        Assert.True(w.Credential().IsRevoked);
        Assert.All(w.RefreshTokensOf(w.UserId), t => Assert.True(t.IsRevoked));
        Assert.NotEqual("s", w.Stamp(w.UserId));
        Assert.False(w.StampCached);
        Assert.True(w.AuditedSessionsEnded("mtls_credential_revoked"));
        Assert.False(Assert.Single(w.RefreshTokensOf(w.OtherUserId)).IsRevoked);

        // Its certificate was revoked with it, so presenting it again is refused as revoked.
        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.True(w.AuditedRefusal("mtls_certificate_revoked"));
    }

    [Fact]
    public async Task Revoking_the_credential_from_the_account_page_revokes_its_certificate_through_the_revocation_service()
    {
        using var w = new World();
        w.AddVerifiedTotp();

        Assert.IsType<OkObjectResult>(await w.RevokeCredentialAsync());

        var cert = w.CertificateRow(w.LeafCertificateId);
        Assert.True(cert.Revoked);
        Assert.Equal(nameof(RevocationReason.Superseded), cert.RevocationReason);
        // The service's side effects: the issuing CA's CRL is regenerated and the revocation notified.
        Assert.Equal([w.CaCertificateId], w.Crls.Generated);
        Assert.Equal(["02"], w.Notifications.Revoked);
        // And the certificate revocation is audited as every other revocation is.
        Assert.Single(w.Audit.Entries, e => e.Action == AuditActionType.CertificateRevoked && e.TargetId == w.LeafCertificateId.ToString());
    }

    [Fact]
    public async Task A_revoked_certificate_whose_credential_row_was_left_unrevoked_is_refused_and_audited()
    {
        using var w = new World();
        // A revocation path that touches only the certificate row (as several did): the credential
        // stays unrevoked, and the certificate's own status must still stop it.
        using (var db = w.Db())
        {
            var cert = db.Certificates.Single(c => c.CertificateId == w.LeafCertificateId);
            cert.Revoked = true;
            cert.RevocationReason = nameof(RevocationReason.KeyCompromise);
            cert.RevocationDate = DateTime.UtcNow;
            db.SaveChanges();
        }

        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.Contains("error=cert_revoked", Location(await w.LoginRedirectAsync()));
        Assert.IsType<UnauthorizedObjectResult>(await w.MtlsVerifyAsync());
        AssertStepUpRefused(await w.StepUpAsync());

        Assert.Empty(w.RefreshTokens());
        Assert.True(w.AuditedRefusal("mtls_certificate_revoked"));
        Assert.Equal(3, w.Audit.Entries.Count(e => JsonSerializer.Serialize(e.Details).Contains("\"mtls_certificate_revoked\"")));
    }

    [Fact]
    public async Task A_certificate_on_hold_is_refused_until_it_is_released()
    {
        using var w = new World();
        await w.HoldAsync(hold: true);

        Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync());
        Assert.False(w.Credential().IsRevoked);

        await w.HoldAsync(hold: false);
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
    }

    [Fact]
    public async Task A_credential_whose_certificate_record_is_gone_is_refused()
    {
        using var w = new World(linkCertificate: false);

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.CertLoginAsync()).Value!;
        Assert.Equal(MtlsCredentialMatch.UnusableMessage, refused.GetType().GetProperty("error")!.GetValue(refused));
        Assert.True(w.AuditedRefusal("mtls_certificate_record_missing"));
        Assert.False(await w.CountsAsActiveFactorAsync());
    }

    [Fact]
    public async Task A_credential_whose_certificate_is_revoked_does_not_count_in_the_controlled_user_mfa_marker()
    {
        using var w = new World();
        var withCredential = await w.MfaMarkerAsync();

        w.RevokeCertificateRowOnly();
        var afterRevocation = await w.MfaMarkerAsync();
        Assert.NotEqual(withCredential, afterRevocation);

        using (var db = w.Db())
        {
            db.MtlsCredentials.Remove(db.MtlsCredentials.Single(c => c.Id == w.CredentialId));
            db.SaveChanges();
        }
        Assert.Equal(afterRevocation, await w.MfaMarkerAsync());
    }

    [Fact]
    public async Task The_account_mfa_listing_leaves_out_a_credential_whose_certificate_is_revoked()
    {
        using var w = new World();
        var before = await w.MfaStatusMtlsAsync();
        Assert.True(before.GetProperty("enrolled").GetBoolean());
        Assert.Equal(1, before.GetProperty("credentials").GetArrayLength());

        w.RevokeCertificateRowOnly();
        var after = await w.MfaStatusMtlsAsync();
        Assert.False(after.GetProperty("enrolled").GetBoolean());
        Assert.Equal(0, after.GetProperty("credentials").GetArrayLength());
    }

    [Fact]
    public async Task The_account_mfa_listing_leaves_out_a_credential_whose_certificate_is_on_hold()
    {
        using var w = new World();
        await w.HoldAsync(hold: true);
        Assert.False((await w.MfaStatusMtlsAsync()).GetProperty("enrolled").GetBoolean());

        await w.HoldAsync(hold: false);
        Assert.True((await w.MfaStatusMtlsAsync()).GetProperty("enrolled").GetBoolean());
    }

    [Fact]
    public async Task The_code_exchange_binds_a_redirect_sign_in_to_the_proving_key()
    {
        using var w = new World();
        var code = CodeOf(await w.VerifyRedirectAsync());
        Assert.Null(Assert.Single(w.RefreshTokens()).CnfJkt);

        w.Dpop.Jkt = "jkt-of-this-browser";
        Assert.IsType<OkObjectResult>(await w.ExchangeAsync(code));

        Assert.Equal("jkt-of-this-browser", Assert.Single(w.RefreshTokens()).CnfJkt);
    }

    [Fact]
    public async Task Every_password_and_certificate_sign_in_starts_the_session_wearing_the_default_badge()
    {
        using var w = new World();
        var badgeId = Guid.NewGuid();
        using (var db = w.Db())
        {
            db.AccessBadges.Add(new AccessBadgeEntity { Id = badgeId, UserId = w.UserId, Name = "Narrow", IsDefault = true });
            db.SaveChanges();
        }

        // A default badge narrows every new session, whichever factors opened it; a certificate
        // sign-in that skipped it handed the user a full-strength session.
        var verified = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);
        Assert.Equal(badgeId.ToString(), Jwt(verified.Token).Claims
            .SingleOrDefault(c => c.Type == ModularCA.Auth.Authorization.AccessBadgeContext.BadgeClaim)?.Value);
        Assert.Contains("/mfa-callback?code=", Location(await w.VerifyRedirectAsync()));

        var sessions = w.RefreshTokens();
        Assert.Equal(2, sessions.Count);
        Assert.All(sessions, s => Assert.Equal(badgeId, s.AccessBadgeId));
    }

    [Fact]
    public async Task The_mtls_verify_endpoint_binds_its_session_to_the_proving_key()
    {
        using var w = new World();
        w.Dpop.Jkt = "jkt-of-this-client";

        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());

        Assert.Equal("jkt-of-this-client", Assert.Single(w.RefreshTokens()).CnfJkt);
    }

    [Fact]
    public async Task A_leaf_under_an_intermediate_signs_in_while_every_CA_above_it_is_good()
    {
        using var w = new World(withRoot: true);

        // Asserted on the credential status rather than through a controller: the controllers'
        // chain build anchors at the issuing CA alone, and a non-self-signed anchor does not
        // build on every platform, which is not what this test is about.
        using var db = w.Db();
        var match = await MtlsCredentialStatus.FindForAuthenticationAsync(db, w.Leaf.GetCertHashString(HashAlgorithmName.SHA256), null, DateTime.UtcNow);
        Assert.True(match.Authenticates);
        Assert.True(await w.CountsAsActiveFactorAsync());
    }

    [Fact]
    public async Task A_leaf_whose_issuing_CA_is_revoked_cannot_sign_in_step_up_or_count_as_a_factor()
    {
        using var w = new World();
        await w.RevokeCaCertificateAsync(w.CaCertificateId);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_revoked"));
        // The leaf itself was never revoked; the refusal is the issuer's.
        Assert.False(w.Credential().IsRevoked);
    }

    [Fact]
    public async Task A_leaf_whose_issuing_CA_is_on_hold_is_refused_until_the_CA_is_released()
    {
        using var w = new World();
        await w.HoldCaCertificateAsync(w.CaCertificateId, hold: true);

        await w.AssertRefusedEverywhereAsync();
        Assert.True(w.AuditedRefusal("mtls_issuer_revoked"));

        await w.HoldCaCertificateAsync(w.CaCertificateId, hold: false);
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
        Assert.True(await w.CountsAsActiveFactorAsync());
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_leaf_whose_issuing_CA_is_disabled_or_deleted_cannot_sign_in_step_up_or_count_as_a_factor(bool disabled, bool deleted)
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled, deleted);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_disabled"));
    }

    [Fact]
    public async Task A_leaf_is_refused_when_the_root_above_its_issuing_CA_is_revoked()
    {
        using var w = new World(withRoot: true);
        await w.RevokeCaCertificateAsync(w.RootCertificateId);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_revoked"));
    }

    [Theory]
    [InlineData(true, false)]
    [InlineData(false, true)]
    public async Task A_leaf_is_refused_when_the_root_above_its_issuing_CA_is_disabled_or_deleted(bool disabled, bool deleted)
    {
        using var w = new World(withRoot: true);
        w.SetCaState(w.RootCaId, disabled, deleted);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_disabled"));
    }

    /// <summary>
    /// A CA in a disabled or deleted space is out of service, so the client certificates it issued
    /// do not sign in, step up or count as a factor, and the audit says why; enabled again, they do.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_leaf_whose_issuing_CA_is_in_a_disabled_or_deleted_space_cannot_sign_in_step_up_or_count_as_a_factor(bool deleted)
    {
        using var w = new World();
        w.PutInOffSpace(w.CaId, deleted);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_space_disabled"));

        w.EnableSpaces();
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
        Assert.True(await w.CountsAsActiveFactorAsync());
    }

    /// <summary>The cascade reaches mTLS: a root in a disabled space stops the leaves of the issuing CA beneath it, which is in no space.</summary>
    [Fact]
    public async Task A_leaf_is_refused_when_the_root_above_its_issuing_CA_is_in_a_disabled_space()
    {
        using var w = new World(withRoot: true);
        w.PutInOffSpace(w.RootCaId, deleted: false);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_space_disabled"));
    }

    /// <summary>A disabled CA outranks a disabled space in the refusal the audit records.</summary>
    [Fact]
    public async Task A_disabled_ca_in_a_disabled_space_is_refused_as_disabled()
    {
        using var w = new World();
        w.PutInOffSpace(w.CaId, deleted: false);
        w.SetCaState(w.CaId, disabled: true, deleted: false);

        await w.AssertRefusedEverywhereAsync();
        Assert.Equal(4, w.AuditedRefusals("mtls_issuer_disabled"));
    }

    // ---- a certificate stopped by a CA out of service leaves a password to factor setup ---------

    /// <summary>
    /// Asserts a password sign-in opened a session confined to factor setup (the access token
    /// carries <c>mfa_setup_required</c>), said why, and was audited as a sign-in to factor setup
    /// after a stopped certificate; returns the sign-in's answer.
    /// </summary>
    private static async Task<ModularCA.Auth.Models.LoginResponse> AssertPasswordOpensFactorSetupAsync(World w)
    {
        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync()).Value);
        Assert.True(login.MfaSetupRequired);
        Assert.True(login.CertificateFactorStopped);
        Assert.Equal("true", World.ClaimsOf(login.Token).FindFirst("mfa_setup_required")?.Value);
        Assert.Single(w.RefreshTokens(), t => !t.IsRevoked);
        Assert.True(w.AuditedFactorSetupSignIn());
        Assert.False(w.AuditedRefusal("mtls_factor_unusable"));
        return login;
    }

    [Theory]
    [InlineData("disabled")]
    [InlineData("deleted")]
    [InlineData("space disabled")]
    [InlineData("root disabled")]
    [InlineData("root in a disabled space")]
    [InlineData("issuer revoked")]
    [InlineData("issuer held")]
    public async Task A_password_opens_only_factor_setup_when_the_only_factor_is_a_certificate_a_CA_above_it_stopped(string state)
    {
        using var w = new World(withRoot: state.StartsWith("root"));
        switch (state)
        {
            case "disabled": w.SetCaState(w.CaId, disabled: true, deleted: false); break;
            case "deleted": w.SetCaState(w.CaId, disabled: false, deleted: true); break;
            case "space disabled": w.PutInOffSpace(w.CaId, deleted: false); break;
            case "root disabled": w.SetCaState(w.RootCaId, disabled: true, deleted: false); break;
            case "issuer revoked": await w.RevokeCaCertificateAsync(w.CaCertificateId); break;
            case "issuer held": await w.HoldCaCertificateAsync(w.CaCertificateId, hold: true); break;
            default: w.PutInOffSpace(w.RootCaId, deleted: false); break;
        }

        await AssertPasswordOpensFactorSetupAsync(w);
    }

    [Fact]
    public async Task Enabling_the_CA_again_lets_the_certificate_follow_the_password_again()
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        await AssertPasswordOpensFactorSetupAsync(w);

        w.SetCaState(w.CaId, disabled: false, deleted: false);

        var pending = Json(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync()));
        Assert.True(pending.GetProperty("requiresMfa").GetBoolean());
        Assert.Equal("mtls", pending.GetProperty("method").GetString());
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
    }

    [Fact]
    public async Task With_another_factor_a_password_sign_in_goes_on_to_that_factor()
    {
        using var w = new World();
        w.AddVerifiedTotp();
        w.SetCaState(w.CaId, disabled: true, deleted: false);

        var pending = Json(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync()));

        Assert.True(pending.GetProperty("requiresMfa").GetBoolean());
        Assert.Equal("totp", pending.GetProperty("method").GetString());
        Assert.False(w.AuditedRefusal("mtls_factor_unusable"));
    }

    [Fact]
    public async Task Releasing_the_issuers_hold_lets_the_certificate_follow_the_password_again()
    {
        using var w = new World();
        await w.HoldCaCertificateAsync(w.CaCertificateId, hold: true);
        await AssertPasswordOpensFactorSetupAsync(w);

        await w.HoldCaCertificateAsync(w.CaCertificateId, hold: false);

        var pending = Json(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync()));
        Assert.Equal("mtls", pending.GetProperty("method").GetString());
        Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Revoking_or_holding_the_issuing_CA_certificate_ends_every_session_of_the_holder(bool hold)
    {
        using var w = new World();
        w.SeedSessions();

        if (hold)
            await w.HoldCaCertificateAsync(w.CaCertificateId, hold: true);
        else
            await w.RevokeCaCertificateAsync(w.CaCertificateId);

        Assert.All(w.RefreshTokensOf(w.UserId), t => Assert.True(t.IsRevoked));
        Assert.NotEqual("s", w.Stamp(w.UserId));
        Assert.False(w.StampCached);
        Assert.True(w.AuditedSessionsEnded(hold ? "mtls_issuer_on_hold" : "mtls_issuer_revoked"));
        Assert.False(Assert.Single(w.RefreshTokensOf(w.OtherUserId)).IsRevoked);
        // The holder's own credential stays as it was: the issuer's release makes it count again.
        Assert.False(w.Credential().IsRevoked);
    }

    /// <summary>A certificate that is itself revoked, held or expired counts as no factor, as before.</summary>
    [Theory]
    [InlineData("revoked")]
    [InlineData("held")]
    [InlineData("expired")]
    public async Task A_certificate_revoked_held_or_expired_still_leaves_a_session_confined_to_factor_setup(string state)
    {
        using var w = new World();
        switch (state)
        {
            case "revoked": await w.RevokeAsync(); break;
            case "held": await w.HoldAsync(true); break;
            default:
                using (var db = w.Db())
                {
                    db.MtlsCredentials.Single(c => c.Id == w.CredentialId).ExpiresAt = DateTime.UtcNow.AddDays(-1);
                    db.SaveChanges();
                }
                break;
        }

        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync()).Value);

        Assert.True(login.MfaSetupRequired);
        Assert.Null(login.CertificateFactorStopped);
        Assert.False(w.AuditedFactorSetupSignIn());
    }

    /// <summary>
    /// A system group member never had a full session from a certificate: without an authenticator
    /// app or a security key they get the setup-confined session, certificate or not.
    /// </summary>
    [Fact]
    public async Task A_system_group_member_keeps_the_session_confined_to_factor_setup()
    {
        using var w = new World();
        w.JoinGroup("administrators", systemGroup: true);
        w.SetCaState(w.CaId, disabled: true, deleted: false);

        await AssertPasswordOpensFactorSetupAsync(w);
    }

    /// <summary>
    /// The session a password opens for an ordinary account whose only factor a CA above it
    /// stopped reaches factor setup and sign-out and nothing else: the enrollment gate refuses
    /// every other API path, and it cannot enroll a client certificate (which needs an
    /// authenticator app or security key first, and the CA is not issuing). The stopped
    /// certificate still signs no one in.
    /// </summary>
    [Fact]
    public async Task An_ordinary_accounts_factor_setup_session_reaches_nothing_but_factor_setup()
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        var login = await AssertPasswordOpensFactorSetupAsync(w);
        var claims = World.ClaimsOf(login.Token);

        foreach (var path in new[] { "/api/v1/certificates", "/api/v1/users", "/api/v1/auth/me/sessions", "/api/v1/admin/config", "/api/v1/integration/infra/certificates" })
            Assert.Equal(403, await World.ThroughEnrollmentGateAsync(claims, path));
        foreach (var path in new[] { "/api/v1/auth/totp/setup", "/api/v1/auth/webauthn/register-options", "/api/v1/auth/logout", "/api/v1/auth/refresh" })
            Assert.Equal(200, await World.ThroughEnrollmentGateAsync(claims, path));

        var request = World.Request(MtlsControllerName, "Enroll", 2, ("CaId", w.CaId));
        var enroll = Assert.IsType<ObjectResult>(await w.InvokeAsync(MtlsControllerName, "Enroll", request, null));
        Assert.Equal(403, enroll.StatusCode);
        Assert.Contains("authenticator app or security key first", Json(enroll).GetProperty("error").GetString());
        Assert.DoesNotContain(w.Credentials(), c => c.Id != w.CredentialId);

        Assert.IsNotType<OkObjectResult>(await w.CertLoginAsync());
        Assert.IsNotType<OkObjectResult>(await w.MtlsVerifyAsync());
    }

    /// <summary>
    /// The confined session a password opened refreshes and stays confined; a session the stopped
    /// certificate opened still ends every session at its refresh.
    /// </summary>
    [Fact]
    public async Task A_factor_setup_session_refreshes_still_confined()
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        var login = await AssertPasswordOpensFactorSetupAsync(w);

        var refreshed = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.RefreshAsync(login.RefreshToken)).Value);

        Assert.True(refreshed.MfaSetupRequired);
        Assert.Equal("true", World.ClaimsOf(refreshed.Token).FindFirst("mfa_setup_required")?.Value);
        Assert.False(w.AuditedSessionsEnded("mtls_factor_unusable"));
    }

    /// <summary>
    /// Confinement belongs to the session: a factor-setup session the password opened is not
    /// widened when an administrator enables the CA again. Its refresh is refused with 401
    /// <c>SESSION_ENDED</c>, the session revoked and the refusal audited; a sign-in with the
    /// certificate is needed.
    /// </summary>
    [Fact]
    public async Task A_factor_setup_session_is_not_widened_when_the_CA_is_enabled_again()
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        var login = await AssertPasswordOpensFactorSetupAsync(w);

        w.SetCaState(w.CaId, disabled: false, deleted: false);
        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(login.RefreshToken));

        Assert.Equal("SESSION_ENDED", Json(refused).GetProperty("code").GetString());
        Assert.All(w.RefreshTokens(), t => Assert.True(t.IsRevoked));
        Assert.True(w.AuditedRefusal("factor_setup_session_not_widened"));
    }

    /// <summary>
    /// A system-group member's session opened with a password and a client certificate is
    /// confined (the certificate does not count for it); once the account has an authenticator
    /// app, the refresh ends that session instead of widening it.
    /// </summary>
    [Fact]
    public async Task A_system_group_members_confined_session_is_not_widened_by_a_new_authenticator()
    {
        using var w = new World();
        w.JoinGroup("administrators", systemGroup: true);
        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);
        Assert.True(login.MfaSetupRequired);

        w.AddVerifiedTotp();

        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(login.RefreshToken));
        Assert.True(w.AuditedRefusal("factor_setup_session_not_widened"));
    }

    /// <summary>
    /// Setting up an authenticator app from a session confined to factor setup ends every session
    /// of the account, that one included: the answer says to sign in again, the stamp rotates, every
    /// refresh token is revoked, the end is audited, and the confined session's refresh token is
    /// refused. The same holds for an account with no factor at all (a new account).
    /// </summary>
    [Theory]
    [InlineData("stopped certificate")]
    [InlineData("no factor")]
    public async Task Setting_up_an_authenticator_from_a_factor_setup_session_ends_every_session(string start)
    {
        using var w = new World();
        if (start == "no factor")
            await w.RevokeAsync();
        else
            w.SetCaState(w.CaId, disabled: true, deleted: false);
        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync()).Value);
        Assert.True(login.MfaSetupRequired);
        var stamp = w.Stamp(w.UserId);
        w.SessionClaims = World.ClaimsOf(login.Token).Claims.ToArray();

        var confirmed = Json(Assert.IsType<OkObjectResult>(await w.SetUpTotpAsync()));

        Assert.True(confirmed.GetProperty("signInAgain").GetBoolean());
        Assert.Contains("Sign in again with your new authenticator", confirmed.GetProperty("message").GetString());
        Assert.Equal(10, confirmed.GetProperty("recoveryCodes").GetArrayLength());
        Assert.NotEqual(stamp, w.Stamp(w.UserId));
        Assert.All(w.RefreshTokens(), t => Assert.True(t.IsRevoked));
        Assert.True(w.AuditedSessionsEnded("factor_setup_completed"));
        Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(login.RefreshToken));
    }

    /// <summary>
    /// A session from a build that recorded no factors, begun when the account had none of the
    /// factors it has now (so it was confined to factor setup), is not widened at refresh once
    /// the account has one: 401 <c>SESSION_ENDED</c>, revoked, and audited like the session that
    /// records its factors.
    /// </summary>
    [Theory]
    [InlineData("no factor")]
    [InlineData("system group")]
    public async Task A_session_that_recorded_no_factors_and_began_before_every_factor_is_not_widened(string account)
    {
        using var w = new World();
        if (account == "no factor")
            await w.RevokeAsync();
        else
            w.JoinGroup("administrators", systemGroup: true);
        var token = w.LegacySession(DateTime.UtcNow);
        w.AddVerifiedTotp(DateTime.UtcNow.AddSeconds(1));

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(token));

        Assert.Equal("SESSION_ENDED", Json(refused).GetProperty("code").GetString());
        Assert.True(w.RefreshTokens().Single(t => t.Token == JwtTokenService.HashRefreshToken(token)).IsRevoked);
        Assert.True(w.AuditedRefusal("factor_setup_session_not_widened"));
    }

    /// <summary>
    /// A session that recorded no factors but began after a factor the account still has (an
    /// authenticator app, or for an ordinary account its client certificate) refreshes as before.
    /// </summary>
    [Theory]
    [InlineData("authenticator")]
    [InlineData("certificate")]
    public async Task A_session_that_recorded_no_factors_and_began_after_a_factor_refreshes(string factor)
    {
        using var w = new World();
        if (factor == "authenticator")
            w.AddVerifiedTotp(DateTime.UtcNow.AddMinutes(-20));
        using (var db = w.Db())
        {
            db.MtlsCredentials.Single(c => c.Id == w.CredentialId).IssuedAt = DateTime.UtcNow.AddMinutes(-30);
            db.SaveChanges();
        }
        var token = w.LegacySession(DateTime.UtcNow.AddMinutes(-10));

        var refreshed = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.RefreshAsync(token)).Value);

        Assert.Null(refreshed.MfaSetupRequired);
        Assert.False(w.AuditedRefusal("factor_setup_session_not_widened"));
    }

    /// <summary>
    /// A first authenticator app or security key whose save loses to a concurrent write to the
    /// account (its sessions ended, it was locked) is answered 409 <c>MFA_SETUP_INTERRUPTED</c>,
    /// not a server error: nothing is saved (the app stays unconfirmed, no key is added, no session
    /// ends), and the attempt is audited.
    /// </summary>
    [Theory]
    [InlineData("authenticator")]
    [InlineData("security key")]
    public async Task A_first_enrollment_that_loses_to_an_account_write_saves_nothing_and_says_start_again(string factor)
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        var login = await AssertPasswordOpensFactorSetupAsync(w);
        w.SessionClaims = World.ClaimsOf(login.Token).Claims.ToArray();
        var stamp = w.Stamp(w.UserId);
        w.Conflict.When = db => db.ChangeTracker.Entries<UserEntity>().Any(e => e.State == EntityState.Modified);
        w.Conflict.Armed = true;

        var result = factor == "authenticator" ? await w.SetUpTotpAsync() : await w.RegisterSecurityKeyAsync();

        var refused = Assert.IsType<ConflictObjectResult>(result);
        Assert.Equal("MFA_SETUP_INTERRUPTED", Json(refused).GetProperty("code").GetString());
        Assert.Contains("Start the setup again", Json(refused).GetProperty("error").GetString());
        Assert.Equal(1, w.Conflict.Conflicts);
        using (var db = w.Db())
        {
            Assert.False(db.TotpSecrets.Any(t => t.UserId == w.UserId && t.IsVerified));
            Assert.False(db.Fido2Credentials.Any(c => c.UserId == w.UserId));
        }
        Assert.Equal(stamp, w.Stamp(w.UserId));
        Assert.Contains(w.RefreshTokens(), t => !t.IsRevoked);
        Assert.Contains(w.Audit.Entries, e => e.Action == AuditActionType.UserUpdated
            && JsonSerializer.Serialize(e.Details).Contains("account_changed_during_setup"));
    }

    /// <summary>A first security key registered from a session confined to factor setup ends every session, as an authenticator app does.</summary>
    [Fact]
    public async Task Registering_a_security_key_from_a_factor_setup_session_ends_every_session()
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        var login = await AssertPasswordOpensFactorSetupAsync(w);
        w.SessionClaims = World.ClaimsOf(login.Token).Claims.ToArray();

        var registered = Json(Assert.IsType<OkObjectResult>(await w.RegisterSecurityKeyAsync()));

        Assert.True(registered.GetProperty("signInAgain").GetBoolean());
        Assert.All(w.RefreshTokens(), t => Assert.True(t.IsRevoked));
        Assert.True(w.AuditedSessionsEnded("factor_setup_completed"));
    }

    /// <summary>An authenticator app set up from a session that is not confined to factor setup ends no session.</summary>
    [Fact]
    public async Task Setting_up_an_authenticator_from_an_ordinary_session_ends_no_session()
    {
        using var w = new World();
        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);
        Assert.Null(login.MfaSetupRequired);
        var stamp = w.Stamp(w.UserId);
        w.SessionClaims = World.ClaimsOf(login.Token).Claims.Where(c => c.Type != "mfa_setup_required").ToArray();

        var confirmed = Json(Assert.IsType<OkObjectResult>(await w.SetUpTotpAsync()));

        Assert.Equal(JsonValueKind.Null, confirmed.GetProperty("signInAgain").ValueKind);
        Assert.Equal(stamp, w.Stamp(w.UserId));
        Assert.Contains(w.RefreshTokens(), t => !t.IsRevoked);
    }

    /// <summary>
    /// A session confined to factor setup cannot step up, enroll a client certificate or remove
    /// a client certificate or security key, even with a factor enrolled in it; it can still read
    /// its certificates and set up an authenticator app or security key.
    /// </summary>
    [Fact]
    public async Task A_factor_setup_session_cannot_step_up_or_change_certificates()
    {
        using var w = new World();
        w.SetCaState(w.CaId, disabled: true, deleted: false);
        var claims = World.ClaimsOf((await AssertPasswordOpensFactorSetupAsync(w)).Token);

        foreach (var prefix in new[] { "/api/v1/auth", "/auth" })
        {
            Assert.Equal(403, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/mfa/verify-stepup/totp"));
            Assert.Equal(403, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/mfa/verify-stepup/webauthn"));
            Assert.Equal(403, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/mtls/enroll"));
            Assert.Equal(403, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/mtls/credentials/{w.CredentialId}", "DELETE"));
            Assert.Equal(403, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/webauthn/credentials/{Guid.NewGuid()}", "DELETE"));
            Assert.Equal(200, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/mtls/credentials", "GET"));
            Assert.Equal(200, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/mtls/allowed-cas", "GET"));
            Assert.Equal(200, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/totp/verify-setup"));
            Assert.Equal(200, await World.ThroughEnrollmentGateAsync(claims, $"{prefix}/webauthn/register"));
        }
    }

    [Fact]
    public async Task A_refresh_ends_every_session_rather_than_turning_into_factor_setup()
    {
        using var w = new World();
        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);
        w.SeedSessions();
        // Stopped without the console's disable, as a CA deleted or disabled before 0.5.0 is.
        w.SetCaState(w.CaId, disabled: true, deleted: false);

        var refused = Assert.IsType<UnauthorizedObjectResult>(await w.RefreshAsync(login.RefreshToken));

        Assert.Equal("SESSION_ENDED", Json(refused).GetProperty("code").GetString());
        Assert.All(w.RefreshTokensOf(w.UserId), t => Assert.True(t.IsRevoked));
        Assert.NotEqual("s", w.Stamp(w.UserId));
        Assert.False(w.StampCached);
        Assert.True(w.AuditedSessionsEnded("mtls_factor_unusable"));
        Assert.Contains(w.RefreshTokensOf(w.OtherUserId), t => !t.IsRevoked);
    }

    [Fact]
    public async Task A_refresh_with_another_factor_carries_on()
    {
        using var w = new World();
        var login = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.MtlsVerifyAsync()).Value);
        w.AddVerifiedTotp();
        w.SetCaState(w.CaId, disabled: true, deleted: false);

        var refreshed = Assert.IsType<ModularCA.Auth.Models.LoginResponse>(Assert.IsType<OkObjectResult>(await w.RefreshAsync(login.RefreshToken)).Value);

        Assert.Null(refreshed.MfaSetupRequired);
    }

    /// <summary>
    /// A pending sign-in's issue time is read before its first factor is checked (the account or
    /// credential lookup is the first read), so an end of every session made while the check runs
    /// still refuses the second factor.
    /// </summary>
    [Theory]
    [InlineData("password")]
    [InlineData("certificate")]
    [InlineData("redirect")]
    public async Task The_issue_time_is_read_before_the_first_factor_is_checked(string path)
    {
        using var w = new World();
        w.AddVerifiedTotp();
        w.FirstQuery.Reset();

        var token = path switch
        {
            "password" => Json(Assert.IsType<OkObjectResult>(await w.PasswordLoginAsync())).GetProperty("mfaToken").GetString(),
            "certificate" => Json(Assert.IsType<OkObjectResult>(await w.CertLoginAsync())).GetProperty("mfaToken").GetString(),
            _ => await RedirectTokenAsync(w),
        };
        var firstRead = w.FirstQuery.At!.Value;

        var pending = await PendingMfaToken.PeekAsync(w.Cache, token!);
        Assert.True(pending!.Value.IssuedAt <= firstRead, $"issued {pending.Value.IssuedAt:O}, first read {firstRead:O}");

        static async Task<string?> RedirectTokenAsync(World w)
        {
            var redirect = await w.LoginRedirectAsync();
            var at = w.FirstQuery.At;
            var exchanged = Json(Assert.IsType<OkObjectResult>(await w.ExchangeAsync(CodeOf(redirect))));
            Assert.Equal(at, w.FirstQuery.At);
            return exchanged.GetProperty("mfaToken").GetString();
        }
    }

    /// <summary>
    /// A certificate completion (the direct verify and the redirect) whose save meets the account
    /// written meanwhile answers as an expired pending sign-in, not a 500, and issues no session.
    /// </summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_certificate_completion_racing_an_end_of_the_accounts_sessions_issues_nothing(bool redirect)
    {
        using var w = new World();
        w.Conflict.Armed = true;

        var result = redirect ? await w.VerifyRedirectAsync() : await w.MtlsVerifyAsync();

        Assert.Equal(1, w.Conflict.Conflicts);
        if (redirect)
            Assert.Contains("error=mfa_expired", Location(result));
        else
            Assert.Contains("invalid or expired", JsonSerializer.Serialize(Assert.IsType<UnauthorizedObjectResult>(result).Value));
        Assert.Empty(w.RefreshTokens());
        Assert.True(w.AuditedRefusal("account_changed_during_sign_in"));
    }
}
