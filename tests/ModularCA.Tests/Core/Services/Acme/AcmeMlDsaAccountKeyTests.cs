using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using Org.BouncyCastle.Crypto.Parameters;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// Roadmap Q4.1: ACME account keys with ML-DSA, as RFC 9964 defines them for JOSE. An account key
/// is an <c>AKP</c> JWK (<c>kty</c>, <c>alg</c>, <c>pub</c>); the JWS <c>alg</c> is ML-DSA-44, -65
/// or -87; the signature is pure ML-DSA with the empty context; the RFC 7638 thumbprint hashes
/// <c>alg</c>, <c>kty</c>, <c>pub</c> in that order (§6). Requests are signed by
/// <see cref="AcmeTestClient"/> and go through the real JWS filter, JWS service and account
/// controller over SQLite: new-account, the lookup of an existing key, key rollover both ways,
/// the key authorization thumbprint, external account binding, deactivation and revocation. The
/// refusals and RFC 9964's own examples (Appendix A.1) are checked against the service.
/// </summary>
public sealed class AcmeMlDsaAccountKeyTests : IDisposable
{
    private const string Domain = "ca.example";
    private const string Base = "https://ca.example";
    private const string Acme = Base + "/api/v1/acme";

    public static TheoryData<string> MlDsaAlgorithms => new() { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87" };

    private readonly SqliteConnection _connection = new("DataSource=:memory:");
    private readonly CertificateAuthorityEntity _open;
    private readonly CertificateAuthorityEntity _strict;
    private readonly Recorder _audit = new();
    private readonly Challenges _challenges = new();
    private readonly Orders _orders = new();
    private readonly Revocations _revocations = new();

    /// <summary>
    /// <c>open</c>, the default CA, serves ACME without external account binding; <c>strict</c>
    /// requires it.
    /// </summary>
    public AcmeMlDsaAccountKeyTests()
    {
        _connection.Open();
        using var db = Context();
        db.Database.EnsureCreated();
        _open = new CertificateAuthorityEntity { Name = "Open CA", Label = "open", IsEnabled = true, IsDefault = true };
        _strict = new CertificateAuthorityEntity { Name = "Strict CA", Label = "strict", IsEnabled = true };
        db.CertificateAuthorities.AddRange(_open, _strict);
        db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = _open.Id, Protocol = "ACME", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = _strict.Id, Protocol = "ACME", IsEnabled = true, AcmeRequireEab = true });
        db.SaveChanges();
    }

    public void Dispose() => _connection.Dispose();

    private ModularCADbContext Context() =>
        new(new DbContextOptionsBuilder<ModularCADbContext>().UseSqlite(_connection).Options);

    // ── Harness ──────────────────────────────────────────────────────────────────────────────

    /// <summary>Accepts every nonce and hands out one.</summary>
    private sealed class AnyNonce : IAcmeNonceService
    {
        public Task<string> GenerateAsync() => Task.FromResult("fresh-nonce");
        public Task<bool> ConsumeAsync(string nonce) => Task.FromResult(true);
        public Task CleanupExpiredAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
        public Task<bool> HasExpiredNoncesAsync(CancellationToken cancellationToken = default) => Task.FromResult(false);
    }

    /// <summary>Records the operations of ACME protocol rows and audit rows.</summary>
    private sealed class Recorder : IProtocolAuditService, IAuditService
    {
        public List<string> Operations { get; } = [];

        public Task LogAcmeAsync(string operation, Guid? accountId, Guid? orderId, string? subjectDN, string? certSerial,
            string? identifiers, string? revocationReason, string? sourceIp, bool success = true, string? errorMessage = null,
            string? caLabel = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            Guid? signingProfileId = null, Guid? certProfileId = null)
        {
            Operations.Add(operation);
            return Task.CompletedTask;
        }

        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            Operations.Add(actionType);
            return Task.CompletedTask;
        }

        public Task LogMsaeAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm,
            string? keySize, string? templateName, string? caLabel, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            string? callerPrincipal = null, string? realm = null, string? authMethod = null)
            => throw new NotSupportedException();
        public Task LogEstAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogScepAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogCmpAsync(string messageType, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? revocationReason, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null)
            => throw new NotSupportedException();
        public Task LogNetworkRequestAsync(string sourceIp, string requestPath, string httpMethod, int statusCode,
            long? responseTimeMs, string? protocol, string? caLabel, bool blocked, string? reason, string? userAgent,
            Guid? certificateAuthorityId = null, Guid? spaceId = null)
            => throw new NotSupportedException();
    }

    /// <summary>A challenge owned by <see cref="Owner"/> whose response records the thumbprint it was given.</summary>
    private sealed class Challenges : IAcmeChallengeService
    {
        public Guid? Owner { get; set; }
        public string? Thumbprint { get; private set; }

        public Task<AcmeChallengeDto> RespondAsync(Guid challengeId, string accountThumbprint, string baseUrl)
        {
            Thumbprint = accountThumbprint;
            return Task.FromResult(new AcmeChallengeDto { Id = challengeId, Type = "http-01", Token = "token", Status = "processing" });
        }
        public Task<Guid?> GetAccountIdForChallengeAsync(Guid challengeId) => Task.FromResult(Owner);
        public Task<Guid?> GetAuthorizationIdForChallengeAsync(Guid challengeId) => Task.FromResult<Guid?>(null);
        public Task<AcmeChallengeDto?> GetByIdAsync(Guid challengeId, string baseUrl) => throw new NotSupportedException();
        public Task ValidateHttp01Async(Guid challengeId, string accountThumbprint) => throw new NotSupportedException();
        public Task ValidateDns01Async(Guid challengeId, string accountThumbprint) => throw new NotSupportedException();
        public Task<int> ReconcileStuckChallengesAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> HasStuckChallengesAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>An order service that says every certificate was issued to <see cref="Owner"/>.</summary>
    private sealed class Orders : IAcmeOrderService
    {
        public Guid? Owner { get; set; }

        public Task<Guid?> GetAccountIdForCertificateSerialAsync(string serialNumber, byte[]? presentedDer = null) => Task.FromResult(Owner);
        public Task<AcmeOrderDto> FinalizeAsync(Guid orderId, string csrBase64Url, string baseUrl, CertificateAuthorityEntity addressedCa) => throw new NotSupportedException();
        public Task<Guid?> GetAccountIdForOrderAsync(Guid orderId) => throw new NotSupportedException();
        public Task<string?> GetIssuedCertificateSerialForOrderAsync(Guid orderId) => throw new NotSupportedException();
        public Task<AcmeOrderDto> CreateAsync(Guid accountId, CreateAcmeOrderRequest request, string baseUrl, CertificateAuthorityEntity ca) => throw new NotSupportedException();
        public Task<AcmeOrderDto?> GetByIdAsync(Guid orderId, string baseUrl) => throw new NotSupportedException();
        public Task<List<AcmeOrderDto>> GetByAccountAsync(Guid accountId, string baseUrl) => throw new NotSupportedException();
        public Task<string?> DownloadCertificateAsync(Guid orderId) => throw new NotSupportedException();
        public Task ExpireStaleOrdersAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> HasStaleOrdersAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>Records the serials it is asked to revoke.</summary>
    private sealed class Revocations : ICertificateRevocationService
    {
        public List<string?> Revoked { get; } = [];

        public Task<RevocationResult> RevokeCertificateAsync(Guid? certificateId, string? certificateSerialNumber, RevocationReason reason, DateTime? invalidityDate = null)
        {
            Revoked.Add(certificateSerialNumber);
            return Task.FromResult(new RevocationResult(Guid.Empty, certificateSerialNumber ?? "", "Revoked", reason, DateTime.UtcNow, null));
        }

        [Obsolete("Not used by these tests.")]
        public Task ReissueCertificateAsync(Guid certificateId, DateTime notBefore, DateTime notAfter) => throw new NotSupportedException();
        public Task<RevocationResult> HoldCertificateAsync(Guid? certificateId, string? certificateSerialNumber) => throw new NotSupportedException();
        public Task<RevocationResult> UnholdCertificateAsync(Guid? certificateId, string? certificateSerialNumber) => throw new NotSupportedException();
    }

    /// <summary>A rate limiter that never limits.</summary>
    private sealed class Unlimited : IAcmeAccountRateLimiter
    {
        public Task<bool> TryRecordNewOrderAsync(Guid accountId) => Task.FromResult(true);
        public Task<bool> TryRecordFinalizeAsync(Guid accountId) => Task.FromResult(true);
        public Task<bool> TryRecordFailedValidationAsync(Guid accountId) => Task.FromResult(true);
        public Task<TimeSpan?> FailedValidationRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
        public Task<TimeSpan?> NewOrderRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
        public Task<TimeSpan?> FinalizeRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
    }

    private static SystemConfig Config()
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = Domain;
        config.Https.PublicPort = 443;
        return config;
    }

    /// <summary>
    /// Posts <paramref name="body"/> to <paramref name="path"/> as ASP.NET would: the real
    /// <c>AcmeJwsActionFilter</c> with the real JWS service verifies it, then
    /// <paramref name="action"/> of the named ACME controller runs with <paramref name="args"/>.
    /// Each request has its own database context. Returns the filter's refusal or the action's
    /// result, and the response headers.
    /// </summary>
    private async Task<(IActionResult Result, IHeaderDictionary Headers)> PostAsync(string path, string body, string controller, string action,
        object[]? args = null, bool allowNewAccount = false, bool allowJwk = false, string? routeLabel = null)
    {
        await using var db = Context();
        var config = Config();
        var nonces = new AnyNonce();
        var accounts = new AcmeAccountService(db);
        var jwsService = new AcmeJwsService(accounts, nonces);
        var filterType = ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeJwsActionFilter");
        var filter = (IAsyncActionFilter)Activator.CreateInstance(filterType,
            jwsService, nonces, accounts, new CaResolverService(db), db, config, allowNewAccount, allowJwk)!;

        var services = new SpaceIsolationMatrixTests.Resolver(db);
        services.Add(typeof(SystemConfig), config);
        services.Add(typeof(IProtocolAuditService), _audit);
        services.Add(typeof(IAuditService), _audit);
        services.Add(typeof(IAcmeJwsService), jwsService);
        services.Add(typeof(IAcmeAccountService), accounts);
        services.Add(typeof(IAcmeChallengeService), _challenges);
        services.Add(typeof(IAcmeOrderService), _orders);
        services.Add(typeof(ICertificateRevocationService), _revocations);
        services.Add(typeof(IAcmeAccountRateLimiter), new Unlimited());

        var http = new DefaultHttpContext();
        http.Request.Method = "POST";
        http.Request.Path = path;
        http.Request.ContentType = "application/jose+json";
        http.Request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        if (routeLabel != null)
            http.Request.RouteValues["caLabel"] = routeLabel;
        var context = new ActionContext(http, new RouteData(), new ActionDescriptor());
        var executing = new ActionExecutingContext(context, new List<IFilterMetadata>(), new Dictionary<string, object?>(), controller: new object());
        IActionResult? result = null;
        await filter.OnActionExecutionAsync(executing, async () =>
        {
            var type = ApiAssembly.TypeNamed($"ModularCA.API.Controllers.v1.Acme.{controller}");
            var instance = ActivatorUtilities.CreateInstance(services, type);
            type.GetProperty("ControllerContext")!.SetValue(instance, new ControllerContext { HttpContext = http });
            result = await (Task<IActionResult>)type.GetMethod(action)!.Invoke(instance, args)!;
            return new ActionExecutedContext(context, new List<IFilterMetadata>(), instance) { Result = result };
        });
        return (result ?? executing.Result!, http.Response.Headers);
    }

    private static int? StatusOf(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode ?? 200,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    private static AcmeErrorResponse Problem(IActionResult result) =>
        Assert.IsType<AcmeErrorResponse>(Assert.IsAssignableFrom<ObjectResult>(result).Value);

    /// <summary>Registers <paramref name="client"/>'s key at the default CA; returns the account id and URL.</summary>
    private async Task<(Guid Id, string Url)> RegisterAsync(AcmeTestClient client)
    {
        var (result, headers) = await PostAsync("/api/v1/acme/new-account",
            client.Jws($"{Acme}/new-account", new { termsOfServiceAgreed = true }), "AcmeAccountController", "NewAccount", allowNewAccount: true);
        Assert.Equal(201, StatusOf(result));
        var url = headers["Location"].ToString();
        return (Assert.IsType<AcmeAccountDto>(Assert.IsAssignableFrom<ObjectResult>(result).Value).Id, url);
    }

    private async Task<AcmeAccountEntity> StoredAsync(Guid id)
    {
        await using var db = Context();
        return await db.AcmeAccounts.AsNoTracking().SingleAsync(a => a.Id == id);
    }

    /// <summary>A POST-as-GET of the account, signed with <paramref name="client"/>'s key under the account URL.</summary>
    private Task<(IActionResult Result, IHeaderDictionary Headers)> ReadAccountAsync(AcmeTestClient client, Guid id, string url) =>
        PostAsync($"/api/v1/acme/account/{id}", client.Jws(url, null, kid: url), "AcmeAccountController", "UpdateAccount", [id]);

    /// <summary>Rolls the account at <paramref name="accountUrl"/> over from <paramref name="current"/> to <paramref name="next"/>.</summary>
    private Task<(IActionResult Result, IHeaderDictionary Headers)> KeyChangeAsync(AcmeTestClient current, AcmeTestClient next, string accountUrl)
    {
        var url = $"{Acme}/key-change";
        var inner = next.KeyChangeInner(url, accountUrl, current.Jwk);
        return PostAsync("/api/v1/acme/key-change", current.Jws(url, inner, kid: accountUrl), "AcmeAccountController", "KeyChange");
    }

    // ── What depends on the account key ──────────────────────────────────────────────────────

    /// <summary>
    /// new-account with an ML-DSA key: 201, the JWK stored as sent, the RFC 9964 thumbprint
    /// stored, and the account usable with its kid.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task New_account_registers_an_ml_dsa_key(string alg)
    {
        var client = AcmeTestClient.MlDsa(alg);

        var (id, url) = await RegisterAsync(client);

        Assert.Equal($"{Acme}/account/{id}", url);
        var stored = await StoredAsync(id);
        Assert.Equal(client.Jwk, stored.JwkJson);
        Assert.Equal(client.Thumbprint, stored.JwkThumbprint);
        Assert.Equal(_open.Id, stored.CertificateAuthorityId);
        Assert.Equal(200, StatusOf((await ReadAccountAsync(client, id, url)).Result));
    }

    /// <summary>
    /// The lookup of an existing key (onlyReturnExisting, RFC 8555 §7.3.1) finds the account by
    /// the ML-DSA key's thumbprint; another ML-DSA key finds none.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task Only_return_existing_finds_the_account_of_an_ml_dsa_key(string alg)
    {
        var client = AcmeTestClient.MlDsa(alg);
        var (id, url) = await RegisterAsync(client);

        var (found, headers) = await PostAsync("/api/v1/acme/new-account",
            client.Jws($"{Acme}/new-account", new { onlyReturnExisting = true }), "AcmeAccountController", "NewAccount", allowNewAccount: true);
        var (missing, _) = await PostAsync("/api/v1/acme/new-account",
            AcmeTestClient.MlDsa(alg).Jws($"{Acme}/new-account", new { onlyReturnExisting = true }), "AcmeAccountController", "NewAccount", allowNewAccount: true);

        Assert.Equal(200, StatusOf(found));
        Assert.Equal(id, Assert.IsType<AcmeAccountDto>(Assert.IsAssignableFrom<ObjectResult>(found).Value).Id);
        Assert.Equal(url, headers["Location"].ToString());
        Assert.Equal("urn:ietf:params:acme:error:accountDoesNotExist", Problem(missing).Type);
    }

    /// <summary>
    /// Key rollover from a classical key to ML-DSA (the inner JWS signed by the new ML-DSA key),
    /// then back to a classical key (the inner JWS signed by ES256 under an ML-DSA outer JWS).
    /// After each the new key works and the old one is refused.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task Key_change_moves_a_classical_account_to_ml_dsa_and_back(string alg)
    {
        var classical = AcmeTestClient.Es256();
        var mlDsa = AcmeTestClient.MlDsa(alg);
        var (id, url) = await RegisterAsync(classical);

        var (toMlDsa, _) = await KeyChangeAsync(classical, mlDsa, url);

        Assert.Equal(200, StatusOf(toMlDsa));
        var stored = await StoredAsync(id);
        Assert.Equal(mlDsa.Jwk, stored.JwkJson);
        Assert.Equal(mlDsa.Thumbprint, stored.JwkThumbprint);
        Assert.Equal(200, StatusOf((await ReadAccountAsync(mlDsa, id, url)).Result));
        Assert.Equal("urn:ietf:params:acme:error:badSignatureAlgorithm", Problem((await ReadAccountAsync(classical, id, url)).Result).Type);

        var back = AcmeTestClient.Es256();
        var (toClassical, _) = await KeyChangeAsync(mlDsa, back, url);

        Assert.Equal(200, StatusOf(toClassical));
        Assert.Equal(back.Thumbprint, (await StoredAsync(id)).JwkThumbprint);
        Assert.Equal(200, StatusOf((await ReadAccountAsync(back, id, url)).Result));
        Assert.Equal("urn:ietf:params:acme:error:badSignatureAlgorithm", Problem((await ReadAccountAsync(mlDsa, id, url)).Result).Type);
        Assert.Equal(2, _audit.Operations.Count(o => o == "AccountKeyChanged"));
    }

    /// <summary>Rollover from one ML-DSA key to another of another parameter set, and from ML-DSA-87 to a new ML-DSA-87 key.</summary>
    [Theory]
    [InlineData("ML-DSA-44", "ML-DSA-87")]
    [InlineData("ML-DSA-87", "ML-DSA-87")]
    public async Task Key_change_moves_between_ml_dsa_keys(string fromAlg, string toAlg)
    {
        var from = AcmeTestClient.MlDsa(fromAlg);
        var to = AcmeTestClient.MlDsa(toAlg);
        var (id, url) = await RegisterAsync(from);

        var (result, _) = await KeyChangeAsync(from, to, url);

        Assert.Equal(200, StatusOf(result));
        Assert.Equal(to.Thumbprint, (await StoredAsync(id)).JwkThumbprint);
        Assert.Equal(200, StatusOf((await ReadAccountAsync(to, id, url)).Result));
        // The old key is refused: under another parameter set its alg does not match the stored
        // key's; under the same one its signature does not verify.
        Assert.Equal(fromAlg == toAlg ? "urn:ietf:params:acme:error:malformed" : "urn:ietf:params:acme:error:badSignatureAlgorithm",
            Problem((await ReadAccountAsync(from, id, url)).Result).Type);
    }

    /// <summary>
    /// A rollover whose inner JWS is not signed by the new ML-DSA key is refused and leaves the
    /// account key as it was.
    /// </summary>
    [Fact]
    public async Task Key_change_refuses_an_inner_jws_not_signed_by_the_new_ml_dsa_key()
    {
        var current = AcmeTestClient.Es256();
        var next = AcmeTestClient.MlDsa("ML-DSA-65");
        var impostor = AcmeTestClient.MlDsa("ML-DSA-65");
        var (id, url) = await RegisterAsync(current);
        var keyChangeUrl = $"{Acme}/key-change";

        // The inner header carries next's key, the signature is impostor's.
        var forged = JsonDocument.Parse(next.KeyChangeInner(keyChangeUrl, url, current.Jwk)).RootElement;
        var protectedB64 = forged.GetProperty("protected").GetString()!;
        var payloadB64 = forged.GetProperty("payload").GetString()!;
        var inner = JsonSerializer.Serialize(new
        {
            @protected = protectedB64,
            payload = payloadB64,
            signature = AcmeTestClient.B64(impostor.Sign(Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}"))),
        });
        var (result, _) = await PostAsync("/api/v1/acme/key-change", current.Jws(keyChangeUrl, inner, kid: url), "AcmeAccountController", "KeyChange");

        Assert.Equal(403, StatusOf(result));
        Assert.Equal(current.Thumbprint, (await StoredAsync(id)).JwkThumbprint);
    }

    /// <summary>
    /// The key authorization of a challenge (RFC 8555 §8.1) is <c>token.thumbprint</c>; the
    /// thumbprint handed to the challenge service for an ML-DSA account is the RFC 9964 one.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task A_challenge_is_answered_with_the_ml_dsa_keys_thumbprint(string alg)
    {
        var client = AcmeTestClient.MlDsa(alg);
        var (id, url) = await RegisterAsync(client);
        _challenges.Owner = id;
        var challenge = Guid.NewGuid();

        var (result, _) = await PostAsync($"/api/v1/acme/challenge/{challenge}",
            client.Jws($"{Acme}/challenge/{challenge}", new { }, kid: url), "AcmeChallengeController", "RespondToChallenge", [challenge]);

        Assert.Equal(200, StatusOf(result));
        Assert.Equal(client.Thumbprint, _challenges.Thumbprint);
        var canonical = $$"""{"alg":"{{alg}}","kty":"AKP","pub":"{{AcmeTestClient.B64(client.MlDsaPublicKey!)}}"}""";
        Assert.Equal(AcmeTestClient.B64(SHA256.HashData(Encoding.UTF8.GetBytes(canonical))), _challenges.Thumbprint);
    }

    /// <summary>
    /// External account binding (RFC 8555 §7.3.4) of an ML-DSA key: the HS256 JWS carries the
    /// ML-DSA JWK as its payload. A binding of that key registers it and spends the EAB key; a
    /// binding of another ML-DSA key is refused.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task External_account_binding_binds_an_ml_dsa_key(string alg)
    {
        var client = AcmeTestClient.MlDsa(alg);
        var other = AcmeTestClient.MlDsa(alg);
        var hmac = RandomNumberGenerator.GetBytes(32);
        await using (var db = Context())
        {
            db.AcmeEabKeys.Add(new AcmeEabKeyEntity { KeyId = "eab-1", HmacKey = AcmeTestClient.B64(hmac) });
            await db.SaveChangesAsync();
        }
        var url = $"{Base}/acme/strict/new-account";
        object Binding(string jwk)
        {
            var protectedB64 = AcmeTestClient.B64(JsonSerializer.Serialize(new { alg = "HS256", kid = "eab-1", url }));
            var payloadB64 = AcmeTestClient.B64(jwk);
            var signature = AcmeTestClient.B64(HMACSHA256.HashData(hmac, Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}")));
            return new { termsOfServiceAgreed = true, externalAccountBinding = new { @protected = protectedB64, payload = payloadB64, signature } };
        }

        var (wrong, _) = await PostAsync("/acme/strict/new-account", client.Jws(url, Binding(other.Jwk)),
            "AcmeAccountController", "NewAccount", allowNewAccount: true, routeLabel: "strict");
        var (bound, _) = await PostAsync("/acme/strict/new-account", client.Jws(url, Binding(client.Jwk)),
            "AcmeAccountController", "NewAccount", allowNewAccount: true, routeLabel: "strict");

        Assert.Equal(400, StatusOf(wrong));
        Assert.Equal(201, StatusOf(bound));
        await using var read = Context();
        var account = await read.AcmeAccounts.SingleAsync();
        Assert.Equal(client.Thumbprint, account.JwkThumbprint);
        Assert.Equal(_strict.Id, account.CertificateAuthorityId);
        var key = await read.AcmeEabKeys.SingleAsync();
        Assert.True(key.IsUsed);
        Assert.Equal(account.Id, key.UsedByAccountId);
    }

    /// <summary>
    /// Deactivation (RFC 8555 §7.3.6) signed by the ML-DSA key; afterwards every request the key
    /// signs is refused with <c>unauthorized</c>.
    /// </summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task An_ml_dsa_account_deactivates_itself(string alg)
    {
        var client = AcmeTestClient.MlDsa(alg);
        var (id, url) = await RegisterAsync(client);

        var (result, _) = await PostAsync($"/api/v1/acme/account/{id}",
            client.Jws(url, new { status = "deactivated" }, kid: url), "AcmeAccountController", "UpdateAccount", [id]);

        Assert.Equal(200, StatusOf(result));
        Assert.Equal("deactivated", Assert.IsType<AcmeAccountDto>(Assert.IsAssignableFrom<ObjectResult>(result).Value).Status);
        var (after, _) = await ReadAccountAsync(client, id, url);
        Assert.Equal(403, StatusOf(after));
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", Problem(after).Type);
    }

    /// <summary>
    /// revokeCert (RFC 8555 §7.6) signed by an ML-DSA account key, with the inline JWK (which the
    /// filter resolves to the account by its thumbprint) and with the kid.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44", true)]
    [InlineData("ML-DSA-65", false)]
    [InlineData("ML-DSA-87", true)]
    public async Task An_ml_dsa_account_revokes_its_certificate(string alg, bool inlineJwk)
    {
        var client = AcmeTestClient.MlDsa(alg);
        var (id, url) = await RegisterAsync(client);
        _orders.Owner = id;
        using var certKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var cert = new CertificateRequest("CN=device.example", certKey, HashAlgorithmName.SHA256)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(1));
        var payload = new { certificate = AcmeTestClient.B64(cert.RawData), reason = 4 };

        var (result, _) = await PostAsync("/api/v1/acme/revoke-cert",
            client.Jws($"{Acme}/revoke-cert", payload, kid: inlineJwk ? null : url), "AcmeOrderController", "RevokeCert", allowJwk: true);

        Assert.Equal(200, StatusOf(result));
        Assert.Single(_revocations.Revoked);
    }

    // ── Refusals ─────────────────────────────────────────────────────────────────────────────

    /// <summary>The JWS service over an empty account store and a nonce store that accepts any.</summary>
    private static AcmeJwsService Service() => new(null!, new AnyNonce());

    /// <summary>Runs the service over a jwk-signed request and returns the refusal's message.</summary>
    private static async Task<string> RefusalAsync(string body)
        => (await Assert.ThrowsAsync<InvalidOperationException>(() => Service().ParseAndVerifyAsync(body, $"{Acme}/new-account"))).Message;

    /// <summary>A jwk-signed ML-DSA request is accepted by the service, with the RFC 9964 thumbprint.</summary>
    [Theory]
    [MemberData(nameof(MlDsaAlgorithms))]
    public async Task The_service_verifies_an_ml_dsa_jws(string alg)
    {
        var client = AcmeTestClient.MlDsa(alg);

        var parsed = await Service().ParseAndVerifyAsync(client.Jws($"{Acme}/new-account", new { }), $"{Acme}/new-account");

        Assert.Equal(client.Thumbprint, parsed.JwkThumbprint);
    }

    /// <summary>
    /// A public key one byte short or long, or the key of another parameter set under this
    /// <c>alg</c>, is <c>badPublicKey</c>: RFC 9964 §5 fixes the length per parameter set.
    /// </summary>
    [Theory]
    [InlineData("ML-DSA-44", -1)]
    [InlineData("ML-DSA-44", 1)]
    [InlineData("ML-DSA-65", -1)]
    [InlineData("ML-DSA-87", 1)]
    public async Task A_public_key_of_the_wrong_length_is_badPublicKey(string alg, int delta)
    {
        var client = AcmeTestClient.MlDsa(alg);
        var pub = client.MlDsaPublicKey!;
        var wrong = delta < 0 ? pub[..^1] : [.. pub, 0];

        var message = await RefusalAsync(client.Jws($"{Acme}/new-account", new { }, jwk: AcmeTestClient.AkpJwk(alg, wrong)));

        Assert.StartsWith("badPublicKey:", message);
        Assert.Contains($"{pub.Length} bytes, got {wrong.Length}", message);
    }

    /// <summary>An ML-DSA-65 key presented as ML-DSA-44 everywhere (header and JWK) is the wrong length, <c>badPublicKey</c>.</summary>
    [Fact]
    public async Task A_key_of_another_parameter_set_is_badPublicKey()
    {
        var key65 = AcmeTestClient.MlDsa("ML-DSA-65");

        var message = await RefusalAsync(key65.Jws($"{Acme}/new-account", new { }, jwk: AcmeTestClient.AkpJwk("ML-DSA-44", key65.MlDsaPublicKey!), alg: "ML-DSA-44"));

        Assert.StartsWith("badPublicKey:", message);
    }

    /// <summary>
    /// The JWK's <c>alg</c> must be present (RFC 9964 §3) and name the header's algorithm; an AKP
    /// key under a classical <c>alg</c>, and a classical key under an ML-DSA <c>alg</c>, are
    /// refused as an RSA key under ES256 is.
    /// </summary>
    [Theory]
    [InlineData("jwk-alg-other", "badSignatureAlgorithm:")]
    [InlineData("jwk-alg-missing", "badPublicKey:")]
    [InlineData("jwk-alg-number", "badPublicKey:")]
    [InlineData("akp-under-es256", "badSignatureAlgorithm:")]
    [InlineData("ec-under-ml-dsa", "badSignatureAlgorithm:")]
    [InlineData("kty-missing", "badSignatureAlgorithm:")]
    public async Task An_alg_and_key_that_do_not_match_are_refused(string shape, string prefix)
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-44");
        var pub = AcmeTestClient.B64(client.MlDsaPublicKey!);
        var url = $"{Acme}/new-account";
        var body = shape switch
        {
            "jwk-alg-other" => client.Jws(url, new { }, jwk: $$"""{"kty":"AKP","alg":"ML-DSA-65","pub":"{{pub}}"}"""),
            "jwk-alg-missing" => client.Jws(url, new { }, jwk: $$"""{"kty":"AKP","pub":"{{pub}}"}"""),
            "jwk-alg-number" => client.Jws(url, new { }, jwk: $$"""{"kty":"AKP","alg":44,"pub":"{{pub}}"}"""),
            "akp-under-es256" => client.Jws(url, new { }, alg: "ES256"),
            "ec-under-ml-dsa" => AcmeTestClient.Es256().Jws(url, new { }, alg: "ML-DSA-44"),
            _ => client.Jws(url, new { }, jwk: $$"""{"alg":"ML-DSA-44","pub":"{{pub}}"}"""),
        };

        Assert.StartsWith(prefix, await RefusalAsync(body));
    }

    /// <summary>A JWK that carries the private seed (<c>priv</c>) is refused: RFC 9964 §3 forbids it in a public key.</summary>
    [Fact]
    public async Task A_jwk_with_a_private_key_is_badPublicKey()
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-44");
        var jwk = $$"""{"kty":"AKP","alg":"ML-DSA-44","pub":"{{AcmeTestClient.B64(client.MlDsaPublicKey!)}}","priv":"{{AcmeTestClient.B64(new byte[32])}}"}""";

        Assert.StartsWith("badPublicKey:", await RefusalAsync(client.Jws($"{Acme}/new-account", new { }, jwk: jwk)));
    }

    /// <summary>
    /// A signature by another key, a signature with a non-empty context (RFC 9964 §5 requires the
    /// empty one), a signature of the wrong length, and a signature over other bytes all fail.
    /// </summary>
    [Theory]
    [InlineData("other-key")]
    [InlineData("context")]
    [InlineData("truncated")]
    [InlineData("other-bytes")]
    public async Task A_signature_that_is_not_the_keys_over_the_input_fails(string shape)
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-65");
        var other = AcmeTestClient.MlDsa("ML-DSA-65");
        Func<byte[], byte[]> sign = shape switch
        {
            "other-key" => input => other.Sign(input),
            "context" => input => client.Sign(input, Encoding.ASCII.GetBytes("acme")),
            "truncated" => input => client.Sign(input)[..^1],
            _ => input => client.Sign([.. input, 0x2e]),
        };

        var message = await RefusalAsync(client.Jws($"{Acme}/new-account", new { }, sign: sign));

        Assert.Equal("ML-DSA signature verification failed.", message);
    }

    /// <summary>A kid-signed request is verified against the stored ML-DSA key: another key's signature fails.</summary>
    [Fact]
    public async Task A_kid_request_signed_by_another_ml_dsa_key_fails()
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-87");
        var (id, url) = await RegisterAsync(client);

        var (result, _) = await ReadAccountAsync(AcmeTestClient.MlDsa("ML-DSA-87"), id, url);

        Assert.Equal(400, StatusOf(result));
        Assert.Equal("urn:ietf:params:acme:error:malformed", Problem(result).Type);
    }

    /// <summary>
    /// An algorithm outside the list is <c>badSignatureAlgorithm</c>, and the problem lists the
    /// accepted algorithms in its <c>algorithms</c> member (RFC 8555 §6.2), ML-DSA included. The
    /// list is only on that problem.
    /// </summary>
    [Fact]
    public async Task BadSignatureAlgorithm_lists_the_accepted_algorithms()
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-44");

        var (refused, _) = await PostAsync("/api/v1/acme/new-account", client.Jws($"{Acme}/new-account", new { }, alg: "HashML-DSA-44"),
            "AcmeAccountController", "NewAccount", allowNewAccount: true);
        var (badKey, _) = await PostAsync("/api/v1/acme/new-account",
            client.Jws($"{Acme}/new-account", new { }, jwk: AcmeTestClient.AkpJwk("ML-DSA-44", new byte[10])),
            "AcmeAccountController", "NewAccount", allowNewAccount: true);

        var problem = Problem(refused);
        Assert.Equal("urn:ietf:params:acme:error:badSignatureAlgorithm", problem.Type);
        Assert.Equal(["RS256", "PS256", "ES256", "ES384", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], problem.Algorithms);
        Assert.Contains("\"algorithms\":[\"RS256\",\"PS256\",\"ES256\",\"ES384\",\"ML-DSA-44\",\"ML-DSA-65\",\"ML-DSA-87\"]",
            JsonSerializer.Serialize(problem));
        Assert.Equal("urn:ietf:params:acme:error:badPublicKey", Problem(badKey).Type);
        Assert.Null(Problem(badKey).Algorithms);
        Assert.DoesNotContain("algorithms", JsonSerializer.Serialize(Problem(badKey)));
    }

    // ── RFC 9964 Appendix A.1 ────────────────────────────────────────────────────────────────

    /// <summary>One JOSE example of RFC 9964 Appendix A.1.</summary>
    /// <param name="Alg">The JWK's <c>alg</c>.</param>
    /// <param name="Kid">The JWK's <c>kid</c>, its thumbprint.</param>
    /// <param name="Jwk">The JWK as printed, private seed included.</param>
    /// <param name="Pub">The JWK's <c>pub</c>, base64url.</param>
    /// <param name="Seed">The seed, from the example's hex <c>priv</c>.</param>
    /// <param name="Jws">The compact JWS signed with the key.</param>
    public sealed record Rfc9964Example(string Alg, string Kid, string Jwk, string Pub, byte[] Seed, string Jws);

    /// <summary>
    /// The three examples of RFC 9964 Appendix A.1, from <c>Vectors/rfc9964-appendix-a1.json</c>
    /// (the examples as the RFC prints them, its folded lines joined).
    /// </summary>
    private static readonly Lazy<IReadOnlyList<Rfc9964Example>> Rfc9964 = new(() =>
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Core", "Services", "Acme", "Vectors", "rfc9964-appendix-a1.json");
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        return document.RootElement.EnumerateArray().Select(example =>
        {
            var jwk = example.GetProperty("jwk");
            return new Rfc9964Example(
                jwk.GetProperty("alg").GetString()!,
                jwk.GetProperty("kid").GetString()!,
                jwk.GetRawText(),
                jwk.GetProperty("pub").GetString()!,
                Convert.FromHexString(example.GetProperty("priv").GetString()!),
                example.GetProperty("jws").GetString()!);
        }).ToList();
    });

    public static TheoryData<int> Rfc9964Examples => new() { 0, 1, 2 };

    /// <summary>The appendix has one example per parameter set, in order.</summary>
    [Fact]
    public void Rfc9964_appendix_a1_has_the_three_examples()
    {
        Assert.Equal(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"], Rfc9964.Value.Select(e => e.Alg));
    }

    /// <summary>
    /// Each example's <c>kid</c> is its RFC 7638 thumbprint (RFC 9964 §6): the service computes
    /// it from the JWK as printed (members besides <c>alg</c>, <c>kty</c> and <c>pub</c> are
    /// ignored) and from the public JWK alone.
    /// </summary>
    [Theory]
    [MemberData(nameof(Rfc9964Examples))]
    public void The_thumbprint_of_each_rfc9964_example_is_its_kid(int index)
    {
        var example = Rfc9964.Value[index];

        Assert.Equal(example.Kid, Service().ComputeThumbprint(example.Jwk));
        Assert.Equal(example.Kid, Service().ComputeThumbprint(AcmeTestClient.AkpJwk(example.Alg, AcmeTestClient.FromB64(example.Pub))));
        Assert.Equal(example.Kid, AcmeTestClient.ThumbprintOf(example.Jwk));
    }

    /// <summary>
    /// The example's public key is the one the all-zero seed derives (FIPS 204 KeyGen), of the
    /// length RFC 9964 Table 1 gives: the test client's keys are the RFC's keys.
    /// </summary>
    [Theory]
    [MemberData(nameof(Rfc9964Examples))]
    public void The_seed_of_each_rfc9964_example_derives_its_public_key(int index)
    {
        var example = Rfc9964.Value[index];

        var client = AcmeTestClient.MlDsa(example.Alg, example.Seed);

        Assert.Equal(new byte[32], example.Seed);
        Assert.Equal(AcmeTestClient.FromB64(example.Pub), client.MlDsaPublicKey);
        Assert.Equal(example.Kid, client.Thumbprint);
        Assert.Equal(index switch { 0 => 1312, 1 => 1952, _ => 2592 }, client.MlDsaPublicKey!.Length);
    }

    /// <summary>
    /// The service verifies each example's JWS with the example's public key, and refuses it with
    /// the payload changed, or with the JWK as printed, which carries the private seed.
    /// </summary>
    [Theory]
    [MemberData(nameof(Rfc9964Examples))]
    public void The_jws_of_each_rfc9964_example_verifies(int index)
    {
        var example = Rfc9964.Value[index];
        var parts = example.Jws.Split('.');
        var publicJwk = AcmeTestClient.AkpJwk(example.Alg, AcmeTestClient.FromB64(example.Pub));
        var header = JsonDocument.Parse(AcmeTestClient.FromB64(parts[0])).RootElement;
        Assert.Equal(example.Alg, header.GetProperty("alg").GetString());

        Service().VerifySignature(parts[0], parts[1], parts[2], publicJwk);

        Assert.Throws<InvalidOperationException>(() => Service().VerifySignature(parts[0], AcmeTestClient.B64("tampered"), parts[2], publicJwk));
        Assert.StartsWith("badPublicKey:",
            Assert.Throws<InvalidOperationException>(() => Service().VerifySignature(parts[0], parts[1], parts[2], example.Jwk)).Message);
    }

    /// <summary>The test client's own ML-DSA signature verifies under the BouncyCastle verifier with the empty context.</summary>
    [Fact]
    public void The_test_clients_signature_is_pure_ml_dsa_with_the_empty_context()
    {
        var client = AcmeTestClient.MlDsa("ML-DSA-44");
        var message = Encoding.ASCII.GetBytes("abc");
        var verifier = new Org.BouncyCastle.Crypto.Signers.MLDsaSigner(MLDsaParameters.ml_dsa_44, deterministic: false);
        verifier.Init(false, MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, client.MlDsaPublicKey!));
        verifier.BlockUpdate(message, 0, message.Length);

        Assert.True(verifier.VerifySignature(client.Sign(message)));
    }
}
