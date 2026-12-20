using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using ModularCA.Core.Services.Acme;
using ModularCA.Database;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Tests.Api;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.Core.Services.Acme;

/// <summary>
/// What the ACME endpoints do with the CA <c>AcmeJwsActionFilter</c> hands them: new-account and
/// new-order refuse a CA that does not serve ACME, as the directory does; new-account binds an
/// account the upgrade left unbound, under the CA's EAB policy; and the account's audit rows carry
/// the bound CA's label, id and space.
/// </summary>
public class AcmeEndpointScopeTests
{
    private const string Domain = "ca.example";

    /// <summary>Records ACME protocol rows and audit rows with their CA scope.</summary>
    private sealed class Recorder : IProtocolAuditService, IAuditService
    {
        public List<(string Operation, string? CaLabel, Guid? CaId, Guid? SpaceId)> Rows { get; } = [];

        public Task LogAcmeAsync(string operation, Guid? accountId, Guid? orderId, string? subjectDN, string? certSerial,
            string? identifiers, string? revocationReason, string? sourceIp, bool success = true, string? errorMessage = null,
            string? caLabel = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            Guid? signingProfileId = null, Guid? certProfileId = null)
        {
            Rows.Add((operation, caLabel, certificateAuthorityId, spaceId));
            return Task.CompletedTask;
        }

        public Task LogAsync(string actionType, Guid? actorUserId, string? actorUsername, string? targetEntityType = null,
            string? targetEntityId = null, object? details = null, string? sourceIp = null, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null)
        {
            var label = details?.GetType().GetProperty("CaLabel")?.GetValue(details) as string;
            Rows.Add((actionType, label, certificateAuthorityId, spaceId));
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

    /// <summary>A rate limiter that never limits, so a refusal is the endpoint's own.</summary>
    private sealed class Unlimited : IAcmeAccountRateLimiter
    {
        public Task<bool> TryRecordNewOrderAsync(Guid accountId) => Task.FromResult(true);
        public Task<bool> TryRecordFinalizeAsync(Guid accountId) => Task.FromResult(true);
        public Task<bool> TryRecordFailedValidationAsync(Guid accountId) => Task.FromResult(true);
        public Task<TimeSpan?> FailedValidationRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
        public Task<TimeSpan?> NewOrderRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
        public Task<TimeSpan?> FinalizeRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
    }

    /// <summary>A rate limiter whose failed-validation budget is spent for the next 30 minutes.</summary>
    private sealed class FailedValidationsSpent : IAcmeAccountRateLimiter
    {
        public Task<bool> TryRecordNewOrderAsync(Guid accountId) => Task.FromResult(true);
        public Task<bool> TryRecordFinalizeAsync(Guid accountId) => Task.FromResult(true);
        public Task<bool> TryRecordFailedValidationAsync(Guid accountId) => Task.FromResult(false);
        public Task<TimeSpan?> FailedValidationRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(TimeSpan.FromMinutes(30));
        public Task<TimeSpan?> NewOrderRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
        public Task<TimeSpan?> FinalizeRetryAfterAsync(Guid accountId) => Task.FromResult<TimeSpan?>(null);
    }

    /// <summary>An order service whose finalize succeeds without issuing, for the finalize audit rows.</summary>
    private sealed class FinalizingOrders(Guid accountId) : IAcmeOrderService
    {
        public Task<AcmeOrderDto> FinalizeAsync(Guid orderId, string csrBase64Url, string baseUrl, CertificateAuthorityEntity addressedCa)
            => Task.FromResult(new AcmeOrderDto { Id = orderId, Status = "valid" });
        public Task<Guid?> GetAccountIdForOrderAsync(Guid orderId) => Task.FromResult<Guid?>(accountId);
        public Task<string?> GetIssuedCertificateSerialForOrderAsync(Guid orderId) => Task.FromResult<string?>("01");
        public Task<AcmeOrderDto> CreateAsync(Guid accountId, CreateAcmeOrderRequest request, string baseUrl, CertificateAuthorityEntity ca) => throw new NotSupportedException();
        public Task<AcmeOrderDto?> GetByIdAsync(Guid orderId, string baseUrl) => throw new NotSupportedException();
        public Task<List<AcmeOrderDto>> GetByAccountAsync(Guid accountId, string baseUrl) => throw new NotSupportedException();
        public Task<string?> DownloadCertificateAsync(Guid orderId) => throw new NotSupportedException();
        public Task<Guid?> GetAccountIdForCertificateSerialAsync(string serialNumber, byte[]? presentedDer = null) => throw new NotSupportedException();
        public Task ExpireStaleOrdersAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> HasStaleOrdersAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    /// <summary>An order service whose finalize throws <paramref name="refusal"/>.</summary>
    private sealed class RefusingOrders(Guid accountId, Exception refusal) : IAcmeOrderService
    {
        public Task<AcmeOrderDto> FinalizeAsync(Guid orderId, string csrBase64Url, string baseUrl, CertificateAuthorityEntity addressedCa)
            => Task.FromException<AcmeOrderDto>(refusal);
        public Task<Guid?> GetAccountIdForOrderAsync(Guid orderId) => Task.FromResult<Guid?>(accountId);
        public Task<string?> GetIssuedCertificateSerialForOrderAsync(Guid orderId) => throw new NotSupportedException();
        public Task<AcmeOrderDto> CreateAsync(Guid accountId, CreateAcmeOrderRequest request, string baseUrl, CertificateAuthorityEntity ca) => throw new NotSupportedException();
        public Task<AcmeOrderDto?> GetByIdAsync(Guid orderId, string baseUrl) => throw new NotSupportedException();
        public Task<List<AcmeOrderDto>> GetByAccountAsync(Guid accountId, string baseUrl) => throw new NotSupportedException();
        public Task<string?> DownloadCertificateAsync(Guid orderId) => throw new NotSupportedException();
        public Task<Guid?> GetAccountIdForCertificateSerialAsync(string serialNumber, byte[]? presentedDer = null) => throw new NotSupportedException();
        public Task ExpireStaleOrdersAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
        public Task<bool> HasStaleOrdersAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class World
    {
        public required ModularCADbContext Db { get; init; }
        public required CertificateAuthorityEntity Open { get; init; }
        public required CertificateAuthorityEntity Strict { get; init; }
        public Recorder Audit { get; } = new();
        /// <summary>The request the last <see cref="InvokeAsync"/> ran, for its response headers.</summary>
        public HttpContext? LastHttp { get; set; }
    }

    /// <summary>
    /// <c>open</c>, the default, serves ACME without EAB; <c>strict</c> requires EAB; <c>off</c>
    /// has ACME switched off, <c>bare</c> has no ACME row, <c>ops-ssh</c> is an SSH CA and
    /// <c>system-signing-ca</c> is reserved, each with an enabled ACME row where it has one.
    /// </summary>
    private static World Seed()
    {
        var db = InMemoryDbContextFactory.Create();
        CertificateAuthorityEntity Ca(string label, bool isDefault = false, bool ssh = false) => new()
        {
            Id = Guid.NewGuid(), Name = label, Label = label, IsDefault = isDefault, IsSshCa = ssh, IsEnabled = true, SpaceId = Guid.NewGuid(),
        };
        var open = Ca("open", isDefault: true);
        var strict = Ca("strict");
        var off = Ca("off");
        var bare = Ca("bare");
        var ssh = Ca("ops-ssh", ssh: true);
        var system = Ca("system-signing-ca");
        db.CertificateAuthorities.AddRange(open, strict, off, bare, ssh, system);
        db.CaProtocolConfigs.AddRange(
            new CaProtocolConfigEntity { CaId = open.Id, Protocol = "ACME", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = strict.Id, Protocol = "ACME", IsEnabled = true, AcmeRequireEab = true },
            new CaProtocolConfigEntity { CaId = off.Id, Protocol = "ACME", IsEnabled = false },
            new CaProtocolConfigEntity { CaId = ssh.Id, Protocol = "ACME", IsEnabled = true },
            new CaProtocolConfigEntity { CaId = system.Id, Protocol = "ACME", IsEnabled = true });
        db.SaveChanges();
        return new World { Db = db, Open = open, Strict = strict };
    }

    private static string B64(byte[] bytes) => Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>A fresh P-256 account key as a JWK and its RFC 7638 thumbprint.</summary>
    private static (string Jwk, string Thumbprint) NewKey()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = key.ExportParameters(false);
        var jwk = $$"""{"crv":"P-256","kty":"EC","x":"{{B64(p.Q.X!)}}","y":"{{B64(p.Q.Y!)}}"}""";
        return (jwk, new AcmeJwsService(null!, null!).ComputeThumbprint(jwk));
    }

    /// <summary>An unused EAB key in the store and a valid binding of <paramref name="jwk"/> made with it.</summary>
    private static JsonElement Eab(ModularCADbContext db, string jwk, string keyId)
    {
        var hmac = RandomNumberGenerator.GetBytes(32);
        db.AcmeEabKeys.Add(new AcmeEabKeyEntity { KeyId = keyId, HmacKey = B64(hmac) });
        db.SaveChanges();
        var protectedB64 = B64(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(new { alg = "HS256", kid = keyId, url = $"https://{Domain}/acme/strict/new-account" })));
        var payloadB64 = B64(Encoding.UTF8.GetBytes(jwk));
        var signature = B64(HMACSHA256.HashData(hmac, Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}")));
        return JsonSerializer.SerializeToElement(new { @protected = protectedB64, payload = payloadB64, signature });
    }

    /// <summary>
    /// Runs <paramref name="action"/> on the named ACME controller as the filter would hand it
    /// the request: <paramref name="jws"/> parsed and <paramref name="ca"/> addressed.
    /// </summary>
    private static async Task<IActionResult> InvokeAsync(World w, string controller, string action, AcmeJwsPayload jws,
        CertificateAuthorityEntity ca, Action<SpaceIsolationMatrixTests.Resolver>? configure = null, params object[] args)
    {
        var services = new SpaceIsolationMatrixTests.Resolver(w.Db);
        var config = new SystemConfig();
        config.Https.PublicDomain = Domain;
        services.Add(typeof(SystemConfig), config);
        services.Add(typeof(IProtocolAuditService), w.Audit);
        services.Add(typeof(IAuditService), w.Audit);
        services.Add(typeof(IAcmeJwsService), new AcmeJwsService(null!, null!));
        services.Add(typeof(IAcmeAccountService), new AcmeAccountService(w.Db));
        services.Add(typeof(IAcmeAccountRateLimiter), new Unlimited());
        configure?.Invoke(services);

        var type = ApiAssembly.TypeNamed($"ModularCA.API.Controllers.v1.Acme.{controller}");
        var instance = ActivatorUtilities.CreateInstance(services, type);
        var http = new DefaultHttpContext { RequestServices = services };
        w.LastHttp = http;
        http.Items["AcmeJws"] = jws;
        http.Items[(string)ApiAssembly.TypeNamed("ModularCA.API.Filters.AcmeJwsActionFilter").GetField("AddressedCaItem")!.GetValue(null)!] = ca;
        type.GetProperty("ControllerContext")!.SetValue(instance, new ControllerContext { HttpContext = http });
        return await (Task<IActionResult>)type.GetMethod(action)!.Invoke(instance, args)!;
    }

    private static int? StatusOf(IActionResult result) => result switch
    {
        ObjectResult o => o.StatusCode,
        StatusCodeResult s => s.StatusCode,
        _ => null,
    };

    private static async Task<AcmeAccountEntity> UnboundAccountAsync(World w, string jwk, string thumbprint)
    {
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumbprint, CaLabel = "gone" };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();
        return account;
    }

    private static AcmeJwsPayload NewAccountJws(Guid? accountId, string jwk, string thumbprint, object payload) => new()
    {
        AccountId = accountId,
        Jwk = JsonDocument.Parse(jwk).RootElement.Clone(),
        JwkThumbprint = thumbprint,
        Payload = JsonSerializer.Serialize(payload),
    };

    /// <summary>
    /// The finding: an account the upgrade could not bind (its label named no CA) could never be
    /// used again, its key being taken. New-account with that key now binds it to the CA addressed,
    /// here the default on the label-less routes, which needs no EAB.
    /// </summary>
    [Fact]
    public async Task New_account_with_an_unbound_key_binds_it_to_the_addressed_ca()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = await UnboundAccountAsync(w, jwk, thumb);

        var result = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(account.Id, jwk, thumb, new { termsOfServiceAgreed = true }), w.Open);

        Assert.Equal(200, StatusOf(result));
        var stored = await w.Db.AcmeAccounts.AsNoTracking().SingleAsync();
        Assert.Equal(w.Open.Id, stored.CertificateAuthorityId);
        Assert.Equal("open", stored.CaLabel);
        var row = Assert.Single(w.Audit.Rows, r => r.Operation == "AccountBound");
        Assert.Equal((w.Open.Label, w.Open.Id, w.Open.SpaceId), (row.CaLabel, row.CaId, row.SpaceId));
    }

    /// <summary>
    /// At a CA that requires EAB the binding needs a valid EAB, as a new account would: without
    /// one the account stays unbound; with one it is bound and the EAB key is spent on it.
    /// </summary>
    [Fact]
    public async Task Binding_an_unbound_key_at_an_eab_ca_needs_a_valid_eab()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = await UnboundAccountAsync(w, jwk, thumb);

        var refused = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(account.Id, jwk, thumb, new { termsOfServiceAgreed = true }), w.Strict);
        Assert.Equal(400, StatusOf(refused));
        Assert.Equal("urn:ietf:params:acme:error:externalAccountRequired",
            Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(refused).Value).Type);
        Assert.Null((await w.Db.AcmeAccounts.AsNoTracking().SingleAsync()).CertificateAuthorityId);

        var eab = Eab(w.Db, jwk, "eab-1");
        var bound = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(account.Id, jwk, thumb, new { termsOfServiceAgreed = true, externalAccountBinding = eab }), w.Strict);

        Assert.Equal(200, StatusOf(bound));
        Assert.Equal(w.Strict.Id, (await w.Db.AcmeAccounts.AsNoTracking().SingleAsync()).CertificateAuthorityId);
        var key = await w.Db.AcmeEabKeys.AsNoTracking().SingleAsync();
        Assert.True(key.IsUsed);
        Assert.Equal(account.Id, key.UsedByAccountId);
    }

    /// <summary>A bound account's new-account lookup leaves its binding alone.</summary>
    [Fact]
    public async Task New_account_with_a_bound_key_does_not_rebind_it()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Open.Id };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var result = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(account.Id, jwk, thumb, new { termsOfServiceAgreed = true }), w.Open);

        Assert.Equal(200, StatusOf(result));
        Assert.DoesNotContain(w.Audit.Rows, r => r.Operation == "AccountBound");
    }

    /// <summary>
    /// The finding: new-account and new-order checked nothing about the CA, so posting to the
    /// endpoints of a CA whose directory is refused (ACME off, no ACME row, SSH, <c>system-</c>)
    /// registered accounts and placed orders there. Both refuse it now, as the directory does.
    /// </summary>
    [Theory]
    [InlineData("off")]
    [InlineData("bare")]
    [InlineData("ops-ssh")]
    [InlineData("system-signing-ca")]
    public async Task New_account_and_new_order_refuse_a_ca_that_does_not_serve_acme(string label)
    {
        var w = Seed();
        var ca = await w.Db.CertificateAuthorities.AsNoTracking().SingleAsync(c => c.Label == label);
        var (jwk, thumb) = NewKey();

        var account = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(null, jwk, thumb, new { termsOfServiceAgreed = true }), ca);
        Assert.Equal(403, StatusOf(account));
        Assert.Empty(await w.Db.AcmeAccounts.ToListAsync());

        var bound = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = ca.Id };
        w.Db.AcmeAccounts.Add(bound);
        await w.Db.SaveChangesAsync();
        var order = await InvokeAsync(w, "AcmeOrderController", "NewOrder", new AcmeJwsPayload
        {
            AccountId = bound.Id,
            Payload = JsonSerializer.Serialize(new { identifiers = new[] { new { type = "dns", value = "device.example.com" } } }),
        }, ca);
        Assert.Equal(403, StatusOf(order));
        Assert.Empty(await w.Db.AcmeOrders.ToListAsync());
    }

    /// <summary>A CA that serves ACME still takes new accounts and orders.</summary>
    [Fact]
    public async Task New_account_and_new_order_proceed_at_a_ca_that_serves_acme()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();

        var created = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(null, jwk, thumb, new { termsOfServiceAgreed = true }), w.Open);
        Assert.Equal(201, StatusOf(created));
        var account = await w.Db.AcmeAccounts.AsNoTracking().SingleAsync();
        Assert.Equal(w.Open.Id, account.CertificateAuthorityId);

        var order = await InvokeAsync(w, "AcmeOrderController", "NewOrder", new AcmeJwsPayload
        {
            AccountId = account.Id,
            Payload = JsonSerializer.Serialize(new { identifiers = new[] { new { type = "dns", value = "device.example.com" } } }),
        }, w.Open);
        Assert.Equal(201, StatusOf(order));
        Assert.Equal("open", (await w.Db.AcmeOrders.AsNoTracking().SingleAsync()).CaLabel);
    }

    /// <summary>Places an order for one DNS identifier with an account bound to <c>open</c>.</summary>
    private static async Task<IActionResult> NewOrderForAsync(World w, string dnsName)
    {
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Open.Id };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();
        return await InvokeAsync(w, "AcmeOrderController", "NewOrder", new AcmeJwsPayload
        {
            AccountId = account.Id,
            Payload = JsonSerializer.Serialize(new { identifiers = new[] { new { type = "dns", value = "ok.example.com" }, new { type = "dns", value = dnsName } } }),
        }, w.Open);
    }

    /// <summary>
    /// A DNS identifier longer than 253 characters, or with a label longer than 63 or empty, is
    /// refused with 400 rejectedIdentifier and no order is created; such orders were accepted.
    /// </summary>
    [Theory]
    [InlineData(254, 50)]
    [InlineData(300, 63)]
    [InlineData(80, 64)]
    [InlineData(0, 0)]
    public async Task New_order_refuses_a_dns_identifier_no_dns_name_can_be(int length, int labelLength)
    {
        var w = Seed();
        var name = length == 0 ? "a..example.com" : DnsName(length, labelLength);

        var result = await NewOrderForAsync(w, name);

        Assert.Equal(400, StatusOf(result));
        var error = Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value);
        Assert.Equal("urn:ietf:params:acme:error:rejectedIdentifier", error.Type);
        Assert.True(error.Detail!.Length < 200, "the detail quotes only the start of the name");
        Assert.Empty(await w.Db.AcmeOrders.ToListAsync());
    }

    /// <summary>A name of exactly 253 characters with 63-character labels is accepted, with or without the root's trailing dot, and as a wildcard.</summary>
    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("wildcard")]
    public async Task New_order_accepts_a_dns_identifier_at_the_limits(string form)
    {
        var w = Seed();
        var name = form == "wildcard" ? "*." + DnsName(251, 63) : DnsName(253, 63) + form;

        var result = await NewOrderForAsync(w, name);

        Assert.Equal(201, StatusOf(result));
        Assert.Single(await w.Db.AcmeOrders.ToListAsync());
    }

    /// <summary>A dotted name of exactly <paramref name="length"/> characters whose labels are at most <paramref name="labelLength"/> long.</summary>
    private static string DnsName(int length, int labelLength)
    {
        var labels = new List<string>();
        var remaining = length;
        while (remaining > 0)
        {
            var take = Math.Min(labelLength, remaining);
            // The last label may not be followed by a dot; any other label needs room for one.
            if (take < remaining && take == remaining - 1)
                take--;
            labels.Add(new string('a', take));
            remaining -= take + (take < remaining ? 1 : 0);
        }
        var name = string.Join('.', labels);
        Assert.Equal(length, name.Length);
        Assert.True(labels.Max(l => l.Length) <= labelLength && labels.Max(l => l.Length) >= Math.Min(labelLength, length));
        return name;
    }

    /// <summary>
    /// The finding: <c>AcmeAccountDeactivated</c> carried the route label (null on the label-less
    /// routes) and no CA id or space. It carries the bound CA's now.
    /// </summary>
    [Fact]
    public async Task A_deactivation_is_audited_under_the_accounts_ca()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Strict.Id };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var result = await InvokeAsync(w, "AcmeAccountController", "UpdateAccount",
            new AcmeJwsPayload { AccountId = account.Id, Payload = """{"status":"deactivated"}""" }, w.Strict, null, account.Id);

        Assert.IsType<OkObjectResult>(result);
        var row = Assert.Single(w.Audit.Rows, r => r.Operation == "AcmeAccountDeactivated");
        Assert.Equal(("strict", w.Strict.Id, w.Strict.SpaceId), (row.CaLabel, row.CaId, row.SpaceId));

        // The ACME tab gets its own row, under the same CA, so the tab that shows the account
        // being registered also shows it ending.
        var tab = Assert.Single(w.Audit.Rows, r => r.Operation == "AccountDeactivated");
        Assert.Equal(("strict", w.Strict.Id, w.Strict.SpaceId), (tab.CaLabel, tab.CaId, tab.SpaceId));
    }

    /// <summary>
    /// A client's deactivation cancels what the account had pending (RFC 8555 section 7.3.6):
    /// its pending and ready orders, their pending authorizations and challenges become invalid.
    /// A valid order and its valid authorization are left as they are, and the account reads as
    /// deactivated, not revoked, which is the status of a deactivation by an administrator.
    /// </summary>
    [Fact]
    public async Task A_client_deactivation_cancels_the_accounts_pending_orders()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Strict.Id };
        w.Db.AcmeAccounts.Add(account);
        var work = AcmeDeactivationWork.Seed(w.Db, account.Id);
        await w.Db.SaveChangesAsync();

        var result = await InvokeAsync(w, "AcmeAccountController", "UpdateAccount",
            new AcmeJwsPayload { AccountId = account.Id, Payload = """{"status":"deactivated"}""" }, w.Strict, null, account.Id);

        Assert.Equal("deactivated", Assert.IsType<AcmeAccountDto>(Assert.IsType<OkObjectResult>(result).Value).Status);
        work.AssertCancelled(w.Db);
    }

    /// <summary>
    /// A client deactivation that loses to another, here an administrator's that already changed
    /// the account, is answered as a request signed by a deactivated account is, and writes no
    /// audit row: only the deactivation that took effect is recorded.
    /// </summary>
    [Fact]
    public async Task A_client_deactivation_that_loses_a_race_is_refused_and_not_audited()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Strict.Id, Status = "Revoked" };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var result = await InvokeAsync(w, "AcmeAccountController", "UpdateAccount",
            new AcmeJwsPayload { AccountId = account.Id, Payload = """{"status":"deactivated"}""" }, w.Strict, null, account.Id);

        Assert.Equal(403, StatusOf(result));
        Assert.Equal("urn:ietf:params:acme:error:unauthorized", Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value).Type);
        Assert.Empty(w.Audit.Rows);
        Assert.Equal("Revoked", (await w.Db.AcmeAccounts.AsNoTracking().SingleAsync()).Status);
    }

    /// <summary>
    /// RFC 8555 section 7.3.1: new-account with a key that already has an account returns that
    /// account. At a CA that requires external account binding an account already bound there is
    /// returned without a fresh key, with or without <c>onlyReturnExisting</c>; a key offered
    /// with it is not spent. A key that has no account still needs a binding, and a deactivated
    /// account is still refused.
    /// </summary>
    [Fact]
    public async Task An_existing_bound_account_is_returned_without_a_fresh_binding()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Strict.Id, CaLabel = "strict" };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var plain = await InvokeAsync(w, "AcmeAccountController", "NewAccount", NewAccountJws(null, jwk, thumb, new { termsOfServiceAgreed = true }), w.Strict);
        Assert.Equal(200, StatusOf(plain));
        Assert.Equal(account.Id, Assert.IsType<AcmeAccountDto>(Assert.IsType<ObjectResult>(plain).Value).Id);

        var lookup = await InvokeAsync(w, "AcmeAccountController", "NewAccount", NewAccountJws(null, jwk, thumb, new { onlyReturnExisting = true }), w.Strict);
        Assert.Equal(200, StatusOf(lookup));

        var offered = Eab(w.Db, jwk, "eab-offered");
        var withKey = await InvokeAsync(w, "AcmeAccountController", "NewAccount",
            NewAccountJws(null, jwk, thumb, new { termsOfServiceAgreed = true, externalAccountBinding = offered }), w.Strict);
        Assert.Equal(200, StatusOf(withKey));
        Assert.False((await w.Db.AcmeEabKeys.AsNoTracking().SingleAsync()).IsUsed);
        Assert.Single(await w.Db.AcmeAccounts.AsNoTracking().ToListAsync());

        var (newJwk, newThumb) = NewKey();
        var fresh = await InvokeAsync(w, "AcmeAccountController", "NewAccount", NewAccountJws(null, newJwk, newThumb, new { termsOfServiceAgreed = true }), w.Strict);
        Assert.Equal(400, StatusOf(fresh));
        Assert.Equal("urn:ietf:params:acme:error:externalAccountRequired", Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(fresh).Value).Type);
        Assert.Single(await w.Db.AcmeAccounts.AsNoTracking().ToListAsync());

        (await w.Db.AcmeAccounts.SingleAsync()).Status = "Deactivated";
        await w.Db.SaveChangesAsync();
        var refused = await InvokeAsync(w, "AcmeAccountController", "NewAccount", NewAccountJws(null, jwk, thumb, new { onlyReturnExisting = true }), w.Strict);
        Assert.Equal(403, StatusOf(refused));
    }

    /// <summary>
    /// The directory announces the CA's own requirement of an external account binding: a CA that
    /// requires one says so while the instance-wide setting is off, and a CA that does not says
    /// nothing; with the instance-wide setting on, every CA says so.
    /// </summary>
    [Fact]
    public async Task The_directory_announces_the_cas_own_external_account_requirement()
    {
        var w = Seed();

        AcmeDirectoryMeta? MetaOf(IActionResult result)
            => Assert.IsType<AcmeDirectoryResponse>(Assert.IsType<OkObjectResult>(result).Value).Meta;

        Assert.True(MetaOf(await InvokeAsync(w, "AcmeDirectoryController", "GetDirectory", new AcmeJwsPayload(), w.Strict, null, "strict"))?.ExternalAccountRequired);
        Assert.Null(MetaOf(await InvokeAsync(w, "AcmeDirectoryController", "GetDirectory", new AcmeJwsPayload(), w.Open, null, "open")));

        var everywhere = MetaOf(await InvokeAsync(w, "AcmeDirectoryController", "GetDirectory", new AcmeJwsPayload(), w.Open,
            services => ((SystemConfig)services.GetService(typeof(SystemConfig))!).Acme.ExternalAccountRequired = true, "open"));
        Assert.True(everywhere?.ExternalAccountRequired);
    }

    /// <summary>
    /// Replacing an account's key replaces its only credential, and left no record anywhere. A
    /// rollover is in the main audit log and on the ACME tab, under the account's CA; a refused
    /// one is a <c>KeyChangeRefused</c> row and changes nothing.
    /// </summary>
    [Fact]
    public async Task A_key_change_is_audited_and_a_refused_one_too()
    {
        var w = Seed();
        var (oldJwk, oldThumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = oldJwk, JwkThumbprint = oldThumb, CertificateAuthorityId = w.Strict.Id };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var refused = await InvokeAsync(w, "AcmeAccountController", "KeyChange",
            new AcmeJwsPayload { AccountId = account.Id, Payload = "{ not json" }, w.Strict);
        Assert.Equal(400, StatusOf(refused));
        var refusal = Assert.Single(w.Audit.Rows);
        Assert.Equal(("KeyChangeRefused", "strict", (Guid?)w.Strict.Id), (refusal.Operation, refusal.CaLabel, refusal.CaId));

        // A real rollover: the inner JWS is signed by the new key and names the old one.
        using var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = newKey.ExportParameters(false);
        var newJwk = $$"""{"crv":"P-256","kty":"EC","x":"{{B64(p.Q.X!)}}","y":"{{B64(p.Q.Y!)}}"}""";
        var config = new SystemConfig();
        config.Https.PublicDomain = Domain;
        var basePublic = config.Https.GetPublicHttpsBaseUrl();
        var protectedB64 = B64(Encoding.UTF8.GetBytes($$"""{"alg":"ES256","jwk":{{newJwk}},"url":"{{basePublic}}"}"""));
        // The shape RFC 8555 §7.3.5 defines: "account" and "oldKey", with the new key in the inner
        // header only. A "newKey" member was required, so no standard client could roll its key.
        string Inner(string payloadJson)
        {
            var body = B64(Encoding.UTF8.GetBytes(payloadJson));
            var sig = B64(newKey.SignData(Encoding.ASCII.GetBytes($"{protectedB64}.{body}"), HashAlgorithmName.SHA256));
            return $$"""{"protected":"{{protectedB64}}","payload":"{{body}}","signature":"{{sig}}"}""";
        }
        var accountUrl = $"{basePublic}/api/v1/acme/account/{account.Id}";

        // A newKey member that is not the header's key is still refused.
        var (otherJwk, _) = NewKey();
        var mismatched = await InvokeAsync(w, "AcmeAccountController", "KeyChange",
            new AcmeJwsPayload { AccountId = account.Id, Payload = Inner($$"""{"account":"{{accountUrl}}","oldKey":{{oldJwk}},"newKey":{{otherJwk}}}""") }, w.Strict);
        Assert.Equal(400, StatusOf(mismatched));

        var inner = Inner($$"""{"account":"{{accountUrl}}","oldKey":{{oldJwk}}}""");

        var changed = await InvokeAsync(w, "AcmeAccountController", "KeyChange",
            new AcmeJwsPayload { AccountId = account.Id, Payload = inner }, w.Strict);

        Assert.Equal(200, StatusOf(changed));
        w.Db.ChangeTracker.Clear();
        Assert.NotEqual(oldThumb, (await w.Db.AcmeAccounts.SingleAsync(a => a.Id == account.Id)).JwkThumbprint);
        var log = Assert.Single(w.Audit.Rows, r => r.Operation == "AcmeAccountKeyChanged");
        Assert.Equal(("strict", w.Strict.Id, w.Strict.SpaceId), (log.CaLabel, log.CaId, log.SpaceId));
        var tab = Assert.Single(w.Audit.Rows, r => r.Operation == "AccountKeyChanged");
        Assert.Equal(("strict", w.Strict.Id, w.Strict.SpaceId), (tab.CaLabel, tab.CaId, tab.SpaceId));
        Assert.Equal(2, w.Audit.Rows.Count(r => r.Operation == "KeyChangeRefused"));
    }

    /// <summary>A change of contact left no trace. It is an <c>AccountUpdated</c> row on the ACME tab.</summary>
    [Fact]
    public async Task A_contact_update_is_on_the_acme_tab()
    {
        var w = Seed();
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = w.Strict.Id };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var result = await InvokeAsync(w, "AcmeAccountController", "UpdateAccount",
            new AcmeJwsPayload { AccountId = account.Id, Payload = """{"contact":["mailto:new@example.test"]}""" }, w.Strict, null, account.Id);

        Assert.IsType<OkObjectResult>(result);
        var row = Assert.Single(w.Audit.Rows);
        Assert.Equal(("AccountUpdated", "strict", (Guid?)w.Strict.Id, w.Strict.SpaceId), (row.Operation, row.CaLabel, row.CaId, row.SpaceId));

        // Reading the account (POST-as-GET) is not an update.
        await InvokeAsync(w, "AcmeAccountController", "UpdateAccount",
            new AcmeJwsPayload { AccountId = account.Id, Payload = "" }, w.Strict, null, account.Id);
        Assert.Single(w.Audit.Rows);
    }

    /// <summary>A challenge service that owns every challenge and refuses every response.</summary>
    public class RefusingChallenges : DispatchProxy
    {
        /// <summary>The account every challenge belongs to.</summary>
        public Guid AccountId { get; set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args) => targetMethod!.Name switch
        {
            nameof(IAcmeChallengeService.GetAccountIdForChallengeAsync) => Task.FromResult<Guid?>(AccountId),
            nameof(IAcmeChallengeService.RespondAsync) => throw new InvalidOperationException("Challenge is not pending."),
            _ => throw new NotSupportedException(targetMethod.Name),
        };
    }

    /// <summary>
    /// A challenge response the service refuses is answered with a fixed sentence, and the real
    /// reason reached only the log file. It is an unsuccessful <c>ChallengeRefused</c> row.
    /// </summary>
    [Fact]
    public async Task A_refused_challenge_response_is_on_the_acme_tab()
    {
        var w = Seed();
        var accountId = Guid.NewGuid();
        var controller = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeChallengeController");

        var result = await InvokeAsync(w, "AcmeChallengeController", "RespondToChallenge",
            new AcmeJwsPayload { AccountId = accountId, JwkThumbprint = "thumb" }, w.Strict,
            services =>
            {
                var challenges = DispatchProxy.Create<IAcmeChallengeService, RefusingChallenges>();
                ((RefusingChallenges)(object)challenges).AccountId = accountId;
                services.Add(typeof(IAcmeChallengeService), challenges);
                services.Add(typeof(IAcmeAuthorizationService), InstanceCeremonyEndpointTests.Fake<IAcmeAuthorizationService>.Create());
                services.Add(typeof(Microsoft.Extensions.Logging.ILogger<>).MakeGenericType(controller),
                    Activator.CreateInstance(typeof(Microsoft.Extensions.Logging.Abstractions.NullLogger<>).MakeGenericType(controller))!);
            },
            Guid.NewGuid());

        Assert.Equal(400, StatusOf(result));
        var row = Assert.Single(w.Audit.Rows);
        Assert.Equal(("ChallengeRefused", "strict", (Guid?)w.Strict.Id, w.Strict.SpaceId), (row.Operation, row.CaLabel, row.CaId, row.SpaceId));
    }

    /// <summary>
    /// The finding: <c>AcmeOrderFinalized</c> took its label from the route, null on the
    /// label-less routes, and carried no CA id or space; <c>OrderFinalized</c> took the route label
    /// too. Both carry the bound CA's now.
    /// </summary>
    [Fact]
    public async Task A_finalize_is_audited_under_the_accounts_ca()
    {
        var w = Seed();
        var accountId = Guid.NewGuid();

        var result = await InvokeAsync(w, "AcmeOrderController", "FinalizeOrder",
            new AcmeJwsPayload { AccountId = accountId, Payload = """{"csr":"AAAA"}""" }, w.Strict,
            s => s.Add(typeof(IAcmeOrderService), new FinalizingOrders(accountId)), Guid.NewGuid());

        Assert.IsType<OkObjectResult>(result);
        foreach (var operation in new[] { "OrderFinalized", "AcmeOrderFinalized" })
        {
            var row = Assert.Single(w.Audit.Rows, r => r.Operation == operation);
            Assert.Equal(("strict", w.Strict.Id, w.Strict.SpaceId), (row.CaLabel, row.CaId, row.SpaceId));
        }
    }

    /// <summary>
    /// RFC 8555 section 7.4: a key the key policy refuses is answered 400 badPublicKey, and another
    /// certificate-policy refusal of the CSR 400 badCSR. Both were 403 orderNotReady; a refusal of
    /// the order's state still is.
    /// </summary>
    [Theory]
    [InlineData("[KeyAlgorithmPolicy] The subject key (RSA 1024) is not permitted by the system key policy.", 400, "urn:ietf:params:acme:error:badPublicKey")]
    [InlineData("[MinRsaKeySize] RSA key size 2048 bits is below the minimum required 3072 bits.", 400, "urn:ietf:params:acme:error:badPublicKey")]
    [InlineData("[ForbiddenAlgorithm] Signature algorithm \"SHA1withRSA\" is forbidden by system policy.", 400, "urn:ietf:params:acme:error:badCSR")]
    [InlineData(null, 403, "urn:ietf:params:acme:error:orderNotReady")]
    public async Task A_finalize_refusal_is_answered_with_the_rfc_8555_error_for_it(string? violation, int status, string type)
    {
        var w = Seed();
        var accountId = Guid.NewGuid();
        Exception refusal = violation == null
            ? new InvalidOperationException("Order is not ready for finalization. Current status: Pending")
            : new ModularCA.Shared.Errors.CertificatePolicyViolationException([violation]);

        var result = await InvokeAsync(w, "AcmeOrderController", "FinalizeOrder",
            new AcmeJwsPayload { AccountId = accountId, Payload = """{"csr":"AAAA"}""" }, w.Open,
            s => s.Add(typeof(IAcmeOrderService), new RefusingOrders(accountId, refusal)), Guid.NewGuid());

        Assert.Equal(status, StatusOf(result));
        var problem = Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value);
        Assert.Equal(type, problem.Type);
        Assert.DoesNotContain("RSA 1024", problem.Detail);
    }

    /// <summary>
    /// The finding: challenge validation rows carried the order's label only. They carry the
    /// label, id and space of the CA the order's account is bound to.
    /// </summary>
    [Fact]
    public async Task A_challenge_outcome_is_audited_under_the_accounts_ca()
    {
        var w = Seed();
        var account = new AcmeAccountEntity { JwkJson = "{}", JwkThumbprint = "t", CertificateAuthorityId = w.Strict.Id };
        var order = new AcmeOrderEntity { AccountId = account.Id, CaLabel = null };
        var authz = new AcmeAuthorizationEntity { OrderId = order.Id, Order = order, IdentifierType = "dns", IdentifierValue = "device.example.com" };
        var challenge = new AcmeChallengeEntity { AuthorizationId = authz.Id, Authorization = authz, Type = "dns-01", Token = "x", Status = "Valid" };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();

        var service = new AcmeChallengeService(w.Db, null!, null!, null!, w.Audit, new SystemConfig());
        await (Task)typeof(AcmeChallengeService).GetMethod("LogChallengeOutcomeAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
            .Invoke(service, [challenge, "ChallengeDns01"])!;

        var row = Assert.Single(w.Audit.Rows);
        Assert.Equal(("strict", w.Strict.Id, w.Strict.SpaceId), (row.CaLabel, row.CaId, row.SpaceId));
    }

    private static AcmeJwsPayload OrderJws(Guid accountId, IEnumerable<string> names) => new()
    {
        AccountId = accountId,
        Payload = JsonSerializer.Serialize(new { identifiers = names.Select(n => new { type = "dns", value = n }).ToArray() }),
    };

    private static async Task<AcmeAccountEntity> AccountAtAsync(World w, CertificateAuthorityEntity ca)
    {
        var (jwk, thumb) = NewKey();
        var account = new AcmeAccountEntity { JwkJson = jwk, JwkThumbprint = thumb, CertificateAuthorityId = ca.Id };
        w.Db.AcmeAccounts.Add(account);
        await w.Db.SaveChangesAsync();
        return account;
    }

    /// <summary>
    /// The finding: an order took any number of identifiers, each one an authorization with its
    /// challenges and, at validation, outbound fetches. More than 100 distinct ones are refused
    /// with malformed, a fault of the request as a whole, and nothing is written.
    /// </summary>
    [Fact]
    public async Task New_order_of_more_than_the_identifier_cap_is_refused_malformed()
    {
        var w = Seed();
        var account = await AccountAtAsync(w, w.Open);

        var result = await InvokeAsync(w, "AcmeOrderController", "NewOrder",
            OrderJws(account.Id, Enumerable.Range(0, AcmeOrderService.MaxIdentifiersPerOrder + 1).Select(i => $"host-{i}.example.com")), w.Open);

        Assert.Equal(400, StatusOf(result));
        var problem = Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value);
        Assert.Equal("urn:ietf:params:acme:error:malformed", problem.Type);
        Assert.Contains("at most 100", problem.Detail);
        Assert.Empty(await w.Db.AcmeOrders.ToListAsync());
        Assert.Empty(await w.Db.AcmeAuthorizations.ToListAsync());
    }

    /// <summary>The cap counts distinct names: 100 of them with repeats in another case or with the root dot is an order of 100.</summary>
    [Fact]
    public async Task New_order_at_the_identifier_cap_with_repeats_is_accepted()
    {
        var w = Seed();
        var account = await AccountAtAsync(w, w.Open);
        var names = Enumerable.Range(0, AcmeOrderService.MaxIdentifiersPerOrder).Select(i => $"host-{i}.example.com").ToList();
        names.AddRange(["HOST-0.example.com", "host-1.example.com.", "host-2.example.com"]);

        var result = await InvokeAsync(w, "AcmeOrderController", "NewOrder", OrderJws(account.Id, names), w.Open);

        Assert.Equal(201, StatusOf(result));
        Assert.Equal(AcmeOrderService.MaxIdentifiersPerOrder, await w.Db.AcmeAuthorizations.CountAsync());
    }

    /// <summary>The service refuses an oversized order too, for a caller that is not the controller.</summary>
    [Fact]
    public async Task The_order_service_refuses_an_order_over_the_identifier_cap()
    {
        var w = Seed();
        var service = new AcmeOrderService(w.Db, w.Audit, null!, null!);
        var request = new CreateAcmeOrderRequest
        {
            Identifiers = Enumerable.Range(0, AcmeOrderService.MaxIdentifiersPerOrder + 1)
                .Select(i => new AcmeIdentifier { Type = "dns", Value = $"host-{i}.example.com" }).ToList(),
        };

        await Assert.ThrowsAsync<InvalidOperationException>(() => service.CreateAsync(Guid.NewGuid(), request, "https://ca.example", w.Open));
        Assert.Empty(await w.Db.AcmeOrders.ToListAsync());
    }

    /// <summary>
    /// The finding: failed validations were counted and the count read by nothing, so an account
    /// could have the server fetch from any address as often as it liked. A challenge response
    /// from an account past its failed-validation budget is answered 429 rateLimited with
    /// Retry-After, nothing is fetched, and the challenge stays pending.
    /// </summary>
    [Fact]
    public async Task A_challenge_response_past_the_failed_validation_budget_is_rate_limited()
    {
        var w = Seed();
        var account = await AccountAtAsync(w, w.Open);
        var order = new AcmeOrderEntity { AccountId = account.Id, CaLabel = "open", ExpiresAt = DateTime.UtcNow.AddHours(1) };
        var authz = new AcmeAuthorizationEntity
        {
            OrderId = order.Id, IdentifierType = "dns", IdentifierValue = "device.example.com",
            Status = "Pending", ExpiresAt = DateTime.UtcNow.AddHours(1),
        };
        var challenge = new AcmeChallengeEntity { AuthorizationId = authz.Id, Type = "http-01", Token = "tok", Status = "Pending" };
        w.Db.AcmeOrders.Add(order);
        w.Db.AcmeAuthorizations.Add(authz);
        w.Db.AcmeChallenges.Add(challenge);
        await w.Db.SaveChangesAsync();

        var limiter = new FailedValidationsSpent();
        var challenges = new AcmeChallengeService(w.Db, null!, null!, limiter, w.Audit, new SystemConfig());
        var result = await InvokeAsync(w, "AcmeChallengeController", "RespondToChallenge",
            new AcmeJwsPayload { AccountId = account.Id, JwkThumbprint = account.JwkThumbprint, Payload = "{}" }, w.Open,
            services => services.Add(typeof(IAcmeChallengeService), challenges), challenge.Id);

        Assert.Equal(429, StatusOf(result));
        Assert.Equal("urn:ietf:params:acme:error:rateLimited",
            Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value).Type);
        Assert.Equal("1800", w.LastHttp!.Response.Headers.RetryAfter.ToString());
        w.Db.ChangeTracker.Clear();
        var stored = await w.Db.AcmeChallenges.SingleAsync();
        Assert.Equal("Pending", stored.Status);
        Assert.Equal(0, stored.AttemptCount);
    }

    /// <summary>
    /// An inner key-change JWS signed by <paramref name="newKey"/> whose header carries
    /// <paramref name="newJwk"/>, rolling <paramref name="account"/> off <paramref name="oldJwk"/>.
    /// </summary>
    private static string KeyChangeInner(ECDsa newKey, string newJwk, string oldJwk, Guid account)
    {
        var config = new SystemConfig();
        config.Https.PublicDomain = Domain;
        var basePublic = config.Https.GetPublicHttpsBaseUrl();
        var protectedB64 = B64(Encoding.UTF8.GetBytes($$"""{"alg":"ES256","jwk":{{newJwk}},"url":"{{basePublic}}"}"""));
        var body = B64(Encoding.UTF8.GetBytes($$"""{"account":"{{basePublic}}/api/v1/acme/account/{{account}}","oldKey":{{oldJwk}}}"""));
        var sig = B64(newKey.SignData(Encoding.ASCII.GetBytes($"{protectedB64}.{body}"), HashAlgorithmName.SHA256));
        return $$"""{"protected":"{{protectedB64}}","payload":"{{body}}","signature":"{{sig}}"}""";
    }

    /// <summary>
    /// The finding: rolling an account onto a key another account holds threw out of the service
    /// unmapped. RFC 8555 §7.3.5 answers it 409 with the holder's URL in Location, here under the
    /// holder's own CA; the account keeps its key and the refusal is audited.
    /// </summary>
    [Fact]
    public async Task A_key_change_to_a_key_another_account_holds_is_409_with_that_accounts_url()
    {
        var w = Seed();
        var account = await AccountAtAsync(w, w.Strict);
        using var takenKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = takenKey.ExportParameters(false);
        var takenJwk = $$"""{"crv":"P-256","kty":"EC","x":"{{B64(p.Q.X!)}}","y":"{{B64(p.Q.Y!)}}"}""";
        var holder = new AcmeAccountEntity
        {
            JwkJson = takenJwk, JwkThumbprint = new AcmeJwsService(null!, null!).ComputeThumbprint(takenJwk), CertificateAuthorityId = w.Open.Id,
        };
        w.Db.AcmeAccounts.Add(holder);
        await w.Db.SaveChangesAsync();

        var result = await InvokeAsync(w, "AcmeAccountController", "KeyChange",
            new AcmeJwsPayload { AccountId = account.Id, Payload = KeyChangeInner(takenKey, takenJwk, account.JwkJson, account.Id) }, w.Strict);

        Assert.Equal(409, StatusOf(result));
        Assert.Equal("urn:ietf:params:acme:error:malformed",
            Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value).Type);
        var config = new SystemConfig();
        config.Https.PublicDomain = Domain;
        Assert.Equal($"{config.Https.GetPublicHttpsBaseUrl()}/acme/open/account/{holder.Id}", w.LastHttp!.Response.Headers.Location.ToString());
        w.Db.ChangeTracker.Clear();
        Assert.Equal(account.JwkThumbprint, (await w.Db.AcmeAccounts.SingleAsync(a => a.Id == account.Id)).JwkThumbprint);
        Assert.Single(w.Audit.Rows, r => r.Operation == "KeyChangeRefused");
    }

    /// <summary>
    /// A new key whose coordinate is not canonical base64url (a set trailing bit, decoding to the
    /// same point) would be a second thumbprint for one key; the rollover is refused badPublicKey.
    /// </summary>
    [Fact]
    public async Task A_key_change_to_a_non_canonical_key_is_refused_bad_public_key()
    {
        var w = Seed();
        var account = await AccountAtAsync(w, w.Strict);
        using var newKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var p = newKey.ExportParameters(false);
        var jwk = $$"""{"crv":"P-256","kty":"EC","x":"{{AcmeJwsCanonicalFormTests.WithTrailingBitSet(B64(p.Q.X!))}}","y":"{{B64(p.Q.Y!)}}"}""";

        var result = await InvokeAsync(w, "AcmeAccountController", "KeyChange",
            new AcmeJwsPayload { AccountId = account.Id, Payload = KeyChangeInner(newKey, jwk, account.JwkJson, account.Id) }, w.Strict);

        Assert.Equal(400, StatusOf(result));
        Assert.Equal("urn:ietf:params:acme:error:badPublicKey",
            Assert.IsType<AcmeErrorResponse>(Assert.IsType<ObjectResult>(result).Value).Type);
        w.Db.ChangeTracker.Clear();
        Assert.Equal(account.JwkThumbprint, (await w.Db.AcmeAccounts.SingleAsync(a => a.Id == account.Id)).JwkThumbprint);
    }
}
