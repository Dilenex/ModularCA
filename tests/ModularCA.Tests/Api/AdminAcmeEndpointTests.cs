using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using ModularCA.Core.Services.Acme;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Tests.Core.Services.Acme;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// The administrators' ACME endpoints over the cross-space world of
/// <see cref="SpaceIsolationMatrixTests"/>: the accounts and directories each caller is shown,
/// an administrator's deactivation of an account, and the external account binding keys bound
/// to a CA and kept sealed.
/// </summary>
public sealed class AdminAcmeEndpointTests
{
    private const string Acme = "Admin.AdminAcmeController";
    private const string Eab = "Admin.AdminAcmeEabController";

    /// <summary>Records the ACME tab's rows; the other protocols are not asked for here.</summary>
    private sealed class AcmeTab : IProtocolAuditService
    {
        public List<(string Operation, Guid? AccountId, Guid? CaId)> Rows { get; } = [];

        public Task LogAcmeAsync(string operation, Guid? accountId, Guid? orderId, string? subjectDN, string? certSerial,
            string? identifiers, string? revocationReason, string? sourceIp, bool success = true, string? errorMessage = null,
            string? caLabel = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            Guid? signingProfileId = null, Guid? certProfileId = null)
        {
            Rows.Add((operation, accountId, certificateAuthorityId));
            return Task.CompletedTask;
        }

        public Task LogMsaeAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm,
            string? keySize, string? templateName, string? caLabel, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null,
            string? callerPrincipal = null, string? realm = null, string? authMethod = null) => throw new NotSupportedException();
        public Task LogEstAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null) => throw new NotSupportedException();
        public Task LogScepAsync(string operation, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? sourceIp, bool success = true, string? errorMessage = null,
            Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null) => throw new NotSupportedException();
        public Task LogCmpAsync(string messageType, string? subjectDN, string? certSerial, string? keyAlgorithm, string? keySize,
            string? caLabel, string? transactionId, string? revocationReason, string? sourceIp, bool success = true,
            string? errorMessage = null, Guid? certificateAuthorityId = null, Guid? spaceId = null, string? callerPrincipal = null) => throw new NotSupportedException();
        public Task LogNetworkRequestAsync(string sourceIp, string requestPath, string httpMethod, int statusCode,
            long? responseTimeMs, string? protocol, string? caLabel, bool blocked, string? reason, string? userAgent,
            Guid? certificateAuthorityId = null, Guid? spaceId = null) => throw new NotSupportedException();
    }

    /// <summary>Every feature flag on, or every one off.</summary>
    private sealed class Flags(bool on) : IFeatureFlagService
    {
        public bool IsEnabled(string flagName) => on;
        public string? GetValue(string flagName) => null;
        public (bool Enabled, string? Value)? Get(string flagName) => (on, null);
        public void InvalidateCache() { }
    }

    private static Guid SystemAdmin(World w)
        => w.User("sys-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate.Append(Capabilities.SystemManage), system: true));

    private static Call Deactivate(Guid id) => Send("POST", Acme, "DeactivateAccount", $"/api/v1/admin/acme/accounts/{id}/deactivate", ("id", id));

    private static object EabRequest(params (string Name, object? Value)[] fields)
    {
        var body = Activator.CreateInstance(ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.CreateEabKeyRequest"))!;
        foreach (var (name, value) in fields)
            body.GetType().GetProperty(name)!.SetValue(body, value);
        return body;
    }

    [Fact]
    public async Task Accounts_are_listed_for_the_cas_the_caller_manages_and_unbound_ones_at_system_scope_only()
    {
        var w = new World();
        var list = Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts");

        var (status, body) = await SendAsync(w, w.Users["CA-X admin"], list);
        Assert.Equal(200, status);
        Assert.Contains(w.A.AcmeAccount.ToString(), body, StringComparison.OrdinalIgnoreCase);
        foreach (var hidden in new[] { w.B.AcmeAccount, w.Instance.AcmeAccount, w.Instance.UnboundAcmeAccount })
            Assert.DoesNotContain(hidden.ToString(), body, StringComparison.OrdinalIgnoreCase);

        var (_, all) = await SendAsync(w, SystemAdmin(w), list);
        foreach (var shown in new[] { w.A.AcmeAccount, w.B.AcmeAccount, w.Instance.AcmeAccount, w.Instance.UnboundAcmeAccount })
            Assert.Contains(shown.ToString(), all, StringComparison.OrdinalIgnoreCase);

        var (_, onlyB) = await SendAsync(w, SystemAdmin(w), Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts", ("caId", (object?)w.B.CaId)));
        Assert.Contains(w.B.AcmeAccount.ToString(), onlyB, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(w.A.AcmeAccount.ToString(), onlyB, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The list is a page counted in the database: its size, the total of every account the
    /// caller may see, and the filters by space, status and text, which narrow within the fence.
    /// </summary>
    [Fact]
    public async Task Accounts_are_paged_and_filtered_on_the_server()
    {
        var w = new World();
        w.Db.AcmeOrders.AddRange(
            new AcmeOrderEntity { AccountId = w.A.AcmeAccount, Status = "Valid", CreatedAt = new DateTime(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc) },
            new AcmeOrderEntity { AccountId = w.A.AcmeAccount, Status = "Pending", CreatedAt = new DateTime(2026, 12, 2, 0, 0, 0, DateTimeKind.Utc) });
        w.Db.AcmeAccounts.Single(a => a.Id == w.B.AcmeAccount).Status = "Revoked";
        await w.Db.SaveChangesAsync();
        var admin = SystemAdmin(w);

        JsonElement Page(string body) => JsonDocument.Parse(body).RootElement;

        var (status, first) = await SendAsync(w, admin, Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts", ("pageSize", (object?)1)));
        Assert.True(status == 200, first);
        Assert.Equal(4, Page(first).GetProperty("totalCount").GetInt32());
        Assert.Equal(4, Page(first).GetProperty("totalPages").GetInt32());
        Assert.Single(Page(first).GetProperty("items").EnumerateArray());

        var (_, spaceA) = await SendAsync(w, admin, Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts", ("spaceId", (object?)w.A.SpaceId)));
        var item = Assert.Single(Page(spaceA).GetProperty("items").EnumerateArray());
        Assert.Equal(w.A.AcmeAccount, item.GetProperty("id").GetGuid());
        Assert.Equal(2, item.GetProperty("orders").GetInt32());

        var (_, revoked) = await SendAsync(w, admin, Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts", ("status", (object?)"revoked")));
        Assert.Equal(w.B.AcmeAccount, Assert.Single(Page(revoked).GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid());

        var (_, found) = await SendAsync(w, admin, Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts", ("search", (object?)"THUMB-OPS")));
        Assert.Equal(w.Instance.AcmeAccount, Assert.Single(Page(found).GetProperty("items").EnumerateArray()).GetProperty("id").GetGuid());

        var (inB, mineInB) = await SendAsync(w, w.Users["CA-X admin"], Get(Acme, "ListAccounts", "/api/v1/admin/acme/accounts", ("spaceId", (object?)w.B.SpaceId)));
        Assert.True(inB == 403 || Page(mineInB).GetProperty("totalCount").GetInt32() == 0, mineInB);
    }

    /// <summary>
    /// An administrator deactivates an account of a CA they manage as its client would: every
    /// pending order, authorization and challenge ends invalid, the account is <c>revoked</c>, the
    /// status RFC 8555 gives a deactivation by the server, and both audit logs say so. An account
    /// of another CA is not found, an unbound one needs system scope, and a second deactivation
    /// is refused as a conflict.
    /// </summary>
    [Fact]
    public async Task An_administrator_deactivates_an_account_of_a_ca_they_manage_and_its_pending_work_ends()
    {
        var w = new World();
        var tab = new AcmeTab();
        var audit = new RecordingAuditService();
        w.Services[typeof(IProtocolAuditService)] = tab;
        w.Services[typeof(IAuditService)] = audit;
        var work = AcmeDeactivationWork.Seed(w.Db, w.A.AcmeAccount);
        await w.Db.SaveChangesAsync();
        var caAdmin = w.Users["CA-X admin"];

        Assert.Equal(404, (await SendAsync(w, caAdmin, Deactivate(w.B.AcmeAccount))).Status);
        Assert.Equal(404, (await SendAsync(w, caAdmin, Deactivate(w.Instance.UnboundAcmeAccount))).Status);
        Assert.Equal(404, (await SendAsync(w, caAdmin, Deactivate(Guid.NewGuid()))).Status);

        var (status, body) = await SendAsync(w, caAdmin, Deactivate(w.A.AcmeAccount));
        Assert.True(status == 200, body);
        Assert.Equal("revoked", JsonDocument.Parse(body).RootElement.GetProperty("status").GetString());
        Assert.Equal("Revoked", w.Db.AcmeAccounts.AsNoTracking().Single(a => a.Id == w.A.AcmeAccount).Status);
        work.AssertCancelled(w.Db);
        Assert.Contains(audit.Entries, e => e.Action == "AcmeAccountDeactivated" && e.TargetId == w.A.AcmeAccount.ToString());
        Assert.Contains(tab.Rows, r => r.Operation == "AccountDeactivatedByAdministrator" && r.AccountId == w.A.AcmeAccount && r.CaId == w.A.CaId);

        var (again, againBody) = await SendAsync(w, caAdmin, Deactivate(w.A.AcmeAccount));
        Assert.Equal(409, again);
        Assert.Contains(ErrorCodes.AcmeAccountNotActive, againBody);
        Assert.Single(audit.Entries, e => e.Action == "AcmeAccountDeactivated");
        Assert.Single(tab.Rows);

        Assert.Equal(200, (await SendAsync(w, SystemAdmin(w), Deactivate(w.Instance.UnboundAcmeAccount))).Status);
    }

    /// <summary>
    /// Each directory the caller may see says whether it answers, and why not when it does not,
    /// and whether a new account there needs an external account binding, by the rule new-account
    /// enforces: the CA's own setting, or the instance's for every CA.
    /// </summary>
    [Fact]
    public async Task Directories_say_whether_each_answers_and_whether_it_requires_a_binding()
    {
        var w = new World();
        w.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            CaId = w.A.CaId, Protocol = "ACME", IsEnabled = true, AcmeRequireEab = true,
            SigningProfileId = w.A.SigningProfile, CertProfileId = w.A.SpaceProfile,
        });
        await w.Db.SaveChangesAsync();
        var config = new SystemConfig();
        w.Services[typeof(SystemConfig)] = config;
        w.Services[typeof(IFeatureFlagService)] = new Flags(true);
        var list = Get(Acme, "ListDirectories", "/api/v1/admin/acme/directories");

        JsonElement DirectoryOf(string body, Guid caId)
            => JsonDocument.Parse(body).RootElement.GetProperty("directories").EnumerateArray().Single(d => d.GetProperty("caId").GetGuid() == caId);

        var (status, mine) = await SendAsync(w, w.Users["CA-X admin"], list);
        Assert.True(status == 200, mine);
        Assert.DoesNotContain(w.B.CaId.ToString(), mine, StringComparison.OrdinalIgnoreCase);
        var a = DirectoryOf(mine, w.A.CaId);
        Assert.Equal("answering", a.GetProperty("state").GetString());
        Assert.True(a.GetProperty("eabRequired").GetBoolean());
        Assert.True(a.GetProperty("eabRequiredByCa").GetBoolean());
        Assert.EndsWith("/acme/a-root/directory", a.GetProperty("clientAddress").GetString());

        var (_, all) = await SendAsync(w, SystemAdmin(w), list);
        var b = DirectoryOf(all, w.B.CaId);
        Assert.Equal("offForCa", b.GetProperty("state").GetString());
        Assert.NotEmpty(b.GetProperty("reasons").EnumerateArray());
        Assert.False(b.GetProperty("eabRequired").GetBoolean());
        Assert.DoesNotContain(w.Instance.SshCa.ToString(), all, StringComparison.OrdinalIgnoreCase);

        config.Acme.ExternalAccountRequired = true;
        var (_, required) = await SendAsync(w, SystemAdmin(w), list);
        Assert.True(DirectoryOf(required, w.B.CaId).GetProperty("eabRequired").GetBoolean());
        Assert.True(JsonDocument.Parse(required).RootElement.GetProperty("externalAccountRequiredInstanceWide").GetBoolean());

        w.Services[typeof(IFeatureFlagService)] = new Flags(false);
        var (_, off) = await SendAsync(w, w.Users["CA-X admin"], list);
        Assert.Equal("offInstanceWide", DirectoryOf(off, w.A.CaId).GetProperty("state").GetString());
    }

    /// <summary>
    /// A directory says when the common clients, which make RSA or ECDSA keys, are refused every
    /// order: under an algorithm policy that forbids every classical key, or a certificate profile
    /// that admits none, it still answers, and in
    /// PQC Only mode a CA whose chain is classical cannot run, as on the protocol configuration
    /// page. Under the default policy nothing is said.
    /// </summary>
    [Fact]
    public async Task Directories_say_when_the_common_clients_keys_are_refused()
    {
        var w = new World();
        w.Db.CaProtocolConfigs.Add(new CaProtocolConfigEntity
        {
            CaId = w.A.CaId, Protocol = "ACME", IsEnabled = true,
            SigningProfileId = w.A.SigningProfile, CertProfileId = w.A.SpaceProfile,
        });
        await w.Db.SaveChangesAsync();
        var config = new SystemConfig();
        w.Services[typeof(SystemConfig)] = config;
        w.Services[typeof(IFeatureFlagService)] = new Flags(true);
        var list = Get(Acme, "ListDirectories", "/api/v1/admin/acme/directories");
        var admin = SystemAdmin(w);

        JsonElement A(string body)
            => JsonDocument.Parse(body).RootElement.GetProperty("directories").EnumerateArray().Single(d => d.GetProperty("caId").GetGuid() == w.A.CaId);

        var (status, plain) = await SendAsync(w, admin, list);
        Assert.True(status == 200, plain);
        Assert.Equal("answering", A(plain).GetProperty("state").GetString());
        Assert.Equal(JsonValueKind.Null, A(plain).GetProperty("stockClientsRefused").ValueKind);

        config.CertPolicy.ForbiddenAlgorithms = [.. config.CertPolicy.ForbiddenAlgorithms,
            .. ModularCA.Shared.Utils.AlgorithmPolicyPresets.All.Single(p => p.Id == ModularCA.Shared.Utils.AlgorithmPolicyPresets.PostQuantumOnly).ForbiddenAlgorithms];
        var (_, policy) = await SendAsync(w, admin, list);
        Assert.Equal("answering", A(policy).GetProperty("state").GetString());
        Assert.Contains("algorithm policy", A(policy).GetProperty("stockClientsRefused").GetString());

        config.CertPolicy.ForbiddenAlgorithms = new SystemConfig().CertPolicy.ForbiddenAlgorithms;
        w.Db.CertProfiles.Single(p => p.Id == w.A.SpaceProfile).AllowedKeyAlgorithms = "[\"ML-DSA-65\"]";
        await w.Db.SaveChangesAsync();
        var (_, profile) = await SendAsync(w, admin, list);
        Assert.Equal("answering", A(profile).GetProperty("state").GetString());
        Assert.Contains("certificate profile \"a-space\"", A(profile).GetProperty("stockClientsRefused").GetString());

        w.Db.CertProfiles.Single(p => p.Id == w.A.SpaceProfile).AllowedKeyAlgorithms = "[]";
        w.Db.Spaces.Single(s => s.Id == w.A.SpaceId).PqcOnlySince = DateTime.UtcNow.AddDays(-1);
        await w.Db.SaveChangesAsync();
        var (_, mode) = await SendAsync(w, admin, list);
        Assert.Equal("cannotRun", A(mode).GetProperty("state").GetString());
        Assert.Contains(A(mode).GetProperty("reasons").EnumerateArray(), r => r.GetString()!.Contains("PQC Only"));
        Assert.Contains("PQC Only", A(mode).GetProperty("stockClientsRefused").GetString());
    }

    /// <summary>
    /// A new key is bound to the CA asked for, takes its expiry, and is stored sealed: the answer
    /// carries the HMAC key this once, the row holds none of it in the clear, the envelope opens to
    /// it, and the list carries none of it. A CA that never serves ACME and an expiry already past
    /// are refused with their codes.
    /// </summary>
    [Fact]
    public async Task A_new_key_is_bound_to_its_ca_takes_its_expiry_and_is_stored_sealed()
    {
        var w = new World();
        var signer = new SettingsTestSigner();
        w.Services[typeof(ISigningService)] = signer;
        // Account keys are managed with ca.manage at system scope; listing them asks cert.revoke.
        var sysOperator = w.User("sys-ca-manager", w.Group("system-ca-managers", null, null, [Capabilities.CertRevoke, Capabilities.CaManage], system: true));
        var expires = DateTime.UtcNow.AddDays(30);

        var (status, body) = await SendAsync(w, sysOperator, Send("POST", Eab, "CreateEabKey", "/api/v1/admin/acme/eab-keys",
            ("request", EabRequest(("CertificateAuthorityId", (Guid?)w.A.CaId), ("ExpiresAt", (DateTime?)expires)))));
        Assert.True(status == 200, body);
        var created = JsonDocument.Parse(body).RootElement;
        var hmac = created.GetProperty("HmacKey").GetString()!;
        var id = created.GetProperty("Id").GetGuid();

        var row = w.Db.AcmeEabKeys.AsNoTracking().Single(k => k.Id == id);
        Assert.Null(row.HmacKey);
        Assert.NotNull(row.HmacKeyWrapped);
        Assert.DoesNotContain(hmac, row.HmacKeyWrapped);
        Assert.Equal(w.A.CaId, row.CertificateAuthorityId);
        Assert.Equal(expires, row.ExpiresAt!.Value, TimeSpan.FromSeconds(1));
        Assert.Equal(AcmeEabKeyMaterial.Base64UrlDecode(hmac), await AcmeEabKeyMaterial.OpenAsync(signer, row, null));

        var (_, listed) = await SendAsync(w, sysOperator, Get(Eab, "ListEabKeys", "/api/v1/admin/acme/eab-keys"));
        Assert.Contains(id.ToString(), listed, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(hmac, listed);
        Assert.DoesNotContain(row.HmacKeyWrapped!, listed);
        Assert.Contains("a root", listed);

        var (ssh, sshBody) = await SendAsync(w, sysOperator, Send("POST", Eab, "CreateEabKey", "/api/v1/admin/acme/eab-keys",
            ("request", EabRequest(("CertificateAuthorityId", (Guid?)w.Instance.SshCa)))));
        Assert.Equal(400, ssh);
        Assert.Contains(ErrorCodes.AcmeEabKeyCaUnusable, sshBody);

        var (past, pastBody) = await SendAsync(w, sysOperator, Send("POST", Eab, "CreateEabKey", "/api/v1/admin/acme/eab-keys",
            ("request", EabRequest(("ExpiresAt", (DateTime?)DateTime.UtcNow.AddMinutes(-1))))));
        Assert.Equal(400, past);
        Assert.Contains(ErrorCodes.RequestInvalid, pastBody);

        signer.Unreachable = true;
        var before = w.Db.AcmeEabKeys.Count();
        var (gone, goneBody) = await SendAsync(w, sysOperator, Send("POST", Eab, "CreateEabKey", "/api/v1/admin/acme/eab-keys", ("request", EabRequest())));
        Assert.Equal(503, gone);
        Assert.Contains(ErrorCodes.SignerCannotNow, goneBody);
        Assert.Equal(before, w.Db.AcmeEabKeys.Count());
    }
}
