using System.Reflection;
using System.Security.Claims;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Abstractions;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Auth.Authorization;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// Since 0.4.7 a CA's settings change only with ca.manage, which the Operator role no longer
/// holds. The writes that rode on cert.revoke (profiles, service URLs, CRL schedules, protocol
/// settings, ACME account keys, IP access rules, revoking a CA certificate, disabling an SSH CA)
/// are refused to a holder of cert.revoke, even at system scope, while every read the operator's
/// pages make is still answered. The declared gates of every write are swept: none of the
/// controllers that change a CA lets the Operator role through.
/// </summary>
public sealed class OperatorStopsManagingCaTests
{
    private const string Ns = "ModularCA.API.Controllers.v1.";

    /// <summary>A member of a system group holding cert.revoke alone: every CaOperator gate opens to it, everywhere.</summary>
    private static Guid SystemRevoker(World w) => w.User("system-revoker", w.Group("system-revokers", null, null, [Capabilities.CertRevoke], system: true));

    /// <summary>A member of the built-in system-operator group, as 0.4.7 seeds it.</summary>
    private static Guid SystemOperator(World w) => w.User("system-operator", w.Group("system-operator", null, null, Capabilities.OperatorTemplate, system: true));

    /// <summary>
    /// Whether the endpoint's declared gates let <paramref name="userId"/> through: its policies,
    /// evaluated through the real policy set and handler with the route values and path of
    /// <paramref name="call"/>, and then every <c>RequireCaCapability</c> filter over its arguments.
    /// </summary>
    private static async Task<bool> GatesAllowAsync(World w, Guid userId, Call call)
    {
        var claims = new List<Claim> { new("sub", userId.ToString()), new(ClaimTypes.NameIdentifier, userId.ToString()) };
        var http = new DefaultHttpContext { User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test")) };
        http.Request.Method = call.Method;
        http.Request.Path = call.Path;
        foreach (var (name, value) in call.Args)
            if (value is null or string or Guid or int)
                http.Request.RouteValues[name] = value?.ToString();
        var accessor = new HttpContextAccessor { HttpContext = http };
        var badges = new AccessBadgeContext(w.Db, accessor);
        var auth = new CaGroupAuthorizationService(w.Db, NullLogger<CaGroupAuthorizationService>.Instance, null, accessor, badges);
        SpaceFence.Store(http, await auth.GetFenceAsync(userId));
        http.RequestServices = new ServiceCollection().AddSingleton<ICaGroupAuthorizationService>(auth).AddSingleton(w.Db).BuildServiceProvider();

        var type = ApiAssembly.TypeNamed(Ns + call.Controller);
        var method = Action(type, call.Action, call.Method);
        var attributes = type.GetCustomAttributes(true).Concat(method.GetCustomAttributes(true)).ToList();
        var services = new ServiceCollection().AddLogging().AddAuthorizationCore(options =>
        {
            PolicyDefinitions.AddTo(options);
            options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();
        });
        services.AddSingleton<IAuthorizationHandler>(new CaGroupAuthorizationHandler(auth, accessor, w.Db, NullLogger<CaGroupAuthorizationHandler>.Instance));
        services.AddSingleton<IAuthorizationHandler>(new AnyScopeCapabilityAuthorizationHandler(auth));
        var sp = services.BuildServiceProvider();
        var provider = sp.GetRequiredService<IAuthorizationPolicyProvider>();
        var policy = await AuthorizationPolicy.CombineAsync(provider, attributes.OfType<IAuthorizeData>()) ?? await provider.GetFallbackPolicyAsync();
        if (!(await sp.GetRequiredService<IAuthorizationService>().AuthorizeAsync(http.User, http, policy!)).Succeeded)
            return false;

        foreach (var filter in method.GetCustomAttributes().Where(a => a.GetType().Name == "RequireCaCapabilityAttribute").Cast<IAsyncActionFilter>())
        {
            var context = new ActionExecutingContext(new ActionContext(http, new RouteData(), new ActionDescriptor()), [], call.Args, new object());
            var passed = false;
            await filter.OnActionExecutionAsync(context, () =>
            {
                passed = true;
                return Task.FromResult(new ActionExecutedContext(context, [], new object()));
            });
            if (!passed) return false;
        }
        return true;
    }

    private static MethodInfo Action(Type controller, string name, string httpMethod) =>
        controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly)
            .Single(m => m.Name == name && m.GetCustomAttributes(true).OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>()
                .Any(a => a.HttpMethods.Contains(httpMethod, StringComparer.OrdinalIgnoreCase)));

    /// <summary>Every write that changed a CA's settings with cert.revoke before 0.4.7.</summary>
    private static IEnumerable<Call> SettingsWrites(World w)
    {
        const string cert = "Admin.AdminCertProfileController", request = "Admin.AdminRequestProfileController", ssh = "Admin.AdminSshProfileController";
        const string urls = "Admin.AdminCaServiceUrlController", crl = "Admin.AdminCrlScheduleController", whitelists = "Admin.AdminWhitelistController";
        var inA = new { CertificateAuthorityId = (Guid?)w.A.CaId, CaCertificateId = w.A.CaCertId, Name = "x" };
        var onSsh = new { SshCaKeyId = (Guid?)w.Instance.SshKey, CertificateAuthorityId = (Guid?)w.Instance.SshCa, Name = "x" };
        return
        [
            Send("POST", cert, "Create", "/api/v1/admin/cert-profiles", ("request", inA)),
            Send("PUT", cert, "Update", $"/api/v1/admin/cert-profiles/{w.A.BoundProfile}", ("id", w.A.BoundProfile), ("request", inA)),
            Send("DELETE", cert, "Delete", $"/api/v1/admin/cert-profiles/{w.A.BoundProfile}", ("id", w.A.BoundProfile)),
            Send("POST", request, "Create", "/api/v1/admin/request-profiles", ("request", inA)),
            Send("PUT", request, "Update", $"/api/v1/admin/request-profiles/{w.A.RequestProfile}", ("id", w.A.RequestProfile), ("request", inA)),
            Send("DELETE", request, "Delete", $"/api/v1/admin/request-profiles/{w.A.RequestProfile}", ("id", w.A.RequestProfile)),
            Send("POST", ssh, "CreateSigningProfile", "/api/v1/admin/ssh/profiles/signing", ("request", onSsh)),
            Send("PUT", ssh, "UpdateSigningProfile", $"/api/v1/admin/ssh/profiles/signing/{w.Instance.SshSigningProfile}", ("id", w.Instance.SshSigningProfile), ("request", onSsh)),
            Send("DELETE", ssh, "DeleteSigningProfile", $"/api/v1/admin/ssh/profiles/signing/{w.Instance.SshSigningProfile}", ("id", w.Instance.SshSigningProfile)),
            Send("POST", ssh, "CreateCertProfile", "/api/v1/admin/ssh/profiles/cert", ("request", onSsh)),
            Send("PUT", ssh, "UpdateCertProfile", $"/api/v1/admin/ssh/profiles/cert/{w.Instance.SshRequestProfile}", ("id", w.Instance.SshRequestProfile), ("request", onSsh)),
            Send("DELETE", ssh, "DeleteCertProfile", $"/api/v1/admin/ssh/profiles/cert/{w.Instance.SshRequestProfile}", ("id", w.Instance.SshRequestProfile)),
            Send("POST", ssh, "CreateRequestProfile", "/api/v1/admin/ssh/profiles/request", ("request", onSsh)),
            Send("PUT", ssh, "UpdateRequestProfile", $"/api/v1/admin/ssh/profiles/request/{w.Instance.SshRequestProfile}", ("id", w.Instance.SshRequestProfile), ("request", onSsh)),
            Send("DELETE", ssh, "DeleteRequestProfile", $"/api/v1/admin/ssh/profiles/request/{w.Instance.SshRequestProfile}", ("id", w.Instance.SshRequestProfile)),
            Send("PUT", urls, "CreateOrUpdate", $"/api/v1/admin/ca-service-urls/{w.A.CaCertId}", ("caCertificateId", w.A.CaCertId)),
            Send("DELETE", urls, "Delete", $"/api/v1/admin/ca-service-urls/{w.A.CaCertId}", ("caCertificateId", w.A.CaCertId)),
            Send("POST", crl, "Create", "/api/v1/admin/crl-schedules", ("request", inA)),
            Send("PUT", crl, "Update", $"/api/v1/admin/crl-schedules/{w.A.CrlSchedule}", ("id", w.A.CrlSchedule)),
            Send("PUT", crl, "SetStatus", $"/api/v1/admin/crl-schedules/{w.A.CrlSchedule}/status", ("id", w.A.CrlSchedule)),
            Send("DELETE", crl, "Delete", $"/api/v1/admin/crl-schedules/{w.A.CrlSchedule}", ("id", w.A.CrlSchedule)),
            Send("POST", crl, "BulkUpdate", "/api/v1/admin/crl-schedules/bulk", ("request", new { Actions = new[] { new { Id = w.A.CrlSchedule } } })),
            Send("PUT", "Admin.AdminProtocolConfigController", "Upsert", $"/api/v1/admin/protocol-configs/{w.A.CaId}/EST", ("caId", w.A.CaId), ("protocol", "EST")),
            Send("POST", "Admin.AdminAcmeEabController", "CreateEabKey", "/api/v1/admin/acme/eab-keys", ("request", null)),
            Send("DELETE", "Admin.AdminAcmeEabController", "DeleteEabKey", $"/api/v1/admin/acme/eab-keys/{w.Instance.EabKey}", ("id", w.Instance.EabKey)),
            Send("POST", whitelists, "Create", "/api/v1/admin/whitelists", ("request", inA)),
            Send("PUT", whitelists, "Update", $"/api/v1/admin/whitelists/{w.A.Whitelist}", ("id", w.A.Whitelist)),
            Send("DELETE", whitelists, "Delete", $"/api/v1/admin/whitelists/{w.A.Whitelist}", ("id", w.A.Whitelist)),
            Send("POST", whitelists, "BulkDelete", "/api/v1/admin/whitelists/bulk-delete", ("request", new { Ids = new[] { w.A.Whitelist } })),
            Send("POST", whitelists, "BulkSetEnabled", "/api/v1/admin/whitelists/bulk-set-enabled", ("request", new { Ids = new[] { w.A.Whitelist } })),
            Send("DELETE", "Admin.AdminSshController", "DisableSshCaKey", $"/api/v1/admin/ssh/ca-keys/{w.Instance.SshKey}", ("id", w.Instance.SshKey)),
        ];
    }

    /// <summary>The reads the operator's pages make of those settings, which stay on cert.revoke.</summary>
    private static IEnumerable<Call> SettingsReads(World w)
    {
        const string request = "Admin.AdminRequestProfileController", ssh = "Admin.AdminSshProfileController";
        return
        [
            Get(request, "GetAll", "/api/v1/admin/request-profiles"),
            Get(request, "GetById", $"/api/v1/admin/request-profiles/{w.A.RequestProfile}", ("id", w.A.RequestProfile)),
            Get(ssh, "GetSigningProfiles", "/api/v1/admin/ssh/profiles/signing"),
            Get(ssh, "GetSigningProfile", $"/api/v1/admin/ssh/profiles/signing/{w.Instance.SshSigningProfile}", ("id", w.Instance.SshSigningProfile)),
            Get(ssh, "GetCertProfiles", "/api/v1/admin/ssh/profiles/cert"),
            Get(ssh, "GetRequestProfiles", "/api/v1/admin/ssh/profiles/request"),
            Get(ssh, "GetRequestProfile", $"/api/v1/admin/ssh/profiles/request/{w.Instance.SshRequestProfile}", ("id", w.Instance.SshRequestProfile)),
            Get("Admin.AdminCaServiceUrlController", "GetAll", "/api/v1/admin/ca-service-urls"),
            Get("Admin.AdminCaServiceUrlController", "GetByCa", $"/api/v1/admin/ca-service-urls/{w.A.CaCertId}", ("caCertificateId", w.A.CaCertId)),
            Get("Admin.AdminProtocolConfigController", "GetSystemProtocols", "/api/v1/admin/protocol-configs/system-protocols"),
            Get("Admin.AdminWhitelistController", "GetAll", "/api/v1/admin/whitelists"),
            Get("Admin.AdminWhitelistController", "GetById", $"/api/v1/admin/whitelists/{w.A.Whitelist}", ("id", w.A.Whitelist)),
            Get("Admin.AdminAcmeEabController", "ListEabKeys", "/api/v1/admin/acme/eab-keys"),
            Get("Admin.AdminSshController", "GetCaKeys", "/api/v1/admin/ssh/ca-keys"),
        ];
    }

    [Fact]
    public async Task A_cert_revoke_holder_reads_every_ca_setting_and_changes_none()
    {
        var w = new World();
        foreach (var user in new[] { SystemRevoker(w), SystemOperator(w), w.Users["space operator"] })
        {
            foreach (var write in SettingsWrites(w))
                Assert.False(await GatesAllowAsync(w, user, write), $"{write.Controller}.{write.Action}");
        }
        var revoker = SystemRevoker(w);
        foreach (var read in SettingsReads(w))
        {
            var (status, body) = await SendAsync(w, revoker, read);
            Assert.True(status == 200, $"{read.Controller}.{read.Action}: {status} {body}");
        }

        // An administrator of the CA, and of the instance for the instance rows, passes every gate.
        var admin = w.User("system-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        foreach (var write in SettingsWrites(w))
            Assert.True(await GatesAllowAsync(w, admin, write), $"{write.Controller}.{write.Action}");
    }

    /// <summary>
    /// Revoking, holding or releasing a CA's own certificate changes the CA: its CA certificate
    /// (here an intermediate's, which A's root issued through its signing profile, so the
    /// CaOperator policy resolves A's root and lets the caller reach the action) takes the CA out
    /// of service or puts it back, and its OCSP responder certificate stops or restarts its
    /// answers. Each of the six routes refuses cert.revoke alone with 403 before the step-up, and
    /// lets a space administrator (ca.manage across the space) through to the step-up. A bulk
    /// revocation reports such a certificate as denied. An ordinary leaf is unchanged.
    /// </summary>
    [Fact]
    public async Task Revoking_holding_or_releasing_a_cas_own_certificate_needs_ca_manage()
    {
        var w = new World();
        CertificateEntity Cert(string serial, bool isCa) => new()
        {
            CertificateId = Guid.NewGuid(), SerialNumber = serial, SubjectDN = $"CN={serial}", Issuer = "CN=a root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddYears(1), IsCA = isCa, IssuerCertificateId = w.A.CaCertId, SigningProfileId = w.A.SigningProfile,
        };
        var subCert = Cert("0A1B2C3D4E5F6071", true);
        var ocspCert = Cert("0A1B2C3D4E5F6072", false);
        w.Db.Certificates.AddRange(subCert, ocspCert);
        w.Db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "a sub", Label = "a-sub", SpaceId = w.A.SpaceId, ParentCaId = w.A.CaId, Type = "Intermediate",
            IsEnabled = true, CertificateId = subCert.CertificateId,
        });
        w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId).OcspResponderCertificateId = ocspCert.CertificateId;
        w.Db.SaveChanges();

        const string revocation = "Admin.AdminRevocationController";
        IEnumerable<Call> Routes(CertificateEntity cert) =>
        [
            Send("POST", revocation, "RevokeByCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/revoke", ("certId", cert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertId { CertificateId = cert.CertificateId })),
            Send("POST", revocation, "RevokeByCertSerial", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/revoke", ("serial", cert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertSerial { SerialNumber = cert.SerialNumber })),
            Send("POST", revocation, "HoldByCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/hold", ("certId", cert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertId { CertificateId = cert.CertificateId })),
            Send("POST", revocation, "HoldByCertSerial", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/hold", ("serial", cert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertSerial { SerialNumber = cert.SerialNumber })),
            Send("POST", revocation, "UnholdByCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/unhold", ("certId", cert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertId { CertificateId = cert.CertificateId })),
            Send("POST", revocation, "UnholdByCertSerial", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/unhold", ("serial", cert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertSerial { SerialNumber = cert.SerialNumber })),
        ];

        var revoker = SystemRevoker(w);
        foreach (var cert in new[] { subCert, ocspCert })
        {
            foreach (var route in Routes(cert))
            {
                foreach (var user in new[] { revoker, w.Users["space operator"] })
                {
                    var (status, body) = await SendAsync(w, user, route);
                    Assert.True(status == 403 && body.Contains("ca.manage") && !body.Contains("requiresStepUp"), $"{route.Action} {cert.SerialNumber}: {status} {body}");
                }
                var (adminStatus, adminBody) = await SendAsync(w, w.Users["space admin"], route);
                Assert.True(adminStatus == 403 && adminBody.Contains("requiresStepUp"), $"{route.Action} {cert.SerialNumber} as a manager: {adminStatus} {adminBody}");
            }
        }

        var bulk = Send("POST", revocation, "BulkRevoke", "/api/v1/admin/certificates/bulk-revoke",
            ("request", new ModularCA.Shared.Models.Revocation.BulkRevokeRequest { SerialNumbers = [ocspCert.SerialNumber, subCert.SerialNumber] }),
            ("mfaToken", w.StepUp(revoker, StepUpOps.RevokeCert)));
        var (bulkStatus, bulkBody) = await SendAsync(w, revoker, bulk);
        Assert.Equal(200, bulkStatus);
        Assert.Contains("denied", bulkBody);
        Assert.Contains("skipped_ca", bulkBody);
        Assert.DoesNotContain("\"revoked\":1", bulkBody);

        // A leaf certificate is still revoked with cert.revoke: the next thing asked for is the step-up.
        var leaf = Send("POST", revocation, "RevokeByCertId", $"/api/v1/admin/certificates/{w.A.Cert}/revoke",
            ("certId", w.A.Cert), ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertId { CertificateId = w.A.Cert }));
        var (leafStatus, leafBody) = await SendAsync(w, w.Users["space operator"], leaf);
        Assert.Equal(403, leafStatus);
        Assert.Contains("requiresStepUp", leafBody);
    }

    /// <summary>
    /// An instance CA's own certificate, and its OCSP responder certificate, are a system
    /// administrator's to revoke, hold or release, as re-keying or renewing that CA is: a member of
    /// the CA's own Administrator group (ca.manage on that CA alone, as the system signing CA's
    /// admin group holds) is refused with 403 before the step-up on each of the six routes, and a
    /// bulk revocation reports both as denied; a system administrator passes this check and is
    /// asked for the step-up.
    /// </summary>
    [Fact]
    public async Task An_instance_cas_own_certificates_need_a_system_administrator()
    {
        var w = new World();
        var ocspCert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0A1B2C3D4E5F6081", SubjectDN = "CN=ops root ocsp", Issuer = "CN=ops root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddYears(1), IsCA = false, IssuerCertificateId = w.Instance.RootCert,
        };
        w.Db.Certificates.Add(ocspCert);
        w.Db.CertificateAuthorities.Single(c => c.Id == w.Instance.Root).OcspResponderCertificateId = ocspCert.CertificateId;
        w.Db.SaveChanges();
        // As bootstrap writes an instance root (the system signing CA's too): issued by itself under a
        // signing profile whose issuer it is, so the route's CA gate resolves the CA and its own group passes.
        var rootCert = w.Db.Certificates.Single(c => c.CertificateId == w.Instance.RootCert);
        var rootSigning = new SigningProfileEntity { Id = Guid.NewGuid(), Name = "ops-root-signing", IssuerId = rootCert.CertificateId };
        w.Db.SigningProfiles.Add(rootSigning);
        rootCert.IssuerCertificateId = rootCert.CertificateId;
        rootCert.SigningProfileId = rootSigning.Id;
        ocspCert.SigningProfileId = rootSigning.Id;
        w.Db.SaveChanges();
        var caAdmin = w.User("ops-root-admin", w.Group("system_ops-root_admin", null, w.Instance.Root, Capabilities.AdministratorTemplate));
        var systemAdmin = w.User("instance-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));

        const string revocation = "Admin.AdminRevocationController";
        IEnumerable<Call> Routes(CertificateEntity cert) =>
        [
            Send("POST", revocation, "RevokeByCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/revoke", ("certId", cert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertId { CertificateId = cert.CertificateId })),
            Send("POST", revocation, "RevokeByCertSerial", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/revoke", ("serial", cert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertSerial { SerialNumber = cert.SerialNumber })),
            Send("POST", revocation, "HoldByCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/hold", ("certId", cert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertId { CertificateId = cert.CertificateId })),
            Send("POST", revocation, "HoldByCertSerial", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/hold", ("serial", cert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertSerial { SerialNumber = cert.SerialNumber })),
            Send("POST", revocation, "UnholdByCertId", $"/api/v1/admin/certificates/{cert.CertificateId}/unhold", ("certId", cert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertId { CertificateId = cert.CertificateId })),
            Send("POST", revocation, "UnholdByCertSerial", $"/api/v1/admin/certificates/serial/{cert.SerialNumber}/unhold", ("serial", cert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.HoldCertificateRequestByCertSerial { SerialNumber = cert.SerialNumber })),
        ];

        foreach (var cert in new[] { rootCert, ocspCert })
        {
            foreach (var route in Routes(cert))
            {
                var (status, body) = await SendAsync(w, caAdmin, route);
                Assert.True(status == 403 && body.Contains("system administrator") && !body.Contains("requiresStepUp"), $"{route.Action} {cert.SerialNumber}: {status} {body}");
                var (adminStatus, adminBody) = await SendAsync(w, systemAdmin, route);
                Assert.True(adminStatus == 403 && adminBody.Contains("requiresStepUp"), $"{route.Action} {cert.SerialNumber} as a system administrator: {adminStatus} {adminBody}");
            }
        }

        var bulk = Send("POST", revocation, "BulkRevoke", "/api/v1/admin/certificates/bulk-revoke",
            ("request", new ModularCA.Shared.Models.Revocation.BulkRevokeRequest { SerialNumbers = [ocspCert.SerialNumber, rootCert.SerialNumber] }),
            ("mfaToken", w.StepUp(caAdmin, StepUpOps.RevokeCert)));
        var (bulkStatus, bulkBody) = await SendAsync(w, caAdmin, bulk);
        Assert.Equal(200, bulkStatus);
        Assert.Contains("denied", bulkBody);
        Assert.DoesNotContain("\"revoked\":1", bulkBody);
        Assert.DoesNotContain("\"revoked\":2", bulkBody);
    }

    /// <summary>
    /// A CA's timestamp (TSA) signer certificate is a service certificate too, listed on Leaf
    /// Certificates beside ordinary ones: revoking it by id or by serial needs ca.manage on that
    /// CA, an operator holding cert.revoke is refused with 403 before the step-up, a space
    /// administrator reaches the step-up, and a bulk revocation reports it as denied and revokes
    /// nothing.
    /// </summary>
    [Fact]
    public async Task Revoking_a_cas_tsa_signer_certificate_needs_ca_manage()
    {
        var w = new World();
        var tsaCert = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = "0A1B2C3D4E5F6073", SubjectDN = "CN=a root TSA", Issuer = "CN=a root",
            Pem = "-----BEGIN CERTIFICATE-----\nstub\n-----END CERTIFICATE-----", NotBefore = DateTime.UtcNow.AddDays(-1),
            NotAfter = DateTime.UtcNow.AddYears(1), IsCA = false, IssuerCertificateId = w.A.CaCertId, SigningProfileId = w.A.SigningProfile,
        };
        w.Db.Certificates.Add(tsaCert);
        w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId).TsaCertificateId = tsaCert.CertificateId;
        w.Db.SaveChanges();

        const string revocation = "Admin.AdminRevocationController";
        Call[] routes =
        [
            Send("POST", revocation, "RevokeByCertId", $"/api/v1/admin/certificates/{tsaCert.CertificateId}/revoke", ("certId", tsaCert.CertificateId),
                ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertId { CertificateId = tsaCert.CertificateId })),
            Send("POST", revocation, "RevokeByCertSerial", $"/api/v1/admin/certificates/serial/{tsaCert.SerialNumber}/revoke", ("serial", tsaCert.SerialNumber),
                ("request", new ModularCA.Shared.Models.Revocation.RevokeCertificateRequestByCertSerial { SerialNumber = tsaCert.SerialNumber })),
        ];
        foreach (var route in routes)
        {
            var (status, body) = await SendAsync(w, w.Users["space operator"], route);
            Assert.True(status == 403 && body.Contains("ca.manage") && body.Contains("service certificate") && !body.Contains("requiresStepUp"), $"{route.Action}: {status} {body}");
            var (adminStatus, adminBody) = await SendAsync(w, w.Users["space admin"], route);
            Assert.True(adminStatus == 403 && adminBody.Contains("requiresStepUp"), $"{route.Action} as a manager: {adminStatus} {adminBody}");
        }

        var operatorId = w.Users["space operator"];
        var bulk = Send("POST", revocation, "BulkRevoke", "/api/v1/admin/certificates/bulk-revoke",
            ("request", new ModularCA.Shared.Models.Revocation.BulkRevokeRequest { SerialNumbers = [tsaCert.SerialNumber] }),
            ("mfaToken", w.StepUp(operatorId, StepUpOps.RevokeCert)));
        var (bulkStatus, bulkBody) = await SendAsync(w, operatorId, bulk);
        Assert.Equal(200, bulkStatus);
        Assert.Contains("denied", bulkBody);
        Assert.Contains("\"revoked\":0", bulkBody);
        Assert.False(w.Db.Certificates.Single(c => c.CertificateId == tsaCert.CertificateId).Revoked);
    }

    /// <summary>
    /// A request that names no CA (no signing profile) was only ever a system administrator's to
    /// decide: a holder of cert.approve at system scope, as the system operator is, is refused, a
    /// system administrator is not, and the approval count says the same. A request whose CA was
    /// deleted is decided, and counted, by who holds cert.approve on that CA.
    /// </summary>
    [Fact]
    public async Task A_request_that_names_no_ca_is_a_system_administrators_and_the_count_agrees()
    {
        var w = new World();
        var systemOperator = SystemOperator(w);
        var systemAdmin = w.User("system-admin", w.Group("system-admin", null, null, Capabilities.AdministratorTemplate, system: true));
        var orphan = new CertRequestEntity
        {
            Id = Guid.NewGuid(), CSR = "stub", Subject = "CN=orphan", Status = "PendingApproval", KeyAlgorithm = "ECDSA", KeySize = "P-256",
            SignatureAlgorithm = "SHA256withECDSA",
        };
        w.Db.CertificateRequests.Add(orphan);
        w.Db.SaveChanges();
        Call Approve(Guid id) => Send("POST", "Admin.AdminCertSignRequestController", "Approve", $"/api/v1/admin/requests/{id}/approve",
            ("id", id), ("request", Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "Admin.ApproveCsrRequest"))));

        Assert.True(await GatesAllowAsync(w, systemOperator, Approve(orphan.Id)));
        var (status, body) = await SendAsync(w, systemOperator, Approve(orphan.Id));
        Assert.Equal(403, status);
        Assert.Contains("only a system administrator", body);
        var (adminStatus, adminBody) = await SendAsync(w, systemAdmin, Approve(orphan.Id));
        Assert.DoesNotContain("only a system administrator", adminBody);
        Assert.NotEqual(404, adminStatus);

        var policy = new SecurityPolicyEntity();
        var outlook = await RequestApprovers.OutlookAsync(w.Db, policy, 1, null, null, null, []);
        Assert.Equal(1, outlook.OthersWhoCanApprove);

        // A's CA deleted: its operators still decide the request, and are counted.
        var aOperators = w.User("a-ca-operator", w.Group("a-ca-operators", w.A.SpaceId, w.A.CaId, Capabilities.OperatorTemplate));
        w.Db.CertificateAuthorities.Single(c => c.Id == w.A.CaId).IsDeleted = true;
        w.Db.SaveChanges();
        Assert.True(await GatesAllowAsync(w, aOperators, Approve(w.A.Csr)));
        var counted = await RequestApprovers.OutlookAsync(w.Db, policy, 1, w.A.SigningProfile, null, null, []);
        var auth = CaGroupAuthorizationService.ForAnotherAccount(w.Db);
        Assert.True(await auth.HasCaCapabilityAsync(aOperators, w.A.CaId, Capabilities.CertApprove));
        Assert.True(counted.OthersWhoCanApprove >= 1);
        Assert.Equal((await RequestApprovers.CaOfAsync(w.Db, w.A.SigningProfile)).CaId, w.A.CaId);
    }

    /// <summary>
    /// An operator starts no CA ceremony and neither re-keys, renews, recertifies nor edits a CA,
    /// through any of the routes that decide inside the action: a space operator on an
    /// intermediate of its own space, and a system operator, are refused where a space-wide
    /// holder of ca.manage was let through.
    /// </summary>
    [Fact]
    public async Task An_operator_changes_no_ca_through_any_route()
    {
        var w = new World();
        var intermediate = new CertificateAuthorityEntity
        {
            Id = Guid.NewGuid(), Name = "a sub", Label = "a-sub", SpaceId = w.A.SpaceId, ParentCaId = w.A.CaId, Type = "Intermediate", IsEnabled = true,
        };
        w.Db.CertificateAuthorities.Add(intermediate);
        w.Db.SaveChanges();
        const string ca = "Admin.AdminCaController";
        var calls = new[]
        {
            Send("POST", ca, "RenewCertificate", $"/api/v1/admin/authorities/{intermediate.Id}/renew-certificate", ("caId", intermediate.Id),
                ("request", Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "Admin.AdminCaController+RenewCaCertificateRequest")))),
            Send("POST", ca, "Rekey", $"/api/v1/admin/authorities/{intermediate.Id}/rekey", ("caId", intermediate.Id),
                ("request", Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "Admin.AdminCaController+RekeyCaRequest")))),
            Send("POST", ca, "ActivateRekey", $"/api/v1/admin/authorities/{intermediate.Id}/rekey/activate", ("caId", intermediate.Id)),
            Send("POST", ca, "AbortRekey", $"/api/v1/admin/authorities/{intermediate.Id}/rekey/abort", ("caId", intermediate.Id)),
            Send("POST", ca, "Recertify", $"/api/v1/admin/authorities/{intermediate.Id}/recertify", ("caId", intermediate.Id)),
            Send("POST", ca, "CrossCertify", $"/api/v1/admin/authorities/{w.A.CaId}/cross-certify", ("caId", w.A.CaId),
                ("request", Activator.CreateInstance(ApiAssembly.TypeNamed(Ns + "Admin.AdminCaController+CrossCertifyRequest")))),
        };
        foreach (var user in new[] { w.Users["space operator"], SystemOperator(w) })
        {
            foreach (var call in calls)
            {
                var (status, body) = await SendAsync(w, user, call);
                Assert.True(status == 403, $"{call.Action}: {status} {body}");
            }
            var update = Send("PUT", ca, "UpdateCa", $"/api/v1/admin/authorities/{w.A.CaId}", ("id", w.A.CaId));
            Assert.False(await GatesAllowAsync(w, user, update));
        }
    }

    /// <summary>
    /// Every write action the API declares, with the capabilities its policies and
    /// <c>RequireCaCapability</c> filters demand. An action that declares neither decides inside.
    /// </summary>
    private static IEnumerable<(string Name, IReadOnlyList<string> Demands)> Writes()
    {
        foreach (var controller in ApiAssembly.ControllerTypes())
        {
            foreach (var method in controller.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.DeclaredOnly))
            {
                var verbs = method.GetCustomAttributes(true).OfType<Microsoft.AspNetCore.Mvc.Routing.HttpMethodAttribute>().SelectMany(a => a.HttpMethods).ToList();
                if (verbs.Count == 0 || verbs.All(v => v is "GET" or "HEAD" or "OPTIONS"))
                    continue;
                var demands = new List<string>();
                foreach (var data in controller.GetCustomAttributes(true).Concat(method.GetCustomAttributes(true)).OfType<IAuthorizeData>())
                {
                    if (data.Policy is not { } policy) continue;
                    if (PolicyDefinitions.All.TryGetValue(policy, out var p)) demands.Add(p.Capability);
                    else if (PolicyDefinitions.HeldAtSomeScope.TryGetValue(policy, out var held)) demands.Add(held);
                }
                foreach (var filter in method.GetCustomAttributes(true).Where(a => a.GetType().Name == "RequireCaCapabilityAttribute"))
                    demands.Add((string)filter.GetType().GetField("_capability", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(filter)!);
                yield return ($"{controller.Name}.{method.Name}", demands);
            }
        }
    }

    /// <summary>The controllers that change a CA or its settings: none of their writes opens to an operator's capabilities.</summary>
    private static readonly string[] CaSettingsControllers =
    [
        "AdminAcmeController", "AdminAcmeEabController", "AdminBulkReissueController", "AdminCaController", "AdminCaServiceUrlController",
        "AdminCertProfileController", "AdminCertificateTemplateController", "AdminCrlScheduleController", "AdminCtLogController",
        "AdminKerberosRealmController", "AdminLdapPublishersController", "AdminProtocolConfigController", "AdminProtocolDefaultsController",
        "AdminRequestProfileController", "AdminSigningProfileController", "AdminSshProfileController", "AdminWhitelistController",
        "AdminOidController", "AdminNotificationController", "AdminFeatureFlagController", "AdminSchedulerController", "AdminQuotaController",
    ];

    /// <summary>
    /// What the Operator role may still write, by its declared gates alone: approving, issuing,
    /// reissuing, revoking and holding certificates (a CA certificate's revocation is refused in
    /// the action), recording revoked serials and adopting certificates, signing and revoking SSH
    /// certificates, enrollment credentials, per-certificate access, self-service, and the POST
    /// routes that only read. A new write that opens to it fails here until it is weighed and added.
    /// </summary>
    private static readonly string[] OperatorWrites =
    [
        "AdminCertPermissionManagerController.DowngradePermission",
        "AdminCertPermissionManagerController.GrantManagePermission",
        "AdminCertPermissionManagerController.GrantViewPermission",
        "AdminCertPermissionManagerController.RevokeBySerial",
        "AdminCertPermissionManagerController.RevokePermission",
        "AdminCertPermissionManagerController.SetBySerial",
        "AdminCertProfileController.ValidateInheritance",
        "AdminCertSignRequestController.Approve",
        "AdminCertSignRequestController.Cancel",
        "AdminCertSignRequestController.DownloadKeyCms",
        "AdminCertSignRequestController.DownloadPkcs12",
        "AdminCertSignRequestController.Generate",
        "AdminCertSignRequestController.ParseCsr",
        "AdminCertSignRequestController.Reject",
        "AdminCertSignRequestController.UploadCsrRequest",
        "AdminCertSignRequestController.ValidateAgainstProfile",
        "AdminCertificateController.AddCertificateTag",
        "AdminCertificateController.ClearRenewalFlag",
        "AdminCertificateController.DismissExpiryWarning",
        "AdminCertificateController.ExportCertificate",
        "AdminCertificateController.RemoveCertificateTag",
        "AdminCertificateController.RenewCertificate",
        "AdminCertificateController.RestoreExpiryWarning",
        "AdminCertificateController.RetireCertificate",
        "AdminCertificateController.UndoRetireCertificate",
        "AdminEnrollmentTokenController.GenerateCmpSharedSecret",
        "AdminEnrollmentTokenController.RevokeToken",
        "AdminIssuanceController.IssueCertificate",
        "AdminIssuanceController.IssueWithServerKey",
        "AdminIssuanceController.ReissueCertId",
        "AdminIssuanceController.ReissueCertSn",
        "AdminIssuanceController.ReissueCsrId",
        "AdminPolicyController.CheckPolicy",
        "AdminRequestProfileController.ValidateInheritance",
        "AdminRevocationController.BulkRevoke",
        "AdminRevocationController.HoldByCertId",
        "AdminRevocationController.HoldByCertSerial",
        "AdminRevocationController.RevokeByCertId",
        "AdminRevocationController.RevokeByCertSerial",
        "AdminRevocationController.UnholdByCertId",
        "AdminRevocationController.UnholdByCertSerial",
        "AdminRevokedSerialController.Adopt",
        "AdminRevokedSerialController.Record",
        "AdminRevokedSerialController.RecordMany",
        "AdminRevokedSerialController.RevokeAllMissing",
        "AdminSshController.RevokeCertificate",
        "AdminSshController.SignHostKey",
        "AdminSshController.SignUserKey",
        "AdminWhitelistController.LockoutCheck",
        "UserCertSignRequestController.DownloadKeyCms",
        "UserCertSignRequestController.DownloadPkcs12",
        "UserCertSignRequestController.Generate",
        "UserCertSignRequestController.KemChallenge",
        "UserCertSignRequestController.ParseCsr",
        "UserCertSignRequestController.RequestWithServerKey",
        "UserCertSignRequestController.SubmitKemRequest",
        "UserCertSignRequestController.UploadCsrRequest",
        "UserCertSignRequestController.ValidateAgainstProfile",
        "UserCertificateController.ExportCertificate",
        "UserCertificateController.RenewCertificate",
        "UserCertificateController.RevokeOwnCertificate",
    ];

    /// <summary>POST routes of those controllers that read and change nothing.</summary>
    private static readonly string[] ReadingPosts =
    [
        "AdminCertProfileController.ValidateInheritance", "AdminRequestProfileController.ValidateInheritance", "AdminWhitelistController.LockoutCheck",
    ];

    [Fact]
    public void No_write_that_changes_a_ca_opens_to_the_operator_role()
    {
        var holds = Capabilities.OperatorTemplate.ToHashSet(StringComparer.Ordinal);
        var open = Writes().Where(w => w.Demands.Count > 0 && w.Demands.All(holds.Contains)).Select(w => w.Name).OrderBy(n => n, StringComparer.Ordinal).ToList();
        Assert.DoesNotContain(open, name => CaSettingsControllers.Contains(name.Split('.')[0]) && !ReadingPosts.Contains(name));
        Assert.Equal(OperatorWrites.OrderBy(n => n, StringComparer.Ordinal), open);
        Assert.DoesNotContain(open, name => name.Contains("Ceremony", StringComparison.Ordinal) && !name.Contains("Request", StringComparison.Ordinal));
    }
}
