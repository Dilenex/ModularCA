using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Caching.Distributed;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using ModularCA.Tests.TestUtils;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// What a reissue answers and what is shown of one that waits: every reissue route names the new
/// certificate, a held reissue is described without saying who may approve it, the requester's own
/// list shows the names the certificate gets, and the certificate's detail names the waiting request
/// only to a reader who would find it in the request list.
/// </summary>
public sealed class ReissueAnswerTests
{
    /// <summary>A reissue service that issues a self-signed replacement for whatever it is asked.</summary>
    public class IssuingReissue : DispatchProxy
    {
        public ModularCA.Database.ModularCADbContext Db { get; set; } = null!;
        public CertificateEntity? Replacement { get; private set; }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name != nameof(ICertificateReissueService.ReissueByHandAsync))
                throw new NotSupportedException(targetMethod.Name);
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var made = new CertificateRequest("CN=renamed.example", key, HashAlgorithmName.SHA256)
                .CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-1), DateTimeOffset.UtcNow.AddDays(90));
            var pem = made.ExportCertificatePem();
            Replacement = new CertificateEntity
            {
                CertificateId = Guid.NewGuid(), SerialNumber = CertificateUtil.FormatSerialNumber(CertificateUtil.ParseFromPem(pem).SerialNumber),
                SubjectDN = "CN=renamed.example", Issuer = "CN=renamed.example", Pem = pem, NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(90),
            };
            Db.Certificates.Add(Replacement);
            Db.SaveChanges();
            return Task.FromResult(new ReissueOutcome(new IssuanceResult(pem), Replacement.CertificateId, Replacement.SerialNumber, []));
        }
    }

    private static string CsrPem(string subject)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return new CertificateRequest(subject, key, HashAlgorithmName.SHA256).CreateSigningRequestPem();
    }

    /// <summary>A request on <paramref name="space"/>'s CA for CN=old.example, renamed to CN=new.example when <paramref name="renamed"/>.</summary>
    private static CertRequestEntity Request(World w, Space space, string status, bool renamed, Guid? supersedes = null, Guid? requester = null, Guid? issued = null)
    {
        var row = new CertRequestEntity
        {
            Id = Guid.NewGuid(), Subject = "CN=old.example", SubjectAlternativeNames = "[\"DNS:old.example\"]", CSR = CsrPem("CN=old.example"),
            SubjectOverrides = renamed ? "{\"CN\":\"new.example\"}" : null, KeyAlgorithm = "ECDSA", KeySize = "P-256", SignatureAlgorithm = "SHA256withECDSA",
            CertProfileId = space.SpaceProfile, SigningProfileId = space.SigningProfile, Status = status, SubmittedAt = DateTime.UtcNow,
            RequestorUserId = requester, SupersedesCertificateId = supersedes, IssuedCertificateId = issued,
        };
        w.Db.CertificateRequests.Add(row);
        w.Db.SaveChanges();
        return row;
    }

    /// <summary>
    /// Reissuing by certificate id, by serial and by request id all answer the replacement's serial
    /// number and id beside its PEM, as issuing does, so the console can name and open it.
    /// </summary>
    [Theory]
    [InlineData("id")]
    [InlineData("serial")]
    [InlineData("request")]
    public async Task Every_reissue_route_names_the_replacement(string by)
    {
        var w = new World();
        var operatorId = w.Users["space operator"];
        var original = Request(w, w.A, "Issued", renamed: false, issued: w.A.Cert);
        var proxy = DispatchProxy.Create<ICertificateReissueService, IssuingReissue>();
        var reissue = (IssuingReissue)(object)proxy;
        reissue.Db = w.Db;
        w.Services[typeof(ICertificateReissueService)] = proxy;
        w.Services[typeof(IAuditService)] = new RecordingAuditService();
        w.Services[typeof(ICertificateIssuanceService)] = DispatchProxy.Create<ICertificateIssuanceService, OneStepIssuanceTests.FakeIssuance>();
        var target = by switch { "id" => w.A.Cert.ToString(), "serial" => w.A.CertSerial, _ => original.Id.ToString() };
        await w.Cache.SetStringAsync($"mfa-stepup:{operatorId}:{StepUpOps.ReissueCert}:{target}", "totp:123456");

        var (status, body) = await SendAsync(w, operatorId, by switch
        {
            "id" => Send("POST", "Admin.AdminIssuanceController", "ReissueCertId", $"/api/v1/admin/certificates/{w.A.Cert}/reissue",
                ("certId", w.A.Cert), ("request", new ReissueCertificateRequestByCertId()), ("mfaToken", "123456")),
            "serial" => Send("POST", "Admin.AdminIssuanceController", "ReissueCertSn", $"/api/v1/admin/certificates/serial/{w.A.CertSerial}/reissue",
                ("serial", w.A.CertSerial), ("request", new ReissueCertificateRequestByCertSn { SerialNumber = w.A.CertSerial }), ("mfaToken", "123456")),
            _ => Send("POST", "Admin.AdminIssuanceController", "ReissueCsrId", $"/api/v1/admin/certificates/csr/{original.Id}/reissue",
                ("csrId", original.Id), ("request", new ReissueCertificateRequestByCsrId()), ("mfaToken", "123456")),
        });

        Assert.True(status == 200, body);
        using var answer = JsonDocument.Parse(body);
        Assert.Equal(reissue.Replacement!.SerialNumber, answer.RootElement.GetProperty("serialNumber").GetString());
        Assert.Equal(reissue.Replacement.CertificateId, answer.RootElement.GetProperty("certificateId").GetGuid());
        Assert.Equal(reissue.Replacement.Pem, answer.RootElement.GetProperty("pem").GetString());
    }

    /// <summary>The message of a held reissue does not say who may approve it: the security policy may let the requester.</summary>
    [Fact]
    public void A_held_reissue_is_described_without_naming_who_approves_it()
    {
        var message = (string)ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Admin.AdminIssuanceController")
            .GetField("ReissueAwaitsApprovalMessage", BindingFlags.Static | BindingFlags.NonPublic)!.GetRawConstantValue()!;

        Assert.Contains("waits for approval", message);
        Assert.DoesNotContain("other than you", message);
    }

    /// <summary>
    /// A requester's own list shows the names their certificate gets, whether the request waits, is
    /// decided or issued; the requested subject where nothing was changed or the stored request does
    /// not parse. It answers no key material, and nobody else's request.
    /// </summary>
    [Fact]
    public async Task My_requests_show_the_names_the_certificate_gets_and_only_my_own()
    {
        var w = new World();
        var me = w.User("requester", w.Group("requesters", w.A.SpaceId, null, Capabilities.RequesterTemplate));
        var held = Request(w, w.A, "PendingApproval", renamed: true, requester: me);
        var issued = Request(w, w.A, "Issued", renamed: true, requester: me);
        var plain = Request(w, w.A, "Pending", renamed: false, requester: me);
        var unreadable = Request(w, w.A, "Pending", renamed: true, requester: me);
        unreadable.CSR = "stub";
        var theirs = Request(w, w.A, "PendingApproval", renamed: true, requester: w.Users["space operator"]);
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, me, Get("User.UserCertSignRequestController", "GetMyRequests", "/api/v1/user/requests"));

        Assert.Equal(200, status);
        var subjects = JsonDocument.Parse(body).RootElement.EnumerateArray()
            .ToDictionary(e => e.GetProperty("Id").GetGuid(), e => e.GetProperty("SubjectDN").GetString());
        Assert.Equal("CN=new.example", subjects[held.Id]);
        Assert.Equal("CN=new.example", subjects[issued.Id]);
        Assert.Equal("CN=old.example", subjects[plain.Id]);
        Assert.Equal("CN=old.example", subjects[unreadable.Id]);
        Assert.False(subjects.ContainsKey(theirs.Id));
        Assert.DoesNotContain("CERTIFICATE REQUEST", body);
        Assert.DoesNotContain("SubjectOverrides", body);
    }

    /// <summary>
    /// A request whose subject was not changed is answered with its stored subject and its CSR is not
    /// read: here the CSR names another subject, and the answer does not follow it. One with only its
    /// SANs changed is such a request.
    /// </summary>
    [Theory]
    [InlineData("Pending", null)]
    [InlineData("PendingApproval", "[\"DNS:new.example\"]")]
    [InlineData("Issued", null)]
    public async Task My_request_with_its_subject_unchanged_is_answered_without_its_csr(string status, string? sanOverrides)
    {
        var w = new World();
        var me = w.User("requester", w.Group("requesters", w.A.SpaceId, null, Capabilities.RequesterTemplate));
        var plain = Request(w, w.A, status, renamed: false, requester: me);
        plain.Subject = "CN=stored.example";
        plain.SanOverrides = sanOverrides;
        w.Db.SaveChanges();

        var (code, body) = await SendAsync(w, me, Get("User.UserCertSignRequestController", "GetMyRequests", "/api/v1/user/requests"));

        Assert.Equal(200, code);
        Assert.Equal("CN=stored.example", Assert.Single(JsonDocument.Parse(body).RootElement.EnumerateArray()).GetProperty("SubjectDN").GetString());
    }

    private static async Task<PendingReissueInfo?> PendingReissueSeenBy(World w, Guid userId, Space space)
    {
        var returned = await InvokeAsync(w, userId, Get("Admin.AdminCertificateController", "GetCertificateInfo",
            $"/api/v1/admin/certificates/{space.CertSerial}", ("serial", space.CertSerial)));
        return Assert.IsType<CertificateInfoModel>(Assert.IsType<Microsoft.AspNetCore.Mvc.OkObjectResult>(returned).Value).PendingReissue;
    }

    /// <summary>
    /// The certificate's detail names the reissue that waits to replace it, with the subject to be
    /// issued, while the request may still be issued, and nothing once it is rejected, canceled or issued.
    /// </summary>
    [Theory]
    [InlineData("PendingApproval", true)]
    [InlineData("PartiallyApproved", true)]
    [InlineData("Approved", true)]
    [InlineData("Rejected", false)]
    [InlineData("Cancelled", false)]
    [InlineData("Issued", false)]
    public async Task The_certificate_detail_names_a_waiting_reissue(string status, bool shown)
    {
        var w = new World();
        var waiting = Request(w, w.A, status, renamed: true, supersedes: w.A.Cert);

        var seen = await PendingReissueSeenBy(w, w.Users["CA-X auditor"], w.A);

        if (!shown)
        {
            Assert.Null(seen);
            return;
        }
        Assert.Equal(waiting.Id, seen!.RequestId);
        Assert.Equal(status, seen.Status);
        Assert.Equal("CN=new.example", seen.SubjectName);
    }

    /// <summary>
    /// A reader of the certificate who may not see the request is told nothing of it: here the
    /// reissue moves to another space's CA, on which the reader holds nothing.
    /// </summary>
    [Fact]
    public async Task A_reader_who_may_not_see_the_waiting_request_is_not_told_of_it()
    {
        var w = new World();
        Request(w, w.B, "PendingApproval", renamed: true, supersedes: w.A.Cert);

        Assert.Null(await PendingReissueSeenBy(w, w.Users["CA-X auditor"], w.A));
        Assert.Null(await PendingReissueSeenBy(w, w.Users["space operator"], w.A));
    }
}
