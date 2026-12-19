using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Issuance;
using ModularCA.Tests.Roles;
using Xunit;
using static ModularCA.Tests.Api.SpaceIsolationMatrixTests;

namespace ModularCA.Tests.Api;

/// <summary>
/// A request the system wrote for one of its own certificates (flagged
/// <see cref="CertRequestEntity.IsInfrastructureCert"/>) is never approved, issued, rejected or
/// canceled by a person: the console's issue, approve, reject and cancel endpoints refuse it outright with 409 and
/// <see cref="ErrorCodes.CaServiceCertificateReissue"/>, under an ordinary leaf profile too, and
/// write nothing. The request list, the only place the console finds requests to approve or issue,
/// does not show such a row. An unflagged request under the same profile is not refused by this.
/// </summary>
public sealed class ServiceRequestRowRefusalTests
{
    private static CertRequestEntity Row(World w, string status, bool flagged) => new()
    {
        Id = Guid.NewGuid(), Subject = "CN=responder.example.com", SubjectAlternativeNames = "[]", CSR = "stub", KeyAlgorithm = "ECDSA", KeySize = "P-256",
        SignatureAlgorithm = "SHA256withECDSA", CertProfileId = w.A.SpaceProfile, SigningProfileId = w.A.SigningProfile,
        Status = status, SubmittedAt = DateTime.UtcNow.AddDays(-2), IsInfrastructureCert = flagged,
    };

    private static async Task<string> Outcome(World w, Guid user, Call call)
    {
        try
        {
            var (status, body) = await SendAsync(w, user, call, skipPolicy: true);
            return $"{status} {body}";
        }
        catch (Exception ex)
        {
            return $"{ex.GetType().Name}: {ex.Message}";
        }
    }

    private static Call Approve(Guid id) => Send("POST", "Admin.AdminCertSignRequestController", "Approve", $"/api/v1/admin/requests/{id}/approve",
        ("id", id), ("request", Activator.CreateInstance(ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Admin.ApproveCsrRequest", throwOnError: true)!)));

    private static Call Issue(Guid id) => Send("POST", "Admin.AdminIssuanceController", "IssueCertificate", "/api/v1/admin/certificates/issue",
        ("req", new IssueCertificateRequest { CsrId = id }));

    private static Call Reject(Guid id) => Send("POST", "Admin.AdminCertSignRequestController", "Reject", $"/api/v1/admin/requests/{id}/reject",
        ("id", id), ("request", Activator.CreateInstance(ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Admin.RejectCsrRequest", throwOnError: true)!)));

    private static Call Cancel(Guid id) => Send("POST", "Admin.AdminCertSignRequestController", "Cancel", $"/api/v1/admin/requests/{id}/cancel",
        ("id", id), ("request", Activator.CreateInstance(ApiAssembly.Instance.GetType("ModularCA.API.Controllers.v1.Admin.CancelCsrRequest", throwOnError: true)!)));

    [Fact]
    public async Task A_flagged_row_is_neither_approved_nor_issued_and_nothing_is_written()
    {
        var w = new World();
        var approved = Row(w, "Approved", flagged: true);
        var pending = Row(w, "Pending", flagged: true);
        w.Db.CertificateRequests.AddRange(approved, pending);
        w.Db.SaveChanges();
        var certificates = w.Db.Certificates.Count();
        var refusal = CaServiceCertificates.ServiceRequestRefusal();
        Assert.Equal(409, refusal.Status);
        Assert.Equal(ErrorCodes.CaServiceCertificateReissue, refusal.Code);

        foreach (var user in new[] { "space admin", "space operator" })
        {
            foreach (var (what, outcome) in new[]
                     {
                         ("issue", await Outcome(w, w.Users[user], Issue(approved.Id))),
                         ("approve", await Outcome(w, w.Users[user], Approve(pending.Id))),
                         ("reject", await Outcome(w, w.Users[user], Reject(pending.Id))),
                         ("cancel", await Outcome(w, w.Users[user], Cancel(approved.Id))),
                     })
            {
                Assert.True(outcome.Contains(nameof(ResourceConflictException)) && outcome.Contains(refusal.Message), $"{what} as {user}: {outcome}");
            }
        }

        Assert.Equal(certificates, w.Db.Certificates.Count());
        Assert.Null(w.Db.CertificateRequests.Single(r => r.Id == approved.Id).IssuedCertificateId);
        Assert.Equal("Approved", w.Db.CertificateRequests.Single(r => r.Id == approved.Id).Status);
        var stillPending = w.Db.CertificateRequests.Single(r => r.Id == pending.Id);
        Assert.Equal("Pending", stillPending.Status);
        Assert.Equal(0, stillPending.ApprovalCount);
        Assert.Empty(w.Db.CsrApprovals.Where(a => a.CertRequestId == pending.Id));
    }

    [Fact]
    public async Task The_request_list_the_console_acts_from_does_not_show_a_flagged_row()
    {
        var w = new World();
        var flagged = Row(w, "Approved", flagged: true);
        var person = Row(w, "Pending", flagged: false);
        w.Db.CertificateRequests.AddRange(flagged, person);
        w.Db.SaveChanges();

        var (status, body) = await SendAsync(w, w.Users["space admin"], Get("Admin.AdminCertSignRequestController", "RetrievePendingRequests", "/api/v1/admin/requests"));

        Assert.Equal(200, status);
        Assert.Contains(person.Id.ToString(), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(flagged.Id.ToString(), body, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task An_unflagged_request_under_the_same_profile_is_not_refused_by_it()
    {
        var w = new World();
        var person = Row(w, "Pending", flagged: false);
        w.Db.CertificateRequests.Add(person);
        w.Db.SaveChanges();
        var message = CaServiceCertificates.ServiceRequestRefusal().Message;

        Assert.DoesNotContain(message, await Outcome(w, w.Users["space admin"], Approve(person.Id)));
        Assert.DoesNotContain(message, await Outcome(w, w.Users["space admin"], Issue(person.Id)));
        Assert.DoesNotContain(message, await Outcome(w, w.Users["space admin"], Reject(person.Id)));
    }
}
