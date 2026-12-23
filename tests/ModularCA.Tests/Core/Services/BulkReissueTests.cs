using System.Reflection;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.BulkReissue;
using ModularCA.Database;
using ModularCA.Shared.Authorization;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Modes;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.PostQuantum;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// The bulk reissue (roadmap Q1.5) over the real issuance world: an in-memory database, the
/// in-process signer, the product's CA creation, issuance, quota, profile and revocation
/// services. The CRL service, which needs a relational database, is a recorder.
/// </summary>
public sealed class BulkReissueTests
{
    private static readonly BulkReissueActor Alice = new(Guid.NewGuid(), "alice", "203.0.113.7");

    [Fact]
    public async Task A_plan_to_the_same_ca_sorts_every_certificate_and_writes_nothing_but_its_own_rows()
    {
        var lane = await Lane.CreateAsync();
        var first = await lane.IssueAsync(lane.Source, "one.example.test");
        var second = await lane.IssueAsync(lane.Source, "two.example.test", algorithm: "RSA", profileId: lane.SecondProfileId);
        var third = await lane.IssueAsync(lane.Source, "three.example.test", algorithm: Pq.MlDsa65);
        var unheld = await lane.IssueUnheldAsync(lane.Source, "CN=device-7");
        var infrastructure = lane.InfrastructureOf(lane.Source);
        Assert.NotEmpty(infrastructure);
        var before = lane.Footprint();
        // The signer records every signature it makes, so a count that stands still means it was not asked.
        Assert.True(before.SignerRecords >= 4, $"The signer recorded {before.SignerRecords} signature(s).");

        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());

        Assert.Equal(BulkReissueStates.Planned, plan.State);
        Assert.Equal(lane.Source.Id, plan.TargetCaId);
        Assert.Null(plan.TargetSigningProfileId);
        Assert.Equal(4 + infrastructure.Count, plan.Selected);
        Assert.Equal((3, infrastructure.Count, 1), (plan.WouldReissue, plan.PlanRefused, plan.LeftToClient));
        var rows = lane.Rows(plan.Id);
        Assert.All(new[] { first, second, third }, c => Assert.Equal((BulkReissuePlanOutcomes.WouldReissue, null), (rows[c.CertificateId].Plan, rows[c.CertificateId].PlanReason)));
        Assert.Equal((BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.NoHolderAccount), (rows[unheld.CertificateId].Plan, rows[unheld.CertificateId].PlanReason));
        Assert.All(infrastructure, id => Assert.Equal((BulkReissuePlanOutcomes.Refused, BulkReissueReasons.CaOrInfrastructure), (rows[id].Plan, rows[id].PlanReason)));

        var totals = BulkReissueService.ReadTotals(plan.PlanTotalsJson);
        Assert.Equal(3, totals.ByOutcome[BulkReissuePlanOutcomes.WouldReissue]);
        Assert.Equal(1, totals.ByReason[BulkReissueReasons.NoHolderAccount]);
        Assert.Equal(infrastructure.Count, totals.ByReason[BulkReissueReasons.CaOrInfrastructure]);
        var second2 = Assert.Single(totals.ByProfile, p => p.CertProfileId == lane.SecondProfileId);
        Assert.Equal(("Second Leaf", 1, 1), (second2.Name, second2.Selected, second2.WouldReissue));
        Assert.Equal(plan.Selected, totals.ByProfile.Sum(p => p.Selected));
        Assert.Equal([lane.SigningProfileOf(lane.Source).Id], totals.SigningProfileIds);

        // The dry run signed, stored, reserved, revoked and audited nothing, and raised no alert.
        Assert.Equal(before, lane.Footprint());
        Assert.Equal([AuditActionType.BulkReissuePlanned], lane.Audit.Entries.Select(e => e.Action));
        Assert.Empty(lane.Notifications.Sent);
    }

    [Theory]
    [InlineData(Pq.MlDsa65)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    public async Task A_run_to_a_post_quantum_ca_reissues_exactly_what_the_plan_would_under_the_new_ca_over_the_same_keys(string targetAlgorithm)
    {
        var lane = await Lane.CreateAsync();
        var target = await lane.CreateHierarchyAsync($"PQ {targetAlgorithm}", targetAlgorithm);
        var leaves = new[]
        {
            await lane.IssueAsync(lane.Source, "one.example.test"),
            await lane.IssueAsync(lane.Source, "two.example.test", algorithm: "RSA"),
            await lane.IssueAsync(lane.Source, "three.example.test", algorithm: Pq.MlDsa65),
        };
        var unheld = await lane.IssueUnheldAsync(lane.Source, "CN=device-7");

        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { TargetCaId = target.Id });
        Assert.Equal(lane.SigningProfileOf(target).Id, plan.TargetSigningProfileId);
        Assert.Equal(3, plan.WouldReissue);
        var issuedBefore = lane.Footprint().Certificates;

        var run = await lane.RunAsync(plan.Id);

        Assert.Equal(BulkReissueStates.Completed, run.State);
        Assert.Equal((3, 0, 0, 0), (run.Reissued, run.RunRefused, run.Skipped, run.Failed));
        Assert.Equal(issuedBefore + 3, lane.Footprint().Certificates);
        var rows = lane.Rows(plan.Id);
        var targetCertificate = lane.CertificateOf(target.CertificateId!.Value);
        foreach (var leaf in leaves)
        {
            var row = rows[leaf.CertificateId];
            Assert.Equal(BulkReissueRunOutcomes.Reissued, row.Outcome);
            var replacement = lane.Row(row.NewCertificateId!.Value);
            Assert.Equal(target.CertificateId, replacement.IssuerCertificateId);
            Assert.Equal(lane.SigningProfileOf(target).Id, replacement.SigningProfileId);
            var parsed = CertificateUtil.ParseFromPem(replacement.Pem);
            SignatureVerification.VerifyCertificate(parsed, KeyCodec.PublicKeyOf(targetCertificate));
            Assert.Equal(CertificateUtil.ParseFromPem(leaf.Pem).CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded(),
                parsed.CertificateStructure.SubjectPublicKeyInfo.GetDerEncoded());
            Assert.Equal(leaf.SubjectDN, replacement.SubjectDN);

            // The predecessor is marked and kept: the plan did not ask for it to be revoked.
            var old = lane.Row(leaf.CertificateId);
            Assert.True(old.IsReissued);
            Assert.False(old.Revoked);
            // The link the single reissue writes: a request row that names what it renews.
            using var db = lane.W.World.OpenDb();
            var link = Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == leaf.CertificateId));
            Assert.Equal(replacement.CertificateId, link.IssuedCertificateId);
            // The request rows follow the certificate to the target CA's signing profile.
            Assert.All(db.CertificateRequests.Where(r => r.IssuedCertificateId == replacement.CertificateId),
                r => Assert.Equal(lane.SigningProfileOf(target).Id, r.SigningProfileId));
        }
        Assert.Null(rows[unheld.CertificateId].Outcome);
        Assert.False(lane.Row(unheld.CertificateId).IsReissued);

        // One CertificateIssued by issuance and one CertificateReissued naming who started the run, for each.
        Assert.Equal(3, lane.IssuanceAudit.Entries.Count(e => e.Action == AuditActionType.CertificateIssued) - lane.IssuedAuditsBeforeRun);
        // Each names the requesting account by its username, not by its id alone.
        Assert.All(lane.IssuanceAudit.Scoped.Where(e => e.Action == AuditActionType.CertificateIssued && e.ActorUserId == lane.Holder.Id),
            e => Assert.Equal("holder", e.ActorUsername));
        Assert.Contains(lane.IssuanceAudit.Scoped, e => e.Action == AuditActionType.CertificateIssued && e.ActorUserId == lane.Holder.Id);
        Assert.DoesNotContain(lane.IssuanceAudit.Scoped, e => e.Action == AuditActionType.CertificateIssued && e.ActorUserId == null && e.ActorUsername != null);
        Assert.Equal(3, lane.Audit.Entries.Count(e => e.Action == AuditActionType.CertificateReissued));
        Assert.Equal([AuditActionType.BulkReissuePlanned, AuditActionType.BulkReissueStarted, AuditActionType.BulkReissueFinished],
            lane.Audit.Entries.Where(e => e.Action.StartsWith("BulkReissue", StringComparison.Ordinal)).Select(e => e.Action));
    }

    [Fact]
    public async Task Every_refusal_reason_is_produced_by_its_own_check_and_counted_once()
    {
        var lane = await Lane.CreateAsync();
        // The target admits ECDSA and ML-DSA-65 subject keys, names under .corp.example.test only, and has a quota.
        var target = await lane.CreateHierarchyAsync("Constrained", Pq.MlDsa65, permitted: "[\"DNS:.corp.example.test\"]");
        var targetSigning = lane.SigningProfileOf(target);
        targetSigning.AllowedAlgorithms = "[\"ECDSA\",\"ML-DSA-65\"]";
        lane.W.Db.SaveChanges();
        lane.W.Config.CertPolicy = new CertPolicyConfig { ForbiddenAlgorithms = ["EndEntity:ML-DSA-65"], AlgorithmSunsetRules = [] };
        lane.W.EnforceConfiguredPolicy();

        var passes = new[]
        {
            await lane.IssueAsync(lane.Source, "a.corp.example.test"),
            await lane.IssueAsync(lane.Source, "b.corp.example.test"),
        };
        var expected = new Dictionary<Guid, (string Plan, string Reason)>();
        void Expect(CertificateEntity certificate, string plan, string reason) => expected[certificate.CertificateId] = (plan, reason);

        // Left to the client.
        var acme = await lane.IssueAsync(lane.Source, "acme.corp.example.test");
        lane.W.Db.AcmeOrders.Add(new AcmeOrderEntity { AccountId = Guid.NewGuid(), CertificateId = acme.CertificateId });
        Expect(acme, BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.EnrolledByProtocol);
        var signIn = await lane.IssueAsync(lane.Source, "signin.corp.example.test");
        lane.W.Db.MtlsCredentials.Add(new MtlsCredentialEntity
        {
            UserId = lane.Holder.Id, CertificateId = signIn.CertificateId, SigningCaId = lane.Source.Id,
            Thumbprint = "AA", SerialNumber = signIn.SerialNumber, ExpiresAt = signIn.NotAfter,
        });
        Expect(signIn, BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.SignInCredential);
        Expect(await lane.IssueUnheldAsync(lane.Source, "CN=unheld.corp.example.test"), BulkReissuePlanOutcomes.LeftToClient, BulkReissueReasons.NoHolderAccount);

        // Refused by a rule of the bulk reissue.
        var adopted = await lane.IssueAsync(lane.Source, "adopted.corp.example.test");
        lane.W.Db.CertificateRequests.RemoveRange(lane.W.Db.CertificateRequests.Where(r => r.IssuedCertificateId == adopted.CertificateId));
        Expect(adopted, BulkReissuePlanOutcomes.Refused, BulkReissueReasons.NoStoredRequest);
        var approvalProfile = lane.AddProfile("Approved Leaf");
        lane.W.Db.RequestProfiles.Add(new RequestProfileEntity { Name = "needs approval", DefaultCertProfileId = approvalProfile, RequireApproval = true });
        Expect(await lane.IssueAsync(lane.Source, "approval.corp.example.test", profileId: approvalProfile), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.RequiresApproval);
        var deniedProfile = lane.AddProfile("Denied Leaf");
        Expect(await lane.IssueAsync(lane.Source, "denied.corp.example.test", profileId: deniedProfile), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.ProfileUseDenied);

        // Refused by issuance, each by a different check.
        var retired = await lane.IssueAsync(lane.Source, "retired.corp.example.test");
        lane.W.Db.Certificates.Single(c => c.CertificateId == retired.CertificateId).RetiredAt = DateTime.UtcNow;
        Expect(retired, BulkReissuePlanOutcomes.Refused, BulkReissueReasons.Retired);
        var boundProfile = lane.AddProfile("Bound Leaf", p => { p.SpaceId = lane.W.SpaceId; p.CertificateAuthorityId = lane.Source.Id; });
        Expect(await lane.IssueAsync(lane.Source, "bound.corp.example.test", profileId: boundProfile), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.ProfileNotAtTarget);
        var movedProfile = lane.AddProfile("Moved Leaf");
        var moved = await lane.IssueAsync(lane.Source, "moved.corp.example.test", profileId: movedProfile);
        lane.W.Db.CertProfiles.Single(p => p.Id == movedProfile).SpaceId = lane.W.World.SpaceB;
        Expect(moved, BulkReissuePlanOutcomes.Refused, BulkReissueReasons.DifferentSpace);
        var boundRequestProfile = new RequestProfileEntity { Name = "bound to the old CA", CertificateAuthorityId = lane.Source.Id };
        lane.W.Db.RequestProfiles.Add(boundRequestProfile);
        lane.W.Db.SaveChanges();
        Expect(await lane.IssueAsync(lane.Source, "rp.corp.example.test", requestProfileId: boundRequestProfile.Id), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.RequestProfile);
        Expect(await lane.IssueAsync(lane.Source, "rsa.corp.example.test", algorithm: "RSA"), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.KeyNotAllowed);
        Expect(await lane.IssueAsync(lane.Source, "pq.corp.example.test", algorithm: Pq.MlDsa65, beforePolicy: true), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.AlgorithmPolicy);
        Expect(await lane.IssueAsync(lane.Source, "outside.example.test"), BulkReissuePlanOutcomes.Refused, BulkReissueReasons.NameConstraints);
        lane.W.Db.SaveChanges();

        // Room for one of the two that pass everything: the other is refused for the quota.
        var quota = new QuotaService(lane.W.Db, new RecordingAlertService(), NullLogger<QuotaService>.Instance);
        lane.SetQuota(target, (await quota.CheckQuotaAsync(target.Id)).IssuedCount + 1);
        var before = lane.Footprint();

        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { TargetCaId = target.Id }, deniedCertProfiles: [deniedProfile]);

        var rows = lane.Rows(plan.Id);
        Assert.All(expected, e => Assert.Equal((e.Value.Plan, (string?)e.Value.Reason), (rows[e.Key].Plan, rows[e.Key].PlanReason)));
        Assert.Equal("ACME", rows[acme.CertificateId].Detail);
        var passed = passes.Select(p => rows[p.CertificateId]).ToList();
        Assert.Single(passed, r => r.Plan == BulkReissuePlanOutcomes.WouldReissue);
        Assert.Single(passed, r => r.Plan == BulkReissuePlanOutcomes.Refused && r.PlanReason == BulkReissueReasons.Quota);

        var totals = BulkReissueService.ReadTotals(plan.PlanTotalsJson);
        var infrastructure = lane.InfrastructureOf(lane.Source).Count;
        Assert.Equal(infrastructure, totals.ByReason[BulkReissueReasons.CaOrInfrastructure]);
        foreach (var reason in expected.Values.Select(v => v.Reason).Append(BulkReissueReasons.Quota))
            Assert.Equal(1, totals.ByReason[reason]);
        Assert.Equal((1, 3, expected.Count - 3 + 1 + infrastructure), (plan.WouldReissue, plan.LeftToClient, plan.PlanRefused));
        // The stored totals are the rows, counted.
        Assert.Equal(rows.Values.Where(r => r.PlanReason != null).GroupBy(r => r.PlanReason!).ToDictionary(g => g.Key, g => g.Count()), totals.ByReason);
        Assert.Equal(before, lane.Footprint());
        Assert.Empty(lane.Alerts.Raised);
    }

    [Fact]
    public async Task A_target_that_cannot_issue_refuses_every_certificate_as_the_issuance_guard_would()
    {
        var lane = await Lane.CreateAsync();
        var target = await lane.CreateHierarchyAsync("Disabled", Pq.MlDsa65);
        var leaf = await lane.IssueAsync(lane.Source, "one.example.test");
        lane.W.Db.CertificateAuthorities.Single(c => c.Id == target.Id).IsEnabled = false;
        lane.W.Db.SaveChanges();

        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { TargetCaId = target.Id });

        Assert.Equal(0, plan.WouldReissue);
        Assert.Equal(BulkReissueReasons.TargetCaUnusable, lane.Rows(plan.Id)[leaf.CertificateId].PlanReason);
        var ex = await Assert.ThrowsAsync<ResourceConflictException>(() => lane.Service.StartRunAsync(plan.Id, Alice));
        Assert.Equal(ErrorCodes.BulkReissuePlanState, ex.Code);
    }

    /// <summary>A target stopped from above (its root disabled) is refused as one disabled on its own is.</summary>
    [Fact]
    public async Task A_target_beneath_a_disabled_root_refuses_every_certificate()
    {
        var lane = await Lane.CreateAsync();
        var target = await lane.CreateHierarchyAsync("Stopped", Pq.MlDsa65);
        var leaf = await lane.IssueAsync(lane.Source, "one.example.test");
        lane.W.Db.CertificateAuthorities.Single(c => c.Id == target.ParentCaId).IsEnabled = false;
        lane.W.Db.SaveChanges();

        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { TargetCaId = target.Id });

        Assert.Equal(0, plan.WouldReissue);
        Assert.Equal(BulkReissueReasons.TargetCaUnusable, lane.Rows(plan.Id)[leaf.CertificateId].PlanReason);
    }

    [Fact]
    public async Task What_changed_after_the_plan_is_skipped_and_reported_and_the_rest_is_reissued()
    {
        var lane = await Lane.CreateAsync();
        var stays = await lane.IssueAsync(lane.Source, "stays.example.test");
        var revoked = await lane.IssueAsync(lane.Source, "revoked.example.test");
        var expired = await lane.IssueAsync(lane.Source, "expired.example.test");
        var reissued = await lane.IssueAsync(lane.Source, "reissued.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        Assert.Equal(4, plan.WouldReissue);

        await lane.Revocation.RevokeCertificateAsync(revoked.CertificateId, null, RevocationReason.KeyCompromise);
        lane.W.Db.ChangeTracker.Clear();
        lane.W.Db.Certificates.Single(c => c.CertificateId == expired.CertificateId).NotAfter = DateTime.UtcNow.AddMinutes(-1);
        lane.W.Db.SaveChanges();
        await lane.W.Issuance.ReissueCertificateAsync(reissued.CertificateId, null, null, null, null);
        lane.W.Db.ChangeTracker.Clear();
        // The one somebody reissued by hand predates the run: its link row is older than the run's start.
        foreach (var link in lane.W.Db.CertificateRequests.Where(r => r.RenewalOfCertificateId == reissued.CertificateId))
            link.SubmittedAt = DateTime.UtcNow.AddMinutes(-5);
        lane.W.Db.SaveChanges();
        var certificatesBefore = lane.Footprint().Certificates;

        var run = await lane.RunAsync(plan.Id);

        Assert.Equal((1, 0, 3, 0), (run.Reissued, run.RunRefused, run.Skipped, run.Failed));
        var rows = lane.Rows(plan.Id);
        Assert.Equal(BulkReissueRunOutcomes.Reissued, rows[stays.CertificateId].Outcome);
        Assert.Equal((BulkReissueRunOutcomes.Skipped, BulkReissueReasons.Revoked), (rows[revoked.CertificateId].Outcome, rows[revoked.CertificateId].Reason));
        Assert.Equal((BulkReissueRunOutcomes.Skipped, BulkReissueReasons.Expired), (rows[expired.CertificateId].Outcome, rows[expired.CertificateId].Reason));
        Assert.Equal((BulkReissueRunOutcomes.Skipped, BulkReissueReasons.AlreadyReissued), (rows[reissued.CertificateId].Outcome, rows[reissued.CertificateId].Reason));
        Assert.Equal(certificatesBefore + 1, lane.Footprint().Certificates);
        var report = BulkReissueService.ReadTotals(run.RunTotalsJson);
        Assert.Equal(new Dictionary<string, int> { [BulkReissueRunOutcomes.Reissued] = 1, [BulkReissueRunOutcomes.Skipped] = 3 }, report.ByOutcome);
        Assert.Equal(new Dictionary<string, int> { [BulkReissueReasons.Revoked] = 1, [BulkReissueReasons.Expired] = 1, [BulkReissueReasons.AlreadyReissued] = 1 }, report.ByReason);
    }

    [Fact]
    public async Task A_profile_that_requires_approval_is_never_issued_by_a_run_even_when_it_began_to_after_the_plan()
    {
        var lane = await Lane.CreateAsync();
        var profile = lane.AddProfile("Later Approved");
        var leaf = await lane.IssueAsync(lane.Source, "approval.example.test", profileId: profile);
        var other = await lane.IssueAsync(lane.Source, "other.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        Assert.Equal(2, plan.WouldReissue);

        lane.W.Db.RequestProfiles.Add(new RequestProfileEntity { Name = "now needs approval", DefaultCertProfileId = profile, RequireApproval = true });
        lane.W.Db.SaveChanges();
        var run = await lane.RunAsync(plan.Id);

        var rows = lane.Rows(plan.Id);
        Assert.Equal((BulkReissueRunOutcomes.Refused, BulkReissueReasons.RequiresApproval), (rows[leaf.CertificateId].Outcome, rows[leaf.CertificateId].Reason));
        Assert.False(lane.Row(leaf.CertificateId).IsReissued);
        Assert.Equal(BulkReissueRunOutcomes.Reissued, rows[other.CertificateId].Outcome);
        Assert.Equal((1, 1), (run.Reissued, run.RunRefused));
    }

    /// <summary>
    /// A certificate whose profile came, after the plan, to require a longer validity than its
    /// reissue gets is refused (not failed): issuance refuses the validity as a request error.
    /// </summary>
    [Fact]
    public async Task A_validity_the_profile_no_longer_allows_is_a_refused_item_not_a_failed_one()
    {
        var lane = await Lane.CreateAsync();
        var profile = lane.AddProfile("Later Longer Minimum");
        var leaf = await lane.IssueAsync(lane.Source, "minimum.example.test", profileId: profile);
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());

        lane.W.Db.CertProfiles.Single(p => p.Id == profile).ValidityPeriodMin = "P20Y";
        lane.W.Db.SaveChanges();
        await lane.RunAsync(plan.Id);

        var row = lane.Rows(plan.Id)[leaf.CertificateId];
        Assert.Equal(BulkReissueRunOutcomes.Refused, row.Outcome);
        Assert.NotEqual(BulkReissueReasons.Error, row.Reason);
        Assert.False(lane.Row(leaf.CertificateId).IsReissued);
    }

    /// <summary>
    /// A certificate whose profile came to list time stamping, so the system keeps it for its own
    /// certificates, is refused: by the plan when it already had, and by the run when it changed
    /// after the plan. Either way it is reported under CaOrInfrastructure, not reissued, and a run
    /// is not tried again.
    /// </summary>
    [Fact]
    public async Task A_certificate_under_a_profile_that_became_a_service_profile_is_refused_by_the_plan_or_the_run()
    {
        var lane = await Lane.CreateAsync();
        var profile = lane.AddProfile("Later Timestamping");
        var leaf = await lane.IssueAsync(lane.Source, "stamper.example.test", profileId: profile);
        var other = await lane.IssueAsync(lane.Source, "other.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        Assert.Equal(2, plan.WouldReissue);

        lane.W.Db.CertProfiles.Single(p => p.Id == profile).ExtendedKeyUsages = "[\"1.3.6.1.5.5.7.3.8\"]";
        lane.W.Db.SaveChanges();
        var run = await lane.RunAsync(plan.Id);

        var rows = lane.Rows(plan.Id);
        Assert.Equal((BulkReissueRunOutcomes.Refused, BulkReissueReasons.CaOrInfrastructure), (rows[leaf.CertificateId].Outcome, rows[leaf.CertificateId].Reason));
        Assert.False(lane.Row(leaf.CertificateId).IsReissued);
        Assert.Equal(BulkReissueRunOutcomes.Reissued, rows[other.CertificateId].Outcome);
        Assert.Equal((1, 1), (run.Reissued, run.RunRefused));

        var second = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        Assert.Equal(BulkReissueReasons.CaOrInfrastructure, lane.Rows(second.Id)[leaf.CertificateId].PlanReason);
    }

    [Fact]
    public async Task A_target_in_another_space_or_one_that_is_no_issuing_ca_is_refused_before_anything_is_planned()
    {
        var lane = await Lane.CreateAsync();
        var elsewhere = await lane.W.Creation.CreateRootAsync("Other Space Root", "Example Lab", null, null, null, "US", "ECDSA", 256, 5, null, lane.W.World.SpaceB);

        var outside = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = elsewhere.Id }, Alice));
        Assert.Equal(ErrorCodes.ReissueTargetOutsideSpace, outside.Code);

        var unknown = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest { TargetCaId = Guid.NewGuid() }, Alice));
        Assert.Equal(ErrorCodes.ReissueTargetUnusable, unknown.Code);

        var foreignProfile = await Assert.ThrowsAsync<ConfigurationValidationException>(
            () => lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest { TargetSigningProfileId = lane.SigningProfileOf(lane.Root).Id }, Alice));
        Assert.Equal(ErrorCodes.ReissueTargetUnusable, foreignProfile.Code);

        await Assert.ThrowsAsync<ResourceNotFoundException>(() => lane.Service.CreatePlanAsync(Guid.NewGuid(), new BulkReissuePlanRequest(), Alice));
        await Assert.ThrowsAsync<InvalidRequestException>(
            () => lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest { Filters = new BulkReissueFilters { KeyFamily = "quantum" } }, Alice));
        Assert.Empty(lane.W.Db.BulkReissueRuns);
        Assert.Empty(lane.Audit.Entries);
    }

    [Fact]
    public async Task Superseded_certificates_are_revoked_quietly_and_the_crl_is_regenerated_once()
    {
        var lane = await Lane.CreateAsync();
        var leaves = new[]
        {
            await lane.IssueAsync(lane.Source, "one.example.test"),
            await lane.IssueAsync(lane.Source, "two.example.test"),
            await lane.IssueAsync(lane.Source, "three.example.test"),
        };
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { RevokeSuperseded = true });

        var run = await lane.RunAsync(plan.Id);

        Assert.Equal(3, run.Reissued);
        Assert.All(leaves, leaf =>
        {
            var old = lane.Row(leaf.CertificateId);
            Assert.True(old.Revoked);
            Assert.Equal(nameof(RevocationReason.Superseded), old.RevocationReason);
        });
        Assert.All(lane.Rows(plan.Id).Values.Where(r => r.NewCertificateId != null), r => Assert.False(lane.Row(r.NewCertificateId!.Value).Revoked));
        // Three revocations, no revocation notification, one CRL for all of them, at the end.
        Assert.DoesNotContain(lane.Notifications.Sent, n => n.Kind == "CertRevoked");
        Assert.Equal([lane.Source.CertificateId!.Value], lane.Crl.Generated);
        Assert.Null(run.CrlPendingSince);
        Assert.Equal(3, lane.Audit.Entries.Count(e => e.Action == AuditActionType.CertificateRevoked));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Holders_are_notified_only_when_the_plan_asks_and_administrators_get_one_summary(bool notify)
    {
        var lane = await Lane.CreateAsync();
        await lane.IssueAsync(lane.Source, "one.example.test");
        await lane.IssueAsync(lane.Source, "two.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { NotifyHolders = notify, RevokeSuperseded = true });

        await lane.RunAsync(plan.Id);

        var holders = lane.Notifications.Sent.Where(n => n.Kind == "HolderReissued").ToList();
        Assert.Equal(notify ? 2 : 0, holders.Count);
        Assert.All(holders, n => Assert.Equal(lane.Holder.Email, n.To));
        var summary = Assert.Single(lane.Notifications.Sent, n => n.Kind == "BulkReissueFinished");
        Assert.Contains("2 reissued", summary.Text);
        Assert.Equal(holders.Count + 1, lane.Notifications.Sent.Count);
    }

    [Fact]
    public async Task An_interrupted_run_continues_from_its_rows_and_issues_nothing_twice()
    {
        var lane = await Lane.CreateAsync();
        var leaves = new List<CertificateEntity>();
        for (var i = 0; i < 4; i++)
            leaves.Add(await lane.IssueAsync(lane.Source, $"leaf{i}.example.test"));
        // One a minute, so the pause after each certificate is always taken, however slow the machine.
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { RevokeSuperseded = true, CertificatesPerMinute = 1 });
        await lane.Service.StartRunAsync(plan.Id, Alice);

        // The process stops after the first certificate of the step.
        using var stop = new CancellationTokenSource();
        lane.Service.Delay = (_, _) => { stop.Cancel(); return Task.CompletedTask; };
        Assert.Equal(BulkReissueStep.More, await lane.Service.StepAsync(plan.Id, stop.Token));
        var interrupted = lane.Run(plan.Id);
        Assert.Equal((BulkReissueStates.Running, 1), (interrupted.State, interrupted.Reissued));

        // And it stopped once more between issuing a certificate and recording its row.
        var orphan = lane.Rows(plan.Id).Values.First(r => r.Plan == BulkReissuePlanOutcomes.WouldReissue && r.Outcome == null);
        await lane.W.Issuance.ReissueAsync(orphan.CertificateId, new ReissueOptions { RevokePredecessor = false });
        lane.W.Db.ChangeTracker.Clear();

        // A new process: another service over the same rows.
        var resumed = lane.NewService();
        resumed.Delay = (_, _) => Task.CompletedTask;
        while (await resumed.StepAsync(plan.Id) == BulkReissueStep.More) { }

        var run = lane.Run(plan.Id);
        Assert.Equal((BulkReissueStates.Completed, 4, 0, 0, 0), (run.State, run.Reissued, run.RunRefused, run.Skipped, run.Failed));
        using var db = lane.W.World.OpenDb();
        Assert.All(leaves, leaf => Assert.Single(db.CertificateRequests.Where(r => r.RenewalOfCertificateId == leaf.CertificateId)));
        var recovered = lane.Rows(plan.Id)[orphan.CertificateId];
        Assert.Equal(BulkReissueRunOutcomes.Reissued, recovered.Outcome);
        Assert.NotNull(recovered.NewCertificateId);
        Assert.Contains("interruption", recovered.Detail);
        // The revocation the interrupted reissue had not made is made when the row is completed.
        Assert.All(leaves, leaf => Assert.True(lane.Row(leaf.CertificateId).Revoked));
    }

    [Fact]
    public async Task A_canceled_run_ends_after_the_certificate_it_is_on_and_reports_what_it_did_not_reach()
    {
        var lane = await Lane.CreateAsync();
        for (var i = 0; i < 3; i++)
            await lane.IssueAsync(lane.Source, $"leaf{i}.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { CertificatesPerMinute = 1 });
        await lane.Service.StartRunAsync(plan.Id, Alice);
        var cancels = lane.NewService();
        lane.Service.Delay = async (_, _) =>
        {
            if (lane.Run(plan.Id).State == BulkReissueStates.Running)
                await cancels.CancelAsync(plan.Id, new BulkReissueActor(null, "bob"));
        };

        Assert.Equal(BulkReissueStep.Done, await lane.Service.StepAsync(plan.Id));

        var run = lane.Run(plan.Id);
        Assert.Equal((BulkReissueStates.Canceled, 1, "bob"), (run.State, run.Reissued, run.CancelRequestedBy));
        Assert.NotNull(run.FinishedAt);
        var report = BulkReissueService.ReadTotals(run.RunTotalsJson);
        Assert.Equal(new Dictionary<string, int> { [BulkReissueRunOutcomes.Reissued] = 1, [BulkReissueService.NotReached] = 2 }, report.ByOutcome);
        Assert.Equal(2, (await lane.Service.RowsAsync(plan.Id, null, 100, outcome: BulkReissueService.NotReached)).Count);
        Assert.Contains(lane.Audit.Entries, e => e.Action == AuditActionType.BulkReissueCancelRequested);
        Assert.Contains(lane.Audit.Entries, e => e.Action == AuditActionType.BulkReissueFinished);

        // An ended run is neither canceled again nor run again; a plan never run is discarded at once.
        Assert.Equal(ErrorCodes.BulkReissuePlanState, (await Assert.ThrowsAsync<ResourceConflictException>(() => lane.Service.CancelAsync(plan.Id, Alice))).Code);
        Assert.Equal(ErrorCodes.BulkReissuePlanState, (await Assert.ThrowsAsync<ResourceConflictException>(() => lane.Service.StartRunAsync(plan.Id, Alice))).Code);
        var unused = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        Assert.Equal(BulkReissueStates.Canceled, (await lane.Service.CancelAsync(unused.Id, Alice)).State);
        Assert.Equal(BulkReissueStep.Done, await lane.Service.StepAsync(unused.Id));
    }

    [Fact]
    public async Task One_run_at_a_time_for_a_source_ca_and_a_stale_plan_is_planned_again()
    {
        var lane = await Lane.CreateAsync();
        await lane.IssueAsync(lane.Source, "one.example.test");
        var first = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        var second = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        var stale = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        lane.W.Db.ChangeTracker.Clear();
        lane.W.Db.BulkReissueRuns.Single(r => r.Id == stale.Id).PlannedAt = DateTime.UtcNow - BulkReissueService.PlanMaxAge - TimeSpan.FromMinutes(1);
        lane.W.Db.SaveChanges();

        await lane.Service.StartRunAsync(first.Id, Alice);

        var active = await Assert.ThrowsAsync<ResourceConflictException>(() => lane.Service.StartRunAsync(second.Id, Alice));
        Assert.Equal(ErrorCodes.BulkReissueRunActive, active.Code);
        Assert.Equal(BulkReissueStates.Planned, lane.Run(second.Id).State);

        while (await lane.Service.StepAsync(first.Id) == BulkReissueStep.More) { }
        var old = await Assert.ThrowsAsync<ResourceConflictException>(() => lane.Service.StartRunAsync(stale.Id, Alice));
        Assert.Equal(ErrorCodes.BulkReissuePlanState, old.Code);

        // While a plan is being computed, another for the same CA is not started.
        await lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest(), Alice);
        var computing = await Assert.ThrowsAsync<ResourceConflictException>(() => lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest(), Alice));
        Assert.Equal(ErrorCodes.BulkReissuePlanState, computing.Code);
    }

    [Fact]
    public async Task The_report_is_the_rows_and_its_totals_are_their_counts()
    {
        var lane = await Lane.CreateAsync();
        var leaf = await lane.IssueAsync(lane.Source, "one.example.test");
        var formula = await lane.IssueAsync(lane.Source, "two.example.test", profileId: lane.SecondProfileId);
        var gone = await lane.IssueAsync(lane.Source, "three.example.test");
        await lane.IssueUnheldAsync(lane.Source, "CN=device-7");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        await lane.Revocation.RevokeCertificateAsync(gone.CertificateId, null, RevocationReason.CessationOfOperation);
        lane.W.Db.ChangeTracker.Clear();

        var run = await lane.RunAsync(plan.Id);

        var rows = lane.Rows(plan.Id);
        var report = BulkReissueService.ReadTotals(run.RunTotalsJson);
        var ran = rows.Values.Where(r => r.Plan == BulkReissuePlanOutcomes.WouldReissue).ToList();
        Assert.Equal(ran.GroupBy(r => r.Outcome!).ToDictionary(g => g.Key, g => g.Count()), report.ByOutcome);
        Assert.Equal(ran.Where(r => r.Reason != null).GroupBy(r => r.Reason!).ToDictionary(g => g.Key, g => g.Count()), report.ByReason);
        Assert.Equal((run.Reissued, run.Skipped), (report.ByOutcome[BulkReissueRunOutcomes.Reissued], report.ByOutcome[BulkReissueRunOutcomes.Skipped]));
        Assert.Equal(rows.Count, report.ByProfile.Sum(p => p.Selected));
        Assert.Equal(run.Reissued, report.ByProfile.Sum(p => p.Reissued));
        var secondProfile = Assert.Single(report.ByProfile, p => p.CertProfileId == lane.SecondProfileId);
        Assert.Equal((1, 1, 0), (secondProfile.WouldReissue, secondProfile.Reissued, secondProfile.NotReissued));

        using var csv = new MemoryStream();
        await lane.Service.WriteCsvAsync(plan.Id, csv);
        var lines = Encoding.UTF8.GetString(csv.ToArray()).TrimStart('﻿').Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => l.TrimEnd('\r')).ToList();
        Assert.Equal(BulkReissueService.CsvHeader, lines[0]);
        Assert.Equal(rows.Count + 1, lines.Count);
        var newSerial = lane.Row(rows[leaf.CertificateId].NewCertificateId!.Value).SerialNumber;
        Assert.Contains(lines, l => l.StartsWith($"{leaf.SerialNumber},CN=one.example.test,WouldReissue,,Reissued,,,{newSerial},", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.StartsWith($"{gone.SerialNumber},CN=three.example.test,WouldReissue,,Skipped,Revoked,", StringComparison.Ordinal));
        Assert.Contains(lines, l => l.Contains(",LeftToClient,NoHolderAccount,,,,,", StringComparison.Ordinal));
        Assert.Equal(BulkReissueRunOutcomes.Reissued, rows[formula.CertificateId].Outcome);

        // The pages of the detail: by what the plan decided, by reason, by profile, and after a cursor.
        Assert.Equal(3, (await lane.Service.RowsAsync(plan.Id, null, 100, plan: BulkReissuePlanOutcomes.WouldReissue)).Count);
        Assert.Single(await lane.Service.RowsAsync(plan.Id, null, 100, reason: BulkReissueReasons.Revoked));
        Assert.Single(await lane.Service.RowsAsync(plan.Id, null, 100, certProfileId: lane.SecondProfileId));
        var firstPage = await lane.Service.RowsAsync(plan.Id, null, 2);
        var rest = await lane.Service.RowsAsync(plan.Id, firstPage[^1].CertificateId, 100);
        Assert.Equal(rows.Count, firstPage.Count + rest.Count);
        Assert.Empty(firstPage.Select(r => r.CertificateId).Intersect(rest.Select(r => r.CertificateId)));
    }

    [Fact]
    public async Task The_filters_select_by_profile_expiry_and_subject_key()
    {
        var lane = await Lane.CreateAsync();
        var ecdsa = await lane.IssueAsync(lane.Source, "ecdsa.example.test");
        var rsa = await lane.IssueAsync(lane.Source, "rsa.example.test", algorithm: "RSA", profileId: lane.SecondProfileId);
        var mldsa = await lane.IssueAsync(lane.Source, "mldsa.example.test", algorithm: Pq.MlDsa65);
        var later = await lane.IssueAsync(lane.Source, "later.example.test", days: 200);

        async Task<HashSet<Guid>> Selected(BulkReissueFilters filters)
        {
            var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest { Filters = filters });
            return lane.Rows(plan.Id).Values.Where(r => r.PlanReason != BulkReissueReasons.CaOrInfrastructure).Select(r => r.CertificateId).ToHashSet();
        }

        Assert.Equal([rsa.CertificateId], await Selected(new BulkReissueFilters { CertProfileIds = [lane.SecondProfileId] }));
        Assert.Equal([mldsa.CertificateId], await Selected(new BulkReissueFilters { KeyFamily = AlgorithmFamily.PostQuantum }));
        Assert.True((await Selected(new BulkReissueFilters { KeyFamily = AlgorithmFamily.Classical })).SetEquals([ecdsa.CertificateId, rsa.CertificateId, later.CertificateId]));
        Assert.Equal([rsa.CertificateId], await Selected(new BulkReissueFilters { KeyAlgorithm = "rsa" }));
        Assert.Equal([later.CertificateId], await Selected(new BulkReissueFilters { ExpiresAfter = DateTime.UtcNow.AddDays(100) }));
        Assert.True((await Selected(new BulkReissueFilters { ExpiresBefore = DateTime.UtcNow.AddDays(100) })).SetEquals([ecdsa.CertificateId, rsa.CertificateId, mldsa.CertificateId]));
    }

    [Fact]
    public async Task A_run_waits_while_the_instance_mode_holds_issuance_back_and_goes_on_when_it_no_longer_does()
    {
        var lane = await Lane.CreateAsync();
        await lane.IssueAsync(lane.Source, "one.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        await lane.Service.StartRunAsync(plan.Id, Alice);
        var mode = new Mode { Current = new InstanceModeRecord(InstanceMode.Maintenance, InstanceModeSource.Default) };
        var held = lane.NewService(mode);

        Assert.Equal(BulkReissueStep.Waiting, await held.StepAsync(plan.Id));
        Assert.Equal((BulkReissueStates.Running, 0), (lane.Run(plan.Id).State, lane.Run(plan.Id).Reissued));

        mode.Current = InstanceModeRecord.DefaultFull;
        while (await held.StepAsync(plan.Id) == BulkReissueStep.More) { }
        Assert.Equal((BulkReissueStates.Completed, 1), (lane.Run(plan.Id).State, lane.Run(plan.Id).Reissued));
    }

    [Fact]
    public async Task A_run_waits_while_the_signer_is_locked_and_refuses_nothing_for_it()
    {
        var lane = await Lane.CreateAsync();
        await lane.IssueAsync(lane.Source, "one.example.test");
        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        await lane.Service.StartRunAsync(plan.Id, Alice);
        var (signer, state) = LockableSigner.Over(lane.W.Signer);
        var service = lane.NewService(signer: signer);

        state.Locked = true;
        Assert.Equal(BulkReissueStep.Waiting, await service.StepAsync(plan.Id));
        var waiting = lane.Run(plan.Id);
        Assert.Equal((BulkReissueStates.Running, 0, 0, 0), (waiting.State, waiting.Reissued, waiting.RunRefused, waiting.Failed));

        state.Locked = false;
        while (await service.StepAsync(plan.Id) == BulkReissueStep.More) { }
        Assert.Equal((BulkReissueStates.Completed, 1), (lane.Run(plan.Id).State, lane.Run(plan.Id).Reissued));
    }

    /// <summary>The world's signer, reporting itself locked while a test says so.</summary>
    internal class LockableSigner : DispatchProxy
    {
        private ISigningService _inner = null!;

        public bool Locked { get; set; }

        public static (ISigningService Signer, LockableSigner State) Over(ISigningService inner)
        {
            var proxy = Create<ISigningService, LockableSigner>();
            var state = (LockableSigner)(object)proxy;
            state._inner = inner;
            return (proxy, state);
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => Locked && targetMethod!.Name == nameof(ISigningService.HealthAsync)
                ? Task.FromResult(new SignerHealth(false, 0, SignerHealth.SoftwareBackend))
                : targetMethod!.Invoke(_inner, args);
    }

    [Fact]
    public async Task A_plan_larger_than_a_batch_is_computed_in_steps_and_resumes_after_its_cursor()
    {
        var lane = await Lane.CreateAsync();
        var count = BulkReissueService.PlanBatchSize + 5 - lane.InfrastructureOf(lane.Source).Count;
        lane.SeedUnheld(lane.Source, count);
        var plan = await lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest(), Alice);

        Assert.Equal(BulkReissueStep.More, await lane.Service.StepAsync(plan.Id));
        var partial = lane.Run(plan.Id);
        Assert.Equal((BulkReissueStates.Planning, BulkReissueService.PlanBatchSize), (partial.State, partial.Selected));
        Assert.NotNull(partial.PlanCursor);
        Assert.Null(partial.PlanTotalsJson);

        // Another process takes the next step: it starts after the cursor and examines nothing twice.
        Assert.Equal(BulkReissueStep.Done, await lane.NewService().StepAsync(plan.Id));
        var done = lane.Run(plan.Id);
        Assert.Equal((BulkReissueStates.Planned, BulkReissueService.PlanBatchSize + 5), (done.State, done.Selected));
        Assert.Equal(done.Selected, lane.Rows(plan.Id).Count);
    }

    [Fact]
    public async Task A_quiet_revocation_sends_no_notification_and_regenerates_no_crl_until_asked()
    {
        var lane = await Lane.CreateAsync();
        var quiet = await lane.IssueAsync(lane.Source, "quiet.example.test");
        var loud = await lane.IssueAsync(lane.Source, "loud.example.test");

        await lane.Revocation.RevokeQuietlyAsync(quiet.CertificateId, RevocationReason.Superseded, new RevocationActor(Alice.UserId, "alice"));
        Assert.True(lane.Row(quiet.CertificateId).Revoked);
        Assert.Empty(lane.Notifications.Sent);
        Assert.Empty(lane.Crl.Generated);

        Assert.Equal(1, await lane.Revocation.RegenerateCrlsOfCaAsync(lane.Source.Id));
        Assert.Equal([lane.Source.CertificateId!.Value], lane.Crl.Generated);

        lane.W.Db.ChangeTracker.Clear();
        await lane.Revocation.RevokeCertificateAsync(loud.CertificateId, null, RevocationReason.Superseded);
        Assert.Single(lane.Notifications.Sent, n => n.Kind == "CertRevoked");
        Assert.Equal(2, lane.Crl.Generated.Count);
    }

    [Fact]
    public async Task The_worker_finds_a_plan_and_a_run_by_their_rows_and_steps_them_to_their_end()
    {
        var lane = await Lane.CreateAsync();
        await lane.IssueAsync(lane.Source, "one.example.test");
        await lane.IssueAsync(lane.Source, "two.example.test");
        await using var provider = new ServiceCollection()
            .AddScoped(_ => lane.W.World.OpenDb())
            .AddScoped(_ => lane.NewService())
            .BuildServiceProvider();
        var worker = new BulkReissueWorker(provider.GetRequiredService<IServiceScopeFactory>(), NullLogger<BulkReissueWorker>.Instance);

        Assert.False(await worker.RunPendingAsync(CancellationToken.None));

        var plan = await lane.Service.CreatePlanAsync(lane.Source.Id, new BulkReissuePlanRequest(), Alice);
        Assert.False(await worker.RunPendingAsync(CancellationToken.None));
        Assert.Equal((BulkReissueStates.Planned, 2), (lane.Run(plan.Id).State, lane.Run(plan.Id).WouldReissue));

        // A plan that waits to be run is no work; a run is, and so is a run someone asked to cancel.
        Assert.False(await worker.RunPendingAsync(CancellationToken.None));
        await lane.Service.StartRunAsync(plan.Id, Alice);
        Assert.False(await worker.RunPendingAsync(CancellationToken.None));
        Assert.Equal((BulkReissueStates.Completed, 2), (lane.Run(plan.Id).State, lane.Run(plan.Id).Reissued));

        // A stopping host leaves a run where it is, to be continued.
        await lane.IssueAsync(lane.Source, "three.example.test");
        var next = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());
        await lane.Service.StartRunAsync(next.Id, Alice);
        using var stopping = new CancellationTokenSource();
        stopping.Cancel();
        Assert.True(await worker.RunPendingAsync(stopping.Token));
        Assert.Equal((BulkReissueStates.Running, 0), (lane.Run(next.Id).State, lane.Run(next.Id).Reissued));
    }

    [Fact]
    public async Task The_signal_wakes_a_waiting_worker_once_however_often_it_was_raised()
    {
        var signal = new BulkReissueSignal();
        signal.Raise();
        signal.Raise();
        await signal.WaitAsync(TimeSpan.FromSeconds(30), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(5));

        var waiting = signal.WaitAsync(TimeSpan.FromMilliseconds(50), CancellationToken.None);
        await waiting.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(waiting.IsCompletedSuccessfully);
    }

    [Fact]
    public void The_reasons_are_a_closed_set_with_no_name_used_twice()
    {
        var declared = typeof(BulkReissueReasons).GetFields(BindingFlags.Public | BindingFlags.Static)
            .Where(f => f is { IsLiteral: true } && f.FieldType == typeof(string))
            .Select(f => (string)f.GetRawConstantValue()!)
            .ToList();
        Assert.Equal(declared.Order(StringComparer.Ordinal), BulkReissueReasons.All.Order(StringComparer.Ordinal));
        Assert.Equal(declared.Count, declared.Distinct(StringComparer.Ordinal).Count());
        Assert.All(declared, reason => Assert.True(reason.Length <= 32, reason));
        Assert.All(BulkReissueReasons.LeftToClient, reason => Assert.Contains(reason, declared));
    }

    /// <summary>The instance's mode, as a test sets it.</summary>
    private sealed class Mode : IInstanceModeGate
    {
        public InstanceModeRecord Current { get; set; } = InstanceModeRecord.DefaultFull;
    }

    /// <summary>Records every notification by kind, with the address a holder's went to.</summary>
    internal sealed class RecordingNotifications : NoopNotificationService, INotificationService
    {
        public List<(string Kind, string? To, string Text)> Sent { get; } = [];

        public override Task NotifyCertRevokedAsync(string subjectDN, string serial, string reason)
        {
            Sent.Add(("CertRevoked", null, serial));
            return Task.CompletedTask;
        }

        public override Task NotifyCertIssuedAsync(string subjectDN, string serial, string protocol)
        {
            Sent.Add(("CertIssued", null, serial));
            return Task.CompletedTask;
        }

        public override Task NotifyAsync(string eventType, string message)
        {
            Sent.Add((eventType, null, message));
            return Task.CompletedTask;
        }

        public Task NotifyHolderCertReissuedAsync(string holderEmail, string subjectDN, string replacedSerial, string newSerial, string issuingCaName, bool replacedRevoked)
        {
            Sent.Add(("HolderReissued", holderEmail, newSerial));
            return Task.CompletedTask;
        }
    }

    /// <summary>A CRL service that records which CA certificates a full CRL was asked for.</summary>
    internal class RecordingCrl : DispatchProxy
    {
        public List<Guid> Generated { get; } = [];

        public static (ICrlService Service, RecordingCrl Recorder) Create()
        {
            var proxy = Create<ICrlService, RecordingCrl>();
            return (proxy, (RecordingCrl)(object)proxy);
        }

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
        {
            if (targetMethod!.Name == nameof(ICrlService.GenerateCrlAsync))
            {
                Generated.Add((Guid)args![0]!);
                return Task.FromResult("crl");
            }
            var type = targetMethod.ReturnType;
            if (type == typeof(Task)) return Task.CompletedTask;
            if (type.IsGenericType && type.GetGenericTypeDefinition() == typeof(Task<>))
            {
                var inner = type.GetGenericArguments()[0];
                return typeof(Task).GetMethod(nameof(Task.FromResult))!.MakeGenericMethod(inner)
                    .Invoke(null, [inner.IsValueType ? Activator.CreateInstance(inner) : null]);
            }
            return type.IsValueType && type != typeof(void) ? Activator.CreateInstance(type) : null;
        }
    }

    /// <summary>What a dry run must leave as it found it.</summary>
    internal sealed record Footprint(int Certificates, int Requests, int Reissued, int Revoked, int SignerRecords, int IssuanceAudits, int Alerts, string RequestStates);

    /// <summary>
    /// A classical hierarchy (an ECDSA root and an ECDSA issuing CA, the source) with a holder
    /// account, a second certificate profile, and the bulk reissue service over the world's own
    /// issuance and the product's revocation service.
    /// </summary>
    internal sealed class Lane
    {
        public NameConstraintIssuanceTests.IssuanceWorld W { get; private init; } = null!;
        public CertificateAuthorityEntity Root { get; private init; } = null!;
        public CertificateAuthorityEntity Source { get; private init; } = null!;
        public UserEntity Holder { get; private init; } = null!;
        public Guid SecondProfileId { get; private set; }

        /// <summary>The audit the bulk reissue writes to.</summary>
        public RecordingAuditService Audit { get; } = new();

        /// <summary>The audit issuance writes to: a <c>CertificateIssued</c> for each certificate it signs.</summary>
        public RecordingAuditService IssuanceAudit { get; private init; } = null!;
        public RecordingAlertService Alerts { get; private init; } = null!;
        public RecordingNotifications Notifications { get; private init; } = null!;
        public RecordingCrl Crl { get; private init; } = null!;
        public CertificateRevocationService Revocation { get; private init; } = null!;
        public BulkReissueService Service { get; private set; } = null!;

        /// <summary>How many <c>CertificateIssued</c> records issuance had written when the last run was started.</summary>
        public int IssuedAuditsBeforeRun { get; private set; }

        /// <summary>A lane over two CAs; <paramref name="issuanceRevocation"/>, when given, wraps the revocation service issuance revokes through.</summary>
        public static async Task<Lane> CreateAsync(Func<ICertificateRevocationService, ICertificateRevocationService>? issuanceRevocation = null)
        {
            var issuanceAudit = new RecordingAuditService();
            var alerts = new RecordingAlertService();
            var notifications = new RecordingNotifications();
            var (crl, recorder) = RecordingCrl.Create();
            CertificateRevocationService? revocation = null;
            var w = new NameConstraintIssuanceTests.IssuanceWorld(
                revocationOver: db =>
                {
                    revocation = new CertificateRevocationService(db, InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(),
                        new CertificateStore(db), notifications, crl, NullLogger<CertificateRevocationService>.Instance);
                    return issuanceRevocation?.Invoke(revocation) ?? revocation;
                },
                issuanceAudit: issuanceAudit, alerts: alerts);
            foreach (var profile in w.Db.CertProfiles.ToList())
            {
                IEnumerable<string> keys = profile.IsCaProfile ? KeyAlgorithmPolicy.SeededKeyAlgorithms : KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms;
                profile.AllowedKeyAlgorithms = System.Text.Json.JsonSerializer.Serialize(keys.Append(CompositeLane.MlDsa65EcdsaP384).Distinct());
                profile.AllowedKeySizes = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes);
                profile.AllowedSignatureAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms.Append(CompositeLane.MlDsa65EcdsaP384).Distinct());
            }
            var holder = new UserEntity { Id = Guid.NewGuid(), Username = "holder", Email = "holder@example.test" };
            w.Db.Users.Add(holder);
            w.Db.SaveChanges();

            var root = await w.CreateRootAsync("Classical Root", null, null);
            var source = await w.CreateIntermediateAsync(root, "Classical Issuing", null, null);
            var lane = new Lane
            {
                W = w, Root = root, Source = source, Holder = holder, Crl = recorder, Revocation = revocation!,
                IssuanceAudit = issuanceAudit, Alerts = alerts, Notifications = notifications,
            };
            lane.SecondProfileId = lane.AddProfile("Second Leaf");
            lane.Service = lane.NewService();
            return lane;
        }

        /// <summary>Another service over the same rows, as another process or another step would have.</summary>
        public BulkReissueService NewService(IInstanceModeGate? mode = null, ISigningService? signer = null) => new(
            W.Db, W.Issuance, Revocation,
            new QuotaService(W.Db, Alerts, NullLogger<QuotaService>.Instance),
            new ProfileResolutionService(W.Db, NullLogger<ProfileResolutionService>.Instance),
            signer ?? W.Signer, Audit, Notifications, NullLogger<BulkReissueService>.Instance, modeGate: mode)
        {
            Delay = (_, _) => Task.CompletedTask,
        };

        /// <summary>A root and an issuing CA beneath it, both with a key of <paramref name="algorithm"/>, in the lane's space. Returns the issuing CA.</summary>
        public async Task<CertificateAuthorityEntity> CreateHierarchyAsync(string name, string algorithm, string? permitted = null)
        {
            var root = await W.Creation.CreateRootAsync($"{name} Root", "Example Lab", null, null, null, "US", algorithm, 0, 10, null, W.SpaceId);
            return await W.Creation.CreateIntermediateAsync(root, W.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
                $"{name} Issuing", "Example Lab", null, null, null, "US", algorithm, 0, 5, null, W.SpaceId, nameConstraintsPermittedJson: permitted);
        }

        /// <summary>A copy of the leaf profile under another name, changed by <paramref name="change"/>.</summary>
        public Guid AddProfile(string name, Action<CertProfileEntity>? change = null)
        {
            var leaf = W.Db.CertProfiles.AsNoTracking().Single(p => p.Id == W.LeafProfileId);
            leaf.Id = Guid.NewGuid();
            leaf.Name = name;
            change?.Invoke(leaf);
            W.Db.CertProfiles.Add(leaf);
            W.Db.SaveChanges();
            return leaf.Id;
        }

        public SigningProfileEntity SigningProfileOf(CertificateAuthorityEntity ca) => W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);

        /// <summary>
        /// A certificate the holder account requested through the console: a PKCS#10 over a fresh
        /// key of <paramref name="algorithm"/> for <paramref name="dnsName"/>, uploaded, approved and issued.
        /// </summary>
        public async Task<CertificateEntity> IssueAsync(CertificateAuthorityEntity ca, string dnsName, string algorithm = "ECDSA", Guid? profileId = null,
            Guid? requestProfileId = null, int days = 30, bool beforePolicy = false)
        {
            var keys = algorithm switch
            {
                "ECDSA" => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"),
                "RSA" => KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048"),
                _ => KeyAlgorithmPolicy.GenerateKeyPair(algorithm, ""),
            };
            var pem = CompositeLane.Pem(CompositeLane.Csr(keys, dnsName));
            var requests = new CsrService(W.Db, new HeldKeyService(W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));
            await requests.UploadCsrAsync(pem, profileId ?? W.LeafProfileId, SigningProfileOf(ca).Id, Holder.Id);
            var request = W.Db.CertificateRequests.Single(r => r.CSR == pem);
            request.Status = "Approved";
            request.RequestProfileId = requestProfileId;
            W.Db.SaveChanges();
            // A certificate the policy forbids today was issued before the policy said so.
            var policy = W.Policy.Real;
            if (beforePolicy)
                W.Policy.Real = null;
            await W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(days));
            W.Policy.Real = policy;
            return W.Db.Certificates.AsNoTracking().Single(c => c.CertificateId == request.IssuedCertificateId);
        }

        /// <summary>A certificate no account holds: its request names no requester, as a protocol's or an integration's does.</summary>
        public async Task<CertificateEntity> IssueUnheldAsync(CertificateAuthorityEntity ca, string subject)
        {
            var before = W.Db.Certificates.Select(c => c.CertificateId).ToHashSet();
            await W.IssueLeafAsync(ca, subject, []);
            return W.Db.Certificates.AsNoTracking().Single(c => !before.Contains(c.CertificateId));
        }

        /// <summary>Rows of live certificates of <paramref name="ca"/> with no request behind them, written without issuing: for a plan of many.</summary>
        public void SeedUnheld(CertificateAuthorityEntity ca, int count)
        {
            for (var i = 0; i < count; i++)
                W.Db.Certificates.Add(new CertificateEntity
                {
                    CertificateId = Guid.NewGuid(), SerialNumber = $"00{Guid.NewGuid():N}".ToUpperInvariant(), SubjectDN = $"CN=seeded-{i}",
                    Issuer = "CN=Classical Issuing", IssuerCertificateId = ca.CertificateId, NotBefore = DateTime.UtcNow.AddDays(-1), NotAfter = DateTime.UtcNow.AddDays(30),
                    CertProfileId = W.LeafProfileId,
                });
            W.Db.SaveChanges();
        }

        /// <summary>The certificates <paramref name="ca"/> issued for its own use: its OCSP responder and timestamp signer.</summary>
        public List<Guid> InfrastructureOf(CertificateAuthorityEntity ca)
        {
            using var db = W.World.OpenDb();
            return db.CertificateRequests.Where(r => r.IsInfrastructureCert && r.IssuedCertificateId != null)
                .Select(r => r.IssuedCertificateId!.Value).ToList()
                .Where(id => db.Certificates.Any(c => c.CertificateId == id && c.IssuerCertificateId == ca.CertificateId && !c.IsCA))
                .ToList();
        }

        /// <summary>Sets the certificate quota of <paramref name="ca"/> on its administrators' group, which is where the quota service reads it.</summary>
        public void SetQuota(CertificateAuthorityEntity ca, int maxCertificates)
        {
            var group = W.Db.CaGroups.FirstOrDefault(g => g.CertificateAuthorityId == ca.Id
                && g.Grants.Any(grant => grant.Capability == Capabilities.CaManage && grant.ResourceType == null));
            if (group == null)
                W.Db.CaGroups.Add(group = new CaGroupEntity
                {
                    Id = Guid.NewGuid(), Name = $"admins-{ca.Id:N}", DisplayName = "Admins", CertificateAuthorityId = ca.Id,
                    Grants = { new CapabilityGrantEntity { Capability = Capabilities.CaManage } },
                });
            group.MaxCertificates = maxCertificates;
            W.Db.SaveChanges();
        }

        /// <summary>Asks for a plan and steps it until it is complete.</summary>
        public async Task<BulkReissueRunEntity> PlanAsync(CertificateAuthorityEntity source, BulkReissuePlanRequest request, Guid[]? deniedCertProfiles = null)
        {
            var plan = await Service.CreatePlanAsync(source.Id, request, Alice, deniedCertProfiles);
            while (await Service.StepAsync(plan.Id) == BulkReissueStep.More) { }
            return Run(plan.Id);
        }

        /// <summary>Starts the run of a plan and steps it until it ends.</summary>
        public async Task<BulkReissueRunEntity> RunAsync(Guid planId)
        {
            IssuedAuditsBeforeRun = IssuanceAudit.Entries.Count(e => e.Action == AuditActionType.CertificateIssued);
            await Service.StartRunAsync(planId, Alice);
            while (await Service.StepAsync(planId) == BulkReissueStep.More) { }
            return Run(planId);
        }

        public BulkReissueRunEntity Run(Guid id)
        {
            using var db = W.World.OpenDb();
            return db.BulkReissueRuns.AsNoTracking().Single(r => r.Id == id);
        }

        public Dictionary<Guid, BulkReissueItemEntity> Rows(Guid runId)
        {
            using var db = W.World.OpenDb();
            return db.BulkReissueItems.AsNoTracking().Where(i => i.RunId == runId).ToDictionary(i => i.CertificateId);
        }

        public CertificateEntity Row(Guid certificateId)
        {
            using var db = W.World.OpenDb();
            return db.Certificates.AsNoTracking().Single(c => c.CertificateId == certificateId);
        }

        public X509Certificate CertificateOf(Guid certificateId) => CertificateUtil.ParseFromPem(Row(certificateId).Pem);

        /// <summary>Everything a dry run could have written to, counted.</summary>
        public Footprint Footprint()
        {
            using var db = W.World.OpenDb();
            return new Footprint(
                db.Certificates.Count(), db.CertificateRequests.Count(), db.Certificates.Count(c => c.IsReissued), db.Certificates.Count(c => c.Revoked),
                db.SignerAudit.Count(), IssuanceAudit.Entries.Count, Alerts.Raised.Count,
                string.Join(",", db.CertificateRequests.OrderBy(r => r.Id).Select(r => r.Status + ":" + r.IssuedCertificateId + ":" + r.SigningProfileId)));
        }
    }
}
