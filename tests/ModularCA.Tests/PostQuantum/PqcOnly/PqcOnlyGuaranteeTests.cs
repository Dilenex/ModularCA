using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.TestUtils;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>
/// The PQC Only guarantee as a property (<c>docs/plans/pqc-only-design.md</c>, sections 1 and 10):
/// a classical instance root; space B in the mode, with a post-quantum root, a post-quantum issuing
/// CA under it and a post-quantum intermediate under the classical instance root; space A out of
/// it with the CAs of <see cref="PqcOnlyWorld"/>. Every issuing path with every subject key family
/// is tried through the product's own services; afterwards the real breach scan
/// (<see cref="PqcOnlyBreachScan.ScanAsync"/>) finds nothing, and a row written behind the
/// guard's back is found by it, by the compliance scan and by the readiness report.
/// </summary>
public sealed class PqcOnlyGuaranteeTests
{
    private static readonly SubjectFamily[] Families = Enum.GetValues<SubjectFamily>();

    /// <summary>The guarantee world: the CAs of space B and the instance root, with B's mode off until a test turns it on.</summary>
    private sealed class Guarantee
    {
        public PqcOnlyWorld P { get; private init; } = null!;
        public CertificateAuthorityEntity InstanceRoot { get; private set; } = null!;
        public CertificateAuthorityEntity PqRootB { get; private set; } = null!;
        public CertificateAuthorityEntity PqIssuingB { get; private set; } = null!;
        public CertificateAuthorityEntity PqUnderInstanceRootB { get; private set; } = null!;
        public Guid SpaceB => P.OtherSpace;
        public Guid SpaceA => P.ThisSpace;

        public static async Task<Guarantee> CreateAsync()
        {
            var g = new Guarantee { P = await PqcOnlyWorld.CreateAsync() };
            var p = g.P;
            // The instance's policy waives the key ceremony, as the space's does, so its root is made directly.
            var policy = p.W.Db.SecurityPolicies.FirstOrDefault();
            if (policy == null)
                p.W.Db.SecurityPolicies.Add(policy = new SecurityPolicyEntity());
            policy.RequireKeyCeremony = false;
            p.W.Db.SaveChanges();
            g.InstanceRoot = await p.CreateRootInAsync(null, "Guarantee Instance Root", "ECDSA", 256);
            g.PqRootB = await p.CreateRootInAsync(g.SpaceB, "Guarantee B Root", Pq.MlDsa65, 0);
            g.PqIssuingB = await p.CreateIntermediateInAsync(g.SpaceB, g.PqRootB, "Guarantee B Issuing", Pq.MlDsa65, 0);
            g.PqUnderInstanceRootB = await p.CreateIntermediateInAsync(g.SpaceB, g.InstanceRoot, "Guarantee B Under Instance", Pq.MlDsa65, 0);
            foreach (var ca in new[] { g.InstanceRoot, g.PqRootB, g.PqIssuingB, g.PqUnderInstanceRootB })
                p.AllowMlKem(ca);
            return g;
        }

        /// <summary>Turns space B's mode on from now, waiting a moment so every row written before it is older.</summary>
        public async Task<DateTime> TurnOnBAsync()
        {
            await Task.Delay(20);
            var since = DateTime.UtcNow;
            P.SetSince(SpaceB, since);
            await Task.Delay(20);
            return since;
        }

        public CaCertificateRenewalService Renewal() => new(P.W.Db, P.W.Signer,
            InstanceCeremonyEndpointTests.Fake<IKeystoreCertificates>.Create(), InstanceCeremonyEndpointTests.Fake<ICaServiceUrlService>.Create(),
            InstanceCeremonyEndpointTests.Fake<ICrlService>.Create(), NullLogger<CaCertificateRenewalService>.Instance);

        /// <summary>An infrastructure request under the Web TLS profile (or an ordinary one) for a key of <paramref name="algorithm"/>.</summary>
        public async Task<Guid> WebTlsRequestAsync(CertificateAuthorityEntity ca, string algorithm, int size, bool infrastructure = true)
            => (await P.Requests.GenerateInfrastructureCsrAsync($"CN=console-{Guid.NewGuid():N}.example.test", algorithm, size,
                P.WebTlsProfileId, P.SigningProfileOf(ca).Id, [$"DNS:console-{Guid.NewGuid():N}.example.test"], isInfrastructure: infrastructure)).csrId;

        /// <summary>The certificate a request was issued as.</summary>
        public Guid IssuedOf(Guid requestId) => P.W.Db.CertificateRequests.Single(r => r.Id == requestId).IssuedCertificateId!.Value;
    }

    [Fact]
    [Trait(TestTier.Name, TestTier.Slow)]
    public async Task Every_path_with_every_family_leaves_the_real_scan_nothing_to_find()
    {
        var g = await Guarantee.CreateAsync();
        var p = g.P;
        var issuers = new[] { g.PqIssuingB, g.PqRootB, g.PqUnderInstanceRootB, g.InstanceRoot, p.PqIssuing, p.ClassicalRoot, p.PqUnderClassical };
        var requests = issuers.SelectMany(ca => Families.Select(f => (Ca: ca, Family: f, Id: p.AddApprovedRequest(ca, f, $"g-{f}-{Guid.NewGuid():N}"[..30]))))
            .ToList();
        var webTls = new[]
        {
            (Ca: g.PqIssuingB, Algorithm: "ECDSA", Size: 256),
            (Ca: g.PqUnderInstanceRootB, Algorithm: "RSA", Size: 2048),
            (Ca: g.PqIssuingB, Algorithm: Pq.MlDsa65, Size: 0),
            (Ca: g.PqUnderInstanceRootB, Algorithm: Pq.MlDsa65, Size: 0),
        };
        var webTlsRequests = new List<(CertificateAuthorityEntity Ca, string Algorithm, Guid Id)>();
        foreach (var (ca, algorithm, size) in webTls)
            webTlsRequests.Add((ca, algorithm, await g.WebTlsRequestAsync(ca, algorithm, size)));
        var webTlsWithoutClaim = await g.WebTlsRequestAsync(g.PqIssuingB, "ECDSA", 256);
        var renewalPlans = new Dictionary<Guid, DateTime>();
        foreach (var ca in new[] { g.PqIssuingB, g.PqUnderInstanceRootB })
            renewalPlans[ca.Id] = (await g.Renewal().PlanAsync(ca.Id, 15, DateTime.UtcNow)).NotAfter;

        var since = await g.TurnOnBAsync();
        var refusals = new List<string>();
        var issued = 0;
        async Task Try(string what, bool expectIssued, Func<Task> act)
        {
            var refusal = await PqcOnlyWorld.RefusalOfAsync(act);
            Assert.True(expectIssued == (refusal == null), $"{what}: expected {(expectIssued ? "issued" : "refused")}, got {refusal ?? "issued"}");
            if (refusal == null) issued++; else refusals.Add(refusal);
        }

        // Leaves, every issuer by every family.
        foreach (var (ca, family, id) in requests)
        {
            var inB = ca.SpaceId == g.SpaceB;
            var admitted = !inB || (family != SubjectFamily.Classical && ca.Id != g.PqUnderInstanceRootB.Id);
            await Try($"leaf {family} from {ca.Name}", admitted, () => p.IssueAsync(id));
        }

        // CAs: roots and intermediates in B, and one in A that the mode does not reach.
        await Try("ML-DSA-87 root in B", true, () => p.CreateRootInAsync(g.SpaceB, "Guarantee B Second Root", "ML-DSA-87", 0));
        await Try("ECDSA root in B", false, () => p.CreateRootInAsync(g.SpaceB, "Guarantee B Classical Root", "ECDSA", 256));
        await Try("ML-DSA-44 intermediate under B's root", true, () => p.CreateIntermediateInAsync(g.SpaceB, g.PqRootB, "Guarantee B Second Issuing", "ML-DSA-44", 0));
        await Try("composite intermediate under B's root", true, () => p.CreateIntermediateInAsync(g.SpaceB, g.PqRootB, "Guarantee B Composite", CompositeLane.MlDsa65EcdsaP256, 0));
        await Try("ECDSA intermediate under B's root", false, () => p.CreateIntermediateInAsync(g.SpaceB, g.PqRootB, "Guarantee B Classical Issuing", "ECDSA", 256));
        await Try("ML-DSA intermediate in B under the instance root", false, () => p.CreateIntermediateInAsync(g.SpaceB, g.InstanceRoot, "Guarantee B Second Under", Pq.MlDsa65, 0));
        await Try("ECDSA intermediate in A under the instance root", true, () => p.CreateIntermediateInAsync(g.SpaceA, g.InstanceRoot, "Guarantee A Classical", "ECDSA", 256));

        // The console certificate: classical through its own path only; a post-quantum one judged like any other.
        foreach (var (ca, algorithm, id) in webTlsRequests)
        {
            var admitted = algorithm != Pq.MlDsa65 || ca.Id == g.PqIssuingB.Id;
            await Try($"Web TLS {algorithm} from {ca.Name}", admitted, () => p.W.Issuance.IssueWebTlsCertificateAsync(id, null, DateTime.UtcNow.AddDays(90)));
        }
        await Try("Web TLS request through the ordinary path", false, () => p.W.Issuance.IssueCertificateAsync(webTlsWithoutClaim, null, DateTime.UtcNow.AddDays(90)));

        // Responders and renewals.
        await Try("responder of B's issuing CA", true, () => p.W.Creation.ReissueInfrastructureCertsAsync(g.PqIssuingB.Id, reissueOcsp: true, reissueTsa: false));
        await Try("responder of the CA under the instance root", false, () => p.W.Creation.ReissueInfrastructureCertsAsync(g.PqUnderInstanceRootB.Id, reissueOcsp: true, reissueTsa: false));
        await Try("renewal of B's issuing CA", true, () => g.Renewal().RenewAsync(g.PqIssuingB.Id, renewalPlans[g.PqIssuingB.Id], null, "alice"));
        await Try("renewal of the CA under the instance root", false, () => g.Renewal().RenewAsync(g.PqUnderInstanceRootB.Id, renewalPlans[g.PqUnderInstanceRootB.Id], null, "alice"));

        var breaches = await new PqcOnlyBreachScan(p.W.Db).ScanAsync();
        var judged = await new PqcOnlyBreachScan(p.W.Db).JudgeAsync(p.W.Db.Certificates.ToList());

        Assert.Empty(breaches);
        Assert.Empty(judged);
        Assert.All(refusals, code => Assert.True(code is ErrorCodes.PqcOnlyKeyNotPostQuantum or ErrorCodes.PqcOnlyChainNotPostQuantum, code));
        // Not a vacuous pass: the scan had certificates of B issued in the mode to read.
        var bCertificates = p.W.Db.CertificateAuthorities.Where(c => c.SpaceId == g.SpaceB).Select(c => c.CertificateId).ToList();
        var inBSince = p.W.Db.Certificates.Count(c => c.CreatedAt >= since
            && ((c.IssuerCertificateId != null && bCertificates.Contains(c.IssuerCertificateId)) || bCertificates.Contains(c.CertificateId)));
        Assert.True(inBSince >= 12, $"only {inBSince} certificates of space B were issued in the mode");
        Assert.True(issued > inBSince / 2);
    }

    [Fact]
    [Trait(TestTier.Name, TestTier.Slow)]
    public async Task Rows_written_behind_the_guards_back_are_found_by_the_scan_the_compliance_finding_and_the_report()
    {
        var g = await Guarantee.CreateAsync();
        var p = g.P;
        var since = await g.TurnOnBAsync();

        // Behind the guard's back: the mode is read as off while these are made, then the start is put back.
        p.SetSince(g.SpaceB, null);
        var classicalLeaf = p.AddApprovedRequest(g.PqIssuingB, SubjectFamily.Classical, "behind-classical");
        await p.IssueAsync(classicalLeaf);
        var pqUnderClassical = p.AddApprovedRequest(g.PqUnderInstanceRootB, SubjectFamily.MlDsa, "behind-chain");
        await p.IssueAsync(pqUnderClassical);
        var pqConsole = await g.WebTlsRequestAsync(g.PqUnderInstanceRootB, Pq.MlDsa65, 0);
        await p.W.Issuance.IssueWebTlsCertificateAsync(pqConsole, null, DateTime.UtcNow.AddDays(90));
        // Issuance refuses an unflagged request under this profile (MCA-CFG-025), so the flag is cleared after the fact.
        var consoleNotInfrastructure = await g.WebTlsRequestAsync(g.PqIssuingB, "ECDSA", 256);
        await p.W.Issuance.IssueWebTlsCertificateAsync(consoleNotInfrastructure, null, DateTime.UtcNow.AddDays(90));
        p.W.Db.CertificateRequests.Single(r => r.Id == consoleNotInfrastructure).IsInfrastructureCert = false;
        p.W.Db.SaveChanges();
        var classicalConsole = await g.WebTlsRequestAsync(g.PqIssuingB, "ECDSA", 256);
        await p.W.Issuance.IssueWebTlsCertificateAsync(classicalConsole, null, DateTime.UtcNow.AddDays(90));
        var classicalRootB = await p.CreateRootInAsync(g.SpaceB, "Behind B Classical Root", "ECDSA", 256);
        var leafInA = p.AddApprovedRequest(p.ClassicalRoot, SubjectFamily.Classical, "behind-a");
        await p.IssueAsync(leafInA);
        p.SetSince(g.SpaceB, since);

        // A copy of the classical leaf that records no issuer: placed by its issuer name and signature, and revoked.
        var original = p.W.Db.Certificates.Single(c => c.CertificateId == g.IssuedOf(classicalLeaf));
        var unlinked = new CertificateEntity
        {
            CertificateId = Guid.NewGuid(), SerialNumber = original.SerialNumber + "00", Pem = original.Pem, RawCertificate = original.RawCertificate,
            SubjectDN = original.SubjectDN, Issuer = original.Issuer, NotBefore = original.NotBefore, NotAfter = original.NotAfter,
            IssuerCertificateId = null, Revoked = true, CreatedAt = DateTime.UtcNow,
        };
        p.W.Db.Certificates.Add(unlinked);
        p.W.Db.SaveChanges();

        var all = await new PqcOnlyBreachScan(p.W.Db).ScanAsync();
        var live = await new PqcOnlyBreachScan(p.W.Db).ScanAsync(liveOnly: true);

        var expected = new Dictionary<Guid, string>
        {
            [g.IssuedOf(classicalLeaf)] = PqcOnlyBreachReasons.SubjectKey,
            [g.IssuedOf(pqUnderClassical)] = PqcOnlyBreachReasons.Path,
            [g.IssuedOf(pqConsole)] = PqcOnlyBreachReasons.Path,
            [g.IssuedOf(consoleNotInfrastructure)] = PqcOnlyBreachReasons.SubjectKey,
            [classicalRootB.CertificateId!.Value] = PqcOnlyBreachReasons.SubjectKey,
            [unlinked.CertificateId] = PqcOnlyBreachReasons.SubjectKey,
        };
        // The classical root's own OCSP, timestamp and CMP signer certificates follow its key.
        var rootRow = p.W.Db.CertificateAuthorities.Single(c => c.Id == classicalRootB.Id);
        foreach (var helper in new[] { rootRow.OcspResponderCertificateId, rootRow.TsaCertificateId, rootRow.CmpSigningCertificateId })
            if (helper is Guid id)
                expected[id] = PqcOnlyBreachReasons.SubjectKey;
        Assert.Equal(expected.OrderBy(e => e.Key), all.Select(b => KeyValuePair.Create(b.CertificateId, b.Reason)).OrderBy(e => e.Key));
        Assert.All(all, b => Assert.Equal(g.SpaceB, b.SpaceId));
        Assert.DoesNotContain(all, b => b.CertificateId == g.IssuedOf(classicalConsole) || b.CertificateId == g.IssuedOf(leafInA));
        Assert.Equal(expected.Keys.Where(k => k != unlinked.CertificateId).Order(), live.Select(b => b.CertificateId).Order());
        Assert.Contains("is PQC Only since", all.Single(b => b.CertificateId == g.IssuedOf(classicalLeaf)).Detail);

        // The compliance scan: a critical finding and an alert for each live breach.
        var config = new SystemConfig();
        config.ComplianceScan.Enabled = true;
        var alerts = new RecordingAlertService();
        await Job(p, config, alerts).RunAsync(CancellationToken.None);
        var findings = p.W.Db.CertComplianceFindings.Where(f => f.Type == PqcOnlyBreachScan.FindingType && !f.IsResolved).ToList();
        Assert.Equal(live.Select(b => b.CertificateId).Order(), findings.Select(f => f.CertificateId).Order());
        Assert.All(findings, f => Assert.Equal(AlertSeverity.Critical, f.Severity));
        Assert.Equal(findings.Count, alerts.Raised.Count(a => a.EventType == $"CertVulnerability_{PqcOnlyBreachScan.FindingType}"));

        // The readiness report counts them in space B, with the CAs the mode stops there.
        var report = await new PostQuantumReadinessService(p.W.Db, config).ReadAsync(PostQuantumReadinessScope.WholeInstance);
        var b = report.PqcOnly.Scopes.Single(s => s.SpaceId == g.SpaceB);
        Assert.True(b.On);
        Assert.Equal(findings.Count, b.Breaches);
        Assert.Contains(b.StoppedCas, ca => ca.CaId == g.PqUnderInstanceRootB.Id && ca.Stopped == ReadinessPqcOnlyStoppedCa.ClassicalChain);
        Assert.Contains(b.StoppedCas, ca => ca.CaId == classicalRootB.Id && ca.Stopped == ReadinessPqcOnlyStoppedCa.ClassicalKey);
        Assert.DoesNotContain(b.StoppedCas, ca => ca.CaId == g.PqIssuingB.Id);
        Assert.False(report.PqcOnly.Scopes.Single(s => s.SpaceId == g.SpaceA).On);

        // A breach may be accepted like any other finding: the next scan raises no alert for it and
        // writes no second row, and the readiness report still lists it.
        var accepted = findings[0];
        accepted.AcceptedAt = DateTime.UtcNow;
        accepted.AcceptReason = "Replacement scheduled";
        p.W.Db.SaveChanges();
        var quiet = new RecordingAlertService();
        await Job(p, config, quiet).RunAsync(CancellationToken.None);
        Assert.Empty(quiet.Raised);
        Assert.Equal(findings.Count, p.W.Db.CertComplianceFindings.Count(f => f.Type == PqcOnlyBreachScan.FindingType && !f.IsResolved));
        var afterAccept = await new PostQuantumReadinessService(p.W.Db, config).ReadAsync(PostQuantumReadinessScope.WholeInstance);
        var bAfter = afterAccept.PqcOnly.Scopes.Single(s => s.SpaceId == g.SpaceB);
        Assert.Equal(findings.Count, bAfter.Breaches);
        Assert.Contains(bAfter.BreachItems, i => i.CertificateId == accepted.CertificateId);

        // Turned off, the findings are resolved by the next scan, the accepted one too.
        p.SetSince(g.SpaceB, null);
        await Job(p, config, new RecordingAlertService()).RunAsync(CancellationToken.None);
        Assert.DoesNotContain(p.W.Db.CertComplianceFindings.ToList(), f => f.Type == PqcOnlyBreachScan.FindingType && !f.IsResolved);
    }

    [Fact]
    public void The_exemption_is_a_classical_console_key_under_the_web_tls_profile_from_an_infrastructure_request()
    {
        var ecdsa = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var rsa = KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public;
        var mlDsa = KeyAlgorithmPolicy.GenerateKeyPair(Pq.MlDsa65, "").Public;
        var ed25519 = KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "").Public;

        Assert.True(PqcOnlyPolicy.IsWebTlsCertificate(true, SystemCertProfiles.WebTls, ecdsa));
        Assert.True(PqcOnlyPolicy.IsWebTlsCertificate(true, SystemCertProfiles.WebTls, rsa));
        Assert.False(PqcOnlyPolicy.IsWebTlsCertificate(true, SystemCertProfiles.WebTls, mlDsa));
        Assert.False(PqcOnlyPolicy.IsWebTlsCertificate(true, SystemCertProfiles.WebTls, ed25519));
        Assert.False(PqcOnlyPolicy.IsWebTlsCertificate(false, SystemCertProfiles.WebTls, ecdsa));
        Assert.False(PqcOnlyPolicy.IsWebTlsCertificate(true, "Web TLS", ecdsa));
        Assert.False(PqcOnlyPolicy.IsWebTlsCertificate(true, SystemCertProfiles.WebTls, null));
        var weak = new Org.BouncyCastle.Crypto.Generators.RsaKeyPairGenerator();
        weak.Init(new Org.BouncyCastle.Crypto.KeyGenerationParameters(new Org.BouncyCastle.Security.SecureRandom(), 1024));
        Assert.False(PqcOnlyPolicy.IsClassicalWebTlsKey(weak.GenerateKeyPair().Public));
    }

    [Fact]
    public async Task With_no_scope_in_the_mode_the_scan_reads_no_certificate()
    {
        using var db = InMemoryDbContextFactory.Create();
        db.Certificates.Add(new CertificateEntity { CertificateId = Guid.NewGuid(), SerialNumber = "01", SubjectDN = "CN=x", Pem = "not a certificate" });
        db.SaveChanges();

        Assert.Empty(await new PqcOnlyBreachScan(db).ScanAsync());
        Assert.Empty(await new PqcOnlyBreachScan(db).JudgeAsync(db.Certificates.ToList()));
    }

    private static ComplianceScanJob Job(PqcOnlyWorld p, SystemConfig config, RecordingAlertService alerts)
    {
        var sp = new ServiceCollection().BuildServiceProvider();
        return new ComplianceScanJob(sp, p.W.Db, alerts, config, NullLogger<ComplianceScanJob>.Instance,
            new SchedulerJobRunner(sp, NullLogger<SchedulerJobRunner>.Instance, config, "test"));
    }
}
