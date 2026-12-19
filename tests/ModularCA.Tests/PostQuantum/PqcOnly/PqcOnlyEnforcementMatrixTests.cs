using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.PqcOnly;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.BulkReissue;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using Xunit;

namespace ModularCA.Tests.PostQuantum.PqcOnly;

/// <summary>Builds one <see cref="PqcOnlyWorld"/> for a class of matrix rows (each class gets its own); each row sets the mode itself.</summary>
public sealed class PqcOnlyMatrixFixture : IAsyncLifetime
{
    internal PqcOnlyWorld World { get; private set; } = null!;

    /// <inheritdoc />
    public async Task InitializeAsync() => World = await PqcOnlyWorld.CreateAsync();

    /// <inheritdoc />
    public Task DisposeAsync() => Task.CompletedTask;
}

/// <summary>
/// The enforcement matrix of PQC Only mode on the node (<c>docs/plans/pqc-only-design.md</c>,
/// sections 3 and 10, slice 1), for what is issued: leaf issuance, request intake, reissue and bulk
/// reissue, the sign-in credential, the console's Web TLS certificate, the protocol answers and SSH.
/// Each point, under the four scopes (the instance on, this space on, the mode off, another space
/// on), with each subject key family and each kind of issuer, refuses what the mode refuses and
/// admits the rest; the Web TLS certificate is admitted only through its own path. The CA rows are
/// in <see cref="PqcOnlyCaEnforcementMatrixTests"/>. The mode is set by writing the rows, as nothing
/// else can yet.
/// </summary>
public sealed class PqcOnlyEnforcementMatrixTests(PqcOnlyMatrixFixture fixture) : IClassFixture<PqcOnlyMatrixFixture>
{
    private PqcOnlyWorld P => fixture.World;

    /// <summary>Every scope with every subject family and every issuer.</summary>
    public static TheoryData<PqcScope, SubjectFamily, IssuerKind> LeafRows()
    {
        var data = new TheoryData<PqcScope, SubjectFamily, IssuerKind>();
        foreach (var scope in Enum.GetValues<PqcScope>())
            foreach (var family in Enum.GetValues<SubjectFamily>())
                foreach (var issuer in Enum.GetValues<IssuerKind>())
                    data.Add(scope, family, issuer);
        return data;
    }

    // ---- Leaf issuance: CertificateIssuanceService.BuildSignedAsync ----------------------------

    [Theory]
    [MemberData(nameof(LeafRows))]
    public async Task Leaf_issuance_refuses_a_classical_key_or_chain_in_a_scope_in_the_mode(PqcScope scope, SubjectFamily family, IssuerKind issuer)
    {
        P.SetMode(PqcScope.Off);
        var request = P.AddApprovedRequest(P.Issuer(issuer), family, $"leaf-{(int)scope}{(int)family}{(int)issuer}-{Guid.NewGuid():N}"[..20]);
        P.SetMode(scope);
        var before = P.W.Db.Certificates.Count();

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => P.IssueAsync(request));

        P.SetMode(PqcScope.Off);
        Assert.Equal(PqcOnlyWorld.ExpectedRefusal(scope, family, issuer), refusal);
        Assert.Equal(before + (refusal == null ? 1 : 0), P.W.Db.Certificates.Count());
    }

    // ---- Request intake: CsrService ------------------------------------------------------------

    [Theory]
    [MemberData(nameof(LeafRows))]
    public async Task Request_intake_refuses_before_a_row_is_written(PqcScope scope, SubjectFamily family, IssuerKind issuer)
    {
        P.SetMode(scope);
        var ca = P.Issuer(issuer);
        var name = $"intake-{(int)scope}{(int)family}{(int)issuer}-{Guid.NewGuid():N}"[..22];
        var rows = P.W.Db.CertificateRequests.Count();

        var refusal = await PqcOnlyWorld.RefusalOfAsync(async () =>
        {
            if (family == SubjectFamily.MlKem)
            {
                await P.Requests.GenerateKeyEstablishmentRequestAsync(new KeyEstablishmentRequest
                {
                    SubjectDn = $"CN={name}", SubjectAlternativeNames = [$"EMAIL:{name}@example.test"], KeyAlgorithm = "ML-KEM-768",
                    CertProfileId = P.KemProfileId, SigningProfileId = P.SigningProfileOf(ca).Id,
                }, P.Holder.Id);
            }
            else
            {
                var pem = CompositeLane.Pem(CompositeLane.Csr(PqcOnlyWorld.KeysOf(family), $"{name}.example.test"));
                await P.Requests.UploadCsrAsync(pem, P.W.LeafProfileId, P.SigningProfileOf(ca).Id, P.Holder.Id);
            }
        });

        P.SetMode(PqcScope.Off);
        Assert.Equal(PqcOnlyWorld.ExpectedRefusal(scope, family, issuer), refusal);
        Assert.Equal(rows + (refusal == null ? 1 : 0), P.W.Db.CertificateRequests.Count());
    }

    // ---- Reissue and bulk reissue --------------------------------------------------------------

    [Theory]
    [InlineData(PqcScope.ThisSpace, SubjectFamily.Classical, IssuerKind.PostQuantum)]
    [InlineData(PqcScope.Instance, SubjectFamily.MlDsa, IssuerKind.PostQuantumUnderClassical)]
    [InlineData(PqcScope.ThisSpace, SubjectFamily.MlDsa, IssuerKind.PostQuantum)]
    [InlineData(PqcScope.OtherSpace, SubjectFamily.Classical, IssuerKind.Classical)]
    public async Task A_reissue_and_its_dry_run_are_judged_as_an_issuance(PqcScope scope, SubjectFamily family, IssuerKind issuer)
    {
        P.SetMode(PqcScope.Off);
        var request = P.AddApprovedRequest(P.Issuer(issuer), family, $"reissue-{(int)scope}{(int)family}{(int)issuer}-{Guid.NewGuid():N}"[..23]);
        await P.IssueAsync(request);
        var certificateId = P.W.Db.CertificateRequests.Single(r => r.Id == request).IssuedCertificateId!.Value;
        P.SetMode(scope);

        var dryRun = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.ReissueAsync(certificateId, new ReissueOptions { DryRun = true }));
        var run = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.ReissueAsync(certificateId, new ReissueOptions()));

        P.SetMode(PqcScope.Off);
        var expected = PqcOnlyWorld.ExpectedRefusal(scope, family, issuer);
        Assert.Equal(expected, dryRun);
        Assert.Equal(expected, run);
        Assert.Equal(expected == null, P.W.Db.Certificates.Single(c => c.CertificateId == certificateId).IsReissued);
    }

    [Fact]
    public async Task A_bulk_reissue_records_a_pqc_only_refusal_under_its_own_reason()
    {
        var lane = await BulkReissueTests.Lane.CreateAsync();
        var classical = await lane.IssueAsync(lane.Source, "classical.corp.example.test");
        lane.W.Db.Spaces.Single(s => s.Id == lane.W.SpaceId).PqcOnlySince = PqcOnlyWorld.Since;
        lane.W.Db.SaveChanges();

        var plan = await lane.PlanAsync(lane.Source, new BulkReissuePlanRequest());

        var row = lane.Rows(plan.Id)[classical.CertificateId];
        Assert.Equal((BulkReissuePlanOutcomes.Refused, BulkReissueReasons.PqcOnly), (row.Plan, row.PlanReason));
        Assert.Contains("[PqcOnly]", row.Detail);
    }

    // ---- Sign-in credential (mTLS) --------------------------------------------------------------

    [Theory]
    [InlineData(PqcScope.Instance, true)]
    [InlineData(PqcScope.ThisSpace, true)]
    [InlineData(PqcScope.Off, false)]
    [InlineData(PqcScope.OtherSpace, false)]
    public async Task A_sign_in_credential_whose_key_is_always_rsa_is_refused_in_the_mode(PqcScope scope, bool refused)
    {
        P.SetMode(scope);

        // Even a post-quantum CA: the credential's own key is RSA 2048.
        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => new PqcOnlyGuard(P.W.Db).EnsureSignInCredentialAsync(P.PqIssuing));

        P.SetMode(PqcScope.Off);
        Assert.Equal(refused ? ErrorCodes.PqcOnlyKeyNotPostQuantum : null, refusal);
    }

    // ---- Web TLS: the one named exemption (decision D4) -----------------------------------------

    private async Task<Guid> WebTlsRequestAsync(CertificateAuthorityEntity ca, Guid? profileId = null, bool infrastructure = true, string algorithm = "ECDSA", int size = 256)
        => (await P.Requests.GenerateInfrastructureCsrAsync($"CN=console-{Guid.NewGuid():N}.example.test", algorithm, size,
            profileId ?? P.WebTlsProfileId, P.SigningProfileOf(ca).Id, [$"DNS:console-{Guid.NewGuid():N}.example.test"], isInfrastructure: infrastructure)).csrId;

    [Theory]
    [InlineData(PqcScope.ThisSpace, IssuerKind.Classical)]
    [InlineData(PqcScope.Instance, IssuerKind.Classical)]
    [InlineData(PqcScope.ThisSpace, IssuerKind.PostQuantumUnderClassical)]
    [InlineData(PqcScope.Instance, IssuerKind.PostQuantum)]
    [InlineData(PqcScope.Off, IssuerKind.Classical)]
    public async Task The_console_certificate_keeps_its_classical_key_through_its_own_path_only(PqcScope scope, IssuerKind issuer)
    {
        P.SetMode(PqcScope.Off);
        var ca = P.Issuer(issuer);
        var throughWebTls = await WebTlsRequestAsync(ca);
        var throughIssuance = await WebTlsRequestAsync(ca);
        var rsa = await WebTlsRequestAsync(ca, algorithm: "RSA", size: 2048);
        P.SetMode(scope);

        var exempt = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.IssueWebTlsCertificateAsync(throughWebTls, null, DateTime.UtcNow.AddDays(90)));
        var exemptRsa = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.IssueWebTlsCertificateAsync(rsa, null, DateTime.UtcNow.AddDays(90)));
        var ordinary = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.IssueCertificateAsync(throughIssuance, null, DateTime.UtcNow.AddDays(90)));

        P.SetMode(PqcScope.Off);
        Assert.Null(exempt);
        Assert.Null(exemptRsa);
        Assert.Equal(PqcOnlyWorld.InMode(scope) ? ErrorCodes.PqcOnlyKeyNotPostQuantum : null, ordinary);
    }

    [Fact]
    public async Task The_web_tls_claim_does_not_carry_another_profile_a_request_that_is_not_infrastructure_or_a_reissue()
    {
        P.SetMode(PqcScope.Off);
        var underLeafProfile = await WebTlsRequestAsync(P.ClassicalRoot, profileId: P.W.LeafProfileId);
        var notInfrastructure = await WebTlsRequestAsync(P.ClassicalRoot, infrastructure: false);
        var issued = await WebTlsRequestAsync(P.ClassicalRoot);
        await P.W.Issuance.IssueWebTlsCertificateAsync(issued, null, DateTime.UtcNow.AddDays(90));
        var issuedId = P.W.Db.CertificateRequests.Single(r => r.Id == issued).IssuedCertificateId!.Value;
        P.SetMode(PqcScope.ThisSpace);

        var otherProfile = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.IssueWebTlsCertificateAsync(underLeafProfile, null, DateTime.UtcNow.AddDays(90)));
        var ordinaryRequest = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.IssueWebTlsCertificateAsync(notInfrastructure, null, DateTime.UtcNow.AddDays(90)));
        var reissue = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.ReissueAsync(issuedId, new ReissueOptions { DryRun = true }));

        P.SetMode(PqcScope.Off);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, otherProfile);
        // A request the system did not flag is refused under the Web TLS profile before PQC Only
        // is asked at all: that profile is kept for the system's own certificates.
        Assert.Equal(ErrorCodes.InfrastructureProfileAsDefault, ordinaryRequest);
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, reissue);
    }

    [Fact]
    public void The_exemption_needs_the_claim_the_profile_an_infrastructure_request_and_a_web_tls_key()
    {
        var row = P.CertificateRowOf(P.ClassicalRoot);
        var ecdsa = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        PqcOnlyIssuance Issuance(PqcOnlyExemption exemption = PqcOnlyExemption.WebTls, bool infrastructure = true,
            string profile = SystemCertProfiles.WebTls, Org.BouncyCastle.Crypto.AsymmetricKeyParameter? key = null)
            => new(row, P.ThisSpace, "CA", null, key ?? ecdsa, exemption, infrastructure, profile);

        Assert.True(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance()));
        Assert.False(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance(exemption: PqcOnlyExemption.None)));
        Assert.False(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance(infrastructure: false)));
        Assert.False(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance(profile: "Web TLS Certificate Profile (copy)")));
        Assert.False(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance(key: KeyAlgorithmPolicy.GenerateKeyPair("Ed25519", "").Public)));
        Assert.True(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance(key: KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048").Public)));
        // A console certificate may now have an ML-DSA key (WebTlsKeyPolicy.IsAllowed), and the
        // exemption still covers only a classical one (WebTlsKeyPolicy.IsClassical).
        foreach (var mlDsa in new[] { "ML-DSA-44", Pq.MlDsa65, "ML-DSA-87" })
        {
            Assert.True(WebTlsKeyPolicy.IsAllowed(mlDsa, 0));
            Assert.False(PqcOnlyGuard.AdmitsWebTlsExemption(Issuance(key: KeyAlgorithmPolicy.GenerateKeyPair(mlDsa, "").Public)), mlDsa);
        }
    }

    /// <summary>
    /// A console certificate with an ML-DSA key gets no exemption and is judged like any
    /// certificate in a scope in the mode: its key is post-quantum, so it is admitted under a
    /// post-quantum chain and refused, for the chain, under a CA whose key or a CA above it is
    /// classical. With the mode off it is issued under any of them.
    /// </summary>
    [Theory]
    [InlineData(PqcScope.ThisSpace, IssuerKind.PostQuantum, null)]
    [InlineData(PqcScope.Instance, IssuerKind.PostQuantum, null)]
    [InlineData(PqcScope.ThisSpace, IssuerKind.Classical, ErrorCodes.PqcOnlyChainNotPostQuantum)]
    [InlineData(PqcScope.Instance, IssuerKind.Classical, ErrorCodes.PqcOnlyChainNotPostQuantum)]
    [InlineData(PqcScope.ThisSpace, IssuerKind.PostQuantumUnderClassical, ErrorCodes.PqcOnlyChainNotPostQuantum)]
    [InlineData(PqcScope.Off, IssuerKind.Classical, null)]
    [InlineData(PqcScope.OtherSpace, IssuerKind.Classical, null)]
    public async Task A_console_certificate_with_an_ml_dsa_key_is_judged_like_any_certificate(PqcScope scope, IssuerKind issuer, string? refused)
    {
        P.SetMode(PqcScope.Off);
        var request = await WebTlsRequestAsync(P.Issuer(issuer), algorithm: Pq.MlDsa65, size: 0);
        P.SetMode(scope);

        var refusal = await PqcOnlyWorld.RefusalOfAsync(() => P.W.Issuance.IssueWebTlsCertificateAsync(request, null, DateTime.UtcNow.AddDays(90)));

        P.SetMode(PqcScope.Off);
        Assert.Equal(refused, refusal);
    }

    // ---- Protocol answers --------------------------------------------------------------------

    [Theory]
    [InlineData(ErrorCodes.PqcOnlyKeyNotPostQuantum, 400, "urn:ietf:params:acme:error:badPublicKey", "post-quantum")]
    [InlineData(ErrorCodes.PqcOnlyChainNotPostQuantum, 403, "urn:ietf:params:acme:error:unauthorized", "PQC Only")]
    [InlineData(ErrorCodes.PolicyViolation, 400, "urn:ietf:params:acme:error:badCSR", "certificate policy")]
    public void Acme_answers_a_key_refusal_with_bad_public_key_and_a_chain_refusal_with_unauthorized(string code, int status, string type, string detail)
    {
        var method = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Acme.AcmeOrderController")
            .GetMethod("AnswerForPolicyRefusal", BindingFlags.Static | BindingFlags.NonPublic)!;

        var answer = ((int Status, string Type, string Detail))method.Invoke(null, [new CertificatePolicyViolationException(["[PqcOnly] refused"], code)])!;

        Assert.Equal((status, type), (answer.Status, answer.Type));
        Assert.Contains(detail, answer.Detail);
        Assert.DoesNotContain("[PqcOnly]", answer.Detail);
    }

    // ---- SSH (decision D7) --------------------------------------------------------------------

    [Fact]
    public async Task Ssh_cas_are_neither_created_nor_sign_under_the_instances_mode_and_a_space_never_stops_them()
    {
        using var node = new SshNode();
        var ca = await node.CreateCaAsync();
        var policy = node.Db.SecurityPolicies.Single();
        var space = new SpaceEntity { Name = "PQC Space", Slug = "pqc-space", PqcOnlySince = PqcOnlyWorld.Since };
        node.Db.Spaces.Add(space);
        node.Db.SaveChanges();

        // A space in the mode does not touch SSH.
        Assert.NotNull(await node.Service.SignUserKeyAsync(ca.Id, SshNode.SubjectKey(), SshNode.Ci, ["alice"], 2, null, node.Actor));

        policy.PqcOnlySince = PqcOnlyWorld.Since;
        node.Db.SaveChanges();
        var keys = node.Db.SshCaKeys.Count();
        var signed = node.Db.SshCertificates.Count();

        var created = await Assert.ThrowsAsync<CertificatePolicyViolationException>(() => node.CreateCaAsync("Second SSH"));
        var signing = await Assert.ThrowsAsync<CertificatePolicyViolationException>(
            () => node.Service.SignHostKeyAsync(ca.Id, SshNode.SubjectKey("ECDSA", "P-256", "host1"), ["host1.example.com"], 4, node.Actor));

        Assert.Equal((ErrorCodes.PqcOnlySshUnavailable, ErrorCodes.PqcOnlySshUnavailable), (created.Code, signing.Code));
        Assert.Contains("No SSH CA was created", created.Message);
        Assert.Contains("No SSH certificate was signed", signing.Message);
        Assert.Equal((keys, signed), (node.Db.SshCaKeys.Count(), node.Db.SshCertificates.Count()));
    }
}
