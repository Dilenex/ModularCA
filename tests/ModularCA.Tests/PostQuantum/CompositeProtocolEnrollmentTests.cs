using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Est;
using ModularCA.Core.Services.Scep;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// ACME, EST and SCEP in the composite lane (roadmap Q3.7), through the real enrollment pipeline
/// and issuance. In one direction a composite CA issues to a classical, an ML-DSA and a composite
/// device key; in the other a device whose own key is composite enrolls at a composite, an
/// ML-DSA and a classical CA. A request signed by a composite key is accepted only when both
/// halves of its signature verify, and what refuses it is the protocol's own refusal.
/// </summary>
public sealed class CompositeProtocolEnrollmentTests(ITestOutputHelper output)
{
    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    // ── ACME ────────────────────────────────────────────────────────────────────────────────

    private static AcmeOrderService Acme(CompositeProtocolLane lane)
        => new(lane.W.Db, PostQuantumWorld.NoAudit(), lane.Pipeline, new PermissiveCaa());

    private static AcmeOrderEntity ReadyOrder(CompositeProtocolLane lane, string name)
    {
        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(),
            Status = nameof(AcmeOrderStatus.Ready),
            IdentifiersJson = JsonSerializer.Serialize(new List<AcmeIdentifier> { new() { Type = "dns", Value = name } }),
            ExpiresAt = DateTime.UtcNow.AddHours(24),
            CreatedAt = DateTime.UtcNow,
            CaLabel = lane.Ca.Label,
        };
        lane.W.Db.AcmeOrders.Add(order);
        lane.W.Db.SaveChanges();
        return order;
    }

    /// <summary>
    /// An order that is ready is finalized with the device's PKCS#10 and the chain is downloaded:
    /// the leaf first, then the issuing CA, each link verifying through the product's helper.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeProtocols.CasAndSubjectKeys), MemberType = typeof(CompositeProtocols))]
    public async Task Acme_finalizes_an_order_and_serves_the_chain(string caAlgorithm, string deviceAlgorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "ACME");
        var service = Acme(lane);
        const string name = "device-01.example.test";
        var order = ReadyOrder(lane, name);
        var keys = CompositeProtocols.Keys(deviceAlgorithm);
        var csr = CompositeProtocols.Base64Url(CompositeLane.Csr(keys, name));

        var dto = await service.FinalizeAsync(order.Id, csr, "https://ca.lab.example", lane.Ca);

        Assert.Equal("valid", dto.Status);
        var pem = await service.DownloadCertificateAsync(order.Id);
        Assert.NotNull(pem);
        var chain = new X509CertificateParser().ReadCertificates(System.Text.Encoding.ASCII.GetBytes(pem!));
        lane.AssertIssued(chain[0], keys, deviceAlgorithm);
        Assert.Contains(name, chain[0].GetSubjectAlternativeNames().Select(n => n[1]?.ToString()));
        Assert.Equal(lane.CaCertificate, chain[1]);
        SignatureVerification.VerifyCertificate(chain[0], KeyCodec.PublicKeyOf(chain[1]));

        var request = lane.W.Db.CertificateRequests.Single(r => r.Id == lane.W.Db.AcmeOrders.Single(o => o.Id == order.Id).FinalizedCsrId);
        if (CompositeMlDsaAlgorithm.FindByName(deviceAlgorithm) is not null)
        {
            Assert.Equal(deviceAlgorithm, request.KeyAlgorithm);
            Assert.Equal(deviceAlgorithm, request.SignatureAlgorithm);
        }
        output.WriteLine($"Q3.7: ACME chain under {caAlgorithm} for a {deviceAlgorithm} key: {pem!.Length} characters, {chain.Count} certificates, finalize CSR {csr.Length} characters");
    }

    /// <summary>
    /// A finalize whose CSR is signed by a composite key with one half of the signature spoiled is
    /// refused as a request that is not valid, which the controller answers <c>badCSR</c>; the
    /// order goes invalid and nothing is issued.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeProtocols.CasAndCompositeSubjectKeysAndHalves), MemberType = typeof(CompositeProtocols))]
    public async Task Acme_refuses_a_finalize_whose_csr_has_either_half_of_its_signature_changed(string caAlgorithm, string deviceAlgorithm, bool mlDsaHalf)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "ACME");
        var service = Acme(lane);
        const string name = "device-02.example.test";
        var order = ReadyOrder(lane, name);
        var certificatesBefore = lane.W.Db.Certificates.Count();
        var csr = CompositeProtocols.WithHalfChanged(CompositeLane.Csr(CompositeProtocols.Keys(deviceAlgorithm), name), mlDsaHalf);

        var refusal = await Assert.ThrowsAsync<InvalidRequestException>(
            () => service.FinalizeAsync(order.Id, CompositeProtocols.Base64Url(csr), "https://ca.lab.example", lane.Ca));

        Assert.Equal(ErrorCodes.CsrSignatureInvalid, refusal.Code);
        Assert.True(AcmeOrderService.RefusesTheCsr(refusal));
        Assert.Equal(nameof(AcmeOrderStatus.Ready), lane.W.Db.AcmeOrders.Single(o => o.Id == order.Id).Status);
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
        Assert.Null(await service.DownloadCertificateAsync(order.Id));
    }

    // ── EST ─────────────────────────────────────────────────────────────────────────────────

    private static EstService Est(CompositeProtocolLane lane)
    {
        var profiles = new ProfileResolutionService(lane.W.Db, NullLogger<ProfileResolutionService>.Instance);
        return new EstService(lane.W.Db, lane.W.World.Keystore, lane.Resolver, PostQuantumWorld.NoAudit(),
            new RequestProfileValidationService(lane.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            lane.Pipeline, NullLogger<EstService>.Instance);
    }

    private static string Base64(Pkcs10CertificationRequest request) => Convert.ToBase64String(request.GetDerEncoded());

    /// <summary>
    /// simpleenroll answers a certs-only CMS message: a SignedData with no signer, so nothing in
    /// it needs a composite signature of its own, carrying the certificate. cacerts answers the
    /// CA's chain the same way, composite certificates and all.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeProtocols.CasAndSubjectKeys), MemberType = typeof(CompositeProtocols))]
    public async Task Est_simple_enroll_answers_a_certs_only_message_with_the_certificate(string caAlgorithm, string deviceAlgorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "EST");
        var est = Est(lane);
        const string name = "sensor-01.example.test";
        var keys = CompositeProtocols.Keys(deviceAlgorithm);
        var csr = Base64(CompositeLane.Csr(keys, name));

        var answer = await est.SimpleEnrollAsync(csr, lane.Ca.Label, "10.0.0.5", clientCert: null, isAuthenticated: true, callerUsername: name);

        var certificates = CompositeProtocols.CertificatesIn(answer);
        var certificate = Assert.Single(certificates, c => c.GetBasicConstraints() < 0);
        lane.AssertIssued(certificate, keys, deviceAlgorithm);
        // Whatever else the answer carries is the chain above the certificate, and verifies as one.
        foreach (var other in certificates.Where(c => !c.Equals(certificate)))
            Assert.Contains(other, new[] { lane.CaCertificate, lane.RootCertificate });

        var bundle = CompositeProtocols.CertificatesIn(await est.GetCaCertsAsync(lane.Ca.Label));
        Assert.Contains(lane.CaCertificate, bundle);
        Assert.Contains(lane.RootCertificate, bundle);
        foreach (var ca in bundle)
        {
            var issuer = Assert.Single(bundle, c => c.SubjectDN.Equivalent(ca.IssuerDN));
            SignatureVerification.VerifyCertificate(ca, KeyCodec.PublicKeyOf(issuer));
        }
        if (lane.CaIsComposite)
            CompositeLane.AssertSubjectKey(caAlgorithm, Assert.Single(bundle, c => c.Equals(lane.CaCertificate)));
        output.WriteLine($"Q3.7: EST simpleenroll under {caAlgorithm} for a {deviceAlgorithm} key: request {csr.Length} characters, answer {answer.Length} bytes, cacerts {bundle.Count} certificates");
    }

    /// <summary>
    /// A simpleenroll whose CSR is signed by a composite key with one half of the signature
    /// spoiled is refused with the exception the controller answers 400, and nothing is issued.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeProtocols.CasAndCompositeSubjectKeysAndHalves), MemberType = typeof(CompositeProtocols))]
    public async Task Est_refuses_an_enrollment_whose_csr_has_either_half_of_its_signature_changed(string caAlgorithm, string deviceAlgorithm, bool mlDsaHalf)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [deviceAlgorithm], "EST");
        var est = Est(lane);
        const string name = "sensor-02.example.test";
        var certificatesBefore = lane.W.Db.Certificates.Count();
        var csr = CompositeProtocols.WithHalfChanged(CompositeLane.Csr(CompositeProtocols.Keys(deviceAlgorithm), name), mlDsaHalf);

        var refusal = await Assert.ThrowsAnyAsync<Exception>(
            () => est.SimpleEnrollAsync(Base64(csr), lane.Ca.Label, "10.0.0.5", clientCert: null, isAuthenticated: true, callerUsername: name));

        // EstController answers 400 for exactly these two.
        Assert.True(refusal is RequestValidationException or InvalidOperationException, $"{refusal.GetType().Name}: {refusal.Message}");
        Assert.Contains("signature", refusal.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
    }

    /// <summary>
    /// A certificate for <paramref name="name"/> over <paramref name="keys"/>, issued by the lane's
    /// CA with seven tenths of its validity gone, so EST accepts it for re-enrollment: it starts
    /// five minutes ago, as every certificate does, and ends in eighty seconds. Issuance raises an
    /// earlier start to the CA's own, so the window is reached from the far end.
    /// </summary>
    private static async Task<X509Certificate> IssueInsideItsRenewalWindowAsync(CompositeProtocolLane lane, Org.BouncyCastle.Crypto.AsymmetricCipherKeyPair keys, string name)
    {
        var pem = CompositeLane.Pem(CompositeLane.Csr(keys, name));
        var user = new UserEntity { Id = Guid.NewGuid(), Username = $"requester-{Guid.NewGuid():N}", Email = "requester@example.test" };
        lane.W.Db.Users.Add(user);
        lane.W.Db.SaveChanges();
        var requests = new CsrService(lane.W.Db, new HeldKeyService(lane.W.Db,
            new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new RecordingAuditService()));
        await requests.UploadCsrAsync(pem, lane.W.LeafProfileId, lane.W.Db.SigningProfiles.Single(p => p.IssuerId == lane.Ca.CertificateId).Id, user.Id);
        var request = lane.W.Db.CertificateRequests.Single(r => r.CSR == pem);
        request.Status = "Approved";
        lane.W.Db.SaveChanges();
        var issued = await lane.W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddSeconds(80));
        return CertificateUtil.ParseFromPem(issued.Pem);
    }

    /// <summary>
    /// simplereenroll with the certificate the device holds, for a new key, classical or composite.
    /// The device's certificate is checked against the CA (<see cref="X509ChainValidationUtil"/>).
    /// Under a composite or ML-DSA CA that is the managed path validator's decision, on every
    /// platform, so the re-enrollment succeeds whatever the operating system's chain engine knows
    /// of the CA's algorithm, and the engine is not asked; under the classical CA it is the
    /// engine's, as before. The device's certificate with a bit of the CA's signature changed, in
    /// either half of a composite one, is refused with the 400 refusal and nothing is issued.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.EcdsaP256)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519, CompositeLane.EcdsaP256)]
    [InlineData(CompositeLane.MlDsa87EcdsaP384, CompositeLane.EcdsaP256)]
    [InlineData(CompositeLane.MlDsa65Rsa3072Pss, CompositeLane.EcdsaP256)]
    [InlineData(Pq.MlDsa65, CompositeLane.EcdsaP256)]
    [InlineData(Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa44EcdsaP256)]
    public async Task Est_simple_reenroll_succeeds_under_every_ca_of_the_lane(string caAlgorithm, string newKeyAlgorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [newKeyAlgorithm], "EST");
        // A device that re-enrolls authenticates with its certificate and nothing else.
        var config = lane.W.Db.CaProtocolConfigs.Single(p => p.CaId == lane.Ca.Id && p.Protocol == "EST");
        config.EstRequireClientCert = true;
        config.EstHttpAuthEnabled = false;
        lane.W.Db.SaveChanges();
        var est = Est(lane);
        const string name = "sensor-03.example.test";
        // The certificate a device presents in a TLS handshake has a classical key.
        var held = await IssueInsideItsRenewalWindowAsync(lane, CompositeProtocols.Keys(CompositeLane.EcdsaP256), name);
        lane.AssertChains(held);
        using var presented = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(held.GetEncoded());
        var expectedEngine = caAlgorithm == CompositeProtocolLane.ClassicalCa ? ChainEngine.Platform : ChainEngine.Managed;

        var newKeys = CompositeProtocols.Keys(newKeyAlgorithm);
        var csr = CompositeLane.Csr(newKeys, name);
        var certificatesBefore = lane.W.Db.Certificates.Count();

        // The same certificate with a bit of the CA's signature changed is not this CA's.
        var der = held.GetEncoded();
        var changedAt = lane.CaIsComposite ? new[] { der.Length - 1, der.Length - held.GetSignature().Length } : [der.Length - 1];
        foreach (var index in changedAt)
        {
            using var changed = System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(CompositeLane.WithBitFlipped(der, index));
            var notThisCas = await Assert.ThrowsAnyAsync<InvalidOperationException>(
                () => est.SimpleReenrollAsync(Base64(csr), lane.Ca.Label, "10.0.0.5", changed, isAuthenticated: false, callerUsername: null));
            Assert.Equal("Client certificate does not chain to the CA being enrolled against.", notThisCas.Message);
        }
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());

        if (CompositeMlDsaAlgorithm.FindByName(newKeyAlgorithm) is not null)
        {
            foreach (var mlDsaHalf in new[] { true, false })
            {
                var spoiled = await Assert.ThrowsAnyAsync<Exception>(() => est.SimpleReenrollAsync(
                    Base64(CompositeProtocols.WithHalfChanged(csr, mlDsaHalf)), lane.Ca.Label, "10.0.0.5", presented, isAuthenticated: false, callerUsername: null));
                Assert.True(spoiled is RequestValidationException or InvalidOperationException, $"{spoiled.GetType().Name}: {spoiled.Message}");
                Assert.Contains("signature", spoiled.Message, StringComparison.OrdinalIgnoreCase);
            }
            Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
        }

        var engines = new List<ChainEngine>();
        byte[] answer;
        using (PlatformChainBuild.ObserveEngines(engines.Add))
            answer = await est.SimpleReenrollAsync(Base64(csr), lane.Ca.Label, "10.0.0.5", presented, isAuthenticated: false, callerUsername: null);
        output.WriteLine($"Q3.7: EST simplereenroll under {caAlgorithm} for a {newKeyAlgorithm} key: the device's certificate was checked by the {string.Join(",", engines.Distinct())} engine");
        Assert.Equal(new[] { expectedEngine }, engines.Distinct());

        var renewed = Assert.Single(CompositeProtocols.CertificatesIn(answer), c => c.GetBasicConstraints() < 0);
        lane.AssertIssued(renewed, newKeys, newKeyAlgorithm);
        Assert.Equal(held.SubjectDN, renewed.SubjectDN);
        Assert.NotEqual(held.SerialNumber, renewed.SerialNumber);

        // Recorded as a renewal of the certificate presented, so revoking that one flags this one.
        var heldSerial = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(held.SerialNumber);
        var renewedSerial = ModularCA.Shared.Utils.CertificateUtil.FormatSerialNumber(renewed.SerialNumber);
        var heldId = lane.W.Db.Certificates.AsNoTracking().Single(c => c.SerialNumber == heldSerial).CertificateId;
        Assert.Equal(heldId, lane.W.Db.CertificateRequests.AsNoTracking().Single(r => r.IssuedCertificate!.SerialNumber == renewedSerial).RenewalOfCertificateId);
    }

    // ── SCEP ────────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// SCEP cannot run on a composite CA: a SCEP client encrypts its request to the CA
    /// certificate with RSA key transport, and a composite key transports nothing, an RSA half
    /// included. Enabling it is refused, and a configuration that is enabled all the same is
    /// refused on every operation with the reason and the CA's algorithm by its product name.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Rsa3072Pss)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    public async Task Scep_is_refused_at_a_composite_ca_with_the_reason(string caAlgorithm)
    {
        var lane = await CompositeProtocolLane.CreateAsync(caAlgorithm, [], "SCEP");
        var requestsBefore = lane.W.Db.CertificateRequests.Count();
        var caRow = lane.W.Db.Certificates.Single(c => c.CertificateId == lane.Ca.CertificateId);
        Assert.Equal(caAlgorithm, ProtocolCompatibility.KeyAlgorithmOf(caRow));
        Assert.NotNull(ProtocolCompatibility.RefusalForEnabling("SCEP", ProtocolCompatibility.KeyAlgorithmOf(caRow)));
        var scep = new ScepService(lane.W.Db, lane.Resolver, PostQuantumWorld.NoAudit(), lane.Pipeline,
            NullLogger<ScepService>.Instance, lane.W.Signer);

        foreach (var call in new Func<Task>[]
                 {
                     () => scep.GetCaCapsAsync(lane.Ca.Label, "10.0.0.5"),
                     () => scep.GetCaCertAsync(lane.Ca.Label, "10.0.0.5"),
                     () => scep.PkiOperationAsync([0x30, 0x00], lane.Ca.Label, "10.0.0.5"),
                 })
        {
            var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(call);
            Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
            Assert.Contains(caAlgorithm, refusal.Message);
            output.WriteLine($"SCEP at {caAlgorithm}: {refusal.Advisory.Reason}: {refusal.Message}");
        }
        Assert.Equal(requestsBefore, lane.W.Db.CertificateRequests.Count());
        Assert.Empty(lane.W.Db.ScepTransactions);
    }
}
