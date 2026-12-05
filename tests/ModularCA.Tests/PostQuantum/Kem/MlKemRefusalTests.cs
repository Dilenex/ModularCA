using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Est;
using ModularCA.Core.Services.Msae;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.Roles;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using Xunit;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// Section D of <c>docs/plans/ml-kem-design.md</c>: every entry point but the console and the API
/// refuses an ML-KEM key, each with its own refusal and none with a fault. The requests here are
/// PKCS#10 or CMP templates over an ML-KEM-768 key, signed (where something must sign) by an
/// ML-DSA-65 key that verifies, so what refuses them is the key, not a broken signature.
/// </summary>
public sealed class MlKemRefusalTests
{
    private const string Kem = "ML-KEM-768";

    private static readonly AsymmetricCipherKeyPair KemKeys = MlKem.GenerateKeyPair(Kem);
    private static readonly AsymmetricCipherKeyPair Signer = KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "");

    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    /// <summary>A PKCS#10 for <paramref name="dnsName"/> over the ML-KEM key, signed by the ML-DSA key.</summary>
    private static Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest KemCsr(string dnsName)
    {
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, dnsName)));
        var attributes = new DerSet(new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions.Generate())));
        return CertificationRequests.Create(PrivateKeySignatureFactory.ForKey(Signer.Private), new X509Name($"CN={dnsName}"), KemKeys.Public, attributes);
    }

    // ---- ACME ----------------------------------------------------------------------------

    /// <summary>The finalize is refused as a request that is not valid, which the controller answers <c>badCSR</c>; the order goes invalid.</summary>
    [Fact]
    public async Task Acme_refuses_a_finalize_over_an_ml_kem_key_with_bad_csr()
    {
        var lane = await CompositeProtocolLane.CreateAsync(Pq.MlDsa65, [], "ACME");
        var service = new AcmeOrderService(lane.W.Db, PostQuantumWorld.NoAudit(), lane.Pipeline, new PermissiveCaa());
        const string name = "kem-acme.example.test";
        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(), Status = nameof(AcmeOrderStatus.Ready), CaLabel = lane.Ca.Label,
            IdentifiersJson = JsonSerializer.Serialize(new List<AcmeIdentifier> { new() { Type = "dns", Value = name } }),
            ExpiresAt = DateTime.UtcNow.AddHours(24), CreatedAt = DateTime.UtcNow,
        };
        lane.W.Db.AcmeOrders.Add(order);
        lane.W.Db.SaveChanges();
        var certificatesBefore = lane.W.Db.Certificates.Count();

        var refusal = await Assert.ThrowsAsync<InvalidRequestException>(
            () => service.FinalizeAsync(order.Id, CompositeProtocols.Base64Url(KemCsr(name)), "https://ca.lab.example", lane.Ca));

        Assert.Equal(ErrorCodes.CsrKeyCannotSign, refusal.Code);
        Assert.True(AcmeOrderService.RefusesTheCsr(refusal));
        Assert.Equal(nameof(AcmeOrderStatus.Invalid), lane.W.Db.AcmeOrders.Single(o => o.Id == order.Id).Status);
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
    }

    // ---- EST -----------------------------------------------------------------------------

    /// <summary>simpleenroll is refused with the request refusal EstController answers 400.</summary>
    [Fact]
    public async Task Est_refuses_a_simple_enroll_over_an_ml_kem_key_with_a_400()
    {
        var lane = await CompositeProtocolLane.CreateAsync(Pq.MlDsa65, [], "EST");
        var profiles = new ProfileResolutionService(lane.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(lane.W.Db, lane.W.World.Keystore, lane.Resolver, PostQuantumWorld.NoAudit(),
            new RequestProfileValidationService(lane.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            lane.Pipeline, NullLogger<EstService>.Instance);
        const string name = "kem-est.example.test";
        var certificatesBefore = lane.W.Db.Certificates.Count();

        var refusal = await Assert.ThrowsAnyAsync<Exception>(() => est.SimpleEnrollAsync(
            Convert.ToBase64String(KemCsr(name).GetDerEncoded()), lane.Ca.Label, "10.0.0.5", clientCert: null, isAuthenticated: true, callerUsername: name));

        var request = Assert.IsType<InvalidRequestException>(refusal);
        Assert.Equal(ErrorCodes.CsrKeyCannotSign, request.Code);
        Assert.Contains(Kem, request.Message);
        Assert.Equal(certificatesBefore, lane.W.Db.Certificates.Count());
        Assert.DoesNotContain(lane.W.Db.CertificateRequests, r => r.Subject.Contains(name));
    }

    // ---- CMP -----------------------------------------------------------------------------

    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);
    private const string Reference = "kem-device";

    private static byte[] RandomBytes(int n)
    {
        var bytes = new byte[n];
        new SecureRandom().NextBytes(bytes);
        return bytes;
    }

    /// <summary>An ir for the ML-KEM key, MAC-protected under the shared secret, with the proof of possession <paramref name="pop"/>.</summary>
    private static byte[] KemIr(string subject, string caSubject, byte[] secret, Func<CertRequest, ProofOfPossession> pop)
    {
        var template = new CertTemplateBuilder()
            .SetSubject(new X509Name(subject))
            .SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(KemKeys.Public))
            .Build();
        var certRequest = new CertRequest(DerInteger.ValueOf(0), template, null);
        var body = new PkiBody(PkiBody.TYPE_INIT_REQ, new CertReqMessages(new CertReqMsg(certRequest, pop(certRequest), null)));

        var salt = RandomBytes(16);
        const int iterations = 1000;
        var header = new PkiHeaderBuilder(PkiHeader.CMP_2000, new GeneralName(new X509Name(subject)), new GeneralName(new X509Name(caSubject)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(RandomBytes(16)))
            .SetSenderNonce(new DerOctetString(RandomBytes(16)))
            .SetSenderKID(new DerOctetString(System.Text.Encoding.UTF8.GetBytes(Reference)))
            .SetProtectionAlg(new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.113533.7.66.13"), new PbmParameter(salt, Sha256, iterations, HmacSha256)))
            .Build();
        var mac = MacUtilities.GetMac(HmacSha256.Algorithm);
        mac.Init(new KeyParameter(CmpService.DerivePbmKey(secret, salt, Sha256, iterations)));
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        mac.BlockUpdate(protectedPart, 0, protectedPart.Length);
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag, 0);
        return new PkiMessage(header, body, new DerBitString(tag)).GetDerEncoded();
    }

    /// <summary>The proof a signing key gives: a signature over the request, here by the ML-DSA key, which verifies.</summary>
    private static ProofOfPossession SignaturePop(CertRequest request)
    {
        var data = request.GetDerEncoded();
        var signer = SignerUtilities.GetSigner("ML-DSA-65");
        signer.Init(true, Signer.Private);
        signer.BlockUpdate(data, 0, data.Length);
        return new ProofOfPossession(new PopoSigningKey(null, new AlgorithmIdentifier(NistObjectIdentifiers.id_ml_dsa_65), new DerBitString(signer.GenerateSignature())));
    }

    /// <summary>The proof a KEM key would give by RFC 9810: keyEncipherment, the certificate to come back encrypted.</summary>
    private static ProofOfPossession EnciphermentPop(CertRequest request)
        => new(ProofOfPossession.TYPE_KEY_ENCIPHERMENT, new PopoPrivKey(SubsequentMessage.encrCert));

    /// <summary>
    /// An ir for an ML-KEM key is rejected with badPOP and the sentence that names the console and
    /// API routes, whatever proof it offers; nothing is issued and no request row is written.
    /// </summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Cmp_rejects_an_ml_kem_key_with_bad_pop_and_the_route_that_issues_one(bool signaturePop)
    {
        var lane = await CompositeProtocolLane.CreateAsync(Pq.MlDsa65, [], "CMP");
        var tokens = new EnrollmentTokenService(lane.W.Db, lane.W.Signer);
        var log = new ErrorLog<CmpService>();
        var service = new CmpService(lane.W.Db, lane.W.World.Keystore,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), lane.Resolver, PostQuantumWorld.NoAudit(),
            lane.Pipeline, tokens, log, lane.W.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), Reference, TimeSpan.FromHours(1), 0, lane.Ca.Id, lane.Ca.SpaceId);
        var requestsBefore = lane.W.Db.CertificateRequests.Count();

        var request = KemIr("CN=kem-cmp.example.test", lane.CaCertificate.SubjectDN.ToString(), System.Text.Encoding.UTF8.GetBytes(secret),
            signaturePop ? SignaturePop : EnciphermentPop);
        var response = PkiMessage.GetInstance(Asn1Object.FromByteArray(await service.ProcessRequestAsync(request, lane.Ca.Label, "10.0.0.5")));

        Assert.Equal(PkiBody.TYPE_INIT_REP, response.Body.Type);
        var reply = Assert.Single(CertRepMessage.GetInstance(response.Body.Content).GetResponse());
        Assert.Equal(2, reply.Status.Status.IntValueExact);
        Assert.Equal(CmpService.FailureInfo(9).GetBytes(), reply.Status.FailInfo.GetBytes());
        Assert.Equal(CmpService.KemNotEnrolledByCmp(Kem), reply.Status.StatusString[0].GetString());
        Assert.Equal("An ML-KEM-768 key cannot sign, and CMP does not enroll ML-KEM keys yet. Request an ML-KEM certificate with a key the CA "
            + "generates: in the console under Request Certificate (/user/request), or with POST /api/v1/user/requests/request-with-key.",
            reply.Status.StatusString[0].GetString());
        Assert.Equal(requestsBefore, lane.W.Db.CertificateRequests.Count());
        Assert.Empty(log.Lines);
    }

    [Fact]
    public void Cmp_names_an_ml_kem_key_in_its_refusal_where_it_reads_the_template()
    {
        var spki = KeyCodec.SubjectPublicKeyInfoOf(KemKeys.Public);
        var refusal = Assert.Throws<InvalidOperationException>(() => CmpService.MapKeyAlgorithm(spki.Algorithm.Algorithm.Id, spki));
        Assert.Equal(CmpService.KemNotEnrolledByCmp(Kem), refusal.Message);
    }

    // ---- Windows autoenrollment (CMC) ----------------------------------------------------

    [Fact]
    public void Msae_refuses_a_cmc_request_over_an_ml_kem_key_as_a_request()
    {
        var generator = new CmsSignedDataGenerator();
        generator.AddSigner(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Private, [1, 2, 3, 4], CmsSignedDataGenerator.DigestSha256);
        var tcr = new DerSequence(DerInteger.ValueOf(1), Asn1Object.FromByteArray(KemCsr("ws-kem.example.test").GetDerEncoded()));
        var pkiData = new DerSequence(new DerSequence(), new DerSequence(new DerTaggedObject(false, 0, tcr)), new DerSequence(), new DerSequence());
        var cmc = generator.Generate(new CmsProcessableByteArray(new DerObjectIdentifier(CmcRequests.PkiDataOid), pkiData.GetDerEncoded()), true).GetEncoded();

        var refusal = Assert.Throws<WstepMessages.WstepParseException>(() => CmcRequests.Unwrap(cmc));

        Assert.Equal("The CMC request asks to certify an ML-KEM-768 key, which cannot sign, so it cannot prove possession of it. "
            + "Windows autoenrollment issues signature keys only.", refusal.Message);
    }

    // ---- cert-manager and the public enrollment page --------------------------------------

    /// <summary>The cert-manager sign endpoint answers 400 with the reason, before any profile is read.</summary>
    [Fact]
    public async Task Cert_manager_answers_400_for_a_csr_over_an_ml_kem_key()
    {
        using var db = InMemoryDbContextFactory.Create();
        var type = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.CertManagerController");
        var logger = typeof(NullLogger<>).MakeGenericType(type).GetField("Instance")!.GetValue(null);
        var controller = (ControllerBase)Activator.CreateInstance(type, db, null, new SystemConfig(), null, logger)!;
        controller.ControllerContext = new ControllerContext { HttpContext = new DefaultHttpContext() };
        var requestType = ApiAssembly.TypeNamed("ModularCA.API.Controllers.v1.Integration.CertManagerSignRequest");
        var request = Activator.CreateInstance(requestType)!;
        requestType.GetProperty("Csr")!.SetValue(request,
            Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes(CompositeLane.Pem(KemCsr("k8s-kem.example.test")))));

        var result = await (Task<IActionResult>)type.GetMethod("Sign")!.Invoke(controller, [request])!;

        var bad = Assert.IsType<BadRequestObjectResult>(result);
        var body = JsonSerializer.Serialize(bad.Value);
        Assert.Contains("ML-KEM", body);
        Assert.Contains(ErrorCodes.CsrKeyCannotSign, body);
    }

    /// <summary>
    /// The public enrollment page reads the CSR with <see cref="CertificateUtil.ParseCsr"/> and
    /// answers any refusal of it 400 before the token is spent; that read refuses an ML-KEM key.
    /// The controller itself is not driven here.
    /// </summary>
    [Fact]
    public void The_public_enrollment_page_s_csr_reader_refuses_an_ml_kem_key()
        => Assert.Equal(ErrorCodes.CsrKeyCannotSign,
            Assert.Throws<InvalidRequestException>(() => CertificateUtil.ParseCsr(CompositeLane.Pem(KemCsr("qr-kem.example.test")))).Code);

    // ---- Keys only a CA, the signer, infrastructure or the console may have ----------------

    [Fact]
    public void Web_tls_refuses_an_ml_kem_key()
    {
        Assert.False(WebTlsKeyPolicy.IsAllowed(Kem, 768));
        Assert.Contains("is not permitted for the Web TLS certificate", WebTlsKeyPolicy.Refusal(Kem, 0));
    }

    [Fact]
    public async Task A_ca_is_not_created_with_an_ml_kem_key()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.CreateRootAsync("KEM Refusal Root", null, null);
        var countBefore = w.Db.CertificateAuthorities.Count();

        // The console and API refuse it first with the same rule (AdminCaController answers 400 on IsAllowed).
        Assert.False(KeyAlgorithmPolicy.IsAllowed(Kem, 0));
        // A root's key is refused by the signer, which generates it; an intermediate's by the service's own check.
        var rootRefusal = await Assert.ThrowsAsync<SigningRefusedException>(
            () => w.Creation.CreateRootAsync("KEM Root", "Example Lab", null, null, null, "US", Kem, 0, 5, null, w.SpaceId));
        Assert.Contains("'ML-KEM-768' with size/curve '0' is not permitted by KeyAlgorithmPolicy", rootRefusal.Message);
        var intermediateRefusal = await Assert.ThrowsAnyAsync<Exception>(() => w.Creation.CreateIntermediateAsync(root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "KEM Issuing", "Example Lab", null, null, null, "US", Kem, 0, 2, null, w.SpaceId));
        Assert.True(intermediateRefusal is ArgumentException or SigningRefusedException, intermediateRefusal.GetType().Name);
        Assert.Contains("not permitted", intermediateRefusal.Message);
        Assert.Equal(countBefore, w.Db.CertificateAuthorities.Count());
    }

    [Fact]
    public async Task An_infrastructure_key_is_not_an_ml_kem_key()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        var ca = await w.CreateRootAsync("KEM Infra Root", null, null);
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        var csrs = new CsrService(w.Db, new HeldKeyService(w.Db, new Microsoft.AspNetCore.DataProtection.EphemeralDataProtectionProvider(), new RecordingAuditService()));

        var refusal = await Assert.ThrowsAsync<InvalidOperationException>(
            () => csrs.GenerateInfrastructureCsrAsync("CN=KEM OCSP", Kem, 0, w.LeafProfileId, signing.Id));
        Assert.Contains("is not permitted", refusal.Message);
    }

    [Fact]
    public async Task The_signer_does_not_generate_an_ml_kem_key()
    {
        var world = SignerTestWorld.Create();
        var signer = world.CreateInProcessSigner();

        var refusal = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.GenerateKeyAsync(new KeySpec(Kem, ""), new SigningContext(nameof(MlKemRefusalTests), SigningPurpose.Ceremony, world.SpaceA, null)));

        Assert.Equal(SigningRefusalReason.OperationUnsupported, refusal.Reason);
    }

    /// <summary>The certificate builder refuses a CA certificate over an ML-KEM key and an ML-KEM certificate with a signing extended usage.</summary>
    [Fact]
    public async Task The_certificate_builder_refuses_a_ca_or_a_signing_usage_over_an_ml_kem_key()
    {
        var builder = new CertificateBuilderService(new NoServiceUrls(), ThrowingSigner.Create(), NullLogger<CertificateBuilderService>.Instance);
        var issuer = MlKemSeamTests.CertificateFor(Signer.Public, "Issuing");

        Task Build(bool isCa, List<string> keyUsages, List<string> extended) => builder.BuildCertificateAsync(
            Org.BouncyCastle.Math.BigInteger.ValueOf(9), issuer, _ => throw new InvalidOperationException("nothing is signed"),
            new X509Name("CN=kem.example.test"), KemKeys.Public, DateTime.UtcNow, DateTime.UtcNow.AddDays(1),
            keyUsages, extended, null, Guid.NewGuid(), null, isCa);

        var ca = await Assert.ThrowsAsync<ConfigurationValidationException>(() => Build(true, ["keyCertSign", "cRLSign"], []));
        Assert.Contains("cannot certify an ML-KEM key", ca.Message);
        var serverAuth = await Assert.ThrowsAsync<ConfigurationValidationException>(() => Build(false, ["keyEncipherment"], ["1.3.6.1.5.5.7.3.1"]));
        Assert.Contains("serverAuth", serverAuth.Message);
        var signature = await Assert.ThrowsAsync<ConfigurationValidationException>(() => Build(false, ["digitalSignature"], ["1.3.6.1.5.5.7.3.4"]));
        Assert.Contains("do not include keyEncipherment", signature.Message);
    }

    /// <summary>A signer the builder test never reaches: the refusals come before signing.</summary>
    private class ThrowingSigner : DispatchProxy
    {
        public static ISigningService Create() => DispatchProxy.Create<ISigningService, ThrowingSigner>();

        protected override object? Invoke(MethodInfo? targetMethod, object?[]? args)
            => throw new InvalidOperationException("The signer was reached.");
    }

    private sealed class NoServiceUrls : ICaServiceUrlService
    {
        public Task<CaServiceUrlEntity?> GetByCaCertificateIdAsync(Guid caCertificateId) => Task.FromResult<CaServiceUrlEntity?>(null);
        public Task<List<CaServiceUrlEntity>> GetAllAsync() => Task.FromResult(new List<CaServiceUrlEntity>());
        public Task<CaServiceUrlEntity> CreateOrUpdateAsync(Guid caCertificateId, string? publicBaseUrl) => Task.FromResult(new CaServiceUrlEntity());
        public Task<ModularCA.Shared.Models.ResolvedCaServiceUrls> ResolveForCaAsync(Guid caCertificateId)
            => Task.FromResult(new ModularCA.Shared.Models.ResolvedCaServiceUrls([], [], []));
        public Task<bool> DeleteAsync(Guid caCertificateId) => Task.FromResult(false);
    }
}
