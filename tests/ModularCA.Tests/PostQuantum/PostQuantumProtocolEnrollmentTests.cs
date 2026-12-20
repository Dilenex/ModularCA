using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Core.Services.Est;
using ModularCA.Core.Services.Scep;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;
using Xunit.Abstractions;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Areas 5, 6, 7 and 11 of the post-quantum lane: EST, CMP, ACME and SCEP at each issuing CA,
/// through the real enrollment pipeline and issuance. A device enrolls with a classical key
/// (ECDSA P-256) and with an ML-DSA-65 key; what each protocol returns is read back as a client
/// reads it. SCEP is refused, as it is for every CA whose key is not RSA.
/// </summary>
public sealed class PostQuantumProtocolEnrollmentTests(ITestOutputHelper output)
{
    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    /// <summary>One issuing CA of a new world with the protocols enabled on it.</summary>
    private sealed record Enabled(PostQuantumWorld World, string Algorithm, EnrollmentPipeline Pipeline, CaResolverService Resolver)
    {
        public CertificateAuthorityEntity Ca => World.Issuing(Algorithm);
        public X509Certificate CaCertificate => World.IssuingCertificate(Algorithm);

        public static async Task<Enabled> CreateAsync(string algorithm, params string[] protocols)
        {
            var world = await PostQuantumWorld.CreateAsync();
            var (pipeline, resolver) = world.EnableProtocols(world.Issuing(algorithm), protocols);
            return new Enabled(world, algorithm, pipeline, resolver);
        }

        /// <summary>Asserts that <paramref name="cert"/> carries the device's key and chains to the root through this CA.</summary>
        public void AssertIssued(X509Certificate cert, AsymmetricCipherKeyPair keys)
        {
            Assert.True(PublicKeyEquality.Same(keys.Public, cert.GetPublicKey()));
            World.AssertChains(cert, Algorithm);
        }
    }

    // ── ACME ────────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// An order that is ready is finalized with the device's PKCS#10 and the chain is downloaded.
    /// The account key that signs the ACME requests is outside this test, which starts at the
    /// order; ML-DSA account keys are tested in <c>AcmeMlDsaAccountKeyTests</c>.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCasAndSubjectKeys), MemberType = typeof(Pq))]
    public async Task Acme_finalizes_an_order_and_serves_the_chain(string caAlgorithm, string deviceAlgorithm)
    {
        var e = await Enabled.CreateAsync(caAlgorithm, "ACME");
        var service = new AcmeOrderService(e.World.W.Db, PostQuantumWorld.NoAudit(), e.Pipeline, new PermissiveCaa());
        const string name = "device-01.example.test";
        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(),
            Status = nameof(AcmeOrderStatus.Ready),
            IdentifiersJson = JsonSerializer.Serialize(new List<AcmeIdentifier> { new() { Type = "dns", Value = name } }),
            ExpiresAt = DateTime.UtcNow.AddHours(24),
            CreatedAt = DateTime.UtcNow,
            CaLabel = e.Ca.Label,
        };
        e.World.W.Db.AcmeOrders.Add(order);
        e.World.W.Db.SaveChanges();
        var keys = Pq.Keys(deviceAlgorithm);
        var csr = Convert.ToBase64String(Pq.Csr(keys, name).GetDerEncoded()).Replace('+', '-').Replace('/', '_').TrimEnd('=');

        var dto = await service.FinalizeAsync(order.Id, csr, "https://ca.lab.example", e.Ca);

        Assert.Equal("valid", dto.Status);
        var pem = await service.DownloadCertificateAsync(order.Id);
        Assert.NotNull(pem);
        var chain = new X509CertificateParser().ReadCertificates(System.Text.Encoding.ASCII.GetBytes(pem!));
        e.AssertIssued(chain[0], keys);
        Assert.Contains(name, chain[0].GetSubjectAlternativeNames().Select(n => n[1]?.ToString()));
        Assert.Contains(chain, c => c.Equals(e.CaCertificate));
        output.WriteLine($"Q0.4: ACME chain download under {caAlgorithm} for a {deviceAlgorithm} key: {pem!.Length} characters, {chain.Count} certificates, finalize CSR {csr.Length} characters");
    }

    // ── EST ─────────────────────────────────────────────────────────────────────────────────

    [Theory]
    [MemberData(nameof(Pq.IssuingCasAndSubjectKeys), MemberType = typeof(Pq))]
    public async Task Est_simple_enroll_answers_a_certs_only_message_with_the_certificate(string caAlgorithm, string deviceAlgorithm)
    {
        var e = await Enabled.CreateAsync(caAlgorithm, "EST");
        var profiles = new ProfileResolutionService(e.World.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(e.World.W.Db, e.World.W.World.Keystore, e.Resolver, PostQuantumWorld.NoAudit(),
            new RequestProfileValidationService(e.World.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            e.Pipeline, NullLogger<EstService>.Instance);
        var keys = Pq.Keys(deviceAlgorithm);
        var csr = Convert.ToBase64String(Pq.Csr(keys, "sensor-01.example.test").GetDerEncoded());

        var answer = await est.SimpleEnrollAsync(csr, e.Ca.Label, "10.0.0.5", clientCert: null, isAuthenticated: true, callerUsername: "sensor-01.example.test");

        // application/pkcs7-mime; smime-type=certs-only: a SignedData with no signer and the certificate.
        var signed = new CmsSignedData(answer);
        Assert.Empty(signed.GetSignerInfos().GetSigners());
        var cert = Assert.Single(signed.GetCertificates().EnumerateMatches(null), c => c.GetBasicConstraints() < 0);
        e.AssertIssued(cert, keys);

        var bundle = new CmsSignedData(await est.GetCaCertsAsync(e.Ca.Label));
        Assert.Empty(bundle.GetSignerInfos().GetSigners());
        Assert.Contains(bundle.GetCertificates().EnumerateMatches(null), c => c.Equals(e.CaCertificate));
        output.WriteLine($"Q0.4: EST simpleenroll under {caAlgorithm} for a {deviceAlgorithm} key: request {csr.Length} characters, answer {answer.Length} bytes");
    }

    /// <summary>
    /// Pins today's behavior, which the owner has not decided on: EST <c>cacerts</c> of an enabled
    /// issuing CA still carries its parent root's certificate while that root is disabled. Each
    /// certificate's anonymous download follows its own CA, but a chain is built from the issuer up.
    /// </summary>
    [Fact]
    public async Task Est_ca_certs_of_an_enabled_child_still_carry_a_disabled_parents_certificate()
    {
        var e = await Enabled.CreateAsync(Pq.MlDsa65, "EST");
        var profiles = new ProfileResolutionService(e.World.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(e.World.W.Db, e.World.W.World.Keystore, e.Resolver, PostQuantumWorld.NoAudit(),
            new RequestProfileValidationService(e.World.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            e.Pipeline, NullLogger<EstService>.Instance);
        e.World.W.Db.ChangeTracker.Clear();
        e.World.W.Db.CertificateAuthorities.Single(c => c.Id == e.World.Root.Id).IsEnabled = false;
        e.World.W.Db.SaveChanges();

        var bundle = new CmsSignedData(await est.GetCaCertsAsync(e.Ca.Label));

        Assert.Contains(bundle.GetCertificates().EnumerateMatches(null), c => c.Equals(e.World.RootCertificate));
    }

    // ── CMP ─────────────────────────────────────────────────────────────────────────────────

    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);

    private static byte[] RandomBytes(int n)
    {
        var bytes = new byte[n];
        new SecureRandom().NextBytes(bytes);
        return bytes;
    }

    /// <summary>The identifier of the algorithm <paramref name="key"/> signs with, as BouncyCastle writes it.</summary>
    private static AlgorithmIdentifier SignatureIdentifierOf(AsymmetricKeyParameter key)
        => Org.BouncyCastle.Operators.Utilities.DefaultSignatureAlgorithmFinder.Instance.Find(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(key));

    private static byte[] Sign(AsymmetricKeyParameter privateKey, AsymmetricKeyParameter publicKey, byte[] data)
    {
        var signer = SignerUtilities.GetSigner(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(publicKey));
        signer.Init(true, privateKey);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>A request body for one certificate over <paramref name="keys"/>, with proof of possession signed by that key.</summary>
    private static PkiBody CertificateRequestBody(int type, AsymmetricCipherKeyPair keys, string subject)
    {
        var template = new CertTemplateBuilder()
            .SetSubject(new X509Name(subject))
            .SetSubjectPublicKeyInfo(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keys.Public))
            .Build();
        var certRequest = new CertRequest(DerInteger.ValueOf(0), template, null);
        var popo = new ProofOfPossession(new PopoSigningKey(null, SignatureIdentifierOf(keys.Public),
            new DerBitString(Sign(keys.Private, keys.Public, certRequest.GetDerEncoded()))));
        return new PkiBody(type, new CertReqMessages(new CertReqMsg(certRequest, popo, null)));
    }

    private static PkiHeaderBuilder Header(string subject, string caSubject)
        => new PkiHeaderBuilder(PkiHeader.CMP_2000, new GeneralName(new X509Name(subject)), new GeneralName(new X509Name(caSubject)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(RandomBytes(16)))
            .SetSenderNonce(new DerOctetString(RandomBytes(16)));

    /// <summary>An ir protected by a MAC from the shared secret, as a device that has no certificate yet sends it.</summary>
    private static byte[] InitializationRequest(AsymmetricCipherKeyPair keys, string subject, string caSubject, byte[] secret, string reference)
    {
        var body = CertificateRequestBody(PkiBody.TYPE_INIT_REQ, keys, subject);
        var salt = RandomBytes(16);
        const int iterations = 1000;
        var header = Header(subject, caSubject)
            .SetSenderKID(new DerOctetString(System.Text.Encoding.UTF8.GetBytes(reference)))
            .SetProtectionAlg(new AlgorithmIdentifier(new DerObjectIdentifier("1.2.840.113533.7.66.13"),
                new PbmParameter(salt, Sha256, iterations, HmacSha256)))
            .Build();
        var mac = MacUtilities.GetMac(HmacSha256.Algorithm);
        mac.Init(new Org.BouncyCastle.Crypto.Parameters.KeyParameter(CmpService.DerivePbmKey(secret, salt, Sha256, iterations)));
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        mac.BlockUpdate(protectedPart, 0, protectedPart.Length);
        var tag = new byte[mac.GetMacSize()];
        mac.DoFinal(tag, 0);
        return new PkiMessage(header, body, new DerBitString(tag)).GetDerEncoded();
    }

    /// <summary>A cr for a new key, protected by a signature with the key of the certificate the device already holds.</summary>
    private static byte[] SignedCertificateRequest(AsymmetricCipherKeyPair newKeys, X509Certificate held, AsymmetricKeyParameter heldKey, string caSubject)
    {
        var subject = held.SubjectDN.ToString();
        var body = CertificateRequestBody(PkiBody.TYPE_CERT_REQ, newKeys, subject);
        var header = Header(subject, caSubject).SetProtectionAlg(SignatureIdentifierOf(held.GetPublicKey())).Build();
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        return new PkiMessage(header, body, new DerBitString(Sign(heldKey, held.GetPublicKey(), protectedPart)),
            [new CmpCertificate(held.CertificateStructure)]).GetDerEncoded();
    }

    private static X509Certificate IssuedIn(PkiMessage response, int expectedType, ErrorLog<CmpService> log)
    {
        Assert.True(response.Body.Type == expectedType, response.Body.Type == PkiBody.TYPE_ERROR
            ? $"error: {ErrorMsgContent.GetInstance(response.Body.Content).PkiStatusInfo.StatusString?[0].GetString()} {log}"
            : $"body type {response.Body.Type}");
        var reply = Assert.Single(CertRepMessage.GetInstance(response.Body.Content).GetResponse());
        Assert.True(reply.Status.Status.IntValueExact == 0, $"{reply.Status.StatusString?[0].GetString()} {log}");
        return new X509Certificate(reply.CertifiedKeyPair.CertOrEncCert.Certificate.X509v3PKCert);
    }

    /// <summary>
    /// A device enrolls with an ir under a shared secret, then asks for a second certificate with
    /// a cr it signs with the first. The request's signature protection is verified under the
    /// device's key (ML-DSA-65 where the device's key is), and the response is protected by a
    /// post-quantum signature that verifies under the certificate in extraCerts: the CA's own, or
    /// the CA's dedicated CMP signing certificate once it has one, which chains to the CA.
    /// </summary>
    [Theory]
    [InlineData(Pq.MlDsa65, Pq.EcdsaP256, false)]
    [InlineData(Pq.SlhDsa128F, Pq.EcdsaP256, false)]
    [InlineData(Pq.MlDsa65, Pq.EcdsaP256, true)]
    [InlineData(Pq.SlhDsa128F, Pq.EcdsaP256, true)]
    [InlineData(Pq.MlDsa65, Pq.MlDsa65, false)]
    [InlineData(Pq.SlhDsa128F, Pq.MlDsa65, false)]
    public async Task Cmp_answers_an_initialization_request_and_then_a_signed_certification_request(string caAlgorithm, string deviceAlgorithm, bool dedicatedSigner)
    {
        var e = await Enabled.CreateAsync(caAlgorithm, "CMP");
        if (dedicatedSigner)
            await e.World.W.Creation.ReissueInfrastructureCertsAsync(e.Ca.Id, reissueOcsp: false, reissueTsa: false, reissueCmpSigner: true);
        var tokens = new EnrollmentTokenService(e.World.W.Db, e.World.W.Signer);
        var log = new ErrorLog<CmpService>();
        var cmp = new CmpService(e.World.W.Db,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), e.Resolver, PostQuantumWorld.NoAudit(),
            e.Pipeline, tokens, log, e.World.W.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "device-ref", TimeSpan.FromHours(1), 0, e.Ca.Id, e.Ca.SpaceId);
        var caSubject = e.CaCertificate.SubjectDN.ToString();
        var keys = Pq.Keys(deviceAlgorithm);

        var first = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
            InitializationRequest(keys, "CN=plc-01.example.test", caSubject, System.Text.Encoding.UTF8.GetBytes(secret), "device-ref"),
            e.Ca.Label, "10.0.0.5")));
        var held = IssuedIn(first, PkiBody.TYPE_INIT_REP, log);
        e.AssertIssued(held, keys);

        var newKeys = Pq.Keys(deviceAlgorithm);
        var request = SignedCertificateRequest(newKeys, held, keys.Private, caSubject);
        var answer = await cmp.ProcessRequestAsync(request, e.Ca.Label, "10.0.0.5");
        var second = PkiMessage.GetInstance(Asn1Object.FromByteArray(answer));
        e.AssertIssued(IssuedIn(second, PkiBody.TYPE_CERT_REP, log), newKeys);

        Pq.AssertIdentifier(caAlgorithm, second.Header.ProtectionAlg);
        var signerCert = new X509Certificate(second.GetExtraCerts()[0].X509v3PKCert);
        if (dedicatedSigner)
        {
            Assert.Equal(e.World.CertificateOf(e.World.Reload(e.Ca).CmpSigningCertificateId), signerCert);
            e.World.AssertChains(signerCert, caAlgorithm);
            Assert.True(signerCert.GetKeyUsage()[0], "digitalSignature");
        }
        else
        {
            // The CA key protects the response itself while the CA has no CMP signing certificate.
            Assert.Equal(e.CaCertificate, signerCert);
        }
        Pq.AssertKeyType(caAlgorithm, signerCert.GetPublicKey());
        Assert.Equal(Pq.SignatureLength(caAlgorithm), second.Protection.GetBytes().Length);
        var protectedPart = new DerSequence(second.Header, second.Body).GetDerEncoded();
        Assert.True(Pq.Verifies(signerCert.GetPublicKey(), caAlgorithm, second.Protection.GetBytes(), protectedPart));
        output.WriteLine($"Q0.4: CMP cr under {caAlgorithm} for a {deviceAlgorithm} key ({(dedicatedSigner ? "dedicated CMP signer" : "CA key protects")}): request {request.Length} bytes, answer {answer.Length} bytes");
    }

    /// <summary>
    /// A device that already holds an ML-DSA-65 certificate of the CA asks for a certificate over
    /// a new classical key with a cr it protects with its ML-DSA-65 signature. This is the
    /// signature-based protection of RFC 9810 with a post-quantum signer, apart from what key the
    /// new certificate is for.
    /// </summary>
    [Theory]
    [InlineData(Pq.MlDsa65)]
    [InlineData(Pq.SlhDsa128F)]
    public async Task Cmp_accepts_a_certification_request_protected_by_an_ml_dsa_65_signature(string caAlgorithm)
    {
        var e = await Enabled.CreateAsync(caAlgorithm, "CMP");
        var log = new ErrorLog<CmpService>();
        var cmp = new CmpService(e.World.W.Db,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), e.Resolver, PostQuantumWorld.NoAudit(),
            e.Pipeline, new EnrollmentTokenService(e.World.W.Db, e.World.W.Signer), log, e.World.W.Signer);
        var heldKeys = Pq.Keys(Pq.MlDsa65);
        var held = CertificateUtil.ParseFromPem((await e.World.W.IssueLeafAsync(e.Ca, "CN=plc-02.example.test", [],
            keys: heldKeys, csrSignatureAlgorithm: Pq.MlDsa65)).Pem);
        Pq.AssertKeyType(Pq.MlDsa65, held.GetPublicKey());

        var newKeys = Pq.Keys(Pq.EcdsaP256);
        var answer = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
            SignedCertificateRequest(newKeys, held, heldKeys.Private, e.CaCertificate.SubjectDN.ToString()), e.Ca.Label, "10.0.0.5")));

        e.AssertIssued(IssuedIn(answer, PkiBody.TYPE_CERT_REP, log), newKeys);
    }

    // ── SCEP ────────────────────────────────────────────────────────────────────────────────

    /// <summary>
    /// SCEP cannot run on a post-quantum CA: a SCEP client encrypts its request to the CA
    /// certificate with RSA key transport. Enabling it is refused, and a configuration that is
    /// enabled all the same is refused on every operation with the reason and the CA's algorithm.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task Scep_is_refused_at_a_post_quantum_ca_with_the_reason(string caAlgorithm)
    {
        var e = await Enabled.CreateAsync(caAlgorithm, "SCEP");
        var requestsBefore = e.World.W.Db.CertificateRequests.Count();
        var caRow = e.World.W.Db.Certificates.Single(c => c.CertificateId == e.Ca.CertificateId);
        Assert.Equal(caAlgorithm, ProtocolCompatibility.KeyAlgorithmOf(caRow), ignoreCase: true);
        Assert.NotNull(ProtocolCompatibility.RefusalForEnabling("SCEP", ProtocolCompatibility.KeyAlgorithmOf(caRow)));
        var scep = new ScepService(e.World.W.Db, e.Resolver, PostQuantumWorld.NoAudit(), e.Pipeline,
            NullLogger<ScepService>.Instance, e.World.W.Signer);

        foreach (var call in new Func<Task>[]
                 {
                     () => scep.GetCaCapsAsync(e.Ca.Label, "10.0.0.5"),
                     () => scep.GetCaCertAsync(e.Ca.Label, "10.0.0.5"),
                     () => scep.PkiOperationAsync([0x30, 0x00], e.Ca.Label, "10.0.0.5"),
                 })
        {
            var refusal = await Assert.ThrowsAsync<ProtocolIncompatibleException>(call);
            Assert.Equal(ProtocolCompatibility.ScepRequiresRsaKey, refusal.Advisory.Reason);
            Assert.Contains(caAlgorithm, refusal.Message, StringComparison.OrdinalIgnoreCase);
            output.WriteLine($"SCEP at {caAlgorithm}: {refusal.Advisory.Reason}: {refusal.Message}");
        }
        Assert.Equal(requestsBefore, e.World.W.Db.CertificateRequests.Count());
        Assert.Empty(e.World.W.Db.ScepTransactions);
    }
}
