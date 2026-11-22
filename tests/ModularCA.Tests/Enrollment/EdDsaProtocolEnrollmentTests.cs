using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Acme;
using ModularCA.Core.Services.Cmp;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enums;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Models.Acme;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cmp;
using Org.BouncyCastle.Asn1.Crmf;
using Org.BouncyCastle.Asn1.Nist;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Enrollment;

/// <summary>
/// ACME, EST and CMP with an Ed25519 or Ed448 key on either side, over CAs the real creation
/// service made and through the real enrollment pipeline and issuance: a device whose own key is
/// EdDSA enrolling at an ECDSA CA and at an EdDSA CA, and a device with an ECDSA key enrolling
/// at an EdDSA CA. What each protocol returns is read back as a client reads it.
/// </summary>
public sealed class EdDsaProtocolEnrollmentTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    /// <summary>The CA's key and the device's key.</summary>
    public static TheoryData<string, string> Pairings() => new()
    {
        { "ECDSA", "Ed25519" }, { "ECDSA", "Ed448" },
        { "Ed25519", "Ed25519" }, { "Ed448", "Ed448" },
        { "Ed25519", "ECDSA" }, { "Ed448", "ECDSA" },
    };

    private sealed class AlwaysMember : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }

    private sealed class PermissiveCaa : ICaaCheckService
    {
        public Task<bool> IsIssuanceAllowedAsync(string domain, bool isWildcard) => Task.FromResult(true);
    }

    /// <summary>One CA with the three protocols enabled on it, and the real pipeline over the real issuance.</summary>
    private sealed class World
    {
        public required NameConstraintIssuanceTests.IssuanceWorld W { get; init; }
        public required CertificateAuthorityEntity Ca { get; init; }
        public required X509Certificate CaCertificate { get; init; }
        public required EnrollmentPipeline Pipeline { get; init; }
        public required CaResolverService Resolver { get; init; }
        public IProtocolAuditService Audit { get; } = InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create();

        public static async Task<World> CreateAsync(string caAlgorithm)
        {
            var w = EdDsa.SeededWorld();
            var ca = await EdDsa.RootAsync(w, caAlgorithm);
            var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
            // A device certificate: no usage restriction beyond the profile's own, and DNS names allowed.
            foreach (var protocol in new[] { "ACME", "EST", "CMP" })
            {
                var config = w.Db.CaProtocolConfigs.SingleOrDefault(p => p.CaId == ca.Id && p.Protocol == protocol);
                if (config == null)
                {
                    config = new CaProtocolConfigEntity { Id = Guid.NewGuid(), CaId = ca.Id, Protocol = protocol };
                    w.Db.CaProtocolConfigs.Add(config);
                }
                config.IsEnabled = true;
                config.SigningProfileId = signing.Id;
                config.CertProfileId = w.LeafProfileId;
                config.RequestProfileId = null;
                // EST enrolls for a caller the HTTP layer authenticated; the tests pass one in.
                config.EstHttpAuthEnabled = true;
            }
            w.Db.SaveChanges();

            var resolver = new CaResolverService(w.Db);
            var profiles = new ProfileResolutionService(w.Db, NullLogger<ProfileResolutionService>.Instance);
            var pipeline = new EnrollmentPipeline(w.Db, resolver,
                new EnrollmentAuthorizationService(w.Db, new EnrollmentTokenService(w.Db, w.Signer), resolver, new AlwaysMember(),
                    NullLogger<EnrollmentAuthorizationService>.Instance),
                new RequestProfileValidationService(w.Db, profiles), profiles,
                w.Issuance, new NoopNotificationService(), NullLogger<EnrollmentPipeline>.Instance);
            return new World
            {
                W = w, Ca = ca, CaCertificate = EdDsa.CertificateOf(w, ca.CertificateId), Pipeline = pipeline, Resolver = resolver,
            };
        }
    }

    private static AsymmetricCipherKeyPair Keys(string algorithm)
        => algorithm == "ECDSA" ? KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256") : KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");

    /// <summary>A PKCS#10 for <paramref name="dnsName"/> signed with the key's own algorithm.</summary>
    private static Pkcs10CertificationRequest Csr(AsymmetricCipherKeyPair keys, string dnsName)
    {
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, dnsName)));
        var attributes = new DerSet(new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions.Generate())));
        var csr = new Pkcs10CertificationRequest(
            new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public), keys.Private, new SecureRandom()),
            new X509Name($"CN={dnsName}"), keys.Public, attributes);
        Assert.True(csr.Verify());
        return csr;
    }

    private static void AssertIssued(World world, X509Certificate cert, AsymmetricCipherKeyPair keys, string caAlgorithm)
    {
        Assert.True(PublicKeyEquality.Same(keys.Public, cert.GetPublicKey()));
        Assert.Equal(EdDsa.SignatureOidOf(caAlgorithm), cert.SigAlgOid);
        cert.Verify(world.CaCertificate.GetPublicKey());
    }

    // ── ACME ────────────────────────────────────────────────────────────────────────────────

    [Theory]
    [MemberData(nameof(Pairings))]
    public async Task Acme_finalizes_an_order_and_serves_the_chain(string caAlgorithm, string deviceAlgorithm)
    {
        var world = await World.CreateAsync(caAlgorithm);
        var service = new AcmeOrderService(world.W.Db, world.Audit, world.Pipeline, new PermissiveCaa());
        const string name = "device-01.acme.test";
        var order = new AcmeOrderEntity
        {
            AccountId = Guid.NewGuid(),
            Status = nameof(AcmeOrderStatus.Ready),
            IdentifiersJson = JsonSerializer.Serialize(new List<AcmeIdentifier> { new() { Type = "dns", Value = name } }),
            ExpiresAt = DateTime.UtcNow.AddHours(24),
            CreatedAt = DateTime.UtcNow,
            CaLabel = world.Ca.Label,
        };
        world.W.Db.AcmeOrders.Add(order);
        world.W.Db.SaveChanges();
        var keys = Keys(deviceAlgorithm);
        var csr = Convert.ToBase64String(Csr(keys, name).GetDerEncoded()).Replace('+', '-').Replace('/', '_').TrimEnd('=');

        var dto = await service.FinalizeAsync(order.Id, csr, "https://ca.acme.test", world.Ca);

        Assert.Equal("valid", dto.Status);
        var pem = await service.DownloadCertificateAsync(order.Id);
        Assert.NotNull(pem);
        var chain = new X509CertificateParser().ReadCertificates(System.Text.Encoding.ASCII.GetBytes(pem!));
        AssertIssued(world, chain[0], keys, caAlgorithm);
        Assert.Contains(name, chain[0].GetSubjectAlternativeNames().Select(n => n[1]?.ToString()));
    }

    // ── EST ─────────────────────────────────────────────────────────────────────────────────

    [Theory]
    [MemberData(nameof(Pairings))]
    public async Task Est_simple_enroll_answers_a_certs_only_message_with_the_certificate(string caAlgorithm, string deviceAlgorithm)
    {
        var world = await World.CreateAsync(caAlgorithm);
        var profiles = new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance);
        var est = new EstService(world.W.Db, world.W.World.Keystore, world.Resolver, world.Audit,
            new RequestProfileValidationService(world.W.Db, profiles), new StubSecurityPolicyService(new SecurityPolicyEntity()),
            world.Pipeline, NullLogger<EstService>.Instance);
        var keys = Keys(deviceAlgorithm);
        var csr = Convert.ToBase64String(Csr(keys, "sensor-01.acme.test").GetDerEncoded());

        var answer = await est.SimpleEnrollAsync(csr, world.Ca.Label, "10.0.0.5", clientCert: null, isAuthenticated: true, callerUsername: "sensor-01.acme.test");

        // application/pkcs7-mime; smime-type=certs-only: a SignedData with no signer and the certificate.
        var signed = new CmsSignedData(answer);
        Assert.Empty(signed.GetSignerInfos().GetSigners());
        var cert = Assert.Single(signed.GetCertificates().EnumerateMatches(null), c => c.GetBasicConstraints() < 0);
        AssertIssued(world, cert, keys, caAlgorithm);

        // /cacerts carries the CA certificate, again unsigned.
        var bundle = new CmsSignedData(await est.GetCaCertsAsync(world.Ca.Label));
        Assert.Empty(bundle.GetSignerInfos().GetSigners());
        Assert.Contains(bundle.GetCertificates().EnumerateMatches(null), c => c.Equals(world.CaCertificate));
    }

    // ── CMP ─────────────────────────────────────────────────────────────────────────────────

    private static readonly AlgorithmIdentifier Sha256 = new(NistObjectIdentifiers.IdSha256, DerNull.Instance);
    private static readonly AlgorithmIdentifier HmacSha256 = new(PkcsObjectIdentifiers.IdHmacWithSha256, DerNull.Instance);

    private static byte[] Random(int n)
    {
        var bytes = new byte[n];
        new SecureRandom().NextBytes(bytes);
        return bytes;
    }

    /// <summary>A request body for one certificate over <paramref name="keys"/>, with proof of possession signed by that key.</summary>
    private static PkiBody CertificateRequestBody(int type, AsymmetricCipherKeyPair keys, string subject)
    {
        var template = new CertTemplateBuilder()
            .SetSubject(new X509Name(subject))
            .SetSubjectPublicKeyInfo(SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(keys.Public))
            .Build();
        var certRequest = new CertRequest(DerInteger.ValueOf(0), template, null);
        var algorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public);
        var popSigner = SignerUtilities.GetSigner(algorithm);
        popSigner.Init(true, keys.Private);
        var toSign = certRequest.GetDerEncoded();
        popSigner.BlockUpdate(toSign, 0, toSign.Length);
        var popo = new ProofOfPossession(new PopoSigningKey(null,
            Org.BouncyCastle.Operators.Utilities.DefaultSignatureAlgorithmFinder.Instance.Find(algorithm),
            new DerBitString(popSigner.GenerateSignature())));
        return new PkiBody(type, new CertReqMessages(new CertReqMsg(certRequest, popo, null)));
    }

    private static PkiHeaderBuilder Header(string subject, string caSubject)
        => new PkiHeaderBuilder(PkiHeader.CMP_2000, new GeneralName(new X509Name(subject)), new GeneralName(new X509Name(caSubject)))
            .SetMessageTime(new DerGeneralizedTime(DateTime.UtcNow))
            .SetTransactionID(new DerOctetString(Random(16)))
            .SetSenderNonce(new DerOctetString(Random(16)));

    /// <summary>An ir protected by a MAC from the shared secret, as a device that has no certificate yet sends it.</summary>
    private static byte[] InitializationRequest(AsymmetricCipherKeyPair keys, string subject, string caSubject, byte[] secret, string reference)
    {
        var body = CertificateRequestBody(PkiBody.TYPE_INIT_REQ, keys, subject);
        var salt = Random(16);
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
        var algorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(held.GetPublicKey());
        var header = Header(subject, caSubject)
            .SetProtectionAlg(Org.BouncyCastle.Operators.Utilities.DefaultSignatureAlgorithmFinder.Instance.Find(algorithm))
            .Build();
        var signer = SignerUtilities.GetSigner(algorithm);
        signer.Init(true, heldKey);
        var protectedPart = new DerSequence(header, body).GetDerEncoded();
        signer.BlockUpdate(protectedPart, 0, protectedPart.Length);
        return new PkiMessage(header, body, new DerBitString(signer.GenerateSignature()),
            [new CmpCertificate(held.CertificateStructure)]).GetDerEncoded();
    }

    private static X509Certificate IssuedIn(PkiMessage response, int expectedType)
    {
        Assert.True(response.Body.Type == expectedType, response.Body.Type == PkiBody.TYPE_ERROR
            ? $"error: {ErrorMsgContent.GetInstance(response.Body.Content).PkiStatusInfo.StatusString?[0].GetString()}"
            : $"body type {response.Body.Type}");
        var reply = Assert.Single(CertRepMessage.GetInstance(response.Body.Content).GetResponse());
        Assert.True(reply.Status.Status.IntValueExact == 0, reply.Status.StatusString?[0].GetString());
        return new X509Certificate(reply.CertifiedKeyPair.CertOrEncCert.Certificate.X509v3PKCert);
    }

    /// <summary>
    /// A device enrolls with an ir under a shared secret, then asks for a second certificate with
    /// a cr it signs with the first: the request's signature protection is verified under the
    /// device's key (EdDSA where the device's key is), and the response is protected by the CA's
    /// key (EdDSA where the CA's key is) and verifies under the certificate in extraCerts.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pairings))]
    public async Task Cmp_answers_an_initialization_request_and_then_a_signed_certification_request(string caAlgorithm, string deviceAlgorithm)
    {
        var world = await World.CreateAsync(caAlgorithm);
        var tokens = new EnrollmentTokenService(world.W.Db, world.W.Signer);
        var cmp = new CmpService(world.W.Db, world.W.World.Keystore,
            InstanceCeremonyEndpointTests.Fake<ICertificateRevocationService>.Create(), world.Resolver, world.Audit,
            world.Pipeline, tokens, NullLogger<CmpService>.Instance, world.W.Signer);
        var (_, secret) = await tokens.GenerateCmpSharedSecretAsync(Guid.NewGuid(), "device-ref", TimeSpan.FromHours(1), 0, world.Ca.Id, world.Ca.SpaceId);
        var caSubject = world.CaCertificate.SubjectDN.ToString();
        var keys = Keys(deviceAlgorithm);

        var first = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
            InitializationRequest(keys, "CN=plc-01.acme.test", caSubject, System.Text.Encoding.UTF8.GetBytes(secret), "device-ref"),
            world.Ca.Label, "10.0.0.5")));
        var held = IssuedIn(first, PkiBody.TYPE_INIT_REP);
        AssertIssued(world, held, keys, caAlgorithm);

        var newKeys = Keys(deviceAlgorithm);
        var second = PkiMessage.GetInstance(Asn1Object.FromByteArray(await cmp.ProcessRequestAsync(
            SignedCertificateRequest(newKeys, held, keys.Private, caSubject), world.Ca.Label, "10.0.0.5")));
        AssertIssued(world, IssuedIn(second, PkiBody.TYPE_CERT_REP), newKeys, caAlgorithm);

        Assert.Equal(EdDsa.SignatureOidOf(caAlgorithm), second.Header.ProtectionAlg.Algorithm.Id);
        var signerCert = new X509Certificate(second.GetExtraCerts()[0].X509v3PKCert);
        signerCert.Verify(world.CaCertificate.GetPublicKey());
        var verifier = SignerUtilities.GetSigner(second.Header.ProtectionAlg.Algorithm.Id);
        verifier.Init(false, signerCert.GetPublicKey());
        var protectedPart = new DerSequence(second.Header, second.Body).GetDerEncoded();
        verifier.BlockUpdate(protectedPart, 0, protectedPart.Length);
        Assert.True(verifier.VerifySignature(second.Protection.GetBytes()));
    }
}
