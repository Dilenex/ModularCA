using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Models;
using ModularCA.Core.Services;
using ModularCA.Core.Services.SchedulerJobs;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models.Config;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum.Composite;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// A Composite ML-DSA key the server generates for a subject (RFC 10073): the request service
/// makes the key, signs the PKCS#10 with it, both halves, holds the key, and after issuance
/// hands key and chain over once as PKCS#12. The profile's allowed-key rules apply to a
/// composite name as to any other, and an RSA minimum applies to the RSA half.
/// </summary>
public sealed class CompositeServerKeyTests
{
    private const string Password = "correct horse battery";

    /// <summary>A composite hierarchy with a requester, the request service and the held-key service over one database.</summary>
    private sealed class Desk
    {
        private Desk(CompositeWorld world)
        {
            World = world;
            User = new UserEntity { Id = Guid.NewGuid(), Username = "requester", Email = "requester@example.test" };
            world.W.Db.Users.Add(User);
            world.W.Db.SaveChanges();
            HeldKeys = new HeldKeyService(world.W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService());
            Requests = new CsrService(world.W.Db, HeldKeys);
        }

        public CompositeWorld World { get; }
        public UserEntity User { get; }
        public HeldKeyService HeldKeys { get; }
        public CsrService Requests { get; }
        public Guid LeafProfileId => World.W.LeafProfileId;
        public Guid SigningProfileId => World.SigningProfileOf(World.Issuing).Id;

        /// <summary>
        /// A hierarchy under <see cref="CompositeLane.MlDsa65EcdsaP384"/> whose leaf profile and
        /// issuing CA allow <paramref name="subjectAlgorithms"/> beside the seeded lists, as an
        /// administrator would add them.
        /// </summary>
        public static async Task<Desk> CreateAsync(params string[] subjectAlgorithms)
        {
            var world = await CompositeWorld.CreateAsync();
            var leaf = world.W.Db.CertProfiles.Single(p => p.Id == world.W.LeafProfileId);
            leaf.AllowedKeyAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms.Concat(subjectAlgorithms));
            leaf.AllowedSignatureAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms.Concat(subjectAlgorithms));
            world.W.Db.SaveChanges();
            CompositeWorld.AllowSubjectKeys(world.W, world.Issuing, subjectAlgorithms);
            return new Desk(world);
        }

        public CreateCsrRequest RequestFor(string algorithm, string commonName) => new()
        {
            SubjectName = $"CN={commonName}",
            KeyAlgorithm = algorithm,
            KeySize = "",
            SignatureAlgorithm = algorithm,
            CertificateProfileId = LeafProfileId,
            SigningProfileId = SigningProfileId,
        };

        public async Task<X509Certificate> IssueAsync(Guid requestId)
        {
            var request = World.W.Db.CertificateRequests.Single(r => r.Id == requestId);
            request.Status = "Approved";
            World.W.Db.SaveChanges();
            var issued = await World.W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30));
            return CertificateUtil.ParseFromPem(issued.Pem);
        }
    }

    private static Pkcs10CertificationRequest Parse(string pem)
        => Assert.IsType<Pkcs10CertificationRequest>(new PemReader(new StringReader(pem)).ReadObject());

    /// <summary>The same request with one bit of its signature changed at <paramref name="index"/>.</summary>
    private static Pkcs10CertificationRequest WithSignatureBitFlipped(Pkcs10CertificationRequest request, int index)
    {
        var signature = request.GetSignatureOctets();
        signature[index] ^= 0x01;
        return new Pkcs10CertificationRequest(
            new DerSequence(request.GetCertificationRequestInfo(), request.SignatureAlgorithm, new DerBitString(signature)).GetDerEncoded());
    }

    /// <summary>
    /// Asserts that <paramref name="request"/> is over a composite key of <paramref name="algorithm"/>
    /// and signed with it: it verifies as a whole, and with one bit changed in either half it does not.
    /// </summary>
    private static CompositeMlDsaPublicKey AssertSignedWithBothHalves(string algorithm, Pkcs10CertificationRequest request)
    {
        var composite = CompositeLane.Algorithm(algorithm);
        CompositeLane.AssertIdentifier(algorithm, request.GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm);
        CompositeLane.AssertIdentifier(algorithm, request.SignatureAlgorithm);
        var publicKey = Assert.IsType<CompositeMlDsaPublicKey>(KeyCodec.PublicKeyOf(request));
        Assert.Same(composite, publicKey.Algorithm);
        Assert.True(request.GetSignatureOctets().Length > composite.MlDsaSignatureLength);

        Assert.True(SignatureVerification.VerifyRequest(request));
        Assert.False(SignatureVerification.VerifyRequest(WithSignatureBitFlipped(request, 100)), "the ML-DSA half was changed and the request still verified");
        Assert.False(SignatureVerification.VerifyRequest(WithSignatureBitFlipped(request, composite.MlDsaSignatureLength + 5)),
            "the traditional half was changed and the request still verified");
        return publicKey;
    }

    [Theory]
    [MemberData(nameof(CompositeLane.SubjectAlgorithms), MemberType = typeof(CompositeLane))]
    public async Task A_composite_key_the_server_generates_is_requested_issued_and_delivered_once_as_pkcs12(string algorithm)
    {
        var desk = await Desk.CreateAsync(algorithm);

        var generated = await desk.Requests.GenerateCsrAsync(desk.RequestFor(algorithm, "server-key-01.example.test"), desk.User.Id);

        // The request: over the composite key, signed by it with both halves, and the key held.
        Assert.True(generated.KeyHeld);
        var subjectKey = AssertSignedWithBothHalves(algorithm, Parse(generated.CsrPem));
        var row = desk.World.W.Db.CertificateRequests.Single(r => r.Id == generated.RequestId);
        Assert.Equal(algorithm, row.KeyAlgorithm);
        Assert.Equal(algorithm, row.SignatureAlgorithm);
        Assert.Equal(algorithm, row.HeldPrivateKeyAlgorithm);
        Assert.NotNull(row.HeldPrivateKey);

        // The certificate: the same composite key, under the composite issuing CA.
        var leaf = await desk.IssueAsync(generated.RequestId);
        CompositeLane.AssertSubjectKey(algorithm, leaf);
        Assert.Equal(subjectKey, KeyCodec.PublicKeyOf(leaf));
        desk.World.AssertChains(leaf);

        // The delivery: one PKCS#12 with the key and the chain, and the held key is gone.
        var delivery = await desk.HeldKeys.DeliverAsync(generated.RequestId, Password,
            new HeldKeyRequester(desk.User.Id, desk.User.Username, null, MustOwnRequest: true));
        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, delivery.Outcome);
        var contents = Pkcs12Codec.Read(delivery.Pkcs12!, Password);
        var privateKey = Assert.IsType<CompositeMlDsaPrivateKey>(contents.PrivateKey);
        Assert.Equal(subjectKey, privateKey.PublicKey);
        // The chain a holder presents: the certificate and its issuing CA, without the root it should already trust.
        Assert.Equal(new[] { leaf, desk.World.IssuingCertificate }, contents.Chain);
        var message = "signed by the holder"u8.ToArray();
        Assert.True(SignatureVerification.VerifyRaw(algorithm, KeyCodec.PublicKeyOf(leaf), message, CompositeMlDsaSigner.Sign(privateKey, message, null)));
        Assert.Throws<IOException>(() => Pkcs12Codec.Read(delivery.Pkcs12!, Password + "x"));

        Assert.Null(desk.World.W.Db.CertificateRequests.Single(r => r.Id == generated.RequestId).HeldPrivateKey);
        var again = await desk.HeldKeys.DeliverAsync(generated.RequestId, Password,
            new HeldKeyRequester(desk.User.Id, desk.User.Username, null, MustOwnRequest: true));
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, again.Outcome);
    }

    /// <summary>
    /// ML-DSA and SLH-DSA keys take the same path through the request service. BouncyCastle signs
    /// and stores them itself, so they worked before and still do.
    /// </summary>
    [Theory]
    [InlineData(Pq.MlDsa65)]
    [InlineData(Pq.SlhDsa128F)]
    public async Task A_post_quantum_key_the_server_generates_is_requested_issued_and_delivered(string algorithm)
    {
        var desk = await Desk.CreateAsync();

        var generated = await desk.Requests.GenerateCsrAsync(desk.RequestFor(algorithm, "server-key-pq.example.test"), desk.User.Id);

        var request = Parse(generated.CsrPem);
        Assert.Equal(Pq.Oid(algorithm), request.GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm.Algorithm.Id);
        Assert.Equal(Pq.Oid(algorithm), request.SignatureAlgorithm.Algorithm.Id);
        Assert.True(SignatureVerification.VerifyRequest(request));
        Assert.False(SignatureVerification.VerifyRequest(WithSignatureBitFlipped(request, 100)));

        var leaf = await desk.IssueAsync(generated.RequestId);
        Assert.Equal(Pq.Oid(algorithm), leaf.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id);
        desk.World.AssertChains(leaf);

        var delivery = await desk.HeldKeys.DeliverAsync(generated.RequestId, Password,
            new HeldKeyRequester(desk.User.Id, desk.User.Username, null, MustOwnRequest: true));
        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, delivery.Outcome);
        var contents = Pkcs12Codec.Read(delivery.Pkcs12!, Password);
        Assert.Equal(leaf, contents.Chain[0]);
        var message = "signed by the holder"u8.ToArray();
        var signer = SignerUtilities.GetSigner(algorithm);
        signer.Init(true, contents.PrivateKey);
        signer.BlockUpdate(message, 0, message.Length);
        Assert.True(SignatureVerification.VerifyRaw(algorithm, KeyCodec.PublicKeyOf(leaf), message, signer.GenerateSignature()));
    }

    /// <summary>
    /// The path a renewal with a new key takes (<see cref="AutoRenewalJob"/>): the request
    /// service generates the key and signs the request, with the key size the job derives for
    /// an algorithm that has none, and returns the key to its caller.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519)]
    [InlineData(CompositeLane.MlDsa44Rsa2048Pss)]
    public async Task A_renewal_with_a_new_composite_key_generates_the_key_and_signs_the_request(string algorithm)
    {
        var desk = await Desk.CreateAsync(algorithm);

        var (requestId, keyPair) = await desk.Requests.GenerateInfrastructureCsrAsync(
            "CN=renewed-01.example.test", algorithm, AutoRenewalJob.ParseKeySizeToInt(algorithm, string.Empty),
            desk.LeafProfileId, desk.SigningProfileId, ["DNS:renewed-01.example.test"],
            isInfrastructure: false, requestorUserId: desk.User.Id);

        var privateKey = Assert.IsType<CompositeMlDsaPrivateKey>(keyPair.Private);
        var row = desk.World.W.Db.CertificateRequests.Single(r => r.Id == requestId);
        Assert.Equal(algorithm, row.KeyAlgorithm);
        Assert.Equal(algorithm, row.SignatureAlgorithm);
        Assert.Equal(privateKey.PublicKey, AssertSignedWithBothHalves(algorithm, Parse(row.CSR)));

        var leaf = await desk.IssueAsync(requestId);
        CompositeLane.AssertSubjectKey(algorithm, leaf);
        Assert.Equal(privateKey.PublicKey, KeyCodec.PublicKeyOf(leaf));
        Assert.Contains("renewed-01.example.test", leaf.GetSubjectAlternativeNames().Select(name => name[1]?.ToString()));
        desk.World.AssertChains(leaf);
    }

    /// <summary>
    /// Every composite algorithm of the RFC: the request for a key of it is signed with the key,
    /// names the algorithm with the parameters absent, and verifies only with both halves whole.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeTestKeys.SupportedNames), MemberType = typeof(CompositeTestKeys))]
    public void A_request_for_a_key_of_every_composite_algorithm_is_signed_with_both_halves(string rfcName)
    {
        var key = CompositeTestKeys.For(rfcName);
        var algorithm = key.Algorithm.ProductName;
        Assert.True(KeyAlgorithmPolicy.IsAllowed(algorithm, string.Empty));
        var signatureAlgorithm = KeyAlgorithmPolicy.ResolveSignatureAlgorithm(algorithm, string.Empty);
        Assert.Equal(algorithm, signatureAlgorithm);

        var request = CertificationRequests.CreateSelfSigned(SignatureAlgorithm.FromName(signatureAlgorithm),
            new X509Name("CN=every-algorithm.example.test"), new AsymmetricCipherKeyPair(key.PublicKey, key), null);

        Assert.Equal(key.PublicKey, AssertSignedWithBothHalves(algorithm, new Pkcs10CertificationRequest(request.GetDerEncoded())));
    }

    [Fact]
    public void A_key_signs_a_request_under_its_own_algorithm_and_no_other()
    {
        var composite = CompositeTestKeys.For(CompositeLane.MlDsa65EcdsaP384);
        var classical = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384");

        Assert.Throws<InvalidKeyException>(() => new PrivateKeySignatureFactory(SignatureAlgorithm.FromName(CompositeLane.MlDsa65Ed25519), composite));
        Assert.Throws<InvalidKeyException>(() => new PrivateKeySignatureFactory(SignatureAlgorithm.FromName("SHA384withECDSA"), composite));
        Assert.Throws<InvalidKeyException>(() => new PrivateKeySignatureFactory(SignatureAlgorithm.FromName("ML-DSA-65"), composite));
        Assert.Throws<InvalidKeyException>(() => new PrivateKeySignatureFactory(SignatureAlgorithm.FromName(CompositeLane.MlDsa65EcdsaP384), classical.Private));
        Assert.Throws<ArgumentException>(() => new PrivateKeySignatureFactory(SignatureAlgorithm.FromName(CompositeLane.MlDsa65EcdsaP384), composite.PublicKey));

        // The classical key still signs as BouncyCastle signs it.
        var request = CertificationRequests.CreateSelfSigned(SignatureAlgorithm.FromName("SHA384withECDSA"), new X509Name("CN=classical.example.test"), classical, null);
        Assert.Equal("1.2.840.10045.4.3.3", request.SignatureAlgorithm.Algorithm.Id);
        Assert.True(SignatureVerification.VerifyRequest(request));
    }

    // ---- The profile's allowed-key rules ---------------------------------------------------

    private static SigningProfileEntity Signing(params string[] algorithms) => new() { Name = "signing", AllowedAlgorithms = JsonSerializer.Serialize(algorithms) };

    private static CertProfileEntity Profile(string[] keySizes, params string[] signatureAlgorithms) => new()
    {
        Name = "leaf",
        AllowedKeySizes = JsonSerializer.Serialize(keySizes),
        AllowedSignatureAlgorithms = JsonSerializer.Serialize(signatureAlgorithms),
    };

    [Theory]
    [MemberData(nameof(CompositeLane.SubjectAlgorithms), MemberType = typeof(CompositeLane))]
    public void A_profile_that_restricts_nothing_accepts_a_composite_key(string algorithm)
    {
        Assert.True(CsrService.IsValidKeyParameters(algorithm, string.Empty, algorithm, Signing(), Profile([])));

        using var db = InMemoryDbContextFactory.Create($"composite-rules-{Guid.NewGuid():N}");
        new IssuanceValidationService(db, NullLogger<IssuanceValidationService>.Instance)
            .ValidateAgainstCertProfile(algorithm, string.Empty, algorithm, new EffectiveCertProfile());
    }

    [Fact]
    public void A_profile_that_lists_its_key_algorithms_accepts_a_composite_key_only_by_name()
    {
        // A composite the seeded lists do not name: they name six, for the keys a CA holds.
        const string algorithm = CompositeLane.MlDsa44EcdsaP256;
        const string another = "MLDSA87-Ed448-SHAKE256";
        string[] seeded = [.. KeyAlgorithmPolicy.SeededKeyAlgorithms];
        string[] seededSignatures = [.. KeyAlgorithmPolicy.SeededSignatureAlgorithms];
        string[] seededSizes = [.. KeyAlgorithmPolicy.SeededKeySizes];
        Assert.DoesNotContain(algorithm, seeded);
        Assert.DoesNotContain(another, seeded);

        // The seeded lists name ECDSA, ML-DSA-44 and other composites, and none of them stands for this composite.
        var byKey = Assert.Throws<ProfileValidationException>(
            () => CsrService.IsValidKeyParameters(algorithm, string.Empty, algorithm, Signing(seeded), Profile(seededSizes, [.. seededSignatures, algorithm])));
        Assert.Equal("Key algorithm", byKey.Parameter);
        var bySignature = Assert.Throws<ProfileValidationException>(
            () => CsrService.IsValidKeyParameters(algorithm, string.Empty, algorithm, Signing([.. seeded, algorithm]), Profile(seededSizes, seededSignatures)));
        Assert.Equal("Signature algorithm", bySignature.Parameter);

        Assert.True(CsrService.IsValidKeyParameters(algorithm, string.Empty, algorithm, Signing([.. seeded, algorithm]), Profile(seededSizes, [.. seededSignatures, algorithm])));
        // Another composite algorithm is another name.
        Assert.Throws<ProfileValidationException>(() => CsrService.IsValidKeyParameters(
            another, string.Empty, another, Signing([.. seeded, algorithm]), Profile(seededSizes, [.. seededSignatures, algorithm])));
        // And a composite key signs its request with its own algorithm, whatever the lists allow.
        Assert.Throws<ProfileValidationException>(() => CsrService.IsValidKeyParameters(algorithm, string.Empty, "ML-DSA-44", Signing(), Profile([])));
    }

    /// <summary>
    /// A profile's RSA minimum is the smallest RSA size among its allowed key sizes. A composite
    /// name has no size of its own, and its RSA half is still an RSA key of a fixed size.
    /// </summary>
    [Theory]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", new[] { "3072", "4096", "P-256" }, false)]
    [InlineData("MLDSA44-RSA2048-PKCS15-SHA256", new[] { "3072" }, false)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", new[] { "4096" }, false)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", new[] { "3072", "4096", "P-256" }, true)]
    [InlineData("MLDSA65-RSA4096-PSS-SHA512", new[] { "3072" }, true)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", new[] { "2048", "3072", "4096", "7680", "8192", "P-256", "P-384", "P-521" }, true)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", new string[0], true)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", new[] { "P-256", "P-384" }, true)]
    [InlineData("MLDSA65-ECDSA-P256-SHA512", new[] { "4096", "P-384" }, true)]
    [InlineData("MLDSA65-Ed25519-SHA512", new[] { "8192" }, true)]
    public void A_profile_s_rsa_minimum_holds_for_the_rsa_half_of_a_composite_key(string algorithm, string[] keySizes, bool accepted)
    {
        using var db = InMemoryDbContextFactory.Create($"composite-rules-{Guid.NewGuid():N}");
        var issuance = new IssuanceValidationService(db, NullLogger<IssuanceValidationService>.Instance);
        var effective = new EffectiveCertProfile { AllowedKeySizes = JsonSerializer.Serialize(keySizes) };

        if (accepted)
        {
            Assert.True(CsrService.IsValidKeyParameters(algorithm, string.Empty, algorithm, Signing(), Profile(keySizes)));
            issuance.ValidateAgainstCertProfile(algorithm, string.Empty, algorithm, effective);
        }
        else
        {
            var refused = Assert.Throws<ProfileValidationException>(
                () => CsrService.IsValidKeyParameters(algorithm, string.Empty, algorithm, Signing(), Profile(keySizes)));
            Assert.StartsWith("Key size of the RSA half", refused.Parameter);
            Assert.Contains("RSA half", refused.Message);
            Assert.Contains("RSA half", Assert.ThrowsAny<Exception>(() => issuance.ValidateAgainstCertProfile(algorithm, string.Empty, algorithm, effective)).Message);
            Assert.Equal(CompositeLane.Algorithm(algorithm).RsaModulusBits, KeyAlgorithmPolicy.CompositeRsaHalfBits(algorithm));
            Assert.Equal(keySizes.Where(s => int.TryParse(s, out _)).Min(int.Parse), KeyAlgorithmPolicy.RsaMinimumOf(keySizes));
        }
    }

    [Fact]
    public async Task A_composite_key_whose_rsa_half_is_under_the_profile_s_minimum_is_not_generated()
    {
        const string algorithm = CompositeLane.MlDsa44Rsa2048Pss;
        var desk = await Desk.CreateAsync(algorithm);
        var leaf = desk.World.W.Db.CertProfiles.Single(p => p.Id == desk.LeafProfileId);
        leaf.AllowedKeySizes = JsonSerializer.Serialize(new[] { "3072", "4096", "P-256", "P-384" });
        desk.World.W.Db.SaveChanges();

        var refused = await Assert.ThrowsAsync<ProfileValidationException>(
            () => desk.Requests.GenerateCsrAsync(desk.RequestFor(algorithm, "too-small.example.test"), desk.User.Id));

        Assert.StartsWith("Key size of the RSA half", refused.Parameter);
        Assert.DoesNotContain(desk.World.W.Db.CertificateRequests, r => r.Subject == "CN=too-small.example.test");
    }

    /// <summary>The certificate policy's <c>MinRsaKeySize</c> is read for the RSA half of a composite key as for an RSA key.</summary>
    [Theory]
    [InlineData("RSA", "2048", true)]
    [InlineData("RSA", "3072", false)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", "", true)]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", "8192", true)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", "", false)]
    [InlineData("MLDSA87-RSA4096-PSS-SHA512", "", false)]
    [InlineData("MLDSA65-ECDSA-P384-SHA512", "", false)]
    [InlineData("ML-DSA-65", "", false)]
    public void The_certificate_policy_s_rsa_minimum_holds_for_the_rsa_half_of_a_composite_key(string algorithm, string keySize, bool violates)
    {
        var policy = new CertPolicyService(new SystemConfig { CertPolicy = new CertPolicyConfig { Enabled = true, MinRsaKeySize = 3072 } },
            NullLogger<CertPolicyService>.Instance);

        var violations = policy.Evaluate(new CertificateIssuanceContext
        {
            KeyAlgorithm = algorithm, KeySize = keySize, SignatureAlgorithm = algorithm == "RSA" ? "SHA256withRSA" : algorithm,
            NotBefore = DateTime.UtcNow, NotAfter = DateTime.UtcNow.AddDays(30), SubjectDn = "CN=policy.example.test",
            SubjectAlternativeNames = ["DNS:policy.example.test"],
        }).Where(v => v.Rule == "MinRsaKeySize").ToList();

        if (!violates)
        {
            Assert.Empty(violations);
            return;
        }
        var violation = Assert.Single(violations);
        Assert.Equal("Error", violation.Severity);
        Assert.Contains("2048", violation.Message);
    }

    [Theory]
    [InlineData(new[] { "2048", "3072", "P-256" }, 2048)]
    [InlineData(new[] { "4096", "3072" }, 3072)]
    [InlineData(new[] { "P-256", "P-384" }, null)]
    [InlineData(new[] { "256", "384" }, null)]
    [InlineData(new string[0], null)]
    public void A_profile_s_rsa_minimum_is_its_smallest_rsa_size(string[] keySizes, int? expected)
        => Assert.Equal(expected, KeyAlgorithmPolicy.RsaMinimumOf(keySizes));
}
