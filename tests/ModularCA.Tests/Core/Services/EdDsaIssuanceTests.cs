using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Models.Csr;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// End-entity certificates where the issuing CA's key, the subject's key or both are Ed25519 or
/// Ed448, through the real request and issuance services: a request made from a PKCS#10 the
/// requester signed with the key, and a request whose key the CA generates, holds and delivers
/// once as PKCS#12.
/// </summary>
public sealed class EdDsaIssuanceTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    private const string Password = "correct horse battery";

    /// <summary>An issuance world with a requester, the request service and the held-key service over one database.</summary>
    private sealed class World
    {
        public NameConstraintIssuanceTests.IssuanceWorld W { get; } = EdDsa.SeededWorld();
        public UserEntity User { get; } = new() { Id = Guid.NewGuid(), Username = "requester", Email = "requester@acme.test" };
        public HeldKeyService HeldKeys { get; }
        public CsrService Requests { get; }

        public World()
        {
            W.Db.Users.Add(User);
            W.Db.SaveChanges();
            HeldKeys = new HeldKeyService(W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService());
            Requests = new CsrService(W.Db, HeldKeys);
        }

        public Guid SigningProfileOf(CertificateAuthorityEntity ca) => W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId).Id;

        /// <summary>Uploads a PKCS#10 over <paramref name="keys"/>, signed with the key's own algorithm, approves it and issues it.</summary>
        public async Task<X509Certificate> IssueFromCsrAsync(CertificateAuthorityEntity ca, AsymmetricCipherKeyPair keys, string subject)
        {
            var csr = new Pkcs10CertificationRequest(
                new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public), keys.Private, new SecureRandom()),
                new X509Name(subject), keys.Public, null);
            Assert.True(csr.Verify());
            using var sw = new StringWriter();
            new PemWriter(sw).WriteObject(csr);
            var pem = sw.ToString();

            await Requests.UploadCsrAsync(pem, W.LeafProfileId, SigningProfileOf(ca), User.Id);
            var request = W.Db.CertificateRequests.Single(r => r.CSR == pem);
            return await IssueAsync(request);
        }

        public async Task<X509Certificate> IssueAsync(CertRequestEntity request)
        {
            request.Status = "Approved";
            W.Db.SaveChanges();
            var result = await W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30));
            return CertificateUtil.ParseFromPem(result.Pem);
        }
    }

    private static AsymmetricCipherKeyPair Keys(string algorithm) => algorithm switch
    {
        "RSA" => KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048"),
        "ECDSA" => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"),
        _ => KeyAlgorithmPolicy.GenerateKeyPair(algorithm, ""),
    };

    /// <summary>
    /// Every pairing of an EdDSA key with another: an EdDSA CA signing RSA, ECDSA and EdDSA
    /// subject keys, and an ECDSA CA signing EdDSA subject keys.
    /// </summary>
    [Theory]
    [InlineData("Ed25519", "RSA")]
    [InlineData("Ed25519", "ECDSA")]
    [InlineData("Ed25519", "Ed25519")]
    [InlineData("Ed25519", "Ed448")]
    [InlineData("Ed448", "RSA")]
    [InlineData("Ed448", "ECDSA")]
    [InlineData("Ed448", "Ed448")]
    [InlineData("Ed448", "Ed25519")]
    [InlineData("ECDSA", "Ed25519")]
    [InlineData("ECDSA", "Ed448")]
    public async Task A_certificate_is_issued_from_a_csr(string caAlgorithm, string subjectAlgorithm)
    {
        var world = new World();
        var ca = await EdDsa.RootAsync(world.W, caAlgorithm);
        var caCert = EdDsa.CertificateOf(world.W, ca.CertificateId);
        var keys = Keys(subjectAlgorithm);

        var cert = await world.IssueFromCsrAsync(ca, keys, "CN=device-1,O=Acme");

        Assert.True(PublicKeyEquality.Same(keys.Public, cert.GetPublicKey()));
        Assert.Equal(EdDsa.SignatureOidOf(caAlgorithm), cert.SigAlgOid);
        cert.Verify(caCert.GetPublicKey());
        Assert.Equal(-1, cert.GetBasicConstraints());

        // The stored row names the key as the certificate has it.
        var serial = CertificateUtil.FormatSerialNumber(cert.SerialNumber);
        var row = world.W.Db.Certificates.Single(c => c.SerialNumber == serial);
        Assert.False(row.IsCA);
        var request = world.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == row.CertificateId);
        Assert.Equal(subjectAlgorithm, request.KeyAlgorithm);
        if (subjectAlgorithm is "Ed25519" or "Ed448")
        {
            Assert.Equal(subjectAlgorithm, request.SignatureAlgorithm);
            Assert.Equal(string.Empty, request.KeySize);
        }
    }

    /// <summary>
    /// The request names its key the way a caller may spell it: the canonical name, upper case,
    /// and with a size beside it that the algorithm does not have.
    /// </summary>
    [Theory]
    [InlineData("Ed25519", "Ed25519", "")]
    [InlineData("Ed25519", "ED25519", "")]
    [InlineData("Ed25519", "ed25519", "256")]
    [InlineData("Ed25519", "Ed25519", "Ed25519")]
    [InlineData("Ed448", "Ed448", "")]
    [InlineData("Ed448", "ED448", "")]
    [InlineData("Ed448", "ed448", "456")]
    [InlineData("Ed448", "Ed448", "Ed448")]
    public async Task A_server_generated_key_is_issued_and_delivered_once_as_pkcs12(string curve, string spelledAs, string keySize)
    {
        var world = new World();
        var ca = await EdDsa.RootAsync(world.W, "ECDSA");
        var caCert = EdDsa.CertificateOf(world.W, ca.CertificateId);

        var generated = await world.Requests.GenerateCsrAsync(new CreateCsrRequest
        {
            SubjectName = "CN=held-1,O=Acme",
            KeyAlgorithm = spelledAs,
            KeySize = keySize,
            SignatureAlgorithm = curve,
            CertificateProfileId = world.W.LeafProfileId,
            SigningProfileId = world.SigningProfileOf(ca),
        }, world.User.Id);
        Assert.True(generated.KeyHeld);

        var request = world.W.Db.CertificateRequests.Single(r => r.Id == generated.RequestId);
        var cert = await world.IssueAsync(request);
        EdDsa.AssertKeyType(curve, cert.GetPublicKey());
        cert.Verify(caCert.GetPublicKey());

        var delivery = await world.HeldKeys.DeliverAsync(request.Id, Password, new HeldKeyRequester(world.User.Id, "requester", null, MustOwnRequest: true));
        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, delivery.Outcome);

        // The file reads back with BouncyCastle: the key, the certificate and the issuing CA.
        var store = new Pkcs12StoreBuilder().Build();
        store.Load(new MemoryStream(delivery.Pkcs12!), Password.ToCharArray());
        var alias = Assert.Single(store.Aliases, store.IsKeyEntry);
        var key = store.GetKey(alias).Key;
        var chain = store.GetCertificateChain(alias);
        Assert.Equal(2, chain.Length);
        Assert.Equal(cert, chain[0].Certificate);
        Assert.Equal(caCert, chain[1].Certificate);
        Assert.True(PublicKeyEquality.Same(cert.GetPublicKey(), PublicOf(key)));

        // The delivered key signs, and the certificate's key verifies the signature.
        var signer = SignerUtilities.GetSigner(curve);
        signer.Init(true, key);
        var message = "eddsa"u8.ToArray();
        signer.BlockUpdate(message, 0, message.Length);
        var signature = signer.GenerateSignature();
        var verifier = SignerUtilities.GetSigner(curve);
        verifier.Init(false, cert.GetPublicKey());
        verifier.BlockUpdate(message, 0, message.Length);
        Assert.True(verifier.VerifySignature(signature));

        // The key in the file is PKCS#8 with the curve's own OID, and writes out as PEM that reads back.
        var info = PrivateKeyInfoFactory.CreatePrivateKeyInfo(key);
        Assert.Equal(EdDsa.Oid(curve), info.PrivateKeyAlgorithm.Algorithm.Id);
        using var sw = new StringWriter();
        new PemWriter(sw).WriteObject(new Pkcs8Generator(key));
        Assert.StartsWith("-----BEGIN PRIVATE KEY-----", sw.ToString());
        var reread = (AsymmetricKeyParameter)new PemReader(new StringReader(sw.ToString())).ReadObject();
        Assert.Equal(info.GetDerEncoded(), PrivateKeyInfoFactory.CreatePrivateKeyInfo(reread).GetDerEncoded());

        var again = await world.HeldKeys.DeliverAsync(request.Id, Password, new HeldKeyRequester(world.User.Id, "requester", null, MustOwnRequest: true));
        Assert.Equal(HeldKeyDeliveryOutcome.AlreadyDelivered, again.Outcome);
    }

    /// <summary>A server-generated EdDSA key under an EdDSA intermediate: the file carries the EdDSA issuer above it.</summary>
    [Theory]
    [InlineData("Ed25519")]
    [InlineData("Ed448")]
    public async Task A_server_generated_key_under_an_eddsa_ca_is_delivered_with_its_chain(string curve)
    {
        var world = new World();
        var root = await EdDsa.RootAsync(world.W, curve);
        var issuing = await EdDsa.IntermediateAsync(world.W, root, curve);

        var generated = await world.Requests.GenerateCsrAsync(new CreateCsrRequest
        {
            SubjectName = "CN=held-2,O=Acme",
            KeyAlgorithm = curve,
            KeySize = "",
            SignatureAlgorithm = curve,
            CertificateProfileId = world.W.LeafProfileId,
            SigningProfileId = world.SigningProfileOf(issuing),
        }, world.User.Id);
        var request = world.W.Db.CertificateRequests.Single(r => r.Id == generated.RequestId);
        var cert = await world.IssueAsync(request);
        Assert.Equal(EdDsa.Oid(curve), cert.SigAlgOid);

        var delivery = await world.HeldKeys.DeliverAsync(request.Id, Password, new HeldKeyRequester(world.User.Id, "requester", null, MustOwnRequest: true));
        Assert.Equal(HeldKeyDeliveryOutcome.Delivered, delivery.Outcome);
        var store = new Pkcs12StoreBuilder().Build();
        store.Load(new MemoryStream(delivery.Pkcs12!), Password.ToCharArray());
        var chain = store.GetCertificateChain(Assert.Single(store.Aliases, store.IsKeyEntry));
        // The file carries the certificate and its issuing CA; the root is the trust anchor the
        // holder already has, and is left out unless it is the direct issuer.
        Assert.Equal(2, chain.Length);
        chain[0].Certificate.Verify(chain[1].Certificate.GetPublicKey());
        Assert.Equal(EdDsa.CertificateOf(world.W, issuing.CertificateId), chain[1].Certificate);
        chain[1].Certificate.Verify(EdDsa.CertificateOf(world.W, root.CertificateId).GetPublicKey());
    }

    /// <summary>
    /// The keys a request form is offered for a seeded profile pair include both curves, each
    /// with no size and its own name as the signature.
    /// </summary>
    [Fact]
    public async Task The_server_key_options_offer_both_curves_under_seeded_profiles()
    {
        var world = new World();
        var ca = await EdDsa.RootAsync(world.W, "Ed25519");
        var service = new ServerKeyOptionsService(world.W.Db,
            new ProfileResolutionService(world.W.Db, NullLogger<ProfileResolutionService>.Instance),
            new IssuanceValidationService(world.W.Db, NullLogger<IssuanceValidationService>.Instance));

        var options = await service.ResolveAsync(world.SigningProfileOf(ca), world.W.LeafProfileId);

        Assert.NotNull(options);
        foreach (var curve in new[] { "Ed25519", "Ed448" })
        {
            var option = Assert.Single(options!.Options, o => o.Algorithm == curve);
            Assert.Null(option.KeySize);
            Assert.Equal(curve, option.SignatureAlgorithm);
        }
        Assert.DoesNotContain(options!.Refused, r => r.Algorithm is "Ed25519" or "Ed448");
    }

    /// <summary>A profile that lists one curve refuses the other, at submission, naming the algorithm.</summary>
    [Theory]
    [InlineData("Ed25519", "Ed448")]
    [InlineData("Ed448", "Ed25519")]
    public async Task A_signing_profile_that_lists_one_curve_refuses_the_other(string listed, string requested)
    {
        var world = new World();
        var ca = await EdDsa.RootAsync(world.W, "ECDSA");
        var profile = world.W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        profile.AllowedAlgorithms = JsonSerializer.Serialize(new[] { "RSA", "ECDSA", listed });
        world.W.Db.SaveChanges();

        var refused = await Assert.ThrowsAnyAsync<Exception>(() => world.IssueFromCsrAsync(ca, Keys(requested), "CN=device-2"));
        Assert.Contains(requested, refused.Message);

        var cert = await world.IssueFromCsrAsync(ca, Keys(listed), "CN=device-3");
        EdDsa.AssertKeyType(listed, cert.GetPublicKey());
    }

    /// <summary>
    /// The seeded TLS and client profiles list keyEncipherment, which RFC 8410 section 5 does not
    /// allow for an Ed25519 or Ed448 key. Up to 0.4.5 the certificate carried the profile's usages
    /// whatever its key. From 0.4.6 (the owner's decision) a usage the key cannot perform is left
    /// out of the certificate, and the rest of the profile's usages stay
    /// (<see cref="ModularCA.Shared.Utils.SubjectKeyUsageRules"/>). An RSA key can encipher, and its
    /// certificate carries the bit: without that row this test would pass if no certificate ever did.
    /// </summary>
    [Theory]
    [InlineData("Ed25519", false)]
    [InlineData("Ed448", false)]
    [InlineData("ECDSA", false)]
    [InlineData("RSA", true)]
    public async Task A_profiles_key_encipherment_usage_is_carried_only_by_a_key_that_can_encipher(string curve, bool carried)
    {
        var world = new World();
        var ca = await EdDsa.RootAsync(world.W, "ECDSA");
        world.W.Db.OIDOptions.Add(new OIDOptionEntity { OID = "2.5.29.15.2", FriendlyName = "keyEncipherment", KeyUsage = "Standard" });
        world.W.Db.CertProfiles.Single(p => p.Id == world.W.LeafProfileId).KeyUsages = "[\"Digital Signature\",\"Key Encipherment\"]";
        world.W.Db.SaveChanges();

        var cert = await world.IssueFromCsrAsync(ca, Keys(curve), "CN=device-4");

        var usage = cert.GetKeyUsage();
        Assert.True(usage[0], "digitalSignature");
        Assert.True(usage[2] == carried, carried ? "keyEncipherment is carried: an RSA key enciphers" : "keyEncipherment is left out: the key cannot encipher");
        Assert.Contains("2.5.29.15", cert.GetCriticalExtensionOids());
    }

    /// <summary>
    /// The key usages recorded for a certificate, which the consoles and the API show, are the
    /// ones the certificate carries: without keyEncipherment for an ECDSA or Ed25519 key, with it
    /// for an RSA key, on first issue and on reissue. The profile's whole list was recorded
    /// whatever the key, so the record said more than the certificate.
    /// </summary>
    [Theory]
    [InlineData("ECDSA", false)]
    [InlineData("Ed25519", false)]
    [InlineData("RSA", true)]
    public async Task The_recorded_key_usages_are_the_ones_the_certificate_carries(string algorithm, bool enciphers)
    {
        var world = new World();
        var ca = await EdDsa.RootAsync(world.W, "ECDSA");
        world.W.Db.OIDOptions.Add(new OIDOptionEntity { OID = "2.5.29.15.2", FriendlyName = "keyEncipherment", KeyUsage = "Standard" });
        world.W.Db.CertProfiles.Single(p => p.Id == world.W.LeafProfileId).KeyUsages = "[\"Digital Signature\",\"Key Encipherment\"]";
        world.W.Db.SaveChanges();

        var cert = await world.IssueFromCsrAsync(ca, Keys(algorithm), "CN=device-5");
        var serial = CertificateUtil.FormatSerialNumber(cert.SerialNumber);
        var issued = world.W.Db.Certificates.Single(c => c.SerialNumber == serial);
        AssertRecordedAsCarried(issued, cert);

        var request = world.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == issued.CertificateId);
        var reissued = CertificateUtil.ParseFromPem((await world.W.Issuance.ReissueCertificateAsync(null, null, request.Id, null, null)).Pem);
        var successorSerial = CertificateUtil.FormatSerialNumber(reissued.SerialNumber);
        Assert.NotEqual(serial, successorSerial);
        AssertRecordedAsCarried(world.W.Db.Certificates.Single(c => c.SerialNumber == successorSerial), reissued);

        void AssertRecordedAsCarried(CertificateEntity row, X509Certificate certificate)
        {
            var recorded = JsonSerializer.Deserialize<List<string>>(row.KeyUsagesJson!)!;
            var usage = certificate.GetKeyUsage();
            Assert.True(usage[0]);
            Assert.Equal(enciphers, usage[2]);
            Assert.Contains("digitalSignature", recorded);
            Assert.Equal(enciphers, recorded.Contains("keyEncipherment"));
            Assert.Equal(enciphers ? 2 : 1, recorded.Count);
        }
    }

    private static AsymmetricKeyParameter PublicOf(AsymmetricKeyParameter privateKey) => privateKey switch
    {
        Ed25519PrivateKeyParameters k => k.GeneratePublicKey(),
        Ed448PrivateKeyParameters k => k.GeneratePublicKey(),
        _ => throw new InvalidOperationException($"Not an EdDSA private key: {privateKey.GetType().Name}"),
    };
}
