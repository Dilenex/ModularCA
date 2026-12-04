using System.Security.Cryptography;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The signing-service contract with a Composite ML-DSA CA key (roadmap Q3.5), written against
/// <see cref="ISigningService"/> so the in-process signer and the gRPC signer run the same
/// tests. A composite key is generated inside the signer or imported as one PKCS#8 structure,
/// bound to its CA certificate, and signs a certificate and a CRL: one call returns the whole
/// composite signature, which verifies only as a whole. The key signs under its own algorithm
/// name and no other, and no other key signs under a composite name.
/// </summary>
public abstract class CompositeSignerContractTests
{
    private const string Caller = "composite-contract-test";

    /// <summary>Binds the tests to an implementation over the world's keys and database.</summary>
    internal abstract Task<ISigningService> CreateSignerAsync(SignerTestWorld world);

    private static SigningContext Context(SigningPurpose purpose, Guid? caId, Guid? spaceId) => new(Caller, purpose, spaceId, caId);

    /// <summary>Stores the rows that make <paramref name="certificate"/> a CA of space A, and returns the certificate row id and the CA id.</summary>
    internal static (Guid CertificateId, Guid CaId) SeedCa(SignerTestWorld world, X509Certificate certificate)
    {
        var certificateId = Guid.NewGuid();
        var caId = Guid.NewGuid();
        using var db = world.OpenDb();
        db.Certificates.Add(new CertificateEntity
        {
            CertificateId = certificateId,
            SerialNumber = CertificateUtil.FormatSerialNumber(certificate.SerialNumber),
            SubjectDN = certificate.SubjectDN.ToString(), Issuer = certificate.IssuerDN.ToString(), IsCA = true,
            RawCertificate = certificate.GetEncoded(),
            Pem = CertificateUtil.ConvertDerToPem(certificate.GetEncoded(), "CERTIFICATE"),
            NotBefore = certificate.NotBefore, NotAfter = certificate.NotAfter,
        });
        db.CertificateAuthorities.Add(new CertificateAuthorityEntity
        {
            Id = caId, Name = $"composite-{caId:N}", Label = $"composite-{caId:N}", SpaceId = world.SpaceA, CertificateId = certificateId,
        });
        db.SaveChanges();
        return (certificateId, caId);
    }

    /// <summary>A self-signed CA certificate over <paramref name="publicKey"/>, signed by whatever <paramref name="signatureFactory"/> signs with.</summary>
    internal static X509Certificate SelfSignedCa(string commonName, AsymmetricKeyParameter publicKey, ISignatureFactory signatureFactory)
    {
        var subject = new X509Name($"CN={commonName}, O=Example Lab");
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(DateTime.UtcNow.Ticks));
        gen.SetIssuerDN(subject);
        gen.SetSubjectDN(subject);
        gen.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(publicKey));
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        return gen.Generate(signatureFactory);
    }

    /// <summary>
    /// Asks the signer for a signature over a certificate and over a CRL under the committed
    /// composite key, and checks each as a relying party would: as the raw composite signature,
    /// and as the finished certificate or CRL through the product's verification helper.
    /// </summary>
    internal static async Task AssertSignsACertificateAndACrlAsync(ISigningService signer, SignerTestWorld world, KeyRef key, X509Certificate caCertificate, Guid caId, string algorithmName)
    {
        var publicKey = Assert.IsType<CompositeMlDsaPublicKey>(KeyCodec.PublicKeyOf(caCertificate));
        var algorithm = SignatureAlgorithm.ForPublicKey(publicKey);
        Assert.Equal(algorithmName, algorithm.Name);
        var identifier = algorithm.ToAlgorithmIdentifier();
        CompositeLane.AssertIdentifier(algorithmName, identifier);

        var tbsCertificate = TypedSigningData.Certificate(caCertificate.SubjectDN, KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public, algorithm);
        var certificateSignature = await signer.SignAsync(key, algorithm, tbsCertificate, Context(SigningPurpose.Certificate, caId, world.SpaceA));
        Assert.True(certificateSignature.Length > publicKey.Algorithm.MlDsaSignatureLength);
        Assert.True(CompositeMlDsaSigner.Verify(publicKey, tbsCertificate, null, certificateSignature));
        var certificate = new X509Certificate(new X509CertificateStructure(
            TbsCertificateStructure.GetInstance(Asn1Object.FromByteArray(tbsCertificate)), identifier, new DerBitString(certificateSignature)));
        CompositeLane.AssertSignedWith(algorithmName, certificate);
        SignatureVerification.VerifyCertificate(certificate, publicKey);

        var tbsCrl = TypedSigningData.Crl(caCertificate.SubjectDN, algorithm);
        var crlSignature = await signer.SignAsync(key, algorithm, tbsCrl, Context(SigningPurpose.Crl, caId, world.SpaceA));
        Assert.True(CompositeMlDsaSigner.Verify(publicKey, tbsCrl, null, crlSignature));
        var crl = new X509Crl(CertificateList.GetInstance(new DerSequence(
            TbsCertificateList.GetInstance(Asn1Object.FromByteArray(tbsCrl)), identifier, new DerBitString(crlSignature))));
        CompositeLane.AssertIdentifier(algorithmName, crl.CertificateList.SignatureAlgorithm);
        CompositeLane.AssertIdentifier(algorithmName, crl.CertificateList.TbsCertList.Signature);
        SignatureVerification.VerifyCrl(crl, publicKey);

        // Each signature is over its own bytes and under this key only.
        Assert.False(CompositeMlDsaSigner.Verify(publicKey, tbsCrl, null, certificateSignature));
        var stranger = (CompositeMlDsaPublicKey)KeyAlgorithmPolicy.GenerateKeyPair(algorithmName, "").Public;
        Assert.False(CompositeMlDsaSigner.Verify(stranger, tbsCertificate, null, certificateSignature));
        Assert.ThrowsAny<Org.BouncyCastle.Security.GeneralSecurityException>(() => SignatureVerification.VerifyCrl(crl, stranger));

        // For its own CA and no other, and for nothing a CA key does not sign.
        var wrongCa = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.SignAsync(key, algorithm, tbsCertificate, Context(SigningPurpose.Certificate, world.CaRsaId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.CaMismatch, wrongCa.Reason);
        var wrongPurpose = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.SignAsync(key, algorithm, TypedSigningData.TimestampAttributes(), Context(SigningPurpose.Tsa, caId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, wrongPurpose.Reason);
    }

    /// <summary>
    /// Asserts that the committed composite key signs under no name but its own: not as ML-DSA,
    /// not as its classical half, not as another composite. Each certificate offered names the
    /// algorithm the request names, so only the key stands between the request and a signature.
    /// </summary>
    internal static async Task AssertSignsUnderNoOtherNameAsync(ISigningService signer, SignerTestWorld world, KeyRef key, X509Certificate caCertificate, Guid caId, string algorithmName)
    {
        var leafKey = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var others = new List<string> { "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA", "Ed25519", "SHA256withRSAandMGF1" };
        others.AddRange(CompositeLane.CaAlgorithmNames.Append(CompositeLane.MlDsa65Rsa3072Pss).Where(name => name != algorithmName));
        foreach (var other in others)
        {
            var algorithm = SignatureAlgorithm.FromName(other);
            var tbs = TypedSigningData.Certificate(caCertificate.SubjectDN, leafKey, algorithm);
            var refused = await Assert.ThrowsAsync<SigningRefusedException>(
                () => signer.SignAsync(key, algorithm, tbs, Context(SigningPurpose.Certificate, caId, world.SpaceA)));
            Assert.Equal(SigningRefusalReason.AlgorithmMismatch, refused.Reason);
            Assert.Contains(algorithmName, refused.Message);
        }

        using var db = world.OpenDb();
        var refusals = db.SignerAudit.Where(r => r.Operation == "Sign" && r.KeyCertificateId == key.CertificateId && r.Outcome != SignerAuditEntity.AllowedOutcome).ToList();
        Assert.True(refusals.Count >= others.Count, "every refused signature is in the signer's audit");
    }

    /// <summary>
    /// Asserts that the signer signs no certificate that names the composite algorithm with NULL
    /// parameters: RFC 10073 section 5 requires them absent, and a signature over such a
    /// certificate would be one a strict verifier refuses.
    /// </summary>
    private static async Task AssertNullParametersAreNotSignedAsync(ISigningService signer, SignerTestWorld world, KeyRef key, X509Certificate caCertificate, Guid caId, string algorithmName)
    {
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
        var generator = new V3TbsCertificateGenerator();
        generator.SetSerialNumber(new DerInteger(BigInteger.ValueOf(DateTime.UtcNow.Ticks)));
        generator.SetIssuer(caCertificate.SubjectDN);
        generator.SetSubject(new X509Name("CN=null-parameters.example.test"));
        generator.SetStartDate(new Time(DateTime.UtcNow.AddMinutes(-1)));
        generator.SetEndDate(new Time(DateTime.UtcNow.AddDays(1)));
        generator.SetSignature(new AlgorithmIdentifier(new DerObjectIdentifier(CompositeLane.Algorithm(algorithmName).Oid), DerNull.Instance));
        generator.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public));
        generator.SetExtensions(extensions.Generate());
        var tbs = generator.GenerateTbsCertificate().GetEncoded(Asn1Encodable.Der);

        var refused = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.SignAsync(key, SignatureAlgorithm.FromName(algorithmName), tbs, Context(SigningPurpose.Certificate, caId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.AlgorithmMismatch, refused.Reason);
    }

    [Theory]
    [MemberData(nameof(CompositeLane.CaAlgorithms), MemberType = typeof(CompositeLane))]
    public async Task A_composite_ca_key_generated_by_the_signer_is_committed_and_signs_a_certificate_and_a_crl(string algorithm)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var ceremony = Context(SigningPurpose.Ceremony, null, world.SpaceA);

        var generated = await signer.GenerateKeyAsync(new KeySpec(algorithm, ""), ceremony);
        var publicKey = Assert.IsType<CompositeMlDsaPublicKey>(KeyCodec.PublicKey(generated.PublicKeyDer));
        Assert.Same(CompositeLane.Algorithm(algorithm), publicKey.Algorithm);
        CompositeLane.AssertIdentifier(algorithm, SubjectPublicKeyInfo.GetInstance(generated.PublicKeyDer).Algorithm);

        // The CA certificate is self-signed through the contract, under the ceremony that generated the key.
        var cert = SelfSignedCa($"{algorithm} Generated Through The Signer", publicKey,
            new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony));
        CompositeLane.AssertSubjectKey(algorithm, cert);
        CompositeLane.AssertSignedWith(algorithm, cert);
        SignatureVerification.VerifyCertificate(cert, publicKey);
        var (certificateId, caId) = SeedCa(world, cert);

        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);

        var committed = new KeyRef(certificateId);
        await AssertSignsACertificateAndACrlAsync(signer, world, committed, cert, caId, algorithm);
        await AssertSignsUnderNoOtherNameAsync(signer, world, committed, cert, caId, algorithm);
        await AssertNullParametersAreNotSignedAsync(signer, world, committed, cert, caId, algorithm);

        // The generated reference is spent, and the key is listed as its CA's.
        var spent = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.SignAsync(generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), TypedSigningData.Junk, ceremony));
        Assert.Equal(SigningRefusalReason.UnknownKey, spent.Reason);
        var listed = Assert.Single(await signer.ListKeysAsync(Context(SigningPurpose.Ocsp, caId, world.SpaceA)));
        Assert.Equal(certificateId, listed.Key.CertificateId);
        Assert.Equal(KeyKind.Ca, listed.Kind);
        Assert.Equal(generated.PublicKeyDer, listed.PublicKeyDer);

        using var db = world.OpenDb();
        var commit = Assert.Single(db.SignerAudit.Where(r => r.Operation == "CommitKey").ToList());
        Assert.Equal(SignerAuditEntity.AllowedOutcome, commit.Outcome);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(generated.PublicKeyDer)), commit.DataHash);

        // The key was persisted as one PKCS#8 entry in the form of RFC 10073: both halves, together.
        var appended = Assert.Single(world.Persistence.Appended, p => p.CertificateDer.AsSpan().SequenceEqual(cert.GetEncoded()));
        Assert.True(CompositeMlDsaPrivateKey.TryDecodePkcs8(appended.PrivateKeyDer, out var stored));
        Assert.Same(publicKey.Algorithm, stored.Algorithm);
        Assert.Equal(publicKey.GetEncoded(), stored.PublicKey.GetEncoded());
    }

    [Theory]
    [MemberData(nameof(CompositeLane.CaAlgorithms), MemberType = typeof(CompositeLane))]
    public async Task A_composite_ca_key_imported_as_pkcs8_signs_a_certificate_and_a_crl(string algorithm)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var keys = CompositeLane.Keys(algorithm);
        var privateKey = (CompositeMlDsaPrivateKey)keys.Private;
        var cert = SelfSignedCa($"{algorithm} Imported", keys.Public, CompositeLane.SignatureFactory(keys.Private));
        var (certificateId, caId) = SeedCa(world, cert);
        var pkcs8 = privateKey.GetPkcs8();

        var imported = await signer.ImportKeyAsync(new KeyMaterial((byte[])pkcs8.Clone(), KeyMaterial.Pkcs8, certificateId), Context(SigningPurpose.Ceremony, null, world.SpaceA));

        Assert.Equal(new KeyRef(certificateId), imported);
        await AssertSignsACertificateAndACrlAsync(signer, world, imported, cert, caId, algorithm);
        await AssertSignsUnderNoOtherNameAsync(signer, world, imported, cert, caId, algorithm);
        var appended = Assert.Single(world.Persistence.Appended, p => p.CertificateDer.AsSpan().SequenceEqual(cert.GetEncoded()));
        Assert.Equal(pkcs8, appended.PrivateKeyDer);

        // A key that is not the certificate's is refused, and so is a composite structure that does not decode.
        var stranger = SelfSignedCa($"{algorithm} Stranger", CompositeLane.Keys(algorithm).Public, CompositeLane.SignatureFactory(CompositeLane.Keys(algorithm).Private));
        var (strangerCertificateId, _) = SeedCa(world, stranger);
        var mismatch = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ImportKeyAsync(
            new KeyMaterial(((CompositeMlDsaPrivateKey)CompositeLane.Keys(algorithm).Private).GetPkcs8(), KeyMaterial.Pkcs8, strangerCertificateId),
            Context(SigningPurpose.Ceremony, null, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.CertificateMismatch, mismatch.Reason);
        var shortened = new DerSequence(
            DerInteger.ValueOf(0),
            new DerSequence(new DerObjectIdentifier(privateKey.Algorithm.Oid)),
            new DerOctetString(privateKey.GetEncoded()[..^1])).GetEncoded(Asn1Encodable.Der);
        var malformed = await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ImportKeyAsync(
            new KeyMaterial(shortened, KeyMaterial.Pkcs8, strangerCertificateId), Context(SigningPurpose.Ceremony, null, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.OperationUnsupported, malformed.Reason);
        Assert.Contains("well-formed", malformed.Message);
    }

    /// <summary>
    /// A composite algorithm name is signed by a composite key of that algorithm only: the
    /// world's RSA and ECDSA CA keys refuse it, so neither ever makes half of a composite signature.
    /// </summary>
    [Fact]
    public async Task A_classical_ca_key_does_not_sign_under_a_composite_name()
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var leafKey = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;

        foreach (var (name, caId, spaceId) in new[] { ("ca-rsa", world.CaRsaId, world.SpaceA), ("ca-ec", world.CaEcId, world.SpaceB) })
        {
            var ca = world[name];
            foreach (var composite in new[] { CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65Rsa3072Pss, CompositeLane.MlDsa44EcdsaP256 })
            {
                var algorithm = SignatureAlgorithm.FromName(composite);
                var tbs = TypedSigningData.Certificate(ca.Certificate.SubjectDN, leafKey, algorithm);
                var refused = await Assert.ThrowsAsync<SigningRefusedException>(
                    () => signer.SignAsync(ca.Ref, algorithm, tbs, Context(SigningPurpose.Certificate, caId, spaceId)));
                Assert.Equal(SigningRefusalReason.AlgorithmMismatch, refused.Reason);
            }
        }
    }
}

/// <summary>The composite signer contract bound to the in-process signer.</summary>
public sealed class CompositeInProcessSignerTests : CompositeSignerContractTests
{
    internal override Task<ISigningService> CreateSignerAsync(SignerTestWorld world) => Task.FromResult(world.CreateInProcessSigner());
}

/// <summary>
/// The composite signer contract bound to <see cref="ModularCA.Signer.Client.RemoteSigningService"/>
/// talking to the real gRPC signer hosted in the test process over loopback with mutual TLS. The
/// channel's own certificates stay classical; what crosses it is the composite algorithm name,
/// the key reference, the public key and the whole composite signature.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class CompositeRemoteSignerTests(RemoteSignerFixture fixture) : CompositeSignerContractTests, IClassFixture<RemoteSignerFixture>
{
    internal override async Task<ISigningService> CreateSignerAsync(SignerTestWorld world) => await fixture.ForAsync(world);
}
