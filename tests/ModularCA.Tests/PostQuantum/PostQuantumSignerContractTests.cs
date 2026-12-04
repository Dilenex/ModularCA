using System.Security.Cryptography;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Signer;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Area 8 of the post-quantum lane: the signing-service contract with a post-quantum CA key,
/// written against <see cref="ISigningService"/> so the in-process signer and the gRPC signer
/// run the same tests. A key is generated inside the signer or imported as PKCS#8, bound to
/// its CA certificate, and then signs each structure a CA key signs; the signature verifies
/// under the public key and has the length the parameter set gives.
/// </summary>
public abstract class PostQuantumSignerContractTests
{
    private const string Caller = "pq-contract-test";

    /// <summary>Binds the tests to an implementation over the world's keys and database.</summary>
    internal abstract Task<ISigningService> CreateSignerAsync(SignerTestWorld world);

    private static SigningContext Context(SigningPurpose purpose, Guid? caId, Guid? spaceId) => new(Caller, purpose, spaceId, caId);

    /// <summary>Stores the rows that make <paramref name="certificate"/> a CA of space A, and returns the certificate row id and the CA id.</summary>
    private static (Guid CertificateId, Guid CaId) SeedCa(SignerTestWorld world, X509Certificate certificate)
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
            Id = caId, Name = $"pq-{caId:N}", Label = $"pq-{caId:N}", SpaceId = world.SpaceA, CertificateId = certificateId,
        });
        db.SaveChanges();
        return (certificateId, caId);
    }

    /// <summary>
    /// Asks the signer for a signature over each structure a CA key signs (a certificate, a CRL,
    /// an OCSP response and a CMP protected part) and checks each under <paramref name="certificate"/>'s key.
    /// </summary>
    private static async Task AssertSignsAsACaKeyAsync(ISigningService signer, SignerTestWorld world, KeyRef key, X509Certificate certificate, Guid caId, string algorithmName)
    {
        var publicKey = certificate.GetPublicKey();
        var algorithm = SignatureAlgorithm.ForPublicKey(publicKey);
        Assert.Equal(algorithmName, algorithm.Name);
        var leafKey = KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256").Public;
        var cases = new (SigningPurpose Purpose, byte[] Data)[]
        {
            (SigningPurpose.Certificate, TypedSigningData.Certificate(certificate.SubjectDN, leafKey, algorithm)),
            (SigningPurpose.Crl, TypedSigningData.Crl(certificate.SubjectDN, algorithm)),
            (SigningPurpose.Ocsp, TypedSigningData.OcspResponse(publicKey, certificate, algorithm)),
            (SigningPurpose.Cmp, TypedSigningData.CmpProtectedPart(algorithm)),
        };
        foreach (var (purpose, data) in cases)
        {
            var signature = await signer.SignAsync(key, algorithm, data, Context(purpose, caId, world.SpaceA));
            Assert.Equal(Pq.SignatureLength(algorithmName), signature.Length);
            Assert.True(Pq.Verifies(publicKey, algorithmName, signature, data), $"{algorithmName} signed for {purpose} but the signature does not verify");
        }

        // The key signs with its own algorithm and no other, and for its own CA and no other.
        var tbs = cases[0].Data;
        await Assert.ThrowsAnyAsync<Exception>(() => signer.SignAsync(key, SignatureAlgorithm.FromName("SHA256withECDSA"), tbs, Context(SigningPurpose.Certificate, caId, world.SpaceA)));
        var wrongCa = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.SignAsync(key, algorithm, tbs, Context(SigningPurpose.Certificate, world.CaRsaId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.CaMismatch, wrongCa.Reason);
        var wrongPurpose = await Assert.ThrowsAsync<SigningRefusedException>(
            () => signer.SignAsync(key, algorithm, TypedSigningData.TimestampAttributes(), Context(SigningPurpose.Tsa, caId, world.SpaceA)));
        Assert.Equal(SigningRefusalReason.PurposeNotPermitted, wrongPurpose.Reason);
    }

    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task A_ca_key_generated_by_the_signer_is_committed_and_signs_what_a_ca_key_signs(string algorithm)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var ceremony = Context(SigningPurpose.Ceremony, null, world.SpaceA);

        var generated = await signer.GenerateKeyAsync(new KeySpec(algorithm, ""), ceremony);
        var publicKey = PublicKeyFactory.CreateKey(generated.PublicKeyDer);
        Pq.AssertKeyType(algorithm, publicKey);
        Pq.AssertIdentifier(algorithm, SubjectPublicKeyInfo.GetInstance(generated.PublicKeyDer).Algorithm);

        // The CA certificate is self-signed through the contract, under the ceremony that generated the key.
        var subject = new X509Name($"CN={algorithm} Generated Through The Signer, O=Example Lab");
        var gen = new X509V3CertificateGenerator();
        gen.SetSerialNumber(BigInteger.ValueOf(DateTime.UtcNow.Ticks));
        gen.SetIssuerDN(subject);
        gen.SetSubjectDN(subject);
        gen.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
        gen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        gen.SetPublicKey(publicKey);
        gen.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
        var cert = gen.Generate(new SigningServiceSignatureFactory(signer, generated.Key, SignatureAlgorithm.ForPublicKey(publicKey), ceremony));
        cert.Verify(publicKey);
        Pq.AssertSignedWith(algorithm, cert);
        var (certificateId, caId) = SeedCa(world, cert);

        await signer.CommitKeyAsync(generated.Key, certificateId, ceremony);

        var committed = new KeyRef(certificateId);
        await AssertSignsAsACaKeyAsync(signer, world, committed, cert, caId, algorithm);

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
        Assert.Equal(certificateId, commit.KeyCertificateId);
        Assert.Equal(Convert.ToHexStringLower(SHA256.HashData(generated.PublicKeyDer)), commit.DataHash);
        Assert.Contains(world.Persistence.Appended, p => p.CertificateDer.AsSpan().SequenceEqual(cert.GetEncoded()));
    }

    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task A_ca_key_imported_as_pkcs8_signs_what_a_ca_key_signs(string algorithm)
    {
        var world = SignerTestWorld.Create();
        var signer = await CreateSignerAsync(world);
        var material = TestCaMaterial.CreateCa($"CN={algorithm} Imported, O=Example Lab", Pq.Keys(algorithm));
        var (certificateId, caId) = SeedCa(world, material.Certificate);
        var pkcs8 = PrivateKeyInfoFactory.CreatePrivateKeyInfo(material.KeyPair.Private).GetDerEncoded();

        var imported = await signer.ImportKeyAsync(new KeyMaterial(pkcs8, KeyMaterial.Pkcs8, certificateId), Context(SigningPurpose.Ceremony, null, world.SpaceA));

        Assert.Equal(new KeyRef(certificateId), imported);
        await AssertSignsAsACaKeyAsync(signer, world, imported, material.Certificate, caId, algorithm);

        // A key that is not the certificate's is refused.
        var other = PrivateKeyInfoFactory.CreatePrivateKeyInfo(Pq.Keys(algorithm).Private).GetDerEncoded();
        var stranger = TestCaMaterial.CreateCa($"CN={algorithm} Stranger, O=Example Lab", Pq.Keys(algorithm));
        var (strangerCertificateId, _) = SeedCa(world, stranger.Certificate);
        await Assert.ThrowsAsync<SigningRefusedException>(() => signer.ImportKeyAsync(
            new KeyMaterial(other, KeyMaterial.Pkcs8, strangerCertificateId), Context(SigningPurpose.Ceremony, null, world.SpaceA)));
    }
}

/// <summary>The post-quantum signer contract bound to the in-process signer.</summary>
public sealed class PostQuantumInProcessSignerTests : PostQuantumSignerContractTests
{
    internal override Task<ISigningService> CreateSignerAsync(SignerTestWorld world) => Task.FromResult(world.CreateInProcessSigner());
}

/// <summary>
/// The post-quantum signer contract bound to <see cref="ModularCA.Signer.Client.RemoteSigningService"/>
/// talking to the real gRPC signer hosted in the test process over loopback with mutual TLS. The
/// channel's own certificates stay classical; what crosses it is the post-quantum key reference,
/// the public key and the signatures.
/// </summary>
[Collection(RemoteSignerCollection.Name)]
public sealed class PostQuantumRemoteSignerTests(RemoteSignerFixture fixture) : PostQuantumSignerContractTests, IClassFixture<RemoteSignerFixture>
{
    internal override async Task<ISigningService> CreateSignerAsync(SignerTestWorld world) => await fixture.ForAsync(world);
}
