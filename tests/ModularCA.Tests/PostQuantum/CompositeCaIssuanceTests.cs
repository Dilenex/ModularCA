using ModularCA.Core.Services;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// The Composite ML-DSA rows of the post-quantum lane (roadmap Q3.5): a CA that holds a
/// composite key (RFC 10073) and signs with it, through the product's own creation, request
/// and issuance services and the in-process signer. Every certificate under such a CA carries
/// one signature with two halves, and verifies only when both do.
/// </summary>
public sealed class CompositeCaIssuanceTests
{
    [Theory]
    [MemberData(nameof(CompositeLane.Hierarchies), MemberType = typeof(CompositeLane))]
    public async Task A_composite_root_and_an_intermediate_under_it_are_created(string rootAlgorithm, string algorithm)
    {
        var world = await CompositeWorld.CreateAsync(rootAlgorithm, algorithm);
        var root = world.RootCertificate;
        var issuing = world.IssuingCertificate;

        CompositeLane.AssertSubjectKey(rootAlgorithm, root);
        CompositeLane.AssertSignedWith(rootAlgorithm, root);
        SignatureVerification.VerifyCertificate(root, KeyCodec.PublicKeyOf(root));
        Assert.Equal(int.MaxValue, root.GetBasicConstraints());

        CompositeLane.AssertSubjectKey(algorithm, issuing);
        CompositeLane.AssertSignedWith(rootAlgorithm, issuing);
        SignatureVerification.VerifyCertificate(issuing, KeyCodec.PublicKeyOf(root));
        Assert.Equal(root.SubjectDN, issuing.IssuerDN);
        Assert.Equal(0, issuing.GetBasicConstraints());
        Assert.False(PublicKeyEquality.Same(KeyCodec.PublicKeyOf(root), KeyCodec.PublicKeyOf(issuing)));

        // A CA key signs certificates and CRLs and never encrypts or agrees (RFC 10073).
        foreach (var certificate in new[] { root, issuing })
        {
            var usage = certificate.GetKeyUsage();
            Assert.True(usage[5], "keyCertSign");
            Assert.True(usage[6], "cRLSign");
            Assert.False(usage[2] || usage[3] || usage[4], "keyEncipherment, dataEncipherment or keyAgreement");
        }

        // The request the intermediate was issued from names the composite key and signature by the product name.
        var request = world.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == world.Issuing.CertificateId);
        Assert.Equal(algorithm, request.KeyAlgorithm);
        Assert.Equal(algorithm, request.SignatureAlgorithm);
        Assert.Equal(algorithm, CertificateUtil.ParseCertificate(issuing).KeyAlgorithm);
        Assert.Equal(rootAlgorithm, CertificateUtil.ParseCertificate(issuing).SignatureAlgorithm);

        // Each CA's certificate history starts with its first certificate, under the id of its composite key.
        foreach (var (ca, certificate) in new[] { (world.Root, root), (world.Issuing, issuing) })
        {
            var history = world.W.Db.CaCertificates.Single(h => h.CertificateAuthorityId == ca.Id);
            Assert.Equal(ca.CertificateId, history.CertificateId);
            Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(
                certificate.CertificateStructure.SubjectPublicKeyInfo.GetEncoded(Org.BouncyCastle.Asn1.Asn1Encodable.Der))), history.KeyId);
        }
    }

    /// <summary>
    /// A composite CA's OCSP responder and timestamp signer hold an ML-DSA key of the composite's
    /// own level, not a composite key: there is no standard yet for a composite signature in CMS,
    /// which a timestamp token is. The CA signs both certificates with its composite key.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa44EcdsaP256, "ML-DSA-44")]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, "ML-DSA-65")]
    [InlineData(CompositeLane.MlDsa65Ed25519, "ML-DSA-65")]
    [InlineData(CompositeLane.MlDsa87EcdsaP384, "ML-DSA-87")]
    public async Task A_composite_ca_gives_its_responder_and_its_timestamp_signer_ml_dsa_of_its_own_level(string algorithm, string expected)
    {
        var world = await CompositeWorld.CreateAsync(algorithm);

        foreach (var ca in new[] { world.Root, world.Issuing })
        {
            var row = world.Reload(ca);
            var caCertificate = world.CertificateOf(row.CertificateId);
            Assert.Equal(expected, CaCreationService.InfrastructureKeyFor(caCertificate));
            Assert.NotNull(row.OcspResponderCertificateId);
            Assert.NotNull(row.TsaCertificateId);
            foreach (var id in new[] { row.OcspResponderCertificateId, row.TsaCertificateId })
            {
                var certificate = world.CertificateOf(id);
                Assert.Equal(expected, Assert.IsType<MLDsaPublicKeyParameters>(KeyCodec.PublicKeyOf(certificate)).Parameters.Name, ignoreCase: true);
                CompositeLane.AssertSignedWith(algorithm, certificate);
                SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(caCertificate));
                Assert.Equal(-1, certificate.GetBasicConstraints());
                Assert.True(certificate.GetKeyUsage()[0], "digitalSignature");
                Assert.False(certificate.GetKeyUsage()[2], "keyEncipherment");
            }
        }
    }

    /// <summary>
    /// A PKCS#10 the requester signed with the subject key is uploaded through
    /// <see cref="CsrService"/>, approved and issued by the composite issuing CA: the subject key
    /// is classical, ML-DSA or composite, the request row names it as the certificate has it, and
    /// the chain verifies to the composite root.
    /// </summary>
    [Theory]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.EcdsaP256)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, Pq.MlDsa65)]
    [InlineData(CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384)]
    [InlineData(CompositeLane.MlDsa65Ed25519, CompositeLane.EcdsaP256)]
    [InlineData(CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Ed25519)]
    [InlineData(CompositeLane.MlDsa87EcdsaP384, CompositeLane.MlDsa65EcdsaP384)]
    public async Task A_leaf_is_issued_from_a_csr_by_a_composite_ca_and_its_chain_verifies(string caAlgorithm, string subjectAlgorithm)
    {
        var world = await CompositeWorld.CreateAsync(caAlgorithm);
        var keys = CompositeLane.Keys(subjectAlgorithm);
        var csr = CompositeLane.Csr(keys, "device-01.example.test");
        Assert.True(SignatureVerification.VerifyRequest(csr));

        var (leaf, request) = await world.IssueFromCsrAsync(CompositeLane.Pem(csr));

        Assert.True(PublicKeyEquality.Same(keys.Public, KeyCodec.PublicKeyOf(leaf)));
        Assert.Equal(-1, leaf.GetBasicConstraints());
        world.AssertChains(leaf);
        if (CompositeMlDsaAlgorithm.FindByName(subjectAlgorithm) is not null)
        {
            CompositeLane.AssertSubjectKey(subjectAlgorithm, leaf);
            Assert.Equal(subjectAlgorithm, request.KeyAlgorithm);
            Assert.Equal(subjectAlgorithm, request.SignatureAlgorithm);
        }

        var serial = CertificateUtil.FormatSerialNumber(leaf.SerialNumber);
        var row = world.W.Db.Certificates.Single(c => c.SerialNumber == serial);
        Assert.False(row.IsCA);
        Assert.Equal(world.Issuing.CertificateId, row.IssuerCertificateId);
        Assert.Equal(row.CertificateId, world.W.Db.CertificateRequests.Single(r => r.Id == request.Id).IssuedCertificateId);
    }

    /// <summary>
    /// The signature a composite CA puts on a certificate is the ML-DSA signature followed by the
    /// classical one. A certificate with one bit changed in either half does not verify, nor does
    /// one with a bit changed in what was signed, nor the certificate under another CA's key.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeLane.CaAlgorithms), MemberType = typeof(CompositeLane))]
    public async Task A_certificate_with_either_half_of_its_signature_changed_does_not_verify(string algorithm)
    {
        var world = await CompositeWorld.CreateAsync(algorithm);
        var (leaf, _) = await world.IssueFromCsrAsync(CompositeLane.Pem(CompositeLane.Csr(CompositeLane.Keys(CompositeLane.EcdsaP256), "device-02.example.test")));
        var issuerKey = KeyCodec.PublicKeyOf(world.IssuingCertificate);

        foreach (var certificate in new[] { leaf, world.IssuingCertificate, world.RootCertificate })
        {
            var signerKey = ReferenceEquals(certificate, leaf) ? issuerKey : KeyCodec.PublicKeyOf(world.RootCertificate);
            var der = certificate.GetEncoded();
            var signatureLength = certificate.GetSignature().Length;
            var signatureStart = der.Length - signatureLength;
            var mlDsaLength = CompositeLane.Algorithm(algorithm).MlDsaSignatureLength;
            Assert.True(signatureLength > mlDsaLength);

            Assert.True(CompositeLane.Verifies(new X509Certificate(der), signerKey));

            // The ML-DSA half: its first byte and its last.
            Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, signatureStart)), signerKey));
            Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, signatureStart + mlDsaLength - 1)), signerKey));

            // The classical half: its last byte, which leaves an ECDSA signature well-formed, and one in the middle.
            Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, der.Length - 1)), signerKey));
            Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, signatureStart + mlDsaLength + (signatureLength - mlDsaLength) / 2)), signerKey));

            // What was signed: the last byte of the serial number.
            var serial = certificate.SerialNumber.ToByteArrayUnsigned();
            var serialEnd = IndexOf(der, serial) + serial.Length - 1;
            Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, serialEnd)), signerKey));
        }

        // Another key of the same algorithm is not the issuer's, and the root's key did not sign the leaf.
        Assert.False(CompositeLane.Verifies(leaf, CompositeLane.Keys(algorithm).Public));
        Assert.False(CompositeLane.Verifies(leaf, KeyCodec.PublicKeyOf(world.RootCertificate)));

        // A key that is not composite verifies no composite signature.
        Assert.False(CompositeLane.Verifies(leaf, CompositeLane.Keys(Pq.MlDsa65).Public));
        Assert.False(CompositeLane.Verifies(leaf, CompositeLane.Keys(CompositeLane.EcdsaP256).Public));
    }

    /// <summary>
    /// A request signed by a composite key verifies only when both halves of its signature do,
    /// and one that does not verify is not accepted.
    /// </summary>
    [Theory]
    [MemberData(nameof(CompositeLane.CaAlgorithms), MemberType = typeof(CompositeLane))]
    public async Task A_request_signed_by_a_composite_key_is_accepted_only_when_both_halves_verify(string algorithm)
    {
        var world = await CompositeWorld.CreateAsync();
        CompositeWorld.AllowSubjectKeys(world.W, world.Issuing, algorithm, CompositeLane.MlDsa65EcdsaP384);
        var csr = CompositeLane.Csr(CompositeLane.Keys(algorithm), "device-03.example.test");
        var der = csr.GetEncoded();
        var signatureLength = csr.Signature.GetOctets().Length;
        var signatureStart = der.Length - signatureLength;
        var mlDsaLength = CompositeLane.Algorithm(algorithm).MlDsaSignatureLength;
        CompositeLane.AssertIdentifier(algorithm, csr.SignatureAlgorithm);
        CompositeLane.AssertIdentifier(algorithm, csr.GetCertificationRequestInfo().SubjectPublicKeyInfo.Algorithm);

        Assert.True(SignatureVerification.VerifyRequest(csr));
        var mlDsaHalfChanged = new Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest(CompositeLane.WithBitFlipped(der, signatureStart));
        var classicalHalfChanged = new Org.BouncyCastle.Pkcs.Pkcs10CertificationRequest(CompositeLane.WithBitFlipped(der, der.Length - 1));
        Assert.False(SignatureVerification.VerifyRequest(mlDsaHalfChanged));
        Assert.False(SignatureVerification.VerifyRequest(classicalHalfChanged));

        var (requests, user) = world.Requests();
        foreach (var changed in new[] { mlDsaHalfChanged, classicalHalfChanged })
        {
            var refused = await Assert.ThrowsAsync<ModularCA.Shared.Errors.InvalidRequestException>(
                () => requests.UploadCsrAsync(CompositeLane.Pem(changed), world.W.LeafProfileId, world.SigningProfileOf(world.Issuing).Id, user.Id));
            Assert.Contains("signature verification failed", refused.Message);
        }
        Assert.Empty(world.W.Db.CertificateRequests.Where(r => r.Subject.Contains("device-03")).ToList());
    }

    /// <summary>
    /// The floor of 3072 bits for a new CA's RSA key holds for the RSA half of a composite key;
    /// a composite with RSA 3072 or 4096, or with another classical half, is not refused.
    /// </summary>
    [Theory]
    [InlineData("MLDSA44-RSA2048-PSS-SHA256", true)]
    [InlineData("MLDSA44-RSA2048-PKCS15-SHA256", true)]
    [InlineData("id-MLDSA44-RSA2048-PSS-SHA256", true)]
    [InlineData("MLDSA65-RSA3072-PSS-SHA512", false)]
    [InlineData("MLDSA87-RSA4096-PSS-SHA512", false)]
    [InlineData("MLDSA44-ECDSA-P256-SHA256", false)]
    [InlineData("MLDSA65-Ed25519-SHA512", false)]
    public void A_composite_whose_rsa_half_is_under_3072_bits_is_refused_for_a_new_ca(string algorithm, bool refused)
    {
        foreach (var refusal in new[] { CaKeyPolicy.RefusalForNewCa(algorithm, 0), CaKeyPolicy.RefusalForNewCa(algorithm, (string?)null), CaKeyPolicy.RefusalForNewCa(algorithm, "4096") })
        {
            Assert.Equal(refused, refusal is not null);
            if (refused)
            {
                Assert.Contains("RSA half is 2048 bits", refusal);
                Assert.Contains("at least 3072 bits", refusal);
            }
        }
    }

    /// <summary>
    /// A new CA takes a Composite ML-DSA key: the rule for a new CA's key refuses none of the
    /// algorithms the library supports but those with an RSA half under 3072 bits, by either of
    /// an algorithm's names, and <see cref="CaCreationService"/> makes the root with no test hook.
    /// </summary>
    [Fact]
    public async Task A_new_ca_is_accepted_with_a_composite_key()
    {
        foreach (var algorithm in CompositeMlDsaAlgorithm.All)
        {
            var rsaHalfUnderFloor = algorithm.RsaModulusBits is > 0 and < CaKeyPolicy.MinRsaBitsForNewCa;
            Assert.Equal(rsaHalfUnderFloor, CaKeyPolicy.RefusalForNewCa(algorithm.ProductName, 0) is not null);
            Assert.Equal(rsaHalfUnderFloor, CaKeyPolicy.RefusalForNewCa(algorithm.Name, (string?)null) is not null);
        }
        Assert.Null(CaKeyPolicy.RefusalForNewCa("ML-DSA-65", 0));

        var w = new ModularCA.Tests.Core.Services.NameConstraintIssuanceTests.IssuanceWorld();
        var root = await w.Creation.CreateRootAsync(
            "Accepted Composite Root", "Example Lab", null, null, null, "US", "id-" + CompositeLane.MlDsa65EcdsaP384, 0, 10, null, w.SpaceId);
        var certificate = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId).Pem);
        CompositeLane.AssertSubjectKey(CompositeLane.MlDsa65EcdsaP384, certificate);
        CompositeLane.AssertSignedWith(CompositeLane.MlDsa65EcdsaP384, certificate);

        var refused = await Assert.ThrowsAsync<ArgumentException>(() => w.Creation.CreateRootAsync(
            "Refused Composite Root", "Example Lab", null, null, null, "US", CompositeLane.MlDsa44Rsa2048Pss, 0, 10, null, w.SpaceId));
        Assert.Contains("RSA half is 2048 bits", refused.Message);
        Assert.DoesNotContain(w.Db.CertificateAuthorities, ca => ca.Name == "Refused Composite Root");
    }

    /// <summary>
    /// The seeded lists name the console's six composites for the keys a CA holds and for the
    /// signatures on a request, and none for an end-entity key. A composite outside the six is
    /// refused for an intermediate by the parent's signing profile, which the refusal names.
    /// </summary>
    [Fact]
    public async Task Under_the_seeded_lists_a_composite_outside_the_console_list_is_refused_for_an_intermediate()
    {
        foreach (var list in new[] { KeyAlgorithmPolicy.SeededKeyAlgorithms, KeyAlgorithmPolicy.SeededSignatureAlgorithms })
            Assert.Equal(KeyAlgorithmPolicy.ConsoleCompositeAlgorithms, list.Where(name => CompositeMlDsaAlgorithm.FindByName(name) is not null).ToList());
        Assert.DoesNotContain(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms, name => CompositeMlDsaAlgorithm.FindByName(name) is not null);
        Assert.DoesNotContain(CompositeLane.MlDsa44EcdsaP256, KeyAlgorithmPolicy.ConsoleCompositeAlgorithms);

        var w = CompositeWorld.IssuanceWorld(journal: null);
        var root = await w.Creation.CreateRootAsync("Seeded Lists Root", "Example Lab", null, null, null, "US", CompositeLane.MlDsa65EcdsaP384, 0, 10, null, w.SpaceId);

        var refused = await Assert.ThrowsAsync<ModularCA.Shared.Errors.ProfileValidationException>(() => w.Creation.CreateIntermediateAsync(
            root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Seeded Lists Issuing", "Example Lab", null, null, null, "US", CompositeLane.MlDsa44EcdsaP256, 0, 5, null, w.SpaceId));
        Assert.Contains(CompositeLane.MlDsa44EcdsaP256, refused.Message);
        Assert.Contains("signing profile \"Seeded Lists Root Signing Profile\"", refused.Message);
        Assert.Contains("AllowedAlgorithms", refused.Remediation);
        Assert.DoesNotContain(w.Db.CertificateAuthorities, ca => ca.Name == "Seeded Lists Issuing");

        // The same root issues an ML-DSA intermediate, which the seeded lists allow.
        var issuing = await w.Creation.CreateIntermediateAsync(
            root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Seeded Lists ML-DSA Issuing", "Example Lab", null, null, null, "US", Pq.MlDsa65, 0, 5, null, w.SpaceId);
        var issuingCertificate = CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == issuing.CertificateId).Pem);
        CompositeLane.AssertSignedWith(CompositeLane.MlDsa65EcdsaP384, issuingCertificate);
        SignatureVerification.VerifyCertificate(issuingCertificate,
            KeyCodec.PublicKeyOf(CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId).Pem)));
    }

    /// <summary>The first index of <paramref name="value"/> in <paramref name="data"/>.</summary>
    private static int IndexOf(byte[] data, byte[] value)
    {
        var index = data.AsSpan().IndexOf(value);
        Assert.True(index >= 0);
        return index;
    }
}
