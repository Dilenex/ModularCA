using Microsoft.AspNetCore.DataProtection;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// Area 1 of the post-quantum lane: the hierarchy itself and end-entity certificates under each
/// issuing CA, through the real request and issuance services. A leaf has a classical key
/// (ECDSA P-256) or an ML-DSA-65 key; its chain verifies to the ML-DSA-65 root and every
/// signature identifier is the standard one with absent parameters (RFC 9881 for ML-DSA).
/// </summary>
public sealed class PostQuantumLeafIssuanceTests
{
    [Fact]
    public async Task The_hierarchy_is_created_with_standard_identifiers_and_ca_key_usage()
    {
        var world = await PostQuantumWorld.CreateAsync();
        var root = world.RootCertificate;

        Pq.AssertKeyType(Pq.MlDsa65, root.GetPublicKey());
        Pq.AssertIdentifier(Pq.MlDsa65, root.CertificateStructure.SubjectPublicKeyInfo.Algorithm);
        Pq.AssertSignedWith(Pq.MlDsa65, root);
        root.Verify(root.GetPublicKey());

        foreach (var algorithm in new[] { Pq.MlDsa65, Pq.SlhDsa128F })
        {
            var issuing = world.IssuingCertificate(algorithm);
            Pq.AssertKeyType(algorithm, issuing.GetPublicKey());
            Pq.AssertIdentifier(algorithm, issuing.CertificateStructure.SubjectPublicKeyInfo.Algorithm);
            Pq.AssertSignedWith(Pq.MlDsa65, issuing);
            issuing.Verify(root.GetPublicKey());
            Assert.True(issuing.GetBasicConstraints() >= 0);

            // RFC 9881 section 5: a CA key signs certificates and CRLs and never encrypts or agrees.
            var usage = issuing.GetKeyUsage();
            Assert.True(usage[5], "keyCertSign");
            Assert.True(usage[6], "cRLSign");
            Assert.False(usage[2] || usage[3] || usage[4], "keyEncipherment, dataEncipherment or keyAgreement");
        }
    }

    /// <summary>The OCSP responder and the timestamp authority of a post-quantum CA carry a key of the CA's own family, signed by the CA.</summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task An_issuing_ca_issues_its_infrastructure_certificates_with_its_own_family(string algorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var ca = world.Reload(world.Issuing(algorithm));
        var caCert = world.IssuingCertificate(algorithm);

        Assert.Equal(algorithm, CaCreationService.InfrastructureKeyFor(caCert));
        Assert.NotNull(ca.OcspResponderCertificateId);
        Assert.NotNull(ca.TsaCertificateId);
        foreach (var id in new[] { ca.OcspResponderCertificateId, ca.TsaCertificateId })
        {
            var cert = world.CertificateOf(id);
            Pq.AssertKeyType(algorithm, cert.GetPublicKey());
            world.AssertChains(cert, algorithm);
            Assert.True(cert.GetKeyUsage()[0], "digitalSignature");
            Assert.False(cert.GetKeyUsage()[2], "keyEncipherment");
        }
    }

    /// <summary>
    /// A PKCS#10 the requester signed with the subject key is uploaded through
    /// <see cref="CsrService"/>, approved and issued: the request row names the key as the
    /// certificate has it, and the certificate chains to the root.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCasAndSubjectKeys), MemberType = typeof(Pq))]
    public async Task A_leaf_is_issued_from_a_csr_and_its_chain_verifies(string issuingAlgorithm, string subjectAlgorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var user = new UserEntity { Id = Guid.NewGuid(), Username = "requester", Email = "requester@example.test" };
        world.W.Db.Users.Add(user);
        world.W.Db.SaveChanges();
        var requests = new CsrService(world.W.Db, new HeldKeyService(world.W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService()));
        var keys = Pq.Keys(subjectAlgorithm);
        using var writer = new StringWriter();
        new PemWriter(writer).WriteObject(Pq.Csr(keys, "device-01.example.test"));
        var pem = writer.ToString();

        await requests.UploadCsrAsync(pem, world.W.LeafProfileId, world.SigningProfileOf(world.Issuing(issuingAlgorithm)).Id, user.Id);
        var request = world.W.Db.CertificateRequests.Single(r => r.CSR == pem);
        request.Status = "Approved";
        world.W.Db.SaveChanges();
        var leaf = CertificateUtil.ParseFromPem((await world.W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30))).Pem);

        Assert.True(PublicKeyEquality.Same(keys.Public, leaf.GetPublicKey()));
        Pq.AssertKeyType(subjectAlgorithm, leaf.GetPublicKey());
        if (subjectAlgorithm == Pq.MlDsa65)
            Pq.AssertIdentifier(Pq.MlDsa65, leaf.CertificateStructure.SubjectPublicKeyInfo.Algorithm);
        Assert.Equal(-1, leaf.GetBasicConstraints());
        world.AssertChains(leaf, issuingAlgorithm);

        var serial = CertificateUtil.FormatSerialNumber(leaf.SerialNumber);
        var row = world.W.Db.Certificates.Single(c => c.SerialNumber == serial);
        Assert.False(row.IsCA);
        Assert.Equal(world.Issuing(issuingAlgorithm).CertificateId, row.IssuerCertificateId);
        Assert.Equal(subjectAlgorithm, world.W.Db.CertificateRequests.Single(r => r.IssuedCertificateId == row.CertificateId).KeyAlgorithm);
    }

    /// <summary>
    /// What a relying party that knows the algorithms does: a PKIX path from the leaf to the
    /// ML-DSA-65 root validates with BouncyCastle's path validator, revocation aside.
    /// </summary>
    [Theory]
    [MemberData(nameof(Pq.IssuingCas), MemberType = typeof(Pq))]
    public async Task A_pkix_path_from_a_leaf_to_the_root_validates(string issuingAlgorithm)
    {
        var world = await PostQuantumWorld.CreateAsync();
        var leaf = await world.IssueLeafAsync(issuingAlgorithm, "CN=path-01");

        var path = new Org.BouncyCastle.Pkix.PkixCertPath([leaf, world.IssuingCertificate(issuingAlgorithm)]);
        var parameters = new Org.BouncyCastle.Pkix.PkixParameters(
            new HashSet<Org.BouncyCastle.Pkix.TrustAnchor> { new(world.RootCertificate, null) })
        {
            IsRevocationEnabled = false,
        };

        var result = new Org.BouncyCastle.Pkix.PkixCertPathValidator().Validate(path, parameters);

        Assert.Equal(world.RootCertificate, result.TrustAnchor.TrustedCert);
        Assert.True(PublicKeyEquality.Same(leaf.GetPublicKey(), result.SubjectPublicKey));
    }
}
