using System.Text.Json;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Core.Services;

/// <summary>
/// What the EdDSA tests share: the two curves, their OIDs (RFC 8410), and a world whose CA
/// certificate profile carries the seeded lists as bootstrap writes them.
/// </summary>
internal static class EdDsa
{
    /// <summary>id-Ed25519 (RFC 8410): the key and the signature algorithm share it.</summary>
    public const string Ed25519Oid = "1.3.101.112";

    /// <summary>id-Ed448 (RFC 8410): the key and the signature algorithm share it.</summary>
    public const string Ed448Oid = "1.3.101.113";

    /// <summary>The OID a key or signature of <paramref name="algorithm"/> is identified by.</summary>
    public static string Oid(string algorithm) => algorithm switch
    {
        "Ed25519" => Ed25519Oid,
        "Ed448" => Ed448Oid,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Not an EdDSA key type."),
    };

    /// <summary>Both curves, for a theory that takes the CA's or the subject's key type.</summary>
    public static TheoryData<string> Curves() => new() { "Ed25519", "Ed448" };

    /// <summary>The key size <see cref="CaCreationService"/> is given for an algorithm: a curve size for ECDSA, a modulus for RSA, nothing otherwise.</summary>
    public static int CaKeySize(string algorithm) => algorithm switch { "ECDSA" => 256, "RSA" => 3072, _ => 0 };

    /// <summary>Whether <paramref name="key"/> is a public key of <paramref name="algorithm"/>.</summary>
    public static void AssertKeyType(string algorithm, AsymmetricKeyParameter key)
    {
        switch (algorithm)
        {
            case "Ed25519": Assert.IsType<Ed25519PublicKeyParameters>(key); break;
            case "Ed448": Assert.IsType<Ed448PublicKeyParameters>(key); break;
            case "ECDSA": Assert.IsType<ECPublicKeyParameters>(key); break;
            case "RSA": Assert.IsType<RsaKeyParameters>(key); break;
            default: throw new ArgumentOutOfRangeException(nameof(algorithm));
        }
    }

    /// <summary>
    /// The signature algorithm OID a CA whose key is <paramref name="issuerAlgorithm"/> writes:
    /// the curve's own for EdDSA, ecdsa-with-SHA256 for the P-256 CAs these tests create.
    /// </summary>
    public static string SignatureOidOf(string issuerAlgorithm) => issuerAlgorithm switch
    {
        "Ed25519" => Ed25519Oid,
        "Ed448" => Ed448Oid,
        "ECDSA" => "1.2.840.10045.4.3.2",
        _ => throw new ArgumentOutOfRangeException(nameof(issuerAlgorithm)),
    };

    /// <summary>A world whose CA certificate profile and leaf profile carry the seeded lists, as bootstrap writes them.</summary>
    public static NameConstraintIssuanceTests.IssuanceWorld SeededWorld()
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld();
        foreach (var profile in w.Db.CertProfiles.ToList())
        {
            profile.AllowedKeyAlgorithms = JsonSerializer.Serialize(
                profile.IsCaProfile ? KeyAlgorithmPolicy.SeededKeyAlgorithms : KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms);
            profile.AllowedKeySizes = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes);
            profile.AllowedSignatureAlgorithms = JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms);
        }
        w.Db.SaveChanges();
        return w;
    }

    /// <summary>Creates a root with a key of <paramref name="algorithm"/>.</summary>
    public static Task<CertificateAuthorityEntity> RootAsync(NameConstraintIssuanceTests.IssuanceWorld w, string algorithm, string name = "Ed Root")
        => w.Creation.CreateRootAsync(name, "Acme", null, null, null, "US", algorithm, CaKeySize(algorithm), 5, null, w.SpaceId);

    /// <summary>Creates an intermediate with a key of <paramref name="algorithm"/> under <paramref name="parent"/>.</summary>
    public static Task<CertificateAuthorityEntity> IntermediateAsync(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity parent, string algorithm, string name = "Ed Issuing")
        => w.Creation.CreateIntermediateAsync(parent, w.Db.Certificates.Single(c => c.CertificateId == parent.CertificateId),
            name, "Acme", null, null, null, "US", algorithm, CaKeySize(algorithm), 2, null, w.SpaceId);

    /// <summary>The stored certificate of a CA, parsed.</summary>
    public static X509Certificate CertificateOf(NameConstraintIssuanceTests.IssuanceWorld w, Guid? certificateId)
        => CertificateUtil.ParseFromPem(w.Db.Certificates.Single(c => c.CertificateId == certificateId).Pem);
}

/// <summary>
/// Root and intermediate CAs with Ed25519 and Ed448 keys, created through
/// <see cref="CaCreationService"/> and the in-process signer: the three pairings of an EdDSA
/// key with an ECDSA one, the signature algorithm each certificate carries, and the
/// certificates a CA issues to itself (its OCSP responder and its timestamp authority).
/// </summary>
public sealed class EdDsaCaHierarchyTests
{
    // These tests are of a CA that has an Ed448 key. From 0.4.6 no new one is made, so each is
    // made here as it could be up to 0.4.5.
    private readonly bool _madeBefore046 = MadeBefore046();
    private static bool MadeBefore046() { ModularCA.Shared.Utils.CaKeyPolicy.AsACaMadeBefore046(); return true; }

    public static TheoryData<string> Curves() => EdDsa.Curves();

    [Theory]
    [MemberData(nameof(Curves))]
    public async Task A_root_is_created_and_signs_itself_with_its_curve(string curve)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, curve);
        var cert = EdDsa.CertificateOf(w, root.CertificateId);

        EdDsa.AssertKeyType(curve, cert.GetPublicKey());
        Assert.Equal(EdDsa.Oid(curve), cert.SigAlgOid);
        Assert.Equal(EdDsa.Oid(curve), cert.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id);
        // RFC 8410 section 3: the parameters are absent for both the key and the signature.
        Assert.Null(cert.CertificateStructure.SignatureAlgorithm.Parameters);
        Assert.Null(cert.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Parameters);
        cert.Verify(cert.GetPublicKey());

        // A CA key signs certificates and CRLs and nothing else (RFC 8410 section 5).
        var usage = cert.GetKeyUsage();
        Assert.True(usage[5], "keyCertSign");
        Assert.True(usage[6], "cRLSign");
        Assert.False(usage[2], "keyEncipherment");
        Assert.False(usage[3], "dataEncipherment");
        Assert.False(usage[4], "keyAgreement");
        Assert.True(cert.GetBasicConstraints() >= 0);
    }

    [Theory]
    [InlineData("Ed25519", "Ed25519")]
    [InlineData("Ed448", "Ed448")]
    [InlineData("Ed25519", "Ed448")]
    [InlineData("Ed448", "Ed25519")]
    [InlineData("Ed25519", "ECDSA")]
    [InlineData("Ed448", "ECDSA")]
    [InlineData("ECDSA", "Ed25519")]
    [InlineData("ECDSA", "Ed448")]
    public async Task An_intermediate_is_created_under_a_root(string rootAlgorithm, string intermediateAlgorithm)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, rootAlgorithm);
        var issuing = await EdDsa.IntermediateAsync(w, root, intermediateAlgorithm);

        var rootCert = EdDsa.CertificateOf(w, root.CertificateId);
        var cert = EdDsa.CertificateOf(w, issuing.CertificateId);

        // The intermediate carries its own key and its parent's signature algorithm.
        EdDsa.AssertKeyType(intermediateAlgorithm, cert.GetPublicKey());
        Assert.Equal(EdDsa.SignatureOidOf(rootAlgorithm), cert.SigAlgOid);
        cert.Verify(rootCert.GetPublicKey());
        Assert.True(cert.GetBasicConstraints() >= 0);
        var usage = cert.GetKeyUsage();
        Assert.True(usage[5] && usage[6]);
        Assert.False(usage[2] || usage[3] || usage[4]);

        // The row records the key as the certificate has it.
        var row = w.Db.Certificates.Single(c => c.CertificateId == issuing.CertificateId);
        Assert.True(row.IsCA);
    }

    /// <summary>
    /// A CA's OCSP responder and timestamp authority take the CA's key family: an Ed25519 CA
    /// gets Ed25519 infrastructure keys and an Ed448 CA Ed448 ones, each signed by the CA.
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public async Task A_ca_issues_its_ocsp_responder_and_timestamp_authority_with_its_own_curve(string curve)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, curve);
        var caCert = EdDsa.CertificateOf(w, root.CertificateId);
        Assert.Equal(curve, CaCreationService.InfrastructureKeyFor(caCert));

        var ca = w.Db.CertificateAuthorities.Single(c => c.Id == root.Id);
        Assert.NotNull(ca.OcspResponderCertificateId);
        Assert.NotNull(ca.TsaCertificateId);
        foreach (var (id, eku) in new[] { (ca.OcspResponderCertificateId, KeyPurposeID.id_kp_OCSPSigning), (ca.TsaCertificateId, KeyPurposeID.id_kp_timeStamping) })
        {
            var cert = EdDsa.CertificateOf(w, id);
            EdDsa.AssertKeyType(curve, cert.GetPublicKey());
            Assert.Equal(EdDsa.Oid(curve), cert.SigAlgOid);
            cert.Verify(caCert.GetPublicKey());
            Assert.Contains(eku.Id, cert.GetExtendedKeyUsage().Select(o => o.Id));
            Assert.True(cert.GetKeyUsage()[0], "digitalSignature");
            Assert.False(cert.GetKeyUsage()[2], "keyEncipherment");
        }
    }

    /// <summary>The seeded signing profile of an EdDSA CA lets it sign both curves.</summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public async Task A_new_eddsa_ca_is_seeded_to_sign_both_curves(string curve)
    {
        var w = EdDsa.SeededWorld();
        var root = await EdDsa.RootAsync(w, curve);
        var seeded = JsonSerializer.Deserialize<List<string>>(
            w.Db.SigningProfiles.Single(p => p.IssuerId == root.CertificateId).AllowedAlgorithms)!;
        Assert.Contains("Ed25519", seeded);
        Assert.Contains("Ed448", seeded);
    }

    /// <summary>
    /// The console's CA form sends the key size it last held for RSA or ECDSA beside an EdDSA
    /// algorithm (384 by default). The size means nothing for these keys and is ignored: the
    /// root, an intermediate under it and their infrastructure certificates are made as with none.
    /// </summary>
    [Theory]
    [InlineData("Ed25519", 384)]
    [InlineData("Ed25519", 4096)]
    [InlineData("Ed448", 384)]
    [InlineData("Ed448", 256)]
    public async Task A_key_size_sent_beside_an_eddsa_algorithm_is_ignored(string curve, int staleSize)
    {
        var w = EdDsa.SeededWorld();
        var root = await w.Creation.CreateRootAsync("Stale Size Root", "Acme", null, null, null, "US", curve, staleSize, 5, null, w.SpaceId);
        var issuing = await w.Creation.CreateIntermediateAsync(root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Stale Size Issuing", "Acme", null, null, null, "US", curve, staleSize, 2, null, w.SpaceId);

        var rootCert = EdDsa.CertificateOf(w, root.CertificateId);
        var issuingCert = EdDsa.CertificateOf(w, issuing.CertificateId);
        EdDsa.AssertKeyType(curve, rootCert.GetPublicKey());
        EdDsa.AssertKeyType(curve, issuingCert.GetPublicKey());
        issuingCert.Verify(rootCert.GetPublicKey());
        EdDsa.AssertKeyType(curve, EdDsa.CertificateOf(w, w.Db.CertificateAuthorities.Single(c => c.Id == issuing.Id).OcspResponderCertificateId).GetPublicKey());
    }
}
