using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// One issuing CA with enrollment protocols enabled on it, for the protocol rows of the composite
/// lane (roadmap Q3.7). The CA's key is a Composite ML-DSA key, an ML-DSA-65 key or a classical
/// ECDSA P-256 key, so a device whose own key is composite enrolls at each kind; the composite
/// subject algorithms a test uses are added to the CA's signing profile and, where the leaf
/// profile restricts algorithms at all, to the leaf profile, as an administrator would.
/// </summary>
internal sealed class CompositeProtocolLane
{
    /// <summary>The classical issuing CA of the lane: ECDSA on P-256 under an ECDSA P-256 root.</summary>
    public const string ClassicalCa = "ECDSA";

    /// <summary>A classical RSA subject key, 2048 bits.</summary>
    public const string Rsa2048 = "RSA";

    /// <summary>ML-DSA-44 with RSASSA-PSS and a 2048-bit key: a composite whose RSA half is under 3072 bits.</summary>
    public const string MlDsa44Rsa2048Pss = "MLDSA44-RSA2048-PSS-SHA256";

    private CompositeProtocolLane(NameConstraintIssuanceTests.IssuanceWorld w, string caAlgorithm,
        CertificateAuthorityEntity root, CertificateAuthorityEntity ca, EnrollmentPipeline pipeline, CaResolverService resolver)
    {
        W = w;
        CaAlgorithm = caAlgorithm;
        Root = root;
        Ca = ca;
        Pipeline = pipeline;
        Resolver = resolver;
    }

    /// <summary>The issuance world underneath.</summary>
    public NameConstraintIssuanceTests.IssuanceWorld W { get; }

    /// <summary>The algorithm of the issuing CA's key: a composite product name, <c>ML-DSA-65</c> or <see cref="ClassicalCa"/>.</summary>
    public string CaAlgorithm { get; }

    /// <summary>The root above the issuing CA.</summary>
    public CertificateAuthorityEntity Root { get; }

    /// <summary>The issuing CA the protocols are enabled on.</summary>
    public CertificateAuthorityEntity Ca { get; }

    /// <summary>The real enrollment pipeline over the world's issuance.</summary>
    public EnrollmentPipeline Pipeline { get; }

    /// <summary>The CA resolver the protocol services take.</summary>
    public CaResolverService Resolver { get; }

    /// <summary>Whether the issuing CA holds a composite key.</summary>
    public bool CaIsComposite => CompositeMlDsaAlgorithm.FindByName(CaAlgorithm) is not null;

    /// <summary>The issuing CA's certificate.</summary>
    public X509Certificate CaCertificate => CertificateOf(Ca.CertificateId);

    /// <summary>The root's certificate.</summary>
    public X509Certificate RootCertificate => CertificateOf(Root.CertificateId);

    /// <summary>
    /// Builds the hierarchy for <paramref name="caAlgorithm"/>, allows the composite algorithms
    /// among <paramref name="subjectAlgorithms"/> as subject keys, and enables <paramref name="protocols"/>.
    /// A composite CA with an RSA half sits under an ECDSA composite root, so one RSA key is generated and not two.
    /// </summary>
    public static async Task<CompositeProtocolLane> CreateAsync(string caAlgorithm, IEnumerable<string> subjectAlgorithms, params string[] protocols)
    {
        NameConstraintIssuanceTests.IssuanceWorld w;
        CertificateAuthorityEntity root, ca;
        if (CompositeMlDsaAlgorithm.FindByName(caAlgorithm) is { } composite)
        {
            var rootAlgorithm = composite.RsaModulusBits > 0 ? CompositeLane.MlDsa65EcdsaP384 : caAlgorithm;
            var world = await CompositeWorld.CreateAsync(rootAlgorithm, caAlgorithm);
            (w, root, ca) = (world.W, world.Root, world.Issuing);
        }
        else if (caAlgorithm == Pq.MlDsa65)
        {
            var world = await PostQuantumWorld.CreateAsync();
            (w, root, ca) = (world.W, world.Root, world.Issuing(Pq.MlDsa65));
        }
        else
        {
            Assert.Equal(ClassicalCa, caAlgorithm);
            w = new NameConstraintIssuanceTests.IssuanceWorld();
            root = await w.CreateRootAsync("Classical Lane Root", null, null);
            ca = await w.CreateIntermediateAsync(root, "Classical Lane Issuing", null, null);
        }

        AllowSubjectKeys(w, ca, subjectAlgorithms.Where(name => CompositeMlDsaAlgorithm.FindByName(name) is not null).Distinct().ToArray());
        var (pipeline, resolver) = PostQuantumWorld.EnableProtocolsIn(w, ca, protocols);
        return new CompositeProtocolLane(w, caAlgorithm, root, ca, pipeline, resolver);
    }

    /// <summary>
    /// Adds <paramref name="composites"/> to the subject keys the CA's signing profile allows and
    /// to the leaf profile's key and signature lists. A list that is empty restricts nothing and
    /// is left empty: an unrestricted profile takes a composite key as it takes every other.
    /// </summary>
    public static void AllowSubjectKeys(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, params string[] composites)
    {
        if (composites.Length == 0)
            return;
        static string With(string json, string[] names)
        {
            var list = System.Text.Json.JsonSerializer.Deserialize<List<string>>(string.IsNullOrWhiteSpace(json) ? "[]" : json) ?? [];
            return list.Count == 0 ? json : System.Text.Json.JsonSerializer.Serialize(list.Union(names, StringComparer.OrdinalIgnoreCase));
        }
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        signing.AllowedAlgorithms = With(signing.AllowedAlgorithms ?? "[]", composites);
        var leaf = w.Db.CertProfiles.Single(p => p.Id == w.LeafProfileId);
        leaf.AllowedKeyAlgorithms = With(leaf.AllowedKeyAlgorithms, composites);
        leaf.AllowedSignatureAlgorithms = With(leaf.AllowedSignatureAlgorithms, composites);
        w.Db.SaveChanges();
    }

    /// <summary>A stored certificate, parsed.</summary>
    public X509Certificate CertificateOf(Guid? certificateId)
        => CertificateUtil.ParseFromPem(W.Db.Certificates.Single(c => c.CertificateId == certificateId).Pem);

    /// <summary>The CA row as the database now has it, read without the tracked copy.</summary>
    public CertificateAuthorityEntity ReloadCa()
    {
        using var db = W.World.OpenDb();
        return db.CertificateAuthorities.Single(c => c.Id == Ca.Id);
    }

    /// <summary>
    /// Asserts that <paramref name="certificate"/> certifies the device's key under the object
    /// identifier of <paramref name="subjectAlgorithm"/> and chains to the root through the issuing
    /// CA: each link verified through the product's helper, signed with the CA's own algorithm,
    /// and not verifying once a bit of the CA's signature is changed.
    /// </summary>
    public void AssertIssued(X509Certificate certificate, AsymmetricCipherKeyPair keys, string subjectAlgorithm)
    {
        Assert.True(PublicKeyEquality.Same(keys.Public, KeyCodec.PublicKeyOf(certificate)), "the certificate carries the device's key");
        Assert.Equal(CompositeProtocols.KeyOid(subjectAlgorithm), certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id);
        if (CompositeMlDsaAlgorithm.FindByName(subjectAlgorithm) is not null)
            CompositeLane.AssertSubjectKey(subjectAlgorithm, certificate);
        Assert.Equal(-1, certificate.GetBasicConstraints());
        AssertChains(certificate);
    }

    /// <summary>Asserts that <paramref name="certificate"/> is signed by the issuing CA, that CA by the root and the root by itself.</summary>
    public void AssertChains(X509Certificate certificate)
    {
        var issuing = CaCertificate;
        var root = RootCertificate;
        var issuingKey = KeyCodec.PublicKeyOf(issuing);
        Assert.Equal(issuing.SubjectDN, certificate.IssuerDN);
        if (CaIsComposite)
            CompositeLane.AssertSignedWith(CaAlgorithm, certificate);
        SignatureVerification.VerifyCertificate(certificate, issuingKey);
        SignatureVerification.VerifyCertificate(issuing, KeyCodec.PublicKeyOf(root));
        SignatureVerification.VerifyCertificate(root, KeyCodec.PublicKeyOf(root));

        var der = certificate.GetEncoded();
        Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, der.Length - 1)), issuingKey));
        if (CaIsComposite)
            Assert.False(CompositeLane.Verifies(new X509Certificate(CompositeLane.WithBitFlipped(der, der.Length - certificate.GetSignature().Length)), issuingKey));
    }
}

/// <summary>What the protocol rows of the composite lane share: keys, requests and the two ways a composite signature is spoiled.</summary>
internal static class CompositeProtocols
{
    /// <summary>
    /// Composite issuing CAs with the subject keys enrolled at them, and a composite subject key
    /// at an ML-DSA-65 CA and at a classical CA. The rows with an RSA half are few: each generates an RSA key.
    /// </summary>
    public static TheoryData<string, string> CasAndSubjectKeys() => new()
    {
        { CompositeLane.MlDsa65EcdsaP384, CompositeLane.EcdsaP256 },
        { CompositeLane.MlDsa65EcdsaP384, CompositeProtocolLane.Rsa2048 },
        { CompositeLane.MlDsa65EcdsaP384, Pq.MlDsa65 },
        { CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384 },
        { CompositeLane.MlDsa65Rsa3072Pss, CompositeLane.EcdsaP256 },
        { CompositeLane.MlDsa65Rsa3072Pss, Pq.MlDsa65 },
        { CompositeLane.MlDsa65Rsa3072Pss, CompositeProtocolLane.MlDsa44Rsa2048Pss },
        { CompositeLane.MlDsa87EcdsaP384, CompositeLane.EcdsaP256 },
        { CompositeLane.MlDsa65Ed25519, CompositeLane.EcdsaP256 },
        { CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Ed25519 },
        { Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384 },
        { CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa65EcdsaP384 },
        { CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa44EcdsaP256 },
    };

    /// <summary>
    /// A composite subject key at each kind of CA, with which half of the request's signature is
    /// spoiled: the ML-DSA half (true) or the classical half (false).
    /// </summary>
    public static TheoryData<string, string, bool> CasAndCompositeSubjectKeysAndHalves()
    {
        var data = new TheoryData<string, string, bool>();
        foreach (var (ca, subject) in new[]
                 {
                     (CompositeLane.MlDsa65EcdsaP384, CompositeLane.MlDsa65EcdsaP384),
                     (CompositeLane.MlDsa65EcdsaP384, CompositeProtocolLane.MlDsa44Rsa2048Pss),
                     (CompositeLane.MlDsa65Ed25519, CompositeLane.MlDsa65Ed25519),
                     (Pq.MlDsa65, CompositeLane.MlDsa65EcdsaP384),
                     (CompositeProtocolLane.ClassicalCa, CompositeLane.MlDsa65EcdsaP384),
                 })
        {
            data.Add(ca, subject, true);
            data.Add(ca, subject, false);
        }
        return data;
    }

    /// <summary>A fresh key pair: P-256, RSA 2048, or the named ML-DSA or composite algorithm.</summary>
    public static AsymmetricCipherKeyPair Keys(string algorithm) => algorithm switch
    {
        CompositeLane.EcdsaP256 => KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256"),
        CompositeProtocolLane.Rsa2048 => KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048"),
        _ => KeyAlgorithmPolicy.GenerateKeyPair(algorithm, ""),
    };

    /// <summary>The object identifier a SubjectPublicKeyInfo of <paramref name="algorithm"/> carries.</summary>
    public static string KeyOid(string algorithm) => algorithm switch
    {
        CompositeLane.EcdsaP256 => "1.2.840.10045.2.1",
        CompositeProtocolLane.Rsa2048 => "1.2.840.113549.1.1.1",
        Pq.MlDsa65 => Pq.MlDsa65Oid,
        _ => CompositeLane.Algorithm(algorithm).Oid,
    };

    /// <summary>The length of the signature at the end of a DER PKCS#10.</summary>
    private static int SignatureLength(Pkcs10CertificationRequest request) => request.Signature.GetOctets().Length;

    /// <summary>
    /// <paramref name="request"/>, signed by a composite key, with one bit changed in the ML-DSA
    /// half of its signature (its first byte) or in the classical half (its last byte, which
    /// leaves an ECDSA or RSA signature well-formed).
    /// </summary>
    public static Pkcs10CertificationRequest WithHalfChanged(Pkcs10CertificationRequest request, bool mlDsaHalf)
    {
        Assert.NotNull(CompositeMlDsaAlgorithm.FindByOid(request.SignatureAlgorithm.Algorithm.Id));
        Assert.True(SignatureVerification.VerifyRequest(request));
        var der = request.GetEncoded();
        var changed = new Pkcs10CertificationRequest(CompositeLane.WithBitFlipped(der, mlDsaHalf ? der.Length - SignatureLength(request) : der.Length - 1));
        Assert.False(SignatureVerification.VerifyRequest(changed));
        return changed;
    }

    /// <summary>
    /// <paramref name="signature"/>, a composite signature, with one bit changed in its ML-DSA
    /// half or in its classical half.
    /// </summary>
    public static byte[] WithHalfChanged(byte[] signature, bool mlDsaHalf)
        => CompositeLane.WithBitFlipped(signature, mlDsaHalf ? 0 : signature.Length - 1);

    /// <summary>
    /// The name of the algorithm <paramref name="key"/> signs a protocol message with: its own for
    /// a composite, EdDSA or ML-DSA key, the curve's pairing for ECDSA, and PKCS#1 v1.5 with
    /// SHA-256 for RSA, which a verifier reads from the object identifier alone.
    /// </summary>
    public static string SignatureNameOf(AsymmetricKeyParameter key)
        => key is Org.BouncyCastle.Crypto.Parameters.RsaKeyParameters ? "SHA256withRSA" : KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(key);

    /// <summary>The identifier of the algorithm <paramref name="key"/> signs with: a composite one has no parameters.</summary>
    public static AlgorithmIdentifier SignatureIdentifierOf(AsymmetricKeyParameter key)
        => SignatureAlgorithm.FromName(SignatureNameOf(key)).ToAlgorithmIdentifier();

    /// <summary>Signs <paramref name="data"/> with <paramref name="privateKey"/>: the whole composite signature with the empty context for a composite key.</summary>
    public static byte[] Sign(AsymmetricKeyParameter privateKey, byte[] data)
    {
        if (privateKey is CompositeMlDsaPrivateKey composite)
            return CompositeMlDsaSigner.Sign(composite, data, null);
        var signer = SignerUtilities.GetSigner(SignatureNameOf(privateKey));
        signer.Init(true, privateKey);
        signer.BlockUpdate(data, 0, data.Length);
        return signer.GenerateSignature();
    }

    /// <summary>Asserts that <paramref name="identifier"/> names the signature algorithm of a key of <paramref name="algorithm"/>, composite or ML-DSA-65, with the parameters absent.</summary>
    public static void AssertSignatureIdentifier(string algorithm, AlgorithmIdentifier identifier)
    {
        if (CompositeMlDsaAlgorithm.FindByName(algorithm) is not null)
            CompositeLane.AssertIdentifier(algorithm, identifier);
        else
            Pq.AssertIdentifier(algorithm, identifier);
    }

    /// <summary>The base64url text of an ACME <c>finalize</c> CSR.</summary>
    public static string Base64Url(Pkcs10CertificationRequest request)
        => Convert.ToBase64String(request.GetDerEncoded()).Replace('+', '-').Replace('/', '_').TrimEnd('=');

    /// <summary>The certificates a certs-only CMS message carries, in no particular order.</summary>
    public static List<X509Certificate> CertificatesIn(byte[] certsOnly)
    {
        var signed = new Org.BouncyCastle.Cms.CmsSignedData(certsOnly);
        Assert.Empty(signed.GetSignerInfos().GetSigners());
        return [.. signed.GetCertificates().EnumerateMatches(null)];
    }

    /// <summary>The DER of a SubjectPublicKeyInfo that names <paramref name="algorithm"/> and holds a key one byte short.</summary>
    public static SubjectPublicKeyInfo TruncatedKey(string algorithm)
    {
        var key = (CompositeMlDsaPublicKey)CompositeLane.Keys(algorithm).Public;
        return new SubjectPublicKeyInfo(new AlgorithmIdentifier(new DerObjectIdentifier(key.Algorithm.Oid)), key.GetEncoded()[..^1]);
    }
}
