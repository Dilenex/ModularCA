using Microsoft.AspNetCore.DataProtection;
using ModularCA.Core.Services;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// What the Composite ML-DSA rows of the post-quantum lane share: the algorithms they run with,
/// by product name, and the checks every area repeats. A composite key and a composite
/// signature carry the same object identifier with the parameters absent (RFC 10073 section 5).
/// </summary>
internal static class CompositeLane
{
    /// <summary>ML-DSA-65 with ECDSA on P-384: the lane's first composite algorithm.</summary>
    public const string MlDsa65EcdsaP384 = "MLDSA65-ECDSA-P384-SHA512";

    /// <summary>ML-DSA-65 with Ed25519.</summary>
    public const string MlDsa65Ed25519 = "MLDSA65-Ed25519-SHA512";

    /// <summary>ML-DSA-87 with ECDSA on P-384.</summary>
    public const string MlDsa87EcdsaP384 = "MLDSA87-ECDSA-P384-SHA512";

    /// <summary>ML-DSA-44 with ECDSA on P-256.</summary>
    public const string MlDsa44EcdsaP256 = "MLDSA44-ECDSA-P256-SHA256";

    /// <summary>ML-DSA-65 with RSASSA-PSS and a 3072-bit key: the one RSA row, which takes seconds to generate.</summary>
    public const string MlDsa65Rsa3072Pss = "MLDSA65-RSA3072-PSS-SHA512";

    /// <summary>ML-DSA-65 with ECDSA on P-256.</summary>
    public const string MlDsa65EcdsaP256 = "MLDSA65-ECDSA-P256-SHA512";

    /// <summary>ML-DSA-44 with RSASSA-PSS and a 2048-bit key: a subject key only, since a CA is refused an RSA half under 3072 bits.</summary>
    public const string MlDsa44Rsa2048Pss = "MLDSA44-RSA2048-PSS-SHA256";

    /// <summary>The classical subject key of the lane: ECDSA on P-256.</summary>
    public const string EcdsaP256 = "ECDSA";

    /// <summary>
    /// The composite algorithms the lane gives a subject: each kind of classical half (ECDSA on
    /// two curves, Ed25519, RSA of two sizes) and each ML-DSA level.
    /// </summary>
    public static TheoryData<string> SubjectAlgorithms() =>
        [MlDsa65EcdsaP256, MlDsa65EcdsaP384, MlDsa87EcdsaP384, MlDsa65Ed25519, MlDsa65Rsa3072Pss, MlDsa44Rsa2048Pss];

    /// <summary>The composite algorithms the lane's CAs hold, by name: none has an RSA half, so each generates in milliseconds.</summary>
    public static readonly IReadOnlyList<string> CaAlgorithmNames = [MlDsa65EcdsaP384, MlDsa65Ed25519, MlDsa87EcdsaP384];

    /// <summary>The composite algorithms the lane's CAs hold.</summary>
    public static TheoryData<string> CaAlgorithms() => [.. CaAlgorithmNames];

    /// <summary>
    /// Root and issuing CA algorithms of the hierarchies the lane creates: each of
    /// <see cref="CaAlgorithmNames"/> at both levels, and one root with an RSA half.
    /// </summary>
    public static TheoryData<string, string> Hierarchies() => new()
    {
        { MlDsa65EcdsaP384, MlDsa65EcdsaP384 },
        { MlDsa65Ed25519, MlDsa65Ed25519 },
        { MlDsa87EcdsaP384, MlDsa87EcdsaP384 },
        { MlDsa65Rsa3072Pss, MlDsa65EcdsaP384 },
    };

    /// <summary>The library's row for a product name.</summary>
    public static CompositeMlDsaAlgorithm Algorithm(string name)
        => CompositeMlDsaAlgorithm.FindByName(name) ?? throw new ArgumentOutOfRangeException(nameof(name), name, "Not a Composite ML-DSA algorithm.");

    /// <summary>A fresh key pair: P-256 for <see cref="EcdsaP256"/>, otherwise the named algorithm, composite or ML-DSA.</summary>
    public static AsymmetricCipherKeyPair Keys(string algorithm)
        => algorithm == EcdsaP256 ? KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256") : KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");

    /// <summary>
    /// Asserts that <paramref name="identifier"/> is the composite algorithm's object identifier
    /// and nothing else: the parameters are absent, not NULL.
    /// </summary>
    public static void AssertIdentifier(string algorithm, AlgorithmIdentifier identifier)
    {
        Assert.Equal(Algorithm(algorithm).Oid, identifier.Algorithm.Id);
        Assert.Null(identifier.Parameters);
        Assert.Single(Asn1Sequence.GetInstance(Asn1Object.FromByteArray(identifier.GetEncoded(Asn1Encodable.Der))));
    }

    /// <summary>Asserts that <paramref name="certificate"/> certifies a composite key of <paramref name="algorithm"/>.</summary>
    public static void AssertSubjectKey(string algorithm, X509Certificate certificate)
    {
        AssertIdentifier(algorithm, certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm);
        Assert.Same(Algorithm(algorithm), Assert.IsType<CompositeMlDsaPublicKey>(KeyCodec.PublicKeyOf(certificate)).Algorithm);
    }

    /// <summary>
    /// Asserts that <paramref name="certificate"/> says it is signed with the composite
    /// <paramref name="issuerAlgorithm"/>, in <c>signatureAlgorithm</c> and in
    /// <c>tbsCertificate.signature</c>, and that the signature is longer than the ML-DSA half alone.
    /// </summary>
    public static void AssertSignedWith(string issuerAlgorithm, X509Certificate certificate)
    {
        AssertIdentifier(issuerAlgorithm, certificate.CertificateStructure.SignatureAlgorithm);
        AssertIdentifier(issuerAlgorithm, certificate.CertificateStructure.TbsCertificate.Signature);
        Assert.True(certificate.GetSignature().Length > Algorithm(issuerAlgorithm).MlDsaSignatureLength);
    }

    /// <summary>Whether <paramref name="certificate"/> verifies under <paramref name="issuerKey"/> through the product's helper.</summary>
    public static bool Verifies(X509Certificate certificate, AsymmetricKeyParameter issuerKey)
    {
        try
        {
            SignatureVerification.VerifyCertificate(certificate, issuerKey);
            return true;
        }
        catch (GeneralSecurityException)
        {
            return false;
        }
    }

    /// <summary>
    /// A signature factory over a private key the test holds: the composite signer for a
    /// composite key, BouncyCastle's own for every other key.
    /// </summary>
    public static ISignatureFactory SignatureFactory(AsymmetricKeyParameter privateKey)
        => privateKey is CompositeMlDsaPrivateKey composite
            ? new LocalCompositeSignatureFactory(composite)
            : new Asn1SignatureFactory(KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(privateKey), privateKey, new SecureRandom());

    /// <summary>A PKCS#10 for <paramref name="dnsName"/> over <paramref name="keys"/>, signed with the key's own algorithm.</summary>
    public static Pkcs10CertificationRequest Csr(AsymmetricCipherKeyPair keys, string dnsName)
    {
        var extensions = new X509ExtensionsGenerator();
        extensions.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, dnsName)));
        var attributes = new DerSet(new AttributePkcs(PkcsObjectIdentifiers.Pkcs9AtExtensionRequest, new DerSet(extensions.Generate())));
        return new Pkcs10CertificationRequest(SignatureFactory(keys.Private), new X509Name($"CN={dnsName}"), KeyCodec.SubjectPublicKeyInfoOf(keys.Public), attributes);
    }

    /// <summary>A request as PEM.</summary>
    public static string Pem(Pkcs10CertificationRequest request)
    {
        using var writer = new StringWriter();
        new PemWriter(writer).WriteObject(request);
        return writer.ToString();
    }

    /// <summary>A copy of <paramref name="der"/> with one bit changed at <paramref name="index"/>.</summary>
    public static byte[] WithBitFlipped(byte[] der, int index)
    {
        var copy = (byte[])der.Clone();
        copy[index] ^= 0x01;
        return copy;
    }

    /// <summary>Signs what a generator streams in with a composite private key, whole, with the empty context.</summary>
    private sealed class LocalCompositeSignatureFactory(CompositeMlDsaPrivateKey privateKey) : ISignatureFactory
    {
        public object AlgorithmDetails { get; } = new AlgorithmIdentifier(new DerObjectIdentifier(privateKey.Algorithm.Oid));

        public IStreamCalculator<IBlockResult> CreateCalculator() => new Calculator(privateKey);

        private sealed class Calculator(CompositeMlDsaPrivateKey privateKey) : IStreamCalculator<IBlockResult>
        {
            private readonly MemoryStream _buffer = new();

            public Stream Stream => _buffer;

            public IBlockResult GetResult() => new SimpleBlockResult(CompositeMlDsaSigner.Sign(privateKey, _buffer.ToArray(), null));
        }
    }
}

/// <summary>
/// A composite hierarchy made by the product's own <see cref="CaCreationService"/> over the
/// in-process signer: a root and one issuing CA beneath it, each with a Composite ML-DSA key.
/// The seeded lists name six composites for the keys a CA holds and none for an end-entity
/// key, so the world adds the ones it uses to the certificate profiles and to each CA's signing
/// profile, as an administrator would. <c>CompositeSeededProfileTests</c> runs with the seeded
/// lists alone.
/// </summary>
internal sealed class CompositeWorld
{
    private CompositeWorld(NameConstraintIssuanceTests.IssuanceWorld w, string rootAlgorithm, string issuingAlgorithm,
        CertificateAuthorityEntity root, CertificateAuthorityEntity issuing)
    {
        W = w;
        RootAlgorithm = rootAlgorithm;
        IssuingAlgorithm = issuingAlgorithm;
        Root = root;
        Issuing = issuing;
    }

    /// <summary>The issuance world underneath: database, signer, creation and issuance services.</summary>
    public NameConstraintIssuanceTests.IssuanceWorld W { get; }

    /// <summary>The composite algorithm of the root's key.</summary>
    public string RootAlgorithm { get; }

    /// <summary>The composite algorithm of the issuing CA's key.</summary>
    public string IssuingAlgorithm { get; }

    /// <summary>The root.</summary>
    public CertificateAuthorityEntity Root { get; }

    /// <summary>The issuing CA under the root.</summary>
    public CertificateAuthorityEntity Issuing { get; }

    /// <summary>The root's certificate.</summary>
    public X509Certificate RootCertificate => CertificateOf(Root.CertificateId);

    /// <summary>The issuing CA's certificate.</summary>
    public X509Certificate IssuingCertificate => CertificateOf(Issuing.CertificateId);

    /// <summary>
    /// An issuance world whose certificate profiles carry the seeded lists and, when given,
    /// <paramref name="alsoAllowed"/>, over a signer that keeps <paramref name="journal"/> when one is given.
    /// </summary>
    public static NameConstraintIssuanceTests.IssuanceWorld IssuanceWorld(ModularCA.Keystore.Signing.SignerJournal? journal, params string[] alsoAllowed)
        => IssuanceWorld(journal, null, alsoAllowed);

    /// <summary>
    /// <see cref="IssuanceWorld(ModularCA.Keystore.Signing.SignerJournal?, string[])"/> over the signer
    /// <paramref name="signerOver"/> makes for the world, the in-process one when null.
    /// </summary>
    public static NameConstraintIssuanceTests.IssuanceWorld IssuanceWorld(ModularCA.Keystore.Signing.SignerJournal? journal,
        Func<ModularCA.Tests.Signer.SignerTestWorld, ModularCA.Keystore.Signing.SignerJournal?, ISigningService>? signerOver, string[] alsoAllowed)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld(journal, signerOver);
        foreach (var profile in w.Db.CertProfiles.ToList())
        {
            IEnumerable<string> keyAlgorithms = profile.IsCaProfile ? KeyAlgorithmPolicy.SeededKeyAlgorithms : KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms;
            profile.AllowedKeyAlgorithms = System.Text.Json.JsonSerializer.Serialize(keyAlgorithms.Union(alsoAllowed));
            profile.AllowedKeySizes = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes);
            profile.AllowedSignatureAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms.Union(alsoAllowed));
        }
        w.Db.SaveChanges();
        return w;
    }

    /// <summary>Adds <paramref name="algorithms"/> to the subject keys <paramref name="ca"/> may sign.</summary>
    public static void AllowSubjectKeys(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, params string[] algorithms)
    {
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        signing.AllowedAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms.Union(algorithms));
        w.Db.SaveChanges();
    }

    /// <summary>
    /// Builds the hierarchy: a root with a key of <paramref name="rootAlgorithm"/> and an issuing
    /// CA under it with a key of <paramref name="issuingAlgorithm"/> (the root's when null).
    /// </summary>
    /// <param name="rootAlgorithm">The composite algorithm of the root's key.</param>
    /// <param name="issuingAlgorithm">The composite algorithm of the issuing CA's key; the root's when null.</param>
    /// <param name="journal">The signer's journal, for the test of what issuance records in it; none otherwise.</param>
    /// <param name="signerOver">The signer the world signs through, made over its signer world; the in-process one when null.</param>
    public static async Task<CompositeWorld> CreateAsync(string rootAlgorithm = CompositeLane.MlDsa65EcdsaP384, string? issuingAlgorithm = null,
        ModularCA.Keystore.Signing.SignerJournal? journal = null,
        Func<ModularCA.Tests.Signer.SignerTestWorld, ModularCA.Keystore.Signing.SignerJournal?, ISigningService>? signerOver = null)
    {
        issuingAlgorithm ??= rootAlgorithm;
        string[] composites = [rootAlgorithm, issuingAlgorithm, CompositeLane.MlDsa65EcdsaP384];
        composites = composites.Distinct().ToArray();
        var w = IssuanceWorld(journal, signerOver, composites);

        var root = await w.Creation.CreateRootAsync("Composite Lane Root", "Example Lab", null, null, null, "US", rootAlgorithm, 0, 10, null, w.SpaceId);
        AllowSubjectKeys(w, root, composites);
        var issuing = await w.Creation.CreateIntermediateAsync(
            root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
            "Composite Lane Issuing", "Example Lab", null, null, null, "US", issuingAlgorithm, 0, 5, null, w.SpaceId);
        AllowSubjectKeys(w, issuing, composites);
        return new CompositeWorld(w, rootAlgorithm, issuingAlgorithm, root, issuing);
    }

    /// <summary>A stored certificate, parsed.</summary>
    public X509Certificate CertificateOf(Guid? certificateId)
        => CertificateUtil.ParseFromPem(W.Db.Certificates.Single(c => c.CertificateId == certificateId).Pem);

    /// <summary>The CA row as the database now has it, read without the tracked copy.</summary>
    public CertificateAuthorityEntity Reload(CertificateAuthorityEntity ca)
    {
        using var db = W.World.OpenDb();
        return db.CertificateAuthorities.Single(c => c.Id == ca.Id);
    }

    /// <summary>The signing profile <see cref="CaCreationService"/> seeded for <paramref name="ca"/>.</summary>
    public SigningProfileEntity SigningProfileOf(CertificateAuthorityEntity ca) => W.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);

    /// <summary>
    /// Asserts that <paramref name="certificate"/> chains to the root through the product's
    /// verification helper: signed by the issuing CA with its composite algorithm, that CA signed
    /// by the root with the root's, and the root by itself.
    /// </summary>
    public void AssertChains(X509Certificate certificate)
    {
        var issuing = IssuingCertificate;
        var root = RootCertificate;
        CompositeLane.AssertSignedWith(IssuingAlgorithm, certificate);
        Assert.Equal(issuing.SubjectDN, certificate.IssuerDN);
        SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(issuing));
        CompositeLane.AssertSignedWith(RootAlgorithm, issuing);
        SignatureVerification.VerifyCertificate(issuing, KeyCodec.PublicKeyOf(root));
        CompositeLane.AssertSignedWith(RootAlgorithm, root);
        SignatureVerification.VerifyCertificate(root, KeyCodec.PublicKeyOf(root));
    }

    /// <summary>The request service over the world's database, and a requester for it.</summary>
    public (CsrService Requests, UserEntity Requester) Requests()
    {
        var user = new UserEntity { Id = Guid.NewGuid(), Username = $"requester-{Guid.NewGuid():N}", Email = "requester@example.test" };
        W.Db.Users.Add(user);
        W.Db.SaveChanges();
        return (new CsrService(W.Db, new HeldKeyService(W.Db, new EphemeralDataProtectionProvider(), new RecordingAuditService())), user);
    }

    /// <summary>
    /// Uploads <paramref name="pem"/> through <see cref="CsrService"/> under the issuing CA's
    /// signing profile and the leaf profile, approves it and issues it. Returns the certificate
    /// and the request row.
    /// </summary>
    public async Task<(X509Certificate Certificate, CertRequestEntity Request)> IssueFromCsrAsync(string pem)
    {
        var (requests, user) = Requests();
        await requests.UploadCsrAsync(pem, W.LeafProfileId, SigningProfileOf(Issuing).Id, user.Id);
        var request = W.Db.CertificateRequests.Single(r => r.CSR == pem);
        request.Status = "Approved";
        W.Db.SaveChanges();
        var issued = await W.Issuance.IssueCertificateAsync(request.Id, null, DateTime.UtcNow.AddDays(30));
        return (CertificateUtil.ParseFromPem(issued.Pem), request);
    }
}
