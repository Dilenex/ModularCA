using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Enrollment;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Interfaces;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Api;
using ModularCA.Tests.Core.Services;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.PostQuantum;

/// <summary>
/// What the post-quantum lane shares: the two parameter sets it runs with, their object
/// identifiers, and the checks every area repeats. The lane uses ML-DSA-65 and
/// SLH-DSA-SHA2-128F only, so it stays in the fast tier.
/// </summary>
internal static class Pq
{
    /// <summary>The ML-DSA parameter set of the lane's root and of its first issuing CA.</summary>
    public const string MlDsa65 = "ML-DSA-65";

    /// <summary>The SLH-DSA parameter set of the lane's second issuing CA.</summary>
    public const string SlhDsa128F = "SLH-DSA-SHA2-128F";

    /// <summary>id-ml-dsa-65 (RFC 9881): the key and the signature algorithm share it.</summary>
    public const string MlDsa65Oid = "2.16.840.1.101.3.4.3.18";

    /// <summary>id-slh-dsa-sha2-128f (FIPS 205 through the NIST arc): the key and the signature algorithm share it.</summary>
    public const string SlhDsa128FOid = "2.16.840.1.101.3.4.3.21";

    /// <summary>The classical subject key of the lane: ECDSA on P-256, named as the request row names it.</summary>
    public const string EcdsaP256 = "ECDSA";

    /// <summary>The largest ML-DSA-65 signature, in bytes (FIPS 204).</summary>
    public const int MlDsa65SignatureLength = 3309;

    /// <summary>The SLH-DSA-SHA2-128F signature length, in bytes (FIPS 205).</summary>
    public const int SlhDsa128FSignatureLength = 17088;

    /// <summary>The object identifier a key or signature of <paramref name="algorithm"/> carries.</summary>
    public static string Oid(string algorithm) => algorithm switch
    {
        MlDsa65 => MlDsa65Oid,
        SlhDsa128F => SlhDsa128FOid,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Not a parameter set of the post-quantum lane."),
    };

    /// <summary>The length of a signature made with <paramref name="algorithm"/>.</summary>
    public static int SignatureLength(string algorithm) => algorithm switch
    {
        MlDsa65 => MlDsa65SignatureLength,
        SlhDsa128F => SlhDsa128FSignatureLength,
        _ => throw new ArgumentOutOfRangeException(nameof(algorithm), algorithm, "Not a parameter set of the post-quantum lane."),
    };

    /// <summary>The two issuing CAs of the lane, by the algorithm of their key.</summary>
    public static TheoryData<string> IssuingCas() => new() { MlDsa65, SlhDsa128F };

    /// <summary>Each issuing CA paired with a classical subject key and with an ML-DSA-65 subject key.</summary>
    public static TheoryData<string, string> IssuingCasAndSubjectKeys() => new()
    {
        { MlDsa65, EcdsaP256 }, { MlDsa65, MlDsa65 },
        { SlhDsa128F, EcdsaP256 }, { SlhDsa128F, MlDsa65 },
    };

    /// <summary>A fresh key pair: P-256 for <see cref="EcdsaP256"/>, otherwise the named parameter set.</summary>
    public static AsymmetricCipherKeyPair Keys(string algorithm)
        => algorithm == EcdsaP256 ? KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256") : KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");

    /// <summary>Asserts that <paramref name="key"/> is a public key of <paramref name="algorithm"/>.</summary>
    public static void AssertKeyType(string algorithm, AsymmetricKeyParameter key)
    {
        switch (algorithm)
        {
            case MlDsa65:
                Assert.Equal(MlDsa65, Assert.IsType<MLDsaPublicKeyParameters>(key).Parameters.Name, ignoreCase: true);
                break;
            case SlhDsa128F:
                Assert.Equal(SlhDsa128F, Assert.IsType<SlhDsaPublicKeyParameters>(key).Parameters.Name, ignoreCase: true);
                break;
            case EcdsaP256:
                Assert.IsType<ECPublicKeyParameters>(key);
                break;
            default:
                throw new ArgumentOutOfRangeException(nameof(algorithm));
        }
    }

    /// <summary>
    /// Asserts that <paramref name="identifier"/> names <paramref name="algorithm"/> with its
    /// parameters absent, as RFC 9881 section 2 requires for ML-DSA and the SLH-DSA profile
    /// requires for SLH-DSA: not NULL, absent.
    /// </summary>
    public static void AssertIdentifier(string algorithm, AlgorithmIdentifier identifier)
    {
        Assert.Equal(Oid(algorithm), identifier.Algorithm.Id);
        Assert.Null(identifier.Parameters);
    }

    /// <summary>
    /// Asserts that <paramref name="certificate"/> is signed with <paramref name="issuerAlgorithm"/>:
    /// the outer and the inner signature identifiers are the standard one with absent parameters,
    /// and the signature has the length the parameter set gives.
    /// </summary>
    public static void AssertSignedWith(string issuerAlgorithm, X509Certificate certificate)
    {
        AssertIdentifier(issuerAlgorithm, certificate.CertificateStructure.SignatureAlgorithm);
        AssertIdentifier(issuerAlgorithm, certificate.CertificateStructure.TbsCertificate.Signature);
        Assert.Equal(SignatureLength(issuerAlgorithm), certificate.GetSignature().Length);
    }

    /// <summary>Whether <paramref name="signature"/> over <paramref name="data"/> verifies under <paramref name="publicKey"/>.</summary>
    public static bool Verifies(AsymmetricKeyParameter publicKey, string algorithm, byte[] signature, byte[] data)
    {
        var verifier = SignerUtilities.GetSigner(algorithm);
        verifier.Init(false, publicKey);
        verifier.BlockUpdate(data, 0, data.Length);
        return verifier.VerifySignature(signature);
    }

    /// <summary>A PKCS#10 for <paramref name="dnsName"/> over <paramref name="keys"/>, signed with the key's own algorithm.</summary>
    public static Pkcs10CertificationRequest Csr(AsymmetricCipherKeyPair keys, string dnsName)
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
}

/// <summary>
/// The hierarchy every area of the post-quantum lane runs under, made by the product's own
/// <see cref="CaCreationService"/> over the in-process signer: an ML-DSA-65 root, an ML-DSA-65
/// issuing CA beneath it and an SLH-DSA-SHA2-128F issuing CA beneath it. Every area builds it
/// through <see cref="CreateAsync"/>; each test gets a world of its own (under a second to make),
/// so what one revokes or configures is never seen by another.
/// </summary>
internal sealed class PostQuantumWorld
{
    private readonly Dictionary<string, CertificateAuthorityEntity> _issuing = new(StringComparer.Ordinal);

    private PostQuantumWorld(NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity root)
    {
        W = w;
        Root = root;
    }

    /// <summary>The issuance world underneath: database, signer, creation and issuance services.</summary>
    public NameConstraintIssuanceTests.IssuanceWorld W { get; }

    /// <summary>The ML-DSA-65 root.</summary>
    public CertificateAuthorityEntity Root { get; }

    /// <summary>The root's certificate.</summary>
    public X509Certificate RootCertificate => CertificateOf(Root.CertificateId);

    /// <summary>
    /// Builds the hierarchy: the root, then both issuing CAs under it. The profiles carry the
    /// seeded algorithm lists, as bootstrap writes them.
    /// </summary>
    /// <param name="journal">The signer's journal, for the tests of what issuance records in it; none otherwise.</param>
    public static async Task<PostQuantumWorld> CreateAsync(ModularCA.Keystore.Signing.SignerJournal? journal = null)
    {
        var w = new NameConstraintIssuanceTests.IssuanceWorld(journal);
        foreach (var profile in w.Db.CertProfiles.ToList())
        {
            profile.AllowedKeyAlgorithms = System.Text.Json.JsonSerializer.Serialize(
                profile.IsCaProfile ? KeyAlgorithmPolicy.SeededKeyAlgorithms : KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms);
            profile.AllowedKeySizes = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes);
            profile.AllowedSignatureAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms);
        }
        w.Db.SaveChanges();

        var root = await w.Creation.CreateRootAsync("PQ Lane Root", "Example Lab", null, null, null, "US", Pq.MlDsa65, 0, 10, null, w.SpaceId);
        var world = new PostQuantumWorld(w, root);
        foreach (var algorithm in new[] { Pq.MlDsa65, Pq.SlhDsa128F })
        {
            world._issuing[algorithm] = await w.Creation.CreateIntermediateAsync(
                root, w.Db.Certificates.Single(c => c.CertificateId == root.CertificateId),
                $"PQ Lane Issuing {algorithm}", "Example Lab", null, null, null, "US", algorithm, 0, 5, null, w.SpaceId);
        }
        return world;
    }

    /// <summary>The issuing CA whose key is <paramref name="algorithm"/>.</summary>
    public CertificateAuthorityEntity Issuing(string algorithm) => _issuing[algorithm];

    /// <summary>The certificate of the issuing CA whose key is <paramref name="algorithm"/>.</summary>
    public X509Certificate IssuingCertificate(string algorithm) => CertificateOf(Issuing(algorithm).CertificateId);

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
    /// Asserts that <paramref name="leaf"/> chains to the root: signed by the issuing CA whose key
    /// is <paramref name="issuingAlgorithm"/> with the standard identifier, and that CA signed by
    /// the root.
    /// </summary>
    public void AssertChains(X509Certificate leaf, string issuingAlgorithm)
    {
        var issuing = IssuingCertificate(issuingAlgorithm);
        var root = RootCertificate;
        Pq.AssertSignedWith(issuingAlgorithm, leaf);
        leaf.Verify(issuing.GetPublicKey());
        Assert.Equal(issuing.SubjectDN, leaf.IssuerDN);
        Pq.AssertSignedWith(Pq.MlDsa65, issuing);
        issuing.Verify(root.GetPublicKey());
        root.Verify(root.GetPublicKey());
    }

    /// <summary>Issues a leaf for <paramref name="subject"/> under the issuing CA and marks it revoked in the database when asked.</summary>
    public async Task<X509Certificate> IssueLeafAsync(string issuingAlgorithm, string subject, bool revoked = false)
    {
        var leaf = CertificateUtil.ParseFromPem((await W.IssueLeafAsync(Issuing(issuingAlgorithm), subject, [])).Pem);
        if (revoked)
        {
            W.Db.ChangeTracker.Clear();
            var serial = CertificateUtil.FormatSerialNumber(leaf.SerialNumber);
            var row = W.Db.Certificates.Single(c => c.SerialNumber == serial);
            row.Revoked = true;
            row.RevocationReason = "KeyCompromise";
            row.RevocationDate = DateTime.UtcNow;
            W.Db.SaveChanges();
        }
        return leaf;
    }

    /// <summary>
    /// The real enrollment pipeline over the world's issuance, with <paramref name="protocols"/>
    /// enabled on <paramref name="ca"/> under its own signing profile and the leaf profile.
    /// </summary>
    public (EnrollmentPipeline Pipeline, CaResolverService Resolver) EnableProtocols(CertificateAuthorityEntity ca, params string[] protocols)
        => EnableProtocolsIn(W, ca, protocols);

    /// <summary>
    /// The real enrollment pipeline over <paramref name="w"/>'s issuance, with <paramref name="protocols"/>
    /// enabled on <paramref name="ca"/> under its own signing profile and the leaf profile.
    /// </summary>
    public static (EnrollmentPipeline Pipeline, CaResolverService Resolver) EnableProtocolsIn(
        NameConstraintIssuanceTests.IssuanceWorld w, CertificateAuthorityEntity ca, params string[] protocols)
    {
        var signing = w.Db.SigningProfiles.Single(p => p.IssuerId == ca.CertificateId);
        foreach (var protocol in protocols)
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
            config.EstHttpAuthEnabled = true;
            config.ScepChallengeRequired = false;
        }
        w.Db.SaveChanges();

        var resolver = new CaResolverService(w.Db);
        var profiles = new ProfileResolutionService(w.Db, NullLogger<ProfileResolutionService>.Instance);
        var pipeline = new EnrollmentPipeline(w.Db, resolver,
            new EnrollmentAuthorizationService(w.Db, new EnrollmentTokenService(w.Db, w.Signer), resolver, new AlwaysMember(),
                NullLogger<EnrollmentAuthorizationService>.Instance),
            new RequestProfileValidationService(w.Db, profiles), profiles,
            w.Issuance, new NoopNotificationService(), NullLogger<EnrollmentPipeline>.Instance);
        return (pipeline, resolver);
    }

    /// <summary>A protocol audit that accepts every row and keeps none.</summary>
    public static IProtocolAuditService NoAudit() => InstanceCeremonyEndpointTests.Fake<IProtocolAuditService>.Create();

    /// <summary>Answers the CA-membership question yes for every caller.</summary>
    private sealed class AlwaysMember : IEnrollmentPrincipalAuthorizer
    {
        public Task<bool> MayEnrollAsync(string username, Guid caId) => Task.FromResult(true);
    }
}

/// <summary>Keeps what a service logs as an error, so a refusal's cause is in the failure message of the test.</summary>
internal sealed class ErrorLog<T> : Microsoft.Extensions.Logging.ILogger<T>
{
    /// <summary>The error lines logged so far, each with its exception.</summary>
    public List<string> Lines { get; } = [];

    /// <summary>Every line, joined for an assertion message.</summary>
    public override string ToString() => string.Join(" | ", Lines);

    /// <inheritdoc />
    public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

    /// <inheritdoc />
    public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;

    /// <inheritdoc />
    public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state,
        Exception? exception, Func<TState, Exception?, string> formatter)
    {
        if (logLevel >= Microsoft.Extensions.Logging.LogLevel.Error)
            Lines.Add($"{formatter(state, exception)}: {exception?.GetType().Name}: {exception?.Message}");
    }
}
