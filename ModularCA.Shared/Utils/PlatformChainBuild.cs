using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Shared.Signing.Composite;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace ModularCA.Shared.Utils;

/// <summary>Which engine decides a certificate chain.</summary>
internal enum ChainEngine
{
    /// <summary>The operating system's, through <see cref="X509Chain"/>.</summary>
    Platform,

    /// <summary><see cref="ModularCA.Shared.Signing.ManagedChainValidator"/>.</summary>
    Managed,
}

/// <summary>
/// <see cref="X509Chain.Build(X509Certificate2)"/> for a validator that must answer yes or no.
/// The operating system's chain engine does not always return an answer: on Windows a chain in
/// which a certificate is signed with Ed25519 or Ed448 makes it throw a
/// <see cref="CryptographicException"/> ("An unknown chain building error occurred") where an
/// unverifiable signature would be reported as a status. A validator that let that through
/// answered a client certificate with a server error, and a TLS handshake callback with an
/// exception inside the handshake. Here it is a refusal, with a reason that names the cause.
/// </summary>
/// <remarks>
/// This changes no decision the engine makes: a chain the engine builds is judged exactly as
/// before, and a chain it cannot build was never accepted. It does not make certificates of an
/// Ed25519 or Ed448 CA validate where the engine cannot verify them.
/// </remarks>
public static class PlatformChainBuild
{
    /// <summary>id-Ed25519 (RFC 8410), as a signature algorithm.</summary>
    public const string Ed25519Oid = "1.3.101.112";

    /// <summary>id-Ed448 (RFC 8410), as a signature algorithm.</summary>
    public const string Ed448Oid = "1.3.101.113";

    /// <summary>
    /// Builds <paramref name="chain"/> for <paramref name="certificate"/>. Returns what the
    /// engine returns; when the engine throws instead of answering, returns false and gives the
    /// reason in <paramref name="engineFailure"/>, which is null whenever the engine answered.
    /// </summary>
    /// <param name="chain">The chain, with its policy set.</param>
    /// <param name="certificate">The certificate to build the chain for.</param>
    /// <param name="engineFailure">Why the engine could not answer, as a sentence for a log or an audit record.</param>
    public static bool TryBuild(X509Chain chain, X509Certificate2 certificate, out string? engineFailure)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(certificate);
        engineFailure = null;
        try
        {
            return Build(chain, certificate);
        }
        catch (CryptographicException ex)
        {
            engineFailure = Describe(ex, chain, certificate);
            return false;
        }
    }

    /// <summary>
    /// <see cref="X509Chain.Build(X509Certificate2)"/> as it is, exceptions included, for a caller
    /// that words the engine's failure itself. A chain for which <see cref="IsPostQuantumChain"/>
    /// is true is not brought here.
    /// </summary>
    /// <param name="chain">The chain, with its policy set.</param>
    /// <param name="certificate">The certificate to build the chain for.</param>
    public static bool Build(X509Chain chain, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(certificate);
        Observe(ChainEngine.Platform);
        return chain.Build(certificate);
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> is signed with, or certifies a key of, a
    /// post-quantum algorithm: pure ML-DSA or SLH-DSA (<see cref="KeyAlgorithmPolicy.PostQuantumOids"/>)
    /// or Composite ML-DSA (<see cref="CompositeMlDsaAlgorithm.FindByOid"/>), by the object
    /// identifier of its signature algorithm or of its SubjectPublicKeyInfo.
    /// </summary>
    public static bool IsPostQuantum(X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return IsPostQuantumOid(certificate.SignatureAlgorithm.Value) || IsPostQuantumOid(certificate.PublicKey.Oid.Value);
    }

    /// <summary>
    /// The routing decision of every place that validates a certificate chain: true when the
    /// leaf, a trust anchor or a supplied intermediate is post-quantum
    /// (<see cref="IsPostQuantum"/>). Such a chain is decided by
    /// <see cref="ModularCA.Shared.Signing.ManagedChainValidator"/> on every platform and the
    /// operating system's engine is not asked, since whether it knows the algorithm differs by
    /// host and, where it does not, it throws. Every other chain is the engine's, as before.
    /// </summary>
    /// <param name="leaf">The certificate to validate.</param>
    /// <param name="anchors">The trust anchors it is validated against.</param>
    /// <param name="intermediates">The other certificates supplied for the build; null for none.</param>
    public static bool IsPostQuantumChain(
        X509Certificate2 leaf, IEnumerable<X509Certificate2>? anchors, IEnumerable<X509Certificate2>? intermediates = null)
    {
        ArgumentNullException.ThrowIfNull(leaf);
        if (IsPostQuantum(leaf))
            return true;
        foreach (var certificate in (anchors ?? []).Concat(intermediates ?? []))
        {
            if (certificate != null && IsPostQuantum(certificate))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Whether <paramref name="certificate"/> is signed with a post-quantum algorithm or carries
    /// a post-quantum key, as <see cref="IsPostQuantum(X509Certificate2)"/> reads it.
    /// </summary>
    public static bool IsPostQuantum(Org.BouncyCastle.X509.X509Certificate certificate)
    {
        ArgumentNullException.ThrowIfNull(certificate);
        return IsPostQuantumOid(certificate.SigAlgOid)
            || IsPostQuantumOid(certificate.CertificateStructure.SubjectPublicKeyInfo.Algorithm.Algorithm.Id);
    }

    private static bool IsPostQuantumOid(string? oid)
        => oid != null && (KeyAlgorithmPolicy.PostQuantumOids.Contains(oid) || CompositeMlDsaAlgorithm.FindByOid(oid) != null);

    private static readonly AsyncLocal<Action<ChainEngine>?> EngineObserver = new();

    /// <summary>
    /// For tests: calls <paramref name="observer"/> with each engine a chain validation uses in
    /// this asynchronous flow, until the returned scope is disposed.
    /// </summary>
    internal static IDisposable ObserveEngines(Action<ChainEngine> observer)
    {
        var previous = EngineObserver.Value;
        EngineObserver.Value = observer;
        return new ObserverScope(previous);
    }

    /// <summary>Tells the observer of this flow, when there is one, that <paramref name="engine"/> is deciding a chain.</summary>
    internal static void Observe(ChainEngine engine) => EngineObserver.Value?.Invoke(engine);

    private sealed class ObserverScope(Action<ChainEngine>? previous) : IDisposable
    {
        public void Dispose() => EngineObserver.Value = previous;
    }

    /// <summary>
    /// The EdDSA signature algorithm a certificate the chain would be built from is signed with
    /// (<c>Ed25519</c> or <c>Ed448</c>): the certificate itself, or one in the policy's extra or
    /// custom trust store. Null when none is.
    /// </summary>
    public static string? EdDsaSignatureIn(X509Chain chain, X509Certificate2 certificate)
    {
        ArgumentNullException.ThrowIfNull(chain);
        ArgumentNullException.ThrowIfNull(certificate);
        foreach (var candidate in new[] { certificate }.Concat(chain.ChainPolicy.ExtraStore).Concat(chain.ChainPolicy.CustomTrustStore))
        {
            switch (candidate.SignatureAlgorithm.Value)
            {
                case Ed25519Oid: return "Ed25519";
                case Ed448Oid: return "Ed448";
            }
        }
        return null;
    }

    private static readonly ConcurrentDictionary<string, bool> Verified = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Whether this host's chain engine accepts a chain signed with <paramref name="algorithm"/>
    /// (<c>Ed25519</c> or <c>Ed448</c>), found by building one: a throwaway root with that key,
    /// trusted for the one build, and a certificate it signed. Asked once per algorithm for the
    /// life of the process. True for any other name, and true when the probe itself could not be
    /// made, so that nothing is said on a guess.
    /// </summary>
    /// <param name="algorithm">The key algorithm of a CA, as <c>CertificateUtil</c> names it.</param>
    public static bool Verifies(string? algorithm)
    {
        if (!IsEdDsa(algorithm)) return true;
        return Verified.GetOrAdd(algorithm!.Trim(), Probe);
    }

    /// <summary>Whether <paramref name="algorithm"/> names Ed25519 or Ed448.</summary>
    public static bool IsEdDsa(string? algorithm)
        => algorithm?.Trim() is { } name
            && (name.Equals("Ed25519", StringComparison.OrdinalIgnoreCase) || name.Equals("Ed448", StringComparison.OrdinalIgnoreCase));

    private static bool Probe(string algorithm)
    {
        byte[] rootDer, leafDer;
        try
        {
            var random = new SecureRandom();
            var ed448 = algorithm.Equals("Ed448", StringComparison.OrdinalIgnoreCase);
            IAsymmetricCipherKeyPairGenerator rootGenerator = ed448 ? new Ed448KeyPairGenerator() : new Ed25519KeyPairGenerator();
            rootGenerator.Init(ed448 ? new Ed448KeyGenerationParameters(random) : new Ed25519KeyGenerationParameters(random));
            var rootKeys = rootGenerator.GenerateKeyPair();
            var leafGenerator = new ECKeyPairGenerator();
            leafGenerator.Init(new ECKeyGenerationParameters(SecObjectIdentifiers.SecP256r1, random));
            var leafKeys = leafGenerator.GenerateKeyPair();

            var signer = new Asn1SignatureFactory(ed448 ? "Ed448" : "Ed25519", rootKeys.Private, random);
            var rootName = new X509Name("CN=ModularCA chain probe root");
            var now = DateTime.UtcNow;

            var rootBuilder = new X509V3CertificateGenerator();
            rootBuilder.SetSerialNumber(BigInteger.One);
            rootBuilder.SetIssuerDN(rootName);
            rootBuilder.SetSubjectDN(rootName);
            rootBuilder.SetNotBefore(now.AddDays(-1));
            rootBuilder.SetNotAfter(now.AddDays(2));
            rootBuilder.SetPublicKey(rootKeys.Public);
            rootBuilder.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(true));
            rootBuilder.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.KeyCertSign | KeyUsage.CrlSign));
            rootDer = rootBuilder.Generate(signer).GetEncoded();

            var leafBuilder = new X509V3CertificateGenerator();
            leafBuilder.SetSerialNumber(BigInteger.Two);
            leafBuilder.SetIssuerDN(rootName);
            leafBuilder.SetSubjectDN(new X509Name("CN=ModularCA chain probe"));
            leafBuilder.SetNotBefore(now.AddDays(-1));
            leafBuilder.SetNotAfter(now.AddDays(1));
            leafBuilder.SetPublicKey(leafKeys.Public);
            leafBuilder.AddExtension(X509Extensions.BasicConstraints, true, new BasicConstraints(false));
            leafDer = leafBuilder.Generate(signer).GetEncoded();
        }
        catch (Exception)
        {
            // The probe could not be made; that says nothing about the chain engine.
            return true;
        }

        try
        {
            using var rootCertificate = X509CertificateLoader.LoadCertificate(rootDer);
            using var leafCertificate = X509CertificateLoader.LoadCertificate(leafDer);
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            chain.ChainPolicy.CustomTrustStore.Add(rootCertificate);
            return TryBuild(chain, leafCertificate, out _);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static string Describe(CryptographicException ex, X509Chain chain, X509Certificate2 certificate)
    {
        var text = $"The certificate chain could not be built on this server: {ex.Message.Trim().TrimEnd('.')}.";
        return EdDsaSignatureIn(chain, certificate) is { } algorithm
            ? $"{text} A certificate in the chain is signed with {algorithm}, which this operating system's certificate chain "
              + "validation cannot verify, so a certificate issued by an Ed25519 or Ed448 CA is refused here."
            : text;
    }
}
