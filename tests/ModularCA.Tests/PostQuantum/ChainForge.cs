using System.Collections.Concurrent;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Composite;
using ModularCA.Shared.Utils;
using ModularCA.Tests.PostQuantum.Composite;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace ModularCA.Tests.PostQuantum;

/// <summary>What a certificate minted in memory for the chain tests carries.</summary>
internal sealed class CertSpec
{
    public required string Subject { get; set; }
    public DateTime NotBefore { get; set; } = DateTime.UtcNow.AddDays(-2);
    public DateTime NotAfter { get; set; } = DateTime.UtcNow.AddDays(30);

    /// <summary>basicConstraints cA; null leaves the extension out.</summary>
    public bool? IsCa { get; set; } = false;
    public int? PathLength { get; set; }

    /// <summary>keyUsage bits (<see cref="KeyUsage"/>); null leaves the extension out.</summary>
    public int? KeyUsage { get; set; }
    public List<GeneralName> Sans { get; } = [];
    public List<GeneralSubtree> Permitted { get; } = [];
    public List<GeneralSubtree> Excluded { get; } = [];

    /// <summary>extendedKeyUsage object identifiers; null leaves the extension out.</summary>
    public string[]? Eku { get; set; }
    public List<(string Oid, bool Critical, Asn1Encodable Value)> Extensions { get; } = [];

    /// <summary>Whether the certificate carries subjectKeyIdentifier and authorityKeyIdentifier, as the product's do.</summary>
    public bool KeyIdentifiers { get; set; } = true;

    /// <summary>The key the authorityKeyIdentifier names, when it is not to be the signer's.</summary>
    public AsymmetricKeyParameter? NamedIssuerKey { get; set; }
}

/// <summary>Mints certificates in memory, signed with any key the product signs with, composite included.</summary>
internal static class ChainForge
{
    public const string ClientAuth = "1.3.6.1.5.5.7.3.2";
    public const string ServerAuth = "1.3.6.1.5.5.7.3.1";

    /// <summary>An extension no validator knows, under the example arc.</summary>
    public const string UnknownExtensionOid = "2.999.37.1";

    private static readonly ConcurrentDictionary<string, Lazy<AsymmetricCipherKeyPair>> Cached = new();

    /// <summary>
    /// A key pair of <paramref name="algorithm"/>, made once per <paramref name="role"/> for the
    /// test run: <c>P-256</c>, <c>P-384</c>, <c>RSA</c> (2048 bits), a pure post-quantum parameter
    /// set or a Composite ML-DSA product name. Composite keys with an RSA half share one RSA key.
    /// </summary>
    public static AsymmetricCipherKeyPair Keys(string algorithm, string role)
        => Cached.GetOrAdd($"{algorithm}|{role}", _ => new Lazy<AsymmetricCipherKeyPair>(() => Generate(algorithm))).Value;

    private static AsymmetricCipherKeyPair Generate(string algorithm)
    {
        switch (algorithm)
        {
            case "P-256": return KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-256");
            case "P-384": return KeyAlgorithmPolicy.GenerateKeyPair("ECDSA", "P-384");
            case "RSA": return KeyAlgorithmPolicy.GenerateKeyPair("RSA", "2048");
        }
        if (CompositeMlDsaAlgorithm.FindByName(algorithm) is { RsaModulusBits: > 0 } composite)
        {
            var seed = new byte[32];
            new SecureRandom().NextBytes(seed);
            byte[] encoded = [.. seed, .. CompositeTestKeys.EncodeRsaPrivateKey(CompositeTestKeys.Rsa(composite.RsaModulusBits).Private)];
            if (!CompositeMlDsaPrivateKey.TryDecode(composite, encoded, out var privateKey))
                throw new InvalidOperationException($"The assembled {algorithm} key did not decode.");
            return new AsymmetricCipherKeyPair(privateKey.PublicKey, privateKey);
        }
        return KeyAlgorithmPolicy.GenerateKeyPair(algorithm, "");
    }

    /// <summary>A certificate for <paramref name="subjectKey"/> as <paramref name="spec"/> says, signed by <paramref name="issuerKeys"/> under <paramref name="issuerName"/>.</summary>
    public static X509Certificate Issue(CertSpec spec, AsymmetricKeyParameter subjectKey, string issuerName, AsymmetricCipherKeyPair issuerKeys)
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(new BigInteger(63, new SecureRandom()).Add(BigInteger.One));
        generator.SetIssuerDN(new X509Name(issuerName));
        generator.SetSubjectDN(new X509Name(spec.Subject));
        generator.SetNotBefore(spec.NotBefore);
        generator.SetNotAfter(spec.NotAfter);
        var subjectKeyInfo = KeyCodec.SubjectPublicKeyInfoOf(subjectKey);
        generator.SetSubjectPublicKeyInfo(subjectKeyInfo);

        if (spec.IsCa is { } isCa)
            generator.AddExtension(X509Extensions.BasicConstraints, true,
                isCa && spec.PathLength is { } pathLength ? new BasicConstraints(pathLength) : new BasicConstraints(isCa));
        if (spec.KeyIdentifiers)
        {
            generator.AddExtension(X509Extensions.SubjectKeyIdentifier, false, X509ExtensionUtilities.CreateSubjectKeyIdentifier(subjectKeyInfo));
            generator.AddExtension(X509Extensions.AuthorityKeyIdentifier, false,
                X509ExtensionUtilities.CreateAuthorityKeyIdentifier(KeyCodec.SubjectPublicKeyInfoOf(spec.NamedIssuerKey ?? issuerKeys.Public)));
        }
        if (spec.KeyUsage is { } keyUsage)
            generator.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(keyUsage));
        if (spec.Sans.Count > 0)
            generator.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames([.. spec.Sans]));
        if (spec.Eku is { } eku)
            generator.AddExtension(X509Extensions.ExtendedKeyUsage, false, new ExtendedKeyUsage(eku.Select(oid => new DerObjectIdentifier(oid)).ToArray()));
        if (spec.Permitted.Count > 0 || spec.Excluded.Count > 0)
            generator.AddExtension(X509Extensions.NameConstraints, true, new NameConstraints(
                spec.Permitted.Count > 0 ? new GeneralSubtrees([.. spec.Permitted]) : null,
                spec.Excluded.Count > 0 ? new GeneralSubtrees([.. spec.Excluded]) : null));
        foreach (var (oid, critical, value) in spec.Extensions)
            generator.AddExtension(new DerObjectIdentifier(oid), critical, value);

        return generator.Generate(PrivateKeySignatureFactory.ForKey(issuerKeys.Private));
    }

    /// <summary>The certificate with one bit of its signature changed: the last byte, or the first (the ML-DSA half of a composite signature).</summary>
    public static X509Certificate WithSignatureBitFlipped(X509Certificate certificate, bool firstByte = false)
    {
        var der = certificate.GetEncoded();
        return new X509Certificate(CompositeLane.WithBitFlipped(der, firstByte ? der.Length - certificate.GetSignature().Length : der.Length - 1));
    }

    /// <summary>A name-constraint subtree from the product's <c>TYPE:value</c> form.</summary>
    public static GeneralSubtree Subtree(string entry)
        => NameConstraintRules.TryParse(entry, out var subtree, out var error) ? subtree! : throw new ArgumentException(error, nameof(entry));

    public static GeneralName Dns(string name) => new(GeneralName.DnsName, name);
    public static GeneralName Ip(string address) => new(GeneralName.IPAddress, address);
    public static GeneralName Email(string address) => new(GeneralName.Rfc822Name, address);
    public static GeneralName Uri(string uri) => new(GeneralName.UniformResourceIdentifier, uri);

    public static System.Security.Cryptography.X509Certificates.X509Certificate2 Net(X509Certificate certificate)
        => System.Security.Cryptography.X509Certificates.X509CertificateLoader.LoadCertificate(certificate.GetEncoded());
}

/// <summary>One chain and what a validator must answer for it.</summary>
/// <param name="Name">The topology and the fault.</param>
/// <param name="Leaf">The certificate validated.</param>
/// <param name="Anchor">The one trust anchor.</param>
/// <param name="Pool">The intermediates supplied.</param>
/// <param name="RequiredEku">The extended key usage required, or null.</param>
/// <param name="Valid">
/// The answer the managed validator must give: RFC 5280's, and two rules beyond it. For a
/// required usage, a CA certificate with an extendedKeyUsage extension restricts what is under
/// it, as the platform engines hold. And an issuer is only a certificate whose
/// subjectKeyIdentifier is the one the authorityKeyIdentifier below it names, where both are present.
/// </param>
/// <param name="Reason">A fragment the managed validator's refusal must contain; null when valid or not asserted.</param>
internal sealed record ChainCase(
    string Name, X509Certificate Leaf, X509Certificate Anchor, IReadOnlyList<X509Certificate> Pool, string? RequiredEku, bool Valid, string? Reason)
{
    public override string ToString() => Name;
}

/// <summary>
/// The fault matrix of the chain tests: for one set of CA keys, each topology (the root as the
/// anchor; an intermediate as the anchor; leaf, intermediate in the pool, root as the anchor)
/// with no fault and with each fault a path validator must refuse.
/// </summary>
internal static class ChainMatrix
{
    private const string RootName = "O=Example Lab,CN=Chain Test Root";
    private const string IssuingName = "O=Example Lab,CN=Chain Test Issuing";
    private const string SiblingName = "O=Example Lab,CN=Chain Test Sibling";
    private const string SecondName = "O=Example Lab,CN=Chain Test Second";
    private const string LeafName = "O=Example Lab,CN=device-01";
    private const int CaUsage = KeyUsage.KeyCertSign | KeyUsage.CrlSign;

    private enum Topology { RootAnchor, IntermediateAnchor, ThroughPool }

    private static readonly Topology[] All = [Topology.RootAnchor, Topology.IntermediateAnchor, Topology.ThroughPool];
    private static readonly Topology[] WithIntermediate = [Topology.IntermediateAnchor, Topology.ThroughPool];

    /// <summary>The matrix over CA keys of <paramref name="caAlgorithm"/> and a P-256 leaf key.</summary>
    public static List<ChainCase> Build(string caAlgorithm)
    {
        var rootKeys = ChainForge.Keys(caAlgorithm, "root");
        var issuingKeys = ChainForge.Keys(caAlgorithm, "issuing");
        var otherKeys = ChainForge.Keys(caAlgorithm, "other");
        var leafKeys = ChainForge.Keys("P-256", "leaf");
        var cases = new List<ChainCase>();

        CertSpec RootSpec() => new() { Subject = RootName, IsCa = true, KeyUsage = CaUsage, NotAfter = DateTime.UtcNow.AddDays(3650) };
        CertSpec IssuingSpec() => new() { Subject = IssuingName, IsCa = true, KeyUsage = CaUsage, NotAfter = DateTime.UtcNow.AddDays(1825) };
        CertSpec LeafSpec()
        {
            var spec = new CertSpec { Subject = LeafName, KeyUsage = KeyUsage.DigitalSignature, Eku = [ChainForge.ClientAuth] };
            spec.Sans.Add(ChainForge.Dns("host.good.example.test"));
            spec.Sans.Add(ChainForge.Ip("10.1.2.3"));
            return spec;
        }

        var plainRoot = ChainForge.Issue(RootSpec(), rootKeys.Public, RootName, rootKeys);
        var plainIssuing = ChainForge.Issue(IssuingSpec(), issuingKeys.Public, RootName, rootKeys);

        void Add(string fault, bool valid, string? reason, Topology[] on,
            Action<CertSpec>? root = null, Action<CertSpec>? issuing = null, Action<CertSpec>? leaf = null, string? eku = null,
            Func<X509Certificate, X509Certificate>? leafAfter = null, Func<X509Certificate, X509Certificate>? issuingAfter = null,
            AsymmetricCipherKeyPair? leafSignedBy = null)
        {
            var rootSpec = RootSpec();
            root?.Invoke(rootSpec);
            var rootCertificate = root == null ? plainRoot : ChainForge.Issue(rootSpec, rootKeys.Public, RootName, rootKeys);
            var issuingSpec = IssuingSpec();
            issuing?.Invoke(issuingSpec);
            var issuingCertificate = issuing == null ? plainIssuing : ChainForge.Issue(issuingSpec, issuingKeys.Public, RootName, rootKeys);
            if (issuingAfter != null)
                issuingCertificate = issuingAfter(issuingCertificate);
            var leafSpec = LeafSpec();
            leaf?.Invoke(leafSpec);

            foreach (var topology in on)
            {
                var underRoot = topology == Topology.RootAnchor;
                var leafCertificate = ChainForge.Issue(leafSpec, leafKeys.Public, underRoot ? RootName : IssuingName,
                    leafSignedBy ?? (underRoot ? rootKeys : issuingKeys));
                if (leafAfter != null)
                    leafCertificate = leafAfter(leafCertificate);
                cases.Add(topology switch
                {
                    Topology.RootAnchor => new ChainCase($"root anchor: {fault}", leafCertificate, rootCertificate, [], eku, valid, reason),
                    Topology.IntermediateAnchor => new ChainCase($"intermediate anchor: {fault}", leafCertificate, issuingCertificate, [], eku, valid, reason),
                    _ => new ChainCase($"through the pool: {fault}", leafCertificate, rootCertificate, [issuingCertificate], eku, valid, reason),
                });
            }
        }

        Add("no fault", true, null, All);
        Add("no fault, client authentication required", true, null, All, eku: ChainForge.ClientAuth);

        Add("expired leaf", false, "expired", All, leaf: s => { s.NotBefore = DateTime.UtcNow.AddDays(-10); s.NotAfter = DateTime.UtcNow.AddDays(-1); });
        Add("leaf not yet valid", false, "not valid before", All, leaf: s => { s.NotBefore = DateTime.UtcNow.AddDays(1); s.NotAfter = DateTime.UtcNow.AddDays(10); });
        Add("expired intermediate", false, "expired", WithIntermediate,
            issuing: s => { s.NotBefore = DateTime.UtcNow.AddDays(-10); s.NotAfter = DateTime.UtcNow.AddDays(-1); });
        Add("expired root", false, "expired", [Topology.RootAnchor, Topology.ThroughPool],
            root: s => { s.NotBefore = DateTime.UtcNow.AddDays(-10); s.NotAfter = DateTime.UtcNow.AddDays(-1); });

        Add("leaf signature bit flipped", false, "does not verify", All, leafAfter: c => ChainForge.WithSignatureBitFlipped(c));
        Add("intermediate signature bit flipped", false, "does not verify", [Topology.ThroughPool], issuingAfter: c => ChainForge.WithSignatureBitFlipped(c));
        Add("leaf signed by another key under the issuer's name", false, "does not verify", All,
            leaf: s => s.KeyIdentifiers = false, leafSignedBy: otherKeys);
        Add("leaf signed by another key and naming it (authorityKeyIdentifier)", false, "does not verify", All, leafSignedBy: otherKeys);
        Add("leaf signed by its issuer and naming another key (authorityKeyIdentifier)", true, null, All,
            leaf: s => s.NamedIssuerKey = otherKeys.Public);

        Add("root is not a CA (cA false)", false, "not a CA certificate", [Topology.RootAnchor, Topology.ThroughPool], root: s => s.IsCa = false);
        Add("intermediate is not a CA (cA false)", false, "not a CA certificate", WithIntermediate, issuing: s => s.IsCa = false);
        Add("root has no basicConstraints", false, "no basicConstraints", [Topology.RootAnchor, Topology.ThroughPool], root: s => s.IsCa = null);
        Add("intermediate has no basicConstraints", false, "no basicConstraints", WithIntermediate, issuing: s => s.IsCa = null);
        Add("root keyUsage without keyCertSign", false, "without keyCertSign", [Topology.RootAnchor, Topology.ThroughPool],
            root: s => s.KeyUsage = KeyUsage.CrlSign | KeyUsage.DigitalSignature);
        Add("intermediate keyUsage without keyCertSign", false, "without keyCertSign", WithIntermediate,
            issuing: s => s.KeyUsage = KeyUsage.CrlSign | KeyUsage.DigitalSignature);
        Add("CA certificates without keyUsage", true, null, All, root: s => s.KeyUsage = null, issuing: s => s.KeyUsage = null);

        Add("root pathLenConstraint 0 with an intermediate below", false, "pathLenConstraint", [Topology.ThroughPool], root: s => s.PathLength = 0);
        Add("root pathLenConstraint 0 above the anchor is not consulted", true, null, [Topology.IntermediateAnchor], root: s => s.PathLength = 0);
        Add("pathLenConstraint 0 on the leaf's issuer", true, null, All, root: s => s.PathLength = 1, issuing: s => s.PathLength = 0);

        Add("permitted DNS subtree satisfied", true, null, All,
            root: s => s.Permitted.Add(ChainForge.Subtree("DNS:good.example.test")), issuing: s => s.Permitted.Add(ChainForge.Subtree("DNS:good.example.test")));
        Add("permitted DNS subtree violated", false, "permitted DNS", All,
            root: s => s.Permitted.Add(ChainForge.Subtree("DNS:other.example.test")), issuing: s => s.Permitted.Add(ChainForge.Subtree("DNS:other.example.test")));
        Add("excluded DNS subtree violated", false, "excluded subtree DNS", All,
            root: s => s.Excluded.Add(ChainForge.Subtree("DNS:good.example.test")), issuing: s => s.Excluded.Add(ChainForge.Subtree("DNS:good.example.test")));
        Add("excluded DNS subtree elsewhere", true, null, All,
            root: s => s.Excluded.Add(ChainForge.Subtree("DNS:bad.example.test")), issuing: s => s.Excluded.Add(ChainForge.Subtree("DNS:bad.example.test")));
        Add("permitted directoryName subtree satisfied", true, null, All,
            root: s => s.Permitted.Add(ChainForge.Subtree("DN:O=Example Lab")), issuing: s => s.Permitted.Add(ChainForge.Subtree("DN:O=Example Lab")));
        Add("permitted directoryName subtree violated", false, "permitted DN", All,
            root: s => s.Permitted.Add(ChainForge.Subtree("DN:O=Example Lab")), issuing: s => s.Permitted.Add(ChainForge.Subtree("DN:O=Example Lab")),
            leaf: s => s.Subject = "O=Another Lab,CN=device-01");
        Add("excluded directoryName subtree violated", false, "excluded subtree DN", All,
            root: s => s.Excluded.Add(ChainForge.Subtree("DN:O=Another Lab")), issuing: s => s.Excluded.Add(ChainForge.Subtree("DN:O=Another Lab")),
            leaf: s => s.Subject = "O=Another Lab,CN=device-01");
        Add("permitted iPAddress subtree satisfied", true, null, All,
            root: s => s.Permitted.Add(ChainForge.Subtree("IP:10.0.0.0/8")), issuing: s => s.Permitted.Add(ChainForge.Subtree("IP:10.0.0.0/8")));
        Add("permitted iPAddress subtree violated", false, "permitted IP", All,
            root: s => s.Permitted.Add(ChainForge.Subtree("IP:192.0.2.0/24")), issuing: s => s.Permitted.Add(ChainForge.Subtree("IP:192.0.2.0/24")));
        Add("excluded iPAddress subtree violated", false, "excluded subtree IP", All,
            root: s => s.Excluded.Add(ChainForge.Subtree("IP:10.1.0.0/16")), issuing: s => s.Excluded.Add(ChainForge.Subtree("IP:10.1.0.0/16")));
        Add("permitted rfc822Name subtree violated", false, "permitted EMAIL", All,
            root: s => s.Permitted.Add(ChainForge.Subtree("EMAIL:example.test")), issuing: s => s.Permitted.Add(ChainForge.Subtree("EMAIL:example.test")),
            leaf: s => s.Sans.Add(ChainForge.Email("device@elsewhere.test")));
        Add("permitted rfc822Name subtree satisfied", true, null, All,
            root: s => s.Permitted.Add(ChainForge.Subtree("EMAIL:example.test")), issuing: s => s.Permitted.Add(ChainForge.Subtree("EMAIL:example.test")),
            leaf: s => s.Sans.Add(ChainForge.Email("device@example.test")));
        Add("permitted uniformResourceIdentifier subtree violated", false, "permitted URI", All,
            root: s => s.Permitted.Add(ChainForge.Subtree("URI:.example.test")), issuing: s => s.Permitted.Add(ChainForge.Subtree("URI:.example.test")),
            leaf: s => s.Sans.Add(ChainForge.Uri("https://device.elsewhere.test/id")));
        Add("permitted uniformResourceIdentifier subtree satisfied", true, null, All,
            root: s => s.Permitted.Add(ChainForge.Subtree("URI:.example.test")), issuing: s => s.Permitted.Add(ChainForge.Subtree("URI:.example.test")),
            leaf: s => s.Sans.Add(ChainForge.Uri("https://device.example.test/id")));

        Add("unknown critical extension on the leaf", false, "critical extension that is not known", All,
            leaf: s => s.Extensions.Add((ChainForge.UnknownExtensionOid, true, new DerUtf8String("x"))));
        Add("unknown extension on the leaf, not critical", true, null, All,
            leaf: s => s.Extensions.Add((ChainForge.UnknownExtensionOid, false, new DerUtf8String("x"))));
        Add("unknown critical extension on the intermediate", false, "critical extension that is not known", WithIntermediate,
            issuing: s => s.Extensions.Add((ChainForge.UnknownExtensionOid, true, new DerUtf8String("x"))));
        Add("unknown critical extension on the root", false, "critical extension that is not known", [Topology.RootAnchor, Topology.ThroughPool],
            root: s => s.Extensions.Add((ChainForge.UnknownExtensionOid, true, new DerUtf8String("x"))));

        Add("leaf for server authentication only, client authentication required", false, "not for the required usage", All,
            leaf: s => s.Eku = [ChainForge.ServerAuth], eku: ChainForge.ClientAuth);
        Add("leaf without extendedKeyUsage, client authentication required", true, null, All, leaf: s => s.Eku = null, eku: ChainForge.ClientAuth);
        Add("leaf with anyExtendedKeyUsage, client authentication required", true, null, All, leaf: s => s.Eku = ["2.5.29.37.0"], eku: ChainForge.ClientAuth);
        Add("intermediate for server authentication only, client authentication required", false, "restricts the certificates below it", WithIntermediate,
            issuing: s => s.Eku = [ChainForge.ServerAuth], eku: ChainForge.ClientAuth);
        Add("root for server authentication only, client authentication required", false, "restricts the certificates below it", [Topology.RootAnchor, Topology.ThroughPool],
            root: s => s.Eku = [ChainForge.ServerAuth], eku: ChainForge.ClientAuth);
        Add("CA certificates for client authentication, client authentication required", true, null, All,
            root: s => s.Eku = [ChainForge.ClientAuth], issuing: s => s.Eku = [ChainForge.ClientAuth], eku: ChainForge.ClientAuth);
        Add("intermediate for server authentication only, no usage required", true, null, WithIntermediate, issuing: s => s.Eku = [ChainForge.ServerAuth]);

        // The anchor is another CA under the same root.
        var sibling = ChainForge.Issue(new CertSpec { Subject = SiblingName, IsCa = true, KeyUsage = CaUsage }, otherKeys.Public, RootName, rootKeys);
        var leafOfIssuing = ChainForge.Issue(LeafSpec(), leafKeys.Public, IssuingName, issuingKeys);
        cases.Add(new ChainCase("sibling anchor: the leaf's issuer is another CA under the same root", leafOfIssuing, sibling, [], null, false, "No certificate supplied is the issuer"));
        cases.Add(new ChainCase("sibling anchor: the leaf's issuer supplied as an intermediate", leafOfIssuing, sibling, [plainIssuing], null, false, "No certificate supplied is the issuer"));
        cases.Add(new ChainCase("root anchor: the intermediate is not supplied", leafOfIssuing, plainRoot, [], null, false, "No certificate supplied is the issuer"));

        // The leaf is the anchor itself.
        cases.Add(new ChainCase("leaf is the anchor: a root", plainRoot, plainRoot, [], null, true, null));
        cases.Add(new ChainCase("leaf is the anchor: an intermediate", plainIssuing, plainIssuing, [], null, true, null));
        var expiredRoot = ChainForge.Issue(
            new CertSpec { Subject = RootName, IsCa = true, KeyUsage = CaUsage, NotBefore = DateTime.UtcNow.AddDays(-10), NotAfter = DateTime.UtcNow.AddDays(-1) },
            rootKeys.Public, RootName, rootKeys);
        cases.Add(new ChainCase("leaf is the anchor: an expired root", expiredRoot, expiredRoot, [], null, false, "expired"));

        // Four certificates: root, a first intermediate with a path length, a second intermediate, the leaf.
        foreach (var (pathLength, valid) in new[] { (0, false), (1, true) })
        {
            var first = ChainForge.Issue(new CertSpec { Subject = IssuingName, IsCa = true, KeyUsage = CaUsage, PathLength = pathLength }, issuingKeys.Public, RootName, rootKeys);
            var second = ChainForge.Issue(new CertSpec { Subject = SecondName, IsCa = true, KeyUsage = CaUsage }, otherKeys.Public, IssuingName, issuingKeys);
            var deepLeaf = ChainForge.Issue(LeafSpec(), leafKeys.Public, SecondName, otherKeys);
            cases.Add(new ChainCase($"two intermediates: the first has pathLenConstraint {pathLength}", deepLeaf, plainRoot, [second, first], null, valid, valid ? null : "pathLenConstraint"));
        }

        return cases;
    }
}
