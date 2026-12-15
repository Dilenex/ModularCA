using System.Text.RegularExpressions;
using Xunit;

namespace ModularCA.Tests.Architecture;

/// <summary>
/// Product code reads and writes keys, and makes and verifies signatures, through
/// <c>ModularCA.Shared/Signing</c>: <c>KeyCodec</c>, <c>SignatureVerification</c>,
/// <c>SignatureAlgorithm</c>, <c>PrivateKeySignatureFactory</c>, <c>CertificationRequests</c>
/// and <c>Pkcs12Codec</c>. BouncyCastle 2.7.0 knows the Composite ML-DSA object identifiers
/// (RFC 10073) and nothing else about them, so each of its own factories throws, or refuses the
/// signature, when a composite key or a composite signature reaches it. A call that goes around
/// the helpers works for every key the author tried and fails for a composite CA in production.
/// This test reads the source tree and fails on such a call, naming the helper to use instead.
/// The ML-KEM primitives (encapsulation, decapsulation, key generation and the CMS KEM recipient)
/// are reached only through <c>ModularCA.Shared/Signing/Kem/</c>, so a KEM key is generated and
/// used in one place.
/// </summary>
public class KeyAndSignatureSeamGuardTests
{
    /// <summary>
    /// One direct BouncyCastle call the product does not make, and what to call instead. A rule
    /// with <paramref name="AllowedUnder"/> is not a finding in the files under that folder.
    /// </summary>
    private sealed record Rule(string Name, Regex Pattern, string UseInstead, string? AllowedUnder = null);

    /// <summary>Where the ML-KEM primitives may be called: the one folder that wraps them.</summary>
    private const string KemFolder = "ModularCA.Shared/Signing/Kem/";

    private static readonly Rule[] Rules =
    [
        new("MLKemEncapsulator", new Regex(@"(?<![A-Za-z0-9_])MLKemEncapsulator(?![A-Za-z0-9_])"),
            "MlKem.Encapsulate(publicKey)", KemFolder),
        new("MLKemDecapsulator", new Regex(@"(?<![A-Za-z0-9_])MLKemDecapsulator(?![A-Za-z0-9_])"),
            "MlKem.Decapsulate(privateKey, ciphertext)", KemFolder),
        new("MLKemKeyPairGenerator", new Regex(@"(?<![A-Za-z0-9_])MLKemKeyPairGenerator(?![A-Za-z0-9_])"),
            "MlKem.GenerateKeyPair(name) or KeyAlgorithmPolicy.GenerateSubjectKeyPair(algorithm, size)", KemFolder),
        new("KemUtilities", new Regex(@"(?<![A-Za-z0-9_])KemUtilities(?![A-Za-z0-9_])"),
            "MlKem in ModularCA.Shared/Signing/Kem", KemFolder),
        new("KemRecipientInfo", new Regex(@"(?<![A-Za-z0-9_])KemRecipientInfo(?![A-Za-z0-9_])"),
            "CmsKemEnvelope.Seal or CmsKemEnvelope.Open in ModularCA.Shared/Signing/Kem", KemFolder),
        new("GetPublicKey", new Regex(@"\.GetPublicKey\(\)"),
            "KeyCodec.PublicKeyOf(certificate) or KeyCodec.PublicKeyOf(request)"),
        // The four factories are found by name alone, so a call broken over two lines
        // (the type on one, .CreateKey on the next) is found too.
        new("SubjectPublicKeyInfoFactory", new Regex(@"(?<![A-Za-z0-9_])SubjectPublicKeyInfoFactory(?![A-Za-z0-9_])"),
            "KeyCodec.SubjectPublicKeyInfoOf(publicKey)"),
        new("PublicKeyFactory", new Regex(@"(?<![A-Za-z0-9_])PublicKeyFactory(?![A-Za-z0-9_])"),
            "KeyCodec.PublicKey(subjectPublicKeyInfo)"),
        new("PrivateKeyFactory", new Regex(@"(?<![A-Za-z0-9_])PrivateKeyFactory(?![A-Za-z0-9_])"),
            "KeyCodec.PrivateKey(pkcs8)"),
        new("PrivateKeyInfoFactory", new Regex(@"(?<![A-Za-z0-9_])PrivateKeyInfoFactory(?![A-Za-z0-9_])"),
            "KeyCodec.PrivateKeyInfoOf(privateKey)"),
        new("Asn1SignatureFactory", new Regex(@"(?<![A-Za-z0-9_])Asn1SignatureFactory(?![A-Za-z0-9_])"),
            "new PrivateKeySignatureFactory(algorithm, privateKey) for a key in hand, or SigningServiceSignatureFactory for a key the signer holds"),
        new("SetPublicKey", new Regex(@"\.SetPublicKey\("),
            "SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(publicKey))"),
        // Reading a request from its encoding, new Pkcs10CertificationRequest(der) with the one
        // argument a plain name, is not a finding; every other construction builds and signs one.
        new("Pkcs10CertificationRequest", new Regex(@"new\s+Pkcs10CertificationRequest\s*\((?!\s*[A-Za-z_][A-Za-z0-9_.]*\s*\))"),
            "CertificationRequests.Create(signer, subject, publicKey, attributes) or CertificationRequests.CreateSelfSigned "
            + "(to read one, pass the encoding as a single name: new Pkcs10CertificationRequest(der))"),
        new("Pkcs12Store", new Regex(@"(?<![A-Za-z0-9_])Pkcs12Store(?:Builder)?(?![A-Za-z0-9_])"),
            "Pkcs12Codec.Write(alias, privateKey, chain, password) or Pkcs12Codec.Read(pkcs12, password)"),
        new("DefaultSignatureAlgorithmFinder", new Regex(@"(?<![A-Za-z0-9_])DefaultSignatureAlgorithmFinder(?![A-Za-z0-9_])"),
            "SignatureAlgorithm.FromName(name).ToAlgorithmIdentifier()"),
        new("SignerUtilities.GetSigner", new Regex(@"(?<![A-Za-z0-9_])SignerUtilities\.GetSigner"),
            "SignatureVerification.VerifyRaw(algorithm, publicKey, data, signature) to verify; the signer's key handle to sign"),
        new("Verify", new Regex(@"\.Verify\("),
            "SignatureVerification.VerifyCertificate, VerifyCrl, VerifyRequest or VerifyOcspRequest "
            + "(for a Verify that is not BouncyCastle's on a certificate, CRL, request or OCSP request, add its type to OwnVerifiers)"),
        new("IsSignatureValid", new Regex(@"\.IsSignatureValid\("),
            "SignatureVerification.VerifyCertificate or VerifyCrl"),
    ];

    /// <summary>
    /// The helpers themselves: the only files where the BouncyCastle factories are called for
    /// every key. Paths are relative to the repository root, with forward slashes.
    /// </summary>
    private static readonly string[] Helpers =
    [
        "ModularCA.Shared/Signing/KeyCodec.cs",
        "ModularCA.Shared/Signing/SignatureVerification.cs",
        "ModularCA.Shared/Signing/SignatureVerifierFactoryProvider.cs",
    ];

    /// <summary>
    /// The product's own static verifiers, whose <c>Verify</c> is not BouncyCastle's on a
    /// certificate, a CRL or a request. A call written <c>Type.Verify(</c> with one of these
    /// types is not a finding of the <c>Verify</c> rule.
    /// </summary>
    private static readonly string[] OwnVerifiers =
    [
        "JournalVerifier",                  // the journal's chain and checkpoints
        "JournalSignatures",                // a journal key's signature, never composite (see Allowed)
        "LicenseVerifier",                  // a license document under the vendor key
        "ReleaseSignature",                 // SHA256SUMS under the ML-DSA-65 release key, never composite
        "SignedPackage",                    // a release package's trailer under the same key
        "SshSignature",                     // an SSH signature blob
        "CompositeMlDsaSigner",             // the composite library itself
        "CompositeMlDsaComponent",
        "CompositeTraditionalComponent",
    ];

    /// <summary>A call site left on purpose: the file, the source line as written (trimmed), and why it stays.</summary>
    private sealed record LeftOnPurpose(string File, string Line, string Reason);

    /// <summary>
    /// Every direct call that stays, with its reason. An entry that matches no line any more
    /// fails the test, so the list cannot outlive the code it excuses.
    /// </summary>
    private static readonly LeftOnPurpose[] Allowed =
    [
        // The one place a name becomes an AlgorithmIdentifier. A composite name is resolved in
        // the lines above it; every other name is BouncyCastle's to resolve.
        new("ModularCA.Shared/Signing/SignatureAlgorithm.cs",
            "return DefaultSignatureAlgorithmFinder.Instance.Find(Name);",
            "SignatureAlgorithm.ToAlgorithmIdentifier is the helper for this call"),

        // The three helpers that sign with a key in hand, build a request and write a PKCS#12
        // file. Each has handled a composite key in the lines above the call it keeps.
        new("ModularCA.Shared/Signing/PrivateKeySignatureFactory.cs",
            "_other = new Asn1SignatureFactory(algorithm.Name, privateKey, new SecureRandom());",
            "PrivateKeySignatureFactory is the helper for this call"),
        new("ModularCA.Shared/Signing/CertificationRequests.cs",
            "return new Pkcs10CertificationRequest(signer, subject, KeyCodec.SubjectPublicKeyInfoOf(publicKey), attributes);",
            "CertificationRequests.Create is the helper for this call"),
        new("ModularCA.Shared/Signing/Pkcs12Codec.cs",
            "var store = new Pkcs12StoreBuilder().Build();",
            "Pkcs12Codec.Write and Read are the helpers for this call, after a composite key or a file of the composite form has been handled"),

        // The probe of the platform's chain engine: a throwaway Ed25519 or Ed448 root and a
        // P-256 leaf it generates itself, signs, hands to the platform and discards. No subject
        // or CA key reaches it.
        new("ModularCA.Shared/Utils/PlatformChainBuild.cs",
            "var signer = new Asn1SignatureFactory(ed448 ? \"Ed448\" : \"Ed25519\", rootKeys.Private, random);",
            "a throwaway EdDSA probe key, never composite"),
        new("ModularCA.Shared/Utils/PlatformChainBuild.cs",
            "rootBuilder.SetPublicKey(rootKeys.Public);",
            "a throwaway EdDSA probe key, never composite"),
        new("ModularCA.Shared/Utils/PlatformChainBuild.cs",
            "leafBuilder.SetPublicKey(leafKeys.Public);",
            "a throwaway P-256 probe key, never composite"),

        // Signs, does not verify. The branch above it has already signed with a composite key
        // and refused a composite name for any other key, so only a non-composite key and name
        // reach this line.
        new("ModularCA.Keystore/Adapters/SoftwarePrivateKeyHandle.cs",
            "var signer = SignerUtilities.GetSigner(algorithm);",
            "the fallback of the composite-aware Sign"),

        // The journal's own keys: the system key and the checkpoint key. Neither is composite
        // (a composite system or journal key is not built), and JournalSignatures.IsKnownAlgorithm
        // refuses a composite name before either line runs. ModularCA.Journal references no
        // project, so KeyCodec is out of its reach by design (ModuleBoundaryTests).
        new("ModularCA.Journal/JournalSignatures.cs",
            "var key = PublicKeyFactory.CreateKey(subjectPublicKeyInfo.ToArray());",
            "a journal key is never composite; the project references nothing"),
        new("ModularCA.Journal/JournalSignatures.cs",
            "ISigner verifier = SignerUtilities.GetSigner(algorithm);",
            "a journal key is never composite; the project references nothing"),

        // OpenSSH signatures and keys. The algorithm is one of the SSH names the library maps
        // (ssh-ed25519, ecdsa-sha2-*, rsa-sha2-*); there is no composite SSH key type.
        // ModularCA.Ssh references no project either.
        new("ModularCA.Ssh/SshSignature.cs",
            "var verifier = SignerUtilities.GetSigner(SshSignatureAlgorithms.SignerAlgorithmName(decoded.Algorithm));",
            "an SSH signature algorithm, never composite"),
        new("ModularCA.Ssh/SshSignature.cs",
            "var signer = SignerUtilities.GetSigner(SshSignatureAlgorithms.SignerAlgorithmName(algorithm));",
            "an SSH signature algorithm, never composite"),
        new("ModularCA.Ssh/SshPrivateKeyFile.cs",
            "public byte[] ToPkcs8() => PrivateKeyInfoFactory.CreatePrivateKeyInfo(PrivateKey).GetEncoded();",
            "an SSH private key, never composite"),

        // GetPublicKey() on a private key object, which gives its public half. Not a
        // certificate's or a request's key, so there is nothing for KeyCodec to read.
        new("ModularCA.Keystore/Services/KeystoreService.cs",
            "MLDsaPrivateKeyParameters mlDsa => mlDsa.GetPublicKey(),",
            "the public half of an ML-DSA private key"),
        new("ModularCA.Keystore/Services/KeystoreService.cs",
            "SlhDsaPrivateKeyParameters slhDsa => slhDsa.GetPublicKey(),",
            "the public half of an SLH-DSA private key"),
        new("ModularCA.Shared/Utils/KeyEncryptionUtil.cs",
            "MLDsaPrivateKeyParameters mlDsa => mlDsa.GetPublicKey(),",
            "the public half of an ML-DSA private key"),
        new("ModularCA.Shared/Utils/KeyEncryptionUtil.cs",
            "SlhDsaPrivateKeyParameters slhDsa => slhDsa.GetPublicKey(),",
            "the public half of an SLH-DSA private key"),
        new("ModularCA.Shared/Signing/Pkcs12Codec.cs",
            "MLDsaPrivateKeyParameters mlDsa => mlDsa.GetPublicKey(),",
            "the public half of an ML-DSA private key"),
        new("ModularCA.Shared/Signing/Pkcs12Codec.cs",
            "SlhDsaPrivateKeyParameters slhDsa => slhDsa.GetPublicKey(),",
            "the public half of an SLH-DSA private key"),
        new("ModularCA.Shared/Signing/Pkcs12Codec.cs",
            "MLKemPrivateKeyParameters mlKem => mlKem.GetPublicKey(),",
            "the public half of an ML-KEM private key"),
        new("ModularCA.Shared/Signing/Composite/CompositeMlDsaPrivateKey.cs",
            "mlDsaKey.GetPublicKey(),",
            "the public half of the ML-DSA component, inside the composite library"),

        // CMS SignerInformation.Verify. There is no standard yet for a composite signature in
        // CMS, and CMS under a composite key is not built: BouncyCastle verifies these, and
        // refuses a composite signer, which is the answer wanted until that is decided.
        new("ModularCA.Core/Services/Msae/CmcRequests.cs",
            "if (signer.Verify(KeyCodec.PublicKeyOf(old))) { signedByOld = true; break; }",
            "CMS SignerInformation; composite in CMS is not built"),
        new("ModularCA.Core/Services/Msae/CmcRequests.cs",
            "if (signer.Verify(publicKey)) return;",
            "CMS SignerInformation; composite in CMS is not built"),
        new("ModularCA.Core/Services/Scep/ScepService.cs",
            "if (signerInfo.Verify(signerCertCandidate))",
            "CMS SignerInformation; composite in CMS is not built"),
    ];

    private static readonly Regex OwnVerifierCall = new(
        @"(?<![A-Za-z0-9_])(?:" + string.Join("|", OwnVerifiers.Select(Regex.Escape)) + @")\.Verify\(");

    /// <summary>Repository root, found by walking up from the test assembly to the solution file.</summary>
    private static string RepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null && !File.Exists(Path.Combine(dir.FullName, "ModularCA.sln")))
            dir = dir.Parent;
        Assert.NotNull(dir);
        return dir!.FullName;
    }

    /// <summary>Every product source file: the <c>ModularCA.*</c> projects at the root, without build output and migrations.</summary>
    private static List<(string Relative, string Full)> ProductSources()
    {
        var root = RepoRoot();
        var sep = Path.DirectorySeparatorChar;
        return Directory.EnumerateDirectories(root, "ModularCA.*")
            .SelectMany(project => Directory.EnumerateFiles(project, "*.cs", SearchOption.AllDirectories))
            .Where(file => !file.Contains($"{sep}obj{sep}") && !file.Contains($"{sep}bin{sep}") && !file.Contains($"{sep}Migrations{sep}"))
            .Select(file => (Path.GetRelativePath(root, file).Replace('\\', '/'), file))
            .OrderBy(f => f.Item1, StringComparer.Ordinal)
            .ToList();
    }

    /// <summary>The rules a source line breaks. A line that is a comment breaks none.</summary>
    private static IEnumerable<Rule> Broken(string line)
    {
        var code = line.TrimStart();
        if (code.StartsWith("//", StringComparison.Ordinal))
            yield break;
        foreach (var rule in Rules)
        {
            if (!rule.Pattern.IsMatch(code))
                continue;
            if (rule.Name == "Verify" && rule.Pattern.Matches(code).Count == OwnVerifierCall.Matches(code).Count)
                continue;
            yield return rule;
        }
    }

    [Fact]
    public void Product_code_reaches_keys_and_signatures_through_the_helpers()
    {
        var sources = ProductSources();
        var used = new HashSet<LeftOnPurpose>();
        var findings = new List<string>();

        foreach (var (relative, full) in sources)
        {
            if (Helpers.Contains(relative, StringComparer.Ordinal))
                continue;
            var lines = File.ReadAllLines(full);
            for (var i = 0; i < lines.Length; i++)
            {
                foreach (var rule in Broken(lines[i]))
                {
                    if (rule.AllowedUnder != null && relative.StartsWith(rule.AllowedUnder, StringComparison.Ordinal))
                        continue;
                    var allowed = Allowed.FirstOrDefault(a => a.File == relative && a.Line == lines[i].Trim());
                    if (allowed != null)
                        used.Add(allowed);
                    else
                        findings.Add($"{relative}:{i + 1}: {lines[i].Trim()}\n    {rule.Name} is called directly. Use {rule.UseInstead}.");
                }
            }
        }

        Assert.True(findings.Count == 0,
            "BouncyCastle cannot read a Composite ML-DSA key or verify a composite signature, so product code goes through "
            + "ModularCA.Shared/Signing (KeyCodec, SignatureVerification, SignatureAlgorithm, PrivateKeySignatureFactory, "
            + "CertificationRequests, Pkcs12Codec). Direct calls found:\n"
            + string.Join("\n", findings)
            + "\nIf a call provably never meets a composite key or signature, add it to Allowed in this test with the reason.");

        var stale = Allowed.Where(a => !used.Contains(a)).Select(a => $"{a.File}: {a.Line}").ToList();
        Assert.True(stale.Count == 0, "Allowed lists call sites that are no longer in the source; remove them:\n" + string.Join("\n", stale));
    }

    [Fact]
    public void The_sources_and_the_helpers_are_actually_found()
    {
        // Guards the guard: a wrong root, or a helper that moved, would let the test above pass over nothing.
        var sources = ProductSources().Select(s => s.Relative).ToList();
        Assert.True(sources.Count > 500, $"only {sources.Count} product source files were found");
        foreach (var helper in Helpers)
            Assert.Contains(helper, sources);
        foreach (var file in Allowed.Select(a => a.File).Distinct())
            Assert.Contains(file, sources);
        Assert.DoesNotContain(sources, s => s.StartsWith("tests/", StringComparison.Ordinal));
        // The folder the ML-KEM rules allow holds the wrapper, which really calls the primitives.
        var mlKem = Path.Combine(RepoRoot(), KemFolder, "MlKem.cs");
        Assert.Contains(KemFolder + "MlKem.cs", sources);
        var wrapper = File.ReadAllText(mlKem);
        foreach (var rule in Rules.Where(r => r.AllowedUnder == KemFolder && r.Name is "MLKemEncapsulator" or "MLKemDecapsulator" or "MLKemKeyPairGenerator"))
            Assert.Matches(rule.Pattern, wrapper);
    }

    [Theory]
    [InlineData("var encapsulator = new MLKemEncapsulator(publicKey.Parameters);", "MLKemEncapsulator")]
    [InlineData("var decapsulator = new MLKemDecapsulator(parameters);", "MLKemDecapsulator")]
    [InlineData("var generator = new MLKemKeyPairGenerator();", "MLKemKeyPairGenerator")]
    [InlineData("KemUtilities.TryGetEncapsulator(oid, out var encapsulator);", "KemUtilities")]
    [InlineData("var recipient = new KemRecipientInfo(rid, kem, kemct, kdf, kekLength, ukm, wrap, encryptedKey);", "KemRecipientInfo")]
    [InlineData("var recipient = Org.BouncyCastle.Asn1.Cms.KemRecipientInfo.GetInstance(obj);", "KemRecipientInfo")]
    public void A_direct_ml_kem_call_is_found_outside_the_kem_folder(string line, string rule)
    {
        var broken = Assert.Single(Broken(line), r => r.Name == rule);
        Assert.Equal(KemFolder, broken.AllowedUnder);
        Assert.DoesNotMatch("^" + Regex.Escape(broken.AllowedUnder!), "ModularCA.Core/Services/CsrService.cs");
        Assert.StartsWith(broken.AllowedUnder!, KemFolder + "MlKem.cs", StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("var (ciphertext, secret) = MlKem.Encapsulate(publicKey);")]
    [InlineData("var keyPair = KeyAlgorithmPolicy.GenerateSubjectKeyPair(algorithm, size);")]
    [InlineData("if (publicKey is MLKemPublicKeyParameters mlKem)")]
    [InlineData("var myMLKemEncapsulatorWrapper = Wrap(x);")]
    public void A_call_through_the_kem_wrapper_is_not(string line)
        => Assert.DoesNotContain(Broken(line), r => r.AllowedUnder == KemFolder);

    [Theory]
    [InlineData("var key = certificate.GetPublicKey();", "GetPublicKey")]
    [InlineData("var key = new Pkcs10CertificationRequest(der).GetPublicKey();", "GetPublicKey")]
    [InlineData("var spki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(key);", "SubjectPublicKeyInfoFactory")]
    [InlineData("var key = Org.BouncyCastle.Security.PublicKeyFactory.CreateKey(der);", "PublicKeyFactory")]
    [InlineData("var key = PrivateKeyFactory.CreateKey(der);", "PrivateKeyFactory")]
    [InlineData("var info = PrivateKeyInfoFactory.CreatePrivateKeyInfo(key);", "PrivateKeyInfoFactory")]
    [InlineData("var privateKeyDer = PrivateKeyInfoFactory", "PrivateKeyInfoFactory")]
    [InlineData("var key = PrivateKeyFactory", "PrivateKeyFactory")]
    [InlineData("var signer = new Asn1SignatureFactory(sigAlg, caPrivKey, new SecureRandom());", "Asn1SignatureFactory")]
    [InlineData("return certGen.Generate(new Asn1SignatureFactory(name, key));", "Asn1SignatureFactory")]
    [InlineData("certGen.SetPublicKey(subjectKeyPair.Public);", "SetPublicKey")]
    [InlineData("var csr = new Pkcs10CertificationRequest(signatureAlgorithm, subject, keyPair.Public, attributes, keyPair.Private);", "Pkcs10CertificationRequest")]
    [InlineData("var csr = new Pkcs10CertificationRequest(", "Pkcs10CertificationRequest")]
    [InlineData("var csr = new Pkcs10CertificationRequest(csrSigner, subject, KeyCodec.SubjectPublicKeyInfoOf(publicKey), attributes);", "Pkcs10CertificationRequest")]
    [InlineData("var csr = new Pkcs10CertificationRequest(\"SHA256withRSA\", subject, key, null, signingKey);", "Pkcs10CertificationRequest")]
    [InlineData("var store = new Pkcs12StoreBuilder().Build();", "Pkcs12Store")]
    [InlineData("Pkcs12Store store = builder.Build();", "Pkcs12Store")]
    [InlineData("var id = DefaultSignatureAlgorithmFinder.Instance.Find(name);", "DefaultSignatureAlgorithmFinder")]
    [InlineData("var signer = SignerUtilities.GetSigner(name);", "SignerUtilities.GetSigner")]
    [InlineData("certificate.Verify(issuerKey);", "Verify")]
    [InlineData("if (!csr.Verify()) return;", "Verify")]
    [InlineData("crl.Verify(KeyCodec.PublicKeyOf(ca));", "Verify")]
    [InlineData("return JournalVerifier.Verify(a) && certificate.Verify(key);", "Verify")]
    [InlineData("if (certificate.IsSignatureValid(key)) return;", "IsSignatureValid")]
    public void A_direct_call_is_found(string line, string rule)
        => Assert.Contains(Broken(line), r => r.Name == rule);

    [Theory]
    [InlineData("var key = KeyCodec.PublicKeyOf(certificate);")]
    [InlineData("SignatureVerification.VerifyCertificate(certificate, KeyCodec.PublicKeyOf(issuer));")]
    [InlineData("var result = JournalVerifier.Verify(directory, options);")]
    [InlineData("    /// Replaces <see cref=\"PublicKeyFactory.CreateKey(byte[])\"/>.")]
    [InlineData("// certificate.Verify(key) used to be here")]
    [InlineData("var key = OpenSshPrivateKeyUtilities.ParsePrivateKeyBlob(blob);")]
    [InlineData("verified = SignatureVerification.VerifyOcspRequest(ocspReq, key);")]
    [InlineData("var ok = verifier.VerifySignature(signature);")]
    [InlineData("var csr = new Pkcs10CertificationRequest(derBytes);")]
    [InlineData("publicKey = KeyCodec.PublicKeyOf(new Pkcs10CertificationRequest(pkcs10Der));")]
    [InlineData("var attributes = new Pkcs10CertificationRequest(request.Der).GetCertificationRequestInfo().Attributes;")]
    [InlineData("var csr = CertificationRequests.CreateSelfSigned(SignatureAlgorithm.FromName(name), subject, keyPair, attributes);")]
    [InlineData("certGen.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(keyPair.Public));")]
    [InlineData("var signer = new PrivateKeySignatureFactory(algorithm, keyPair.Private);")]
    [InlineData("return certGen.Generate(new SigningServiceSignatureFactory(signer, key, algorithm, context));")]
    [InlineData("var pkcs12 = Pkcs12Codec.Write(alias, privateKey, chain, password);")]
    [InlineData("if (PkcsObjectIdentifiers.Pkcs8ShroudedKeyBag.Equals(bag.BagID))")]
    public void A_call_through_the_helpers_or_a_comment_is_not(string line)
        => Assert.Empty(Broken(line));
}
