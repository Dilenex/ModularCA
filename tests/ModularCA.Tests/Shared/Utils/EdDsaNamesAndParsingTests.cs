using Microsoft.Extensions.Logging.Abstractions;
using ModularCA.Core.Services;
using ModularCA.Journal;
using ModularCA.Keystore.Adapters;
using ModularCA.Keystore.Signing;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Enrollment;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using ModularCA.Tests.TestUtils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;

namespace ModularCA.Tests.Shared.Utils;

/// <summary>
/// Ed25519 and Ed448 are named, sized and recognized the same way wherever the product judges
/// a key by name or reads one from a certificate or a request: the key policy, key generation,
/// the signature algorithm a key signs with, the request and issuance checks, what a certificate
/// and a PKCS#10 are displayed as, the protocol compatibility rule, the journal's signatures
/// and trust-anchor import. Everything here is BouncyCastle, so it holds on every platform.
/// </summary>
public sealed class EdDsaNamesAndParsingTests
{
    /// <summary>The curve, and each way a caller may spell it.</summary>
    public static TheoryData<string, string> Spellings() => new()
    {
        { "Ed25519", "Ed25519" }, { "Ed25519", "ED25519" }, { "Ed25519", "ed25519" },
        { "Ed448", "Ed448" }, { "Ed448", "ED448" }, { "Ed448", "ed448" },
    };

    public static TheoryData<string> Curves() => new() { "Ed25519", "Ed448" };

    /// <summary>The sizes a caller may send beside an algorithm that has none: nothing, the algorithm's own name, a number.</summary>
    private static readonly string?[] Sizes = [null, "", "Ed25519", "Ed448", "256", "456", "0"];

    private static void AssertKeyType(string curve, Org.BouncyCastle.Crypto.AsymmetricKeyParameter key)
    {
        if (curve == "Ed25519") Assert.True(key is Ed25519PublicKeyParameters or Ed25519PrivateKeyParameters);
        else Assert.True(key is Ed448PublicKeyParameters or Ed448PrivateKeyParameters);
    }

    [Theory]
    [MemberData(nameof(Spellings))]
    public void The_key_policy_allows_the_curve_however_it_is_spelled_and_whatever_size_rides_beside_it(string curve, string spelledAs)
    {
        foreach (var size in Sizes)
        {
            Assert.True(KeyAlgorithmPolicy.IsAllowed(spelledAs, size), $"{spelledAs} with size '{size}'");
            Assert.Equal(curve, KeyAlgorithmPolicy.ResolveSignatureAlgorithm(spelledAs, size));
            AssertKeyType(curve, KeyAlgorithmPolicy.GenerateKeyPair(spelledAs, size ?? "").Public);
            AssertKeyType(curve, KeyGenerationUtil.GenerateKeyPair(spelledAs, size ?? "").Private);
        }
        Assert.True(KeyAlgorithmPolicy.IsAllowed(spelledAs, 0));
        Assert.True(KeyAlgorithmPolicy.IsAllowed(spelledAs, 256));
        AssertKeyType(curve, KeyAlgorithmPolicy.GenerateKeyPair(spelledAs, 0).Public);
        Assert.Equal("0", KeyAlgorithmPolicy.FormatKeySizeForProfile(spelledAs, 0));

        // A new CA may hold an Ed25519 key, and nothing is said about its size. From 0.4.6 it may
        // not hold an Ed448 key, however the name is spelled and whatever rides beside it.
        if (curve == "Ed448")
        {
            Assert.Equal(CaKeyPolicy.Ed448Refusal, CaKeyPolicy.RefusalForNewCa(spelledAs, 0));
            Assert.Equal(CaKeyPolicy.Ed448Refusal, CaKeyPolicy.RefusalForNewCa(spelledAs, 384));
            Assert.Equal(CaKeyPolicy.Ed448Refusal, CaKeyPolicy.RefusalForNewCa(spelledAs, (string?)null));
            Assert.Equal(CaKeyPolicy.Ed448Refusal, CaKeyPolicy.RefusalForNewCa(" " + spelledAs + " ", "P-384"));
        }
        else
        {
            Assert.Null(CaKeyPolicy.RefusalForNewCa(spelledAs, 0));
            Assert.Null(CaKeyPolicy.RefusalForNewCa(spelledAs, 384));
        }
        // The setup wizard's parser passes the name through with no parameter.
        Assert.Equal(spelledAs, SetupKeySizeParser.ResolveAlgorithm(spelledAs, null));
        Assert.Equal(spelledAs, SetupKeySizeParser.ResolveAlgorithm(spelledAs, ""));
    }

    /// <summary>
    /// "EdDSA" is the family, not a key algorithm: the policy does not allow it and generation
    /// refuses it, so a caller has to name the curve. Nothing in the product sends it.
    /// </summary>
    [Fact]
    public void The_family_name_eddsa_is_not_a_key_algorithm()
    {
        Assert.False(KeyAlgorithmPolicy.IsAllowed("EdDSA", (string?)null));
        Assert.False(KeyAlgorithmPolicy.IsAllowed("EdDSA", "Ed25519"));
        Assert.Throws<ArgumentException>(() => KeyAlgorithmPolicy.GenerateKeyPair("EdDSA", ""));
        Assert.Throws<ArgumentException>(() => KeyAlgorithmPolicy.ResolveSignatureAlgorithm("EdDSA", ""));
        Assert.Throws<ArgumentException>(() => KeyGenerationUtil.GenerateKeyPair("EdDSA", ""));
    }

    [Theory]
    [MemberData(nameof(Curves))]
    public void A_key_is_recognized_and_signs_with_its_own_name(string curve)
    {
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(curve, "");

        Assert.Equal(curve, KeyAlgorithmPolicy.DetectKeyAlgorithm(keys.Public));
        Assert.Equal(curve, KeyAlgorithmPolicy.DetectKeyAlgorithm(keys.Private));
        Assert.Equal(0, KeyAlgorithmPolicy.DetectKeySize(keys.Public));
        Assert.Equal(curve, KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Public));
        Assert.Equal(curve, KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(keys.Private));
        Assert.Equal(curve, SignatureAlgorithm.ForPublicKey(keys.Public).Name);
        Assert.Equal(curve, SignatureAlgorithm.FromName(curve).Name);
        Assert.Equal(curve, CertificateUtil.NormalizeSigAlgName(curve));
        Assert.True(KeyAlgorithmPolicy.IsAllowedPublicKey(keys.Public, out var description));
        Assert.Equal(curve, description);
        KeyAlgorithmPolicy.EnsureSubjectKeyAllowed(keys.Public);
        Assert.Contains(curve, KeyAlgorithmPolicy.AllowedPublicKeysText);

        // Seeded into every list a profile is created with.
        Assert.Contains(curve, KeyAlgorithmPolicy.SeededKeyAlgorithms);
        Assert.Contains(curve, KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms);
        Assert.Contains(curve, KeyAlgorithmPolicy.SeededSignatureAlgorithms);
        // The key a CA holds is not RSA, which is all the SCEP rule asks; it names the curve.
        Assert.True(ProtocolCompatibility.IsNonRsa(curve));
        Assert.Contains($"its key is {curve}", ProtocolCompatibility.RefusalForEnabling("SCEP", curve));
        foreach (var protocol in new[] { "EST", "CMP", "ACME", "OCSP", "MSAE" })
            Assert.Empty(ProtocolCompatibility.Advisories(protocol, curve));
    }

    [Theory]
    [MemberData(nameof(Spellings))]
    public void The_request_and_issuance_checks_take_the_curve_with_no_size(string curve, string spelledAs)
    {
        using var db = InMemoryDbContextFactory.Create();
        var validation = new IssuanceValidationService(db, NullLogger<IssuanceValidationService>.Instance);
        var lists = new CertProfileEntity
        {
            Name = "seeded",
            AllowedKeyAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms),
            AllowedKeySizes = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeySizes),
            AllowedSignatureAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededSignatureAlgorithms),
            ExtendedKeyUsages = "[]",
        };
        var signing = new SigningProfileEntity { Name = "seeded", AllowedAlgorithms = System.Text.Json.JsonSerializer.Serialize(KeyAlgorithmPolicy.SeededKeyAlgorithms) };

        Assert.True(validation.IsKeySizeIgnored(spelledAs));
        Assert.True(validation.IsSignatureAlgorithmCompatible(spelledAs, curve));
        Assert.False(validation.IsSignatureAlgorithmCompatible(spelledAs, "SHA256withECDSA"));
        Assert.False(validation.IsSignatureAlgorithmCompatible(spelledAs, curve == "Ed25519" ? "Ed448" : "Ed25519"));
        foreach (var size in new[] { "", "256", "Ed25519" })
        {
            Assert.True(validation.IsKeyAlgorithmAndSizeCompatible(spelledAs, size));
            // Submission: the size list of the profile holds RSA sizes and curves only, and is not asked.
            Assert.True(CsrService.IsValidKeyParameters(spelledAs, size, curve, signing, lists));
        }
        validation.ValidateAgainstSigningProfile(spelledAs, curve, signing);

        // A profile that lists one curve refuses the other, by name.
        var other = curve == "Ed25519" ? "Ed448" : "Ed25519";
        signing.AllowedAlgorithms = $"[\"{other}\"]";
        var refused = Assert.ThrowsAny<Exception>(() => validation.ValidateAgainstSigningProfile(spelledAs, curve, signing));
        Assert.Contains(spelledAs, refused.Message);
    }

    /// <summary>What a certificate and a PKCS#10 with the key are displayed and recorded as.</summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public void A_certificate_and_a_request_are_read_with_the_curves_name(string curve)
    {
        var ca = TestCaMaterial.CreateCa($"CN={curve} Display CA", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        var keys = KeyAlgorithmPolicy.GenerateKeyPair(curve, "");
        var leaf = ca.Issue(Org.BouncyCastle.Math.BigInteger.ValueOf(77), "CN=display.acme.test", keys.Public);

        foreach (var cert in new[] { ca.Certificate, leaf })
        {
            var parsed = CertificateUtil.ParseCertificate(cert);
            Assert.Equal(curve, parsed.KeyAlgorithm);
            Assert.True(string.IsNullOrEmpty(parsed.KeySize));
            Assert.Equal(curve, cert.SigAlgName);
        }
        Assert.Equal(curve, ProtocolCompatibility.KeyAlgorithmOf(new CertificateEntity { RawCertificate = ca.Certificate.GetEncoded() }));
        Assert.Equal(curve, ProtocolCompatibility.KeyAlgorithmOf(new CertificateEntity { Pem = CertificateUtil.ConvertDerToPem(leaf.GetEncoded(), "CERTIFICATE") }));
        // A CA with this key has nothing said about it (the advisory is for RSA under 3072).
        Assert.Empty(CaKeyPolicy.Advisories(new CertificateEntity { RawCertificate = ca.Certificate.GetEncoded(), Pem = CertificateUtil.ConvertDerToPem(ca.Certificate.GetEncoded(), "CERTIFICATE") }));

        var csr = new Pkcs10CertificationRequest(new Asn1SignatureFactory(curve, keys.Private, new SecureRandom()),
            new X509Name("CN=display.acme.test"), keys.Public, null);
        using var sw = new StringWriter();
        new PemWriter(sw).WriteObject(csr);
        var request = CertificateUtil.ParseCsr(sw.ToString());
        Assert.Equal(curve, request.KeyAlgorithm);
        Assert.Equal(string.Empty, request.KeySize);
        Assert.Equal(curve, request.SignatureAlgorithm);
        var response = CertificateUtil.ParseCsrDetailed(sw.ToString());
        Assert.Equal(curve, response.KeyAlgorithm);
        Assert.Equal(curve, response.SignatureAlgorithm);
        Assert.True(string.IsNullOrEmpty(response.KeySize));
    }

    /// <summary>
    /// The journal with an EdDSA system key: the checkpoint key is of the same curve, the key
    /// block the system key signs over it verifies, and a signature under another name does not.
    /// </summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public void The_journal_signs_and_verifies_with_an_eddsa_system_key(string curve)
    {
        var system = KeyAlgorithmPolicy.GenerateKeyPair(curve, "");
        var checkpoint = SignerJournalKeys.Generate(system.Public);
        AssertKeyType(curve, checkpoint.Public);
        Assert.True(JournalSignatures.IsKnownAlgorithm(curve));
        Assert.True(JournalSignatures.IsKnownAlgorithm(curve.ToUpperInvariant()));

        var systemKey = new HandleJournalKey(new SoftwarePrivateKeyHandle(system.Private), system.Public);
        Assert.Equal(curve, systemKey.Algorithm);
        var checkpointSpki = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(checkpoint.Public).GetDerEncoded();
        var block = JournalSignatures.MakeKeyBlock("instance-1", checkpointSpki, systemKey);

        Assert.True(JournalSignatures.VerifyKeyBlock(block, "instance-1", systemKey.PublicKey));
        Assert.False(JournalSignatures.VerifyKeyBlock(block, "instance-2", systemKey.PublicKey));
        var message = JournalSignatures.CheckpointKeyMessage("instance-1", checkpointSpki);
        Assert.False(JournalSignatures.Verify(systemKey.PublicKey, "SHA256withECDSA", message, block.SystemSignature));
        Assert.False(JournalSignatures.Verify(systemKey.PublicKey, curve == "Ed25519" ? "Ed448" : "Ed25519", message, block.SystemSignature));
        var stranger = SubjectPublicKeyInfoFactory.CreateSubjectPublicKeyInfo(KeyAlgorithmPolicy.GenerateKeyPair(curve, "").Public).GetDerEncoded();
        Assert.False(JournalSignatures.Verify(stranger, curve, message, block.SystemSignature));
    }

    /// <summary>A root with an EdDSA key is imported as a trust anchor: the import reads it and judges nothing by key type.</summary>
    [Theory]
    [MemberData(nameof(Curves))]
    public async Task An_eddsa_root_is_imported_as_a_trust_anchor(string curve)
    {
        using var db = InMemoryDbContextFactory.Create();
        var root = TestCaMaterial.CreateCa($"CN={curve} External Root, O=Elsewhere", KeyAlgorithmPolicy.GenerateKeyPair(curve, ""));
        var service = new TrustAnchorService(db, new TestKeystore(), NullLogger<TrustAnchorService>.Instance);

        var imported = await service.ImportAsync(CertificateUtil.ConvertDerToPem(root.Certificate.GetEncoded(), "CERTIFICATE"), "external", null, null, "tester");

        Assert.Equal(root.SubjectDn, new X509Name(imported.SubjectDN).ToString());
        var stored = Assert.Single(db.TrustAnchors);
        Assert.True(PublicKeyEquality.Same(root.Certificate.GetPublicKey(), CertificateUtil.ParseFromPem(stored.Pem).GetPublicKey()));
    }
}
