using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using ModularCA.Core.Services;
using ModularCA.Core.Services.Est;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Signing.Kem;
using ModularCA.Shared.Utils;
using ModularCA.Tests.Roles;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Pkcs;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pkcs;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Xunit;
using X509Certificate = Org.BouncyCastle.X509.X509Certificate;

namespace ModularCA.Tests.PostQuantum.Kem;

/// <summary>
/// What an ML-KEM key is to the product's key and signature seam: a subject key of an encryption
/// certificate and nothing else. It is named, counted as post-quantum, written to PKCS#12 in the
/// modern form, and refused, cleanly, everywhere it would have to sign.
/// </summary>
public sealed class MlKemSeamTests
{
    private static readonly AsymmetricCipherKeyPair Kem768 = MlKem.GenerateKeyPair("ML-KEM-768");
    private static readonly AsymmetricCipherKeyPair MlDsa65 = KeyAlgorithmPolicy.GenerateKeyPair("ML-DSA-65", "");

    [Fact]
    public void The_three_parameter_sets_are_named_by_their_oids()
    {
        Assert.Equal(["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"], MlKem.Names);
        Assert.Equal("2.16.840.1.101.3.4.4.1", MlKem.OidOf("ML-KEM-512"));
        Assert.Equal("2.16.840.1.101.3.4.4.2", MlKem.OidOf("ml-kem-768"));
        Assert.Equal("2.16.840.1.101.3.4.4.3", MlKem.OidOf("ML-KEM-1024"));
        Assert.Equal("ML-KEM-1024", MlKem.NameOfOid("2.16.840.1.101.3.4.4.3"));
        Assert.Null(MlKem.NameOfOid("2.16.840.1.101.3.4.3.18"));
        Assert.Throws<ArgumentException>(() => MlKem.ParametersOf("ML-KEM-2048"));
        Assert.Throws<ArgumentException>(() => MlKem.GenerateKeyPair("ML-KEM"));
    }

    /// <summary>Key sizes, ciphertext sizes and the shared secret length FIPS 203 fixes.</summary>
    [Theory]
    [InlineData("ML-KEM-512", 800, 1632, 768)]
    [InlineData("ML-KEM-768", 1184, 2400, 1088)]
    [InlineData("ML-KEM-1024", 1568, 3168, 1568)]
    public void A_generated_key_pair_has_the_sizes_of_its_set_and_round_trips_a_secret(string name, int publicLength, int privateLength, int ciphertextLength)
    {
        var pair = MlKem.GenerateKeyPair(name);
        var publicKey = Assert.IsType<MLKemPublicKeyParameters>(pair.Public);
        var privateKey = Assert.IsType<MLKemPrivateKeyParameters>(pair.Private);

        Assert.Equal(publicLength, publicKey.GetEncoded().Length);
        Assert.Equal(privateLength, privateKey.GetEncoded().Length);
        Assert.Equal(MlKem.SeedLength, privateKey.GetSeed().Length);
        var (ciphertext, secret) = MlKem.Encapsulate(publicKey);
        Assert.Equal(ciphertextLength, ciphertext.Length);
        Assert.Equal(MlKem.SharedSecretLength, secret.Length);
        Assert.Equal(secret, MlKem.Decapsulate(privateKey, ciphertext));
        Assert.NotEqual(secret, MlKem.Encapsulate(publicKey).SharedSecret);
        var otherSet = name == "ML-KEM-512" ? "ML-KEM-1024" : "ML-KEM-512";
        Assert.Throws<ArgumentException>(() => MlKem.Decapsulate((MLKemPrivateKeyParameters)MlKem.GenerateKeyPair(otherSet).Private, ciphertext));
    }

    // ---- The policy ----------------------------------------------------------------------

    /// <summary>
    /// The predicates the subject-key paths ask, and the unchanged <c>IsAllowed</c> and
    /// <c>GenerateKeyPair</c> that CA creation, the signer, infrastructure keys, Web TLS and
    /// bootstrap ask, which go on refusing an ML-KEM name.
    /// </summary>
    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ml-kem-1024")]
    public void An_ml_kem_name_is_a_subject_key_only(string name)
    {
        Assert.True(KeyAlgorithmPolicy.IsKeyEstablishmentOnly(name));
        Assert.True(KeyAlgorithmPolicy.IsAllowedSubjectKey(name, null));
        Assert.True(KeyAlgorithmPolicy.IsAllowedSubjectKey(name, name));
        Assert.False(KeyAlgorithmPolicy.IsAllowed(name, (string?)null));
        Assert.False(KeyAlgorithmPolicy.IsAllowed(name, 768));
        Assert.Throws<ArgumentException>(() => KeyAlgorithmPolicy.GenerateKeyPair(name, name));
        Assert.Throws<ArgumentException>(() => KeyGenerationUtil.GenerateKeyPair(name, name));
        Assert.IsType<MLKemPrivateKeyParameters>(KeyAlgorithmPolicy.GenerateSubjectKeyPair(name, "").Private);

        var refusal = Assert.Throws<ArgumentException>(() => KeyAlgorithmPolicy.ResolveSignatureAlgorithm(name, null));
        Assert.Contains("does not sign", refusal.Message);
    }

    [Theory]
    [InlineData("ML-KEM")]
    [InlineData("ML-DSA-65")]
    [InlineData("RSA")]
    [InlineData("MLDSA65-ECDSA-P384-SHA512")]
    [InlineData(null)]
    public void No_other_name_is_key_establishment_only(string? name)
        => Assert.False(KeyAlgorithmPolicy.IsKeyEstablishmentOnly(name));

    [Fact]
    public void An_ml_kem_public_key_is_allowed_as_a_subject_key_and_named_by_its_set()
    {
        Assert.True(KeyAlgorithmPolicy.IsAllowedPublicKey(Kem768.Public, out var description));
        Assert.Equal("ML-KEM-768", description);
        KeyAlgorithmPolicy.EnsureSubjectKeyAllowed(Kem768.Public);
        Assert.Equal("ML-KEM-768", KeyAlgorithmPolicy.DetectKeyAlgorithm(Kem768.Public));
        Assert.Equal("ML-KEM-768", KeyAlgorithmPolicy.DetectKeyAlgorithm(Kem768.Private));
        Assert.True(KeyAlgorithmPolicy.IsKeyEstablishmentOnly(Kem768.Public));
        Assert.False(KeyAlgorithmPolicy.IsKeyEstablishmentOnly(MlDsa65.Public));
        Assert.Contains("ML-KEM-768", KeyAlgorithmPolicy.AllowedPublicKeysText);
        Assert.Contains("does not sign", Assert.Throws<NotSupportedException>(() => KeyAlgorithmPolicy.ResolveSignatureAlgorithmForKey(Kem768.Public)).Message);
    }

    /// <summary>Nothing seeds ML-KEM: no seeded list names it.</summary>
    [Fact]
    public void No_seeded_list_names_ml_kem()
    {
        foreach (var list in new[]
        {
            KeyAlgorithmPolicy.SeededKeyAlgorithms, KeyAlgorithmPolicy.SeededEndEntityKeyAlgorithms,
            KeyAlgorithmPolicy.SeededSignatureAlgorithms, KeyAlgorithmPolicy.SeededKeySizes,
        })
            Assert.DoesNotContain(list, name => name.Contains("KEM", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("ML-KEM-512")]
    [InlineData("ML-KEM-768")]
    [InlineData("ML-KEM-1024")]
    public void An_ml_kem_key_is_counted_as_post_quantum(string name)
    {
        Assert.Equal(AlgorithmFamily.PostQuantum, AlgorithmFamily.OfName(name));
        Assert.Equal(AlgorithmFamily.PostQuantum, AlgorithmFamily.OfKey(MlKem.GenerateKeyPair(name).Public));
        Assert.Equal(name, AlgorithmFamily.Describe(MlKem.GenerateKeyPair(name).Public));
    }

    // ---- Key usage -----------------------------------------------------------------------

    /// <summary>A KEM key keeps keyEncipherment and loses every other bit (RFC 9935 section 5).</summary>
    [Fact]
    public void An_ml_kem_key_keeps_key_encipherment_and_nothing_else()
    {
        var all = SubjectKeyUsageRules.AllUsages;
        Assert.Equal(all & ~KeyUsage.KeyEncipherment, SubjectKeyUsageRules.UnusableMask(Kem768.Public));
        Assert.Equal(all & ~KeyUsage.KeyEncipherment, SubjectKeyUsageRules.UnusableMaskForAlgorithm("ML-KEM-1024"));

        var kept = SubjectKeyUsageRules.ForSubjectKey(false, Kem768.Public,
            KeyUsage.DigitalSignature | KeyUsage.KeyEncipherment | KeyUsage.DataEncipherment | KeyUsage.KeyAgreement,
            ["digitalSignature", "keyEncipherment", "dataEncipherment", "keyAgreement"], out var removed);
        Assert.Equal(KeyUsage.KeyEncipherment, kept);
        Assert.Equal(KeyUsage.DigitalSignature | KeyUsage.DataEncipherment | KeyUsage.KeyAgreement, removed);
        Assert.Equal(KeyUsage.KeyEncipherment, SubjectKeyUsageRules.ForSubjectKey(false, Kem768.Public, KeyUsage.KeyEncipherment, ["keyEncipherment"], out _));
    }

    [Theory]
    [InlineData(KeyUsage.DigitalSignature, "digitalSignature")]
    [InlineData(KeyUsage.DataEncipherment | KeyUsage.KeyAgreement, "dataEncipherment, keyAgreement")]
    [InlineData(0, "none")]
    public void A_profile_without_key_encipherment_refuses_an_ml_kem_key_and_says_what_to_add(int flags, string named)
    {
        var names = named == "none" ? Array.Empty<string>() : named.Split(", ");
        var refusal = Assert.Throws<ConfigurationValidationException>(() => SubjectKeyUsageRules.ForSubjectKey(false, Kem768.Public, flags, names, out _));
        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, refusal.Code);
        Assert.Contains("ML-KEM-768", refusal.Message);
        Assert.Contains($"({named})", refusal.Message);
        Assert.Equal("Add keyEncipherment to the certificate profile's key usages. The certificate will carry it and no other key usage.", refusal.Remediation);
    }

    [Theory]
    [InlineData("1.3.6.1.5.5.7.3.1", "serverAuth")]
    [InlineData("1.3.6.1.5.5.7.3.2", "clientAuth")]
    [InlineData("1.3.6.1.5.5.7.3.3", "codeSigning")]
    [InlineData("1.3.6.1.5.5.7.3.8", "timeStamping")]
    [InlineData("1.3.6.1.5.5.7.3.9", "OCSPSigning")]
    [InlineData("1.3.6.1.4.1.311.20.2.2", "smartcardLogon")]
    public void A_signing_extended_usage_refuses_an_ml_kem_key_and_says_what_to_remove(string oid, string name)
    {
        var refusal = Assert.Throws<ConfigurationValidationException>(
            () => SubjectKeyUsageRules.EnsureExtendedUsagesFitKey(false, Kem768.Public, ["1.3.6.1.5.5.7.3.4", oid]));
        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, refusal.Code);
        Assert.Contains($"{name} ({oid})", refusal.Message);
        Assert.StartsWith($"Remove {name} ({oid}) from the certificate profile's extended key usages.", refusal.Remediation);

        // The same usages on a signature key, and emailProtection on a KEM key, are fine.
        SubjectKeyUsageRules.EnsureExtendedUsagesFitKey(false, MlDsa65.Public, [oid]);
        SubjectKeyUsageRules.EnsureExtendedUsagesFitKey(false, Kem768.Public, ["1.3.6.1.5.5.7.3.4", "1.3.6.1.4.1.99999.1"]);
        SubjectKeyUsageRules.EnsureExtendedUsagesFitKey(false, Kem768.Public, []);
    }

    [Fact]
    public void A_profile_s_fit_for_an_ml_kem_key_is_judged_key_usages_first()
    {
        Assert.Null(SubjectKeyUsageRules.KeyEstablishmentProfileRefusal("ML-KEM-768", KeyUsage.KeyEncipherment, ["keyEncipherment"], ["1.3.6.1.5.5.7.3.4"]));
        Assert.Contains("do not include keyEncipherment",
            SubjectKeyUsageRules.KeyEstablishmentProfileRefusal("ML-KEM-768", KeyUsage.DigitalSignature, ["digitalSignature"], ["1.3.6.1.5.5.7.3.1"])!.Message);
        Assert.Contains("serverAuth",
            SubjectKeyUsageRules.KeyEstablishmentProfileRefusal("ML-KEM-768", KeyUsage.KeyEncipherment, ["keyEncipherment"], ["1.3.6.1.5.5.7.3.1"])!.Message);
    }

    [Fact]
    public void A_ca_certificate_over_an_ml_kem_key_is_refused()
    {
        var refusal = Assert.Throws<ConfigurationValidationException>(() => CaCertificateRules.EnsureCaKeyCanSign(true, Kem768.Public));
        Assert.Equal(ErrorCodes.KeyUsageUnusableForKey, refusal.Code);
        Assert.Contains("cannot certify an ML-KEM key", refusal.Message);
        CaCertificateRules.EnsureCaKeyCanSign(false, Kem768.Public);
        CaCertificateRules.EnsureCaKeyCanSign(true, MlDsa65.Public);
    }

    // ---- Signing and requests ------------------------------------------------------------

    [Fact]
    public void An_ml_kem_key_is_refused_as_a_signer_before_anything_is_signed()
    {
        var refusal = Assert.Throws<InvalidKeyException>(() => new PrivateKeySignatureFactory(SignatureAlgorithm.FromName("ML-DSA-65"), Kem768.Private));
        Assert.Contains("ML-KEM-768", refusal.Message);
        Assert.Throws<InvalidKeyException>(() => CertificationRequests.CreateSelfSigned(SignatureAlgorithm.FromName("ML-DSA-65"), new X509Name("CN=kem.example.test"), Kem768, null));
        Assert.Throws<InvalidKeyException>(() => SignatureVerification.VerifyRaw("ML-DSA-65", Kem768.Public, [1, 2, 3], [4, 5, 6]));
    }

    /// <summary>A PKCS#10 over an ML-KEM key, signed by another key that verifies.</summary>
    internal static Pkcs10CertificationRequest KemRequest(AsymmetricCipherKeyPair kem, AsymmetricCipherKeyPair signer, string commonName = "kem.example.test")
        => CertificationRequests.Create(PrivateKeySignatureFactory.ForKey(signer.Private), new X509Name($"CN={commonName}"), kem.Public, null);

    /// <summary>The request's signature is a good ML-DSA signature; the key it asks to certify cannot have made it.</summary>
    [Fact]
    public void A_request_over_an_ml_kem_key_does_not_verify_and_does_not_throw()
    {
        var request = KemRequest(Kem768, MlDsa65);

        Assert.True(SignatureVerification.AsksToCertifyKeyThatCannotSign(request));
        Assert.False(SignatureVerification.VerifyRequest(request));
        Assert.True(SignatureVerification.VerifyRaw(request.SignatureAlgorithm, MlDsa65.Public,
            request.GetCertificationRequestInfo().GetDerEncoded(), request.GetSignatureOctets()));
        Assert.False(SignatureVerification.AsksToCertifyKeyThatCannotSign(CertificationRequests.CreateSelfSigned(
            SignatureAlgorithm.FromName("ML-DSA-65"), new X509Name("CN=x"), MlDsa65, null)));
    }

    [Fact]
    public void Reading_a_request_over_an_ml_kem_key_is_refused_with_its_own_code()
    {
        var pem = CompositeLane.Pem(KemRequest(Kem768, MlDsa65));

        var parse = Assert.Throws<InvalidRequestException>(() => CertificateUtil.ParseCsr(pem));
        Assert.Equal(ErrorCodes.CsrKeyCannotSign, parse.Code);
        Assert.Equal("MCA-REQ-006", parse.Code);
        Assert.Equal("The CSR asks to certify an ML-KEM-768 key. An ML-KEM key cannot sign, so a CSR cannot prove possession of it. "
            + "Request an ML-KEM certificate from the console or the API with a key the CA generates.", parse.Message);
        Assert.Equal(ErrorCodes.CsrKeyCannotSign, Assert.Throws<InvalidRequestException>(() => CertificateUtil.ParseSignedCsr(pem)).Code);

        // The console's preview names the key and says why it is not valid.
        var preview = CertificateUtil.ParseCsrDetailed(pem);
        Assert.False(preview.Valid);
        Assert.Equal("ML-KEM-768", preview.KeyAlgorithm);
        Assert.Contains(parse.Message, preview.ValidationErrors);
    }

    [Fact]
    public void A_stored_request_over_an_ml_kem_key_is_refused_at_issuance_with_its_own_code()
    {
        var refusal = Assert.Throws<InvalidRequestException>(() => CertificateIssuanceService.EnsureRequestSignedByItsKey(KemRequest(Kem768, MlDsa65)));
        Assert.Equal(ErrorCodes.CsrKeyCannotSign, refusal.Code);
        CertificateIssuanceService.EnsureRequestSignedByItsKey(CertificationRequests.CreateSelfSigned(SignatureAlgorithm.FromName("ML-DSA-65"), new X509Name("CN=x"), MlDsa65, null));
    }

    // ---- PKCS#12 -------------------------------------------------------------------------

    /// <summary>A self-signed-looking certificate over <paramref name="subject"/>, issued by the ML-DSA key of the tests.</summary>
    internal static X509Certificate CertificateFor(AsymmetricKeyParameter subject, string commonName = "kem.example.test")
    {
        var generator = new X509V3CertificateGenerator();
        generator.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.ValueOf(7));
        generator.SetIssuerDN(new X509Name("CN=Issuing ML-DSA"));
        generator.SetSubjectDN(new X509Name($"CN={commonName}"));
        generator.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        generator.SetNotAfter(DateTime.UtcNow.AddDays(30));
        generator.SetSubjectPublicKeyInfo(KeyCodec.SubjectPublicKeyInfoOf(subject));
        generator.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(KeyUsage.KeyEncipherment));
        return generator.Generate(PrivateKeySignatureFactory.ForKey(MlDsa65.Private));
    }

    /// <summary>
    /// The modern form (PBES2 with AES-256, an HMAC-SHA-256 MAC), the key in the seed form RFC 9935
    /// recommends, read back by the product and opened by .NET.
    /// </summary>
    [Fact]
    public void Pkcs12_writes_an_ml_kem_key_in_the_modern_form_with_its_seed()
    {
        var certificate = CertificateFor(Kem768.Public);

        var file = Pkcs12Codec.Write("kem", Kem768.Private, [certificate], "correct horse battery");

        var pfx = Pfx.GetInstance(Asn1Object.FromByteArray(file));
        Assert.Equal(Org.BouncyCastle.Asn1.Nist.NistObjectIdentifiers.IdSha256, pfx.MacData!.Mac.DigestAlgorithm.Algorithm);
        var read = Pkcs12Codec.Read(file, "correct horse battery");
        var key = Assert.IsType<MLKemPrivateKeyParameters>(read.PrivateKey);
        Assert.Equal(((MLKemPrivateKeyParameters)Kem768.Private).GetEncoded(), key.GetEncoded());
        Assert.Equal(MLKemPrivateKeyParameters.Format.SeedOnly, key.PreferredFormat);
        Assert.Equal(certificate, read.Chain[0]);
        Assert.Throws<IOException>(() => Pkcs12Codec.Read(file, "wrong password"));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("kem", Kem768.Private, [CertificateFor(MlKem.GenerateKeyPair("ML-KEM-768").Public)], "correct horse battery"));
        Assert.Throws<ArgumentException>(() => Pkcs12Codec.Write("kem", Kem768.Private, [certificate], ""));

        var info = System.Security.Cryptography.Pkcs.Pkcs12Info.Decode(file, out _);
        foreach (var safe in info.AuthenticatedSafe)
            if (safe.ConfidentialityMode == System.Security.Cryptography.Pkcs.Pkcs12ConfidentialityMode.Password)
                safe.Decrypt("correct horse battery");
        var bag = info.AuthenticatedSafe.SelectMany(s => s.GetBags()).OfType<System.Security.Cryptography.Pkcs.Pkcs12ShroudedKeyBag>().Single();
        Assert.True(info.VerifyMac("correct horse battery"));
        var pkcs8 = System.Security.Cryptography.Pkcs.Pkcs8PrivateKeyInfo.DecryptAndDecode("correct horse battery", bag.EncryptedPkcs8PrivateKey, out _);
        Assert.Equal("2.16.840.1.101.3.4.4.2", pkcs8.AlgorithmId.Value);
        // The seed form: [0] IMPLICIT OCTET STRING of 64 bytes.
        Assert.Equal(66, pkcs8.PrivateKeyBytes.Length);
        Assert.Equal(0x80, pkcs8.PrivateKeyBytes.Span[0]);
    }

    // ---- Client certificates -------------------------------------------------------------

    private static X509Certificate2 DotNetCertificate(X509Certificate certificate) => X509CertificateLoader.LoadCertificate(certificate.GetEncoded());

    [Fact]
    public async Task An_ml_kem_certificate_is_refused_as_a_tls_client_certificate_by_every_gate()
    {
        using var kemCertificate = DotNetCertificate(CertificateFor(Kem768.Public));
        using var anchor = DotNetCertificate(CertificateFor(MlDsa65.Public, "anchor"));
        var expected = "The client certificate's key is ML-KEM-768, which cannot sign, so it cannot authenticate a TLS client or sign in.";
        Assert.Equal(expected, KeyAlgorithmPolicy.ClientCertificateKeyRefusal(kemCertificate));
        Assert.Null(KeyAlgorithmPolicy.ClientCertificateKeyRefusal(anchor));

        Assert.False(MtlsHandshakeValidator.IsTrusted(kemCertificate, [anchor], null, out var handshake));
        Assert.Equal(expected, handshake);
        Assert.False(EstClientCertValidator.IsIssuedByEstCa(kemCertificate, [anchor], null, out var est));
        Assert.Equal(expected, est);

        var validator = ApiAssembly.TypeNamed("ModularCA.API.Services.MtlsChainValidator");
        object?[] arguments = [kemCertificate, anchor, false, null];
        Assert.False((bool)validator.GetMethod("ValidateAgainstCa", BindingFlags.Public | BindingFlags.Static)!.Invoke(null, arguments)!);
        Assert.Equal(expected, arguments[3]);
        using var db = ModularCA.Tests.TestUtils.InMemoryDbContextFactory.Create();
        var credential = (Task<bool>)validator.GetMethod("ValidateAgainstCredentialCaAsync", BindingFlags.Public | BindingFlags.Static)!
            .Invoke(null, [db, Guid.NewGuid(), kemCertificate, true, CancellationToken.None])!;
        Assert.False(await credential);
    }
}
