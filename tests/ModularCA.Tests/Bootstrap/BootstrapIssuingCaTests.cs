using System.Text;
using ModularCA.Bootstrap;
using ModularCA.Shared.Entities;
using ModularCA.Shared.Errors;
using ModularCA.Shared.Models;
using ModularCA.Shared.Models.Setup;
using ModularCA.Shared.Signing;
using ModularCA.Shared.Utils;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;
using Xunit;

namespace ModularCA.Tests.Bootstrap;

/// <summary>
/// The Issuing CA certificate setup makes under the root (<see cref="BootstrapIssuingCa"/>): its
/// fields for each kind of root with the key that follows it, its validity against the root's,
/// its timestamp signer and OCSP responder, the refusals made before any setup work, the plans of
/// a wizard request and a bootstrap.yaml, and the keystore entries its keys go into.
/// </summary>
public sealed class BootstrapIssuingCaTests
{
    internal const string BaseUrl = "http://ca.example.test:8080";

    /// <summary>A self-signed root as setup makes it: CN, O (Example unless named), C=US.</summary>
    internal static (X509Certificate Certificate, AsymmetricKeyParameter Key) Root(string algorithm, int keySize,
        string commonName = "Example CA R1", int years = 10, string organization = "Example")
    {
        var (certificate, key, _) = BootstrapCertCreator.CreateSelfSignedCertificate(new CertificateRequestModel
        {
            CommonName = commonName,
            Organization = organization,
            Country = "US",
            KeyAlgorithm = algorithm,
            KeySize = keySize,
            NotBefore = DateTime.UtcNow,
            NotAfter = DateTime.UtcNow.AddYears(years),
            IsCA = true,
            KeyUsages = ["Digital Signature", "Key Certificate Signing", "CRL Signing"],
            ExtendedKeyUsages = [],
        });
        return (certificate, key);
    }

    /// <summary>Makes the Issuing CA whose key follows the root's, as a request that names no key gets it.</summary>
    internal static IssuingCaMaterial IssuingUnder((X509Certificate Certificate, AsymmetricKeyParameter Key) root, string rootAlgorithm, int rootKeySize,
        string name = "Example CA R1 S1", string? baseUrl = BaseUrl, int validityYears = 10, bool pqcOnly = false)
    {
        var (algorithm, keySize) = KeyFamilyDefaults.IssuingCaKey(rootAlgorithm, rootKeySize);
        return BootstrapIssuingCa.Create(new IssuingCaPlan(name, algorithm, keySize, validityYears),
            root.Certificate, root.Key, "example-ca-r1", baseUrl, pqcOnly);
    }

    public static TheoryData<string, int, string, int> Roots() => new()
    {
        { "ECDSA", 384, "ECDSA", 384 },
        { "RSA", 3072, "RSA", 3072 },
        { "Ed25519", 0, "Ed25519", 0 },
        { "ML-DSA-65", 0, "ML-DSA-65", 0 },
        { "SLH-DSA-SHA2-128F", 0, "ML-DSA-65", 0 },
        { "MLDSA65-ECDSA-P384-SHA512", 0, "MLDSA65-ECDSA-P384-SHA512", 0 },
    };

    private static bool Critical(X509Certificate certificate, Org.BouncyCastle.Asn1.DerObjectIdentifier oid)
        => certificate.GetCriticalExtensionOids().Contains(oid.Id);

    private static string ExtensionText(X509Certificate certificate, Org.BouncyCastle.Asn1.DerObjectIdentifier oid)
        => Encoding.ASCII.GetString(certificate.GetExtensionValue(oid).GetOctets());

    [Theory]
    [MemberData(nameof(Roots))]
    public void The_issuing_ca_under_each_root_has_the_fields_setup_promises(string rootAlgorithm, int rootKeySize, string expectedAlgorithm, int expectedKeySize)
    {
        var root = Root(rootAlgorithm, rootKeySize);
        var issuing = IssuingUnder(root, rootAlgorithm, rootKeySize);
        var certificate = issuing.Certificate;
        var now = DateTime.UtcNow;

        var chain = ManagedChainValidator.Validate(certificate, root.Certificate, null, now, null, true);
        Assert.True(chain.IsValid, chain.Reason);

        Assert.Equal(KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyAlgorithmPolicy.GenerateKeyPair(expectedAlgorithm, expectedKeySize).Public),
            KeyAlgorithmPolicy.DetectKeyAlgorithm(KeyCodec.PublicKeyOf(certificate)));
        Assert.Equal(KeyAlgorithmPolicy.DetectKeySize(KeyAlgorithmPolicy.GenerateKeyPair(expectedAlgorithm, expectedKeySize).Public),
            KeyAlgorithmPolicy.DetectKeySize(KeyCodec.PublicKeyOf(certificate)));

        Assert.Equal(root.Certificate.SubjectDN.GetEncoded(), certificate.IssuerDN.GetEncoded());
        Assert.Equal(["Example CA R1 S1"], certificate.SubjectDN.GetValueList(X509Name.CN));
        Assert.Equal(["Example"], certificate.SubjectDN.GetValueList(X509Name.O));
        Assert.Equal(["US"], certificate.SubjectDN.GetValueList(X509Name.C));

        Assert.Equal(0, certificate.GetBasicConstraints());
        Assert.True(Critical(certificate, X509Extensions.BasicConstraints));
        Assert.True(Critical(certificate, X509Extensions.KeyUsage));
        var usage = certificate.GetKeyUsage();
        Assert.True(usage[0] && usage[5] && usage[6]);
        Assert.False(usage[1] || usage[2] || usage[3] || usage[4] || usage[7] || usage[8]);
        Assert.Null(certificate.GetExtendedKeyUsage());
        Assert.Null(certificate.GetExtensionValue(X509Extensions.NameConstraints));
        Assert.Null(certificate.GetExtensionValue(X509Extensions.CertificatePolicies));

        var authorityKeyId = AuthorityKeyIdentifier.GetInstance(X509ExtensionUtilities.FromExtensionValue(
            certificate.GetExtensionValue(X509Extensions.AuthorityKeyIdentifier))).KeyIdentifier.GetOctets();
        var rootKeyId = SubjectKeyIdentifier.GetInstance(X509ExtensionUtilities.FromExtensionValue(
            root.Certificate.GetExtensionValue(X509Extensions.SubjectKeyIdentifier))).GetKeyIdentifier();
        Assert.Equal(rootKeyId, authorityKeyId);
        Assert.NotNull(certificate.GetExtensionValue(X509Extensions.SubjectKeyIdentifier));

        Assert.Contains($"{BaseUrl}/crl/example-ca-r1", ExtensionText(certificate, X509Extensions.CrlDistributionPoints));
        var access = ExtensionText(certificate, X509Extensions.AuthorityInfoAccess);
        Assert.Contains($"{BaseUrl}/ocsp", access);
        Assert.Contains($"{BaseUrl}/ca/example-ca-r1", access);
        Assert.False(Critical(certificate, X509Extensions.CrlDistributionPoints));

        Assert.True(certificate.NotBefore >= root.Certificate.NotBefore);
        Assert.True(certificate.NotAfter <= root.Certificate.NotAfter.AddMinutes(-5));

        // Its timestamp signer and OCSP responder chain through it to the root.
        var tsa = ManagedChainValidator.Validate(issuing.TsaCertificate, root.Certificate, [certificate], now, "1.3.6.1.5.5.7.3.8", false);
        Assert.True(tsa.IsValid, tsa.Reason);
        var ocsp = ManagedChainValidator.Validate(issuing.OcspCertificate, root.Certificate, [certificate], now, "1.3.6.1.5.5.7.3.9", false);
        Assert.True(ocsp.IsValid, ocsp.Reason);
        Assert.Equal(certificate.SubjectDN.GetEncoded(), issuing.TsaCertificate.IssuerDN.GetEncoded());
        Assert.Equal(["Example CA R1 S1 TSA"], issuing.TsaCertificate.SubjectDN.GetValueList(X509Name.CN));
        Assert.Equal(["Example CA R1 S1 OCSP Responder"], issuing.OcspCertificate.SubjectDN.GetValueList(X509Name.CN));
    }

    [Fact]
    public void With_plain_http_off_the_certificate_carries_no_distribution_point_or_access_information()
    {
        var root = Root("ECDSA", 384);
        var issuing = IssuingUnder(root, "ECDSA", 384, baseUrl: null);

        Assert.Null(issuing.Certificate.GetExtensionValue(X509Extensions.CrlDistributionPoints));
        Assert.Null(issuing.Certificate.GetExtensionValue(X509Extensions.AuthorityInfoAccess));
    }

    [Fact]
    public void Post_quantum_roots_give_post_quantum_keys_and_signatures_throughout()
    {
        foreach (var (algorithm, size) in new[] { ("ML-DSA-65", 0), ("SLH-DSA-SHA2-128F", 0), ("MLDSA65-ECDSA-P384-SHA512", 0) })
        {
            var root = Root(algorithm, size);
            var issuing = IssuingUnder(root, algorithm, size, pqcOnly: true);
            foreach (var certificate in new[] { issuing.Certificate, issuing.TsaCertificate, issuing.OcspCertificate })
            {
                Assert.True(PqcOnlyPolicy.IsPostQuantum(KeyCodec.PublicKeyOf(certificate)), $"{algorithm}: {certificate.SubjectDN} key");
                Assert.True(PqcOnlyPolicy.IsSignedPostQuantum(certificate), $"{algorithm}: {certificate.SubjectDN} signature");
            }
        }
    }

    [Fact]
    public void The_validity_is_clamped_to_the_root_at_both_ends()
    {
        var now = new DateTime(2027, 1, 1, 12, 0, 0, DateTimeKind.Utc);

        var (start, end) = BootstrapIssuingCa.Validity(10, now.AddYears(-1), now.AddYears(5), now);
        Assert.Equal(now - CertificateValidityUtil.SkewAllowance, start);
        Assert.Equal(now.AddYears(5).AddMinutes(-5), end);

        var rootStart = now.AddMinutes(-1);
        (start, end) = BootstrapIssuingCa.Validity(3, rootStart, now.AddYears(10), now);
        Assert.Equal(rootStart, start);
        Assert.Equal(rootStart.AddYears(3), end);

        Assert.Throws<ConfigurationValidationException>(() => BootstrapIssuingCa.Validity(10, now.AddYears(-1), now, now));
    }

    [Fact]
    public void A_longer_validity_than_the_roots_ends_five_minutes_before_it()
    {
        var root = Root("ECDSA", 384, years: 3);
        var issuing = IssuingUnder(root, "ECDSA", 384, validityYears: 10);

        Assert.InRange(root.Certificate.NotAfter - issuing.Certificate.NotAfter, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5).Add(TimeSpan.FromSeconds(1)));
    }

    [Fact]
    public void A_name_at_the_label_limit_still_gets_its_timestamp_signer_and_responder()
    {
        var name = "Example Issuing " + new string('x', 47);
        Assert.Equal(63, BootstrapCertCreator.LabelFor(name).Length);
        var root = Root("ECDSA", 384);
        var issuing = IssuingUnder(root, "ECDSA", 384, name: name);

        foreach (var helper in new[] { issuing.TsaCertificate, issuing.OcspCertificate })
        {
            var cn = Assert.Single(helper.SubjectDN.GetValueList(X509Name.CN));
            Assert.True(cn.Length <= 64, cn);
            var chain = ManagedChainValidator.Validate(helper, root.Certificate, [issuing.Certificate], DateTime.UtcNow,
                helper == issuing.TsaCertificate ? "1.3.6.1.5.5.7.3.8" : "1.3.6.1.5.5.7.3.9", false);
            Assert.True(chain.IsValid, chain.Reason);
        }
    }

    // ── Refusals ─────────────────────────────────────────────────────────────────────────

    private static IssuingCaPlan Plan(string name = "Example CA R1 S1", string algorithm = "ECDSA", int keySize = 384, int years = 10)
        => new(name, algorithm, keySize, years);

    [Theory]
    [InlineData("Example CA R1", "root CA")]
    [InlineData("example ca r1", "root CA")]
    [InlineData("Example-CA-R1", "root CA")]
    [InlineData("ModularCA System Signing CA", "system signing CA")]
    [InlineData("System Signing CA", "system signing CA")]
    public void A_name_or_label_another_setup_ca_takes_is_refused(string name, string taker)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(Plan(name), "Example CA R1", pqcOnly: false, "issuingCa."));
        Assert.Equal(ErrorCodes.NameAlreadyTaken, refused.Code);
        Assert.Contains(taker, refused.Message);
    }

    [Theory]
    [InlineData("Space Issuing CA", "reserved prefix")]
    [InlineData("Example, Issuing CA", "comma")]
    [InlineData("   ", "empty")]
    public void A_name_that_cannot_be_used_is_refused(string name, string reason)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(Plan(name), "Example CA R1", pqcOnly: false, "issuingCa."));
        Assert.Contains(reason, refused.Message);
    }

    [Theory]
    [InlineData("RSA", 2048, "at least 3072 bits")]
    [InlineData("Ed448", 0, "Ed448")]
    public void A_key_no_new_ca_may_have_is_refused(string algorithm, int keySize, string reason)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(Plan(algorithm: algorithm, keySize: keySize), "Example CA R1", pqcOnly: false, "issuingCa."));
        Assert.StartsWith("The Issuing CA key:", refused.Message);
        Assert.Contains(reason, refused.Message);
    }

    [Theory]
    [InlineData("issuingCa.", "issuingCa.keyAlgorithm")]
    [InlineData("bootstrap.yaml's IssuingCA.", "bootstrap.yaml's IssuingCA.Algorithm")]
    public void A_classical_key_under_pqc_only_is_refused_naming_the_field(string prefix, string field)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(Plan(algorithm: "ECDSA", keySize: 384), "Example CA R1", pqcOnly: true, prefix));
        Assert.Equal(ErrorCodes.PqcOnlyKeyNotPostQuantum, refused.Code);
        Assert.Contains(field, refused.Message);

        BootstrapIssuingCa.EnsureUsable(Plan(algorithm: "ML-DSA-65", keySize: 0), "Example CA R1", pqcOnly: true, prefix);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(51)]
    public void A_validity_outside_one_to_fifty_years_is_refused(int years)
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapIssuingCa.EnsureUsable(Plan(years: years), "Example CA R1", pqcOnly: false, "issuingCa."));
        Assert.Contains("issuingCa.validityYears", refused.Message);
    }

    [Theory]
    [InlineData("Example CA R1 S1", "Example CA R1")]
    [InlineData("Example Issuing CA 1", "Example Root CA")]
    public void A_name_following_the_root_is_accepted(string name, string root)
    {
        BootstrapIssuingCa.EnsureUsable(Plan(name), root, pqcOnly: false, "issuingCa.", rootValidityYears: 10);
        BootstrapIssuingCa.EnsureUsable(null, root, pqcOnly: true, "issuingCa.");
    }

    [Fact]
    public void A_ca_name_with_a_comma_is_refused_and_every_other_value_is_accepted()
    {
        var refused = Assert.Throws<ConfigurationValidationException>(() =>
            BootstrapCertCreator.EnsureCommonNameUsable("root CA", "Example, Inc. Root CA", "rootCa.commonName"));
        Assert.Contains("root CA's name 'Example, Inc. Root CA' (rootCa.commonName) holds a comma", refused.Message);

        BootstrapCertCreator.EnsureCommonNameUsable("root CA", "Example Inc. Root CA", "rootCa.commonName");
        BootstrapCertCreator.EnsureCommonNameUsable("root CA", "A+B \"Root\" = CA\\1", "rootCa.commonName");
        BootstrapCertCreator.EnsureCommonNameUsable("root CA", null, "rootCa.commonName");
    }

    [Fact]
    public void An_organization_with_a_comma_goes_through_the_root_and_the_issuing_ca_intact()
    {
        var (root, rootKey, _) = BootstrapCertCreator.CreateSelfSignedCertificate(new CertificateRequestModel
        {
            CommonName = "Example Inc. Root CA",
            Organization = "Example, Inc.",
            OrganizationalUnit = "Ops, Infrastructure",
            Locality = "Austin",
            State = "Texas",
            Country = "US",
            KeyAlgorithm = "ECDSA",
            KeySize = 384,
            NotBefore = DateTime.UtcNow,
            NotAfter = DateTime.UtcNow.AddYears(10),
            IsCA = true,
            KeyUsages = ["Digital Signature", "Key Certificate Signing", "CRL Signing"],
            ExtendedKeyUsages = [],
        });
        Assert.Equal(["Example, Inc."], root.SubjectDN.GetValueList(X509Name.O));
        Assert.Equal(["Ops, Infrastructure"], root.SubjectDN.GetValueList(X509Name.OU));

        var name = KeyFamilyDefaults.IssuingCaName("Example, Inc.");
        Assert.Equal("Example Inc. Issuing CA 1", name);
        BootstrapIssuingCa.EnsureUsable(new IssuingCaPlan(name, "ECDSA", 384, 10), "Example Inc. Root CA", false, "issuingCa.", 10);
        var issuing = BootstrapIssuingCa.Create(new IssuingCaPlan(name, "ECDSA", 384, 10), root, rootKey,
            BootstrapIssuingCa.LabelOf(CertificateUtil.ExportCertificateToPem(root)), BaseUrl, false);

        Assert.Equal(["Example, Inc."], issuing.Certificate.SubjectDN.GetValueList(X509Name.O));
        Assert.Equal(root.SubjectDN.GetEncoded(), issuing.Certificate.IssuerDN.GetEncoded());
        Assert.Equal("example-inc-root-ca", BootstrapIssuingCa.LabelOf(CertificateUtil.ExportCertificateToPem(root)));
        Assert.Equal(name, BootstrapCertCreator.CommonNameOfPem(CertificateUtil.ExportCertificateToPem(issuing.Certificate)));
        var chain = ManagedChainValidator.Validate(issuing.TsaCertificate, root, [issuing.Certificate], DateTime.UtcNow, "1.3.6.1.5.5.7.3.8", false);
        Assert.True(chain.IsValid, chain.Reason);

        // Setup finds its rows by the subject as text; the text of each subject is its own.
        Assert.NotEqual(root.SubjectDN.ToString(), issuing.Certificate.SubjectDN.ToString());
        Assert.Contains("Example\\, Inc.", root.SubjectDN.ToString());
    }

    // ── Plans ────────────────────────────────────────────────────────────────────────────

    [Fact]
    public void A_wizard_request_without_the_section_gets_the_default_name_and_the_roots_key()
    {
        var request = new SetupRequest { Organization = new SetupOrganization { Name = "Example" } };
        request.RootCa.Algorithm = "RSA";
        request.RootCa.KeySize = "8192";

        var plan = BootstrapIssuingCa.PlanFrom(request)!;

        Assert.Equal(new IssuingCaPlan("Example Issuing CA 1", "RSA", 4096, 10) { NameDefaulted = true }, plan);
        request.IssuingCa = new SetupIssuingCa { Create = false, CommonName = "ignored" };
        Assert.Null(BootstrapIssuingCa.PlanFrom(request));
    }

    [Fact]
    public void A_wizard_request_that_names_the_issuing_ca_gets_it_as_named()
    {
        var request = new SetupRequest { Organization = new SetupOrganization { Name = "Example" } };
        request.IssuingCa = new SetupIssuingCa { CommonName = "  Example CA R1 S1 ", KeyAlgorithm = "ML-DSA", KeySize = "87", ValidityYears = 5 };

        Assert.Equal(new IssuingCaPlan("Example CA R1 S1", "ML-DSA-87", 87, 5), BootstrapIssuingCa.PlanFrom(request));
    }

    [Fact]
    public void A_bootstrap_file_without_the_section_gets_one_and_create_false_gets_none()
    {
        var path = Path.GetTempFileName();
        try
        {
            File.WriteAllText(path, "CA:\n  Subject:\n    CN: \"Example CA R1\"\n    O: \"Example\"\n  Algorithm: ML-DSA-65\n  KeySize: 0\n");
            var plan = BootstrapIssuingCa.PlanFrom(YamlBootstrapLoader.Load(path))!;
            Assert.Equal(new IssuingCaPlan("Example Issuing CA 1", "ML-DSA-65", 0, 10) { NameDefaulted = true }, plan);

            File.WriteAllText(path, "CA:\n  Subject:\n    CN: \"Example CA R1\"\nIssuingCA:\n  Create: false\n  CN: \"ignored\"\n");
            Assert.Null(BootstrapIssuingCa.PlanFrom(YamlBootstrapLoader.Load(path)));
        }
        finally
        {
            File.Delete(path);
        }
    }

    // ── Keystore entries ─────────────────────────────────────────────────────────────────

    [Fact]
    public void Its_six_keystore_entries_are_three_certificates_and_the_three_keys_that_match_them()
    {
        var root = Root("ECDSA", 384);
        var issuing = IssuingUnder(root, "ECDSA", 384);
        var passes = new Dictionary<string, string> { ["ca-trust.keystore"] = "trust-pass", ["ca-certs.keystore"] = "certs-pass" };

        var entries = BootstrapIssuingCa.KeystoreEntries(issuing, passes);

        Assert.Equal(6, entries.Count);
        var certificates = entries.Where(e => e.Keystore == "ca-trust.keystore").ToList();
        var keys = entries.Where(e => e.Keystore == "ca-certs.keystore").ToList();
        Assert.Equal(3, certificates.Count);
        Assert.Equal(3, keys.Count);
        Assert.All(certificates, e => Assert.Equal("trust-pass", e.SecondaryPass));
        Assert.All(keys, e => Assert.Equal("certs-pass", e.SecondaryPass));

        var parser = new X509CertificateParser();
        Assert.Equal(new[] { issuing.Certificate, issuing.TsaCertificate, issuing.OcspCertificate }.Select(c => c.GetEncoded()),
            certificates.Select(e => e.Payload));
        for (var i = 0; i < keys.Count; i++)
        {
            // Each key signs what its certificate's public key verifies: the pair matches.
            var holder = parser.ReadCertificate(certificates[i].Payload);
            var probe = new X509V3CertificateGenerator();
            probe.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.One);
            probe.SetIssuerDN(new X509Name("CN=probe"));
            probe.SetSubjectDN(new X509Name("CN=probe"));
            probe.SetNotBefore(DateTime.UtcNow.AddMinutes(-1));
            probe.SetNotAfter(DateTime.UtcNow.AddMinutes(1));
            probe.SetPublicKey(KeyCodec.PublicKeyOf(holder));
            var signed = probe.Generate(PrivateKeySignatureFactory.ForKey(KeyCodec.PrivateKey(keys[i].Payload)));
            signed.Verify(KeyCodec.PublicKeyOf(holder));
        }
    }

    [Fact]
    public void The_material_names_its_certificate_and_never_a_key()
    {
        var root = Root("ECDSA", 384);
        var issuing = IssuingUnder(root, "ECDSA", 384);

        var text = issuing.ToString();
        Assert.Contains("Example CA R1 S1", text);
        Assert.DoesNotContain(Convert.ToBase64String(issuing.PrivateKeyDer), text);
        Assert.DoesNotContain("Private", text, StringComparison.OrdinalIgnoreCase);
    }
}

/// <summary>
/// The Issuing CA's private keys, and those of its timestamp signer and OCSP responder, reach
/// neither standard output nor the bootstrap audit log while it is made, written and recorded.
/// </summary>
[Collection(ConsoleCaptureCollection.Name)]
public sealed class BootstrapIssuingCaSecrecyTests : IDisposable
{
    private readonly string _logs = Path.Combine(Path.GetTempPath(), $"mca-bootstrap-audit-{Guid.NewGuid():N}");
    private readonly string _configDir = Directory.CreateTempSubdirectory("mca-issuing-secrecy-").FullName;

    public BootstrapIssuingCaSecrecyTests() => BootstrapAuditLog.LogDirectory = _logs;

    public void Dispose()
    {
        BootstrapAuditLog.LogDirectory = null;
        try { if (Directory.Exists(_logs)) Directory.Delete(_logs, recursive: true); } catch { /* best effort */ }
        try { Directory.Delete(_configDir, recursive: true); } catch { /* best effort */ }
    }

    [Fact]
    public void No_private_key_is_printed_or_logged()
    {
        var capture = new StringWriter();
        var console = Console.Out;
        Console.SetOut(capture);
        BootstrapIssuingCaRowTests.Seeded seeded;
        try
        {
            seeded = BootstrapIssuingCaRowTests.Setup(_configDir, issuingCa: true);
        }
        finally
        {
            Console.SetOut(console);
        }
        using var db = seeded.Db;
        var material = seeded.Material!;
        var printed = capture.ToString();
        var logged = string.Join("\n", Directory.GetFiles(_logs, "bootstrap-audit-*.jsonl").SelectMany(File.ReadAllLines));

        Assert.Contains("Issuing CA 'Example Issuing CA 1'", printed);
        Assert.Contains("CaCreated", logged);
        foreach (var der in new[] { material.PrivateKeyDer, material.TsaPrivateKeyDer, material.OcspPrivateKeyDer })
        {
            foreach (var form in new[] { Convert.ToBase64String(der), Convert.ToHexString(der), Convert.ToBase64String(der)[..32] })
            {
                Assert.DoesNotContain(form, printed, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(form, logged, StringComparison.OrdinalIgnoreCase);
            }
        }
        Assert.DoesNotContain("PRIVATE KEY", printed);
        Assert.All(db.Certificates.ToList(), c => Assert.False(c.HasExportablePrivateKey()));
    }
}
